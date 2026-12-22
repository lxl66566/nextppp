//! SOCKS5 inbound: no-auth negotiation + CONNECT and UDP ASSOCIATE,
//! always forwarded through the nextppp tunnel (routing is the front-end
//! proxy's job).
//!
//! UDP ASSOCIATE binds an ephemeral local UDP socket (reported as
//! BND.ADDR/BND.PORT) and relays each RFC 1928 datagram to a per-destination
//! datagram mux flow; the association lives exactly as long as the TCP
//! control connection. Datagrams with `FRAG != 0`, malformed headers or
//! payloads above one mux frame are dropped without closing the
//! association.
//!
//! Every proxied connection logs its lifecycle: open (target + tunnel) at
//! `info`, close (byte counts, duration, cause) at `info`, setup failures
//! and protocol faults at `warn`.

use std::{
    collections::HashMap,
    io::ErrorKind,
    net::SocketAddr,
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};

use anyhow::Context;
use nextppp_common::{
    addr::{ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, Host, ProxyAddr},
    flow::DatagramSend,
    fmt::{fmt_bytes, fmt_duration},
    mux::MAX_DATAGRAM_PAYLOAD,
    pump, tunnel,
};
use spdlog::prelude::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinHandle,
};

use crate::{
    ClientStats,
    pool::{Pool, TunnelDialer},
};

const VER: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_NONE_ACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

// Reply codes (RFC 1928).
const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL: u8 = 0x01;
const REP_CMD_UNSUPPORTED: u8 = 0x07;
const REP_ATYP_UNSUPPORTED: u8 = 0x08;

/// Negotiation timeout: bounds the socks5 negotiation against slow clients;
/// irrelevant once the data-plane pump takes over.
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(30);

/// Receive buffer of the local UDP relay: covers the largest possible UDP
/// payload plus the RFC 1928 request header.
const UDP_RECV_BUF: usize = 65_536;

/// Datagrams buffered per destination flow between the association loop
/// and the flow task before new datagrams are dropped.
const FLOW_QUEUE_FRAMES: usize = 64;

/// Inbound commands carrying a target address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Connect,
    UdpAssociate,
}

/// Destination flow map: request target -> bounded outbound queue.
type FlowMap = Arc<Mutex<HashMap<ProxyAddr, mpsc::Sender<Vec<u8>>>>>;

/// Handles one SOCKS5 connection end to end, logging its full lifecycle.
pub async fn handle<D: TunnelDialer>(stream: TcpStream, stats: Arc<ClientStats>, pool: Pool<D>) {
    let _ = stream.set_nodelay(true);
    pump::keepalive(&stream);
    let peer = stream
        .peer_addr()
        .map_or_else(|_| String::from("?"), |a| a.to_string());

    if let Err(e) = negotiate_and_forward(stream, &peer, stats, pool).await {
        // Local apps poking the inbound with non-socks5 traffic or vanishing
        // mid-negotiation are routine; anything else deserves a warning.
        if pump::is_clean_close(&e) {
            debug!("[{peer}] inbound session ended: {e:#}");
        } else {
            warn!("[{peer}] inbound session failed: {e:#}");
        }
    }
}

/// Negotiation + CONNECT/UDP ASSOCIATE dispatch. Failure points log at
/// their proper levels before returning the error for the routine/fault
/// split.
#[cfg_attr(feature = "hotpath", hotpath::measure)]
async fn negotiate_and_forward<D: TunnelDialer>(
    mut stream: TcpStream,
    peer: &str,
    stats: Arc<ClientStats>,
    pool: Pool<D>,
) -> anyhow::Result<()> {
    let (cmd, addr) = tokio::time::timeout(NEGOTIATION_TIMEOUT, read_request(&mut stream))
        .await
        .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "socks5 negotiation timeout"))??;
    match cmd {
        Command::Connect => connect(stream, addr, peer, &stats, pool).await,
        Command::UdpAssociate => udp_associate(stream, peer, stats, pool).await,
    }
}

/// CONNECT path: open one TCP mux stream, reply, pump until close.
async fn connect<D: TunnelDialer>(
    mut stream: TcpStream,
    addr: ProxyAddr,
    peer: &str,
    stats: &ClientStats,
    pool: Pool<D>,
) -> anyhow::Result<()> {
    let target = format!("{}:{}", addr.host.to_display(), addr.port);
    match pool.open_stream(&addr).await {
        Ok(mut tun) => {
            stats.tunnels.fetch_add(1, Ordering::Relaxed);
            reply(&mut stream, REP_SUCCEEDED, None)
                .await
                .context("reply succeeded")?;
            let started = Instant::now();
            let sid = tun.sid();
            let queue = tun.queue();
            let pool = tun.buffer_pool();
            let o = tunnel::pump_stream(stream, sid, tun.take_events(), queue, pool).await;
            stats.bytes_up.fetch_add(o.up, Ordering::Relaxed);
            stats.bytes_down.fetch_add(o.down, Ordering::Relaxed);
            if o.end.is_graceful() {
                tun.mark_graceful();
            }
            drop(tun);
            tunnel::log_stream_close(&format!("[{peer}] stream {sid}"), &target, &o, started);
            Ok(())
        },
        Err(e) => {
            stats.tunnel_failures.fetch_add(1, Ordering::Relaxed);
            let _ = reply(&mut stream, REP_GENERAL, None).await;
            // No inner log line: the failure (with target) rides the error
            // chain into the single warn in `handle`.
            Err(e.context(format!("tunnel connect to {target}")))
        },
    }
}

/// UDP ASSOCIATE path: bind the local relay socket, answer with its actual
/// BND address, and relay datagrams until the TCP control connection ends.
async fn udp_associate<D: TunnelDialer>(
    mut stream: TcpStream,
    peer: &str,
    stats: Arc<ClientStats>,
    pool: Pool<D>,
) -> anyhow::Result<()> {
    let local = stream.local_addr().context("control local addr")?;
    let udp = UdpSocket::bind(SocketAddr::new(local.ip(), 0))
        .await
        .context("bind udp relay")?;
    let bound = udp.local_addr().context("udp relay local addr")?;
    reply(&mut stream, REP_SUCCEEDED, Some(bound))
        .await
        .context("reply udp associate")?;
    info!("[{peer}] udp associate bound {bound}");
    let started = Instant::now();
    let udp = Arc::new(udp);
    let flows: FlowMap = Arc::new(Mutex::new(HashMap::new()));
    let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    let mut buf = vec![0u8; UDP_RECV_BUF];

    loop {
        let event = tokio::select! {
            () = control_closed(&mut stream) => Event::ControlClosed,
            received = udp.recv_from(&mut buf) => match received {
                Ok((n, src)) => Event::Datagram(n, src),
                Err(e) if pump::is_routine_io(&e) => continue,
                Err(e) => return Err(e).context("udp relay recv"),
            },
        };
        let Event::Datagram(n, src) = event else {
            debug!("[{peer}] udp associate control connection closed");
            break;
        };
        let Some((dest, payload)) = parse_udp_request(&buf[..n]) else {
            debug!("[{peer}] udp request dropped (malformed header or non-zero FRAG)");
            continue;
        };
        if payload.len() > MAX_DATAGRAM_PAYLOAD {
            debug!(
                "[{peer}] udp request dropped ({} bytes exceeds frame limit)",
                payload.len()
            );
            continue;
        }
        *client_addr.lock().unwrap() = Some(src);
        let (sender, new_flow) = {
            let mut map = flows.lock().unwrap();
            if let Some(tx) = map.get(&dest) {
                (tx.clone(), None)
            } else {
                let (tx, rx) = mpsc::channel::<Vec<u8>>(FLOW_QUEUE_FRAMES);
                map.insert(dest.clone(), tx.clone());
                (tx, Some(rx))
            }
        };
        if let Some(rx) = new_flow {
            handles.push(tokio::spawn(run_udp_flow(
                dest.clone(),
                rx,
                pool.clone(),
                Arc::clone(&udp),
                Arc::clone(&client_addr),
                Arc::clone(&flows),
                Arc::clone(&stats),
                peer.to_owned(),
            )));
        }
        // A full per-flow channel drops the datagram; a closed one removes
        // the dead flow so the next datagram reopens it.
        if let Err(mpsc::error::TrySendError::Closed(_)) = sender.try_send(payload.to_vec()) {
            flows.lock().unwrap().remove(&dest);
        }
    }

    let flows_opened = handles.len();
    stop_flows(&mut handles).await;
    flows.lock().unwrap().clear();
    info!(
        "[{peer}] udp associate closed after {} ({flows_opened} flows)",
        fmt_duration(started.elapsed()),
    );
    Ok(())
}

/// Loop select outcome of the association: control EOF or one datagram.
enum Event {
    ControlClosed,
    Datagram(usize, SocketAddr),
}

/// Resolves until the control connection reaches EOF or fails; bytes on it
/// are ignored.
async fn control_closed(stream: &mut TcpStream) {
    let mut scratch = [0u8; 8];
    loop {
        match stream.read(&mut scratch).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {},
        }
    }
}

/// Parses `[RSV u16=0][FRAG=0][ATYP][DST.ADDR][DST.PORT][DATA]`.
fn parse_udp_request(datagram: &[u8]) -> Option<(ProxyAddr, &[u8])> {
    if datagram.len() < 4 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0 {
        return None;
    }
    ProxyAddr::decode_prefix(&datagram[3..]).ok()
}

/// Resolves one UDP request target to a concrete socket address through
/// the client's cached DNS. A domain uses the first resolved address
/// because the flow's connected server socket selects one peer.
async fn resolve_udp_target<D: TunnelDialer>(
    pool: &Pool<D>,
    addr: &ProxyAddr,
) -> anyhow::Result<SocketAddr> {
    match &addr.host {
        Host::Ip(ip) => Ok(SocketAddr::new(*ip, addr.port)),
        Host::Domain(domain) => {
            let dns = pool.dns();
            let timeout = pool.connect_timeout();
            let name = domain.clone();
            let ips = tokio::task::spawn_blocking(move || dns.resolve(&name, timeout))
                .await
                .context("udp dns task join")??;
            let ip = *ips.first().context("no addresses resolved")?;
            Ok(SocketAddr::new(ip, addr.port))
        },
    }
}

/// Aborts every flow task and waits for its drop (which sends CLOSE and
/// drops the stream handle).
async fn stop_flows(handles: &mut Vec<JoinHandle<()>>) {
    for handle in handles.iter() {
        handle.abort();
    }
    for handle in handles.drain(..) {
        let _ = handle.await;
    }
}

/// Pumps one destination flow: resolves the request target, opens its
/// datagram mux stream, forwards queued client datagrams, and relays
/// replies back to the local app with the resolved destination as the
/// RFC 1928 source address.
#[allow(clippy::too_many_arguments)]
async fn run_udp_flow<D: TunnelDialer>(
    request: ProxyAddr,
    mut outbound: mpsc::Receiver<Vec<u8>>,
    pool: Pool<D>,
    udp: Arc<UdpSocket>,
    client_addr: Arc<Mutex<Option<SocketAddr>>>,
    flows: FlowMap,
    stats: Arc<ClientStats>,
    peer: String,
) {
    let started = Instant::now();
    let dest = match resolve_udp_target(&pool, &request).await {
        Ok(dest) => dest,
        Err(e) => {
            debug!(
                "[{peer}] udp target {} resolution failed: {e:#}",
                request.host.to_display()
            );
            flows.lock().unwrap().remove(&request);
            return;
        },
    };
    let target = ProxyAddr {
        host: Host::Ip(dest.ip()),
        port: dest.port(),
    };
    let target_text = dest.to_string();
    let mut stream = match pool.open_datagram(&target).await {
        Ok(stream) => stream,
        Err(e) => {
            stats.tunnel_failures.fetch_add(1, Ordering::Relaxed);
            debug!("[{peer}] udp flow {target_text} open failed: {e:#}");
            flows.lock().unwrap().remove(&request);
            return;
        },
    };
    stats.tunnels.fetch_add(1, Ordering::Relaxed);
    let sid = stream.sid();
    let queue = stream.queue();
    let buffers = stream.buffer_pool();
    let mut events = stream.take_events();
    info!("[{peer}] udp stream {sid} -> {target_text}");

    let mut reply = Vec::with_capacity(64);
    let mut up = 0u64;
    let mut down = 0u64;
    let cause = loop {
        tokio::select! {
            datagram = outbound.recv() => match datagram {
                Some(payload) => {
                    up += payload.len() as u64;
                    match queue.try_send_datagram(sid, payload) {
                        DatagramSend::Queued | DatagramSend::Dropped => {},
                        DatagramSend::Closed => break "stream closed",
                    }
                },
                None => break "association closed",
            },
            event = events.recv() => match event {
                Some(payload) => {
                    down += payload.len() as u64;
                    let Some(client) = *client_addr.lock().unwrap() else {
                        buffers.recycle(payload);
                        continue;
                    };
                    reply.clear();
                    reply.extend_from_slice(&[0, 0, 0]);
                    target.encode_into(&mut reply);
                    reply.extend_from_slice(&payload);
                    buffers.recycle(payload);
                    if let Err(e) = udp.send_to(&reply, client).await {
                        debug!("[{peer}] udp stream {sid} local reply failed: {e}");
                        break "local udp closed";
                    }
                },
                None => break "tunnel closed",
            },
        }
    };
    stats.bytes_up.fetch_add(up, Ordering::Relaxed);
    stats.bytes_down.fetch_add(down, Ordering::Relaxed);
    info!(
        "[{peer}] udp stream {sid} {target_text} closed: up {} down {} in {} ({cause})",
        fmt_bytes(up),
        fmt_bytes(down),
        fmt_duration(started.elapsed()),
    );
    drop(stream);
    flows.lock().unwrap().remove(&request);
}

/// Method negotiation + request (CONNECT or UDP ASSOCIATE), returning the
/// command and target address.
async fn read_request(stream: &mut TcpStream) -> anyhow::Result<(Command, ProxyAddr)> {
    negotiate(stream).await.context("greeting")?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .context("read request head")?;
    if head[0] != VER {
        anyhow::bail!("bad SOCKS version {:#04x}", head[0]);
    }
    let cmd = match head[1] {
        CMD_CONNECT => Command::Connect,
        CMD_UDP_ASSOCIATE => Command::UdpAssociate,
        other => {
            let _ = reply(stream, REP_CMD_UNSUPPORTED, None).await;
            anyhow::bail!("unsupported command {other:#04x}");
        },
    };
    // RFC 1928: RSV is reserved and must be zero.
    if head[2] != 0 {
        let _ = reply(stream, REP_GENERAL, None).await;
        anyhow::bail!("non-zero reserved byte {:#04x}", head[2]);
    }
    match read_addr(stream, head[3]).await {
        Ok(addr) => Ok((cmd, addr)),
        Err(e) => {
            let rep = if e.kind() == ErrorKind::InvalidData {
                REP_ATYP_UNSUPPORTED
            } else {
                REP_GENERAL
            };
            let _ = reply(stream, rep, None).await;
            Err(e).context("read request address")
        },
    }
}

/// Method negotiation: only NO-AUTH is offered.
async fn negotiate(stream: &mut TcpStream) -> std::io::Result<()> {
    let mut ver_nmethods = [0u8; 2];
    stream.read_exact(&mut ver_nmethods).await?;
    if ver_nmethods[0] != VER {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("bad SOCKS version {:#04x}", ver_nmethods[0]),
        ));
    }
    let mut methods = vec![0u8; ver_nmethods[1] as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&METHOD_NO_AUTH) {
        let _ = stream.write_all(&[VER, METHOD_NONE_ACCEPTABLE]).await;
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "client offered no acceptable auth method",
        ));
    }
    stream.write_all(&[VER, METHOD_NO_AUTH]).await?;
    Ok(())
}

/// Reads `[ATYP][addr][port BE16]` from the request body.
async fn read_addr(stream: &mut TcpStream, atyp: u8) -> std::io::Result<ProxyAddr> {
    let host = match atyp {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            Host::Ip(octets.into())
        },
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            Host::Ip(octets.into())
        },
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            if len[0] == 0 {
                return Err(std::io::Error::new(ErrorKind::InvalidData, "empty domain"));
            }
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            let name = String::from_utf8(name)
                .map_err(|_| std::io::Error::new(ErrorKind::InvalidData, "domain is not utf-8"))?;
            if name.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    "invalid domain characters",
                ));
            }
            // Original case preserved: DNS is case-insensitive but the
            // domain must be forwarded verbatim per RFC 1928.
            Host::Domain(name)
        },
        _ => {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                format!("unsupported ATYP {atyp:#04x}"),
            ));
        },
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(ProxyAddr {
        host,
        port: u16::from_be_bytes(port),
    })
}

/// Writes a SOCKS5 reply; `bound` carries the actual BND.ADDR/BND.PORT for
/// UDP ASSOCIATE, while CONNECT answers with 0.0.0.0:0.
async fn reply(stream: &mut TcpStream, rep: u8, bound: Option<SocketAddr>) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(22);
    out.extend_from_slice(&[VER, rep, 0x00]);
    match bound {
        Some(SocketAddr::V4(v4)) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        },
        Some(SocketAddr::V6(v6)) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        },
        None => out.extend_from_slice(&[ATYP_IPV4, 0, 0, 0, 0, 0, 0]),
    }
    stream.write_all(&out).await
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    fn packet(dest: &ProxyAddr, frag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0, 0, frag];
        dest.encode_into(&mut out);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn parse_udp_request_decodes_all_address_types() {
        for dest in [
            ProxyAddr {
                host: Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                port: 53,
            },
            ProxyAddr {
                host: Host::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                port: 53,
            },
            ProxyAddr {
                host: Host::Domain(String::from("example.com")),
                port: 443,
            },
        ] {
            let wire = packet(&dest, 0, b"payload");
            let (decoded, payload) = parse_udp_request(&wire).unwrap();
            assert_eq!(decoded, dest);
            assert_eq!(payload, b"payload");
        }
    }

    #[test]
    fn parse_udp_request_drops_frag_rsv_and_truncated() {
        let dest = ProxyAddr {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port: 53,
        };
        assert!(parse_udp_request(&packet(&dest, 1, b"x")).is_none());
        let mut rsv = packet(&dest, 0, b"x");
        rsv[1] = 1;
        assert!(parse_udp_request(&rsv).is_none());
        assert!(parse_udp_request(&[]).is_none());
        assert!(parse_udp_request(&[0, 0, 0]).is_none());
        assert!(parse_udp_request(&[0, 0, 0, 0x01, 127]).is_none());
    }
}
