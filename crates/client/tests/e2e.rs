//! End-to-end tests: real sockets through
//! socks5 inbound -> mux tunnel pool -> server -> echo target, covering
//! IP/domain targets, connect failures, half-close propagation, pool
//! sharing and pool recovery after tunnel death.

use std::{
    collections::HashMap,
    io::{ErrorKind, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use nextppp_client::ClientRuntime;
use nextppp_common::{
    addr::{Host, ProxyAddr},
    config::{
        BondClientSection, ClientConfig, MuxSection, ObfuscationConfig, ServerConfig,
        ServerSection, SocketConfig,
    },
    dns::DnsCache,
    mux::{FrameHeader, FrameKind, INITIAL_WINDOW, MAX_DATAGRAM_PAYLOAD, parse_frame},
    proto::{STATUS_OK, STATUS_REFUSED},
    pump,
    tunnel::IDLE_TIMEOUT,
};
use nextppp_core::{ObfuscationKey, SessionRx, SessionTx, Transmission};
use nextppp_server::ServerRuntime;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// Echo target: reflects bytes, propagates half-closes.
fn start_echo() -> SocketAddr {
    spawn_echo(None)
}

/// Echo target that records when its first connection arrives.
fn start_signaled_echo() -> (SocketAddr, Arc<AtomicBool>) {
    let accepted = Arc::new(AtomicBool::new(false));
    (spawn_echo(Some(Arc::clone(&accepted))), accepted)
}

fn spawn_echo(accepted: Option<Arc<AtomicBool>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            if let Some(flag) = &accepted {
                flag.store(true, Ordering::Release);
            }
            thread::spawn(move || {
                let mut conn = conn;
                let mut buf = [0u8; 4096];
                loop {
                    match conn.read(&mut buf) {
                        Ok(0) => {
                            let _ = conn.shutdown(Shutdown::Write);
                            break;
                        },
                        Ok(n) => {
                            if conn.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        },
                        Err(_) => break,
                    }
                }
            });
        }
    });
    addr
}

/// Target that writes continuously until the peer closes, setting the
/// shared flag when a connection aborts and counting bytes sent.
fn start_firehose() -> (SocketAddr, Arc<AtomicBool>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let aborted = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicUsize::new(0));
    let flag = Arc::clone(&aborted);
    let counter = Arc::clone(&sent);
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let flag = Arc::clone(&flag);
            let counter = Arc::clone(&counter);
            thread::spawn(move || {
                let mut conn = conn;
                let chunk = vec![0x5a_u8; 64 * 1024];
                while conn.write_all(&chunk).is_ok() {
                    counter.fetch_add(chunk.len(), Ordering::Relaxed);
                }
                flag.store(true, Ordering::Relaxed);
            });
        }
    });
    (addr, aborted, sent)
}

fn start_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = ServerConfig {
        listen: addr.to_string(),
        bond_enabled: true,
        password: None,
        connect_timeout: 5,
        handshake_timeout: 10,
        max_connections: None,
        max_handshakes: None,
        max_streams_per_conn: None,
        socket: SocketConfig::default(),
        obfuscation: ObfuscationConfig::default(),
    };
    let rt = ServerRuntime::from_config(&cfg).unwrap();
    thread::spawn(move || {
        nextppp_server::serve(listener, rt).unwrap();
    });
    addr
}

fn start_client(server: SocketAddr) -> SocketAddr {
    start_client_with(server, 0, 4)
}

fn start_client_with(server: SocketAddr, connect_retries: u32, pool_size: u32) -> SocketAddr {
    start_client_full(server, 5, connect_retries, pool_size, 64)
}

/// Launches a client with the given server section on a fresh plain inbound.
fn spawn_client(server: ServerSection) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = ClientConfig {
        listen: addr.to_string(),
        bond: None,
        password: None,
        max_connections: None,
        socket: SocketConfig::default(),
        server,
    };
    let rt = Arc::new(ClientRuntime::from_config(&cfg).unwrap());
    thread::spawn(move || {
        nextppp_client::serve(listener, None, rt).unwrap();
    });
    addr
}

/// Full-fidelity client harness: explicit `connect_timeout`, retry count,
/// pool size and per-tunnel stream cap (saturation tests need them).
fn start_client_full(
    server: SocketAddr,
    connect_timeout: u64,
    connect_retries: u32,
    pool_size: u32,
    max_streams: u32,
) -> SocketAddr {
    spawn_client(ServerSection {
        address: server.to_string(),
        endpoints: Vec::new(),
        connect_timeout,
        connect_retries,
        mux: MuxSection {
            enabled: true,
            pool_size,
            max_streams,
        },
        obfuscation: ObfuscationConfig::default(),
    })
}

/// Waits until `cond` holds, panicking after a generous timeout.
fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..100 {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {what}");
}

/// A loopback port with no listener: connects to it are refused.
fn closed_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    drop(l);
    a
}

// ---------------------------------------------------------------------------
// Minimal in-test mux server: an independent, synchronous implementation of
// the mux wire protocol (handshake -> demux -> target pumps), used to prove
// interop and to inject tunnel-level failures the real server never causes.
// ---------------------------------------------------------------------------

/// Accepts connections but never speaks: a dial attempt against it burns
/// its full handshake timeout (the slowest failure mode — unlike RST).
fn start_blackhole() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        // Hold every accepted socket open forever (test-lifetime leak on
        // purpose; the blackhole must not close anything).
        for conn in listener.incoming().flatten() {
            Box::leak(Box::new(conn));
        }
    });
    addr
}

/// Copies `rd` to `wr` until EOF/error; while `freeze` is set neither
/// side is read or written, leaving both sockets open (a blackholed path).
/// Bytes read just before the freeze are dropped, not forwarded.
fn copy_stream(mut rd: TcpStream, mut wr: TcpStream, freeze: Option<&AtomicBool>) {
    let mut buf = [0u8; 8192];
    loop {
        if freeze.is_some_and(|f| f.load(Ordering::Relaxed)) {
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        match rd.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if freeze.is_some_and(|f| f.load(Ordering::Relaxed)) {
                    continue;
                }
                if wr.write_all(&buf[..n]).is_err() {
                    break;
                }
            },
        }
    }
}

/// Relay between the client and `upstream`: connection #0 freezes both
/// directions (without closing either socket) once `frozen` is set; later
/// connections forward normally so a pool redial can recover.
fn start_blackhole_relay(upstream: SocketAddr) -> (SocketAddr, Arc<AtomicBool>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let frozen = Arc::new(AtomicBool::new(false));
    let conns = Arc::new(AtomicUsize::new(0));
    let flag = Arc::clone(&frozen);
    let seen = Arc::clone(&conns);
    thread::spawn(move || {
        for (i, conn) in listener.incoming().enumerate() {
            let conn = conn.unwrap();
            seen.fetch_add(1, Ordering::Relaxed);
            let up = TcpStream::connect(upstream).unwrap();
            let freeze = (i == 0).then(|| Arc::clone(&flag));
            let down_r = conn.try_clone().unwrap();
            let up_w = up.try_clone().unwrap();
            // upstream -> client
            let f = freeze.clone();
            thread::spawn(move || copy_stream(up, conn, f.as_deref()));
            // client -> upstream
            thread::spawn(move || copy_stream(down_r, up_w, freeze.as_deref()));
        }
    });
    (addr, frozen, conns)
}

/// Relay that forwards client -> server immediately but holds the
/// server -> client direction until `gate` opens, then forwards; gives up
/// after a bounded wait and sets `timed_out`. Models a handshake reply
/// delayed relative to the client's uplink: a client that sends its OPEN
/// before reading the reply passes straight through, one that waits for
/// the reply stalls until the bound expires.
fn start_gated_relay(
    upstream: SocketAddr,
    gate: Arc<AtomicBool>,
    timed_out: Arc<AtomicBool>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let up = TcpStream::connect(upstream).unwrap();
            let up_w = up.try_clone().unwrap();
            let conn_r = conn.try_clone().unwrap();
            thread::spawn(move || copy_stream(conn_r, up_w, None));
            let gate = Arc::clone(&gate);
            let timed_out = Arc::clone(&timed_out);
            thread::spawn(move || {
                let started = Instant::now();
                while !gate.load(Ordering::Acquire) {
                    if started.elapsed() >= Duration::from_secs(5) {
                        timed_out.store(true, Ordering::Release);
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                copy_stream(up, conn, None);
            });
        }
    });
    addr
}

/// A stand-in server address whose connection #0 is forwarded to `first`
/// and every later connection to `rest`. Downlink chunks are delayed a
/// few milliseconds to model real-network RTT: on pure loopback a REPLY
/// can outrun `timeout(Duration::ZERO)`'s ~1ms timer tick and mask
/// deadline-budget bugs.
fn start_flaky_forwarder(first: SocketAddr, rest: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&conns);
    thread::spawn(move || {
        for (i, conn) in listener.incoming().enumerate() {
            let mut conn = conn.unwrap();
            seen.fetch_add(1, Ordering::Relaxed);
            let target = if i == 0 {
                first
            } else {
                rest
            };
            let up = TcpStream::connect(target).unwrap();
            let up_dn = up.try_clone().unwrap();
            // target -> client (downlink, delayed per chunk)
            let mut dn = conn.try_clone().unwrap();
            thread::spawn(move || {
                let mut up = up_dn;
                let mut buf = [0u8; 8192];
                loop {
                    match up.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            thread::sleep(Duration::from_millis(2));
                            if dn.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        },
                    }
                }
            });
            // client -> target (uplink, plain)
            thread::spawn(move || {
                let mut up = up;
                let mut buf = [0u8; 8192];
                loop {
                    match conn.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if up.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        },
                    }
                }
            });
        }
    });
    (addr, conns)
}

/// Shared mux writer: encrypts `kind || sid || payload` frames on demand.
/// The mutex serializes the tx cipher across per-stream pump threads.
struct SyncWriter(Mutex<(SessionTx, TcpStream)>);

impl SyncWriter {
    fn send(&self, kind: FrameKind, sid: u32, payload: &[u8]) -> std::io::Result<()> {
        let mut guard = self.0.lock().unwrap();
        let (session, io) = &mut *guard;
        let mut out = Vec::new();
        session
            .encrypt_into_prefixed(&mut out, FrameHeader::new(kind, sid).as_slice(), payload)
            .map_err(std::io::Error::other)?;
        io.write_all(&out)
    }
}

/// Blocking variant of the async FrameReader: one complete mux message per
/// call, `None` on EOF/error.
fn next_frame(srx: &mut SessionRx, io: &mut TcpStream, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    loop {
        match srx.poll_frame(buf) {
            Ok(Some(msg)) => {
                let frame = msg.to_vec();
                let used = srx.take_consumed();
                buf.drain(..used);
                return Some(frame);
            },
            Ok(None) => {},
            Err(_) => return None,
        }
        let mut tmp = [0u8; 8192];
        match io.read(&mut tmp) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
}

#[derive(Clone, Copy)]
struct MiniServer {
    rst_first: bool,
    drop_on_first_data: bool,
}

/// Starts the mini mux server, returning its address and the completed-
/// handshake counter.
fn start_mini_server(opts: MiniServer) -> (SocketAddr, Arc<AtomicUsize>) {
    let (addr, handshakes, _live) = start_mini_server_gauged(opts);
    (addr, handshakes)
}

/// [`start_mini_server`] plus a live-connection gauge (tunnels currently
/// held open server-side) — leak tests watch it drain back to zero.
fn start_mini_server_gauged(opts: MiniServer) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handshakes = Arc::new(AtomicUsize::new(0));
    let live = Arc::new(AtomicUsize::new(0));
    let hs = Arc::clone(&handshakes);
    let lv = Arc::clone(&live);
    thread::spawn(move || {
        for (i, conn) in listener.incoming().enumerate() {
            let conn = conn.unwrap();
            if opts.rst_first && i == 0 {
                // linger(0) turns the close into a RST: the client's
                // in-flight handshake attempt dies with ECONNRESET.
                // (`TcpStream::set_linger` is unstable; socket2 it is.)
                socket2::SockRef::from(&conn)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                drop(conn);
                continue;
            }
            let hs = Arc::clone(&hs);
            let lv = Arc::clone(&lv);
            let drop_on_first_data = opts.drop_on_first_data;
            lv.fetch_add(1, Ordering::Relaxed);
            thread::spawn(move || {
                serve_mux(conn, &hs, drop_on_first_data);
                lv.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
    (addr, handshakes, live)
}

/// Serves one mux tunnel against live targets (the loopback echo in
/// practice). With `drop_on_first_data` the tunnel dies on the first DATA
/// frame, simulating a mid-stream tunnel reset.
fn serve_mux(conn: TcpStream, handshakes: &Arc<AtomicUsize>, drop_on_first_data: bool) {
    let mut t = Transmission::new(conn, ObfuscationKey::default());
    if t.handshake_server(7, true).is_err() {
        return;
    }
    handshakes.fetch_add(1, Ordering::Relaxed);
    let (session, io) = t.into_session();
    let (stx, mut srx) = session.split();
    let writer = Arc::new(SyncWriter(Mutex::new((
        stx,
        io.try_clone().expect("clone tunnel stream"),
    ))));
    let targets: Arc<Mutex<HashMap<u32, Arc<TcpStream>>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut io = io;
    run_mux(&mut io, &mut srx, &writer, &targets, drop_on_first_data);
    // The writer's cloned handle keeps the socket alive in target-pump
    // threads; kill the socket explicitly so the client observes the
    // tunnel death.
    let _ = io.shutdown(Shutdown::Both);
}

/// The demux loop of [`serve_mux`].
fn run_mux(
    io: &mut TcpStream,
    srx: &mut SessionRx,
    writer: &Arc<SyncWriter>,
    targets: &Arc<Mutex<HashMap<u32, Arc<TcpStream>>>>,
    drop_on_first_data: bool,
) {
    let mut buf = Vec::new();
    while let Some(msg) = next_frame(srx, io, &mut buf) {
        let Ok((kind, sid, payload)) = parse_frame(&msg) else {
            return;
        };
        match kind {
            FrameKind::Open => {
                let addr = ProxyAddr::decode(payload).expect("mini server: valid OPEN");
                match pump::tcp_connect(
                    &addr.host,
                    addr.port,
                    Duration::from_secs(5),
                    &DnsCache::new(),
                ) {
                    Ok(target) => {
                        if writer.send(FrameKind::Reply, sid, &[STATUS_OK]).is_err() {
                            return;
                        }
                        let target = Arc::new(target);
                        targets.lock().unwrap().insert(sid, Arc::clone(&target));
                        // Target -> tunnel pump.
                        let writer = Arc::clone(writer);
                        let targets = Arc::clone(targets);
                        thread::spawn(move || {
                            let mut buf = [0u8; 8192];
                            loop {
                                match target.as_ref().read(&mut buf) {
                                    Ok(0) => {
                                        let _ = writer.send(FrameKind::Eof, sid, &[]);
                                        break;
                                    },
                                    Ok(n) => {
                                        if writer.send(FrameKind::Data, sid, &buf[..n]).is_err() {
                                            break;
                                        }
                                    },
                                    Err(_) => {
                                        let _ = writer.send(FrameKind::Close, sid, &[]);
                                        break;
                                    },
                                }
                            }
                            targets.lock().unwrap().remove(&sid);
                        });
                    },
                    Err(_) => {
                        if writer
                            .send(FrameKind::Reply, sid, &[STATUS_REFUSED])
                            .is_err()
                        {
                            return;
                        }
                    },
                }
            },
            FrameKind::Data => {
                if drop_on_first_data {
                    return; // tunnel dies mid-stream
                }
                let target = targets.lock().unwrap().get(&sid).cloned();
                if let Some(target) = target
                    && target.as_ref().write_all(payload).is_err()
                {
                    targets.lock().unwrap().remove(&sid);
                }
            },
            FrameKind::Eof => {
                let target = targets.lock().unwrap().get(&sid).cloned();
                if let Some(target) = target {
                    let _ = target.shutdown(Shutdown::Write);
                }
            },
            FrameKind::Close => {
                let target = targets.lock().unwrap().remove(&sid);
                if let Some(target) = target {
                    let _ = target.shutdown(Shutdown::Both);
                }
            },
            FrameKind::Ping => {
                if writer.send(FrameKind::Pong, sid, &[]).is_err() {
                    return;
                }
            },
            // The mini server serves TCP streams only and does not enforce
            // per-stream credit: its targets only answer bytes the client
            // already sent, so an echo workload stays far below the
            // initial window.
            FrameKind::OpenDatagram
            | FrameKind::DataDatagram
            | FrameKind::Pong
            | FrameKind::Window => {},
            FrameKind::Reply => return, // role violation
        }
    }
}

// ---------------------------------------------------------------------------
// SOCKS5 client-side helpers
// ---------------------------------------------------------------------------

fn timed(stream: TcpStream) -> TcpStream {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
}

/// Performs the SOCKS5 no-auth + CONNECT handshake, asserting success.
fn socks5_connect(client: SocketAddr, host: &Host, port: u16) -> TcpStream {
    let rep = socks5_connect_raw(client, host, port);
    assert_eq!(rep.1, 0x00, "connect not accepted: rep={:#04x}", rep.1);
    rep.0
}

/// Same as [`socks5_connect`] but returns the reply code instead of
/// asserting on it.
fn socks5_connect_rep(client: SocketAddr, host: &Host, port: u16) -> u8 {
    socks5_connect_raw(client, host, port).1
}

fn socks5_connect_raw(client: SocketAddr, host: &Host, port: u16) -> (TcpStream, u8) {
    let s = timed(TcpStream::connect(client).unwrap());
    socks5_handshake(s, host, port)
}

/// SOCKS5 no-auth + CONNECT on an already-connected inbound socket.
fn socks5_handshake(mut s: TcpStream, host: &Host, port: u16) -> (TcpStream, u8) {
    s.write_all(&[0x05, 1, 0x00]).unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).unwrap();
    assert_eq!(method, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00];
    match host {
        Host::Domain(d) => {
            req.push(0x03);
            req.push(u8::try_from(d.len()).unwrap());
            req.extend_from_slice(d.as_bytes());
        },
        Host::Ip(ip) => match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            },
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            },
        },
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).unwrap();

    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 0x05, "bad reply version");
    (s, reply[1])
}

fn echo_roundtrip(s: &mut TcpStream, payload: &[u8]) {
    s.write_all(payload).unwrap();
    let mut got = vec![0u8; payload.len()];
    s.read_exact(&mut got).unwrap();
    assert_eq!(got, payload);
}

// ---------------------------------------------------------------------------
// Bonded tunnels
// ---------------------------------------------------------------------------

/// Server on one port serving both roles (plain tunnels and bond links).
fn start_bond_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = ServerConfig {
        listen: addr.to_string(),
        bond_enabled: true,
        password: None,
        connect_timeout: 5,
        handshake_timeout: 10,
        max_connections: None,
        max_handshakes: None,
        max_streams_per_conn: None,
        socket: SocketConfig::default(),
        obfuscation: ObfuscationConfig::default(),
    };
    let rt = ServerRuntime::from_config(&cfg).unwrap();
    thread::spawn(move || {
        nextppp_server::serve(listener, rt).unwrap();
    });
    addr
}

/// Client with both inbounds; returns (plain inbound, bond inbound).
fn start_bond_client(server: SocketAddr) -> (SocketAddr, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let bond_in = TcpListener::bind("127.0.0.1:0").unwrap();
    let bond_in_addr = bond_in.local_addr().unwrap();
    let cfg = ClientConfig {
        listen: addr.to_string(),
        bond: Some(BondClientSection {
            listen: bond_in_addr.to_string(),
            links: 3,
            pool_size: 1,
            max_streams: 64,
        }),
        password: None,
        max_connections: None,
        socket: SocketConfig::default(),
        server: ServerSection {
            address: server.to_string(),
            endpoints: Vec::new(),
            connect_timeout: 5,
            connect_retries: 1,
            mux: MuxSection {
                enabled: true,
                pool_size: 1,
                max_streams: 64,
            },
            obfuscation: ObfuscationConfig::default(),
        },
    };
    let rt = Arc::new(ClientRuntime::from_config(&cfg).unwrap());
    thread::spawn(move || {
        nextppp_client::serve(listener, Some(bond_in), rt).unwrap();
    });
    (addr, bond_in_addr)
}

/// Bonded tunnels carry streams like plain ones, and both inbounds work
/// concurrently against the same server.
#[test]
fn bond_inbound_roundtrip_alongside_plain() {
    let echo = start_echo();
    let server = start_bond_server();
    let (plain_in, bond_in) = start_bond_client(server);
    let target = Host::Ip("127.0.0.1".parse().unwrap());

    // Bond inbound: several streams over one aggregated channel of 3 links.
    let mut streams = Vec::new();
    for _ in 0..4 {
        streams.push(socks5_connect(bond_in, &target, echo.port()));
    }
    for (i, s) in streams.iter_mut().enumerate() {
        echo_roundtrip(s, format!("bond stream {i}").as_bytes());
    }
    // Larger payload crossing the 64 KiB chunk path.
    let bulk: Vec<u8> = (0..200_000u32)
        .map(|i| u8::try_from(i & 0xff).unwrap())
        .collect();
    echo_roundtrip(&mut streams[0], &bulk);

    // Plain inbound works at the same time (latency path untouched).
    let mut plain = socks5_connect(plain_in, &target, echo.port());
    echo_roundtrip(&mut plain, b"plain alongside bond");
}

/// Bond config validation: `links: 0` is rejected at load time.
#[test]
fn bond_links_zero_rejected() {
    let cfg = r#"{
        "listen": "127.0.0.1:1080",
        "bond": { "listen": "127.0.0.1:1081", "links": 0 },
        "server": { "address": "example.com:6666" },
    }"#;
    let tmp = std::env::temp_dir().join("nextppp-bond-cfg-test.jsonc");
    std::fs::write(&tmp, cfg).unwrap();
    let err = ClientConfig::load(&tmp).unwrap_err();
    let _ = std::fs::remove_file(&tmp);
    assert!(err.to_string().contains("bond.links"));
}

/// A server with `bond_enabled: false` refuses the link role at the
/// handshake; the bond inbound must surface a SOCKS failure instead of
/// hanging or corrupting the plain path.
#[test]
fn bond_links_refused_by_disabled_server() {
    let echo = start_echo();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = listener.local_addr().unwrap();
    let cfg = ServerConfig {
        listen: server.to_string(),
        bond_enabled: false,
        password: None,
        connect_timeout: 5,
        handshake_timeout: 10,
        max_connections: None,
        max_handshakes: None,
        max_streams_per_conn: None,
        socket: SocketConfig::default(),
        obfuscation: ObfuscationConfig::default(),
    };
    let rt = ServerRuntime::from_config(&cfg).unwrap();
    thread::spawn(move || {
        nextppp_server::serve(listener, rt).unwrap();
    });
    let (_plain_in, bond_in) = start_bond_client(server);

    let rep = socks5_connect_rep(
        bond_in,
        &Host::Ip("127.0.0.1".parse().unwrap()),
        echo.port(),
    );
    assert_eq!(rep, 0x01, "bond inbound must fail cleanly when refused");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn endpoint_failover_skips_dead_endpoint() {
    let echo = start_echo();
    let server = start_server();
    let dead = closed_port();
    let client = spawn_client(ServerSection {
        address: String::new(),
        endpoints: vec![dead.to_string(), server.to_string()],
        connect_timeout: 5,
        connect_retries: 1,
        mux: MuxSection {
            enabled: true,
            pool_size: 1,
            max_streams: 64,
        },
        obfuscation: ObfuscationConfig::default(),
    });

    let mut s = socks5_connect(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());
    echo_roundtrip(&mut s, b"second endpoint wins");
}

#[test]
fn socks5_tunnel_roundtrip_ipv4_and_domain() {
    let echo = start_echo();
    let server = start_server();
    let client = start_client(server);

    let mut s = socks5_connect(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());
    echo_roundtrip(&mut s, b"hello through the tunnel");
    echo_roundtrip(
        &mut s,
        &(0..255u32)
            .map(|i| u8::try_from(i).unwrap())
            .collect::<Vec<u8>>(),
    );
    drop(s);

    // A domain target reaches the same echo server by name.
    let mut s = socks5_connect(
        client,
        &Host::Domain(String::from("localhost")),
        echo.port(),
    );
    echo_roundtrip(&mut s, b"by-name");
}

#[test]
fn socks5_unreachable_target_reports_failure() {
    let dead = closed_port();
    let client = start_client(start_server());
    let rep = socks5_connect_rep(client, &Host::Ip("127.0.0.1".parse().unwrap()), dead.port());
    assert_eq!(rep, 0x01, "expected general failure for refused target");
}

#[test]
fn retry_recovers_from_rst_during_handshake() {
    let echo = start_echo();
    // First pool dial is RST mid-handshake; only a retry can succeed.
    let (server, handshakes) = start_mini_server(MiniServer {
        rst_first: true,
        drop_on_first_data: false,
    });
    let client = start_client_with(server, 1, 1);

    let mut s = socks5_connect(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());
    echo_roundtrip(&mut s, b"second attempt wins");
    assert_eq!(
        handshakes.load(Ordering::Relaxed),
        1,
        "the RST attempt dies pre-handshake; exactly one tunnel handshakes"
    );
}

/// Regression: a dial whose first attempt burns the whole connect_timeout
/// (black hole) and whose retry then succeeds must still complete the
/// OPEN/REPLY exchange. With a deadline shared across dial and open, the
/// dial always spent the whole budget and the OPEN failed with a fake
/// REPLY timeout.
#[test]
fn slow_retry_dial_does_not_starve_the_open_exchange() {
    let echo = start_echo();
    let server = start_server();
    let (fwd, conns) = start_flaky_forwarder(start_blackhole(), server);
    // 2s budget, one retry: attempt 1 eats its full timeout in the black
    // hole, attempt 2 reaches the real server.
    let client = start_client_full(fwd, 2, 1, 0, 64);

    let t0 = Instant::now();
    let mut s = socks5_connect(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());
    let elapsed = t0.elapsed();
    echo_roundtrip(&mut s, b"fresh budget for the open");
    assert_eq!(
        conns.load(Ordering::Relaxed),
        2,
        "the blackhole attempt plus one retry"
    );
    assert!(
        elapsed >= Duration::from_secs(2),
        "the blackhole attempt must burn its full timeout ({elapsed:?})"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "the open exchange must not wait out another full timeout ({elapsed:?})"
    );
}

#[test]
fn refused_target_is_not_retried() {
    let dead = closed_port();
    let (server, handshakes) = start_mini_server(MiniServer {
        rst_first: false,
        drop_on_first_data: false,
    });
    let client = start_client_with(server, 2, 1);
    let rep = socks5_connect_rep(client, &Host::Ip("127.0.0.1".parse().unwrap()), dead.port());
    assert_eq!(rep, 0x01, "expected general failure for refused target");
    assert_eq!(
        handshakes.load(Ordering::Relaxed),
        1,
        "REPLY REFUSED is a per-stream verdict; no redial must fire"
    );
}

/// Regression: a dedicated tunnel whose OPEN fails (refused target) must
/// be torn down. It used to leak — reader/writer tasks and the socket
/// parked until process exit, holding the server-side connection open,
/// because nothing ever aborted the reader after the error return.
#[test]
fn failed_open_tears_down_dedicated_tunnel() {
    let dead = closed_port();
    let (server, _handshakes, live) = start_mini_server_gauged(MiniServer {
        rst_first: false,
        drop_on_first_data: false,
    });
    // Dedicated mode: one tunnel per CONNECT.
    let client = start_client_full(server, 5, 0, 0, 64);

    let rep = socks5_connect_rep(client, &Host::Ip("127.0.0.1".parse().unwrap()), dead.port());
    assert_eq!(rep, 0x01, "expected general failure for refused target");

    // The refused tunnel must close server-side: the live gauge drains to
    // zero instead of parking the connection forever.
    wait_until("dedicated tunnel teardown", || {
        live.load(Ordering::Relaxed) == 0
    });
}

#[test]
fn half_close_propagates_through_tunnel() {
    let echo = start_echo();
    let server = start_server();
    let client = start_client(server);

    let mut s = socks5_connect(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());
    s.write_all(b"ping").unwrap();
    // Half-close the client side; the EOF frame must reach the echo target,
    // which echoes back "ping" and its own FIN.
    s.shutdown(Shutdown::Write).unwrap();
    let mut got = Vec::new();
    s.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"ping");
}

/// Dedicated dials pipeline the first OPEN into the client handshake
/// flight: the server processes the OPEN (reaching the target) before
/// its own handshake reply is released toward the client.
#[test]
fn dedicated_dial_pipelines_open_into_handshake() {
    let (echo, accepted) = start_signaled_echo();
    let server = start_server();
    let timed_out = Arc::new(AtomicBool::new(false));
    let relay = start_gated_relay(server, accepted, Arc::clone(&timed_out));
    // Dedicated mode: one tunnel per CONNECT, target known at dial time.
    let client = start_client_full(relay, 5, 0, 0, 64);

    let mut s = socks5_connect(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());
    assert!(
        !timed_out.load(Ordering::Acquire),
        "the OPEN must arrive before the handshake reply is forwarded"
    );
    echo_roundtrip(&mut s, b"pipelined open");
}

/// Pipelined dials still verify the server's flag canary before the
/// stream is accepted: an obfuscation mismatch fails the dedicated dial.
#[test]
fn pipelined_dial_rejects_flags_mismatch() {
    let echo = start_echo();
    let server = start_server();
    let client = spawn_client(ServerSection {
        address: server.to_string(),
        endpoints: Vec::new(),
        connect_timeout: 2,
        connect_retries: 1,
        mux: MuxSection {
            enabled: true,
            pool_size: 0,
            max_streams: 64,
        },
        obfuscation: ObfuscationConfig {
            shuffle_data: !ObfuscationConfig::default().shuffle_data,
            ..ObfuscationConfig::default()
        },
    });
    let rep = socks5_connect_rep(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());
    assert_eq!(rep, 0x01, "flags mismatch must fail the dial");
}

/// Regression: when every pool tunnel sits at `max_streams` (saturated
/// pool), a new CONNECT must get service via a dedicated overflow tunnel
/// — quickly — instead of waiting out the whole connect_timeout and then
/// failing, which is what an overflow-less pool did.
#[test]
fn saturated_pool_serves_connects_via_overflow_tunnel() {
    let echo = start_echo();
    let (server, handshakes) = start_mini_server(MiniServer {
        rst_first: false,
        drop_on_first_data: false,
    });
    // One pool tunnel carrying at most one stream.
    let client = start_client_full(server, 3, 0, 1, 1);

    // Warm up, then occupy the pool tunnel's only stream slot with an
    // idle-but-open connection.
    wait_until("pool warmup", || handshakes.load(Ordering::Relaxed) >= 1);
    let mut first = socks5_connect(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());

    let t0 = Instant::now();
    let mut second = socks5_connect(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());
    let elapsed = t0.elapsed();
    echo_roundtrip(&mut second, b"overflow stream");
    assert_eq!(
        handshakes.load(Ordering::Relaxed),
        2,
        "the saturated pool must dial exactly one overflow tunnel"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "overflow must serve the connect fast, not stall a full timeout ({elapsed:?})"
    );

    // The pool tunnel and its original stream are unaffected.
    echo_roundtrip(&mut first, b"pool stream still alive");
}

#[test]
fn pool_tunnels_are_shared_across_socks_connections() {
    let echo = start_echo();
    let (server, handshakes) = start_mini_server(MiniServer {
        rst_first: false,
        drop_on_first_data: false,
    });
    let client = start_client_with(server, 0, 2);

    // The pool warms up to its configured size without any traffic.
    wait_until("pool warmup", || handshakes.load(Ordering::Relaxed) >= 2);

    // Eight concurrent proxied connections must all work while the tunnel
    // count stays at the pool size: streams share tunnels.
    let mut threads = Vec::new();
    for i in 0..8u8 {
        threads.push(thread::spawn(move || {
            let mut s =
                socks5_connect(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());
            echo_roundtrip(&mut s, &[i; 1024]);
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
    // No tunnel may have been dialed for the burst.
    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        handshakes.load(Ordering::Relaxed),
        2,
        "streams must share pool tunnels; no per-CONNECT dials"
    );
}

#[test]
fn tunnel_death_fails_streams_and_pool_recovers() {
    let echo = start_echo();
    let (server, handshakes) = start_mini_server(MiniServer {
        rst_first: false,
        drop_on_first_data: true,
    });
    let client = start_client_with(server, 0, 1);

    // First connection: opens fine, then the tunnel dies on the first DATA
    // frame — the in-flight stream must fail instead of hanging.
    let mut s = socks5_connect(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());
    s.write_all(b"trigger the drop").unwrap();
    let mut buf = [0u8; 16];
    let result = s.read(&mut buf);
    assert!(
        matches!(result, Ok(0) | Err(_)),
        "dead tunnel must surface as a closed socks connection, got {result:?}"
    );
    drop(s);

    // The maintainer dials a replacement; new connections work again.
    wait_until("pool recovery", || handshakes.load(Ordering::Relaxed) >= 2);
    let rep = socks5_connect_rep(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());
    assert_eq!(rep, 0x00, "recovered pool must accept new streams");
}

/// Regression: dead-peer detection must not wait for the ~105 s kernel
/// keepalive. With the path blackholed (relay stops forwarding without
/// closing), the mux idle timeout must fail the in-flight stream in
/// single-digit seconds and the pool must recover on a fresh dial.
#[test]
fn blackholed_tunnel_fails_streams_and_pool_recovers() {
    let echo = start_echo();
    let server = start_server();
    let (relay, frozen, conns) = start_blackhole_relay(server);
    let client = start_client_with(relay, 0, 1);

    let mut s = socks5_connect(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());
    echo_roundtrip(&mut s, b"before the blackhole");
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();

    frozen.store(true, Ordering::Relaxed);
    let started = Instant::now();
    let mut buf = [0u8; 16];
    let result = s.read(&mut buf);
    let elapsed = started.elapsed();
    assert!(
        matches!(result, Ok(0) | Err(_)),
        "blackholed tunnel must surface as a closed socks connection, got {result:?}"
    );
    assert!(
        elapsed >= IDLE_TIMEOUT.saturating_sub(Duration::from_secs(1)),
        "tunnel torn down before the idle timeout ({elapsed:?})"
    );
    assert!(
        elapsed < IDLE_TIMEOUT + Duration::from_secs(3),
        "heartbeat must tear the tunnel down within the idle timeout ({elapsed:?})"
    );
    drop(s);

    // The maintainer dials a replacement; connection #1 is forwarded
    // normally, so new connections work again.
    wait_until("pool recovery", || conns.load(Ordering::Relaxed) >= 2);
    let mut s = socks5_connect(client, &Host::Ip("127.0.0.1".parse().unwrap()), echo.port());
    echo_roundtrip(&mut s, b"after the blackhole");
}

/// Regression: a compliant peer must be throttled by the per-stream credit
/// window when its local reader stalls, keeping the stalled stream alive
/// instead of tripping the 1 MiB mailbox abort, and never delaying a
/// sibling stream on the same tunnel.
#[test]
fn stalled_stream_is_throttled_by_credit_and_sibling_runs() {
    let (firehose, aborted, sent) = start_firehose();
    let echo = start_echo();
    let server = start_server();
    let client = start_client_with(server, 0, 1);
    let target = Host::Ip("127.0.0.1".parse().unwrap());

    let stalled = socks5_connect(client, &target, firehose.port());
    // Data flows past one initial window while the local reader stays
    // silent: credit updates keep the target throttled below the abort
    // budget.
    wait_until("firehose pushed a window of data", || {
        sent.load(Ordering::Relaxed) >= INITIAL_WINDOW as usize
    });
    assert!(
        !aborted.load(Ordering::Relaxed),
        "compliant slow reader must be throttled by credit, not aborted"
    );

    let t0 = Instant::now();
    let mut sibling = socks5_connect(client, &target, echo.port());
    echo_roundtrip(&mut sibling, b"sibling rides the same tunnel");
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "sibling stream delayed by the stalled stream ({:?})",
        t0.elapsed()
    );
    assert!(
        !aborted.load(Ordering::Relaxed),
        "sibling traffic must not abort the throttled stream"
    );

    // Dropping the local app closes the stream; the target connection is
    // torn down on the next write.
    drop(stalled);
    wait_until("stalled target teardown", || {
        aborted.load(Ordering::Relaxed)
    });
}

/// Hostile mux server: answers every OPEN with REPLY OK, then blasts
/// 16 KiB DATA frames on the stream ignoring all WINDOW credit. Returns
/// the address plus counters for DATA bytes sent and CLOSE frames seen.
fn start_hostile_blaster() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let sent = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicUsize::new(0));
    let sent_flag = Arc::clone(&sent);
    let closed_flag = Arc::clone(&closed);
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let sent = Arc::clone(&sent_flag);
            let closed = Arc::clone(&closed_flag);
            thread::spawn(move || {
                let mut t = Transmission::new(conn, ObfuscationKey::default());
                if t.handshake_server(9, true).is_err() {
                    return;
                }
                let (session, io) = t.into_session();
                let (stx, mut srx) = session.split();
                let writer = Arc::new(SyncWriter(Mutex::new((
                    stx,
                    io.try_clone().expect("clone hostile stream"),
                ))));
                let mut io = io;
                let stop = Arc::new(AtomicBool::new(false));
                let mut buf = Vec::new();
                while let Some(msg) = next_frame(&mut srx, &mut io, &mut buf) {
                    let Ok((kind, sid, _)) = parse_frame(&msg) else {
                        return;
                    };
                    match kind {
                        FrameKind::Open => {
                            if writer.send(FrameKind::Reply, sid, &[STATUS_OK]).is_err() {
                                return;
                            }
                            let writer = Arc::clone(&writer);
                            let sent = Arc::clone(&sent);
                            let stop = Arc::clone(&stop);
                            thread::spawn(move || {
                                // Cap the blast so a regression that fails to
                                // abort cannot spin forever.
                                const MAX_BLAST: usize = 32 * 1024 * 1024;
                                let chunk = vec![0x5a_u8; 16 * 1024];
                                let mut total = 0usize;
                                while !stop.load(Ordering::Relaxed) && total < MAX_BLAST {
                                    if writer.send(FrameKind::Data, sid, &chunk).is_err() {
                                        return;
                                    }
                                    total += chunk.len();
                                    sent.fetch_add(chunk.len(), Ordering::Relaxed);
                                }
                            });
                        },
                        // WINDOW is deliberately ignored: the hostile peer
                        // never honours receive credit.
                        FrameKind::Window
                        | FrameKind::Data
                        | FrameKind::Eof
                        | FrameKind::Reply
                        | FrameKind::Pong
                        | FrameKind::OpenDatagram
                        | FrameKind::DataDatagram => {},
                        FrameKind::Close => {
                            closed.fetch_add(1, Ordering::Relaxed);
                            stop.store(true, Ordering::Relaxed);
                        },
                        FrameKind::Ping => {
                            let _ = writer.send(FrameKind::Pong, sid, &[]);
                        },
                    }
                }
            });
        }
    });
    (addr, sent, closed)
}

/// A peer that ignores WINDOW credit must be stopped by the 1 MiB inbound
/// mailbox abort: the demux closes that stream only (peer sees CLOSE and
/// the local socks connection ends).
#[test]
fn hostile_peer_ignoring_window_is_aborted() {
    let (server, sent, closed) = start_hostile_blaster();
    let client = start_client_full(server, 5, 0, 1, 64);
    let target = Host::Ip("127.0.0.1".parse().unwrap());

    // The local app never reads, so once the kernel buffers fill the peer
    // ignores our WINDOW credit and only the mailbox abort protects us.
    let (mut s, rep) = socks5_connect_raw(client, &target, 80);
    assert_eq!(rep, 0x00, "hostile server accepted OPEN");

    wait_until("mailbox abort sends CLOSE", || {
        closed.load(Ordering::Relaxed) >= 1
    });
    assert!(
        sent.load(Ordering::Relaxed) > 4 * INITIAL_WINDOW as usize,
        "peer must have blasted past the abort budget, sent {}",
        sent.load(Ordering::Relaxed)
    );

    // The aborted stream is closed on the socks side as well: drain the
    // kernel-buffered prefix and observe EOF/error (never a timeout).
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => {},
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                panic!("aborted socks stream stayed open");
            },
            Err(_) => break,
        }
    }
}

/// One pool tunnel (`pool_size = 1`) shared by a bulk echo stream and
/// repeated small interactive requests: the fair scheduler must keep
/// interactive latency bounded while the bulk transfer completes.
#[test]
fn interactive_stays_responsive_while_bulk_stream_runs() {
    let echo = start_echo();
    let server = start_server();
    let client = start_client_full(server, 5, 0, 1, 64);
    let target = Host::Ip("127.0.0.1".parse().unwrap());

    let bulk_len = 2 * 1024 * 1024;
    let bulk_target = target.clone();
    let bulk = thread::spawn(move || {
        let mut s = socks5_connect(client, &bulk_target, echo.port());
        let payload: Vec<u8> = (0..bulk_len)
            .map(|i| u8::try_from(i & 0xff).unwrap())
            .collect();
        s.write_all(&payload).unwrap();
        let mut got = vec![0u8; bulk_len];
        s.read_exact(&mut got).unwrap();
        assert_eq!(got, payload);
    });
    // Let the bulk stream build a backlog on the shared tunnel.
    thread::sleep(Duration::from_millis(100));

    let mut interactive = socks5_connect(client, &target, echo.port());
    let mut worst = Duration::ZERO;
    for i in 0..40u8 {
        let t0 = Instant::now();
        echo_roundtrip(&mut interactive, &[i; 64]);
        worst = worst.max(t0.elapsed());
    }
    assert!(
        worst < Duration::from_secs(1),
        "interactive latency under bulk load: {worst:?}"
    );
    bulk.join().unwrap();
}

// ---------------------------------------------------------------------------
// UDP echo targets and SOCKS5 UDP ASSOCIATE helpers
// ---------------------------------------------------------------------------

/// Echoes every datagram back to its sender until the process exits.
fn spawn_udp_echo(sock: UdpSocket) {
    thread::spawn(move || {
        let mut buf = vec![0u8; 65_536];
        loop {
            let Ok((n, src)) = sock.recv_from(&mut buf) else {
                return;
            };
            if sock.send_to(&buf[..n], src).is_err() {
                return;
            }
        }
    });
}

fn start_udp_echo() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    spawn_udp_echo(sock);
    addr
}

fn start_udp_echo_v6() -> SocketAddr {
    let sock = UdpSocket::bind("[::1]:0").unwrap();
    let addr = sock.local_addr().unwrap();
    spawn_udp_echo(sock);
    addr
}

/// Echo bound on both loopback families at one port, so a domain target
/// resolves to either family regardless of the system resolver order.
fn start_udp_echo_dual_loopback() -> SocketAddr {
    let v6 = UdpSocket::bind("[::1]:0").unwrap();
    let port = v6.local_addr().unwrap().port();
    let v4 = UdpSocket::bind(("127.0.0.1", port)).unwrap();
    spawn_udp_echo(v6);
    spawn_udp_echo(v4);
    SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port)
}

/// Builds a SOCKS5 UDP request datagram `[RSV][FRAG][ATYP][DST.ADDR][DST.PORT][DATA]`.
fn udp_request(dest: &ProxyAddr, frag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, frag];
    dest.encode_into(&mut out);
    out.extend_from_slice(payload);
    out
}

fn read_socks5_stream_addr<R: Read>(r: &mut R, atyp: u8) -> SocketAddr {
    let ip = match atyp {
        0x01 => {
            let mut octets = [0u8; 4];
            r.read_exact(&mut octets).unwrap();
            IpAddr::from(octets)
        },
        0x04 => {
            let mut octets = [0u8; 16];
            r.read_exact(&mut octets).unwrap();
            IpAddr::from(octets)
        },
        other => panic!("unexpected reply ATYP {other:#04x}"),
    };
    let mut port = [0u8; 2];
    r.read_exact(&mut port).unwrap();
    SocketAddr::new(ip, u16::from_be_bytes(port))
}

/// Performs SOCKS5 no-auth + UDP ASSOCIATE, returning the control
/// connection and the relay's BND address.
fn socks5_udp_associate(client: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut s = timed(TcpStream::connect(client).unwrap());
    s.write_all(&[0x05, 1, 0x00]).unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).unwrap();
    assert_eq!(method, [0x05, 0x00]);
    // UDP ASSOCIATE with an unspecified expected client source.
    s.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut head = [0u8; 4];
    s.read_exact(&mut head).unwrap();
    assert_eq!(head[0], 0x05, "bad reply version");
    assert_eq!(head[1], 0x00, "udp associate refused: rep={:#04x}", head[1]);
    assert_eq!(head[2], 0x00);
    let bound = read_socks5_stream_addr(&mut s, head[3]);
    assert_ne!(bound.port(), 0, "relay must report its ephemeral port");
    (s, bound)
}

fn udp_test_socket() -> UdpSocket {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sock
}

/// Sends one SOCKS5 UDP request datagram to the relay.
fn udp_send(sock: &UdpSocket, relay: SocketAddr, packet: &[u8]) {
    sock.send_to(packet, relay).unwrap();
}

/// Receives one SOCKS5 UDP reply, returning its decoded source address and
/// payload plus the raw packet.
fn recv_udp_reply(sock: &UdpSocket) -> (SocketAddr, Vec<u8>, Vec<u8>) {
    let mut buf = vec![0u8; 65_536];
    let (n, _) = sock.recv_from(&mut buf).unwrap();
    let packet = buf[..n].to_vec();
    assert!(packet.len() >= 4, "short udp reply");
    assert_eq!(&packet[..3], &[0, 0, 0], "reply RSV/FRAG must be zero");
    let (addr, payload) = ProxyAddr::decode_prefix(&packet[3..]).unwrap();
    let Host::Ip(ip) = addr.host else {
        panic!("reply source must be an IP address, got {:?}", addr.host);
    };
    (SocketAddr::new(ip, addr.port), payload.to_vec(), packet)
}

/// Sends one UDP request and receives its reply.
fn udp_echo(
    sock: &UdpSocket,
    relay: SocketAddr,
    dest: &ProxyAddr,
    payload: &[u8],
) -> (SocketAddr, Vec<u8>) {
    udp_send(sock, relay, &udp_request(dest, 0, payload));
    let (source, got, _) = recv_udp_reply(sock);
    assert_eq!(got, payload);
    (source, got)
}

/// Asserts that no datagram arrives within the socket's read timeout.
fn assert_no_udp_reply(sock: &UdpSocket) {
    let mut buf = [0u8; 2048];
    match sock.recv_from(&mut buf) {
        Ok(_) => panic!("unexpected udp reply"),
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::ConnectionRefused
            ) => {},
        Err(e) => panic!("unexpected udp recv error: {e}"),
    }
}

// ---------------------------------------------------------------------------
// SOCKS5 UDP ASSOCIATE tests
// ---------------------------------------------------------------------------

#[test]
fn socks5_udp_associate_echo_ipv4_ipv6_and_domain() {
    let echo4 = start_udp_echo();
    let echo6 = start_udp_echo_v6();
    let echo_dual = start_udp_echo_dual_loopback();
    let server = start_server();
    let client = start_client(server);

    let (_control, relay) = socks5_udp_associate(client);
    assert_eq!(relay.ip(), IpAddr::from([127, 0, 0, 1]));
    let sock = udp_test_socket();

    // IPv4 destination: reply source is the IPv4 target and the reply
    // header encodes ATYP_IPV4.
    let dest4 = ProxyAddr {
        host: Host::Ip(echo4.ip()),
        port: echo4.port(),
    };
    udp_send(
        &sock,
        relay,
        &udp_request(&dest4, 0, b"ping ipv4 over udp associate"),
    );
    let (source, payload, raw) = recv_udp_reply(&sock);
    assert_eq!(payload, b"ping ipv4 over udp associate");
    assert_eq!(source, echo4);
    assert_eq!(raw[3], 0x01, "IPv4 header encoding");

    // IPv6 destination over the same association and IPv4 relay socket.
    let dest6 = ProxyAddr {
        host: Host::Ip(echo6.ip()),
        port: echo6.port(),
    };
    udp_send(&sock, relay, &udp_request(&dest6, 0, b"ping ipv6 over udp"));
    let (source, payload, raw) = recv_udp_reply(&sock);
    assert_eq!(payload, b"ping ipv6 over udp");
    assert_eq!(source, echo6);
    assert_eq!(raw[3], 0x04, "IPv6 header encoding");

    // Domain destination resolves through the client's cached DNS.
    let dest_domain = ProxyAddr {
        host: Host::Domain(String::from("localhost")),
        port: echo_dual.port(),
    };
    let (source, _) = udp_echo(&sock, relay, &dest_domain, b"ping by domain name");
    assert_eq!(source.port(), echo_dual.port());
    assert!(source.ip().is_loopback(), "unexpected source {source}");

    // A second flow to another destination still works on the same
    // association (per-destination flow mapping).
    let (source4, _) = udp_echo(&sock, relay, &dest4, b"second destination flow");
    assert_eq!(source4, echo4);
}

#[test]
fn socks5_udp_works_on_dedicated_tunnel() {
    let echo4 = start_udp_echo();
    let echo_dual = start_udp_echo_dual_loopback();
    let server = start_server();
    // pool_size = 0: every destination flow dials a dedicated tunnel and
    // pipelines OPEN_DATAGRAM into the handshake.
    let client = start_client_full(server, 5, 0, 0, 64);
    let (_control, relay) = socks5_udp_associate(client);
    let sock = udp_test_socket();
    let dest4 = ProxyAddr {
        host: Host::Ip(echo4.ip()),
        port: echo4.port(),
    };
    let (source, _) = udp_echo(&sock, relay, &dest4, b"dedicated datagram tunnel");
    assert_eq!(source, echo4);
    let dest_domain = ProxyAddr {
        host: Host::Domain(String::from("localhost")),
        port: echo_dual.port(),
    };
    let (source, _) = udp_echo(&sock, relay, &dest_domain, b"dedicated domain flow");
    assert_eq!(source.port(), echo_dual.port());
}

#[test]
fn socks5_udp_drops_frag_and_oversized_without_closing_association() {
    let echo = start_udp_echo();
    let server = start_server();
    let client = start_client(server);
    let (_control, relay) = socks5_udp_associate(client);
    let sock = udp_test_socket();
    sock.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let dest = ProxyAddr {
        host: Host::Ip(echo.ip()),
        port: echo.port(),
    };
    udp_echo(&sock, relay, &dest, b"baseline");

    // Non-zero FRAG is dropped (fragmentation is unsupported).
    let mut frag = udp_request(&dest, 0, b"fragmented");
    frag[2] = 1;
    udp_send(&sock, relay, &frag);
    assert_no_udp_reply(&sock);

    // Payloads above one datagram frame are dropped, never fragmented.
    let oversized = vec![0x5a_u8; MAX_DATAGRAM_PAYLOAD + 1];
    udp_send(&sock, relay, &udp_request(&dest, 0, &oversized));
    assert_no_udp_reply(&sock);

    // Malformed/truncated headers are dropped as well.
    udp_send(&sock, relay, &[0, 0, 0, 0x01, 127]);
    assert_no_udp_reply(&sock);

    // The association is still healthy after all dropped datagrams.
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (source, _) = udp_echo(&sock, relay, &dest, b"still alive");
    assert_eq!(source, echo);
}

#[test]
fn socks5_udp_association_ends_with_control_connection() {
    let echo = start_udp_echo();
    let server = start_server();
    let client = start_client(server);
    let (control, relay) = socks5_udp_associate(client);
    let sock = udp_test_socket();
    let dest = ProxyAddr {
        host: Host::Ip(echo.ip()),
        port: echo.port(),
    };
    udp_echo(&sock, relay, &dest, b"before control close");

    drop(control);
    sock.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let packet = udp_request(&dest, 0, b"after control close");
    let mut closed = false;
    while Instant::now() < deadline {
        if sock.send_to(&packet, relay).is_err() {
            closed = true;
            break;
        }
        let mut buf = [0u8; 2048];
        match sock.recv_from(&mut buf) {
            Ok(_) => thread::sleep(Duration::from_millis(20)),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::ConnectionRefused
                ) =>
            {
                closed = true;
                break;
            },
            Err(e) => panic!("unexpected udp recv error: {e}"),
        }
    }
    assert!(
        closed,
        "udp relay kept answering after the TCP control connection closed"
    );
}

#[test]
fn socks5_udp_burst_keeps_sibling_tcp_and_association_healthy() {
    let udp_echo_target = start_udp_echo();
    let tcp_echo = start_echo();
    let server = start_server();
    let client = start_client_full(server, 5, 0, 1, 64);

    let (_control, relay) = socks5_udp_associate(client);
    let sock = udp_test_socket();
    let dest = ProxyAddr {
        host: Host::Ip(udp_echo_target.ip()),
        port: udp_echo_target.port(),
    };
    udp_echo(&sock, relay, &dest, b"warm up");

    // Sibling TCP stream on the same pool tunnel.
    let mut sibling = socks5_connect(client, &Host::Ip(tcp_echo.ip()), tcp_echo.port());

    // Burst more datagrams than the bounded flow queues hold, without
    // reading replies, while the sibling TCP stream keeps round-tripping.
    // The drop-on-full policy is pinned deterministically by the common
    // TunnelQueue and datagram mailbox tests; this exercises the real
    // client/server pumps end to end.
    let burst_sock = sock.try_clone().unwrap();
    let burst_packet = udp_request(&dest, 0, &vec![0x33u8; 512]);
    let burst = thread::spawn(move || {
        for _ in 0..256 {
            if burst_sock.send_to(&burst_packet, relay).is_err() {
                return;
            }
        }
    });
    for i in 0..5u8 {
        let started = Instant::now();
        echo_roundtrip(&mut sibling, &[i; 64]);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "sibling TCP delayed during UDP burst ({:?})",
            started.elapsed()
        );
    }
    burst.join().unwrap();

    // The association survives; drain queued burst replies until a fresh
    // tagged datagram comes back.
    let tag = b"post-burst datagram";
    udp_send(&sock, relay, &udp_request(&dest, 0, tag));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut echoed = false;
    while Instant::now() < deadline {
        let (_, payload, _) = recv_udp_reply(&sock);
        if payload == tag {
            echoed = true;
            break;
        }
    }
    assert!(echoed, "association stopped echoing after the burst");
    echo_roundtrip(&mut sibling, b"sibling tcp still healthy");
}
