//! Loss/RTT scenario benchmark for the full tunnel: socks5 inbound ->
//! client -> lossy relay -> server -> loopback echo target.
//!
//! The relay is a userspace TCP middlebox in front of the test server: every
//! direction applies a fixed one-way delay (`RTT = 2 * one-way`) and
//! deterministic, seedable loss (splitmix64 over the stream offset, one
//! independent MSS-segment roll per chunk).
//! Because the endpoint transport is TCP, a dropped byte cannot be dropped
//! from the stream without corrupting it; the relay models a lost segment
//! the way TCP observes it: the lost segment and every in-order byte behind
//! it wait one retransmit timeout (`RTO`), and the sender window follows a
//! Reno-style slow start / congestion avoidance with halving on loss. This
//! keeps stream integrity intact while exposing the throughput and
//! head-of-line cost of loss and RTT without root or `tc netem`.
//!
//! Reported per scenario (loss x RTT):
//!
//! * single-stream and multi-stream steady-state throughput (MiB/s);
//! * p95 setup and interactive request/response latency for a bulk stream plus N small streams on
//!   one pool tunnel (`shared`, diagnostic: the current shared-tunnel writer queue is a FIFO, so
//!   bulk traffic scales interactive latency under loss until per-stream flow control lands);
//! * the same mix over separate tunnels of the default pool (`lanes`), which is the robust case
//!   asserted by this benchmark.
//!
//! Run the full matrix in release mode and write the report to a file:
//!
//! ```text
//! NEXTPPP_LOSSY_OUT=/tmp/nextppp-lossy-bench.txt \
//!   cargo test -p nextppp-client --release --test lossy_bench -- --ignored --nocapture
//! ```
//!
//! `NEXTPPP_LOSSY_PROFILE=fast` selects a short validation matrix. The
//! default (`full`) matrix is fixed so runs stay comparable. The report
//! defaults to `<temp>/nextppp-lossy-bench.txt`; set `NEXTPPP_LOSSY_OUT` to
//! override the path.

use std::{
    collections::HashMap,
    fmt::Write as _,
    io::{self, ErrorKind, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, Receiver, TryRecvError},
    },
    thread,
    time::{Duration, Instant},
};

use nextppp_client::ClientRuntime;
use nextppp_common::config::{
    ClientConfig, MuxSection, ObfuscationConfig, ServerConfig, ServerSection, SocketConfig,
};
use nextppp_server::ServerRuntime;

/// Ethernet/IPv4/TCP segment size used for loss buckets and `cwnd` units.
const MSS: usize = 1448;

/// Relay read chunk (also caps the bytes injected per loss decision).
const READ_CHUNK: usize = 16 * 1024;

/// Relay outbound write batch cap.
const WRITE_BATCH: usize = 64 * 1024;

/// Reader -> writer segment queue bound (the byte window is the real cap).
const SEGMENT_QUEUE: usize = 4096;

/// Initial congestion window: RFC 6928 IW10.
const INIT_CWND: usize = 10 * MSS;

/// Minimum congestion window after a loss.
const MIN_CWND: usize = 2 * MSS;

/// Congestion window ceiling; bounds relay memory and keeps the 0% loss
/// scenario from being an artificial memory benchmark.
const MAX_CWND: usize = 8 * 1024 * 1024;

/// Retransmit timeout after a lost segment (Linux `TCP_RTO_MIN`).
const RTO: Duration = Duration::from_millis(200);

/// Fixed loss-model seed so every run sees the same loss pattern.
const SEED: u64 = 0x5eed_0bad_cafe_0001;

/// 2^53: exact integer range of an `f64` mantissa for bucket sampling.
const BUCKET_SCALE: f64 = 9_007_199_254_740_992.0;

/// Echo buffer: large enough that the loopback echo is never the bottleneck.
const ECHO_BUF: usize = 64 * 1024;

/// Bulk sender chunk.
const BULK_CHUNK: usize = 16 * 1024;

/// Default-pool size used by both throughput and lane-mix phases.
const MULTI_STREAMS: usize = 4;

/// Small request/response streams in the mix phases.
const INTERACTIVE_STREAMS: usize = 3;

/// Small payload echoed by an interactive stream.
const INTERACTIVE_PAYLOAD: usize = 64;

/// Setup timeout for bulk streams (loss stalls can add several RTOs).
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on the lanes interactive p95 inflation relative to baseline
/// at 0% loss, where scheduling noise is the only extra latency.
const HOL_RATIO_ZERO_LOSS: f64 = 1.5;

/// Upper bound at non-zero loss; larger because independent per-direction
/// loss stalls can add one RTO to either side.
const HOL_RATIO_LOSSY: f64 = 2.0;

/// Number of pool connections the two benchmark clients keep alive: the
/// throughput/lanes client keeps `MULTI_STREAMS`, the shared client one.
const POOL_CONNECTIONS: usize = MULTI_STREAMS + 1;

/// How long the harness waits for client pools to redial after a reset.
const POOL_WAIT: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// Loss/RTT relay
// ---------------------------------------------------------------------------

/// Scenario link parameters.
#[derive(Clone, Copy)]
struct LinkParams {
    /// Round-trip time; each direction delays by `rtt / 2`.
    rtt: Duration,
    /// Per-MSS-segment loss probability in `[0, 1]`.
    loss: f64,
    /// Loss-pattern seed.
    seed: u64,
}

impl LinkParams {
    fn one_way(self) -> Duration {
        self.rtt / 2
    }
}

/// Deterministic uniform value in `[0, 1)` for a stream position.
// The 53-bit mantissa is exact in f64; the cast is intentional.
#[allow(clippy::cast_precision_loss)]
fn sample_value(seed: u64, position: u64) -> f64 {
    let mut z = seed ^ position.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    ((z >> 11) as f64) / BUCKET_SCALE
}

/// Loss probability of a chunk of `len` bytes, modeled as independent
/// per-MSS-segment loss inside the chunk.
fn chunk_loss_probability(len: usize, loss: f64) -> f64 {
    let segments = i32::try_from(len.div_ceil(MSS)).unwrap_or(i32::MAX);
    1.0 - (1.0 - loss).powi(segments)
}

/// Whether a chunk of `len` bytes starting at stream byte `offset` is lost.
/// Each chunk rolls against its position rather than a shared MSS bucket so
/// consecutive small frames do not inherit one lost segment's stall.
fn chunk_lost(seed: u64, offset: u64, len: usize, loss: f64) -> bool {
    if loss <= 0.0 || len == 0 {
        return false;
    }
    if loss >= 1.0 {
        return true;
    }
    let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
    let position = offset ^ len_u64.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    sample_value(seed, position) < chunk_loss_probability(len, loss)
}

/// Per-direction congestion state shared between the reader and writer.
struct DirState {
    in_flight: usize,
    cwnd: usize,
    acked: usize,
    slow_start: bool,
    alive: bool,
}

/// One relayed chunk scheduled for in-order delivery at `due`.
struct Segment {
    data: Vec<u8>,
    due: Instant,
}

/// Live connection registration, used by `reset` to drop every tunnel at
/// once and by `wait_ready` to observe pool handshakes completing.
struct ConnEntry {
    sock: TcpStream,
    c2s: Arc<AtomicUsize>,
    s2c: Arc<AtomicUsize>,
}

struct RelayState {
    conns: HashMap<u64, ConnEntry>,
}

/// Userspace delay/loss relay fronting one server endpoint.
struct Relay {
    addr: SocketAddr,
    params: Arc<Mutex<LinkParams>>,
    state: Arc<Mutex<RelayState>>,
}

impl Relay {
    fn start(target: SocketAddr, params: LinkParams) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let params = Arc::new(Mutex::new(params));
        let state = Arc::new(Mutex::new(RelayState {
            conns: HashMap::new(),
        }));
        let next_id = Arc::new(AtomicU64::new(0));
        let accept_params = Arc::clone(&params);
        let accept_state = Arc::clone(&state);
        let accept_ids = Arc::clone(&next_id);
        thread::Builder::new()
            .name("lossy-relay".to_owned())
            .spawn(move || {
                for conn in listener.incoming().flatten() {
                    let id = accept_ids.fetch_add(1, Ordering::Relaxed);
                    let Ok(sock) = conn.try_clone() else {
                        continue;
                    };
                    let c2s = Arc::new(AtomicUsize::new(0));
                    let s2c = Arc::new(AtomicUsize::new(0));
                    accept_state.lock().unwrap().conns.insert(id, ConnEntry {
                        sock,
                        c2s: Arc::clone(&c2s),
                        s2c: Arc::clone(&s2c),
                    });
                    let params = *accept_params.lock().unwrap();
                    let state = Arc::clone(&accept_state);
                    thread::Builder::new()
                        .name("lossy-relay-conn".to_owned())
                        .spawn(move || {
                            handle_connection(conn, target, params, id, &c2s, &s2c);
                            state.lock().unwrap().conns.remove(&id);
                        })
                        .unwrap();
                }
            })
            .unwrap();
        Self {
            addr,
            params,
            state,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn set_params(&self, params: LinkParams) {
        *self.params.lock().unwrap() = params;
    }

    /// Kills every live relayed connection so the next scenario/phase starts
    /// with fresh congestion state and no queued backlog. Client pools redial
    /// automatically; `wait_ready` waits for them.
    fn reset(&self) {
        let old: Vec<TcpStream> = {
            let mut st = self.state.lock().unwrap();
            st.conns.drain().map(|(_, e)| e.sock).collect()
        };
        for sock in old {
            let _ = sock.shutdown(Shutdown::Both);
        }
    }

    /// Waits until `expected` pool connections have delivered data in both
    /// directions (handshake complete) and then stayed idle for a full loss
    /// recovery window, so no handshake flight is still queued. Clients
    /// register a tunnel only after the handshake completes, so this also
    /// guarantees the pool is fully populated.
    fn wait_ready(&self, expected: usize, timeout: Duration) {
        let one_way = self.params.lock().unwrap().one_way();
        let quiet = RTO + one_way * 2 + Duration::from_millis(100);
        let deadline = Instant::now() + timeout;
        let mut last: Option<Vec<(u64, usize, usize)>> = None;
        let mut quiet_since = Instant::now();
        loop {
            let now = Instant::now();
            let (len, ready, snapshot) = {
                let st = self.state.lock().unwrap();
                let ready = st
                    .conns
                    .values()
                    .filter(|e| {
                        e.c2s.load(Ordering::Relaxed) > 0 && e.s2c.load(Ordering::Relaxed) > 0
                    })
                    .count();
                let mut snapshot: Vec<(u64, usize, usize)> = st
                    .conns
                    .iter()
                    .map(|(id, e)| {
                        (
                            *id,
                            e.c2s.load(Ordering::Relaxed),
                            e.s2c.load(Ordering::Relaxed),
                        )
                    })
                    .collect();
                snapshot.sort_unstable_by_key(|entry| entry.0);
                (st.conns.len(), ready, snapshot)
            };
            if len >= expected && ready >= expected {
                if last.as_ref() == Some(&snapshot) {
                    if now.duration_since(quiet_since) >= quiet {
                        return;
                    }
                } else {
                    quiet_since = now;
                    last = Some(snapshot);
                }
            } else {
                quiet_since = now;
                last = Some(snapshot);
            }
            assert!(
                Instant::now() < deadline,
                "relay waited {timeout:?} for {expected} ready pool connections, have {len} live \
                 / {ready} active"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}

fn handle_connection(
    conn: TcpStream,
    target: SocketAddr,
    params: LinkParams,
    conn_id: u64,
    c2s: &Arc<AtomicUsize>,
    s2c: &Arc<AtomicUsize>,
) {
    let Ok(up) = TcpStream::connect(target) else {
        return;
    };
    let _ = conn.set_nodelay(true);
    let _ = up.set_nodelay(true);
    let Ok(conn_dn) = conn.try_clone() else {
        return;
    };
    let Ok(up_dn) = up.try_clone() else {
        return;
    };
    let seed = params.seed ^ conn_id.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let up_counter = Arc::clone(c2s);
    let dn_counter = Arc::clone(s2c);
    let up_thread = thread::Builder::new()
        .name("lossy-relay-c2s".to_owned())
        .spawn(move || relay_direction(conn, up, params, seed ^ 0xa5a5, up_counter))
        .unwrap();
    let dn_thread = thread::Builder::new()
        .name("lossy-relay-s2c".to_owned())
        .spawn(move || relay_direction(up_dn, conn_dn, params, seed ^ 0x5a5a, dn_counter))
        .unwrap();
    let _ = up_thread.join();
    let _ = dn_thread.join();
}

fn relay_direction(
    mut from: TcpStream,
    mut to: TcpStream,
    params: LinkParams,
    seed: u64,
    forwarded: Arc<AtomicUsize>,
) {
    let state = Arc::new((
        Mutex::new(DirState {
            in_flight: 0,
            cwnd: INIT_CWND,
            acked: 0,
            slow_start: true,
            alive: true,
        }),
        Condvar::new(),
    ));
    let (tx, rx) = mpsc::sync_channel::<Segment>(SEGMENT_QUEUE);
    let writer_state = Arc::clone(&state);
    let writer = thread::Builder::new()
        .name("lossy-relay-writer".to_owned())
        .spawn(move || write_segments(&mut to, &rx, &writer_state, &forwarded))
        .unwrap();

    let one_way = params.one_way();
    let mut buf = vec![0u8; READ_CHUNK];
    let mut offset = 0u64;
    let mut prev_due = Instant::now();
    loop {
        let max_len = {
            let (lock, cv) = &*state;
            let mut st = lock.lock().unwrap();
            loop {
                if !st.alive {
                    return finish_reader(tx, writer);
                }
                if st.in_flight < st.cwnd {
                    break (st.cwnd - st.in_flight).min(READ_CHUNK);
                }
                st = cv.wait(st).unwrap();
            }
        };
        let n = match from.read(&mut buf[..max_len]) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let now = Instant::now();
        let mut due = (now + one_way).max(prev_due);
        if chunk_lost(seed, offset, n, params.loss) {
            due = due.max(now + RTO + one_way);
            let (lock, cv) = &*state;
            let mut st = lock.lock().unwrap();
            st.cwnd = (st.cwnd / 2).max(MIN_CWND);
            st.slow_start = false;
            st.acked = 0;
            cv.notify_all();
        }
        prev_due = due;
        state.0.lock().unwrap().in_flight += n;
        offset += u64::try_from(n).expect("chunk length fits u64");
        if tx
            .send(Segment {
                data: buf[..n].to_vec(),
                due,
            })
            .is_err()
        {
            break;
        }
    }
    finish_reader(tx, writer);
}

fn finish_reader(tx: mpsc::SyncSender<Segment>, writer: thread::JoinHandle<()>) {
    drop(tx);
    let _ = writer.join();
}

fn write_segments(
    to: &mut TcpStream,
    rx: &Receiver<Segment>,
    state: &Arc<(Mutex<DirState>, Condvar)>,
    forwarded: &AtomicUsize,
) {
    let mut pending: Option<Segment> = None;
    let mut data = Vec::with_capacity(WRITE_BATCH);
    let mut lens: Vec<usize> = Vec::new();
    loop {
        let first = match pending.take() {
            Some(seg) => seg,
            None => match rx.recv() {
                Ok(seg) => seg,
                Err(_) => break,
            },
        };
        let now = Instant::now();
        if first.due > now {
            thread::sleep(first.due - now);
        }
        data.clear();
        lens.clear();
        data.extend_from_slice(&first.data);
        lens.push(first.data.len());
        while data.len() < WRITE_BATCH {
            match rx.try_recv() {
                Ok(seg) if seg.due <= Instant::now() => {
                    data.extend_from_slice(&seg.data);
                    lens.push(seg.data.len());
                },
                Ok(seg) => {
                    pending = Some(seg);
                    break;
                },
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        if to.write_all(&data).is_err() {
            let (lock, cv) = &**state;
            let mut st = lock.lock().unwrap();
            st.alive = false;
            cv.notify_all();
            return;
        }
        let total: usize = lens.iter().sum();
        forwarded.fetch_add(total, Ordering::Relaxed);
        let (lock, cv) = &**state;
        let mut st = lock.lock().unwrap();
        st.in_flight = st.in_flight.saturating_sub(total);
        st.acked += total;
        while st.acked >= st.cwnd && st.cwnd < MAX_CWND {
            let cur = st.cwnd;
            st.acked -= cur;
            st.cwnd = if st.slow_start {
                (cur * 2).min(MAX_CWND)
            } else {
                (cur + MSS).min(MAX_CWND)
            };
        }
        cv.notify_all();
    }
    let _ = to.shutdown(Shutdown::Write);
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// Loopback echo target that reflects bytes and propagates half-closes.
fn start_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::Builder::new()
        .name("lossy-bench-echo".to_owned())
        .spawn(move || {
            for conn in listener.incoming().flatten() {
                thread::spawn(move || {
                    let mut conn = conn;
                    let _ = conn.set_nodelay(true);
                    let mut buf = vec![0u8; ECHO_BUF];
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
        })
        .unwrap();
    addr
}

fn start_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = ServerConfig {
        listen: addr.to_string(),
        bond_enabled: false,
        password: None,
        connect_timeout: 10,
        handshake_timeout: 30,
        max_connections: None,
        max_handshakes: None,
        max_streams_per_conn: None,
        obfuscation: ObfuscationConfig::default(),
        socket: SocketConfig::default(),
    };
    let rt = ServerRuntime::from_config(&cfg).unwrap();
    thread::Builder::new()
        .name("lossy-bench-server".to_owned())
        .spawn(move || {
            nextppp_server::serve(listener, rt).unwrap();
        })
        .unwrap();
    addr
}

fn start_client(server: SocketAddr, pool_size: u32) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = ClientConfig {
        listen: addr.to_string(),
        bond: None,
        password: None,
        max_connections: None,
        socket: SocketConfig::default(),
        server: ServerSection {
            address: server.to_string(),
            endpoints: Vec::new(),
            connect_timeout: 30,
            connect_retries: 2,
            mux: MuxSection {
                enabled: true,
                pool_size,
                max_streams: 64,
            },
            obfuscation: ObfuscationConfig::default(),
        },
    };
    let rt = Arc::new(ClientRuntime::from_config(&cfg).unwrap());
    thread::Builder::new()
        .name(format!("lossy-bench-client-{pool_size}"))
        .spawn(move || {
            nextppp_client::serve(listener, None, rt).unwrap();
        })
        .unwrap();
    addr
}

/// SOCKS5 no-auth + IPv4 CONNECT with bounded negotiation; returns the
/// tunneled stream with timeouts cleared.
fn socks5_connect_inner(
    client: SocketAddr,
    target: SocketAddr,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(client)?;
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;

    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut method = [0u8; 2];
    s.read_exact(&mut method)?;
    if method != [0x05, 0x00] {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "socks5 method rejected",
        ));
    }

    let IpAddr::V4(v4) = target.ip() else {
        panic!("lossy bench uses IPv4 targets only");
    };
    let mut req = Vec::with_capacity(10);
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
    req.extend_from_slice(&v4.octets());
    req.extend_from_slice(&target.port().to_be_bytes());
    s.write_all(&req)?;

    let mut reply = [0u8; 10];
    s.read_exact(&mut reply)?;
    if reply[1] != 0x00 {
        return Err(io::Error::new(
            ErrorKind::ConnectionRefused,
            format!("socks5 connect rep={:#04x}", reply[1]),
        ));
    }

    s.set_read_timeout(None)?;
    s.set_write_timeout(None)?;
    Ok(s)
}

fn socks5_connect_timed(
    client: SocketAddr,
    target: SocketAddr,
    timeout: Duration,
) -> (io::Result<TcpStream>, Duration) {
    let started = Instant::now();
    let res = socks5_connect_inner(client, target, timeout);
    (res, started.elapsed())
}

fn socks5_connect(client: SocketAddr, target: SocketAddr, timeout: Duration) -> TcpStream {
    socks5_connect_inner(client, target, timeout)
        .unwrap_or_else(|e| panic!("socks5 connect to {target} via {client} failed: {e}"))
}

/// Verifies the stream round-trips a small payload before the timed phase.
fn probe_integrity(stream: &mut TcpStream, timeout: Duration) {
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();
    let payload = b"nextppp lossy bench probe 0123456789abcdef";
    stream.write_all(payload).unwrap();
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).unwrap();
    assert_eq!(got, payload, "probe round-trip corrupted");
    stream.set_read_timeout(None).unwrap();
    stream.set_write_timeout(None).unwrap();
}

/// Continuous bulk echo load on one tunnel stream; individual phases sample
/// the echoed byte counter without waiting for the tunnel queues to drain.
struct BlastSession {
    stop: Arc<AtomicBool>,
    abort: TcpStream,
    echoed: Arc<AtomicUsize>,
    writer: Option<thread::JoinHandle<()>>,
    reader: Option<thread::JoinHandle<()>>,
    started: Instant,
}

impl BlastSession {
    fn start(stream: TcpStream) -> Self {
        let _ = stream.set_nodelay(true);
        let abort = stream.try_clone().unwrap();
        let mut send = stream.try_clone().unwrap();
        let mut recv = stream;
        let stop = Arc::new(AtomicBool::new(false));
        let echoed = Arc::new(AtomicUsize::new(0));
        let stop_writer = Arc::clone(&stop);
        let writer = thread::Builder::new()
            .name("lossy-bench-bulk-tx".to_owned())
            .spawn(move || {
                let buf = vec![0u8; BULK_CHUNK];
                while !stop_writer.load(Ordering::Relaxed) {
                    if send.write_all(&buf).is_err() {
                        break;
                    }
                }
            })
            .unwrap();
        let echoed_reader = Arc::clone(&echoed);
        let reader = thread::Builder::new()
            .name("lossy-bench-bulk-rx".to_owned())
            .spawn(move || {
                let mut buf = vec![0u8; BULK_CHUNK];
                loop {
                    match recv.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            echoed_reader.fetch_add(n, Ordering::Relaxed);
                        },
                    }
                }
            })
            .unwrap();
        Self {
            stop,
            abort,
            echoed,
            writer: Some(writer),
            reader: Some(reader),
            started: Instant::now(),
        }
    }

    fn echoed(&self) -> usize {
        self.echoed.load(Ordering::Relaxed)
    }

    fn signal_stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.abort.shutdown(Shutdown::Both);
    }

    fn stop(mut self) -> (usize, Duration) {
        self.signal_stop();
        if let Some(w) = self.writer.take() {
            let _ = w.join();
        }
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
        (self.echoed.load(Ordering::Relaxed), self.started.elapsed())
    }
}

#[allow(clippy::cast_precision_loss)]
fn mib_per_sec(bytes: usize, elapsed: Duration) -> f64 {
    bytes as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0)
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

// ---------------------------------------------------------------------------
// Measurements
// ---------------------------------------------------------------------------

struct Profile {
    name: &'static str,
    losses_percent: &'static [u8],
    rtts_ms: &'static [u64],
    warmup: Duration,
    measure: Duration,
    mix_bulk_warm: Duration,
    requests_per_stream: usize,
}

fn profile() -> Profile {
    match std::env::var("NEXTPPP_LOSSY_PROFILE").as_deref() {
        Ok("full") | Err(_) => Profile {
            name: "full",
            losses_percent: &[0, 1, 5, 10],
            rtts_ms: &[50, 100, 200],
            warmup: Duration::from_secs(1),
            measure: Duration::from_secs(3),
            mix_bulk_warm: Duration::from_millis(300),
            requests_per_stream: 8,
        },
        Ok("fast") => Profile {
            name: "fast",
            losses_percent: &[0, 5],
            rtts_ms: &[50],
            warmup: Duration::from_millis(100),
            measure: Duration::from_millis(500),
            mix_bulk_warm: Duration::from_millis(100),
            requests_per_stream: 2,
        },
        Ok(other) => panic!("unknown NEXTPPP_LOSSY_PROFILE={other:?} (expected full or fast)"),
    }
}

fn mix_timeout(rtt: Duration) -> Duration {
    (rtt * 8).max(Duration::from_secs(1))
}

fn measure_single(client: SocketAddr, echo: SocketAddr, profile: &Profile) -> f64 {
    let mut stream = socks5_connect(client, echo, SETUP_TIMEOUT);
    probe_integrity(&mut stream, SETUP_TIMEOUT);
    let session = BlastSession::start(stream);
    thread::sleep(profile.warmup);
    let before = session.echoed();
    let started = Instant::now();
    thread::sleep(profile.measure);
    let elapsed = started.elapsed();
    let after = session.echoed();
    let _ = session.stop();
    mib_per_sec(after.saturating_sub(before), elapsed)
}

fn measure_multi(client: SocketAddr, echo: SocketAddr, profile: &Profile) -> f64 {
    let mut sessions = Vec::with_capacity(MULTI_STREAMS);
    for _ in 0..MULTI_STREAMS {
        let mut stream = socks5_connect(client, echo, SETUP_TIMEOUT);
        probe_integrity(&mut stream, SETUP_TIMEOUT);
        sessions.push(BlastSession::start(stream));
    }
    thread::sleep(profile.warmup);
    let before: usize = sessions.iter().map(BlastSession::echoed).sum();
    let started = Instant::now();
    thread::sleep(profile.measure);
    let elapsed = started.elapsed();
    let after: usize = sessions.iter().map(BlastSession::echoed).sum();
    for session in &sessions {
        session.signal_stop();
    }
    for session in sessions {
        let _ = session.stop();
    }
    mib_per_sec(after.saturating_sub(before), elapsed)
}

#[derive(Clone, Copy, Default)]
struct LatencyStats {
    p95: Option<Duration>,
    samples: usize,
    failures: usize,
}

fn latency_stats(mut samples: Vec<Duration>, failures: usize) -> LatencyStats {
    let p95 = if samples.is_empty() {
        None
    } else {
        samples.sort_unstable();
        let n = samples.len();
        let idx = (n * 95).div_ceil(100) - 1;
        Some(samples[idx])
    };
    LatencyStats {
        p95,
        samples: samples.len(),
        failures,
    }
}

/// Opens `streams` interactive streams sequentially (measuring each setup),
/// then runs `requests` request/response rounds concurrently on them.
fn measure_interactive(
    client: SocketAddr,
    echo: SocketAddr,
    streams: usize,
    requests: usize,
    timeout: Duration,
) -> (LatencyStats, LatencyStats) {
    let mut setups = Vec::new();
    let mut setup_failures = 0;
    let mut open = Vec::with_capacity(streams);
    for _ in 0..streams {
        let (res, elapsed) = socks5_connect_timed(client, echo, timeout);
        setups.push(elapsed);
        if let Ok(stream) = res {
            open.push(stream);
        } else {
            // One stalled setup means the tunnel queue is already blocked;
            // stop opening more streams so the phase stays bounded.
            setup_failures += 1;
            break;
        }
    }

    let mut workers = Vec::with_capacity(open.len());
    for mut stream in open {
        workers.push(
            thread::Builder::new()
                .name("lossy-bench-interactive".to_owned())
                .spawn(move || {
                    let _ = stream.set_read_timeout(Some(timeout));
                    let _ = stream.set_write_timeout(Some(timeout));
                    let payload = [0x5au8; INTERACTIVE_PAYLOAD];
                    let mut got = [0u8; INTERACTIVE_PAYLOAD];
                    let mut samples = Vec::with_capacity(requests);
                    let mut failures = 0;
                    for _ in 0..requests {
                        let started = Instant::now();
                        let ok = stream.write_all(&payload).is_ok()
                            && stream.read_exact(&mut got).is_ok();
                        let elapsed = started.elapsed();
                        samples.push(elapsed);
                        if ok {
                            assert_eq!(got, payload, "interactive echo corrupted");
                        } else {
                            failures += 1;
                            break;
                        }
                    }
                    (samples, failures)
                })
                .unwrap(),
        );
    }

    let mut frames = Vec::new();
    let mut frame_failures = 0;
    for worker in workers {
        let (mut samples, failures) = worker.join().expect("interactive worker panicked");
        frames.append(&mut samples);
        frame_failures += failures;
    }
    (
        latency_stats(setups, setup_failures),
        latency_stats(frames, frame_failures),
    )
}

struct MixMetrics {
    setup: LatencyStats,
    frames: LatencyStats,
    bulk_mibs: Option<f64>,
}

/// Default-pool mix: 1 bulk stream plus `INTERACTIVE_STREAMS` interactive
/// streams, each on its own tunnel (`MULTI_STREAMS` pool). When `with_bulk`
/// is true the bulk stream saturates its tunnel while the interactive
/// streams run on the other pool tunnels.
fn measure_lanes(
    client: SocketAddr,
    echo: SocketAddr,
    profile: &Profile,
    timeout: Duration,
    with_bulk: bool,
) -> MixMetrics {
    // Open the bulk stream first so it deterministically takes one tunnel
    // and the interactive streams take the remaining pool tunnels.
    let mut bulk = socks5_connect(client, echo, SETUP_TIMEOUT);
    probe_integrity(&mut bulk, SETUP_TIMEOUT);
    let mut bulk_slot = Some(bulk);
    let mut blast = None;
    if with_bulk {
        let session = BlastSession::start(bulk_slot.take().unwrap());
        thread::sleep(profile.mix_bulk_warm);
        blast = Some(session);
    }
    let (setup, frames) = measure_interactive(
        client,
        echo,
        INTERACTIVE_STREAMS,
        profile.requests_per_stream,
        timeout,
    );
    let bulk_mibs = blast.map(|session| {
        let (bytes, elapsed) = session.stop();
        mib_per_sec(bytes, elapsed)
    });
    // Baseline keeps the idle bulk stream open until after the interactive
    // phase, then drops it.
    drop(bulk_slot);
    MixMetrics {
        setup,
        frames,
        bulk_mibs,
    }
}

/// Shared-tunnel mix: 1 bulk stream and `INTERACTIVE_STREAMS` interactive
/// streams all on the single tunnel of a `pool_size = 1` client. This is the
/// head-of-line stress case; its metrics are reported, not asserted, because
/// the shared writer queue currently serializes bulk frames ahead of
/// interactive ones.
fn measure_shared(
    client: SocketAddr,
    echo: SocketAddr,
    profile: &Profile,
    timeout: Duration,
    with_bulk: bool,
) -> MixMetrics {
    let mut blast = None;
    if with_bulk {
        let mut bulk = socks5_connect(client, echo, SETUP_TIMEOUT);
        probe_integrity(&mut bulk, SETUP_TIMEOUT);
        let session = BlastSession::start(bulk);
        thread::sleep(profile.mix_bulk_warm);
        blast = Some(session);
    }
    let (setup, frames) = measure_interactive(
        client,
        echo,
        INTERACTIVE_STREAMS,
        profile.requests_per_stream,
        timeout,
    );
    let bulk_mibs = blast.map(|session| {
        let (bytes, elapsed) = session.stop();
        mib_per_sec(bytes, elapsed)
    });
    MixMetrics {
        setup,
        frames,
        bulk_mibs,
    }
}

struct ScenarioResult {
    loss_percent: u8,
    rtt_ms: u64,
    single_mibs: f64,
    multi_mibs: f64,
    lanes_off: MixMetrics,
    lanes_on: MixMetrics,
    shared_off: MixMetrics,
    shared_on: MixMetrics,
}

fn run_scenario(
    relay: &Relay,
    echo: SocketAddr,
    throughput_client: SocketAddr,
    shared_client: SocketAddr,
    loss_percent: u8,
    rtt_ms: u64,
    profile: &Profile,
) -> ScenarioResult {
    let rtt = Duration::from_millis(rtt_ms);
    relay.set_params(LinkParams {
        rtt,
        loss: f64::from(loss_percent) / 100.0,
        seed: SEED,
    });
    relay.reset();
    relay.wait_ready(POOL_CONNECTIONS, POOL_WAIT);
    let timeout = mix_timeout(rtt);

    let single_mibs = measure_single(throughput_client, echo, profile);

    relay.reset();
    relay.wait_ready(POOL_CONNECTIONS, POOL_WAIT);
    let multi_mibs = measure_multi(throughput_client, echo, profile);

    relay.reset();
    relay.wait_ready(POOL_CONNECTIONS, POOL_WAIT);
    let lanes_off = measure_lanes(throughput_client, echo, profile, timeout, false);

    relay.reset();
    relay.wait_ready(POOL_CONNECTIONS, POOL_WAIT);
    let lanes_on = measure_lanes(throughput_client, echo, profile, timeout, true);

    relay.reset();
    relay.wait_ready(POOL_CONNECTIONS, POOL_WAIT);
    let shared_off = measure_shared(shared_client, echo, profile, timeout, false);

    relay.reset();
    relay.wait_ready(POOL_CONNECTIONS, POOL_WAIT);
    let shared_on = measure_shared(shared_client, echo, profile, timeout, true);

    ScenarioResult {
        loss_percent,
        rtt_ms,
        single_mibs,
        multi_mibs,
        lanes_off,
        lanes_on,
        shared_off,
        shared_on,
    }
}

fn fmt_stats(stats: &LatencyStats) -> String {
    match stats.p95 {
        Some(p95) => format!(
            "{:.1}ms [{}/{} fail]",
            ms(p95),
            stats.failures,
            stats.samples
        ),
        None => format!("n/a [{}/{} fail]", stats.failures, stats.samples),
    }
}

fn fmt_rate(rate: Option<f64>) -> String {
    rate.map_or_else(|| "-".to_owned(), |r| format!("{r:.2}"))
}

fn fmt_ratio(off: &LatencyStats, on: &LatencyStats) -> String {
    match (off.p95, on.p95) {
        (Some(o), Some(n)) if !o.is_zero() => format!("{:.2}x", n.as_secs_f64() / o.as_secs_f64()),
        _ => "-".to_owned(),
    }
}

fn render_report(profile: &Profile, results: &[ScenarioResult]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "nextppp lossy scenario benchmark");
    let _ = writeln!(
        out,
        "profile: {} | matrix: loss {:?}% x RTT {:?}ms | warmup {}ms | measure {}ms | interactive \
         {} streams x {} requests | seed {SEED:#x}",
        profile.name,
        profile.losses_percent,
        profile.rtts_ms,
        profile.warmup.as_millis(),
        profile.measure.as_millis(),
        INTERACTIVE_STREAMS,
        profile.requests_per_stream,
    );
    let _ = writeln!(
        out,
        "relay: userspace delay/loss, MSS {MSS}, RTO {}ms, initial cwnd {} MSS, max cwnd {} MiB",
        RTO.as_millis(),
        INIT_CWND / MSS,
        MAX_CWND / (1024 * 1024),
    );

    let _ = writeln!(out);
    let _ = writeln!(out, "Throughput (steady-state one-way MiB/s):");
    let _ = writeln!(out, "loss  rtt   single      multi");
    for r in results {
        let _ = writeln!(
            out,
            "{:>3}%  {:>3}ms  {:>8.2}  {:>8.2}",
            r.loss_percent, r.rtt_ms, r.single_mibs, r.multi_mibs
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Interactive p95 latency (bulk off -> bulk on; [failures/samples], ratio = frame on/off):"
    );
    let _ = writeln!(
        out,
        "lanes: default pool, bulk and interactive on separate tunnels (asserted); shared: \
         single-tunnel HoL stress (diagnostic only)."
    );
    let _ = writeln!(
        out,
        "loss  rtt   mix     {:<22}  {:<22}  {:<22}  {:<22}  {:>7}  bulk MiB/s",
        "setup off", "setup on", "frame off", "frame on", "ratio"
    );
    for r in results {
        for (mix, off, on) in [
            ("lanes", &r.lanes_off, &r.lanes_on),
            ("shared", &r.shared_off, &r.shared_on),
        ] {
            let _ = writeln!(
                out,
                "{:>3}%  {:>3}ms  {:<6}  {:<22}  {:<22}  {:<22}  {:<22}  {:>7}  {:>10}",
                r.loss_percent,
                r.rtt_ms,
                mix,
                fmt_stats(&off.setup),
                fmt_stats(&on.setup),
                fmt_stats(&off.frames),
                fmt_stats(&on.frames),
                fmt_ratio(&off.frames, &on.frames),
                fmt_rate(on.bulk_mibs),
            );
        }
    }
    out
}

fn check_lanes_guard(r: &ScenarioResult) {
    let label = format!("loss {}% rtt {}ms", r.loss_percent, r.rtt_ms);
    let off = r
        .lanes_off
        .frames
        .p95
        .unwrap_or_else(|| panic!("{label}: lanes baseline has no interactive samples"));
    let on = r
        .lanes_on
        .frames
        .p95
        .unwrap_or_else(|| panic!("{label}: lanes bulk-on has no interactive samples"));
    assert_eq!(
        r.lanes_off.frames.failures, 0,
        "{label}: lanes baseline interactive requests failed"
    );
    assert_eq!(
        r.lanes_on.frames.failures, 0,
        "{label}: lanes bulk-on interactive requests failed"
    );
    // Independent loss events per tunnel direction can add one two-way RTO
    // stall to either side; at 0% loss only scheduling noise fits the slack.
    let (ratio, slack) = if r.loss_percent == 0 {
        (HOL_RATIO_ZERO_LOSS, Duration::from_millis(30))
    } else {
        (HOL_RATIO_LOSSY, RTO * 2 + Duration::from_millis(100))
    };
    let bound = off.mul_f64(ratio) + slack;
    assert!(
        on <= bound,
        "{label}: lanes interactive p95 scaled with bulk traffic: off {:.1}ms, on {:.1}ms, bound \
         {:.1}ms",
        ms(off),
        ms(on),
        ms(bound),
    );
}

fn output_path() -> PathBuf {
    std::env::var_os("NEXTPPP_LOSSY_OUT").map_or_else(
        || std::env::temp_dir().join("nextppp-lossy-bench.txt"),
        PathBuf::from,
    )
}

#[test]
#[ignore = "slow loss/RTT matrix benchmark; run manually in release mode"]
fn lossy_scenario_matrix() {
    let profile = profile();
    let out_path = output_path();
    let echo = start_echo();
    let server = start_server();
    let relay = Relay::start(server, LinkParams {
        rtt: Duration::from_millis(50),
        loss: 0.0,
        seed: SEED,
    });
    let throughput_client = start_client(
        relay.addr(),
        u32::try_from(MULTI_STREAMS).expect("stream count fits u32"),
    );
    let shared_client = start_client(relay.addr(), 1);

    let mut results = Vec::new();
    for &loss in profile.losses_percent {
        for &rtt in profile.rtts_ms {
            let result = run_scenario(
                &relay,
                echo,
                throughput_client,
                shared_client,
                loss,
                rtt,
                &profile,
            );
            eprintln!(
                "loss {loss}% rtt {rtt}ms: single {:.2} / multi {:.2} MiB/s | lanes frame {} -> \
                 {} ({}) | shared frame {} -> {} ({})",
                result.single_mibs,
                result.multi_mibs,
                fmt_stats(&result.lanes_off.frames),
                fmt_stats(&result.lanes_on.frames),
                fmt_ratio(&result.lanes_off.frames, &result.lanes_on.frames),
                fmt_stats(&result.shared_off.frames),
                fmt_stats(&result.shared_on.frames),
                fmt_ratio(&result.shared_off.frames, &result.shared_on.frames),
            );
            results.push(result);
            std::fs::write(&out_path, render_report(&profile, &results)).unwrap();
        }
    }

    let report = render_report(&profile, &results);
    std::fs::write(&out_path, &report).unwrap();
    eprintln!("report written to {}", out_path.display());
    for result in &results {
        check_lanes_guard(result);
    }
}

// ---------------------------------------------------------------------------
// Fast sanity tests
// ---------------------------------------------------------------------------

#[test]
fn loss_model_is_seeded_and_matches_rate() {
    let seed = 0x0123_4567_89ab_cdef;
    let mss = MSS;
    let mss_count = (0..100_000u64)
        .filter(|&i| chunk_lost(seed, i * u64::try_from(MSS).unwrap(), mss, 0.1))
        .count();
    assert!(
        (9500..=10_500).contains(&mss_count),
        "10% MSS chunk count {mss_count}"
    );
    // Small frames get the full per-packet loss rate independently, not one
    // shared MSS-bucket fate across every frame in the same region.
    let small_count = (0..100_000u64)
        .filter(|&i| chunk_lost(seed, i * 64, 64, 0.1))
        .count();
    assert!(
        (9500..=10_500).contains(&small_count),
        "10% small frame count {small_count}"
    );
    // A 12-segment chunk is lost with 1 - (1 - p)^12.
    let large_len = 12 * mss;
    let large_count = (0..10_000u64)
        .filter(|&i| {
            let offset = i * u64::try_from(large_len).unwrap();
            chunk_lost(seed, offset, large_len, 0.1)
        })
        .count();
    // 1 - (1 - 0.1)^12 ~= 0.7176.
    assert!(
        (6900..=7450).contains(&large_count),
        "large chunk count {large_count}"
    );
    for pos in [0, 1, 42, 1448, 1_000_000] {
        assert_eq!(sample_value(seed, pos), sample_value(seed, pos));
        assert_ne!(
            sample_value(seed, pos),
            sample_value(seed ^ 1, pos),
            "seed must change the pattern"
        );
    }
    assert!(!chunk_lost(seed, 0, 4096, 0.0));
    assert!(chunk_lost(seed, 0, 1, 1.0));
}

/// Raw TCP echo through the relay: RTT matches 2 * one-way and data stays
/// intact.
fn echo_check(stream: &mut TcpStream, size: usize) {
    let payload: Vec<u8> = (0..size).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let mut send = stream.try_clone().unwrap();
    let to_send = payload.clone();
    let writer = thread::spawn(move || {
        send.write_all(&to_send).unwrap();
        send.shutdown(Shutdown::Write).unwrap();
    });
    let mut got = vec![0u8; size];
    stream.read_exact(&mut got).unwrap();
    writer.join().unwrap();
    assert_eq!(got, payload, "relayed stream corrupted");
}

#[test]
fn relay_delay_and_integrity() {
    let echo = start_echo();
    let relay = Relay::start(echo, LinkParams {
        rtt: Duration::from_millis(20),
        loss: 0.0,
        seed: 7,
    });
    let mut stream = TcpStream::connect(relay.addr()).unwrap();
    stream.set_nodelay(true).unwrap();
    let probe = b"delay probe 0123456789";
    let started = Instant::now();
    stream.write_all(probe).unwrap();
    let mut got = vec![0u8; probe.len()];
    stream.read_exact(&mut got).unwrap();
    let rtt = started.elapsed();
    assert_eq!(got, probe);
    assert!(rtt >= Duration::from_millis(15), "rtt {rtt:?} too low");
    assert!(rtt < Duration::from_secs(1), "rtt {rtt:?} too high");
    echo_check(&mut stream, 256 * 1024);
}

#[test]
fn relay_loss_stalls_but_preserves_data() {
    let echo = start_echo();
    let relay = Relay::start(echo, LinkParams {
        rtt: Duration::from_millis(4),
        loss: 1.0,
        seed: 9,
    });
    let mut stream = TcpStream::connect(relay.addr()).unwrap();
    stream.set_nodelay(true).unwrap();
    let payload = b"every segment is lost";
    let started = Instant::now();
    stream.write_all(payload).unwrap();
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(got, payload);
    // One RTO per direction, minus timer slack.
    let floor = RTO
        .saturating_mul(2)
        .saturating_sub(Duration::from_millis(20));
    assert!(elapsed >= floor, "loss stall too short: {elapsed:?}");
    assert!(
        elapsed < Duration::from_secs(3),
        "loss stall too long: {elapsed:?}"
    );
}

/// Small end-to-end tunnel round-trip through the lossy relay: covers the
/// relay, client pool and server together without the long matrix.
#[test]
fn lossy_tunnel_roundtrip_smoke() {
    let echo = start_echo();
    let server = start_server();
    let relay = Relay::start(server, LinkParams {
        rtt: Duration::from_millis(20),
        loss: 0.02,
        seed: SEED,
    });
    let client = start_client(relay.addr(), 2);
    relay.wait_ready(2, Duration::from_secs(20));

    let mut stream = socks5_connect(client, echo, SETUP_TIMEOUT);
    probe_integrity(&mut stream, SETUP_TIMEOUT);
    echo_check(&mut stream, 16 * 1024);
}
