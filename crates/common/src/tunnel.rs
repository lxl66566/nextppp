//! Async tunnel drivers for the event-driven data plane: one writer task
//! and one reader task per mux tunnel connection, fed by the
//! transport-free [`Session`] codec halves.
//!
//! The writer owns the tx cipher and the socket write half; every stream
//! queues [`OutFrame`]s onto the shared [`TunnelQueue`], which schedules
//! control frames ahead of round-robin DATA and enforces a per-stream
//! outbound budget (backpressure: a stream waiting for queue capacity or
//! peer credit stalls only its own local reader). The reader owns the rx
//! cipher and reassembles frames from the byte stream — one `read(2)` may
//! carry several frames or half of one, which the incremental
//! [`SessionRx::poll_frame_at`] absorbs with a read cursor. The demux
//! never waits on a stream: each TCP stream has a non-blocking,
//! byte-budgeted mailbox (see [`stream_channel`]) whose lagging consumer is
//! aborted, while each datagram flow has a bounded mailbox (see
//! [`datagram_channel`]) that drops datagrams when full; either way the
//! tunnel keeps serving its siblings.

use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use nextppp_core::{BASE94_MAX_FRAME, Error, PPP_BUFFER_SIZE, SessionRx, SessionTx};
use spdlog::prelude::*;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::{Instant, timeout_at},
};

use crate::{
    flow::{DatagramSend, QueueClosed, QueueSink, TunnelQueue},
    fmt::{fmt_bytes, fmt_duration},
    mux::{
        CONTROL_STREAM, FrameHeader, FrameKind, INITIAL_WINDOW, MAX_DATAGRAM_PAYLOAD, MuxError,
        StreamId, decode_varint, encode_varint, encode_window, parse_frame,
    },
    pump::routine_cause,
};

/// Read chunk for tunnel sockets.
const READ_CHUNK: usize = 16 * 1024;

/// Read chunk for local (app/target) sockets in stream pumps.
pub(crate) const STREAM_CHUNK: usize = 16 * 1024;

/// Upper bound on the reassembly buffer. A frame's wire form can never
/// exceed `BASE94_MAX_FRAME` (+ the small headers); more buffered bytes
/// without a completed frame means a desynced or hostile peer.
const BUF_CAP: usize = BASE94_MAX_FRAME + 64;

/// Largest mux message accepted in prefix framing (see [`TxWire::Prefix`]).
pub const PREFIX_MAX_FRAME: usize = BASE94_MAX_FRAME;

/// Frames coalesced into one write(2) when the outbound channel has a
/// backlog (busy tunnels only; idle latency is unaffected because the
/// first frame never waits for batching).
const WRITE_BATCH: usize = 32;

/// Outbound idle interval after which a tunnel writer emits a `PING`.
///
/// The heartbeat is a constant shared by every mux tunnel (client and
/// server, plain and bonded carriers): both ends ship from one binary, so
/// the pair only needs `PING_INTERVAL + PONG round trip < IDLE_TIMEOUT`.
pub const PING_INTERVAL: Duration = Duration::from_secs(3);

/// Inbound silence after which a tunnel is declared dead.
///
/// The peer answers every `PING` with a `PONG` and pings its own idle
/// outbound direction, so a live tunnel emits inbound frames at least
/// every `PING_INTERVAL`. The 5 s slack absorbs a `PONG` round trip and
/// scheduling jitter while staying in single-digit seconds (the kernel
/// keepalive in `pump::keepalive` is the ~105 s TCP-level backstop).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(8);

/// Shared payload buffer pool for one tunnel: recycles DATA frame
/// allocations between the demux, the pumps and the writer.
#[derive(Clone, Default)]
pub struct BufferPool {
    inner: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl BufferPool {
    /// Upper bound on idle buffers retained per tunnel.
    const MAX_POOLED: usize = 16;

    /// Takes an empty buffer with at least `cap` bytes of capacity.
    pub(crate) fn take(&self, cap: usize) -> Vec<u8> {
        let mut buf = self.inner.lock().unwrap().pop().unwrap_or_default();
        buf.clear();
        if buf.capacity() < cap {
            buf.reserve(cap);
        }
        buf
    }

    /// Copies `src` into a pooled buffer; empty input yields an empty
    /// vector without touching the pool.
    pub(crate) fn copy(&self, src: &[u8]) -> Vec<u8> {
        if src.is_empty() {
            return Vec::new();
        }
        let mut buf = self.take(src.len());
        buf.extend_from_slice(src);
        buf
    }

    /// Returns a payload buffer once the frame using it has been written.
    pub fn recycle(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > PPP_BUFFER_SIZE {
            return;
        }
        let mut pool = self.inner.lock().unwrap();
        if pool.len() < Self::MAX_POOLED {
            buf.clear();
            pool.push(buf);
        }
    }
}

/// One outbound mux frame queued for the tunnel writer task. The payload
/// is moved, not copied; encryption prepends the header in place.
pub struct OutFrame {
    /// Frame header (kind + varint stream id).
    pub header: FrameHeader,
    /// Frame payload (empty for EOF/CLOSE).
    pub payload: Vec<u8>,
}

impl OutFrame {
    /// Builds a frame with a moved payload.
    #[must_use]
    pub fn new(kind: FrameKind, stream: StreamId, payload: Vec<u8>) -> Self {
        Self {
            header: FrameHeader::new(kind, stream),
            payload,
        }
    }

    /// Builds a payload-less frame (EOF/CLOSE).
    #[must_use]
    pub fn bare(kind: FrameKind, stream: StreamId) -> Self {
        Self::new(kind, stream, Vec::new())
    }
}

/// Events delivered from a tunnel's demux to a per-stream pump.
#[derive(Debug)]
pub enum StreamEvent {
    /// Payload bytes from the peer.
    Data(Vec<u8>),
    /// Peer half-closed the stream.
    Eof,
    /// Peer aborted the stream.
    Close,
}

/// Byte budget of one stream's inbound event queue. The demux never
/// blocks on a stream: a slow local consumer may lag by up to this much
/// (absorbing transient scheduling bursts) and is aborted above it. A peer
/// that honours the advertised window stays a quarter of this budget below
/// the threshold, so only a peer ignoring WINDOW frames reaches the abort.
const STREAM_QUEUE_MAX: usize = 1024 * 1024;

/// The initial flow-control window must leave abort headroom in the
/// inbound mailbox.
const _: () = assert!(INITIAL_WINDOW as usize <= STREAM_QUEUE_MAX);

/// Byte budget of one datagram flow's inbound mailbox. UDP is lossy:
/// datagrams above the budget or the frame budget are dropped instead of
/// aborting the flow.
const DATAGRAM_QUEUE_MAX: usize = 256 * 1024;

/// Frame count budget of one datagram flow's inbound mailbox; bounds
/// zero-length and tiny datagrams independently of the byte budget.
const DATAGRAM_QUEUE_FRAMES: usize = 64;

/// Receive buffer capacity for datagram pumps: one byte above the payload
/// limit so a truncated oversized datagram is distinguishable by length.
const DATAGRAM_RECV_CAP: usize = MAX_DATAGRAM_PAYLOAD + 1;

/// Handle the demux holds to feed one stream's pump without blocking.
#[derive(Clone)]
pub struct StreamSender {
    events: mpsc::UnboundedSender<StreamEvent>,
    queued: Arc<AtomicUsize>,
    aborted: Arc<AtomicBool>,
}

/// Receiver half of a stream's event mailbox (see [`stream_channel`]).
pub struct StreamEvents {
    events: mpsc::UnboundedReceiver<StreamEvent>,
    queued: Arc<AtomicUsize>,
    aborted: Arc<AtomicBool>,
}

/// Creates the non-blocking event mailbox of one stream.
#[must_use]
pub fn stream_channel() -> (StreamSender, StreamEvents) {
    let (tx, rx) = mpsc::unbounded_channel();
    let queued = Arc::new(AtomicUsize::new(0));
    let aborted = Arc::new(AtomicBool::new(false));
    (
        StreamSender {
            events: tx,
            queued: Arc::clone(&queued),
            aborted: Arc::clone(&aborted),
        },
        StreamEvents {
            events: rx,
            queued,
            aborted,
        },
    )
}

/// Why [`StreamSender::try_push`] rejected an event.
enum PushError {
    /// Queued bytes would exceed [`STREAM_QUEUE_MAX`].
    Full,
    /// The pump dropped its receiver.
    Closed,
}

impl StreamSender {
    /// Queues an event without blocking; rejects at the byte budget or a
    /// detached pump.
    fn try_push(&self, ev: StreamEvent) -> Result<(), PushError> {
        let len = match &ev {
            StreamEvent::Data(data) => data.len(),
            StreamEvent::Eof | StreamEvent::Close => 0,
        };
        let prev = self.queued.fetch_add(len, Ordering::Relaxed);
        if prev.saturating_add(len) > STREAM_QUEUE_MAX {
            self.queued.fetch_sub(len, Ordering::Relaxed);
            return Err(PushError::Full);
        }
        if self.events.send(ev).is_err() {
            self.queued.fetch_sub(len, Ordering::Relaxed);
            return Err(PushError::Closed);
        }
        Ok(())
    }

    /// Stops the pump from delivering queued events (budget overflow).
    fn abort(&self) {
        self.aborted.store(true, Ordering::Relaxed);
    }

    /// Payload bytes currently queued in this stream's mailbox.
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.queued.load(Ordering::Relaxed)
    }
}

impl StreamEvents {
    /// Awaits the next event; `None` when the demux dropped the sender or
    /// aborted the stream.
    pub async fn recv(&mut self) -> Option<StreamEvent> {
        if self.aborted.load(Ordering::Relaxed) {
            return None;
        }
        let ev = self.events.recv().await?;
        if self.aborted.load(Ordering::Relaxed) {
            return None;
        }
        if let StreamEvent::Data(data) = &ev {
            self.queued.fetch_sub(data.len(), Ordering::Relaxed);
        }
        Some(ev)
    }
}

/// Non-blocking handle the demux holds to feed one datagram flow without
/// blocking or aborting: an overflowing flow drops datagrams.
#[derive(Clone)]
pub struct DatagramSender {
    events: mpsc::Sender<Vec<u8>>,
    queued: Arc<AtomicUsize>,
}

/// Receiver half of a datagram flow's bounded mailbox.
pub struct DatagramEvents {
    events: mpsc::Receiver<Vec<u8>>,
    queued: Arc<AtomicUsize>,
}

/// Creates the bounded drop-on-full mailbox of one datagram flow.
#[must_use]
pub fn datagram_channel() -> (DatagramSender, DatagramEvents) {
    let (tx, rx) = mpsc::channel(DATAGRAM_QUEUE_FRAMES);
    let queued = Arc::new(AtomicUsize::new(0));
    (
        DatagramSender {
            events: tx,
            queued: Arc::clone(&queued),
        },
        DatagramEvents { events: rx, queued },
    )
}

impl DatagramSender {
    /// Queues one datagram without blocking; returns the datagram back when
    /// the byte/frame budget is full or the receiver is gone.
    fn try_push(&self, data: Vec<u8>) -> Result<(), (PushError, Vec<u8>)> {
        let len = data.len();
        let prev = self.queued.fetch_add(len, Ordering::Relaxed);
        if prev.saturating_add(len) > DATAGRAM_QUEUE_MAX {
            self.queued.fetch_sub(len, Ordering::Relaxed);
            return Err((PushError::Full, data));
        }
        match self.events.try_send(data) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(data)) => {
                self.queued.fetch_sub(len, Ordering::Relaxed);
                Err((PushError::Full, data))
            },
            Err(mpsc::error::TrySendError::Closed(data)) => {
                self.queued.fetch_sub(len, Ordering::Relaxed);
                Err((PushError::Closed, data))
            },
        }
    }

    /// Payload bytes currently queued in this flow's mailbox.
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.queued.load(Ordering::Relaxed)
    }
}

impl DatagramEvents {
    /// Awaits the next datagram; `None` once the sender dropped (flow or
    /// tunnel closed) and queued datagrams are drained.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        let data = self.events.recv().await?;
        self.queued.fetch_sub(data.len(), Ordering::Relaxed);
        Some(data)
    }
}

/// One stream's inbound mailbox: TCP event channel or bounded datagram
/// channel, selected at stream open by the mux frame kind.
#[derive(Clone)]
pub enum StreamChannel {
    /// TCP byte stream (aborting mailbox).
    Tcp(StreamSender),
    /// UDP datagram flow (bounded drop-on-full mailbox).
    Datagram(DatagramSender),
}

impl StreamChannel {
    /// Payload bytes queued in this stream's mailbox.
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        match self {
            Self::Tcp(tx) => tx.queued_bytes(),
            Self::Datagram(tx) => tx.queued_bytes(),
        }
    }
}

/// Per-tunnel stream registry: the demux routes events to stream pumps
/// through these channels. Dropping the registry closes every stream
/// channel.
pub type StreamRegistry = Mutex<HashMap<StreamId, StreamChannel>>;

/// Routes one demux event to a stream pump without parking the demux. A
/// consumer whose backlog exceeds [`STREAM_QUEUE_MAX`] is aborted: its
/// registry entry is dropped, its outbound queue is discarded and the peer
/// gets CLOSE. Unknown or dead streams get CLOSE bounced too, so the
/// peer's registry cannot leak after a close race.
pub fn route_stream(
    registry: &StreamRegistry,
    stream: StreamId,
    ev: StreamEvent,
    queue: &TunnelQueue,
) {
    let chan = registry.lock().unwrap().get(&stream).cloned();
    let Some(chan) = chan else {
        let _ = queue.try_control(OutFrame::bare(FrameKind::Close, stream));
        return;
    };
    let StreamChannel::Tcp(tx) = chan else {
        // TCP frame for a datagram flow: protocol violation, abort it.
        registry.lock().unwrap().remove(&stream);
        queue.close_stream(stream);
        return;
    };
    match tx.try_push(ev) {
        Ok(()) => {},
        Err(PushError::Full) => {
            tx.abort();
            registry.lock().unwrap().remove(&stream);
            queue.close_stream(stream);
            debug!("stream {stream} stalled, closed");
        },
        Err(PushError::Closed) => {
            registry.lock().unwrap().remove(&stream);
            queue.close_stream(stream);
        },
    }
}

/// Routes one `DATA_DATAGRAM` frame to its flow mailbox without parking
/// or aborting the demux. A full mailbox drops the datagram (recycling its
/// buffer); an unknown stream is dropped silently because in-flight
/// datagrams can race a flow teardown, and a TCP stream receiving a
/// datagram frame is a protocol violation torn down with CLOSE.
pub fn route_datagram(
    registry: &StreamRegistry,
    stream: StreamId,
    payload: Vec<u8>,
    queue: &TunnelQueue,
) {
    let chan = registry.lock().unwrap().get(&stream).cloned();
    match chan {
        Some(StreamChannel::Datagram(tx)) => match tx.try_push(payload) {
            Ok(()) => {},
            Err((PushError::Full, data)) => queue.recycle(data),
            Err((PushError::Closed, data)) => {
                queue.recycle(data);
                registry.lock().unwrap().remove(&stream);
                queue.close_stream(stream);
            },
        },
        Some(StreamChannel::Tcp(_)) => {
            registry.lock().unwrap().remove(&stream);
            queue.close_stream(stream);
            queue.recycle(payload);
        },
        None => queue.recycle(payload),
    }
}

/// Per-frame wire encoding of a mux tunnel carrier.
pub enum TxWire {
    /// nextppp session frames: every mux message becomes one encrypted
    /// wire packet (plain single-socket tunnels).
    Session(Box<SessionTx>),
    /// `varint(len) || mux frame` length-prefixed messages (bonded
    /// carriers, where an aggregated channel replaces the session
    /// transport). The nextppp encryption lives in the links underneath.
    Prefix,
}

impl TxWire {
    /// Appends one complete wire message (header + payload) to `out`.
    fn encode(&mut self, out: &mut Vec<u8>, header: &[u8], payload: &[u8]) -> Result<(), Error> {
        match self {
            Self::Session(tx) => tx.encrypt_into_prefixed(out, header, payload),
            Self::Prefix => {
                let total = header.len() + payload.len();
                if total == 0 {
                    return Err(Error::ZeroLength);
                }
                if total > PREFIX_MAX_FRAME {
                    return Err(Error::FrameTooLarge { len: total });
                }
                let mut len = [0u8; 5];
                let n = encode_varint(u32::try_from(total).expect("bounded"), &mut len);
                out.extend_from_slice(&len[..n]);
                out.extend_from_slice(header);
                out.extend_from_slice(payload);
                Ok(())
            },
        }
    }
}

/// Tunnel writer task: drains the outbound channel, encodes and writes.
/// Returns when the channel closes (all senders dropped) or the carrier
/// fails; the write half is shut down either way so the peer sees a clean
/// end instead of a half-open tunnel.
///
/// After [`PING_INTERVAL`] without an outbound frame the writer emits a
/// tunnel `PING` itself (outbound traffic resets the idle timer, so busy
/// tunnels never ping); the peer's `PONG` keeps this tunnel's inbound
/// silence deadline armed.
#[cfg_attr(feature = "hotpath", hotpath::measure)]
pub async fn run_writer<W: AsyncWrite + Unpin>(
    mut wire: TxWire,
    mut sock: W,
    mut sink: QueueSink,
    pool: BufferPool,
) {
    let mut out = Vec::new();
    let mut ping_at = Instant::now() + PING_INTERVAL;
    'outer: loop {
        let first = match timeout_at(ping_at, sink.next()).await {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(_) => OutFrame::bare(FrameKind::Ping, CONTROL_STREAM),
        };
        out.clear();
        let OutFrame { header, payload } = first;
        let encoded = wire.encode(&mut out, header.as_slice(), &payload);
        pool.recycle(payload);
        if encoded.is_err() {
            break;
        }
        // Coalesce a backlog into one write; try_next never awaits, so
        // the first frame's latency is untouched. Each pull takes control
        // frames first, then the next fair-queued DATA frame.
        for _ in 1..WRITE_BATCH {
            match sink.try_next() {
                Some(OutFrame { header, payload }) => {
                    let encoded = wire.encode(&mut out, header.as_slice(), &payload);
                    pool.recycle(payload);
                    if encoded.is_err() {
                        break 'outer;
                    }
                },
                None => break,
            }
        }
        if sock.write_all(&out).await.is_err() {
            break;
        }
        // Aggregated carriers hold unwritten bytes until an explicit flush
        // or their own flush delay; TCP flush is a no-op, so always flush
        // and keep both carriers at the same latency.
        if sock.flush().await.is_err() {
            break;
        }
        ping_at = Instant::now() + PING_INTERVAL;
    }
    let _ = sock.shutdown().await;
}

/// Per-frame wire decoding of a mux tunnel carrier (see [`TxWire`]).
enum RxWire {
    Session(Box<SessionRx>),
    Prefix,
}

/// Length prefix of the message at the front of `buf`, if fully readable:
/// `(message length, varint bytes)`.
fn peek_prefix(buf: &[u8]) -> Result<Option<(usize, usize)>, Error> {
    match decode_varint(buf) {
        Some((len, vlen)) => {
            if len == 0 {
                return Err(Error::ZeroLength);
            }
            if len as usize > PREFIX_MAX_FRAME {
                return Err(Error::FrameTooLarge { len: len as usize });
            }
            Ok(Some((len as usize, vlen)))
        },
        // An unterminated varint only needs more bytes when fewer than 5
        // are buffered; beyond that it can never decode.
        None if buf.len() >= 5 => Err(Error::InvalidFrame),
        None => Ok(None),
    }
}

/// One decoded inbound mux frame: header parsed, payload owned.
#[derive(Debug, PartialEq, Eq)]
pub struct MuxFrame {
    /// Frame kind.
    pub kind: FrameKind,
    /// Stream id.
    pub stream: StreamId,
    /// Payload bytes copied out of the tunnel read buffer.
    pub payload: Vec<u8>,
}

/// Error from [`FrameReader::next`]: carrier/codec failure or a malformed
/// mux frame header.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// Carrier read or session/framing decode failure.
    #[error(transparent)]
    Wire(#[from] Error),
    /// Malformed mux frame header.
    #[error(transparent)]
    Mux(#[from] MuxError),
    /// No inbound bytes from the peer within [`IDLE_TIMEOUT`].
    #[error("tunnel silent for {}s", IDLE_TIMEOUT.as_secs())]
    IdleTimeout,
}

impl FrameError {
    /// Whether this is routine transport teardown rather than a protocol
    /// fault (log level selection).
    #[must_use]
    pub fn is_routine(&self) -> bool {
        match self {
            Self::Wire(e) => crate::pump::is_routine_core(e),
            Self::Mux(_) => false,
            Self::IdleTimeout => true,
        }
    }
}

/// Incremental frame reader over an async byte stream: owns the rx codec
/// (session framing) or the prefix parser, the reassembly buffer and its
/// read cursor.
pub struct FrameReader<R> {
    wire: RxWire,
    sock: R,
    buf: Vec<u8>,
    /// Consumed prefix of `buf`; frames decode from `buf[start..]` so no
    /// per-frame drain memmove is needed.
    start: usize,
    pool: BufferPool,
    /// Last time inbound bytes arrived; [`IDLE_TIMEOUT`] of silence fails
    /// the tunnel.
    last_rx: Instant,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    /// Wraps a session rx half and a carrier read half (nextppp framing).
    #[must_use]
    pub fn new(session: SessionRx, sock: R, pool: BufferPool) -> Self {
        Self {
            wire: RxWire::Session(Box::new(session)),
            sock,
            buf: Vec::new(),
            start: 0,
            pool,
            last_rx: Instant::now(),
        }
    }

    /// Length-prefix framing over an already decrypted carrier (bonded
    /// tunnels).
    #[must_use]
    pub fn prefix(sock: R, pool: BufferPool) -> Self {
        Self {
            wire: RxWire::Prefix,
            sock,
            buf: Vec::new(),
            start: 0,
            pool,
            last_rx: Instant::now(),
        }
    }

    /// Reads the next complete mux frame. `Ok(None)` is a clean tunnel EOF;
    /// `Err` is a transport failure, [`FrameError::IdleTimeout`] or a
    /// protocol violation — either way the tunnel is dead.
    ///
    /// # Errors
    ///
    /// Transport I/O failure, [`IDLE_TIMEOUT`] of inbound silence, frame
    /// decode (desync/tampering) failure or a malformed mux frame header.
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub async fn next(&mut self) -> Result<Option<MuxFrame>, FrameError> {
        loop {
            if let Some(frame) = self.decode()? {
                return Ok(Some(frame));
            }
            self.compact();
            if self.buf.len() > BUF_CAP {
                return Err(FrameError::Wire(Error::InvalidFrame));
            }
            self.buf.reserve(READ_CHUNK);
            let deadline = self.last_rx + IDLE_TIMEOUT;
            match timeout_at(deadline, self.sock.read_buf(&mut self.buf)).await {
                Ok(Ok(0)) => return Ok(None),
                Ok(Ok(_)) => {
                    // Any inbound byte re-arms the deadline, so a slow
                    // multi-chunk frame is not mistaken for a dead peer.
                    self.last_rx = Instant::now();
                },
                Ok(Err(e)) => return Err(FrameError::Wire(Error::Io(e))),
                Err(_) => return Err(FrameError::IdleTimeout),
            }
        }
    }

    /// Attempts to decode one complete frame at the read cursor.
    fn decode(&mut self) -> Result<Option<MuxFrame>, FrameError> {
        let Self {
            wire,
            buf,
            start,
            pool,
            ..
        } = self;
        let (kind, stream, payload) = match wire {
            RxWire::Session(session) => {
                let Some(msg) = session.poll_frame_at(buf, *start)? else {
                    return Ok(None);
                };
                let (kind, stream, payload) = parse_frame(msg)?;
                let owned = match kind {
                    FrameKind::Data | FrameKind::DataDatagram => pool.copy(payload),
                    _ => payload.to_vec(),
                };
                *start += session.take_consumed();
                (kind, stream, owned)
            },
            RxWire::Prefix => {
                let buf_slice = &buf[*start..];
                let Some((total, vlen)) = peek_prefix(buf_slice)? else {
                    return Ok(None);
                };
                if buf_slice.len() < vlen + total {
                    return Ok(None);
                }
                let msg = &buf[*start + vlen..*start + vlen + total];
                let (kind, stream, payload) = parse_frame(msg)?;
                let owned = match kind {
                    FrameKind::Data | FrameKind::DataDatagram => pool.copy(payload),
                    _ => payload.to_vec(),
                };
                *start += vlen + total;
                (kind, stream, owned)
            },
        };
        Ok(Some(MuxFrame {
            kind,
            stream,
            payload,
        }))
    }

    /// Drops the consumed prefix before a read: one memmove per `read(2)`
    /// instead of one per frame.
    fn compact(&mut self) {
        if self.start == 0 {
            return;
        }
        if self.start == self.buf.len() {
            self.buf.clear();
        } else {
            self.buf.copy_within(self.start.., 0);
            self.buf.truncate(self.buf.len() - self.start);
        }
        self.start = 0;
    }
}

/// Async wrapper around [`crate::dns::DnsCache`]-backed
/// [`crate::pump::tcp_connect`]: the sync resolver/connect runs on the
/// blocking thread pool so the runtime worker is never parked in
/// `getaddrinfo`.
///
/// # Errors
///
/// See [`crate::pump::tcp_connect`].
pub async fn tcp_connect(
    host: crate::addr::Host,
    port: u16,
    timeout: Duration,
    dns: Arc<crate::dns::DnsCache>,
) -> io::Result<TcpStream> {
    let stream =
        tokio::task::spawn_blocking(move || crate::pump::tcp_connect(&host, port, timeout, &dns))
            .await
            .map_err(io::Error::other)??;
    stream.set_nonblocking(true)?;
    TcpStream::from_std(stream)
}

/// Binds a connected UDP socket to `host:port`. Domains resolve through
/// `dns` on the blocking pool and use the first address, because a
/// connected socket filters replies to exactly one peer.
///
/// # Errors
///
/// Resolution failure/timeout or socket creation/bind/connect failure.
pub async fn udp_connect(
    host: crate::addr::Host,
    port: u16,
    timeout: Duration,
    dns: Arc<crate::dns::DnsCache>,
) -> io::Result<UdpSocket> {
    let sock = tokio::task::spawn_blocking(move || {
        let ip = match host {
            crate::addr::Host::Ip(ip) => ip,
            crate::addr::Host::Domain(domain) => {
                let ips = dns.resolve(&domain, timeout)?;
                *ips.first().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses resolved")
                })?
            },
        };
        let addr = std::net::SocketAddr::new(ip, port);
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(addr),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        let bind = if addr.is_ipv4() {
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
        } else {
            std::net::SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
        };
        socket.bind(&bind.into())?;
        socket.connect(&addr.into())?;
        socket.set_nonblocking(true)?;
        Ok::<_, io::Error>(std::net::UdpSocket::from(socket))
    })
    .await
    .map_err(io::Error::other)??;
    UdpSocket::from_std(sock)
}

// ---------------------------------------------------------------------------
// Per-stream pump
// ---------------------------------------------------------------------------

/// How one proxied stream terminated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEnd {
    /// Both directions half-closed cleanly (EOF exchanged both ways).
    Graceful,
    /// Routine teardown (reset, broken pipe, tunnel loss); the static
    /// cause feeds the close log.
    Closed(&'static str),
    /// Unexpected I/O failure worth a warning.
    Fault(String),
}

impl StreamEnd {
    /// Short cause string for logs.
    #[must_use]
    pub fn cause(&self) -> &str {
        match self {
            Self::Graceful => "eof",
            Self::Closed(why) => why,
            Self::Fault(e) => e.as_str(),
        }
    }

    /// Whether this end needs a warning rather than an info line.
    #[must_use]
    pub fn is_fault(&self) -> bool {
        matches!(self, Self::Fault(_))
    }

    /// Clean both-directions half-close: no CLOSE frame is sent on drop.
    #[must_use]
    pub fn is_graceful(&self) -> bool {
        matches!(self, Self::Graceful)
    }
}

/// Outcome of pumping one stream end to end.
#[derive(Debug)]
pub struct PumpOutcome {
    /// Bytes pumped local -> tunnel.
    pub up: u64,
    /// Bytes pumped tunnel -> local.
    pub down: u64,
    /// How the stream ended.
    pub end: StreamEnd,
}

fn classify_io_end(err: &io::Error) -> DirEnd {
    match routine_cause(err.kind()) {
        Some(cause) => DirEnd::Closed(cause),
        None => DirEnd::Fault(err.to_string()),
    }
}

/// How one pump direction terminated.
#[derive(Debug)]
enum DirEnd {
    /// Graceful in-band half-close (EOF sent/received): the sibling may
    /// still be legitimately active, so it is left running.
    Eof,
    /// Routine teardown (reset, broken pipe, tunnel loss); aborts the
    /// sibling — it can never make progress again.
    Closed(&'static str),
    /// Unexpected I/O failure worth a warning; aborts the sibling.
    Fault(String),
}

impl DirEnd {
    /// Whether the sibling direction may legitimately continue.
    fn graceful(&self) -> bool {
        matches!(self, Self::Eof)
    }
}

/// Local -> tunnel direction: wraps chunks in DATA frames, emits EOF on
/// local half-close, CLOSE on local faults. Byte count goes into `bytes`
/// so an aborted task's progress is not lost. Waiting for peer credit and
/// the per-stream outbound budget stalls only this stream.
async fn pump_up(
    mut rd: tokio::net::tcp::OwnedReadHalf,
    stream: StreamId,
    queue: TunnelQueue,
    bytes: Arc<AtomicU64>,
    pool: BufferPool,
) -> DirEnd {
    loop {
        // `read_buf` appends into the pooled allocation's spare capacity:
        // no zero-fill and no per-chunk copy before the frame is queued.
        let mut buf = pool.take(STREAM_CHUNK);
        let read = (&mut rd).take(STREAM_CHUNK as u64).read_buf(&mut buf).await;
        match read {
            Ok(0) => {
                pool.recycle(buf);
                return match queue.send_eof(stream) {
                    Ok(()) => DirEnd::Eof,
                    Err(e) => queue_end(e),
                };
            },
            Ok(n) => {
                bytes.fetch_add(n as u64, Ordering::Relaxed);
                if let Err(e) = queue.send_data(stream, buf).await {
                    return queue_end(e);
                }
            },
            Err(e) => {
                pool.recycle(buf);
                queue.close_stream(stream);
                return classify_io_end(&e);
            },
        }
    }
}

/// Maps a queue refusal onto the routine pump teardown cause.
fn queue_end(e: QueueClosed) -> DirEnd {
    match e {
        QueueClosed::Tunnel => DirEnd::Closed("tunnel closed"),
        QueueClosed::Stream => DirEnd::Closed("stream closed"),
    }
}

/// Tunnel -> local direction: unwraps DATA, returns receive credit as bytes
/// are drained from the mailbox, forwards EOF as a local write-side
/// shutdown, ends on CLOSE or a dead tunnel (channel closed).
async fn pump_down(
    mut wr: tokio::net::tcp::OwnedWriteHalf,
    stream: StreamId,
    mut events: StreamEvents,
    queue: TunnelQueue,
    bytes: Arc<AtomicU64>,
    pool: BufferPool,
) -> DirEnd {
    loop {
        match events.recv().await {
            // The demux dropped the sender: tunnel death or an abortive
            // close it already logged.
            None => return DirEnd::Closed("tunnel closed"),
            Some(StreamEvent::Data(data)) => {
                let written = wr.write_all(&data).await;
                if written.is_ok() {
                    bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                }
                let len = data.len();
                pool.recycle(data);
                if let Err(e) = written {
                    queue.close_stream(stream);
                    return classify_io_end(&e);
                }
                if let Some(credit) = queue.on_consumed(stream, len)
                    && queue
                        .send_control(OutFrame::new(
                            FrameKind::Window,
                            stream,
                            encode_window(credit),
                        ))
                        .await
                        .is_err()
                {
                    return DirEnd::Closed("tunnel closed");
                }
            },
            Some(StreamEvent::Eof) => {
                let _ = wr.shutdown().await;
                return DirEnd::Eof;
            },
            Some(StreamEvent::Close) => return DirEnd::Closed("peer reset"),
        }
    }
}

fn join_dir(r: Result<DirEnd, tokio::task::JoinError>) -> DirEnd {
    match r {
        Ok(end) => end,
        Err(e) if e.is_cancelled() => DirEnd::Closed("aborted"),
        Err(_) => DirEnd::Fault(String::from("stream pump panicked")),
    }
}

/// Pumps one local socket against a mux stream until either side closes.
///
/// Two independent direction tasks (the old two-thread pump's async
/// shape). They MUST be independent: a single task that blocks inside a
/// bounded-send `await` (queue capacity or peer credit) cannot drain the
/// inbound direction meanwhile, which closes a backpressure cycle across
/// both tunnel ends and deadlocks bulk transfers. Coordination mirrors the
/// old `kill_session` contract: a graceful in-band half-close (EOF) leaves
/// the sibling running; any other end aborts it.
///
/// [`StreamEnd::Graceful`] means EOF went both ways; the caller must not
/// send CLOSE afterwards.
#[cfg_attr(feature = "hotpath", hotpath::measure)]
pub async fn pump_stream(
    local: TcpStream,
    stream: StreamId,
    events: StreamEvents,
    queue: TunnelQueue,
    pool: BufferPool,
) -> PumpOutcome {
    let (rd, wr) = local.into_split();
    let up_bytes = Arc::new(AtomicU64::new(0));
    let down_bytes = Arc::new(AtomicU64::new(0));
    let mut up = tokio::spawn(pump_up(
        rd,
        stream,
        queue.clone(),
        Arc::clone(&up_bytes),
        pool.clone(),
    ));
    let mut down = tokio::spawn(pump_down(
        wr,
        stream,
        events,
        queue,
        Arc::clone(&down_bytes),
        pool,
    ));
    let (up_end, down_end) = tokio::select! {
        r = &mut up => {
            let up_end = join_dir(r);
            if up_end.graceful() {
                let down_end = join_dir(down.await);
                (up_end, down_end)
            } else {
                down.abort();
                (up_end, join_dir(down.await))
            }
        },
        r = &mut down => {
            let down_end = join_dir(r);
            if down_end.graceful() {
                let up_end = join_dir(up.await);
                (up_end, down_end)
            } else {
                up.abort();
                (join_dir(up.await), down_end)
            }
        },
    };
    let end = match (up_end, down_end) {
        (DirEnd::Eof, DirEnd::Eof) => StreamEnd::Graceful,
        // The first non-graceful end decides; abort-related seconds are
        // consequences, not causes.
        (DirEnd::Fault(e), _) | (_, DirEnd::Fault(e)) => StreamEnd::Fault(e),
        (DirEnd::Closed(c), _) | (_, DirEnd::Closed(c)) => StreamEnd::Closed(c),
    };
    PumpOutcome {
        up: up_bytes.load(Ordering::Relaxed),
        down: down_bytes.load(Ordering::Relaxed),
        end,
    }
}

/// Whether a UDP socket error is per-datagram loss (an ICMP unreachable
/// surfacing on a connected socket, or an oversized datagram rejected by
/// the kernel) rather than a fatal fault.
fn datagram_error_routine(err: &io::Error) -> bool {
    // Winsock reports an oversized datagram as WSAEMSGSIZE, which std maps
    // to `Uncategorized`.
    #[cfg(windows)]
    if err.raw_os_error() == Some(10040) {
        return true;
    }
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::Interrupted
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
    )
}

/// Local socket -> tunnel direction of a datagram flow: one received
/// datagram becomes one `DATA_DATAGRAM` frame. Oversized datagrams and
/// full-queue drops discard the datagram; the flow stays alive.
async fn pump_datagram_up(
    sock: Arc<UdpSocket>,
    stream: StreamId,
    queue: TunnelQueue,
    pool: BufferPool,
    bytes: Arc<AtomicU64>,
) -> DirEnd {
    loop {
        let mut buf = pool.take(DATAGRAM_RECV_CAP);
        match sock.recv_buf(&mut buf).await {
            Ok(len) if len > MAX_DATAGRAM_PAYLOAD => pool.recycle(buf),
            Ok(len) => {
                bytes.fetch_add(len as u64, Ordering::Relaxed);
                match queue.try_send_datagram(stream, buf) {
                    DatagramSend::Queued | DatagramSend::Dropped => {},
                    DatagramSend::Closed => return DirEnd::Closed("stream closed"),
                }
            },
            Err(e) if datagram_error_routine(&e) => pool.recycle(buf),
            Err(e) => {
                pool.recycle(buf);
                return classify_io_end(&e);
            },
        }
    }
}

/// Tunnel -> local socket direction of a datagram flow: one
/// `DATA_DATAGRAM` frame becomes one sent datagram. A closed stream or a
/// dead tunnel ends the pump.
async fn pump_datagram_down(
    sock: Arc<UdpSocket>,
    mut events: DatagramEvents,
    pool: BufferPool,
    bytes: Arc<AtomicU64>,
) -> DirEnd {
    loop {
        let Some(payload) = events.recv().await else {
            return DirEnd::Closed("stream closed");
        };
        if payload.len() > MAX_DATAGRAM_PAYLOAD {
            pool.recycle(payload);
            continue;
        }
        let sent = sock.send(&payload).await;
        pool.recycle(payload);
        match sent {
            Ok(n) => {
                bytes.fetch_add(n as u64, Ordering::Relaxed);
            },
            Err(e) if datagram_error_routine(&e) => {},
            Err(e) => return classify_io_end(&e),
        }
    }
}

/// Pumps one UDP flow against a connected target socket until either side
/// closes. Datagrams are never fragmented or parked: a full outbound queue
/// or an oversized datagram is dropped, and only this flow is affected.
#[cfg_attr(feature = "hotpath", hotpath::measure)]
pub async fn pump_datagram_stream(
    sock: UdpSocket,
    stream: StreamId,
    events: DatagramEvents,
    queue: TunnelQueue,
    pool: BufferPool,
) -> PumpOutcome {
    let sock = Arc::new(sock);
    let up_bytes = Arc::new(AtomicU64::new(0));
    let down_bytes = Arc::new(AtomicU64::new(0));
    let up = pump_datagram_up(
        Arc::clone(&sock),
        stream,
        queue.clone(),
        pool.clone(),
        Arc::clone(&up_bytes),
    );
    let down = pump_datagram_down(sock, events, pool, Arc::clone(&down_bytes));
    tokio::pin!(up);
    tokio::pin!(down);
    let end = tokio::select! {
        end = &mut up => end,
        end = &mut down => end,
    };
    let end = match end {
        DirEnd::Eof => StreamEnd::Graceful,
        DirEnd::Closed(c) => StreamEnd::Closed(c),
        DirEnd::Fault(e) => StreamEnd::Fault(e),
    };
    PumpOutcome {
        up: up_bytes.load(Ordering::Relaxed),
        down: down_bytes.load(Ordering::Relaxed),
        end,
    }
}

/// Logs a pumped stream's teardown at `info`, escalating to `warn` on a
/// fault. `subject` identifies the owning connection (e.g.
/// `[1.2.3.4:5] stream 7` client-side, `session 0123.. stream 7` server-side).
pub fn log_stream_close(subject: &str, target: &str, o: &PumpOutcome, started: std::time::Instant) {
    let summary = format!(
        "up {} down {} in {} ({})",
        fmt_bytes(o.up),
        fmt_bytes(o.down),
        fmt_duration(started.elapsed()),
        o.end.cause(),
    );
    if let StreamEnd::Fault(fault) = &o.end {
        warn!("{subject} {target} aborted: {summary}, fault: {fault}");
    } else {
        info!("{subject} {target} closed: {summary}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_pool_recycles_capacity() {
        let pool = BufferPool::default();
        let mut buf = pool.take(1024);
        buf.extend_from_slice(&[7u8; 512]);
        let ptr = buf.as_ptr();
        pool.recycle(buf);

        let reused = pool.take(512);
        assert_eq!(reused.as_ptr(), ptr);
        assert_eq!(reused.len(), 0);
        assert!(reused.capacity() >= 1024);

        // Buffers above the frame ceiling are dropped, not retained.
        pool.recycle(Vec::with_capacity(PPP_BUFFER_SIZE + 1));
        let fresh = pool.take(512);
        assert_ne!(fresh.as_ptr(), ptr);
    }

    #[tokio::test]
    async fn route_datagram_drops_at_mailbox_budget_without_aborting() {
        let registry = StreamRegistry::default();
        let queue = TunnelQueue::new(BufferPool::default());
        let mut sink = queue.sink();
        let (tx, mut rx) = datagram_channel();
        registry
            .lock()
            .unwrap()
            .insert(1, StreamChannel::Datagram(tx));

        // Byte-budget overflow drops the new datagram; the flow stays
        // registered and no CLOSE is bounced.
        route_datagram(&registry, 1, vec![0xaa; DATAGRAM_QUEUE_MAX], &queue);
        route_datagram(&registry, 1, vec![0xbb], &queue);
        assert!(registry.lock().unwrap().contains_key(&1));
        assert!(sink.try_next().is_none(), "no CLOSE bounced");
        assert_eq!(rx.recv().await.unwrap().len(), DATAGRAM_QUEUE_MAX);

        // Unknown stream datagrams are dropped silently as well.
        route_datagram(&registry, 99, vec![0xcc], &queue);
        assert!(sink.try_next().is_none());
    }

    #[tokio::test]
    async fn route_stream_aborts_only_the_stalled_stream() {
        let registry = StreamRegistry::default();
        let queue = TunnelQueue::new(BufferPool::default());
        let mut sink = queue.sink();
        let (stalled_tx, mut stalled_rx) = stream_channel();
        let (live_tx, mut live_rx) = stream_channel();
        registry
            .lock()
            .unwrap()
            .insert(1, StreamChannel::Tcp(stalled_tx));
        registry
            .lock()
            .unwrap()
            .insert(2, StreamChannel::Tcp(live_tx));
        queue.open_stream(1);
        queue.open_stream(2);

        // Fill stream 1 to its byte budget, then one more frame aborts it
        // without parking the demux or touching stream 2.
        route_stream(
            &registry,
            1,
            StreamEvent::Data(vec![1; STREAM_QUEUE_MAX]),
            &queue,
        );
        assert!(sink.try_next().is_none(), "first frame is accepted");
        route_stream(&registry, 1, StreamEvent::Data(vec![2]), &queue);

        assert!(registry.lock().unwrap().get(&1).is_none());
        let close = sink.try_next().expect("stalled stream CLOSE");
        assert_eq!(
            close.header.as_slice(),
            FrameHeader::new(FrameKind::Close, 1).as_slice()
        );
        // The aborted consumer discards its queued backlog.
        assert!(stalled_rx.recv().await.is_none());

        route_stream(&registry, 2, StreamEvent::Eof, &queue);
        assert!(matches!(live_rx.recv().await, Some(StreamEvent::Eof)));
        assert!(sink.try_next().is_none(), "no CLOSE for the live stream");
    }
}
