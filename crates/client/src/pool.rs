//! Mux tunnel pool (B8): a few long-lived tunnels to the server, kept hot
//! by a background maintainer; every SOCKS CONNECT opens a mux stream on
//! the least-loaded tunnel instead of paying a TCP connect + handshake
//! per request.
//!
//! The pool is carrier-agnostic: a [`TunnelDialer`] produces the carrier
//! halves of one tunnel. [`PlainDialer`] dials single-socket nextppp
//! tunnels (the latency path); [`crate::bond::BondDialer`] builds
//! link-aggregated channels (the bandwidth path). Pool lifecycle and
//! assignment logic are identical for both.
//!
//! Tradeoff (see `docs/extreme-network-optimization.md`): pooling removes
//! the per-connect ~3 RTT setup tax and the thread/fd cost of bursty
//! connects, but streams on one tunnel share its loss fate (HOL).
//! `pool_size` + least-loaded assignment bounds the blast radius, and a
//! dead tunnel fails only its own streams while the maintainer dials a
//! replacement. When every pool tunnel sits at `max_streams`, new streams
//! ride dedicated overflow tunnels: bursts beyond pool capacity degrade
//! to the per-connect dial cost, never to an error. `pool_size = 0`
//! disables pooling: one dedicated tunnel per CONNECT (full loss
//! isolation, the pre-mux behavior).
//!
//! Lifecycle: `Tunnel::mark_dead` (reader task carrier failure, mux idle
//! timeout or a failed OPEN send) flips `alive`, fails every pending OPEN
//! (dropping the oneshot senders) and every live stream (dropping the
//! event senders), then wakes the maintainer to refill. All of it is
//! idempotent via `AtomicBool::swap`.

use std::{
    any::Any,
    collections::HashMap,
    future::Future,
    io::Write as _,
    net::TcpStream,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::Context;
use nextppp_common::{
    Endpoint,
    addr::ProxyAddr,
    flow::TunnelQueue,
    fmt_duration,
    mux::{CONTROL_STREAM, FrameHeader, FrameKind, REPLY_OK, StreamId, StreamMode, decode_window},
    pump,
    tunnel::{
        BufferPool, DatagramEvents, FrameReader, OutFrame, StreamChannel, StreamEvent,
        StreamEvents, StreamRegistry, TxWire, datagram_channel, route_datagram, route_stream,
        run_writer, stream_channel,
    },
};
use nextppp_core::{Session, SessionRole, Transmission};
use spdlog::prelude::*;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, oneshot},
};

use crate::ClientRuntime;

/// Stream id used for the OPEN pipelined into a dedicated dial's
/// handshake: the first id [`Tunnel::alloc_stream`] hands out on a fresh
/// tunnel.
const PIPELINED_STREAM: StreamId = 1;

/// Delay between pool refill rounds while dials keep failing.
const DIAL_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Idle sweep interval: re-checks pool liveness when nothing notified.
const MAINTAIN_IDLE_SLEEP: Duration = Duration::from_secs(30);

/// Empty-pool wait re-check tick (see [`Pool::open_stream`]).
const POOL_RECHECK: Duration = Duration::from_millis(200);

/// The server answered REPLY REFUSED: the target itself is unreachable
/// from the server — a deterministic verdict that redialing cannot change.
#[derive(Debug, thiserror::Error)]
#[error("server refused connection to {0}")]
struct RefusedTarget(String);

/// Stream OPEN pipelined into a dedicated tunnel's handshake.
pub struct OpenRequest {
    /// Target address.
    pub addr: ProxyAddr,
    /// Stream mode; selects OPEN vs OPEN_DATAGRAM.
    pub mode: StreamMode,
}

/// Stream registered before a tunnel's reader starts because its OPEN was
/// pipelined into the dial handshake.
#[derive(Debug, Clone, Copy)]
pub struct PipelinedStream {
    /// Stream id on the new tunnel.
    pub sid: StreamId,
    /// Stream mode of the pipelined OPEN.
    pub mode: StreamMode,
}

/// One dialed tunnel: the carrier halves, the mux wire framing and the
/// lifecycle hooks the pool cannot know about.
pub struct TunnelEnds<R, W> {
    /// Shared payload buffer pool of the tunnel.
    pub pool: BufferPool,
    /// Carrier read half wrapped in its mux frame reader.
    pub reader: FrameReader<R>,
    /// Mux wire framing of the carrier (session or length-prefix).
    pub writer: TxWire,
    /// Carrier write half.
    pub write: W,
    /// Tunnel identity for logs (session id or aggregated connection id).
    pub id: u128,
    /// Runs once when the tunnel is killed (e.g. aggregator termination).
    pub teardown: Option<Box<dyn FnOnce() + Send>>,
    /// Dialer-private state kept for the tunnel's lifetime (e.g. the bond
    /// link controller used by link top-up).
    pub ctx: Option<Box<dyn Any + Send + Sync>>,
    /// Stream whose OPEN was pipelined into the dial handshake: the frame
    /// is already on the wire, so the tunnel registers the stream before
    /// its reader starts.
    pub pipelined: Option<PipelinedStream>,
}

/// Pool parameters that differ per inbound (plain vs bond).
#[derive(Clone)]
pub struct PoolParams {
    /// Long-lived tunnels kept hot.
    pub pool_size: u32,
    /// Streams a tunnel may carry before another is preferred.
    pub max_streams: u32,
}

/// Produces the carrier of one mux tunnel; the pool owns the lifecycle
/// around it.
pub trait TunnelDialer: Send + Sync + 'static {
    /// Carrier read half.
    type R: AsyncRead + Unpin + Send + 'static;
    /// Carrier write half.
    type W: AsyncWrite + Unpin + Send + 'static;

    /// Dials one tunnel, including any per-tunnel retries. `open` is the
    /// stream this tunnel is dialed for (dedicated and overflow dials):
    /// single-socket dialers pipeline that stream's OPEN into the handshake
    /// and report it in [`TunnelEnds::pipelined`]. Warm pool dials pass
    /// `None`.
    fn dial(
        &self,
        rt: &Arc<ClientRuntime>,
        open: Option<OpenRequest>,
    ) -> impl Future<Output = anyhow::Result<TunnelEnds<Self::R, Self::W>>> + Send;

    /// Best-effort upkeep of one live tunnel (bond links topped up toward
    /// the configured count). Called by the maintainer on its rounds.
    fn maintain_tunnel(
        &self,
        _rt: &Arc<ClientRuntime>,
        _tunnel: &Arc<Tunnel>,
    ) -> impl Future<Output = ()> + Send {
        async {}
    }
}

/// Plain single-socket tunnel dialer (latency path).
pub struct PlainDialer;

impl TunnelDialer for PlainDialer {
    type R = tokio::net::tcp::OwnedReadHalf;
    type W = tokio::net::tcp::OwnedWriteHalf;

    async fn dial(
        &self,
        rt: &Arc<ClientRuntime>,
        open: Option<OpenRequest>,
    ) -> anyhow::Result<TunnelEnds<Self::R, Self::W>> {
        let pipelined = open.as_ref().map(|o| PipelinedStream {
            sid: PIPELINED_STREAM,
            mode: o.mode,
        });
        let (session, io) = dial(rt, open).await?;
        let id = session.session_id();
        io.set_nonblocking(true).context("nonblocking mode")?;
        let sock = tokio::net::TcpStream::from_std(io).context("tunnel stream from_std")?;
        let (stx, srx) = session.split();
        let (rh, wh) = sock.into_split();
        let pool = BufferPool::default();
        Ok(TunnelEnds {
            reader: FrameReader::new(srx, rh, pool.clone()),
            writer: TxWire::Session(Box::new(stx)),
            write: wh,
            pool,
            id,
            teardown: None,
            ctx: None,
            pipelined,
        })
    }
}

/// Pool of mux tunnels plus the notifications that coordinate waiters.
pub struct Pool<D: TunnelDialer> {
    rt: Arc<ClientRuntime>,
    dialer: Arc<D>,
    params: PoolParams,
    inner: Arc<PoolInner>,
}

struct PoolInner {
    tunnels: Mutex<Vec<Arc<Tunnel>>>,
    /// Dials currently in flight; counted alongside live tunnels so
    /// concurrent refill rounds cannot overshoot `pool_size`.
    dialing: AtomicU32,
    /// A tunnel joined the pool (open_stream waiters wake up).
    added: Notify,
    /// A tunnel died (the maintainer wakes up to refill). Notified with
    /// `notify_one`, which stores a permit: `notify_waiters` would lose
    /// deaths that happen between the maintainer's loop iterations and
    /// stall refills until the idle sweep.
    died: Notify,
}

impl<D: TunnelDialer> Clone for Pool<D> {
    fn clone(&self) -> Self {
        Self {
            rt: Arc::clone(&self.rt),
            dialer: Arc::clone(&self.dialer),
            params: self.params.clone(),
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<D: TunnelDialer> Pool<D> {
    /// Creates the pool and spawns its maintainer (unless pooling is
    /// disabled with `pool_size = 0`). Must be called on the runtime.
    #[must_use]
    pub fn new(rt: &Arc<ClientRuntime>, dialer: D, params: PoolParams) -> Self {
        let pool = Self {
            rt: Arc::clone(rt),
            dialer: Arc::new(dialer),
            params,
            inner: Arc::new(PoolInner {
                tunnels: Mutex::new(Vec::new()),
                dialing: AtomicU32::new(0),
                added: Notify::new(),
                died: Notify::new(),
            }),
        };
        if pool.params.pool_size > 0 {
            tokio::spawn(maintain(
                Arc::clone(&pool.inner),
                Arc::clone(rt),
                Arc::clone(&pool.dialer),
                pool.params.clone(),
            ));
        }
        pool
    }

    /// Opens a mux stream to `addr`: picks the least-loaded live tunnel,
    /// waits for the maintainer when the pool is empty, dials a dedicated
    /// tunnel when the pool is saturated or pooling is disabled.
    ///
    /// Budgets are per phase, each a full `connect_timeout`: waiting for a
    /// pool tunnel, dialing (with retries) and the OPEN/REPLY exchange
    /// never eat into each other. A single shared deadline made every
    /// slow-recovered dial (blackholed first attempt, retry succeeds) fail
    /// with a fake REPLY timeout — the dial had already spent the whole
    /// budget.
    ///
    /// # Errors
    ///
    /// Target refused by the server, or no usable tunnel within
    /// `connect_timeout`.
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub async fn open_stream(&self, addr: &ProxyAddr) -> anyhow::Result<Stream> {
        let (tunnel, sid, io) = self.open_inner(addr, StreamMode::Tcp).await?;
        let StreamIo::Tcp(events) = io else {
            unreachable!("TCP open returned a datagram stream");
        };
        Ok(Stream {
            core: StreamCore::new(sid, tunnel),
            events,
        })
    }

    /// Opens a datagram flow to `addr` on the same pooled/overflow tunnel
    /// selection as [`Self::open_stream`].
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub async fn open_datagram(&self, addr: &ProxyAddr) -> anyhow::Result<DatagramStream> {
        let (tunnel, sid, io) = self.open_inner(addr, StreamMode::Datagram).await?;
        let StreamIo::Datagram(events) = io else {
            unreachable!("datagram open returned a TCP stream");
        };
        Ok(DatagramStream {
            core: StreamCore::new(sid, tunnel),
            events,
        })
    }

    /// Server-domain DNS cache shared by dials and client-side UDP target
    /// resolution.
    pub(crate) fn dns(&self) -> Arc<nextppp_common::dns::DnsCache> {
        Arc::clone(&self.rt.dns)
    }

    /// Connect/handshake timeout toward the server.
    pub(crate) fn connect_timeout(&self) -> Duration {
        self.rt.connect_timeout
    }

    /// Shared open path for both stream modes: pick a pool tunnel, wait for
    /// the maintainer when the pool is empty, dial a dedicated overflow
    /// tunnel when the pool is saturated or disabled, then await OPEN's
    /// REPLY.
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    async fn open_inner(
        &self,
        addr: &ProxyAddr,
        mode: StreamMode,
    ) -> anyhow::Result<(Arc<Tunnel>, StreamId, StreamIo)> {
        if self.params.pool_size == 0 {
            return self.open_dedicated(addr, mode).await;
        }
        // The pool-wait phase is bounded once, from entry; every dial and
        // OPEN exchange below carries a budget of its own.
        let wait_deadline = Instant::now() + self.rt.connect_timeout;
        loop {
            let Some(tunnel) = self.pick() else {
                if self.any_live() {
                    // Every live tunnel is at max_streams. Serve this
                    // stream on a dedicated overflow tunnel instead of
                    // stalling for the whole budget and failing: bursts
                    // beyond pool capacity degrade to the per-connect dial
                    // cost, never to an error.
                    debug!("pool saturated; opening a dedicated overflow tunnel");
                    return self.open_dedicated(addr, mode).await;
                }
                // Pool empty: kick the maintainer (it may be idling) and
                // wait for a tunnel to arrive.
                self.inner.died.notify_one();
                let remaining = wait_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    anyhow::bail!(
                        "no pool tunnel to {} within {}",
                        self.rt.endpoints.summary(),
                        fmt_duration(self.rt.connect_timeout),
                    );
                }
                // notified() can miss a push between pick() and its first
                // poll (notify_waiters stores no permit); the tick
                // re-checks the pool so the wait is bounded-correct.
                tokio::select! {
                    () = self.inner.added.notified() => {},
                    () = tokio::time::sleep(POOL_RECHECK.min(remaining)) => {},
                }
                continue;
            };
            match tunnel.open_mode(addr, self.rt.connect_timeout, mode).await {
                Ok((sid, io)) => return Ok((tunnel, sid, io)),
                // Tunnel died mid-open: drop it and try another one.
                Err(e) if !tunnel.alive() => {
                    self.inner
                        .tunnels
                        .lock()
                        .unwrap()
                        .retain(|t| !Arc::ptr_eq(t, &tunnel));
                    debug!("pool tunnel {:016x} dropped during open: {e:#}", tunnel.id);
                },
                Err(e) => return Err(e),
            }
        }
    }

    /// Dials a tunnel dedicated to this one stream (pooling disabled or
    /// pool saturated) and awaits its OPEN verdict. Dedicated tunnels die
    /// with their single stream.
    async fn open_dedicated(
        &self,
        addr: &ProxyAddr,
        mode: StreamMode,
    ) -> anyhow::Result<(Arc<Tunnel>, StreamId, StreamIo)> {
        let ends = self
            .dialer
            .dial(
                &self.rt,
                Some(OpenRequest {
                    addr: addr.clone(),
                    mode,
                }),
            )
            .await?;
        let (tunnel, pipelined) = spawn_tunnel(ends, Weak::new());
        let opened = match pipelined {
            Some(open) => {
                tunnel
                    .open_pipelined(open, addr, self.rt.connect_timeout)
                    .await
            },
            None => tunnel.open_mode(addr, self.rt.connect_timeout, mode).await,
        };
        match opened {
            Ok((sid, io)) => Ok((tunnel, sid, io)),
            Err(e) => {
                // Refused target, REPLY timeout or tunnel death: nothing
                // will ever use this tunnel again, and the server cannot
                // close it for us — tear it down or its reader/writer
                // tasks and socket park until process exit.
                tunnel.kill();
                Err(e)
            },
        }
    }

    /// Live tunnel with the fewest in-flight bytes and stream capacity
    /// left. The stream cap is hard; load only orders eligible tunnels.
    fn pick(&self) -> Option<Arc<Tunnel>> {
        pick_tunnel(&self.inner.tunnels.lock().unwrap(), self.params.max_streams)
    }

    /// Whether the pool still holds a live tunnel. `pick` returning `None`
    /// plus this being true means the pool is saturated (every live tunnel
    /// at `max_streams`); false means it is empty and the maintainer must
    /// refill it.
    fn any_live(&self) -> bool {
        self.inner.tunnels.lock().unwrap().iter().any(|t| t.alive())
    }
}

/// Selects the live tunnel with the fewest in-flight bytes below the hard
/// stream cap.
fn pick_tunnel(tunnels: &[Arc<Tunnel>], max_streams: u32) -> Option<Arc<Tunnel>> {
    tunnels
        .iter()
        .filter(|t| t.alive() && t.streams.load(Ordering::Relaxed) < max_streams)
        .min_by_key(|t| (t.load_bytes(), t.streams.load(Ordering::Relaxed)))
        .cloned()
}

/// One mux tunnel: the outbound scheduler, the OPEN waiters and the live
/// stream registry shared with the reader task.
pub struct Tunnel {
    /// Server-assigned session id (log correlation).
    id: u128,
    /// Shared payload buffer pool of this tunnel's streams.
    buffers: BufferPool,
    /// Outbound scheduler and per-stream flow state.
    queue: TunnelQueue,
    registry: StreamRegistry,
    pending: Mutex<HashMap<StreamId, oneshot::Sender<bool>>>,
    next_stream: AtomicU32,
    /// Open streams; drives least-loaded assignment and the per-tunnel cap.
    streams: AtomicU32,
    alive: AtomicBool,
    /// Reader task handle; dedicated tunnels abort it when their stream
    /// ends. Pooled tunnels are reaped by the maintainer instead.
    reader: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Runs when the tunnel is killed (aggregator teardown).
    teardown: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Dialer-private state (see [`TunnelEnds::ctx`]).
    pub ctx: Mutex<Option<Box<dyn Any + Send + Sync>>>,
    /// Back-reference for death notification (`Weak::new()` on dedicated
    /// tunnels, which are never pooled).
    pool: Weak<PoolInner>,
}

/// A stream whose OPEN was sent during the dial handshake, registered
/// before the tunnel reader started so its REPLY cannot race the lookup.
struct PipelinedOpen {
    sid: StreamId,
    reply: oneshot::Receiver<bool>,
    io: StreamIo,
}

/// Initial mailbox of a newly registered stream, typed by its mode.
enum StreamIo {
    Tcp(StreamEvents),
    Datagram(DatagramEvents),
}

/// Releases a registered stream if its open future is dropped before the
/// REPLY verdict (e.g. a caller task aborted mid-open).
struct OpenGuard<'a> {
    tunnel: &'a Arc<Tunnel>,
    sid: StreamId,
    armed: bool,
}

impl OpenGuard<'_> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for OpenGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.tunnel.unregister(self.sid);
            self.tunnel.queue.close_stream(self.sid);
        }
    }
}

impl Tunnel {
    /// Whether the tunnel still serves streams (set false by `mark_dead`).
    pub(crate) fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    /// Idempotent teardown: fail pending OPENs and live streams, wake the
    /// maintainer. See the module docs.
    fn mark_dead(&self) {
        if !self.alive.swap(false, Ordering::Relaxed) {
            return;
        }
        self.pending.lock().unwrap().clear();
        self.registry.lock().unwrap().clear();
        if let Some(pool) = self.pool.upgrade() {
            pool.died.notify_one();
        }
    }

    /// Immediate teardown for tunnels that must not outlive their purpose:
    /// [`Self::mark_dead`], the dialer teardown hook, then abort the
    /// reader task. The tunnel struct dies with its last Arc; dropping it
    /// drops the outbound channel, which ends the writer with a socket
    /// shutdown — so the connection closes without any further help.
    /// Idempotent.
    fn kill(&self) {
        self.mark_dead();
        if let Some(teardown) = self.teardown.lock().unwrap().take() {
            teardown();
        }
        if let Some(reader) = self.reader.lock().unwrap().take() {
            reader.abort();
        }
    }

    fn alloc_stream(&self) -> StreamId {
        // Stream id 0 is reserved for tunnel control frames (PING/PONG).
        loop {
            let id = self
                .next_stream
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            if id != CONTROL_STREAM {
                return id;
            }
        }
    }

    /// Removes the pending-OPEN waiter, the mailbox sender and the stream
    /// load slot. Queue flow state is released by the caller according to
    /// how the stream ended ([`TunnelQueue::finish_stream`] vs
    /// [`TunnelQueue::remove_stream`]).
    fn unregister(&self, sid: StreamId) {
        self.pending.lock().unwrap().remove(&sid);
        self.registry.lock().unwrap().remove(&sid);
        self.streams.fetch_sub(1, Ordering::Relaxed);
    }

    /// In-flight bytes of this tunnel: outbound DATA not yet consumed by
    /// the peer (queued or already in the carrier pipe) plus bytes still
    /// queued in the streams' inbound mailboxes. Drives least-loaded pool
    /// selection ahead of the raw stream-count cap.
    fn load_bytes(&self) -> usize {
        let inbound: usize = self
            .registry
            .lock()
            .unwrap()
            .values()
            .map(StreamChannel::queued_bytes)
            .sum();
        self.queue.in_flight_bytes() + inbound
    }

    /// Registers a stream slot; the demux may deliver frames for `sid` as
    /// soon as the entry exists.
    fn register_stream(
        self: &Arc<Tunnel>,
        sid: StreamId,
        mode: StreamMode,
    ) -> (oneshot::Receiver<bool>, StreamIo) {
        let (reply_tx, reply_rx) = oneshot::channel();
        let (io, chan) = match mode {
            StreamMode::Tcp => {
                let (tx, rx) = stream_channel();
                self.queue.open_stream(sid);
                (StreamIo::Tcp(rx), StreamChannel::Tcp(tx))
            },
            StreamMode::Datagram => {
                let (tx, rx) = datagram_channel();
                self.queue.open_datagram_stream(sid);
                (StreamIo::Datagram(rx), StreamChannel::Datagram(tx))
            },
        };
        self.pending.lock().unwrap().insert(sid, reply_tx);
        self.registry.lock().unwrap().insert(sid, chan);
        self.streams.fetch_add(1, Ordering::Relaxed);
        (reply_rx, io)
    }

    /// Resolves a registered stream's REPLY under `deadline`: a refused,
    /// dead or timed-out open fails and the caller's [`OpenGuard`] releases
    /// the registration.
    async fn await_reply(
        self: &Arc<Tunnel>,
        sid: StreamId,
        reply_rx: oneshot::Receiver<bool>,
        addr: &ProxyAddr,
        deadline: Instant,
    ) -> anyhow::Result<()> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, reply_rx).await {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => {
                Err(RefusedTarget(format!("{}:{}", addr.host.to_display(), addr.port)).into())
            },
            // Pending waiters are dropped by mark_dead: the tunnel is dead.
            Ok(Err(_)) => anyhow::bail!("tunnel {:016x} died while opening stream {sid}", self.id),
            Err(_) => anyhow::bail!(
                "stream {sid} to {}:{}: REPLY timed out",
                addr.host.to_display(),
                addr.port,
            ),
        }
    }

    /// Sends OPEN/OPEN_DATAGRAM and waits for the server's REPLY under a
    /// budget of `budget` starting now (see [`Pool::open_stream`] for why
    /// the budget is per exchange).
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    async fn open_mode(
        self: &Arc<Tunnel>,
        addr: &ProxyAddr,
        budget: Duration,
        mode: StreamMode,
    ) -> anyhow::Result<(StreamId, StreamIo)> {
        let deadline = Instant::now() + budget;
        let sid = self.alloc_stream();
        let (reply_rx, io) = self.register_stream(sid, mode);
        let mut guard = OpenGuard {
            tunnel: self,
            sid,
            armed: true,
        };

        let mut payload = Vec::new();
        addr.encode_into(&mut payload);
        if self
            .queue
            .send_control(OutFrame::new(mode.open_kind(), sid, payload))
            .await
            .is_err()
        {
            self.mark_dead();
            anyhow::bail!("tunnel {:016x} closed before OPEN", self.id);
        }
        self.await_reply(sid, reply_rx, addr, deadline).await?;
        guard.disarm();
        Ok((sid, io))
    }

    /// Awaits the REPLY of a stream whose OPEN already crossed the wire
    /// during the dial handshake (see [`PipelinedOpen`]).
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    async fn open_pipelined(
        self: &Arc<Tunnel>,
        open: PipelinedOpen,
        addr: &ProxyAddr,
        budget: Duration,
    ) -> anyhow::Result<(StreamId, StreamIo)> {
        let deadline = Instant::now() + budget;
        let mut guard = OpenGuard {
            tunnel: self,
            sid: open.sid,
            armed: true,
        };
        self.await_reply(open.sid, open.reply, addr, deadline)
            .await?;
        guard.disarm();
        Ok((open.sid, open.io))
    }
}

/// Shared lifecycle of one live mux stream: unregisters on drop and sends
/// `CLOSE` unless the TCP pump marked the exchange graceful; dedicated
/// tunnels are torn down with their last stream.
struct StreamCore {
    sid: StreamId,
    tunnel: Arc<Tunnel>,
    graceful: bool,
}

impl StreamCore {
    fn new(sid: StreamId, tunnel: Arc<Tunnel>) -> Self {
        Self {
            sid,
            tunnel,
            graceful: false,
        }
    }

    #[must_use]
    fn sid(&self) -> StreamId {
        self.sid
    }

    #[must_use]
    fn queue(&self) -> TunnelQueue {
        self.tunnel.queue.clone()
    }

    #[must_use]
    fn buffer_pool(&self) -> BufferPool {
        self.tunnel.buffers.clone()
    }
}

impl Drop for StreamCore {
    fn drop(&mut self) {
        self.tunnel.unregister(self.sid);
        if self.graceful {
            self.tunnel.queue.finish_stream(self.sid);
        } else {
            self.tunnel.queue.close_stream(self.sid);
        }
        // Dedicated tunnels (no pool back-reference) die with their stream.
        if self.tunnel.pool.strong_count() == 0 {
            self.tunnel.kill();
        }
    }
}

/// A live TCP mux stream on a pool tunnel. Drop closes it: `CLOSE` unless
/// the pump marked the exchange graceful (EOF both ways).
pub struct Stream {
    core: StreamCore,
    /// Incoming events from the tunnel demux (moved into the pump).
    pub events: StreamEvents,
}

impl Stream {
    /// Stream id within the tunnel.
    #[must_use]
    pub fn sid(&self) -> StreamId {
        self.core.sid()
    }

    /// Outbound scheduler handle of the owning tunnel.
    #[must_use]
    pub fn queue(&self) -> TunnelQueue {
        self.core.queue()
    }

    /// Shared payload buffer pool of the owning tunnel.
    #[must_use]
    pub fn buffer_pool(&self) -> BufferPool {
        self.core.buffer_pool()
    }

    /// Moves the event receiver out for the pump (the stream handle stays
    /// in charge of deregistration).
    #[must_use]
    pub fn take_events(&mut self) -> StreamEvents {
        // The placeholder channel is never used: the pump owns the real
        // receiver for the rest of the stream's life.
        let (_, placeholder) = stream_channel();
        std::mem::replace(&mut self.events, placeholder)
    }

    /// Marks a clean both-directions close; suppresses the drop-time CLOSE.
    pub fn mark_graceful(&mut self) {
        self.core.graceful = true;
    }
}

/// A live UDP datagram flow on a pool tunnel. Drop always closes the flow
/// (`CLOSE`): datagrams have no graceful half-close.
pub struct DatagramStream {
    core: StreamCore,
    events: DatagramEvents,
}

impl DatagramStream {
    /// Stream id within the tunnel.
    #[must_use]
    pub fn sid(&self) -> StreamId {
        self.core.sid()
    }

    /// Outbound scheduler handle of the owning tunnel.
    #[must_use]
    pub fn queue(&self) -> TunnelQueue {
        self.core.queue()
    }

    /// Shared payload buffer pool of the owning tunnel.
    #[must_use]
    pub fn buffer_pool(&self) -> BufferPool {
        self.core.buffer_pool()
    }

    /// Moves the datagram receiver out for the flow pump.
    #[must_use]
    pub fn take_events(&mut self) -> DatagramEvents {
        let (_, placeholder) = datagram_channel();
        std::mem::replace(&mut self.events, placeholder)
    }
}

/// Dials one tunnel with `connect_retries` attempts on routine transport
/// failures (each attempt a fresh TCP connection to a rotated endpoint;
/// DNS hits the per-domain cache). The whole dial phase is capped at
/// `connect_timeout * (connect_retries + 1)` so the dialing task and its
/// slot are never pinned indefinitely; each attempt still carries a full
/// `connect_timeout` budget of its own (see [`Pool::open_stream`] on
/// per-phase budgets).
async fn dial(
    rt: &Arc<ClientRuntime>,
    open: Option<OpenRequest>,
) -> anyhow::Result<(Session, TcpStream)> {
    let deadline = Instant::now() + rt.connect_timeout * (rt.connect_retries + 1);
    dial_endpoint(rt, deadline, SessionRole::MuxTunnel, open).await
}

/// Shared dial body: retries routine failures toward the shared endpoint
/// pool under one whole-phase `deadline`, requesting `role` in the
/// handshake (plain mux tunnel or bond link; the server answers the role
/// in its echo). `open` optionally pipelines that target's OPEN frame
/// into the handshake flight.
pub(crate) async fn dial_endpoint(
    rt: &Arc<ClientRuntime>,
    deadline: Instant,
    role: SessionRole,
    open: Option<OpenRequest>,
) -> anyhow::Result<(Session, TcpStream)> {
    let rt = Arc::clone(rt);
    tokio::task::spawn_blocking(move || dial_sync(&rt, deadline, role, open.as_ref()))
        .await
        .context("dial task join")?
}

fn dial_sync(
    rt: &ClientRuntime,
    deadline: Instant,
    role: SessionRole,
    open: Option<&OpenRequest>,
) -> anyhow::Result<(Session, TcpStream)> {
    let mut attempt = 0u32;
    let mut last: Option<anyhow::Error> = None;
    while Instant::now() < deadline {
        let endpoint = rt.endpoints.select(Instant::now());
        match dial_once(rt, &endpoint, deadline, role, open) {
            Ok(v) => {
                rt.endpoints.record_success(&endpoint);
                return Ok(v);
            },
            Err(e) => {
                let routine = retryable(&e);
                if routine {
                    rt.endpoints.record_failure(&endpoint, Instant::now());
                }
                if attempt >= rt.connect_retries || !routine {
                    return Err(e);
                }
                attempt += 1;
                debug!(
                    "tunnel dial to {endpoint} failed ({e:#}); retry {attempt}/{}",
                    rt.connect_retries,
                );
                last = Some(e);
            },
        }
    }
    // The deadline passed before another attempt fits.
    Err(last.unwrap_or_else(|| {
        anyhow::anyhow!("dial deadline exceeded for {}", rt.endpoints.summary())
    }))
    .context("dial deadline exceeded")
}

fn dial_once(
    rt: &ClientRuntime,
    endpoint: &Endpoint,
    deadline: Instant,
    role: SessionRole,
    open: Option<&OpenRequest>,
) -> anyhow::Result<(Session, TcpStream)> {
    dial_once_inner(rt, endpoint, deadline, role, open)
        .with_context(|| format!("dial endpoint {endpoint}"))
}

fn dial_once_inner(
    rt: &ClientRuntime,
    endpoint: &Endpoint,
    deadline: Instant,
    role: SessionRole,
    open: Option<&OpenRequest>,
) -> anyhow::Result<(Session, TcpStream)> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(anyhow::anyhow!(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "dial deadline exceeded",
        )));
    }
    // One full `connect_timeout` per attempt, clamped to the remaining
    // whole-phase budget: a blackholed first attempt must leave room for
    // its retries (per-phase budgets, see [`Pool::open_stream`]), and the
    // clamp bounds the whole dial phase.
    let budget = remaining.min(rt.connect_timeout);
    let started = Instant::now();
    let stream =
        pump::tcp_connect_tuned(&endpoint.host, endpoint.port, budget, &rt.dns, &rt.socket)
            .context("tcp connect")?;
    pump::nodelay(&stream);
    // Bound the whole handshake exchange by the per-attempt budget.
    stream.set_read_timeout(Some(budget))?;
    stream.set_write_timeout(Some(budget))?;
    let mut tx = Transmission::new(stream, Arc::clone(&rt.server_key));
    match open {
        // Dedicated dial: the OPEN of the stream this tunnel is being
        // dialed for flies with the handshake. The tx cipher is already
        // data-plane after the send phase, so the frame is encrypted and
        // written before the server's handshake reply is read (one RTT
        // saved). Canary/role validation still runs in the confirm phase
        // before any REPLY is consumed.
        Some(open) => {
            tx.handshake_client_send(role)
                .context("nextppp handshake")?;
            let mut payload = Vec::new();
            open.addr.encode_into(&mut payload);
            let mut wire = Vec::new();
            tx.encrypt_into_prefixed(
                &mut wire,
                FrameHeader::new(open.mode.open_kind(), PIPELINED_STREAM).as_slice(),
                &payload,
            )
            .context("encrypt pipelined OPEN")?;
            tx.io_mut()
                .write_all(&wire)
                .context("write pipelined OPEN")?;
            tx.handshake_client_confirm().context("nextppp handshake")?;
        },
        // Warm pool dial: no stream yet, combined handshake.
        None => {
            tx.handshake_client(role).context("nextppp handshake")?;
        },
    }
    // Data plane: no socket timeouts; the mux heartbeat detects a dead
    // peer in single-digit seconds, kernel keepalive (set by
    // `tcp_connect`) is the TCP-level backstop.
    tx.io_mut().set_read_timeout(None)?;
    tx.io_mut().set_write_timeout(None)?;
    let sid = tx.session_id();
    debug!(
        "pool tunnel {sid:016x} to {endpoint} handshaked in {}",
        fmt_duration(started.elapsed()),
    );
    Ok(tx.into_session())
}

/// Whether a failed dial attempt is worth retrying with a fresh TCP
/// connection: routine transport teardown (RST, timeout, refused SYN) is;
/// misconfiguration (`FlagsMismatch`) is deterministic and must not burn
/// retries.
fn retryable(err: &anyhow::Error) -> bool {
    if pump::is_clean_close(err) {
        return true;
    }
    // A SYN answered with RST surfaces as ECONNREFUSED (connect), which
    // `is_clean_close` deliberately does not classify as routine teardown.
    err.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
    })
}

/// Splits dialed tunnel ends into the writer/reader task pair of a tunnel.
/// A pipelined OPEN stream is registered before the reader starts (its
/// REPLY may already be buffered on the socket) and returned to the
/// caller awaiting the verdict.
fn spawn_tunnel<R, W>(
    ends: TunnelEnds<R, W>,
    pool: Weak<PoolInner>,
) -> (Arc<Tunnel>, Option<PipelinedOpen>)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let TunnelEnds {
        pool: buffers,
        reader,
        writer: wire,
        write,
        id,
        teardown,
        ctx,
        pipelined,
    } = ends;
    let queue = TunnelQueue::new(buffers.clone());
    let writer = tokio::spawn(run_writer(wire, write, queue.sink(), buffers.clone()));
    let tunnel = Arc::new(Tunnel {
        id,
        buffers,
        queue,
        registry: Mutex::new(HashMap::new()),
        pending: Mutex::new(HashMap::new()),
        next_stream: AtomicU32::new(pipelined.map_or(0, |p| p.sid)),
        streams: AtomicU32::new(0),
        alive: AtomicBool::new(true),
        reader: Mutex::new(None),
        teardown: Mutex::new(teardown),
        ctx: Mutex::new(ctx),
        pool,
    });
    let open = pipelined.map(|p| {
        let (reply, io) = tunnel.register_stream(p.sid, p.mode);
        PipelinedOpen {
            sid: p.sid,
            reply,
            io,
        }
    });
    let reader_task = tokio::spawn(run_reader(Arc::clone(&tunnel), reader, writer));
    *tunnel.reader.lock().unwrap() = Some(reader_task);
    (tunnel, open)
}

/// Tunnel reader task: demultiplexes frames into OPEN replies and
/// per-stream events.
async fn run_reader<R: AsyncRead + Unpin>(
    tunnel: Arc<Tunnel>,
    mut reader: FrameReader<R>,
    mut writer: tokio::task::JoinHandle<()>,
) {
    let subject = format!("tunnel {:016x}", tunnel.id);
    loop {
        tokio::select! {
            frame = reader.next() => match frame {
                Ok(Some(frame)) => {
                    match frame.kind {
                        FrameKind::Reply => {
                            let tx = tunnel.pending.lock().unwrap().remove(&frame.stream);
                            if let Some(tx) = tx {
                                let _ = tx.send(frame.payload.first() == Some(&REPLY_OK));
                            }
                        },
                        FrameKind::Data => route_stream(
                            &tunnel.registry,
                            frame.stream,
                            StreamEvent::Data(frame.payload),
                            &tunnel.queue,
                        ),
                        FrameKind::DataDatagram => {
                            route_datagram(
                                &tunnel.registry,
                                frame.stream,
                                frame.payload,
                                &tunnel.queue,
                            );
                        },
                        FrameKind::Eof => {
                            route_stream(
                                &tunnel.registry,
                                frame.stream,
                                StreamEvent::Eof,
                                &tunnel.queue,
                            );
                        },
                        FrameKind::Close => {
                            // Dropping the sender ends the stream's pump.
                            tunnel.registry.lock().unwrap().remove(&frame.stream);
                            tunnel.queue.remove_stream(frame.stream);
                        },
                        FrameKind::Window => match decode_window(&frame.payload) {
                            Ok(credit) => {
                                if let Err(e) = tunnel.queue.on_window(frame.stream, credit) {
                                    warn!(
                                        "{subject} stream {} malformed WINDOW: {e}",
                                        frame.stream
                                    );
                                    break;
                                }
                            },
                            Err(e) => {
                                warn!(
                                    "{subject} stream {} malformed WINDOW: {e}",
                                    frame.stream
                                );
                                break;
                            },
                        },
                        // Answer keepalive without parking the demux: a
                        // full outbound queue already carries frames
                        // toward the peer, so a dropped PONG loses nothing.
                        FrameKind::Ping => {
                            let _ = tunnel
                                .queue
                                .try_control(OutFrame::bare(FrameKind::Pong, CONTROL_STREAM));
                        },
                        // The frame's arrival already re-armed the
                        // reader's inbound deadline.
                        FrameKind::Pong => {},
                        FrameKind::Open | FrameKind::OpenDatagram => {
                            warn!("{subject} server sent OPEN (role violation)");
                            break;
                        },
                    }
                    // A ready tunnel socket keeps the reader runnable
                    // continuously; yield so per-stream pumps drain their
                    // mailboxes on a CPU-bound runtime.
                    tokio::task::yield_now().await;
                },
                Ok(None) => {
                    debug!("{subject} closed (eof)");
                    break;
                },
                Err(e) => {
                    if e.is_routine() {
                        debug!("{subject} read ended: {e}");
                    } else {
                        warn!("{subject} read failed: {e}");
                    }
                    break;
                },
            },
            _ = &mut writer => {
                debug!("{subject} writer ended");
                break;
            },
        }
    }
    writer.abort();
    tunnel.mark_dead();
}

/// Pool maintainer: keeps `pool_size` live tunnels. Refill rounds are
/// paced by DIAL_RETRY_DELAY so a dead server cannot spin the dial loop;
/// a tunnel death wakes the maintainer immediately. Each round also lets
/// the dialer upkeep live tunnels (bond link top-up), so a lost link is
/// replaced within at most MAINTAIN_IDLE_SLEEP.
async fn maintain<D: TunnelDialer>(
    inner: Arc<PoolInner>,
    rt: Arc<ClientRuntime>,
    dialer: Arc<D>,
    params: PoolParams,
) {
    loop {
        // Upkeep outside the lock: a top-up dial can await for seconds and
        // must not stall pool readers.
        let live: Vec<Arc<Tunnel>> = {
            let mut tunnels = inner.tunnels.lock().unwrap();
            tunnels.retain(|t| t.alive());
            tunnels.clone()
        };
        for t in &live {
            dialer.maintain_tunnel(&rt, t).await;
        }
        // Recount under a second lock: the upkeep awaits above can span a
        // whole dial round, and a stale live-count undercounts a dial that
        // completed meanwhile, overshooting `pool_size` by one.
        let live = {
            let mut tunnels = inner.tunnels.lock().unwrap();
            tunnels.retain(|t| t.alive());
            u32::try_from(tunnels.len()).unwrap_or(u32::MAX)
        };
        // In-flight dials count towards the target: without this, a dial
        // completing mid-round makes the next round spawn one too many.
        let dialing = inner.dialing.load(Ordering::Relaxed);
        let short = params.pool_size.saturating_sub(live + dialing);
        if short == 0 {
            tokio::select! {
                () = inner.died.notified() => {},
                () = tokio::time::sleep(MAINTAIN_IDLE_SLEEP) => {},
            }
            continue;
        }
        for _ in 0..short {
            let inner = Arc::clone(&inner);
            let rt = Arc::clone(&rt);
            let dialer = Arc::clone(&dialer);
            inner.dialing.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let _dialing = DialingGuard(&inner);
                match dialer.dial(&rt, None).await {
                    Ok(ends) => {
                        let (tunnel, _) = spawn_tunnel(ends, Arc::downgrade(&inner));
                        inner.tunnels.lock().unwrap().push(tunnel);
                        inner.added.notify_waiters();
                    },
                    Err(e) => debug!("pool dial failed: {e:#}"),
                }
            });
        }
        tokio::select! {
            () = inner.added.notified() => {},
            () = inner.died.notified() => {},
            () = tokio::time::sleep(DIAL_RETRY_DELAY) => {},
        }
    }
}

/// Decrements the in-flight dial counter when a dial task ends.
struct DialingGuard<'a>(&'a Arc<PoolInner>);

impl Drop for DialingGuard<'_> {
    fn drop(&mut self) {
        self.0.dialing.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use nextppp_core::Error as CoreError;

    use super::*;

    fn test_tunnel() -> Arc<Tunnel> {
        let buffers = BufferPool::default();
        Arc::new(Tunnel {
            id: 1,
            buffers: buffers.clone(),
            queue: TunnelQueue::new(buffers),
            registry: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            next_stream: AtomicU32::new(0),
            streams: AtomicU32::new(0),
            alive: AtomicBool::new(true),
            reader: Mutex::new(None),
            teardown: Mutex::new(None),
            ctx: Mutex::new(None),
            pool: Weak::new(),
        })
    }

    #[tokio::test]
    async fn pick_prefers_lower_in_flight_bytes_and_honours_stream_cap() {
        let idle = test_tunnel();
        let outbound = test_tunnel();
        outbound.streams.store(1, Ordering::Relaxed);
        outbound.queue.open_stream(1);
        outbound.queue.send_data(1, vec![0u8; 4096]).await.unwrap();
        assert_eq!(outbound.load_bytes(), 4096);
        assert!(Arc::ptr_eq(
            &pick_tunnel(&[Arc::clone(&outbound), Arc::clone(&idle)], 64).unwrap(),
            &idle
        ));

        // Inbound mailbox backlog counts towards the load as well.
        let inbound = test_tunnel();
        inbound.streams.store(1, Ordering::Relaxed);
        let (tx, _rx) = stream_channel();
        inbound
            .registry
            .lock()
            .unwrap()
            .insert(1, StreamChannel::Tcp(tx));
        route_stream(
            &inbound.registry,
            1,
            StreamEvent::Data(vec![0u8; 100_000]),
            &inbound.queue,
        );
        assert_eq!(inbound.load_bytes(), 100_000);
        assert!(Arc::ptr_eq(
            &pick_tunnel(&[Arc::clone(&inbound), Arc::clone(&outbound)], 64).unwrap(),
            &outbound
        ));

        // The stream cap is hard even for a zero-load tunnel.
        let saturated = test_tunnel();
        saturated.streams.store(64, Ordering::Relaxed);
        assert!(Arc::ptr_eq(
            &pick_tunnel(&[Arc::clone(&saturated), Arc::clone(&outbound)], 64).unwrap(),
            &outbound
        ));

        // Equal byte load prefers fewer streams: a tunnel whose frames are
        // already in the carrier pipe (zero queued bytes, spent credit)
        // must still lose to an idle one.
        let in_pipe = test_tunnel();
        in_pipe.streams.store(1, Ordering::Relaxed);
        in_pipe.queue.open_stream(1);
        in_pipe.queue.send_data(1, vec![0u8; 4096]).await.unwrap();
        while in_pipe.queue.sink().try_next().is_some() {}
        let fresh = test_tunnel();
        assert!(Arc::ptr_eq(
            &pick_tunnel(&[Arc::clone(&in_pipe), Arc::clone(&fresh)], 64).unwrap(),
            &fresh
        ));
        // Zero-load tie also prefers fewer streams.
        let one_idle_stream = test_tunnel();
        one_idle_stream.streams.store(1, Ordering::Relaxed);
        one_idle_stream.queue.open_stream(1);
        assert!(Arc::ptr_eq(
            &pick_tunnel(&[Arc::clone(&one_idle_stream), Arc::clone(&fresh)], 64).unwrap(),
            &fresh
        ));
    }

    #[test]
    fn retryable_classification() {
        // Routine transport teardown: retry.
        let reset: anyhow::Error = CoreError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset",
        ))
        .into();
        assert!(retryable(&reset));
        // Refused SYN (RST attack on connect): retry.
        let refused_syn: anyhow::Error =
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused").into();
        assert!(retryable(&refused_syn));
        // Deterministic failures: never retry.
        let flags: anyhow::Error = CoreError::FlagsMismatch.into();
        assert!(!retryable(&flags));
        // Unknown/bare errors: no recognized cause, not retryable.
        assert!(!retryable(&anyhow::anyhow!("mystery")));
    }
}
