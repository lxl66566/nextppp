//! Per-stream flow control and the fair outbound scheduler of one mux
//! tunnel.
//!
//! Every stream owns an outbound FIFO bounded by a byte and a frame budget,
//! plus send credit matching the peer's receive window. `pump_up` waits for
//! both on its own stream only, so a stalled stream never blocks its
//! siblings. Control frames (`OPEN`, `REPLY`, `WINDOW`, `CLOSE`, `PING`,
//! `PONG`) ride a separate bounded queue the writer drains ahead of DATA,
//! so credit updates never deadlock behind a full DATA backlog.
//!
//! DATA is scheduled round-robin with one frame per stream per turn. A
//! stream that becomes active while idle jumps to the front of the ring,
//! giving interactive request/response bursts the next writer slot; streams
//! that stay active then alternate one frame at a time, so a bulk backlog
//! delays a small interactive frame by at most one frame per active stream.
//!
//! `EOF` is deliberately not a priority control frame: it must follow the
//! stream's queued DATA (half-close ordering), so it rides the per-stream
//! FIFO where round-robin still keeps it ahead of other streams' backlog.
//!
//! Datagram flows share the same per-stream FIFO, fair ring and close
//! lifecycle, but not the credit window: UDP is lossy, so
//! [`TunnelQueue::try_send_datagram`] never waits. A datagram that does not
//! fit the byte/frame budget (or exceeds [`MAX_DATAGRAM_PAYLOAD`]) is
//! dropped, leaving the demux and sibling streams unaffected.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use tokio::sync::Notify;

use crate::{
    mux::{
        FrameKind, INITIAL_WINDOW, MAX_DATAGRAM_PAYLOAD, MAX_STREAM_CREDIT, MuxError, StreamId,
        StreamMode,
    },
    tunnel::{BufferPool, OutFrame, STREAM_CHUNK},
};

/// Maximum outbound DATA payload bytes queued for one stream. Equals the
/// initial peer credit window so the queue can hold a full window while the
/// writer drains; buffer memory per stream stays bounded by the window.
const STREAM_OUTBOUND_BYTES: usize = INITIAL_WINDOW as usize;

/// Maximum outbound DATA frames queued for one stream: bounds the per-frame
/// bookkeeping of tiny frames independently of the byte budget.
const STREAM_OUTBOUND_FRAMES: usize = 64;

/// Control frames buffered ahead of DATA. The writer drains control first,
/// so the queue only fills while the socket itself is stuck; `WINDOW`,
/// `OPEN` and `REPLY` senders wait for space, `CLOSE`/`PONG` drop instead.
const CONTROL_BOUND: usize = 256;

/// Deferred inbound bytes before a WINDOW credit update is sent: a quarter
/// of the window keeps the sender flowing while keeping updates rare (one
/// per 64 KiB consumed at the default window).
pub const WINDOW_UPDATE_THRESHOLD: u32 = INITIAL_WINDOW / 4;

/// A DATA chunk must fit inside the initial window, otherwise a single
/// frame could never acquire enough credit to be sent.
const _: () = assert!(STREAM_CHUNK <= INITIAL_WINDOW as usize);

/// Why a queue push was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QueueClosed {
    /// The tunnel side is gone (every queue handle dropped).
    #[error("tunnel closed")]
    Tunnel,
    /// The stream was closed or removed.
    #[error("stream closed")]
    Stream,
}

/// Result of a non-blocking datagram enqueue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramSend {
    /// Frame queued for the writer.
    Queued,
    /// Dropped: oversized datagram or full outbound budget.
    Dropped,
    /// Stream or tunnel is gone; the sender should stop.
    Closed,
}

/// Shared outbound scheduler and per-stream flow state of one tunnel.
/// Cloned handles keep the writer alive; the writer exits once every clone
/// is dropped and the queues drain.
pub struct TunnelQueue {
    inner: Arc<QueueInner>,
}

struct QueueInner {
    state: Mutex<QueueState>,
    /// Writer wakeup: a frame was queued or the queue closed.
    ready: Notify,
    /// Control-space wakeup: the writer popped control frames.
    control_space: Notify,
    pool: BufferPool,
    /// Live producer handles; the last drop closes the queue.
    producers: AtomicUsize,
    /// Outbound DATA payload bytes queued across all streams.
    queued_bytes: AtomicUsize,
}

struct QueueState {
    closed: bool,
    control: VecDeque<OutFrame>,
    streams: HashMap<StreamId, StreamState>,
    /// Streams with queued DATA in scheduling order (each present once).
    ring: VecDeque<StreamId>,
}

struct StreamState {
    /// Transport mode; selects credit windows vs bounded datagram drops.
    mode: StreamMode,
    /// Outbound FIFO (DATA and the trailing EOF).
    frames: VecDeque<OutFrame>,
    /// Payload bytes in `frames` (frames themselves excluded).
    queued_bytes: usize,
    /// Peer-granted send credit left; spent when a DATA frame is queued so
    /// queued frames are already accounted as in flight.
    credit: u32,
    /// Inbound bytes consumed by the pump but not yet advertised back.
    rx_unacked: u32,
    /// Locally finished gracefully: no new frames are accepted, but queued
    /// frames (including EOF) still drain; the writer reclaims the flow
    /// once its FIFO empties.
    finished: bool,
    /// Whether `sid` is present in the scheduler ring.
    in_ring: bool,
    /// Wakes this stream's `pump_up` on capacity, credit or close changes.
    wake: Arc<Notify>,
}

impl StreamState {
    fn new(mode: StreamMode) -> Self {
        Self {
            mode,
            frames: VecDeque::new(),
            queued_bytes: 0,
            credit: INITIAL_WINDOW,
            rx_unacked: 0,
            finished: false,
            in_ring: false,
            wake: Arc::new(Notify::new()),
        }
    }
}

/// Writer-side pull handle of a [`TunnelQueue`].
pub struct QueueSink {
    inner: Arc<QueueInner>,
}

impl QueueSink {
    /// Waits for the next frame (control ahead of fair-queued DATA);
    /// `None` once the queue is closed and drained.
    pub async fn next(&mut self) -> Option<OutFrame> {
        loop {
            {
                let mut st = self.inner.state.lock().unwrap();
                if let Some(frame) = self.inner.take_next(&mut st) {
                    return Some(frame);
                }
                if st.closed {
                    return None;
                }
            }
            self.inner.ready.notified().await;
        }
    }

    /// Non-blocking [`Self::next`] for writer batch coalescing.
    #[must_use]
    pub fn try_next(&mut self) -> Option<OutFrame> {
        let mut st = self.inner.state.lock().unwrap();
        self.inner.take_next(&mut st)
    }
}

impl TunnelQueue {
    /// Creates a queue backed by `pool` for recycling dropped payloads.
    #[must_use]
    pub fn new(pool: BufferPool) -> Self {
        Self {
            inner: Arc::new(QueueInner {
                state: Mutex::new(QueueState {
                    closed: false,
                    control: VecDeque::new(),
                    streams: HashMap::new(),
                    ring: VecDeque::new(),
                }),
                ready: Notify::new(),
                control_space: Notify::new(),
                pool,
                producers: AtomicUsize::new(1),
                queued_bytes: AtomicUsize::new(0),
            }),
        }
    }

    /// Writer-side pull handle; exactly one writer consumes a tunnel queue.
    #[must_use]
    pub fn sink(&self) -> QueueSink {
        QueueSink {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Registers a TCP stream's outbound FIFO, send credit and rx window
    /// state.
    pub fn open_stream(&self, sid: StreamId) {
        self.open_mode(sid, StreamMode::Tcp);
    }

    /// Registers a datagram flow's outbound FIFO; it uses the shared fair
    /// ring but no credit window (see [`Self::try_send_datagram`]).
    pub fn open_datagram_stream(&self, sid: StreamId) {
        self.open_mode(sid, StreamMode::Datagram);
    }

    fn open_mode(&self, sid: StreamId, mode: StreamMode) {
        let mut st = self.inner.state.lock().unwrap();
        st.streams
            .entry(sid)
            .or_insert_with(|| StreamState::new(mode));
    }

    /// Aborts a stream locally: drops its queued DATA (recycling payload
    /// buffers), wakes its stalled sender, and forgets the stream.
    pub fn remove_stream(&self, sid: StreamId) {
        let frames = {
            let mut st = self.inner.state.lock().unwrap();
            self.inner.drop_stream_locked(&mut st, sid)
        };
        for frame in frames {
            self.inner.pool.recycle(frame.payload);
        }
    }

    /// Marks a stream gracefully finished: it accepts no new frames, but
    /// its already-queued DATA and trailing EOF still drain to the peer
    /// (the writer reclaims the flow once the FIFO empties). Dropping the
    /// flow here would lose the last frames of a half-closed stream.
    pub fn finish_stream(&self, sid: StreamId) {
        let frames = {
            let mut st = self.inner.state.lock().unwrap();
            let Some(flow) = st.streams.get_mut(&sid) else {
                return;
            };
            flow.finished = true;
            flow.wake.notify_one();
            if flow.frames.is_empty() {
                self.inner.drop_stream_locked(&mut st, sid)
            } else {
                Vec::new()
            }
        };
        for frame in frames {
            self.inner.pool.recycle(frame.payload);
        }
    }

    /// Aborts a stream locally: drops its queued DATA (recycling payload
    /// buffers), wakes its stalled sender, and queues `CLOSE` ahead of DATA.
    pub fn close_stream(&self, sid: StreamId) {
        self.remove_stream(sid);
        let _ = self.try_control(OutFrame::bare(FrameKind::Close, sid));
    }

    /// Queues a control frame ahead of DATA, waiting for control-queue
    /// space. Fails once the tunnel queue is closed.
    pub async fn send_control(&self, frame: OutFrame) -> Result<(), QueueClosed> {
        loop {
            let notified = self.inner.control_space.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut st = self.inner.state.lock().unwrap();
                if st.closed {
                    return Err(QueueClosed::Tunnel);
                }
                if st.control.len() < CONTROL_BOUND {
                    st.control.push_back(frame);
                    drop(st);
                    self.inner.ready.notify_one();
                    return Ok(());
                }
            }
            notified.await;
        }
    }

    /// Non-blocking control enqueue for demux paths that must never park
    /// (`PONG`, bounced `CLOSE`). Returns false when closed or the control
    /// queue is full.
    #[must_use]
    pub fn try_control(&self, frame: OutFrame) -> bool {
        let mut st = self.inner.state.lock().unwrap();
        if st.closed || st.control.len() >= CONTROL_BOUND {
            return false;
        }
        st.control.push_back(frame);
        drop(st);
        self.inner.ready.notify_one();
        true
    }

    /// Awaits queue capacity and peer credit on `sid`, then queues one DATA
    /// frame. Only this stream's pump waits, so siblings keep flowing.
    ///
    /// # Errors
    ///
    /// [`QueueClosed`] when the tunnel or stream is torn down; the payload
    /// is recycled into the pool.
    pub async fn send_data(&self, sid: StreamId, payload: Vec<u8>) -> Result<(), QueueClosed> {
        let len = payload.len();
        let need = u32::try_from(len).expect("DATA payload fits STREAM_CHUNK");
        loop {
            let wake = {
                let mut st = self.inner.state.lock().unwrap();
                if st.closed {
                    drop(st);
                    self.inner.pool.recycle(payload);
                    return Err(QueueClosed::Tunnel);
                }
                let Some(flow) = st.streams.get_mut(&sid) else {
                    drop(st);
                    self.inner.pool.recycle(payload);
                    return Err(QueueClosed::Stream);
                };
                if flow.finished || flow.mode != StreamMode::Tcp {
                    drop(st);
                    self.inner.pool.recycle(payload);
                    return Err(QueueClosed::Stream);
                }
                let fits = flow.credit >= need
                    && flow.queued_bytes + len <= STREAM_OUTBOUND_BYTES
                    && flow.frames.len() < STREAM_OUTBOUND_FRAMES;
                if fits {
                    flow.credit -= need;
                    flow.queued_bytes += len;
                    flow.frames
                        .push_back(OutFrame::new(FrameKind::Data, sid, payload));
                    let was_idle = !flow.in_ring;
                    flow.in_ring = true;
                    if was_idle {
                        st.ring.push_front(sid);
                    }
                    self.inner.queued_bytes.fetch_add(len, Ordering::Relaxed);
                    drop(st);
                    self.inner.ready.notify_one();
                    return Ok(());
                }
                Arc::clone(&flow.wake)
            };
            wake.notified().await;
        }
    }

    /// Non-blocking datagram enqueue: bounded by the stream's outbound
    /// byte/frame budget and never waiting for peer credit. Oversized
    /// datagrams and full-queue pushes drop the datagram (recycling its
    /// buffer); only a closed stream/tunnel returns [`DatagramSend::Closed`].
    #[must_use]
    pub fn try_send_datagram(&self, sid: StreamId, payload: Vec<u8>) -> DatagramSend {
        let len = payload.len();
        if len > MAX_DATAGRAM_PAYLOAD {
            self.inner.pool.recycle(payload);
            return DatagramSend::Dropped;
        }
        let mut payload = Some(payload);
        let outcome = {
            let mut st = self.inner.state.lock().unwrap();
            if st.closed {
                DatagramSend::Closed
            } else if let Some(flow) = st.streams.get_mut(&sid) {
                if flow.finished || flow.mode != StreamMode::Datagram {
                    DatagramSend::Closed
                } else if flow.queued_bytes + len > STREAM_OUTBOUND_BYTES
                    || flow.frames.len() >= STREAM_OUTBOUND_FRAMES
                {
                    DatagramSend::Dropped
                } else {
                    flow.queued_bytes += len;
                    let data = payload.take().expect("payload present");
                    flow.frames
                        .push_back(OutFrame::new(FrameKind::DataDatagram, sid, data));
                    let was_idle = !flow.in_ring;
                    flow.in_ring = true;
                    if was_idle {
                        st.ring.push_front(sid);
                    }
                    self.inner.queued_bytes.fetch_add(len, Ordering::Relaxed);
                    DatagramSend::Queued
                }
            } else {
                DatagramSend::Closed
            }
        };
        if let Some(data) = payload {
            self.inner.pool.recycle(data);
        } else {
            self.inner.ready.notify_one();
        }
        outcome
    }

    /// Queues `EOF` behind the stream's DATA frames. No credit or queue
    /// capacity is needed: the frame carries no bytes.
    ///
    /// # Errors
    ///
    /// [`QueueClosed`] when the tunnel or stream is gone.
    pub fn send_eof(&self, sid: StreamId) -> Result<(), QueueClosed> {
        let mut st = self.inner.state.lock().unwrap();
        if st.closed {
            return Err(QueueClosed::Tunnel);
        }
        let Some(flow) = st.streams.get_mut(&sid) else {
            return Err(QueueClosed::Stream);
        };
        if flow.finished || flow.mode != StreamMode::Tcp {
            return Err(QueueClosed::Stream);
        }
        flow.frames.push_back(OutFrame::bare(FrameKind::Eof, sid));
        let was_idle = !flow.in_ring;
        flow.in_ring = true;
        if was_idle {
            st.ring.push_front(sid);
        }
        drop(st);
        self.inner.ready.notify_one();
        Ok(())
    }

    /// Accounts `len` inbound bytes drained from the mailbox; returns the
    /// credit increment to advertise once [`WINDOW_UPDATE_THRESHOLD`] is
    /// reached. Unknown streams are ignored.
    #[must_use]
    pub fn on_consumed(&self, sid: StreamId, len: usize) -> Option<u32> {
        let len = u32::try_from(len).expect("frame payload bounded");
        let mut st = self.inner.state.lock().unwrap();
        let flow = st.streams.get_mut(&sid)?;
        flow.rx_unacked = flow.rx_unacked.saturating_add(len);
        if flow.rx_unacked < WINDOW_UPDATE_THRESHOLD {
            return None;
        }
        Some(std::mem::take(&mut flow.rx_unacked))
    }

    /// Applies a peer `WINDOW` credit increment to `sid`'s send credit.
    /// Unknown or closed streams are ignored; credit beyond the initial
    /// window is a protocol violation.
    ///
    /// # Errors
    ///
    /// [`MuxError::MalformedWindow`] when the credit would exceed
    /// [`MAX_STREAM_CREDIT`] or overflow.
    pub fn on_window(&self, sid: StreamId, credit: u32) -> Result<(), MuxError> {
        let mut st = self.inner.state.lock().unwrap();
        if st.closed {
            return Ok(());
        }
        let Some(flow) = st.streams.get_mut(&sid) else {
            return Ok(());
        };
        if flow.mode != StreamMode::Tcp {
            return Ok(());
        }
        let sum = flow
            .credit
            .checked_add(credit)
            .ok_or(MuxError::MalformedWindow)?;
        if sum > MAX_STREAM_CREDIT {
            return Err(MuxError::MalformedWindow);
        }
        flow.credit = sum;
        flow.wake.notify_one();
        Ok(())
    }

    /// Outbound DATA payload bytes currently queued across all streams.
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.inner.queued_bytes.load(Ordering::Relaxed)
    }

    /// Bytes sent or queued but not yet consumed by the peer (spent send
    /// credit), across all streams. Unlike [`Self::queued_bytes`], this
    /// keeps counting data already handed to the carrier socket, so a
    /// tunnel whose TCP pipe is stalled still reads as loaded.
    #[must_use]
    pub fn in_flight_bytes(&self) -> usize {
        let st = self.inner.state.lock().unwrap();
        st.streams
            .values()
            .map(|f| INITIAL_WINDOW.saturating_sub(f.credit) as usize)
            .sum()
    }

    /// Returns a dropped or decoded payload buffer to the tunnel pool.
    pub fn recycle(&self, buf: Vec<u8>) {
        self.inner.pool.recycle(buf);
    }
}

impl Clone for TunnelQueue {
    fn clone(&self) -> Self {
        self.inner.producers.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Drop for TunnelQueue {
    fn drop(&mut self) {
        if self.inner.producers.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.inner.shutdown();
        }
    }
}

impl QueueInner {
    /// Announces queue closure to the writer and every waiting pump; queued
    /// frames stay available for the writer to drain.
    fn shutdown(&self) {
        let wakes: Vec<Arc<Notify>> = {
            let mut st = self.state.lock().unwrap();
            st.closed = true;
            st.streams.values().map(|f| Arc::clone(&f.wake)).collect()
        };
        for wake in wakes {
            wake.notify_one();
        }
        self.control_space.notify_waiters();
        self.ready.notify_one();
    }

    /// Removes `sid`, detaching its queued frames and waking a waiting
    /// pump; the caller recycles the returned frames outside the lock.
    fn drop_stream_locked(&self, st: &mut QueueState, sid: StreamId) -> Vec<OutFrame> {
        let Some(flow) = st.streams.remove(&sid) else {
            return Vec::new();
        };
        if flow.in_ring {
            st.ring.retain(|&s| s != sid);
        }
        flow.wake.notify_one();
        self.queued_bytes
            .fetch_sub(flow.queued_bytes, Ordering::Relaxed);
        flow.frames.into_iter().collect()
    }

    /// Pops the next frame: control first, then one round-robin DATA frame.
    fn take_next(&self, st: &mut QueueState) -> Option<OutFrame> {
        if let Some(frame) = st.control.pop_front() {
            self.control_space.notify_waiters();
            return Some(frame);
        }
        loop {
            let sid = st.ring.pop_front()?;
            let Some(flow) = st.streams.get_mut(&sid) else {
                continue;
            };
            let Some(frame) = flow.frames.pop_front() else {
                continue;
            };
            let len = frame.payload.len();
            flow.queued_bytes -= len;
            let has_more = !flow.frames.is_empty();
            flow.in_ring = has_more;
            flow.wake.notify_one();
            if has_more {
                st.ring.push_back(sid);
            } else if flow.finished {
                st.streams.remove(&sid);
            }
            self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
            return Some(frame);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::mux::{CONTROL_STREAM, decode_window, encode_window};

    fn frame_kind_stream(frame: &OutFrame) -> (FrameKind, StreamId) {
        let (kind, sid, _) = crate::mux::parse_frame(frame.header.as_slice()).unwrap();
        (kind, sid)
    }

    #[tokio::test]
    async fn scheduler_interleaves_streams_and_preserves_fifo() {
        let queue = TunnelQueue::new(BufferPool::default());
        let mut sink = queue.sink();
        queue.open_stream(1);
        queue.open_stream(2);
        // Bulk stream 1 already has a backlog when interactive stream 2
        // becomes active: one frame per stream per turn, FIFO within each.
        for i in 0..4u8 {
            queue.send_data(1, vec![i; 16]).await.unwrap();
        }
        queue.send_data(2, vec![0xaa; 4]).await.unwrap();
        queue.send_data(2, vec![0xbb; 4]).await.unwrap();
        assert_eq!(queue.queued_bytes(), 4 * 16 + 8);

        let mut order = Vec::new();
        while let Some(frame) = sink.try_next() {
            assert_eq!(frame_kind_stream(&frame).0, FrameKind::Data);
            order.push((frame_kind_stream(&frame).1, frame.payload[0]));
        }
        assert_eq!(order, vec![
            (2, 0xaa),
            (1, 0),
            (2, 0xbb),
            (1, 1),
            (1, 2),
            (1, 3)
        ]);
        assert_eq!(queue.queued_bytes(), 0);
        // Frames drained into the carrier socket stay in flight until the
        // peer returns their credit via WINDOW.
        assert_eq!(queue.in_flight_bytes(), 4 * 16 + 8);
        queue.on_window(1, 64).unwrap();
        queue.on_window(2, 8).unwrap();
        assert_eq!(queue.in_flight_bytes(), 0);
        assert_eq!(queue.on_consumed(1, 1), None);
    }

    #[tokio::test]
    async fn control_frames_preempt_data_backlog() {
        let queue = TunnelQueue::new(BufferPool::default());
        let mut sink = queue.sink();
        queue.open_stream(1);
        for _ in 0..8 {
            queue.send_data(1, vec![1u8; 16]).await.unwrap();
        }
        assert!(queue.try_control(OutFrame::bare(FrameKind::Ping, CONTROL_STREAM)));
        queue
            .send_control(OutFrame::new(FrameKind::Window, 1, encode_window(4096)))
            .await
            .unwrap();

        let ping = sink.try_next().unwrap();
        assert_eq!(frame_kind_stream(&ping), (FrameKind::Ping, CONTROL_STREAM));
        let window = sink.try_next().unwrap();
        assert_eq!(frame_kind_stream(&window), (FrameKind::Window, 1));
        assert_eq!(decode_window(&window.payload), Ok(4096));
        // The DATA backlog only starts after the control frames.
        let data = sink.try_next().unwrap();
        assert_eq!(frame_kind_stream(&data), (FrameKind::Data, 1));
    }

    #[tokio::test]
    async fn send_data_stalls_at_initial_window_and_resumes_on_window() {
        let queue = TunnelQueue::new(BufferPool::default());
        let mut sink = queue.sink();
        queue.open_stream(1);
        let chunk = 16 * 1024;
        for _ in 0..(INITIAL_WINDOW as usize / chunk) {
            queue.send_data(1, vec![0u8; chunk]).await.unwrap();
        }
        let q = queue.clone();
        let mut stalled = tokio::spawn(async move { q.send_data(1, vec![7u8; chunk]).await });
        // Drain the outbound queue so only the exhausted peer credit
        // remains as the blocker.
        while sink.try_next().is_some() {}
        let early = tokio::time::timeout(Duration::from_millis(50), &mut stalled).await;
        assert!(
            early.is_err(),
            "DATA escaped an exhausted window: {early:?}"
        );

        queue.on_window(1, u32::try_from(chunk).unwrap()).unwrap();
        stalled.await.unwrap().unwrap();
        assert_eq!(sink.try_next().unwrap().payload, vec![7u8; chunk]);
    }

    #[tokio::test]
    async fn window_update_bypasses_full_data_queue() {
        let queue = TunnelQueue::new(BufferPool::default());
        let mut sink = queue.sink();
        queue.open_stream(1);
        let chunk = 16 * 1024;
        for _ in 0..(STREAM_OUTBOUND_BYTES / chunk) {
            queue.send_data(1, vec![1u8; chunk]).await.unwrap();
        }
        // Outbound budget and peer credit are both exhausted; the next
        // DATA frame must wait.
        let q = queue.clone();
        let mut stalled = tokio::spawn(async move { q.send_data(1, vec![2u8; chunk]).await });
        let early = tokio::time::timeout(Duration::from_millis(50), &mut stalled).await;
        assert!(early.is_err(), "DATA escaped a full queue: {early:?}");

        // A WINDOW control frame is accepted immediately and is the first
        // frame the writer sees, ahead of the full DATA backlog.
        queue
            .send_control(OutFrame::new(FrameKind::Window, 1, encode_window(1024)))
            .await
            .unwrap();
        let first = sink.try_next().unwrap();
        assert_eq!(frame_kind_stream(&first), (FrameKind::Window, 1));
        stalled.abort();
    }

    #[test]
    fn window_credit_validation() {
        let queue = TunnelQueue::new(BufferPool::default());
        queue.open_stream(1);
        // Credit starts at the initial window: any increment over-advertises.
        assert_eq!(queue.on_window(1, 1), Err(MuxError::MalformedWindow));
        assert_eq!(queue.on_window(9, 1), Ok(()), "unknown stream ignored");
        assert_eq!(queue.on_window(1, 0), Ok(()));
    }

    #[test]
    fn consumed_bytes_aggregate_into_one_window_update() {
        let queue = TunnelQueue::new(BufferPool::default());
        queue.open_stream(1);
        let threshold = WINDOW_UPDATE_THRESHOLD as usize;
        assert_eq!(queue.on_consumed(1, threshold - 1), None);
        assert_eq!(queue.on_consumed(1, 1), Some(WINDOW_UPDATE_THRESHOLD));
        assert_eq!(queue.on_consumed(1, 1), None);
        assert_eq!(queue.on_consumed(2, threshold), None, "unknown stream");
    }

    #[tokio::test]
    async fn close_stream_recycles_buffers_and_wakes_stalled_sender() {
        let pool = BufferPool::default();
        let queue = TunnelQueue::new(pool.clone());
        let mut sink = queue.sink();
        queue.open_stream(1);
        let chunk = 16 * 1024;
        let mut ptrs = Vec::new();
        for _ in 0..(STREAM_OUTBOUND_BYTES / chunk) {
            let mut buf = pool.take(chunk);
            buf.resize(chunk, 3);
            ptrs.push(buf.as_ptr());
            queue.send_data(1, buf).await.unwrap();
        }
        let q = queue.clone();
        let mut stalled = tokio::spawn(async move { q.send_data(1, vec![4u8; chunk]).await });
        let early = tokio::time::timeout(Duration::from_millis(50), &mut stalled).await;
        assert!(early.is_err(), "unexpected early send: {early:?}");

        queue.close_stream(1);
        let err = stalled.await.unwrap().unwrap_err();
        assert_eq!(err, QueueClosed::Stream);
        // CLOSE is queued and the aborted DATA backlog is gone.
        let close = sink.try_next().unwrap();
        assert_eq!(frame_kind_stream(&close), (FrameKind::Close, 1));
        assert!(sink.try_next().is_none());
        assert_eq!(queue.queued_bytes(), 0);

        // Every queued payload buffer went back to the pool.
        let reclaimed: Vec<Vec<u8>> = (0..ptrs.len()).map(|_| pool.take(chunk)).collect();
        let mut recycled: Vec<*const u8> = reclaimed.iter().map(Vec::as_ptr).collect();
        ptrs.sort_unstable();
        recycled.sort_unstable();
        assert_eq!(recycled, ptrs);
    }

    #[tokio::test]
    async fn finish_stream_drains_queued_frames_before_reclaiming() {
        let queue = TunnelQueue::new(BufferPool::default());
        let mut sink = queue.sink();
        queue.open_stream(1);
        queue.send_data(1, vec![1u8; 8]).await.unwrap();
        queue.send_eof(1).unwrap();
        queue.finish_stream(1);
        // No further frames are accepted on a finished stream.
        assert_eq!(queue.send_eof(1), Err(QueueClosed::Stream));
        assert_eq!(
            queue.send_data(1, vec![2u8; 8]).await,
            Err(QueueClosed::Stream)
        );
        let data = sink.try_next().unwrap();
        assert_eq!(frame_kind_stream(&data), (FrameKind::Data, 1));
        let eof = sink.try_next().unwrap();
        assert_eq!(frame_kind_stream(&eof), (FrameKind::Eof, 1));
        assert!(sink.try_next().is_none());
        assert_eq!(queue.queued_bytes(), 0);
        // The drained flow was reclaimed: later frames see an unknown stream.
        assert_eq!(queue.on_consumed(1, 1), None);
        assert_eq!(queue.on_window(1, 1), Ok(()));

        // An empty finished stream is reclaimed immediately.
        queue.open_stream(2);
        queue.finish_stream(2);
        assert_eq!(queue.send_eof(2), Err(QueueClosed::Stream));
    }

    #[tokio::test]
    async fn datagram_queue_drops_on_full_without_touching_tcp_sibling() {
        let queue = TunnelQueue::new(BufferPool::default());
        let mut sink = queue.sink();
        queue.open_stream(1);
        queue.open_datagram_stream(2);

        // TCP send/eof APIs reject datagram streams; datagram enqueue
        // rejects TCP streams.
        assert_eq!(queue.send_eof(2), Err(QueueClosed::Stream));
        assert_eq!(
            queue.send_data(2, vec![0u8; 8]).await,
            Err(QueueClosed::Stream)
        );
        assert_eq!(
            queue.try_send_datagram(1, vec![0u8; 8]),
            DatagramSend::Closed
        );

        // Oversized datagrams drop immediately.
        assert_eq!(
            queue.try_send_datagram(2, vec![0u8; MAX_DATAGRAM_PAYLOAD + 1]),
            DatagramSend::Dropped
        );

        // Fill the datagram budget without draining: the next push drops
        // while the queued frames stay bounded by the budget.
        let chunk = 16 * 1024;
        let mut queued = 0usize;
        while queue.try_send_datagram(2, vec![0xaa; chunk]) == DatagramSend::Queued {
            queued += chunk;
        }
        assert!(queued <= STREAM_OUTBOUND_BYTES);
        assert_eq!(queue.queued_bytes(), queued);
        assert_eq!(
            queue.try_send_datagram(2, vec![1u8; 8]),
            DatagramSend::Dropped
        );

        // A sibling TCP stream still enqueues and is scheduled on the same
        // fair ring after the datagram backlog.
        queue.send_data(1, vec![0x55; 4]).await.unwrap();
        let mut saw_tcp = false;
        while let Some(frame) = sink.try_next() {
            let (kind, sid, _) = crate::mux::parse_frame(frame.header.as_slice()).unwrap();
            assert_eq!(
                sid,
                if kind == FrameKind::DataDatagram {
                    2
                } else {
                    1
                }
            );
            assert!(matches!(kind, FrameKind::DataDatagram | FrameKind::Data));
            saw_tcp |= kind == FrameKind::Data;
        }
        assert!(saw_tcp, "sibling TCP DATA frame must drain");
        assert_eq!(queue.queued_bytes(), 0);

        // WINDOW frames on datagram flows are ignored, not credit errors.
        queue.open_datagram_stream(3);
        assert_eq!(queue.on_window(3, 1024), Ok(()));
    }

    #[tokio::test]
    async fn sink_drains_after_close_then_reports_closed() {
        let queue = TunnelQueue::new(BufferPool::default());
        let mut sink = queue.sink();
        queue.open_stream(1);
        queue.send_data(1, vec![1u8; 8]).await.unwrap();
        assert!(queue.try_control(OutFrame::bare(FrameKind::Ping, CONTROL_STREAM)));
        let extra = queue.clone();
        drop(queue);
        // Closing happens only when the last handle is dropped; `extra`
        // still keeps the queue open.
        assert!(sink.try_next().is_some(), "control frame available");
        drop(extra);
        assert!(sink.next().await.is_some(), "queued DATA drains on close");
        assert!(sink.next().await.is_none(), "closed and drained");
    }
}
