---
id: mux-flow-control-fair-queue
description: Per-stream credit window, fair queuing on the tunnel writer, pool load by in-flight bytes
status: done
priority: 1
type: task
deps: [lossy-scenario-benchmark]
tags: [perf, common]
created_at: 2026-12-22T08:36:24.6762766Z
updated_at: 2026-12-22T14:37:59.85514722Z
done_at: 2026-12-22T14:34:18.772690645Z
---
## Current state

No per-stream flow control and no scheduling: every stream pushes 16 KiB DATA frames into one
FIFO channel (`OUTBOUND_BOUND = 256` frames = 4 MiB per tunnel), and the pool picks tunnels by
open stream count only (`Pool::pick` in `crates/client/src/pool.rs`). A bulk transfer fills the
queue ahead of interactive frames (bufferbloat) and can occupy any tunnel it lands on.

## Next slice

- per-stream credit window (QUIC MAX_STREAM_DATA style): the peer advertises how many bytes it
  will accept, the sender stalls above it, so one stream cannot own the tunnel queue
- fair queuing on the tunnel writer (DRR / round-robin per stream, small frames first)
- pool assignment weighted by in-flight bytes, not stream count
- measure with `lossy-scenario-benchmark`

## Triage vs v0.3.0-alpha.1 (keep-valid, rewrite scope)
Premise holds: STREAM_CHUNK 16 KiB frames share a FIFO OUTBOUND_BOUND=256 mpsc per tunnel; run_writer batches but has no fairness/small-frame priority; Pool::pick selects by stream count. The new 1 MiB inbound mailbox is an abort safety valve, not sender credit. v0.3 rewrite slice: add FrameKind::Window credit frames (shared initial window, sender stalls above it, pump_down returns credit as bytes are drained, control frames bypass DATA backlog to avoid credit deadlock); replace FIFO writer input with per-stream queues + control priority, DRR/round-robin writer preserving zero-copy ownership and BufferPool return; Pool::pick weighted by in-flight bytes while keeping max_streams and overflow dedicated tunnels; tests for fair scheduling, credit stall/resume, control priority, stalled-stream e2e without abort for compliant peers, plus lossy-scenario-benchmark acceptance. Prerequisite for 0-RTT stream resume.

## Done (v0.3.0-alpha.1)
- Wire: FrameKind::Window (0x07) with varint credit, INITIAL_WINDOW=256 KiB (<= inbound abort budget), malformed/zero/over-ceiling credit rejects as protocol error.
- Queue (common flow.rs): TunnelQueue/QueueSink with bounded global control queue drained ahead of per-stream DATA FIFOs (256 KiB / 64 frames budget), round-robin DATA scheduling with newly-active stream priority; send_data awaits own-stream credit+capacity; on_consumed emits Window increments every quarter window; finish_stream drains graceful EOF, remove/close abort and recycle buffers to BufferPool. Eof stays per-stream to preserve half-close ordering.
- Integrated in client/server demux+pumps (both plain and bond carriers); Pool::pick now selects by queued outbound + inbound mailbox bytes under the hard max_streams cap.
- Tests: mux window round-trip/malformed, flow scheduler fairness/FIFO/control priority/credit stall+resume/Window bypass/credit validation/buffer recycling/finish drain, e2e interactive latency under bulk on one pool tunnel, compliant slow reader throttled by credit, hostile peer ignoring Window aborted, byte-weighted pool selection. Full workspace tests pass (e2e 20).

## Follow-up fix
Pool load metric now counts spent send credit (bytes sent/queued but not yet consumed by the peer) instead of only queued frames, with stream count as tiebreaker. Previously frames drained into a loss-stalled carrier socket made the bulk tunnel look idle and the lossy benchmark failed lanes at 5% loss; fast profile lanes now passes under 5% loss.