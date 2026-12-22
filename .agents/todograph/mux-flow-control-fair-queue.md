---
id: mux-flow-control-fair-queue
description: Per-stream credit window, fair queuing on the tunnel writer, pool load by in-flight bytes
status: open
priority: 1
type: task
deps: [lossy-scenario-benchmark]
tags: [perf, common]
created_at: 2026-12-22T08:36:24.6762766Z
updated_at: 2026-12-22T14:09:44.183383425Z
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