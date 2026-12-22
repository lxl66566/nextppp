---
id: mux-flow-control-fair-queue
description: Per-stream credit window, fair queuing on the tunnel writer, pool load by in-flight bytes
status: open
priority: 1
type: task
deps: [lossy-scenario-benchmark]
tags: [perf, common]
created_at: 2026-12-22T08:36:24.6762766Z
updated_at: 2026-12-22T08:36:24.6762766Z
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