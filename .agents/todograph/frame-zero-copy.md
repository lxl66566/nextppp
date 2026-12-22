---
id: frame-zero-copy
description: Eliminate per-frame copies and allocations in the tunnel read/write path
status: open
priority: 1
type: task
deps: [lossy-scenario-benchmark]
tags: [perf, common]
created_at: 2026-12-22T08:36:24.7901205Z
updated_at: 2026-12-22T08:36:24.7901205Z
---
## Current state

Every DATA frame costs 2-3 copies and 2 allocations:

- `FrameReader::next` does `msg.to_vec()` then `buf.drain(..used)`, a memmove of all bytes
  after the frame (`crates/common/src/tunnel.rs`)
- the server demux copies the payload again (`payload.to_vec()`, `crates/server/src/lib.rs`)
  and the client reader likewise (`crates/client/src/pool.rs`)
- `pump_up` allocates per read (`buf[..n].to_vec()`, 16 KiB chunks, `tunnel.rs`)
- `WRITE_BATCH` coalescing is the only batching; no buffer reuse

## Next slice

- ring/borrowed buffer decode: hand the pump a window into the read buffer or a pooled
  `Bytes`/`Vec` instead of copying; avoid `drain` by tracking a read cursor
- reuse payload buffers (pool) on both pump directions
- keep the wire format unchanged; verify with `lossy-scenario-benchmark` and the existing
  loopback throughput test