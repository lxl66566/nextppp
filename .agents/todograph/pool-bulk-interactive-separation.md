---
id: pool-bulk-interactive-separation
description: Keep interactive streams off bulk tunnels so TCP HoL cannot stall them
status: open
priority: 1
type: task
deps: [mux-flow-control-fair-queue]
tags: [perf, client]
created_at: 2026-12-22T08:36:24.9009226Z
updated_at: 2026-12-22T08:36:24.9009226Z
---
## Current state

All streams share the same pool of 4 tunnels; a stream's TCP loss fate is the tunnel's. One bulk
stream can saturate a tunnel, so interactive streams on it inherit its congestion and HoL.

## Next slice

Lane separation inside the pool: mark a tunnel as bulk or interactive (class chosen from the
first stream's observed behaviour or from an explicit SOCKS/rule hint), keep interactive lanes
least-loaded in bytes, and cap bulk streams per tunnel. Alternatively (cheaper) reserve at least
one tunnel exclusively for low-volume streams.

`lossy-scenario-benchmark` must show interactive p95 latency independent of bulk throughput.