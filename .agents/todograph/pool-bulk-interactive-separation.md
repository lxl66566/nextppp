---
id: pool-bulk-interactive-separation
description: Keep interactive streams off bulk tunnels so TCP HoL cannot stall them
status: done
priority: 1
type: task
deps: [mux-flow-control-fair-queue]
tags: [perf, client]
created_at: 2026-12-22T08:36:24.9009226Z
updated_at: 2026-12-22T14:52:18.009927107Z
done_at: 2026-12-22T14:52:18.009927107Z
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

## Triage vs v0.3.0-alpha.1 (rewrite: mostly superseded)
The bond.listen / listen split gives explicit lane separation at config level; front-end rules route bulk to bond. Cancel the automatic behavior classification / SOCKS hint idea (no standard hint, client is ruleless by design). Remaining slice is measurement and docs: rely on fair-queue + in-flight-byte Pool::pick inside each pool, add lossy-scenario-benchmark acceptance (interactive p95 on default pool unchanged while bulk runs on default vs bond), document sing-box two-outbound route recipe. Any extra plain inbound/pool reservation needs benchmark evidence and an owner decision.

## Done (v0.3.0-alpha.1)
- Architecture resolves the premise via explicit lanes: front-end routes bulk to the bond.listen inbound and interactive traffic to the default listen inbound; automatic behaviour classification was dropped from scope.
- Within each pool, fair-queue flow control + in-flight-byte (spent credit + mailbox) Pool::pick keep interactive latency bounded; lossy_bench lanes mix asserts interactive p95 does not scale with bulk throughput.
- README now has a concrete sing-box two-outbound route example plus SOCKS5 UDP ASSOCIATE, heartbeat, socket tuning and lossy benchmark docs; example client config updated.