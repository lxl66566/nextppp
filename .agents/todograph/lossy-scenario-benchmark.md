---
id: lossy-scenario-benchmark
description: Add a lossy/RTT scenario benchmark (netem-style) for throughput and interactive latency
status: done
priority: 0
type: task
tags: [perf, test]
created_at: 2026-12-22T08:36:12.7289454Z
updated_at: 2026-12-22T14:16:21.9655352Z
done_at: 2026-12-22T14:16:21.9655352Z
---
## Current state

All existing throughput benchmarks are loopback (`crates/client/tests/throughput.rs`), so
data-plane cost of loss and RTT is invisible during development. Every latency/throughput
judgement against UDP carriers (hysteria2) is anecdotal.

## Next slice

Add a repeatable scenario benchmark injecting loss and RTT (netem on Linux, or a userspace
delay/loss relay in front of the test server) reporting single-stream and multi-stream
throughput plus p95 setup and interactive-frame latency:

- 0/1/5/10% loss x 50/100/200 ms RTT
- mix: one bulk stream plus N small request/response streams on the same pool tunnel
- assert interactive latency does not scale with bulk throughput (guards HoL regressions)

Results go to a file; the matrix stays fixed so runs are comparable.

## Done (v0.3.0-alpha.1)
- Added crates/client/tests/lossy_bench.rs: userspace delay/loss relay (no root/netem), fixed full matrix (0/1/5/10% loss x 50/100/200ms RTT), fast profile, lanes (4-tunnel pool) and shared (pool_size=1) bulk+interactive mixes, report to <temp>/nextppp-lossy-bench.txt (NEXTPPP_LOSSY_OUT / NEXTPPP_LOSSY_PROFILE).
- Full matrix passed in 253s: 0% loss single/multi 319.7/967.1 MiB/s at 50ms RTT, 160.0/638.8 at 100ms, 76.1/316.0 at 200ms; 1-10% loss collapses single-stream TCP throughput (0.42-0.05 MiB/s at 50ms). Lanes interactive p95 tracks RTT; shared-tunnel bulk-on inflates ~2.5x at 0% and times out under loss (reported diagnostic until flow control lands).
- Long matrix is #[ignore]; 4 fast sanity tests run in ~1s.