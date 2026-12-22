---
id: lossy-scenario-benchmark
description: Add a lossy/RTT scenario benchmark (netem-style) for throughput and interactive latency
status: open
priority: 0
type: task
tags: [perf, test]
created_at: 2026-12-22T08:36:12.7289454Z
updated_at: 2026-12-22T08:36:12.7289454Z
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