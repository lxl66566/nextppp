---
id: transport-tuning-bbr-pacing
description: Socket buffer tuning, pacing/fq and BBR guidance for the TCP carrier
status: open
priority: 1
type: task
deps: [lossy-scenario-benchmark]
tags: [perf, common]
created_at: 2026-12-22T08:36:25.12683Z
updated_at: 2026-12-22T08:36:25.12683Z
---
## Current state

Tunnel sockets use kernel defaults: no explicit SO_SNDBUF/SO_RCVBUF, no pacing, no congestion
control selection. `TCP_NODELAY` and keepalive are set; `bind_listen` only raises the backlog and
sets `TCP_DEFER_ACCEPT`.

## Next slice

- expose socket buffer sizes (and optionally the congestion-control algorithm) as config, with
  defaults derived from the measured BDP of the scenario matrix
- document/enable fq + BBR on Linux hosts in the README deployment notes (kernel-side, no code)
- evaluate write batching on the carrier socket (`WRITE_BATCH` exists; check whether it covers
  the downlink case)
- quantify with `lossy-scenario-benchmark`