---
id: transport-tuning-bbr-pacing
description: Socket buffer tuning, pacing/fq and BBR guidance for the TCP carrier
status: done
priority: 1
type: task
deps: [lossy-scenario-benchmark]
tags: [perf, common]
created_at: 2026-12-22T08:36:25.12683Z
updated_at: 2026-12-22T13:55:17.085521949Z
done_at: 2026-12-22T13:55:17.085521949Z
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

## Done (v0.3.0-alpha.1)
- Added top-level optional `socket` config (SocketConfig: send_buffer/recv_buffer as Option<NonZeroU32>, Linux congestion enum cubic/bbr) applied before connect/listen and on accepted tunnel sockets.
- Defaults stay kernel autotuning / system congestion: fixed buffers disable Linux autotuning and BDP-derived defaults need the lossy matrix.
- WRITE_BATCH already coalesces up to 32 frames via run_writer on both directions (including bond carriers); no downlink gap.
- README documents Linux fq + BBR deployment setup; options covered by tests.