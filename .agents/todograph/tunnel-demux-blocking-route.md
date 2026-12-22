---
id: tunnel-demux-blocking-route
description: Stop the tunnel demux from awaiting a full per-stream event queue (freezes the whole tunnel)
status: done
priority: 0
type: task
tags: [fix, common]
created_at: 2026-12-22T08:36:12.9648598Z
updated_at: 2026-12-22T14:03:37.516982631Z
done_at: 2026-12-22T14:03:37.516982631Z
---
## Current state

`route()` (`crates/server/src/lib.rs`) and `route_event()` (`crates/client/src/pool.rs`) do
`tx.send(ev).await` on a bounded per-stream event channel (`STREAM_BOUND = 32` frames). The
send sits inside the single tunnel demux loop.

A local app that reads slowly fills its 32-frame queue; the demux then parks, so the tunnel
stops processing every other stream on it, including control frames (REPLY/EOF/CLOSE).

## Next slice

Never block the demux on a stream:

- bounded `try_send`; on full, abort that stream (send CLOSE, drop registry entry) or park it
  in a per-stream queue drained by its own task
- return the payload ownership to the pump without the extra `to_vec()` copy (pairs with
  `frame-zero-copy`)
- regression test: one stalled stream on a tunnel must not delay another stream's frames

## Done (v0.3.0-alpha.1)
- route()/route_event() no longer await stream sends: StreamSender mailbox is non-blocking with a 1 MiB byte budget; overflowing or detached consumers get CLOSE and registry removal, and the demux yields per frame.
- 32-frame try_send abort was rejected: it killed healthy bulk streams under scheduler bursts in loopback throughput.
- Regression test covers a stalled stream not delaying siblings on the same tunnel.