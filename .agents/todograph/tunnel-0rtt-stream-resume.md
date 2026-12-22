---
id: tunnel-0rtt-stream-resume
description: 0-RTT tunnel reconnect with a session ticket, plus resume of streams that were on a dead tunnel
status: open
priority: 1
type: task
deps: [tunnel-app-heartbeat]
tags: [feat, protocol]
created_at: 2026-12-22T08:36:25.0109733Z
updated_at: 2026-12-22T08:36:25.0109733Z
---
## Current state

A new tunnel pays a full handshake (NOP prelude, sid, ivv, nmux: ~2 RTT). When a tunnel dies,
`mark_dead` clears the registry and every stream on it fails with a reset; the application has
to retry. Connection IP changes (Wi-Fi -> LTE) kill the 4-tuple outright.

## Next slice

- resumption secret derived at handshake: server sends a ticket/PSK, client reconnects with it
  in 1 RTT (rekey from the ticket, skip the NOP prelude)
- on tunnel loss, re-open the affected streams on a fresh tunnel and replay the unacknowledged
  tail (needs the acknowledgement/credit state from `mux-flow-control-fair-queue`)
- tests: ticket reuse survives a killed tunnel; resumed tunnel carries a stream end to end