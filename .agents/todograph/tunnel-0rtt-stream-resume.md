---
id: tunnel-0rtt-stream-resume
description: 0-RTT tunnel reconnect with a session ticket, plus resume of streams that were on a dead tunnel
status: open
priority: 3
type: task
deps: [tunnel-app-heartbeat, mux-flow-control-fair-queue]
tags: [feat, protocol]
created_at: 2026-12-22T08:36:25.0109733Z
updated_at: 2026-12-22T15:07:50.215827673Z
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

## Triage vs v0.3.0-alpha.1 (split: 7a extracted, 7b/7c deferred)
7a: socket-level full handshake is A2-split into send/confirm, but pool dials call the combined handshake_client, so the first OPEN cannot ride the flight. Extracted to tunnel-open-pipelining.
7b: session ticket resumption only if benchmark shows handshake RTT/bytes material; must preserve printable/NOP camouflage and canary binding.
7c: transparent stream resume needs mux seq/ack/credit, server target retention + replay buffer + grace timeout, stable stream ids; write a design note first and settle the product tradeoff (server resource retention vs fail-fast streams). Deferred.

## Decision (owner)
7b (session-ticket 0-RTT reconnect) and 7c (transparent stream resume across dead tunnels) are both deferred; 7a (pipelined OPEN on dedicated dials) is already done. Fast dead-peer detection, pool redial and bond link resilience cover the practical reconnect path for now.