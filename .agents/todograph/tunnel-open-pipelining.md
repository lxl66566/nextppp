---
id: tunnel-open-pipelining
description: Pipeline the first mux OPEN into the client handshake flight for dials that already know the target
status: done
priority: 1
type: task
deps: [tunnel-app-heartbeat]
tags: [feat, protocol]
created_at: 2026-12-22T14:09:47.030064785Z
updated_at: 2026-12-22T14:22:43.0282849Z
done_at: 2026-12-22T14:22:43.0282849Z
---
## Context
Transmission already splits handshake_client_send / handshake_client_confirm, but pool dials use the combined handshake_client, so dials that know their target (overflow/dedicated tunnels) wait a full extra RTT before the first OPEN is sent.

## Next slice
- crates/client/src/pool.rs: for dials that know the target, use handshake_client_send, encrypt the OPEN frame with encrypt_into_prefixed before handshake_client_confirm, then read the REPLY on the established session. Maintainer warm dials keep the combined handshake (no OPEN to pipeline).
- Tests: core integration for send -> prefixed frame -> confirm ordering; e2e/mini-server with delayed server handshake phase proving the OPEN is already in flight and the stream succeeds without an extra RTT; canary/flags mismatch still surfaces before REPLY.

## Done (v0.3.0-alpha.1)
- Transmission::encrypt_into_prefixed added to core; PlainDialer splits handshake for dedicated/overflow dials (handshake_client_send -> prefixed OPEN on PIPELINED_STREAM -> handshake_client_confirm), registers the stream before starting reader so buffered REPLY cannot race, and reuses await_reply. Warm pool dials keep the combined handshake; bond dials report pipelined: None.
- Canary/role checks still run in confirm before REPLY; server needed no change (blocking handshake read_exact leaves pipelined OPEN buffered).
- Tests: core send->prefixed->confirm ordering and mismatch-at-confirm; e2e gated-relay proves OPEN processed before handshake reply, plus flags-mismatch dial failure.