---
id: tunnel-open-pipelining
description: Pipeline the first mux OPEN into the client handshake flight for dials that already know the target
status: open
priority: 1
type: task
deps: [tunnel-app-heartbeat]
tags: [feat, protocol]
created_at: 2026-12-22T14:09:47.030064785Z
updated_at: 2026-12-22T14:09:47.030064785Z
---
## Context
Transmission already splits handshake_client_send / handshake_client_confirm, but pool dials use the combined handshake_client, so dials that know their target (overflow/dedicated tunnels) wait a full extra RTT before the first OPEN is sent.

## Next slice
- crates/client/src/pool.rs: for dials that know the target, use handshake_client_send, encrypt the OPEN frame with encrypt_into_prefixed before handshake_client_confirm, then read the REPLY on the established session. Maintainer warm dials keep the combined handshake (no OPEN to pipeline).
- Tests: core integration for send -> prefixed frame -> confirm ordering; e2e/mini-server with delayed server handshake phase proving the OPEN is already in flight and the stream succeeds without an extra RTT; canary/flags mismatch still surfaces before REPLY.