---
id: transport-disguise-profile
description: Give the carrier traffic a recognizable protocol profile (HTTP/3 or TLS-like) instead of plain random bytes
status: open
priority: 2
type: task
tags: [feat, protocol]
created_at: 2026-12-22T08:36:35.9010777Z
updated_at: 2026-12-22T15:07:50.212319012Z
---
## Context

Post-handshake the wire is a TCP stream of random bytes with no recognizable protocol shape.
That is weaker camouflage than hysteria2's HTTP/3-shaped QUIC traffic, and entropy-based
classifiers treat "unknown random stream" as a candidate.

## Next slice (after the carrier decision)

- if a UDP/QUIC carrier lands, shape it as HTTP/3 (or reuse TLS/QUIC framing)
- for the TCP carrier, consider a TLS-record-shaped outer framing or a pluggable disguise layer
  without breaking the handshake canary and the printable pre-handshake phase

## Triage vs v0.3.0-alpha.1 (needs owner risk decision)
Defer: no classifier/measurement evidence in repo that unknown-random-stream is the blocking risk; TLS-record-like framing touches canary/golden vectors and can become its own fingerprint; HTTP/3 shaping only applies after a UDP carrier decision. Reopen only with a measurement spike and concrete DPI criterion.

## Decision (owner)
Deferred ('do not do for now'): no protocol framing change now, and the udp-carrier dependency was removed since that carrier is cancelled. Reopen only with a measurement spike showing unknown-random-stream classification is an actual blocking risk and a concrete DPI criterion.