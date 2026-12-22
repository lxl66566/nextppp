---
id: udp-carrier-transport
description: Decide whether nextppp gets a UDP/QUIC-like carrier (stream retransmit, per-stream flow control, pacing, migration)
status: cancelled
priority: 2
type: decision
tags: [decision, protocol]
created_at: 2026-12-22T08:36:35.6754645Z
updated_at: 2026-12-22T15:07:50.209176278Z
---
## Context

The biggest gaps against hysteria2 are structural and cannot be fixed above TCP:

- loss-based kernel CC on a single TCP stream caps throughput at the Mathis limit
- one lost segment stalls all streams on the tunnel (TCP HoL, amplified by muxing)
- stream retransmit/recovery is all-or-nothing: a tunnel death kills every stream
- no connection migration when the client IP changes; QUIC migrates seamlessly
- UDP QoS/blocking keeps UDP carriers from being universally available, so TCP remains the
  fallback either way

## Options

1. **Dual carrier**: keep the current TCP transport as fallback, add a UDP carrier with its own
   stream layer (retransmit, credit windows, pacing, keepalive, migration) reusing the
   obfuscation/cipher primitives.
2. **Reuse a QUIC crate** (quinn) as the carrier under the mux protocol; lose most of the
   custom handshake obfuscation and its DPI properties, keep the payload obfuscation layer.
3. **No UDP carrier**: position nextppp as the TCP fallback and use hysteria2/TUIC for daily
   traffic (see `agent-positioning-vs-hysteria`).

Decision criteria: interactive p95 latency under loss in `lossy-scenario-benchmark`, effort, and
how much of the DPI resistance we are willing to trade.

## Triage vs v0.3.0-alpha.1 (needs owner)
Default verdict: defer/cancel. Bond links partially address the single-TCP-flow loss ceiling; remaining gaps are per-tunnel HoL, no migration, no cross-tunnel stream recovery. A UDP carrier still needs its own reliable stream layer, datagram fragmentation, session mapping and an anti-fingerprint story. Depends on positioning decision and lossy benchmark.

## Decision (owner)
Cancelled: no UDP/QUIC carrier will be added. Positioning settled on the TCP-carrier daily driver (see agent-positioning-vs-hysteria); bond links cover aggregate throughput/link-loss resilience, flow control + heartbeat + failover cover the TCP path, and a UDP carrier would either duplicate QUIC/hysteria2 or trade away the custom DPI-resistant handshake.