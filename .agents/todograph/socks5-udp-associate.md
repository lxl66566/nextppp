---
id: socks5-udp-associate
description: Support SOCKS5 UDP ASSOCIATE so QUIC/HTTP3, games and voice traffic can use the tunnel
status: open
priority: 2
type: task
tags: [feat, client]
created_at: 2026-12-22T08:36:35.7880801Z
updated_at: 2026-12-22T14:09:44.180075034Z
---
## Current state

`crates/client/src/socks5.rs` implements CONNECT only; UDP ASSOCIATE answers REP_CMD_UNSUPPORTED.
Most modern web traffic is QUIC, plus games and voice: those paths never reach nextppp, which is
a large part of why it is not used daily.

## Next slice

- relay UDP datagrams as mux frames first (works over the TCP carrier, no new carrier needed),
  with per-flow 5-tuple ids and drop-on-full-queue semantics
- MTU/size limits: datagrams above one frame are dropped, never fragmented
- once `udp-carrier-transport` lands, move UDP flows onto the datagram-native carrier

## Triage vs v0.3.0-alpha.1 (rewrite: UDP-carrier dep dropped)
Relaying UDP as mux frames works over the TCP carrier, so the udp-carrier-transport dependency was wrong and removed. Concrete slice: add datagram-capable mux frame kinds (distinct Open/Data mode) so server routes UDP flows; bounded drop-on-full datagram queue (never the 1 MiB abort path, never fragment above one frame); client CMD_UDP_ASSOCIATE=0x03 with local UDP socket, actual BND.ADDR/PORT in reply, RFC1928 header parsing (drop FRAG!=0), association lifetime tied to TCP control connection; server per-flow connected UdpSocket + datagram pump; e2e UDP echo, oversized/FRAG drop, control-close teardown, burst-drop while sibling TCP stream is healthy. Sequence after heartbeat and flow-control refactor.