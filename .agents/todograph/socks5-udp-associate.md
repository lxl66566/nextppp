---
id: socks5-udp-associate
description: Support SOCKS5 UDP ASSOCIATE so QUIC/HTTP3, games and voice traffic can use the tunnel
status: open
priority: 2
type: task
deps: [udp-carrier-transport]
tags: [feat, client]
created_at: 2026-12-22T08:36:35.7880801Z
updated_at: 2026-12-22T08:36:35.7880801Z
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