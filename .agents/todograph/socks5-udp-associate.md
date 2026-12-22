---
id: socks5-udp-associate
description: Support SOCKS5 UDP ASSOCIATE so QUIC/HTTP3, games and voice traffic can use the tunnel
status: done
priority: 2
type: task
tags: [feat, client]
created_at: 2026-12-22T08:36:35.7880801Z
updated_at: 2026-12-22T14:49:34.552684912Z
done_at: 2026-12-22T14:49:34.552684912Z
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

## Done (v0.3.0-alpha.1)
- Mux: OPEN_DATAGRAM/DATA_DATAGRAM frame kinds + StreamMode, MAX_DATAGRAM_PAYLOAD=32 KiB (oversized dropped, never fragmented); ProxyAddr::decode_prefix for RFC1928 headers.
- Common: TunnelQueue datagram mode with non-blocking try_send_datagram sharing fair ring/lifecycle (no credit window, bounded drop-on-full); bounded datagram mailbox + route_datagram; udp_connect connected socket; pump_datagram_stream with pooled buffer recycling.
- Server: OpenDatagram dispatch, per-flow connected UdpSocket, datagram pump, oversized/full-queue drops; client: open_datagram/DatagramStream and mode-aware pipelined dedicated dials, cancellation-safe open guard.
- Client socks5: CMD_UDP_ASSOCIATE with ephemeral UDP relay and actual BND.ADDR/BND.PORT, lifetime tied to TCP control connection, FRAG!=0/size checks, per-destination flows with cached DNS replies.
- Tests: UDP e2e, FRAG/oversize drops, association teardown, burst drops with healthy sibling TCP, IPv6/IPv4 address handling, common mailbox/flow tests. Workspace tests pass (e2e 25).
- Known limits recorded in code: domain targets resolve to first cached address; replies go to most recent local UDP source per association.