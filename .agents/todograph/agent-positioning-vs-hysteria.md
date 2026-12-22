---
id: agent-positioning-vs-hysteria
description: Positioned as TCP-carrier daily driver (latency + bond lanes, UDP ASSOCIATE over mux, no UDP carrier)
status: done
priority: 2
type: decision
tags: [decision, docs]
created_at: 2026-12-22T08:36:36.0215929Z
updated_at: 2026-12-22T15:07:50.205948583Z
done_at: 2026-12-22T15:07:50.205948583Z
---
## Context

Byte-for-byte, hysteria2/TUIC win on lossy paths (UDP, BBR/brutal, per-stream recovery, migration).
nextppp wins where UDP is blocked or throttled and where a DPI-resistant TCP protocol is needed.
Users will use whatever is smoother, so the project should either own that or state that it does
not.

## Options

1. **Fallback role**: document nextppp as the TCP fallback, with sing-box failover recipes
   (hysteria2 primary, nextppp fallback). Ship the P0 fixes and stop there.
2. **Daily driver**: requires `udp-carrier-transport`, `socks5-udp-associate`, and the P0/P1
   items; treat the TCP carrier as the fallback path only.

Outcome feeds the README quick-start and the config defaults.

## Triage vs v0.3.0-alpha.1 (needs owner)
v0.3 now ships a bandwidth path (bond.listen, aggligator) beside the latency inbound, endpoint failover/port ranges, optional socket/BBR tuning and legacy transforms off. Options are now: (1) documented TCP fallback next to hysteria2, (2) TCP-carrier daily driver (bond path + heartbeat + flow control + SOCKS5 UDP ASSOCIATE, no UDP carrier), (3) UDP-carrier daily driver (adds UDP carrier + transport disguise). README needs the chosen positioning section and sing-box failover recipe once decided.

## Decision (owner)
Chosen: option 2 — TCP-carrier daily driver, no UDP carrier. nextppp is positioned as the daily proxy on one TCP port: default listen inbound for interactive traffic, bond.listen for bulk bandwidth, SOCKS5 UDP ASSOCIATE relayed over mux datagrams, DPI-resistant TCP protocol. README adds a positioning section documenting the two lanes, UDP handling and the TCP-carrier loss/HoL tradeoff; users on UDP-friendly high-loss paths may still route selected traffic to hysteria2/TUIC via sing-box.