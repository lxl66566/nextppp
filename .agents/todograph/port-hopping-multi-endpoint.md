---
id: port-hopping-multi-endpoint
description: Multi-endpoint failover and port hopping to survive RST attacks on a single port
status: done
priority: 1
type: task
tags: [feat, client]
created_at: 2026-12-22T08:36:25.2418699Z
updated_at: 2026-12-22T14:05:02.484686622Z
done_at: 2026-12-22T14:05:02.484686622Z
---
## Next slice

Client config currently takes one `server.address`. Targets of an RST/port-block campaign are a
single exposed port and a single host.

Plan:

- accept a list of endpoints (host:port and/or a port range on one host)
- rotate/hop endpoints on routine dial failures, with per-endpoint health and backoff
- keep the wire protocol unchanged (each tunnel dials one endpoint)

## Done (v0.3.0-alpha.1)
- Client accepts server.endpoints (list of host:port / host:start-end) or host:start-end in server.address; load-time validation covers ranges, duplicates, malformed entries.
- EndpointPool shared by plain tunnels and bond links: round-robin healthy endpoints, exponential backoff on routine dial failures (2s base, 60s cap), earliest-expiring probe when all are backed off, success resets health.
- Wire protocol unchanged; dial errors name the endpoint; README and example config updated.