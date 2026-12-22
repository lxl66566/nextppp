---
id: port-hopping-multi-endpoint
description: Multi-endpoint failover and port hopping to survive RST attacks on a single port
status: open
priority: 1
type: task
tags: [feat, client]
created_at: 2026-12-22T08:36:25.2418699Z
updated_at: 2026-12-22T08:36:25.2418699Z
---
## Next slice

Client config currently takes one `server.address`. Targets of an RST/port-block campaign are a
single exposed port and a single host.

Plan:

- accept a list of endpoints (host:port and/or a port range on one host)
- rotate/hop endpoints on routine dial failures, with per-endpoint health and backoff
- keep the wire protocol unchanged (each tunnel dials one endpoint)