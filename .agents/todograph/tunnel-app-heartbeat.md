---
id: tunnel-app-heartbeat
description: App-level PING/PONG and idle tunnel timeout; kernel keepalive takes ~105s to detect a dead peer
status: done
priority: 0
type: task
tags: [feat, common]
created_at: 2026-12-22T08:36:13.079093Z
updated_at: 2026-12-22T14:14:46.443145367Z
done_at: 2026-12-22T14:14:46.443145367Z
---
## Current state

Dead-tunnel detection relies solely on kernel TCP keepalive: 60s idle + 3 x 15s probes
(`crates/common/src/pump.rs`), so ~105s to declare a peer dead, and only while idle. With data
in flight the kernel RTO backoff decides, which can be minutes. During that window every stream
on the tunnel stalls silently.

## Next slice

- add `FrameKind::Ping`/`Pong` to the mux wire protocol (`crates/common/src/mux.rs`)
- tunnel writer/timer emits PING after N idle seconds; reader tracks last-inbound time and
  declares the tunnel dead after M seconds of silence
- pick N/M in seconds (detection target single digits) and cover it with a test using a
  blackholed peer

## Done (v0.3.0-alpha.1)
- Added FrameKind::Ping/Pong (0x05/0x06) as bare control frames on reserved stream id 0 (real ids start at 1); mux protocol doc updated in crates/common/src/mux.rs.
- PING_INTERVAL=3s / IDLE_TIMEOUT=8s shared by client/server and plain/bond carriers: writer pings after idle, FrameReader declares dead after 8s inbound silence; demux answers PING with non-blocking PONG; both ends fail streams on teardown.
- Tests cover mux round-trip, ping suppression under data, silent-peer idle timeout, PING/PONG liveness, and e2e blackholed-peer teardown around 8s with pool recovery.