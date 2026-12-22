---
id: core-payload-transforms-off
description: Default masked/shuffle/delta off on the data plane (no gain on ciphertext, serial CPU cost)
status: done
priority: 0
type: task
tags: [perf, core]
created_at: 2026-12-22T08:36:12.8531699Z
updated_at: 2026-12-22T13:55:17.081750183Z
done_at: 2026-12-22T13:55:17.081750183Z
---
## Current state

Data-plane order is AES-CTR -> masked-XOR -> shuffle -> delta (`crates/core/src/transmission.rs`
encrypt path, flags from `ObfuscationKey`). All three post-cipher transforms default to `true`
(`crates/core/src/config.rs`).

## Why this is waste

CTR output is already a uniform random stream. XOR/shuffle/delta over uniform random bytes
change no statistical property and add no cryptographic strength: zero DPI gain, per-byte CPU
cost. All three are dependency chains (`lcg_next` feedback in `masked_xor_random_next`,
random-access swap chain in `shuffle`/`unshuffle`) and cannot vectorize; measured single-core
loopback throughput is 171 MiB/s, one core per ~170 MiB/s.

## Next slice

1. Measure with the three flags off (config only) to attribute the cost.
2. Flip the data-plane defaults to `false`; keep `safest` (all on) pre-handshake.
3. Document the switches as legacy camouflage in `crates/core/README.md`.

## Done (v0.3.0-alpha.1)
- Data-plane defaults for masked/delta_encode/shuffle_data flipped to false; pre-handshake still forces all three on (PayloadFlags::SAFEST).
- Registered throughput: median ~221 MiB/s before, ~485 MiB/s after (release, single-core loopback).
- Switches documented as legacy camouflage in crates/core/README.md; example config updated.