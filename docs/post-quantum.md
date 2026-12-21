# Post-quantum exploration

This branch family explores replacing the quantum-vulnerable public-key
cryptography in libp2p-mix. `pq/base` holds what every option shares; each
option lives on its own branch on top of it.

## What `pq/base` adds

- `libp2p_mix/pq/kem.nim`: one KEM interface with fixed-size key, ciphertext
  and secret types. The scheme is chosen at compile time with `-d:mixKem=`:
  `xwing` (default, X25519 + ML-KEM-768), `mlkem768`, `mlkem1024`,
  `mlkem1024x25519` (experimental hybrid) and `x25519` (classical baseline).
- `libp2p_mix/pq/mlkem.nim`, `libp2p_mix/pq/c/` and the `vendor/mlkem-native`
  submodule: ML-KEM (FIPS 203) from the mlkem-native C implementation, built
  as part of the Nim build.
- `libp2p_mix/mix_keys.nim`: `MixPublicKey` / `MixPrivateKey` /
  `generateMixKeyPair`. The key ring, node pool and node info use these names,
  so a packet format changes the key type in one place.
- 256-bit symmetric keys: AES-256-CTR for the header and inside LIONESS, 32-byte
  MAC keys and 32-byte SURB keys (`SymKeySize`). MAC tags and the header block
  unit `k` stay 16 bytes. This changes the wire format (SURBs grow by 16 bytes)
  and departs from LIP-183 §4.1.
- `benchmarks/bench_packet.nim`: the benchmark every branch reports with. Its
  JSON keys are fixed; a branch edits only the "format adapter" section.

## Rules for option branches

- Keep `MessageSize` (application bytes per packet) at 3968 so that packet
  sizes are comparable; let `PacketSize` grow as the header needs.
- Keep the existing unit and component tests passing, adapting them where the
  wire format legitimately changes. Do not delete or skip tests to get green.
- Report with `benchmarks/bench_packet.nim`, for each KEM scheme that applies.
- Record design decisions, deviations from the source design and known
  weaknesses in `docs/pq-<option>.md`.
