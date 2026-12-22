# Post-quantum experiments

> **Status: experiments, not for production.** These branches explore options
> for replacing the quantum-vulnerable public-key cryptography in libp2p-mix.
> They change the wire format, have had no security review, and are not
> compatible with each other or with `master`.

## Why

The Sphinx header uses an X25519 key exchange. Traffic recorded today can be
unwrapped, layer by layer, by anyone who later has a quantum computer. Node
identities (secp256k1) are quantum-vulnerable too, but a forged signature needs
the quantum computer at the time of the attack, so the key exchange is the
urgent part.

## Branches

`pq/base` holds what every option shares. Each option is one branch on top of
it. The options are alternatives; `pq/signed-mix-records` is independent of the
packet format and could be combined with any of them.

| Branch | What it tries | Source design | Design notes |
|---|---|---|---|
| `pq/base` | KEM layer, 256-bit symmetric keys, shared benchmark | | this file |
| `pq/kem-sphinx` | Sphinx with a KEM per hop in place of X25519 + blinding | Katzenpost KEM Sphinx | `docs/pq-kem-sphinx.md` |
| `pq/outfox` | Outfox layered format (header shrinks per hop) | Nym, arXiv 2412.19937 | `docs/pq-outfox.md` |
| `pq/nike-ctidh` | Sphinx unchanged, key exchange X25519 + CTIDH | Katzenpost NIKE Sphinx | `docs/pq-nike-ctidh.md` |
| `pq/signed-mix-records` | Mix key records signed with secp256k1 + ML-DSA | | `docs/pq-signed-mix-records.md` |

## Results in brief

Three hops, 3968-byte message, X-Wing unless noted, medians on one core of a
4-vCPU Xeon 2.3 GHz. Raw benchmark output is in `benchmarks/results/` on each
branch.

| Variant | Packet (bytes) | Per-hop time | Packet build | Component tests |
|---|---|---|---|---|
| `pq/base` (X25519 Sphinx) | 4608 | 0.37 ms | 1.3 ms | 148 / 148 |
| `pq/kem-sphinx`, max 5 hops | 10176 | 0.54 ms | 1.7 ms | 146 / 146 |
| `pq/kem-sphinx`, max 3 hops (`-d:mixMaxHops=3`) | 7712 | 0.46 ms | 1.5 ms | 146 / 146 |
| `pq/kem-sphinx`, ML-KEM-1024, max 5 hops | 12416 | 0.57 ms | 1.6 ms | 146 / 146 |
| `pq/outfox` | 7731 at the first hop, then 6482, 5233 | 0.40 ms | 1.3 ms | 148 / 148 |
| `pq/nike-ctidh`, CTIDH-1024 | 4736 | 177 ms | 786 ms | 141 / 148 |

Main findings:

- **KEM Sphinx** keeps constant-size packets, hidden path position, SURBs and
  key rotation. The cost is bandwidth, and a SURB (6.3 KB at 5 max hops) no
  longer fits a 3968-byte message, so the branch defaults to 8192-byte
  messages. With 3 max hops one SURB fits again.
- **Outfox** is the simplest and fastest, but every hop learns its position in
  the path. With free-route path selection that tells the first hop who the
  sender is.
- **CTIDH** adds only 128 bytes per packet but a hop handles about 6 packets
  per second per core. The seven failing component tests are timeouts caused by
  that. CTIDH is not standardised and its quantum security level is disputed.
- **Signed mix records** work, but give trust on first use only: the PeerId
  still commits to the secp256k1 key alone. A real fix needs a post-quantum
  key type in libp2p. A record is about 6.7 KB with an X-Wing mix key.

Not addressed on any branch: libp2p identity keys and signatures, link
encryption (Noise), distribution of the larger mix keys and records, and a
format/KEM identifier on the wire.

## Building and testing

The C libraries are git submodules under `vendor/`, so fetch them first:

```
git submodule update --init
```

(or clone with `--recurse-submodules`). After that, build as on `master`
(`make setup`, `make test`, `make testComponent`). The C code is compiled by
the Nim build; nothing extra is installed. Build options are passed through `NIMFLAGS`, for example:

```
NIMFLAGS="-d:mixKem=mlkem1024" make test
nim c -d:release --threads:on -r benchmarks/bench_packet.nim
```

The component tests bind fixed TCP ports, so do not run two suites at once on
one machine.

## Third-party C code (git submodules)

| Submodule | Branches | Origin and pinned commit | Licence |
|---|---|---|---|
| `vendor/mlkem-native` | all | github.com/pq-code-package/mlkem-native `0f69241` | Apache-2.0 OR ISC OR MIT |
| `vendor/mldsa-native` | `pq/signed-mix-records` | github.com/pq-code-package/mldsa-native `8f9223d` | Apache-2.0 OR ISC OR MIT |
| `vendor/highctidh` | `pq/nike-ctidh` | codeberg.org/vula/highctidh `v1.0.2024060500` | public domain |

None of this code is copied into the repository or modified. The glue written
for these branches (build configs, single-file wrappers) is in
`libp2p_mix/pq/c/`; its README says how each library is built.
`tests/vectors/xwing.json` is from the X-Wing IETF draft repository
(github.com/dconnolly/draft-connolly-cfrg-xwing-kem); the ML-DSA vectors on
`pq/signed-mix-records` are from NIST's ACVP server.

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
