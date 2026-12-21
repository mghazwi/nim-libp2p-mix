# Option `nike-ctidh`: hybrid NIKE Sphinx with X25519 + CTIDH

Branch `pq/nike-ctidh`, on top of `pq/base`.

## Summary

The Sphinx format is kept as it is: one blinded group element `alpha`, a
constant-size header, the same `beta`/`gamma`/`delta` and the same SURBs. Only
the group changes. Every group element is now an X25519 element followed by a
CTIDH element, and every private value (node key, ephemeral key, blinding
factor) is an X25519 scalar followed by a CTIDH private key. This is the
construction Katzenpost calls post-quantum "NIKE Sphinx".

It is the smallest post-quantum packet of the options (128 bytes more than the
classical packet at CTIDH-1024) and by far the slowest: on this machine an
intermediate hop processes **5.7 packets per second per core** at CTIDH-1024
with the assembly backend, against about 2 700 for the classical format, and a
sender needs **0.79 s of CPU to build one packet**.

## Design

### Keys and group elements (`libp2p_mix/mix_keys.nim`)

| value | layout | 512 | 1024 | 2048 |
|---|---|---|---|---|
| `MixPublicKey`, Sphinx `alpha`, raw exchange output | X25519 u-coordinate (32) ‖ CTIDH curve coefficient A | 96 | 160 | 288 |
| `MixPrivateKey`, blinding factor | X25519 scalar (32) ‖ CTIDH exponent vector (one signed byte per prime) | 106 | 162 | 263 |
| `MixSharedSecret` (per-hop secret `s`) | SHA-256 output | 32 | 32 | 32 |

The CTIDH public key is the Montgomery coefficient A of a supersingular curve
y² = x³ + Ax² + x over F_p, sent as the little-endian limbs of A in Montgomery
form (what highctidh's `public_key_to_bytes` writes, and what Katzenpost
sends).

`act(element, privateKey)` applies a private value in both groups: an X25519
scalar multiplication and a CTIDH group action. It is used for the key
exchange and for the blinding. Both commute in each half, which is all that
Sphinx needs from its group.

### Per-hop secret (the combiner)

    raw = act(alpha, nodePrivateKey)        # X25519 secret (32) ‖ CTIDH secret
    s   = SHA-256("libp2p-mix/sphinx-nike/x25519+ctidh<bits>/secret/v1" ‖ raw ‖ alpha)

`s` is 32 bytes and feeds the unchanged key derivation of the classical format
(header AES-256-CTR key and IV, MAC key, LIONESS payload key, replay tag
`H(s)`). An attacker must recover both the X25519 and the CTIDH secret to learn
`s`. `alpha` is hashed in so the secret is bound to the element it was derived
from.

### Blinding

    seed      = SHA-256("…/blind/v1" ‖ alpha ‖ s)
    b_x25519  = SHA-256("libp2p-mix/sphinx-nike/blind-x25519/v1" ‖ seed)      # used as the X25519 scalar
    b_ctidh   = CTIDH private key generated from
                SHAKE256("libp2p-mix/ctidh-keygen/v1" ‖ SHA-256("…/blind-ctidh/v1" ‖ seed))
    alpha'    = act(alpha, b_x25519 ‖ b_ctidh)

The CTIDH blinding factor is a real CTIDH private key: highctidh's own key
sampler (`csidh_private_withrng`) is run with a SHAKE256 stream as its random
source, so the factor is distributed exactly like a fresh private key and stays
inside the key space (≈2^256 for all three field sizes) that the constant-time
action is built for. A group element cannot be "multiplied by a hash" in CSIDH;
this is the only way to blind, and it is what Katzenpost does (its KDF output
seeds a deterministic reader that is passed to the scheme's
`GeneratePrivateKey`).

The same function, `deriveBlinder(alpha, s)`, is called by the sender
(`computeAlpha`) and by the hop (`peelLayer`), so they cannot drift apart. The
unit tests check the commutation directly ("blinding commutes with the key
exchange, as Sphinx needs") and end to end over three hops.

### Sender (`computeAlpha` in `sphinx.nim`)

With `x` the ephemeral private key and `b_j` the factor hop `j` applies:

    alpha_0 = x · G                          alpha_i = b_{i-1} · alpha_{i-1}
    raw_i   = b_{i-1} · … · b_0 · x · P_i    s_i = combine(raw_i, alpha_i)
    b_i     = deriveBlinder(alpha_i, s_i)

CTIDH private keys cannot be multiplied together before acting (X25519 scalars
can), so `raw_i` costs `i + 1` actions. A path of L hops costs
L(L+1)/2 + L actions: **9 CTIDH actions for L = 3**, plus 3 validations of the
hop public keys. The last hop's blinding factor is not computed, since nobody
uses it. Katzenpost's `createHeader` has the same quadratic loop.

### Hop (`checkReplay`, `matchKey`, `processSphinxPacket`, `peelLayer`)

1. Validate `alpha` (see below). 1 validation.
2. `s = combine(act(alpha, key), alpha)`. 1 action per candidate key.
3. Replay tag, MAC check, header and payload decryption as before.
4. Intermediate hop only: `alpha' = act(alpha, deriveBlinder(alpha, s))`.
   1 action.

So an intermediate hop is 1 validation + 2 actions and an exit hop is
1 validation + 1 action. With key rotation, `matchKey` tries the current key and
then each old key still in its grace window; every extra candidate costs one
more action (84 ms at 1024), while the validation is done once.

The shared secret that `checkReplay`/`matchKey` hand to `processSphinxPacket`
is now a `HopSecret`, which carries the validated `alpha` next to the secret.
`processSphinxPacket` refuses it for a packet with a different `alpha`
(constant-time comparison). That keeps one validation per packet instead of
two, and closes a gap that would otherwise exist: the MAC does not cover
`alpha`, and `alpha` is what gets blinded.

## Wire layout

Unchanged from the classical format except for the size of `alpha`
(`serialization.nim`). `MessageSize` stays 3968, so `PacketSize` grows.

| field | classical | CTIDH-512 | CTIDH-1024 | CTIDH-2048 |
|---|---|---|---|---|
| alpha | 32 | 96 (32 + 64) | 160 (32 + 128) | 288 (32 + 256) |
| beta ((r(t+1)+1)·k, r = 5) | 576 | 576 | 576 | 576 |
| gamma | 16 | 16 | 16 | 16 |
| **header** | 624 | 688 | **752** | 880 |
| delta (payload, 3968 + 16) | 3984 | 3984 | 3984 | 3984 |
| **packet** | 4608 | 4672 | **4736** | 4864 |
| overhead per packet | 640 | 704 | 768 | 896 |
| SURB (header + 94 address + 32 key) | 750 | 814 | 878 | 1006 |
| SURBs that fit in one message | 5 | 4 | 4 | 3 |
| published mix public key | 32 | 96 | 160 | 288 |

The header does not grow with the number of hops, and SURBs work exactly as
before (a SURB is a header plus first hop and key), which is the reason to look
at this option at all.

## Validation of public elements

`validateMixElement` is applied to every `alpha` a hop receives and, on the
sender, to every hop public key taken from the node pool:

- X25519 half: canonical and not all zero (as in the classical format); a
  low-order point is rejected after the multiplication, when the result is zero.
- CTIDH half: highctidh's `validate`, which checks that A is a canonical field
  element and that the curve is supersingular (it finds a point whose order
  divides p + 1 and exceeds 4√p). The base curve A = 0 is rejected separately:
  it is a valid curve, but as a peer element it makes the "shared" secret equal
  to the node's public key (Katzenpost rejects it as well).

Cost, measured separately (assembly backend): 0.85 ms at 512, **7.1 ms at
1024**, 108 ms at 2048 for a valid element, about a quarter of that for an
invalid one. At 1024 that is 4 % of an intermediate hop.

**Skipping it is not safe.** A node key is static for a rotation interval and
`alpha` is chosen by whoever sends the packet. The action's algorithm and its
constant-time claims assume a supersingular curve with the expected group
structure; on any other curve the node would run its long-term key, and then a
blinding factor derived from its secret, on attacker-chosen input, and return a
function of that as `alpha'`. The CSIDH papers require validation for static
keys for this reason.

What can be skipped, and is: the output of an action on a valid curve is valid,
so the hop does not re-validate `alpha` before blinding, and the sender does
not validate intermediate values. Katzenpost's binding validates inside every
`Blind` and `DeriveSecret` (highctidh's `csidh()` always validates), i.e. twice
per intermediate hop.

Not done: the sender re-validates the same hop public keys on every packet
(3 × 7 ms of 790 ms). A node pool that validated keys once on insertion would
remove that; it would not change the picture.

## Constant-time notes

- highctidh's action is designed to be constant-time in the private key
  (fixed number of isogenies per batch with dummy operations, upstream tests
  this with its `crypto_declassify` annotations under valgrind). **We did not
  re-verify this**, for this build or the Nim call path.
- The action is randomised (Elligator points, retries). It draws that
  randomness from the OS (`getrandom`) inside the C library, not from the
  caller's `Rng`. Its running time varies between calls for that reason.
- Validation runs in variable time, on public data only.
- Seeded key generation (and so blinder derivation) uses rejection sampling:
  its time depends on the rejected candidates, which are independent of the
  accepted key.
- The assembly backend needs BMI2 and ADX at run time and fails with an
  illegal instruction on CPUs without them; there is no run-time dispatch.
- Private values are wiped with `burnMem` on the Nim side and with a volatile
  wipe in the C wrapper. The internals of highctidh's action are not audited
  for stack residue.

## Build

- `-d:mixCtidh=512|1024|2048`, default **1024** (the option under evaluation).
  All test and benchmark builds default to 1024; nothing was switched to 512
  to make tests pass.
- `-d:mixCtidhBackend=asm|portable`, default `asm` on x86-64 Linux, `portable`
  (fiat-crypto C) elsewhere. 2048 is wired up for the assembly backend only.
- Little-endian hosts only (compile-time error otherwise): seeded key
  generation writes host-order words, and sender and hop must derive the same
  blinding factor.
- highctidh v1.0.2024060500 is the git submodule `vendor/highctidh`
  (`codeberg.org/vula/highctidh`), unmodified. See `libp2p_mix/pq/c/README.md`
  for how the build differs from upstream's. `libp2p_mix/pq/c/mix_ctidh.c` is
  a small byte-oriented wrapper written for this branch.

## Deviations from Katzenpost (hpqc `nike/hybrid`, `nike/ctidh`, `core/sphinx`)

Checked against the current `katzenpost/hpqc` and `katzenpost/katzenpost`
sources.

| | Katzenpost | this branch |
|---|---|---|
| hybrid element | sub-scheme elements concatenated | same (X25519 first) |
| hop secret | bare concatenation of the sub-secrets, given to HKDF-SHA256 | SHA-256(label ‖ X25519 secret ‖ CTIDH secret ‖ alpha), 32 bytes, given to the existing KDF of this library |
| blinding factor | part of the HKDF output seeds a deterministic reader; the hybrid scheme draws both private keys from that one stream | SHA-256(label ‖ alpha ‖ s) as seed; separate labelled hashes for the X25519 scalar and for the SHAKE256 stream that drives CTIDH key generation |
| blinding input | secret only | alpha and secret, as in this library's classical format |
| validation | inside every `csidh()` call (every exchange and every blind) | once per received element; not repeated on action outputs |
| CTIDH backend | portable C by default (Go binding) | x86-64 assembly by default |
| rest of the packet | Katzenpost Sphinx (routing commands, per-hop MAC, SPRP) | unchanged libp2p-mix format (beta/gamma/delta, LIONESS, embedded SURBs) |

The two are **not wire compatible**, and blinding factors differ, so this is
the same construction and not the same protocol.

## Measurements

Machine: `Intel(R) Xeon(R) Processor @ 2.30GHz` (model name from
`/proc/cpuinfo`; 4 virtual cores, AVX2/AVX-512, BMI2 and ADX present), shared
with other agents' builds. The numbers below were taken while the load average
was below about 1; they repeated within a few percent between two runs an hour
apart. Release builds, medians. highctidh was built with its untuned `steps`
tables and without `-march=native`.

### Primitives (`benchmarks/bench_ctidh.nim`, 30 iterations; 10 for 2048), CPU time

| operation | 512 asm | 512 portable | 1024 asm | 1024 portable | 2048 asm |
|---|---|---|---|---|---|
| CTIDH group action | 26.7 ms | 93.0 ms | **81.1 ms** | 580 ms | 535 ms |
| CTIDH public key from private (action on base curve) | 26.8 ms | 91.1 ms | 82.7 ms | 574 ms | 530 ms |
| CTIDH private key from a seed | 22 µs | 24 µs | 39 µs | 42 µs | 26 µs |
| CTIDH validation, valid element | 0.85 ms | 3.0 ms | **7.1 ms** | 50.7 ms | 108 ms |
| CTIDH validation, invalid element | 0.26 ms | 0.92 ms | 1.9 ms | 13.4 ms | 26.3 ms |
| blinding factor derivation (both halves) | 22 µs | 31 µs | 48 µs | 44 µs | 29 µs |
| hybrid blinding (X25519 + CTIDH action) | 26.9 ms | 91.6 ms | **82.8 ms** | 578 ms | 525 ms |
| hybrid key pair generation | 26.9 ms | 91.1 ms | 82.4 ms | 566 ms | 531 ms |
| hybrid validation | 0.85 ms | 3.0 ms | 7.1 ms | 51.3 ms | 108 ms |
| one X25519 scalar multiplication, same build | 57 µs | 56 µs | **61 µs** | 57 µs | 56 µs |

One CTIDH-1024 action costs about **1 300 X25519 scalar multiplications**
(assembly) or 10 000 (portable C). CTIDH-512 is about 470 (assembly).

Raw output: `results/nike-ctidh-primitives-<bits>[-portable].json`.

### Packets (`benchmarks/bench_packet.nim`, `BENCH_ITERS=20`, format `sphinx-nike-hybrid`)

The benchmark's default of 200 iterations would take about an hour for 1024;
20 were used for every variant.

| | classical (pq/base) | 512 asm | 512 portable | **1024 asm** | 1024 portable | 2048 asm |
|---|---|---|---|---|---|---|
| mix key generation | 0.06 ms | 27.4 ms | 91.6 ms | **84.6 ms** | 605 ms | 544 ms |
| wrap (sender, 3 hops) | 1.26 ms | 252 ms | 851 ms | **786 ms** | 5.46 s | 5.22 s |
| intermediate hop | 0.37 ms | 56.4 ms | 190 ms | **177 ms** | 1.25 s | 1.19 s |
| exit hop | 0.31 ms | 28.6 ms | 96.6 ms | **90.6 ms** | 630 ms | 642 ms |
| SURB create | 0.61 ms | 250 ms | 849 ms | **783 ms** | 5.44 s | 5.27 s |
| SURB use (reply sender) | 0.23 ms | 0.24 ms | 0.24 ms | 0.27 ms | 0.24 ms | 0.24 ms |
| SURB recover | 0.92 ms | 0.93 ms | 0.92 ms | 1.01 ms | 0.92 ms | 0.91 ms |
| **intermediate hop, packets/s per core** | ≈2 700 | 17.7 | 5.3 | **5.7** | 0.8 | 0.84 |
| sender, packets/s per core | ≈790 | 4.0 | 1.2 | **1.3** | 0.18 | 0.19 |

Raw output: `results/nike-ctidh-{512,1024,2048}.json`,
`nike-ctidh-{512,1024}-portable.json`.

### What the numbers mean

For CTIDH-1024 with the assembly backend:

- **A mix node forwards under 6 packets per second per core**, about 480 times
  fewer than the classical format. A 4-core machine with a worker pool would
  manage about 22; this code base has no worker pool (next point).
- **All packet cryptography runs on the single chronos event loop.** A node
  that wraps a packet blocks its loop for 0.79 s, and for 0.18 s for each packet
  it forwards. Timers, dials, delays and other streams wait. The classical
  format never had to care; this one needs the Sphinx work moved to worker
  threads before it could be used, and that is not done.
- **End-to-end latency**: 0.79 s to build + 2 × 0.18 s + 0.09 s to process =
  about 1.2 s of pure computation for one message on an idle path, before any
  mixing delay. A request with a reply adds SURB creation on the sender
  (another 0.78 s per SURB) and the reply's three hops (0.44 s).
- **Cover traffic**: every packet, cover or real, costs about 1.2 s of CPU
  across the network, 0.79 s of it at the node that emits it. A node spending
  one whole core on cover can emit about one packet per second and then forwards
  nothing. Constant-rate cover at rates that the classical format handles
  without noticing (the component tests use 2.5 packets per second per node) is
  out of reach, even at CTIDH-512. Precomputing cover packets moves the cost in
  time and does not reduce it.
- **Denial of service**: a packet with a valid `alpha` and a wrong MAC still
  costs the hop one validation and one action (≈88 ms) before it is rejected.
  Such packets cost nothing to make (one valid curve can be reused, and the
  replay tag is only stored after the MAC verifies), so about 12 junk packets
  per second, under 60 kB/s, saturate one core of a hop. Invalid curves are
  cheap to reject (1.9 ms).
- **Key rotation**: during a grace window, packets for the older key cost one
  extra action (2 candidates: 261 ms for an intermediate hop).
- CTIDH-512 is about 3 times faster and still two orders of magnitude from
  practical, and its quantum security is the most disputed (below). CTIDH-2048
  and the portable backend at 1024 are over a second per hop.
- Upstream can tune its `steps` tables for the machine, and `-march=native`
  enables its AVX2 sorting in key generation. Neither was tried, so their
  effect here is unknown; nothing about them suggests an order of magnitude.

## Tests

Nothing was deleted, skipped or weakened, and no timeout was raised anywhere
in the tree. Existing tests were adapted only for the changed key type
(`FieldElement`/`Curve25519Key` → `MixPublicKey`/`MixPrivateKey`,
`generateKeyPair()` → `generateMixKeyPair(rng)`, `key.multiply` →
`key.sharedSecret`) and unused imports of `curve25519` were removed.

Added: `tests/test_ctidh.nim` (binding: sizes, deterministic seeded keys,
commutation, invalid keys), `tests/test_mix_keys.nim` (hybrid keys, combiner,
blinding commutation, validation of both halves, low-order X25519), and in
`tests/test_sphinx.nim`: non-supersingular and base-curve `alpha` rejected,
secret depends on both halves of `alpha`, a shared secret refused for a packet
with a different valid `alpha`, each hop forwards an `alpha` that differs in
both halves, wrapping rejects an invalid hop key, `matchKey` rejects an invalid
CTIDH part.

### Unit tests

CTIDH-1024, assembly backend: `289 tests run (107.4s): 289 OK, 0 FAILED,
0 SKIPPED` (pq/base: 269 tests). Not run as a full suite for 512 or 2048.

### Component tests (real libp2p nodes, all on one event loop, unmodified timeouts)

| build | result | wall-clock |
|---|---|---|
| pq/base (classical) | 148 OK | about 2 min |
| CTIDH-512, asm | 146 OK, 2 FAILED | 391 s |
| **CTIDH-1024, asm** | **141 OK, 7 FAILED** | **846 s** |

Run in the private network namespace of `pq.sh comp`, on an otherwise idle
machine, so the failures are not port collisions. An earlier run of the same
binary outside the namespace, while other agents' component tests were using
the same ports, failed 39 tests; that result was a collision artefact.

The 7 failures at CTIDH-1024, all caused by the time the cryptography takes:

| test | how it fails | why |
|---|---|---|
| Cover Traffic: cover from a cover config emits on running nodes | `checkUntilTimeout`: no cover packet received | 5 nodes on one thread each owe a cover packet every 400 ms in 1 s epochs; building one takes 0.79 s (0.25 s at 512). Packets arrive after their epoch and are dropped ("Slot exhaustion", "Spam protection verification failed" in the log). Also fails at 512. |
| Cover Traffic: cover from a cover config precomputes and emits when enabled | same | same. Also fails at 512. |
| Hop backoff: a hop that failed a dial is not selected again during the backoff | `check not coverSelected` | the test does up to 70 sends and 40 cover builds inside the default 1-minute backoff; at 0.79 s per packet the backoff expires first (test ran 73 s). Passes at 512. |
| Hop backoff: a first hop that refuses the mix protocol on an open connection is backed off | `check not coverSelected` | same (63 s). Passes at 512. |
| Key Rotation: a packet built for an old key is delivered in the grace window | `wait(2.seconds)` for delivery | with 1 s rotation and 2 s grace, building the packet (0.79 s) and three hops (0.44 s, more when a hop has to try a second candidate key) do not reliably finish in 2 s; ten rings rotating every second on the same thread also spend 0.84 s per second generating keys. Passes at 512. |
| Key Rotation: a node whose record is older than the rotation interval is left off paths | `wait(2.seconds)` for delivery | same. Passes at 512. |
| Hop stream cache: concurrent requests and retries reuse one cached stream per peer | `wait(5.seconds)` on write/read | 8 concurrent request/reply exchanges on one thread: 8 wraps and at least 8 SURBs are 12.6 s or more of blocking work before the first reply can come back. Passes at 512. |

As a check that the two cover failures are speed and not a logic error, the
cover-traffic component file was run once with the test network's epoch
temporarily changed from 1 s to 30 s (not committed): all 20 of its tests
passed at CTIDH-512 and at CTIDH-1024.

## Security notes and caveats

- **Disputed quantum security.** CSIDH's quantum security rests on the cost
  of Kuperberg-style subexponential attacks on the hidden-shift problem, and
  estimates differ widely. Peikert (2020) and Bonnetain–Schrottenloher (2020)
  put CSIDH-512 well below the NIST level 1 it was proposed for (on the order
  of 2^60 or fewer quantum operations by some counts); Chávez-Saab,
  Chi-Domínguez, Jaques and Rodríguez-Henríquez ("The SQALE of CSIDH") argue
  that primes from roughly 2 000 to over 5 000 bits are needed for level 1,
  depending on how the quantum hardware is costed. Under the conservative estimates
  CTIDH-1024 is not a level-1 scheme and CTIDH-512 should be treated as having
  no reliable post-quantum margin. Classical security is not in question at
  these sizes. The 2022 attacks that broke SIDH/SIKE do not apply (CSIDH
  publishes no torsion points), but they are a reminder of how young isogeny
  cryptanalysis is.
- **No standard.** CSIDH/CTIDH is not a NIST standard or candidate, is not in
  NSA's CNSA 2.0 (which names ML-KEM-1024 for key establishment), and has no
  FIPS-validated implementation. If the motivation is compliance with that
  advice, this option does not provide it.
- **What the X25519 hybrid rescues.** If CTIDH is broken (classically or
  quantumly), the packets are exactly as secure as the classical format is
  today: fine against classical attackers.
- **What it does not rescue.** Against a quantum attacker, everything rests on
  CTIDH alone. Recorded traffic can be attacked later ("harvest now, decrypt
  later"), so a later break of CTIDH-1024 unlinks today's packets
  retroactively. The hybrid also does not help with performance or with the
  denial-of-service exposure.
- **Linkability through one half.** `alpha` is blinded in both halves with
  factors derived from `s`. An attacker who breaks one group but not the other
  still cannot compute `s`, so cannot link `alpha` to `alpha'`; both halves
  must fall. (Blinding only one half would have left the other as a tag that
  follows the packet along the path.)
- **Implementation maturity.** highctidh is a research implementation with one
  production user (Katzenpost). It has not had the review that X25519 or
  ML-KEM implementations have had. Its `assert`s are left enabled, so an
  internal inconsistency aborts the process.
- **Replay and tagging** are as in the classical format: the replay tag is
  `H(s)`, the MAC does not cover `alpha` or `delta`.
- **Node authentication, signatures.** This branch changes only the mix key
  agreement. libp2p peer identities and anything signed with Ed25519 or
  secp256k1 are untouched.
- 256-bit symmetric keys come from `pq/base`.

## Unfinished

- No worker threads for the Sphinx cryptography; without them a node's event
  loop stalls for hundreds of milliseconds per packet. This is the first thing
  a real deployment would need, and it would still leave single-digit packets
  per second per core.
- 7 component tests fail at CTIDH-1024 and 2 at CTIDH-512, all on timing (table
  above). They were left failing instead of raising timeouts.
- Unit and component suites were not run for 2048 or for the portable backend
  (benchmarks only), and nothing was run on a non-x86 or big-endian host.
- Hop public keys are re-validated by the sender on every packet; no cache.
- No run-time CPU feature check for the assembly backend.
- Constant-time behaviour of this build was not verified; `steps`
  tables are untuned.
- 2048-bit portable arithmetic is not wired up.
- No known-answer test against Katzenpost/highctidh vectors: the binding is
  tested for self-consistency (commutation, determinism, validation), not
  against upstream's test vectors.
- No wire-format versioning or negotiation between field sizes; all nodes must
  be built with the same `-d:mixCtidh`.
- `docs/post-quantum.md`'s KEM layer (`-d:mixKem`) is unused by this format;
  the benchmark's `kem_reference` block is the pq/base reference only.
