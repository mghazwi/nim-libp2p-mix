# Option: post-quantum signed mix key records

Branch `pq/signed-mix-records`, on top of `pq/base`.

This option does not change the packet format. It authenticates the thing every
packet format depends on: the statement "peer P currently uses mix public key
K". A node signs that statement with its libp2p identity key (secp256k1) **and**
an ML-DSA key (FIPS 204), and a pool can be told to use only mix keys that
arrived this way.

It is complementary to the KEM branches. A post-quantum KEM protects a packet
against an attacker who records it now and breaks X25519 later. It does not
help if the attacker can make the sender encrypt to the attacker's own KEM key,
and today nothing in the library stops that: `MixNodePool.add` takes a
`MixPubInfo` on trust, and whatever fed it (a discovery record, usually) is
authenticated at best by a secp256k1 signature, which a quantum computer forges.

Read "What this does and does not give" before relying on any of it: the
PeerId does not commit to the ML-DSA key, and that limits what can be promised.

## What was built

| Part | Where |
|---|---|
| ML-DSA-65 / ML-DSA-87 binding | `libp2p_mix/pq/mldsa.nim`, `libp2p_mix/pq/c/`, submodule `vendor/mldsa-native` |
| Scheme selection `-d:mixSig=mldsa65\|mldsa87` | `libp2p_mix/pq/sig.nim` |
| Hybrid signature secp256k1 + ML-DSA | `libp2p_mix/pq/hybrid_sig.nim` |
| Signed record, encoding, signer | `libp2p_mix/mix_record.nim` |
| Pool: `addSigned`, pinning, rollback, `requireSignedRecords` | `libp2p_mix/pool.nim` |
| Rotation: `recordLifetime`, `onSignedMixRecord`, `localSignedMixRecord` | `key_rotation.nim`, `mix_protocol.nim` |
| Hop address codec for other PeerId forms (opt-in) | `libp2p_mix/multiaddr.nim` |
| Benchmark | `benchmarks/bench_records.nim` |

### ML-DSA binding

mldsa-native (commit `8f9223df`) is a git submodule used the same way as
mlkem-native: its `mldsa/` tree, C backend only, one compilation unit for ML-DSA-65 and ML-DSA-87
(`mldsa_native_all.c`), internal symbols `static`, public symbols prefixed
`mldsa65_` / `mldsa87_`, compiled through `{.compile.}`. The config sets
`MLD_CONFIG_NO_RANDOMIZED_API`, so the library never asks for randomness: key
generation takes a 32-byte seed and signing takes the 32-byte `rnd`, both from
the caller's `Rng`. Signing is the FIPS 204 "pure" external interface with a
context string, built on `signature_internal` by prefixing
`0x00 || len(ctx) || ctx`; verification uses the library's `verify`.

Signatures are hedged (fresh `rnd` per signature). `pqSignDerand` with zero
`rnd` gives the deterministic variant.

Known-answer tests: `tests/vectors/mldsa_acvp.json` is a subset of the NIST ACVP
vectors (usnistgov/ACVP-Server, commit `c719d09b`; the extraction script is next
to it), for both parameter sets: keyGen (seed to key pair), sigGen external/pure
in deterministic and hedged form (exact signature bytes), and sigVer with valid
signatures and modified message, `z`, hint and commitment cases.

### Hybrid signature

A hybrid signature is `secp256k1 r||s (64) || ML-DSA signature`, and is valid
only if both parts verify. Both parts sign the same bytes:

```
u8 len || "libp2p-mix/hybrid-sig/v1/secp256k1+ml-dsa-65"
u8 len || label                      (the use; "mix-record" for records)
pk_secp256k1 (33, compressed) || pk_mldsa (1952 or 2592)
u64 len || message
```

- Both public keys are inside the signed bytes, so a component signature made
  under key pair (A_secp, A_mldsa) does not verify under (A_secp, B_mldsa) or
  (B_secp, A_mldsa). There is a test that mixes halves and keys in each way.
- The domain string names the construction and both algorithms, and is also the
  ML-DSA context string, so the ML-DSA half is not a valid plain ML-DSA
  signature of the message, and a record signed for `mldsa65` cannot be
  presented to an `mldsa87` build.
- secp256k1 signs SHA-256 of those bytes (the libp2p `sign`); ML-DSA signs them
  directly (no pre-hash, so ML-DSA's security does not rest on SHA-256
  collision resistance).
- libsecp256k1 accepts only low-S signatures, and public keys are accepted only
  in compressed form, so there is one encoding per key and per (r, s).

Sizes: public key 33 + 1952 = 1985 bytes, signature 64 + 3309 = 3373 bytes
(ML-DSA-65); 2625 and 4691 bytes with ML-DSA-87.

### Signed mix record: wire layout (version 1)

Integers are big-endian.

| Bytes | Field | Default build |
|---|---|---|
| 1 | version = 1 | 1 |
| 1 + n | PeerId: length, bytes | 1 + 39 |
| 8 | sequence number | 8 |
| 8 | not-before, Unix seconds | 8 |
| 8 | not-after, Unix seconds (inclusive) | 8 |
| 1 + n | mix key scheme name (`MixKeySchemeName`) | 1 + 11 (`x25519-nike`) |
| 2 + n | mix public key: length, `MixPublicKeySize` raw bytes | 2 + 32 |
| 1 | number of addresses, 1 to 8 | 1 |
| 1 + n each | address: length, binary multiaddr | 1 + 8 (`/ip4/../tcp/..`) |
| 1 + n | signature scheme name | 1 + 19 (`secp256k1+ml-dsa-65`) |
| 33 | secp256k1 public key, compressed | 33 |
| P | ML-DSA public key | 1952 |
| 64 + S | hybrid signature over all bytes above, label `mix-record` | 3373 |
| | **total** | **5499** |

The mix key is copied as `MixPublicKeySize` raw bytes of `MixPublicKey`, with a
compile-time check that the type is a flat byte block of that size, so a branch
where `MixPublicKey` is a 1216-byte or 1568-byte KEM key needs no change here.

Parsing (`SignedMixRecord.decode`) is strict. It rejects: any version but 1; a
mix key scheme name or signature scheme name other than this build's; a mix key
length other than `MixPublicKeySize`; zero or more than 8 addresses; an address
that is not a multiaddr or not in canonical form; a secp256k1 key not in
compressed form; any truncation (every prefix is tested); trailing bytes.

Total sizes (one address, 39-byte PeerId):

| Mix key | secp256k1 + ML-DSA-65 | secp256k1 + ML-DSA-87 |
|---|---|---|
| 32 B (X25519, today) | 5499 | 7457 |
| 1216 B (X-Wing) | 6683 | 8641 |
| 1568 B (ML-KEM-1024) | 7035 | 8993 |

(The X-Wing and ML-KEM rows assume an 11-byte scheme name; another name changes
the total by the difference in length.)

### Validity window and sequence number

- `notBefore` / `notAfter` are wall-clock Unix seconds, because the record is
  read on other machines. Granularity is one second, so rotation intervals
  below about a second cannot be expressed.
- For a rotating node the window is `KeyRotationConfig.recordLifetime` =
  `2 * rotationInterval + replacedRecordLifetime` from when the key is
  generated (2 h 15 min with the defaults). Reasoning: a key is current for one
  rotation interval U; the spec assumes its record can still be obtained for D
  after it is replaced; and a node that obtained it uses it for up to another U
  (the pool's `maxRecordAge`) before fetching again. So `2U + D` is the last
  moment the existing unsigned rules could still build a packet for the key. The
  node accepts the key for `U + G`, and the config constraint
  `G > U + D + 2 * maxTransit` means a packet or SURB built in the record's
  last second still arrives while the key is accepted. Signing the window into
  the record turns the spec's *assumption* about the discovery system (D) into
  something the verifier enforces.
- The pool applies both limits: an entry stops being used at the earlier of
  "obtained more than `maxRecordAge` ago" and "record's not-after".
- A verifier accepts a record up to `DefaultRecordClockSkew` (60 s) before its
  not-before, and not at all after its not-after. A verifier whose clock runs
  late could otherwise stretch the window past the point where the node
  destroys the key.
- Without a key ring, the window defaults to 24 h (`DefaultStaticRecordLifetime`).
- The sequence number is `max(previous + 1, Unix time in ms)`. It is strictly
  increasing within a run and, because it follows the clock, a restarted node
  that kept nothing still signs above its old numbers. A node can also store
  `lastSeqNo` and pass it back to `MixRecordSigner.new`.

### Pool

`pool.addSigned(record, now, allowSigKeyChange = false)` (also takes the encoded
bytes) accepts a record only if all of these hold, and stores nothing otherwise:

1. it is inside its validity window;
2. its ML-DSA key matches the pin for the PeerId, if there is one;
3. its sequence number is not lower than the highest accepted for the PeerId
   (`RecordRollback`), and if equal, it is byte-for-byte the same record
   (`RecordSeqConflict`);
4. its PeerId is derived from its secp256k1 key, and both signatures verify;
5. at least one address can be encoded as a hop address.

The cheap checks run first, the two signature verifications last. On success
the pool pins the ML-DSA key (SHA-256 of it), records the sequence number, and
writes the mix key, addresses and secp256k1 key to the peer store exactly as
`add` does.

- **Pinning.** The first accepted record pins the peer's ML-DSA key. Later
  records with another ML-DSA key are rejected (`RecordSigKeyMismatch`) unless
  the caller passes `allowSigKeyChange = true`. `pinSigKey(peerId, key or pin)`
  sets a pin before any record is seen; `unpinSigKey` forgets pin and sequence
  number; `sigKeyPin` reads it. Pins and sequence numbers survive
  `pool.remove`.
- **`requireSignedRecords`** (pool and `MixProtocol.new` option, default off).
  When on: `add(MixPubInfo)` is refused (`tryAdd` returns the reason, `add`
  logs it); a key written directly into `MixPubKeyBook` is ignored; an explicit
  destination (`getHop(info)`) must name the key of a valid signed record;
  entries vanish when their record expires.
- **Default (off).** Unsigned `add` works as before and all existing tests pass
  unchanged. One new rule applies even here: an unsigned entry cannot change
  the mix key of a peer whose ML-DSA key is pinned (otherwise an unsigned
  record would be a trivial downgrade).

`add` keeps its `void` signature so existing callers compile; `tryAdd` is the
variant that reports a refusal.

### Key rotation

- `mixProto.onSignedMixRecord(signer, publish)` installs the ring's key handler
  so that `publish` receives a freshly signed record for the current key at
  once and at every rotation (one record for the fixed key without a ring).
- `mixProto.signedRecordKeyHandler(signer, publish)` returns that handler, for
  an application that wants to compose it with its own.
- `mixProto.localSignedMixRecord(signer)` signs a record for the current key on
  demand (new sequence number each call).
- `MixRecordSigner` holds the hybrid private key and the sequence counter.
  `generate(libp2pPrivKey, rng)` makes a fresh ML-DSA key; `new(privateKey, rng,
  lastSeqNo)` restores a stored one. The ML-DSA key is long-term: peers pin it,
  so a node must persist it. The library does not store it.

Signing happens inside the ring's update (about 0.33 ms).

## What this does and does not give against a quantum attacker

Assume an attacker with a quantum computer large enough to break secp256k1.
A secp256k1 PeerId *contains* the public key, so the attacker can compute the
private identity key of any peer whose PeerId it has seen, and sign anything
that peer could sign classically.

**The binding of ML-DSA key to peer is only classical.** The PeerId commits to
the secp256k1 key alone. The record carries the ML-DSA key and the secp256k1
signature covers it, which proves "the holder of the identity key chose this
ML-DSA key" to anyone who trusts secp256k1. The quantum attacker *is* a holder
of the identity key. It can generate its own ML-DSA key and produce a record
for the victim's PeerId that passes `verify` completely. The test "a different
ML-DSA key for a pinned peer is rejected" builds exactly this forgery and shows
it is a valid record on its own.

So a record alone proves nothing post-quantum. What the verifier already
knows decides the outcome:

| Situation | Outcome |
|---|---|
| Verifier holds the honest ML-DSA pin (from an earlier record, or set with `pinSigKey` from a trusted source) | Forgery rejected. The attacker would have to forge ML-DSA. **This is the protection this branch gives.** |
| First contact, no pin, attacker's record arrives first | Forgery accepted and the **attacker's key is pinned**. The honest node's records are then rejected. The attacker reads that hop for as long as it keeps publishing. |
| First contact, no pin, honest record arrives first | Honest key pinned; later forgeries rejected. |
| Pins lost (the pool keeps them in memory only; a restart forgets them unless the application saves and restores them) | Back to first contact. |
| Honest node replaces its ML-DSA key | Indistinguishable from the attack. Rejected unless the application allows it, and the application has no cryptographic way to tell either. |
| Classical attacker (today) | Cannot forge either half. Signed records already improve on today's library, where a mix key is whatever the application passed in: they add expiry, rollback protection and a stable key history per peer. |

Consequences worth stating plainly:

- **Trust on first use, and the "first use" has to happen before the attacker
  can forge.** A network whose nodes exchange and pin ML-DSA keys while
  secp256k1 is still sound, and persist the pins, keeps authenticated mix keys
  for those peers afterwards. Every peer met for the first time after that
  point is unauthenticated unless its pin comes from somewhere trusted.
- **Signatures cannot be harvested.** Unlike the KEM question there is no
  record-now-break-later attack on authentication: a forgery has to be made
  while the verifier is listening. That is why this can be deployed later than
  the KEM change, but the pins have to be in place before it is needed.
- **Lock-out.** Pinning plus rollback protection give an attacker who gets in
  first (or the holder of a stolen ML-DSA key) a denial of service: a forged
  record with sequence number 2^64 - 1 makes that pool refuse every later record
  for the PeerId until the application calls `unpinSigKey`.
- **No revocation and no transparency.** A node whose ML-DSA key is stolen
  cannot tell anyone. A node (or key thief) can sign different records for
  different verifiers; nothing detects it.
- **The hop connections stay classical.** libp2p Noise authenticates with the
  secp256k1 identity and agrees keys with X25519. A quantum attacker can
  impersonate any hop on the transport and decrypt recorded transport sessions.
  With authentic mix keys and a post-quantum KEM the Sphinx layer still hides
  content and next hop; the transport layer adds nothing against that attacker.
  The exit-to-destination stream is ordinary libp2p and is not protected.
- **Addresses are signed but not enforced.** The pool adds the record's
  addresses to the address book, where identify and other protocols also write.
  A wrong address sends packets to the wrong machine, which cannot process them
  without the mix key: a denial of service, not a disclosure.
- **Replay inside the window.** An old record that has not expired is accepted
  by a verifier that has not seen a newer one. That is the situation the
  rotation spec already budgets for (the key is still accepted); the window
  bounds it.
- **State grows.** A pin (32 B) and a sequence state (40 B) are kept for every
  PeerId ever accepted, also after `remove`. Each costs the sender a valid
  signature under a fresh identity, so growth is bounded by how many identities
  the application feeds in, not by the library.

### What a real fix needs

The PeerId has to commit to the post-quantum key. In libp2p terms:

1. **A new key type in the libp2p key protobuf** (`KeyType` has RSA, Ed25519,
   Secp256k1, ECDSA): either ML-DSA alone or a composite such as
   secp256k1/Ed25519 + ML-DSA-65 whose signature is valid only if both halves
   are. The serialised public key is about 2 kB, far over the 42-byte inline
   limit, so the PeerId becomes the SHA-256 multihash of it (34 bytes). SHA-256
   is fine here: Grover leaves about 128 bits against second preimages. To my
   knowledge no such key type is standardised in the libp2p specs yet; this
   needs a spec change, not just code.
2. **nim-libp2p**: the key type in `crypto/crypto.nim` (sign, verify, protobuf
   encoding, `PeerId.init`), and everything that assumes the key can be
   recovered from the PeerId. With a hashed PeerId the full key must be sent:
   in the Noise handshake payload and in identify (2 kB each), and in signed
   peer records / envelopes.
3. **Handshakes.** Noise and TLS identity proofs then become post-quantum
   authenticated for free (they sign the static key with the identity key).
   Their key agreement is still X25519; a hybrid KEM handshake is a separate
   change.
4. **This library** assumes secp256k1 in several places: `MixPubInfo.libp2pPubKey`
   and `MixNodeInfo` are `SkPublicKey` / `SkPrivateKey`; `pool.getHop` requires a
   `Secp256k1` entry in the key book; `multiaddr.nim` required 39-byte PeerIds
   (see below). With a PQ identity, a signed record no longer needs to carry or
   pin a separate ML-DSA key: the record is signed with the identity key and
   the PeerId check is the whole binding. The record format has a version byte
   and a signature scheme name for that change.

Until then the options for first contact are the ones any PKI has: ship pins
with the software or a bootstrap list (`pinSigKey`), have a set of directory
authorities with configured ML-DSA keys sign the node list (what Katzenpost
does), or accept trust on first use.

## Hop addresses and other PeerId forms (stretch item)

`AddrSize` is 94 bytes: 4 (IPv4) + 1 (protocol) + 2 (port) = 7, leaving 87 for
PeerIds. The old layout was two fixed 39-byte slots (relay, node) and 9 spare
bytes. A PeerId is a multihash and carries its own length in its second byte, so
no extra field is needed to make it variable:

- `bytesToMultiAddr` now reads each PeerId at the length its header gives.
  A 39-byte PeerId decodes exactly as before, so the encoding of every address
  the library produced so far is unchanged.
- `multiAddrToBytes(peerId, ma, allowAnyPeerId = true)` encodes any PeerId that
  fits: 34-byte SHA-256 PeerIds (RSA today, any future large key), 38-byte
  Ed25519, 39-byte secp256k1, in either the node or the relay position. The
  default (`false`) keeps the old "secp256k1 only" rule, and the existing tests
  that assert it are untouched.
- Capacity: two PeerIds must share 87 bytes. 39 + 39, 34 + 34, 44 + 39 fit;
  two 44-byte PeerIds (the largest inline key, 42 bytes) do not, by one byte.
- Slightly stricter than before: non-zero bytes after the PeerId(s) that are
  not a second PeerId are now an error (they were ignored).

**Not done:** nothing in `MixProtocol` passes `allowAnyPeerId`. Turning it on
end to end needs a protocol option, and for *mix nodes* (as opposed to
destinations and relays) the secp256k1 assumptions listed above must go first.
Old nodes cannot decode the shorter forms, so it is also a network-wide
upgrade. The finding is that the address field is not the obstacle to a hashed
(post-quantum) PeerId: 34 bytes is smaller than what is there now.

## Measurements

`benchmarks/bench_records.nim`, release build, C backend (no AVX2), one core of
a shared 4-core machine; medians of 1000 runs. A run while the machine was busy
with other builds and a run while it was quiet agreed within 5 %; the quiet
run is shown. Full output: `/home/user/work/results/signed-mix-records.json`.

| | Public key | Private key | Signature | Keygen | Sign | Verify |
|---|---|---|---|---|---|---|
| ML-DSA-65 | 1952 B | 4032 B | 3309 B | 110 µs | 291 µs | 102 µs |
| ML-DSA-87 | 2592 B | 4896 B | 4627 B | 161 µs | 366 µs | 165 µs |
| secp256k1 (libp2p) | 33 B | 32 B | 64 B | | 20 µs | 24 µs |
| Hybrid, ML-DSA-65 | 1985 B | | 3373 B | | 326 µs | 138 µs |
| Hybrid, ML-DSA-87 | 2625 B | | 4691 B | | 406 µs | 201 µs |

(Sign and verify are over a record body, 2.1 kB / 2.8 kB. ML-DSA signing time
varies from signature to signature because of its rejection loop.)

Whole record: sign 329 µs, decode + verify 157 µs (ML-DSA-65); 426 µs and
231 µs (ML-DSA-87).

Published bytes per node per day at the default 1-hour rotation (24 records):

| Mix key | ML-DSA-65 | ML-DSA-87 |
|---|---|---|
| 32 B | 131,976 | 178,968 |
| 1216 B (X-Wing) | 160,392 | 207,384 |
| 1568 B (ML-KEM-1024) | 168,840 | 215,832 |

A node that tracks N mix nodes receives N times that: about 160 MB/day for
1000 nodes with X-Wing keys, and 1000 x 24 verifications x 0.16 ms = 4 s of CPU
per day. The cost of this option is bandwidth in the discovery layer, not CPU.

The packet benchmark (`pq.sh bench`, unmodified) still builds and runs; the
packet format is that of `pq/base`.

## Distributing records that do not fit an ENR

A discv5 ENR is at most 300 bytes; a record is 5.5 to 9 kB. Options, none
implemented here:

1. **ENR carries a commitment, the record is fetched.** Put the SHA-256 of the
   current record (or just its sequence number) in the ENR and serve the record
   over a small libp2p request/response protocol on the node itself. Cheap and
   incremental. The ENR is secp256k1-signed, so the commitment adds nothing
   post-quantum; the record carries its own signature, which is the point.
2. **ENR carries the ML-DSA pin** (32 bytes fit). This spreads pins widely
   while secp256k1 is still sound, which is exactly what trust on first use
   needs. After that it is only as good as the ENR signature.
3. **Gossip** (a gossipsub topic for mix records, validated with
   `SignedMixRecord.decode` + `verify`, deduplicated by sequence number).
   Simple; cost is the N x 160 kB/day above for every subscriber, and joining
   nodes need a way to get the current set.
4. **A DHT value per PeerId** (Kademlia with a validator = `verify`, and
   "higher sequence number wins" as the selector, which maps directly onto the
   record). Lookups are per node and slow, which fits badly with needing the
   whole set to pick paths.
5. **Identify / signed peer record extension**: send the record when
   connecting to a peer. Only reaches peers a node already talks to; useful as
   a refresh path.
6. **A signed directory** (Katzenpost's model): a few authorities with
   configured ML-DSA keys sign one document listing all current mix keys;
   clients fetch one document per epoch. One signature per document instead of
   one per node, and it solves first contact, at the price of authorities.
7. discv5 `TALKREQ` is not an option as is: a record does not fit one UDP
   packet.

Ways to shrink the per-rotation cost, also not implemented:

- **Do not resend the ML-DSA public key.** A peer that has the pin and a cached
  key needs only the body and signature: 3.5 kB instead of 5.5 kB.
- **Sign a batch.** Sign once a day a Merkle root over that day's mix keys and
  windows; each rotation then publishes the key plus a 160-byte path instead of
  a 3.3 kB signature. The catch is that the node must generate the day's mix
  private keys in advance, which weakens what rotation is for.
- **Rotate the signature less often than the key** is the same idea; any form
  of it trades forward secrecy for bytes.
- **A smaller scheme.** FN-DSA (Falcon-512) would be about 666 B per signature
  and 897 B per key, but its standard (FIPS 206) is not final and its signing
  needs careful floating-point handling.

## Comparison

| | This branch (default) | This branch, `mixSig=mldsa87` | Pure ML-DSA-87 (CNSA 2.0) | Katzenpost: Ed25519 + SPHINCS+ |
|---|---|---|---|---|
| Signature | 64 + 3309 = 3373 B | 64 + 4627 = 4691 B | 4627 B | 64 + 49,856 = 49,920 B |
| Public key | 33 + 1952 B | 33 + 2592 B | 2592 B | 32 + 64 B |
| Record, X-Wing mix key | 6.7 kB | 8.6 kB | about 8.5 kB | about 51 kB |
| Per node per day, hourly | 160 kB | 207 kB | about 205 kB | about 1.2 MB |
| PQ assumption | Module-LWE / Module-SIS (lattices), category 3 | same, category 5 | same, category 5 | hash functions only (SHAKE-256), category 5 |
| Classical fallback | yes (secp256k1) | yes | no | yes (Ed25519) |
| Sign / verify (this machine) | 0.33 / 0.14 ms | 0.41 / 0.20 ms | 0.37 / 0.17 ms | not measured; SPHINCS+-256f signing is typically tens of ms |

(The Katzenpost column is from its published design and the SPHINCS+
parameter sizes, not from measurements here; I did not verify which SPHINCS+
parameter set current Katzenpost releases use beyond the 49,920-byte figure
given in the task. The "record" figures for the two right-hand columns are this
record format with the signature and key swapped.)

- **Katzenpost** picks the most conservative assumption available: SPHINCS+
  stands if the hash function does, whereas ML-DSA rests on structured-lattice
  problems that are much younger. It pays about 15 times the signature size. It
  can afford that because signatures sit on PKI documents (descriptors and the
  consensus) fetched once per epoch over a reliable stream, not in per-node
  discovery records. The larger difference is not the algorithm: Katzenpost has
  directory authorities whose keys clients are configured with, so its chain of
  post-quantum authentication is complete. This branch has no root of trust,
  which is why it ends in pinning.
- **Pure ML-DSA-87** is what CNSA 2.0 specifies; NSA does not ask for hybrids.
  Here "pure" is not available as a drop-in: the secp256k1 signature is the
  only thing tying the record to the PeerId, and it costs 97 bytes (64-byte
  signature, 33-byte key) and 44 µs. Dropping it only makes sense once the
  PeerId commits to the ML-DSA key. Until then, `-d:mixSig=mldsa87` gives the
  CNSA parameter set with the classical half kept, for 2 kB more per record
  than ML-DSA-65.
- **Hybrid versus pure**: the hybrid here is cheap insurance against a break of
  ML-DSA or of its implementation, since the classical half is nearly free. It
  does not make the scheme stronger than its strongest half against a quantum
  attacker.

## Deviations and decisions

- **ML-DSA instead of SPHINCS+** (as the task specified), and **secp256k1
  instead of Ed25519** as the classical half, because the libp2p identity here
  is secp256k1.
- **Record window is `2U + D`, not `U + D`.** See above; the tighter value
  would force every node to refetch within D of each rotation.
- **Wall-clock time in records.** The rest of the library uses chronos
  `Moment`. Nodes now need roughly synchronised clocks (60 s tolerance on
  not-before; none on not-after).
- **`add` still returns nothing**; under `requireSignedRecords` it refuses and
  logs. Existing callers that ignore this get an empty pool, not an error.
  `tryAdd` reports it.
- **The pin is a SHA-256 of the ML-DSA key**, not the key.
- **Same sequence number, different bytes is a conflict**, even when only the
  (randomised) signature differs. A node must not re-sign a record; it signs a
  new one.
- **ACVP vectors rather than the vectors in the mldsa-native repository**: the
  repository's own `expected_test_vectors.h` is generated from its test RNG;
  the ACVP files are the NIST reference and are what its `acvp_client.py`
  downloads. A subset is checked in (435 kB).
- **`allowAnyPeerId` is opt-in and not wired into the protocol** (above).

## Unfinished / not done

- No transport for records: producing and accepting them is implemented;
  getting them from one node to another is the application's job (the component
  test hands the bytes across in-process).
- No persistence of pins, sequence state or the ML-DSA private key; the API to
  export and restore each exists (`sigKeyPin` / `pinSigKey`,
  `MixRecordSigner.privateKey` / `lastSeqNo` / `new`).
- No revocation, no key-change protocol (for example a change signed by the old
  ML-DSA key), no multi-party pin agreement.
- No eviction of pins and sequence state.
- Address selection does not prefer the record's addresses.
- The ML-DSA private key is wiped by `MixRecordSigner.destroy` and
  `HybridPrivateKey.clear`; copies the C library makes on its stack are zeroed
  by the library as far as it documents, not verified here. No side-channel
  review of the C backend was done.

## Tests

| File | Covers |
|---|---|
| `tests/test_mldsa.nim` | NIST ACVP known answers for ML-DSA-65 and ML-DSA-87 (keyGen, sigGen, sigVer); sign/verify, wrong message, context, key, signature; hedged versus deterministic; secret key validation |
| `tests/test_hybrid_sig.nim` | both halves required; either half bad; label and message separation; halves and keys recombined; ML-DSA half not valid alone; strict key encoding |
| `tests/test_mix_record.nim` | record round trip and size; bad classical / PQ signature; every signed field; single-byte flips; swapped keys; wrong PeerId; expired, not yet valid, clock skew; every truncation, extension, wrong version, scheme names, key lengths, address lists; sequence numbers. Pool: add, rollback, same-number conflict, pin mismatch, allowed key change, pre-pinned key, unpin, remove, expiry, `maxRecordAge` interplay, default and `requireSignedRecords` behaviour, peer store writes ignored. Rotation: a record per rotation, old record rejected after a newer one |
| `tests/test_multiaddr.nim` (added cases) | other PeerId forms, relay combinations, capacity, malformed lengths |
| `tests/component/test_signed_records.nim` | ten nodes that require signed records exchange encoded records and route a message; SURB reply; unsigned keys give no path; rotating nodes publish a record per key and messages keep flowing after rotation |

Unit and component suites were run for both `-d:mixSig=mldsa65` (default) and
`-d:mixSig=mldsa87`.

The component tests bind fixed local ports (4242 and up). When several
checkouts run them on one machine at the same time they fail by colliding;
run them one at a time, or each in its own network namespace:
`unshare -n python3 tests/tools/netns_run.py <test binary>` (the helper brings
the loopback interface up, then runs the binary).
