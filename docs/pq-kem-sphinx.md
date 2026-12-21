# KEM Sphinx

Branch `pq/kem-sphinx`. Option name `kem-sphinx`.

Sphinx with the X25519 NIKE and its blinding replaced by a KEM, after
Katzenpost's "KEM Sphinx" (D. Stainton, *Post Quantum Sphinx*, eprint
2023/1960) as used in Echomix (arXiv 2501.02933). The KEM comes from
`libp2p_mix/pq/kem.nim` and is chosen at compile time with `-d:mixKem=`:
`xwing` (default), `mlkem768`, `mlkem1024`, `mlkem1024x25519`, `x25519`
(classical baseline).

Everything else of the classical format is kept: a header of the same size at
every hop (filler construction), a per-hop MAC (gamma), encrypted routing
information (beta), the LIONESS payload, replay tags `H(s)`, SURBs and key
rotation.

## Design

NIKE Sphinx sends one group element `alpha` and every hop derives its secret
from it with its private key, then blinds `alpha` for the next hop. A KEM has
no such operation: a ciphertext is bound to one recipient key and cannot be
transformed into a ciphertext for another. So:

- The sender encapsulates to each hop separately:
  `(ct_i, s_i) = Encaps(pk_i)` for `i = 0 .. L-1`. There is no blinding.
- The header starts with `ct_0`. Each intermediate hop's routing block carries
  `ct_{i+1}`, which the hop places at the start of the header it forwards.
- `s_i` (32 bytes) is used exactly where the DH secret was: header AES-256-CTR
  key and IV, MAC key, LIONESS payload key, and replay tag `H(s_i)`. The KDF
  labels are unchanged.
- The hop does one decapsulation per packet (per candidate key with key
  rotation) and no second public-key operation, where NIKE Sphinx does two
  scalar multiplications (shared secret, then blinding).

### Wire layout

`k = 16`, `t = 6`, `r` = maximum hops (5), `C` = KEM ciphertext size.

```
packet  = header | payload
header  = alpha (C) | beta (BetaSize) | gamma (16)
payload = LIONESS( 0^16 | message (MessageSize) )

alpha   = KEM ciphertext for the hop that receives the packet
gamma   = HMAC-SHA-256(mac_key(s), alpha | beta)[0..16)

RoutingBlockSize B = 112 + C      what an intermediate hop consumes
FinalBlockSize     = 128          what the last hop needs at least
BetaSize           = (r-1) * B + 128
HeaderSize         = C + BetaSize + 16  =  r*C + 112*(r-1) + 144
PacketSize         = HeaderSize + 16 + MessageSize
SurbSize           = HeaderSize + 94 + 32
```

Hop `i` decrypts `beta | 0^B` with AES-256-CTR under keys from `s_i` and reads

```
intermediate hop:  next address (94) | delay (2) | gamma' (16) | ct' (C) | beta' (BetaSize)
last hop:          dest address (94) | delay (2) | SURB id (16) | 0^16 | random padding | filler
```

The next header is `ct' | beta' | gamma'`. The last hop is recognised, as in
the classical format, by 16 zero bytes at offset 112.

The last hop's block carries no ciphertext, so beta holds `r-1` ciphertexts and
the header `r` in total. This saves one ciphertext (1.1 to 1.6 KB) compared
with giving every hop a full block.

### Filler algebra

For a path of `L` hops (`1 <= L <= r`):

- Hop `j` extends beta by `B` zero bytes, decrypts `BetaSize + B` bytes and
  forwards bytes `[B, BetaSize + B)`. So each hop removes `B` bytes at the
  front and appends `B` bytes of its keystream at the end.
- Hop `i` therefore sees `i*B` bytes of filler at the end of its beta. The
  sender computes it as: `filler_0 = ""`,
  `filler_i = (filler_{i-1} | 0^B) xor keystream_{i-1}[BetaSize - (i-1)*B, BetaSize + B)`.
  `B` and `BetaSize` are multiples of 16 for all five KEMs (checked at compile
  time), so the keystream offset is a whole number of AES blocks.
- The last hop's plaintext block is `BetaSize - (L-1)*B = (r-L)*B + 128` bytes:
  address, delay, SURB id, and a padding of `(r-L)*B + 16` bytes whose first 16
  bytes are zero and whose rest is random. `beta_{L-1} = Enc(block) | filler`.
- Going backwards, `beta_i = Enc_i(addr_{i+1} | delay_i | gamma_{i+1} | ct_{i+1} | beta_{i+1}[0, BetaSize - B))`,
  which is `112 + C + BetaSize - B = BetaSize` bytes.
- `gamma_i` is computed over `ct_i | beta_i`, the full beta hop `i` receives,
  which ends in exactly the filler the earlier hops produce. That is why the
  MAC verifies at every hop.

`tests/test_sphinx.nim` ("KEM Sphinx format") runs forward packets and SURB
replies for every `L` from 1 to 5 and checks the packet size at every hop, the
address and delay each hop reads, the delivered message, and the last hop's
marker and padding.

### Sizes

`r = 5`, `L = 3`. "auto" is the default message size (see below); 3968 is the
classical message size. The classical format (`pq/base`) has header 624, SURB
750, packet 4608.

| KEM | ct | public key | header | SURB | packet at 3968 | vs base | auto message | packet (auto) | vs base |
|---|---|---|---|---|---|---|---|---|---|
| x25519 (classical) | 32 | 32 | 752 | 878 | 4736 | 1.03 | 3968 | 4736 | 1.03 |
| mlkem768 | 1088 | 1184 | 6032 | 6158 | 10016 | 2.17 | 8192 | 14240 | 3.09 |
| xwing (default) | 1120 | 1216 | 6192 | 6318 | 10176 | 2.21 | 8192 | 14400 | 3.12 |
| mlkem1024 | 1568 | 1568 | 8432 | 8558 | 12416 | 2.69 | 10240 | 18688 | 4.06 |
| mlkem1024x25519 | 1600 | 1600 | 8592 | 8718 | 12576 | 2.73 | 10240 | 18848 | 4.09 |

The `x25519` row isolates the cost of the format from the cost of the KEM: one
32-byte ciphertext per hop instead of one group element in total costs 128
bytes of header.

Every packet a node forwards has this size, and so does cover traffic, so the
ratio is the bandwidth ratio of the whole network at equal packet rates. With
the 3968-byte message the same application data costs 2.2 to 2.7 times the
bytes; with the default message it is 3.1 to 4.1 times per packet, for about
twice the application bytes per packet.

## Message size and SURBs

A SURB contains a whole header. With X-Wing at `r = 5` it is 6318 bytes, which
does not fit in the classical 3968-byte message, so a message of that size
cannot carry a SURB. What the branch does:

- `MessageSize` is a compile-time parameter, validated at compile time
  (`libp2p_mix/serialization.nim`):
  - `-d:mixMessageSize=N` sets it (256 to 65537; the padding prefix is 16 bits).
  - Otherwise it is automatic: the smallest multiple of 2048, and at least
    3968, that holds the 2-byte padding prefix, the 1-byte SURB count,
    `mixSurbCapacity` SURBs (`-d:mixSurbCapacity=N`, default 1) and 1024 bytes
    for codec and data.
- Default for X-Wing: `2 + 1 + 6318 + 1024 = 7345`, rounded up to **8192**.
  One SURB then leaves 1871 bytes for codec and data. ML-KEM-768 also gets
  8192 (2031 bytes left), ML-KEM-1024 and its hybrid 10240 (1679 and 1519
  left), `x25519` 3968 (four SURBs fit).
  The 1024-byte floor and the 2048 step are my choices; the reasoning is that
  a request that expects a reply needs room for a real request, and round
  sizes leave some slack so that small header changes do not move the packet
  size.
- `-d:mixMessageSize=3968` builds and works forward-only for the post-quantum
  KEMs. `MaxSurbsPerMessage` is 0, `toConnection(... expectReply ...)`,
  `anonymizeLocalProtocolSend(..., numSurbs > 0)` and
  `getMaxMessageSizeForCodec(codec, n > 0)` return an error
  (`cannot embed 1 SURB(s): a SURB is 6318 bytes ... at most 0 fit ...`), and
  `checkSurbCapacity` lets a caller ask beforehand. Nothing asserts and no
  packet is truncated. SURBs can still be created (`createSurb`) and used
  (`sendWithSurb`); they just cannot ride in a message.
- More than one SURB per message needs `-d:mixSurbCapacity=N`: 2 SURBs make an
  X-Wing packet 20544 bytes, 4 SURBs 32832 bytes (ML-KEM-1024: 26880 and
  45312).

Consequences for the tests: at the default size one SURB fits, where the
classical format fits five. Three component tests need two SURBs in one message
(`multiple SURBs - ...`, `native send queue receives one response per SURB`).
They are compiled when `MaxSurbsPerMessage >= 2` and are otherwise replaced by
one test that checks the two-SURB request is refused with the clear error. Two
more tests asked for 2 and 4 SURBs without depending on the number; they now
ask for `min(n, MaxSurbsPerMessage)`. All of them run unchanged with
`-d:mixSurbCapacity=4` (see the test results in the report).

### Alternatives considered

1. **Lower `r` to the path length (3).** Implemented as `-d:mixMaxHops=3` and
   measured, not made the default. The X-Wing header drops to 3728 and the SURB
   to 3854 bytes, which fits in a 3968-byte message with 111 bytes to spare
   (ML-KEM-768: 207 bytes; ML-KEM-1024 does not fit). Packets are 7712 bytes at
   3968 (1.67 times base). The cost is that paths can never be longer than 3
   and the 111 bytes left are too few for a real request. With the automatic
   message size it gives 6144-byte messages and 9888-byte packets. This is the
   cheapest real saving available in this format and is worth choosing if the
   deployment is sure about `L = 3`.
2. **Split a SURB across packets.** Not implemented. The receiver of the SURB
   (the exit) would have to reassemble before it can reply, so one lost packet
   loses the SURB, the exit needs reassembly state and timeouts, and the
   fragments are linkable to each other at the exit. The library leaves
   fragmentation to the application (LIBP2P-MIX §8.3.3), and that is where
   this belongs if wanted.
3. **Send SURBs in their own packets.** Partly available already through the
   service API: `createSurb` returns a SURB that the application can serialize
   (`serializeSurb`) and deliver in a separate `send`, and the exit answers
   with `sendWithSurb`. With the 3968-byte message this still fails for the
   post-quantum KEMs at `r = 5`, because one SURB does not fit in one message
   either; it works with `r = 3` or a larger message. It doubles the packets
   per request and the exit has to match the SURB to the request.
4. **Smaller SURBs by construction.** A SURB cannot be compressed: its `r`
   ciphertexts are independent and incompressible. A design where the reply
   sender encapsulates to the first return hop itself would save one
   ciphertext but changes who knows what; not pursued.
5. **A larger message for everyone (what the default does).** Simple and keeps
   the request/reply API working, at the price of the packet sizes above.

## Keys, pool and key rotation

- `MixPublicKey` / `MixPrivateKey` are the KEM key types
  (`libp2p_mix/mix_keys.nim`); `MixCiphertext` and `MixSharedSecret` are new.
  Private keys are stored expanded (2.4 to 3.2 KB), as `kem.nim` defines them.
- `MixKey.decapsulate` replaces `multiply`. `matchKey` tries each candidate
  key with one decapsulation each.
- ML-KEM decapsulation does not fail for a ciphertext made for another key or a
  modified one (implicit rejection): it returns a pseudorandom secret that
  depends on the key and the ciphertext. The MAC is therefore what identifies
  the right key. Replay handling when several keys are tried:
  - `matchKey` writes nothing. For each candidate it computes `H(s)` and looks
    it up in that key's replay table (a wrong key's `H(s)` is a pseudorandom
    value that is in the table with negligible probability), then checks the
    MAC.
  - A tag is stored only by `processSphinxPacket(packet, match)`, after the MAC
    was verified again, and only in the table of the key whose MAC verified.
    A wrong-key attempt, a tampered ciphertext or a garbage packet therefore
    never adds a tag and cannot fill or poison a replay table.
  - Tests: "trying a wrong key first does not block the right key", "a tampered
    ciphertext matches no key and is not taken for a replay", "the tag is
    stored only in the matched key's replay table".
- Input validation:
  - Ciphertext: only its size can be checked (any byte string of the right
    size decapsulates). A header element of the wrong size is an error. The
    `x25519` baseline additionally fails on low-order points.
  - Public keys: not every byte string is an ML-KEM public key. `kemEncaps`
    returns an error for one that fails the FIPS 203 modulus check;
    `wrapInSphinxPacket` and `createSURB` return that error
    (`Invalid mix public key for hop i`) instead of asserting.
    `MixNodePool.add` rejects such a record with a trial encapsulation
    (`isValidMixPublicKey`), so a peer cannot park a key in the pool that makes
    every send through it fail.
  - Path: 1 to `r` hops, and as many delays and hops as keys.
- The pool's `MixPubKeyBook` is `PeerBook[MixPublicKey]`; it needed no change
  beyond the type, the key is just 1184 to 1600 bytes instead of 32.

### Key distribution

A node publishes one mix public key per rotation (default interval 1 hour,
acceptance window 2.5 hours, so at most 3 keys are held at once):

| KEM | public key per rotation | per node per day (24 rotations) | 1000-node directory, one key each |
|---|---|---|---|
| x25519 / base | 32 B | 0.8 KB | 32 KB |
| mlkem768 | 1184 B | 28 KB | 1.2 MB |
| xwing | 1216 B | 29 KB | 1.2 MB |
| mlkem1024 | 1568 B | 38 KB | 1.6 MB |
| mlkem1024x25519 | 1600 B | 38 KB | 1.6 MB |

This library does not define how a node's record is distributed (it receives
`MixPubInfo` through `nodePool.add` and reports new keys through the key
handler). Whatever carries the record has to take a 1.2 to 1.6 KB key: it does
not fit in an ENR (300 bytes) or comfortably in a DHT provider record, and a
client that learns the whole membership downloads 38 times more key material
with X-Wing than with X25519, again at every rotation. A node's private state
grows from 32 bytes to 2.4 to 3.2 KB per held key, which is negligible.

## Building and testing

```
pq.sh unit  [-d:mixKem=xwing|mlkem768|mlkem1024|mlkem1024x25519|x25519]
pq.sh comp  [same]
pq.sh bench [same]
  -d:mixMessageSize=3968   classical message size (forward-only with a PQ KEM at r=5)
  -d:mixSurbCapacity=4     size the message for 4 SURBs (runs the multi-SURB tests)
  -d:mixMaxHops=3          header padded for 3 hops instead of 5
```

The component tests start nodes on fixed TCP ports (4242 and up). Two
component runs on one host at the same time dial each other's nodes and fail
with dial errors and timeouts; run them one at a time or each in its own
network namespace.

## Deviations from the source design

- **Katzenpost's header** has more fields (additional data with a version, typed
  routing commands, a per-hop command list). This branch keeps libp2p-mix's
  fixed routing block (address, delay) and only adds the ciphertext to it.
- **No ciphertext in the last hop's block**, which makes beta `(r-1)` blocks
  plus 128 bytes instead of `r` equal blocks. Katzenpost sizes all per-hop
  slots equally. I have not checked this against the Katzenpost code; it is a
  choice made here to save one ciphertext per header.
- **The MAC covers `alpha | beta`**, where the classical format in this
  library MACs beta only (alpha is bound there through the DH secret). With
  ML-KEM the ciphertext is also bound through `s`, so this is redundant for the
  normal path. It matters for `processSphinxPacket(..., sharedSecret)`, where
  the caller supplies the secret: without it a header with a modified
  ciphertext would be accepted with the secret of the original.
- **Key derivation is unchanged** (`SHA-256(label | s)`); Katzenpost uses a
  KDF with its own labels.
- **Maximum path length and message size are compile-time parameters** here.
- **No scheme or version identifier on the wire or in the key record.** Nodes
  built with different `mixKem`, `mixMaxHops` or message size settings cannot
  talk to each other and do not detect why (the packet size differs, so the
  read fails). A deployment has to fix these and needs a negotiation or
  version mechanism for any migration. Not addressed here.

## Security notes

Differences from NIKE Sphinx that I can identify. None of this is a proof.

1. **No published proof for this format.** The Sphinx proof (and its 2023/24
   repairs) is for the NIKE construction and relies on a Diffie-Hellman
   assumption. The abstract of eprint 2023/1960 does not claim a security proof for
   KEM Sphinx. The argument one would make is: an IND-CCA KEM gives each hop an
   independent secret, and the rest is the symmetric Sphinx machinery. That
   argument has not been written down and checked for this layout (in
   particular the final-block shortening and the marker position are mine).
2. **The blinding relation is gone, and with it the DDH dependency.** In NIKE
   Sphinx the alphas of one packet at successive hops are related by secret
   blinding factors; unlinkability rests on DDH, which a quantum computer
   breaks retroactively for recorded traffic. Here the ciphertexts of a path
   are independent encapsulations; linking `ct_i` to `ct_{i+1}` requires
   opening beta, that is breaking the KEM for hop `i` or the symmetric layer.
3. **What an intermediate hop learns** is the same as before: previous hop,
   next hop, delay, and the next header. It now sees `ct_{i+1}` in the clear
   before forwarding it, which the next link's observer sees anyway. It learns
   nothing about its position or the path length (constant header size, random
   padding at the last hop, tested for every `L`).
4. **Key privacy of the KEM is not needed.** Each ciphertext appears only on
   the link into the hop it is for (and in a SURB next to that hop's address),
   so a ciphertext that revealed its recipient key would reveal nothing new.
5. **Replay.** The tag is `H(s)` and `s` is a deterministic function of
   `(ct, sk)`, so a replayed header is detected as before. A different
   ciphertext cannot give the same `s`: ML-KEM's re-encryption check rejects
   it, and the hybrid combiners hash the X25519 ciphertext into `s` (the
   high-bit malleability of X25519 public values therefore yields a different
   secret and a MAC failure; tested). An attacker cannot re-randomise a packet
   to get it processed twice.
6. **Tagging.** Unchanged. The header is MACed at every hop (now including the
   ciphertext). The payload is a wide-block cipher without a per-hop MAC, so a
   modified payload is only detected at the last hop (integrity prefix), as in
   the classical format.
7. **Implicit rejection changes error behaviour, not security.** A malformed or
   misdirected packet costs one decapsulation and one MAC and is then counted
   as INVALID_MAC; with X25519 some malformed alphas were rejected earlier as
   INVALID_SPHINX. With key rotation each candidate key costs one
   decapsulation (up to three).
8. **Hybrid versus pure ML-KEM does not change the format**, only `C` and the
   key size (32 bytes each) and one error path (X-Wing accepts any X25519
   point, as its specification says; the secret is still bound to the ML-KEM
   part). X-Wing stays secure if either ML-KEM-768 or X25519 holds;
   `mlkem1024` relies on ML-KEM alone (CNSA 2.0 profile);
   `mlkem1024x25519` uses the X-Wing combiner with another label and has no
   analysis of its own.
9. **The last-hop marker shares its position with the next ciphertext.** An
   intermediate hop reads 16 zero bytes at offset 112 as "I am the last hop".
   There the classical format has the start of the next beta, here the start
   of the next ciphertext. Both are pseudorandom for an honest sender
   (probability 2^-128). A sender can choose a ciphertext that starts with
   zeros, which only misroutes the sender's own packet.
10. **Forward secrecy** is at key-rotation granularity, as before: a mix key
    compromised before it is destroyed opens the packets sent to it. The sender
    keeps no long-term or per-packet secret after wrapping.
11. **Not post-quantum in this library, outside the packet format:** the libp2p
    transport security between hops (Noise with X25519, secp256k1 identities)
    and any signature on node records. A quantum adversary that records
    link traffic can strip the transport layer but then faces the Sphinx
    layer, which is what this branch protects. Authenticity of the mix keys
    (who vouches for a node's KEM key) is outside this library and needs a
    post-quantum signature to be post-quantum.
12. **Side channels.** mlkem-native is constant-time by design; the X25519
    part comes from libp2p's BearSSL binding as before. `matchKey` stops at
    the first matching key, so processing time reveals which of a node's
    current keys a packet used, as in the classical code.
13. **AES-CTR counter.** `aes_ctr_start_index` (unchanged) adds the block
    offset to the low 64 bits of the IV without carrying. Offsets are larger
    here (up to about 540 blocks), which matters only if the random IV's low
    half is within that distance of 2^64: probability about 2^-55 per layer,
    and the effect would be a packet that fails its MAC downstream.

## Benchmarks

`benchmarks/bench_packet.nim`, release build, 1000 iterations, medians in
microseconds on one core, `L = 3`, `r = 5`. Raw JSON:
`/home/user/work/results/kem-sphinx-<kem>.json` (default message size) and
`kem-sphinx-<kem>-msg3968.json` (forward-only for the post-quantum KEMs).
`base` is the classical format on `pq/base` measured on the same machine.

At the classical message size (3968 bytes), forward only:

| variant | header | packet | wrap | intermediate hop | exit hop | KEM encaps / decaps |
|---|---|---|---|---|---|---|
| base (X25519 NIKE) | 624 | 4608 | 1265 | 371 | 312 | n/a |
| x25519 | 752 | 4736 | 1149 | 327 | 324 | 115 / 57 |
| mlkem768 | 6032 | 10016 | 1357 | 487 | 475 | 31 / 33 |
| xwing | 6192 | 10176 | 1714 | 544 | 526 | 149 / 93 |
| mlkem1024 | 8432 | 12416 | 1586 | 572 | 551 | 48 / 49 |
| mlkem1024x25519 | 8592 | 12576 | 1981 | 644 | 625 | 167 / 109 |

At the default message size (one SURB fits):

| variant | message | packet | wrap | intermediate hop | exit hop | SURB create | SURB use | SURB recover |
|---|---|---|---|---|---|---|---|---|
| base | 3968 | 4608 | 1265 | 371 | 312 | 606 | 233 | 919 |
| x25519 | 3968 | 4736 | 1140 | 323 | 321 | 445 | 231 | 901 |
| mlkem768 | 8192 | 14240 | 2105 | 741 | 726 | 655 | 503 | 1919 |
| xwing | 8192 | 14400 | 2452 | 795 | 783 | 1014 | 494 | 1904 |
| mlkem1024 | 10240 | 18688 | 2699 | 945 | 928 | 885 | 621 | 2380 |
| mlkem1024x25519 | 10240 | 18848 | 3091 | 1024 | 1004 | 1286 | 628 | 2391 |

With `-d:mixMaxHops=3` (X-Wing): header 3728, SURB 3854. At 3968 the packet is
7712 bytes, wrap 1453, hop 464, and one SURB fits with 111 bytes to spare. At
the automatic message size (6144) the packet is 9888 bytes, wrap 1834, hop 593.

What the numbers say:

- The public-key work per hop went down, as the source design promises: one
  decapsulation (33 to 109 us) instead of two X25519 multiplications (about
  115 us). The `x25519` row shows the format alone: a hop is 12% faster than
  base because the blinding multiplication is gone.
- The hop is still slower overall with a post-quantum KEM (1.3 to 1.7 times
  base at the same message size), because the header it has to decrypt and
  MAC is ten times larger and this library's AES and SHA-256 (nimcrypto, no
  hardware acceleration) cost more than the KEM. The "twice as fast as Sphinx"
  claim of the source paper does not carry over to this code base. With
  hardware AES/SHA the picture would move towards the KEM numbers.
- At the default message size the hop costs 2.0 to 2.8 times base, most of it
  LIONESS over a payload that is 2 to 2.6 times larger.
- Mix key generation is 29 to 103 us, once per rotation.

## What is unfinished or not done

- No formal analysis (see security note 1).
- No wire version or KEM negotiation.
- SURBs for the post-quantum KEMs need the larger message (or `r = 3`); there
  is no SURB fragmentation.
- The transport and record-signing layers are not post-quantum (note 11).
- `docs/post-quantum.md` asks for `MessageSize` 3968; this branch defaults to a
  larger message for the reasons above and provides 3968 as a build option.
- Component tests were not run for the forward-only 3968-byte configuration
  with a post-quantum KEM at `r = 5`: most of them use a reply and so cannot
  work there. The unit tests pass in that configuration (two tests that send
  with a SURB are compiled out).
- The symmetric header processing was not optimised for the larger header
  (several whole-header copies per hop).
- Interoperability with Katzenpost is not a goal and does not exist.
