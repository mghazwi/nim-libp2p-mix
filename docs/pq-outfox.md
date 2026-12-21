# Outfox packet format (branch `pq/outfox`)

This branch replaces Sphinx with Outfox ("Outfox: a Packet Format for a Layered
Mixnet", arXiv 2412.19937, the format Nym is moving to). Outfox uses a KEM
instead of a Diffie-Hellman exchange with blinding, so any KEM from
`libp2p_mix/pq/kem.nim` can be used: `-d:mixKem=xwing` (default), `mlkem768`,
`mlkem1024`, `x25519` (classical baseline).

Code: `libp2p_mix/outfox.nim` (replaces `sphinx.nim`), `serialization.nim`,
`mix_keys.nim`, `key_rotation.nim`, `mix_protocol.nim`. Tests:
`tests/test_outfox.nim`, `tests/test_serialization.nim`.

## 1. Construction

For a path of hops N_0 .. N_{L-1} (L = `PathLength` = 3) the sender computes,
from the last hop to the first:

```
(c_i, shk_i)      = KEM.Enc(pk_i)                         fresh for every layer
(s^h_i, s^p_i)    = KDF(shk_i, ctx = session id || c_i || pk_i)
(beta_i, gamma_i) = AEAD.Enc(s^h_i, R_i || h_{i+1})       h_L is empty
h_i               = c_i || beta_i || gamma_i
ep_i              = SE.Enc(s^p_i, ep_{i+1})               ep_L = 0^k || m
```

and sends `(h_0, ep_0)`. Hop i decapsulates `c_i`, derives the keys, verifies
and decrypts `beta_i`, reads its routing information `R_i`, decrypts one payload
layer and forwards `(h_{i+1}, ep_{i+1})`. This is the paper's construction; the
header is nested and there is no filler, so **the packet is one layer shorter
after every hop**.

Instantiation in this branch:

| Paper | Here |
|---|---|
| KEM | `pq/kem.nim`, scheme chosen with `-d:mixKem` |
| KDF | HKDF-SHA-256. salt = SHA-256(`"libp2p-mix/outfox/v1/<kem>"` \|\| c \|\| pk), IKM = shk, three 32-byte outputs: header encryption key, header MAC key, payload key |
| AEAD (must be committing) | AES-256-CTR then HMAC-SHA-256 over `beta`, **32-byte tag**, independent keys. No nonce: each key is used once (the paper omits the nonce too) |
| SE (payload) | LIONESS (AES-256-CTR + SHA-256, `lioness.nim`) over `0^16 \|\| message`, as in the Sphinx code this replaces |
| Replay detection | Not in the paper. Kept from this library: tag = SHA-256(shk), in the tag manager or the matched key's replay table |

Why encrypt-then-MAC and not ChaCha20-Poly1305: the paper's analysis needs the
AEAD to be *committing* (a ciphertext must not open under two keys), because
ML-KEM never rejects a ciphertext: a wrong or modified ciphertext gives a
pseudo-random secret, and the AEAD tag is the only thing that rejects the
packet. Poly1305 and GCM tags are not key-committing. HMAC-SHA-256 with keys
derived by a collision-resistant KDF is, and with the untruncated 32-byte tag
finding two keys that accept the same header costs about 2^128 hash
evaluations. The cost is 16 bytes per layer compared with a 16-byte tag.

### Routing information

`R_i` is 97 bytes: `type (1) || address (94) || delay (2)`.

| type | meaning | address field |
|---|---|---|
| 1 Forward | send the inner packet on after `delay` | next hop (libp2p multiaddr + peer id, 94 B) |
| 2 Exit | last layer of a request | destination, or zeros when the exit is the destination |
| 3 Reply | last layer of a reply | SURB identifier (16 B), zero padded |

The type is inside the authenticated header. A Forward layer must have an inner
header and the other two must not; anything else is rejected.

### Replies (SURBs)

As in the paper: the issuer builds a header over the return path, whose last
hop is the issuer itself.

- SURB = `first hop address (94) || h_0 || s^p_{L-1} (32)`.
- The issuer keeps the identifier and the payload keys of all layers
  (`ReplyCredential`).
- The replier encrypts `0^16 || reply` **once** with `s^p_{L-1}` and sends
  `(h_0, ep)` to the first hop. Return hops process it exactly like a request.
- The issuer, as last hop, opens its header layer (type Reply), finds the
  credential by identifier, re-encrypts with `s^p_{L-2} .. s^p_0` to undo the
  hops' decryptions, decrypts with `s^p_{L-1}` and checks the zero prefix.

A reply is byte-for-byte the same size as a request at every hop.

## 2. Wire layout and sizes

```
packet at hop i (i = 0, 1, 2):
  c_i        KemCiphertextSize     KEM ciphertext for hop i
  beta_i     97 + (2 - i) * Layer  encrypted R_i || h_{i+1}
  gamma_i    32                    HMAC-SHA-256(beta_i)
  payload    16 + MessageSize      LIONESS( 0^16 || message )

Layer = KemCiphertextSize + 97 + 32
```

Packets are written with libp2p's length prefix (`writeLp`/`readLp`), which
already carried Sphinx packets, so a variable length needed no framing change:
the header length is `packet length - payload size` and must be 1, 2 or 3
layers. A spam-protection proof, when configured, is still appended after the
packet and re-made at every hop.

| KEM | c | layer | header hop 1/2/3 | SURB | mix public key |
|---|---|---|---|---|---|
| x25519 (classical) | 32 | 161 | 483 / 322 / 161 | 609 | 32 |
| mlkem768 | 1088 | 1217 | 3651 / 2434 / 1217 | 3777 | 1184 |
| **xwing** (default) | 1120 | 1249 | 3747 / 2498 / 1249 | 3873 | 1216 |
| mlkem1024 | 1568 | 1697 | 5091 / 3394 / 1697 | 5217 | 1568 |

Packet size is header + 16 + `MessageSize`:

| KEM | packet hop 1/2/3, message 8192 (default) | packet hop 1/2/3, message 3968 |
|---|---|---|
| x25519 | 8691 / 8530 / 8369 | 4467 / 4306 / 4145 |
| mlkem768 | 11859 / 10642 / 9425 | 7635 / 6418 / 5201 |
| xwing | 11955 / 10706 / 9457 | 7731 / 6482 / 5233 |
| mlkem1024 | 13299 / 11602 / 9905 | 9075 / 7378 / 5681 |

For comparison, classical Sphinx on `pq/base` is 4608 bytes at every hop
(header 624, padded for up to 5 hops) for a 3968-byte message.

The paper gives the header at layer l-i as `4k + (i+1)p + 2ik` bits, i.e. about
`p + 2k` per layer with a compact node identifier. Here a layer is `p + 129`
bytes because this library routes by a 94-byte libp2p address plus a delay, and
the tag is 32 bytes.

### Message size and SURBs

`MessageSize` is now a compile-time parameter, `-d:mixMessageSize=N`
(256..65536), **default 8192**. This departs from the `pq/base` rule of keeping
3968, on the coordinator's instruction, because an Outfox SURB contains a whole
first-hop header:

- This library embeds SURBs in the message: `count (1) || SURBs || data`, after
  a 2-byte padding length and the codec (1 byte + its length).
- With X-Wing a SURB is 3873 bytes. In a 3968-byte message one SURB leaves
  `3968 - 2 - 1 - 3873 - (1 + codec length)` = 91 bytes minus the codec name.
  That is not a usable reply channel.
- The existing tests and the reply API use one SURB by default and two for
  redundancy (several component tests). Two X-Wing SURBs need
  `1 + 2 * 3873 = 7747` bytes plus the fields above. 8192 is the next power of
  two: it leaves about 4.3 KB of data next to one SURB and about 0.4 KB next to
  two.

| KEM | SURBs per message at 8192 | at 3968 |
|---|---|---|
| x25519 | 13 | 6 |
| mlkem768 | 2 | 1 (≈190 B of data left) |
| xwing | 2 | 1 (≈90 B of data left) |
| mlkem1024 | 1 | 0 |

`MaxSurbsPerMessage` (serialization.nim) is the arithmetic limit. Asking for
more returns an error from `getMaxMessageSizeForCodec`, from the send and from
`serializeMessageWithSURBs` ("too many SURBs: ... at most N of S bytes fit", or
"SURBs are not available in this build: ..." when N is 0). Nothing asserts.
Forward traffic and cover traffic work at any message size.

## 3. Integration decisions

- **Mix keys.** `MixPublicKey`/`MixPrivateKey` are the KEM key types
  (`mix_keys.nim`); `generateMixKeyPair` is `kemKeygen`. The private key is the
  expanded decapsulation key (2464 B for X-Wing). Key ring, pool, peer book and
  node info needed no structural change; they hold 1.2 to 1.6 KB arrays. How
  records carrying such keys are discovered is outside this library (they will
  not fit a 300-byte ENR, for example).
- **Key rotation.** `MixKey.multiply` became `MixKey.decapsulate`. `matchKey`
  decapsulates with each accepted key in turn (current first). Decapsulation
  with the wrong ML-KEM key does not fail, so the key is identified by the
  header tag; the KDF context also contains the key's public key. Cost: one
  decapsulation plus one HMAC over the header per candidate key (at most a few
  keys are accepted at a time).
- **Processing with a fixed key** takes the node's public key as well as its
  private key (`processOutfoxPacket(packet, sk, pk, tagManager)`), because the
  public key is in the KDF context.
- **Path mapping.** The library's three hops are three Outfox layers. The last
  layer belongs to the exit, which delivers to the destination named in its
  routing information (the paper has a separate layer for the receiver behind an
  exit gateway; here the destination is reached over plain libp2p from the
  exit, as before). On a reply path the last layer belongs to the SURB's issuer.
  Headers with 1 or 2 layers are accepted by the format, but the protocol always
  builds 3, and an embedded SURB must be 3 layers.
- **API.** Entry points of `libp2p_mix.nim` are unchanged. Renamed internals:
  `SphinxPacket` → `OutfoxPacket`, `wrapInSphinxPacket` → `wrapInOutfoxPacket`,
  `processSphinxPacket` → `processOutfoxPacket`, `recoverSphinxReply` →
  `recoverOutfoxReply`, `serializedSphinxPacket` → `serializedPacket`.
  `Header` is an opaque byte string. `r` (maximum hops), `AlphaSize`,
  `BetaSize` are gone.
- **Wire encoding** goes through `toWire`/`OutfoxPacket.fromWire`
  (serialization.nim), which is where the optional padding below lives.

## 4. What the packet length reveals

A header with n layers is n × layer bytes. This cannot be hidden from the node
that processes it: the node must know where `beta` ends to check the tag, and
after decryption it sees how much inner header is left.

| Who | Learns |
|---|---|
| Every hop | Exactly how many hops remain after it. With the fixed L = 3 that is its position: first, middle or last. |
| First hop | That the peer it got the packet from **is the originator** (of a request, a cover packet or a reply). In Sphinx an intermediate hop cannot tell an originator from a relay. |
| Middle hop | That its predecessor is the first hop and its successor is the last. |
| Last hop | That it is last. Sphinx reveals this too. |
| Link observer (default build) | The same, from the size of the encrypted libp2p frames: which hop of a path each packet is on, and so which nodes originate. Also, at any node, an incoming packet of n layers can only match an outgoing packet of n-1 layers. |

In a layered mixnet none of this is new information: a node's layer is public
and clients talk to gateways. This library picks each hop freely from one peer
pool, any node can be at any position and originators are ordinary peers, so
here it is a real loss compared with Sphinx:

1. The first hop identifies the originator of every packet it relays. Sender
   anonymity towards a malicious first hop then rests only on cover traffic
   making "this peer originated a packet" uninformative (every node running
   cover traffic originates loops continuously), not on the packet format.
2. A node's mixing is split by position. A node that relays first-, second- and
   third-hop packets mixes three separate populations, because sizes tell them
   apart. Each population is roughly a third of what Sphinx would mix at that
   node.

### `-d:mixOutfoxPadWire`: fixed size on the wire

Implemented as an optional compile-time mode. Every packet is sent as
`layers (1) || packet || random bytes`, always `1 + PacketSize` bytes. A hop
reads the layer count, drops the padding, processes the packet and pads the
shorter result again with fresh random bytes.

Is it sound? For what it claims, yes:

- The padding and the count byte are outside the authenticated packet, and they
  travel inside the encrypted libp2p connection. A wrong count only makes the
  tag fail, which the sending neighbour could cause anyway by sending garbage.
  The padding is regenerated at every hop, so it cannot carry a mark across an
  honest hop.
- A passive observer of the links now sees one packet size everywhere, as with
  Sphinx: the last row of the table above goes away, including the split of a
  node's mixing by size as seen from outside.

What it does **not** do: hide anything from the nodes. The receiving hop is
told, and can verify, how many layers it has. Rows one to four of the table are
unchanged, and colluding nodes can still match packets by position. Hiding the
position from the nodes needs a constant-length header that every hop can
authenticate without knowing how much of it is real, which is Sphinx's filler
construction; with a KEM per hop that is "KEM Sphinx" (the other branch), not
Outfox.

Cost: every hop carries the first-hop size. Averaged over a path that is one
extra layer per hop (+1249 B with X-Wing: +12 % of bytes on the wire at message
size 8192, +19 % at 3968), plus generating up to two layers of random bytes per
forward. Unit and component tests pass in this mode.

### Considered and not implemented: dummy layers

The sender could put d extra, undecryptable layers inside the innermost one, so
that a hop seeing n layers knows only that at most n-1 real hops follow. This
blurs the position rather than hiding it (a hop seeing the maximum is certainly
first, a hop seeing one layer is certainly last, the last hop learns d), costs
d × 1.2 KB per packet, and the dummy layers must be indistinguishable from real
ones for every KEM. I have no argument that the resulting leak is acceptable,
so it is not implemented.

## 5. Security notes

- **Post-quantum scope.** With X-Wing or ML-KEM the routing information and the
  payload are protected against an adversary who records traffic now and has a
  quantum computer later. The libp2p transport encryption and peer identities
  (Noise with X25519, secp256k1 signatures) are still classical; an adversary
  who breaks those sees Outfox packets, not their contents, and could forge peer
  records only with a quantum computer at the time of the attack.
- **No forward secrecy beyond key rotation**, as with Sphinx: whoever obtains a
  mix private key can open the layers of recorded packets sent to that key.
  Rotation (`key_rotation.nim`) bounds this as before.
- **Implicit rejection.** Covered by the committing tag and tested: wrong key,
  modified ciphertext, wrong public key in the KDF context and any modification
  of `beta` or `gamma` give `InvalidMAC` and store no replay tag.
- **Replay tags** are SHA-256 of the KEM shared secret. For the pure X25519
  scheme the shared secret is bound to the ciphertext bytes by the KEM combiner,
  so the high-bit malleability that the Sphinx code had to reject separately
  gives a different secret and a failed tag here.
- **Payload tagging** is as in Sphinx: a modified payload is only detected at
  the last hop (zero prefix after LIONESS), so a first hop and a last hop that
  collude can confirm a path by damaging a packet. Header modifications are
  detected by the next hop.
- **Truncation.** Cutting layers off a header keeps a valid length; the tag over
  the whole of `beta` rejects it (tested).
- **Denial of service.** An unauthenticated packet costs a node one
  decapsulation and one HMAC per accepted key (about 90 µs for X-Wing, 33 µs for
  ML-KEM-768 on the benchmark machine), which is comparable to the X25519
  operation Sphinx needed.

### Does Outfox's security argument carry to free-route use? (my judgement)

This is an assessment, not an established result. The paper proves Outfox
realises an ideal functionality for a *layered* network with a fixed route
shape, and that functionality deliberately tells every party its position.

- The cryptographic core looks independent of topology: given an IND-CCA KEM, a
  committing AEAD and a wide-block payload cipher, what an honest hop outputs is
  unlinkable in content to what it received, whoever chose the route.
- What does not carry over is the assumption that position is harmless. Under
  free routes the position leak identifies originators to first hops and splits
  each node's mixing set by position (section 4). The proof neither covers nor
  contradicts this; it is outside its model.
- The fixed route length also matters more here: Sphinx in this library pads
  for up to 5 hops, so path length could be varied later. Outfox reveals it.

So I would expect a proof for free routes to go through only for a weaker
functionality that leaks position to every hop, and the anonymity one gets from
that functionality in a peer-to-peer free-route network is materially weaker
than with Sphinx unless cover traffic is always on.

## 6. Departures from the paper

1. **Layers.** Three layers for three mix hops; no gateways. The last layer
   belongs to the exit node (requests) or the SURB issuer (replies), not to a
   receiver behind an exit gateway.
2. **Routing information** carries a type byte and a per-hop delay, and a
   94-byte libp2p address instead of a short node identifier.
3. **SURB identification.** The paper recognises a reply by comparing the
   innermost header `h_k` with a stored copy. Here the innermost layer is
   addressed to the issuer's own mix key and carries a 16-byte identifier in its
   authenticated routing information; the issuer processes it like any packet
   (which also gives replay protection for replies) and looks the identifier up
   in the existing `SurbStore`.
4. **SURB first hop.** Stored in the SURB next to the header, as this library
   already did, rather than in the request's last-layer routing information.
5. **SURB placement.** The paper's payload is `0^k || surb || m`. Here the
   payload is `0^k || m` and SURBs are embedded in `m` by the existing envelope
   (`count || SURBs || data`), so more than one can be sent.
6. **Replay detection** added (not in the paper).
7. **AEAD without a nonce and with a separate 32-byte tag**; KDF context order
   is `session id || c || pk`.
8. **Payload cipher** is LIONESS with a zero prefix. The paper asks for an
   IND$-CCA symmetric scheme without naming one.
9. **Trial decapsulation** over the node's accepted keys (key rotation).
10. **Optional wire padding** (`-d:mixOutfoxPadWire`), not in the paper.

Differences between the brief I was given and the paper, where I followed the
paper: the KDF takes the ciphertext and the hop's public key as context, not
only the shared secret; the SURB key is the last layer's payload key (not an
independent random key as in this library's Sphinx), so the reply's last hop
does not strip a payload layer.

## 7. Benchmarks

`benchmarks/bench_packet.nim`, release build, medians of 200 runs on one core
of a shared machine (another agent's builds were running: load average 1 to
1.6 on 4 cores, so treat differences of a few percent as noise). Times in
microseconds. "packet" and "header" are the first-hop sizes. Measured from the
final tree of this branch.

Message size 3968 (comparable with `pq/base` and the other branches):

| Format / KEM | header | packet hop 1/2/3 | wrap | intermediate hop | exit hop |
|---|---|---|---|---|---|
| Sphinx X25519 (`pq/base`) | 624 | 4608 / 4608 / 4608 | 1265 | 371 | 312 |
| Outfox x25519 | 483 | 4467 / 4306 / 4145 | 1106 | 312 | 302 |
| Outfox mlkem768 | 3651 | 7635 / 6418 / 5201 | 942 | 348 | 278 |
| Outfox xwing | 3747 | 7731 / 6482 / 5233 | 1293 | 402 | 336 |
| Outfox mlkem1024 | 5091 | 9075 / 7378 / 5681 | 1014 | 387 | 289 |

Message size 8192 (this branch's default, SURBs usable):

| KEM | packet (hop 1) | wrap | intermediate hop | exit hop | SURB create | SURB use | SURB recover | SURB size | SURBs per message |
|---|---|---|---|---|---|---|---|---|---|
| x25519 | 8691 | 1857 | 568 | 558 | 400 | 491 | 1436 | 609 | 13 |
| mlkem768 | 11859 | 1669 | 591 | 528 | 230 | 493 | 1432 | 3777 | 2 |
| xwing | 11955 | 2049 | 658 | 592 | 603 | 492 | 1439 | 3873 | 2 |
| mlkem1024 | 13299 | 1747 | 623 | 538 | 313 | 479 | 1387 | 5217 | 1 |
| xwing, `-d:mixOutfoxPadWire` | 11956 at every hop | 2035 | 677 | 586 | 601 | 485 | 1425 | 3873 | 2 |

Reading: per-hop time is dominated by LIONESS over the payload (roughly 250 µs
per 4 KB with this library's AES-CTR and SHA-256: compare the two message
sizes), not by the KEM (decapsulation: 33 µs ML-KEM-768, 47 µs ML-KEM-1024,
93 µs X-Wing, 58 µs X25519). An Outfox hop is one decapsulation, one HMAC and
one AES-CTR pass over the remaining header, and one LIONESS pass; there is no
blinding and no filler. The cost of Outfox is bytes, not CPU: +3.1 KB per
packet at the first hop with X-Wing compared with Sphinx at the same message
size (+1.9 KB averaged over the three hops), and SURBs five times larger. The
"intermediate hop" figure is the mean over the two forwarding hops.

Raw JSON: `results/outfox-<kem>.json`, `results/outfox-<kem>-msg3968.json` and
`results/outfox-xwing-padwire.json` in the coordinator's results directory. In
the 3968 files the SURB timings are null for the post-quantum KEMs: with
ML-KEM-1024 a SURB does not fit at all; with X-Wing and ML-KEM-768 one fits but
leaves 91 and 187 bytes of data, which the benchmark adapter treats as
forward-only (threshold 256 bytes; the note in each file says which case). The
x25519 baseline still has them.

## 8. Tests

Final runs from the committed tree:

| Build | Unit (`pq.sh unit`) | Component (`pq.sh comp`) |
|---|---|---|
| xwing (default) | 272 of 272 | 148 of 148 |
| mlkem768 | 271 of 271 | not run |
| mlkem1024 | 271 of 271 | 144 of 148 |
| x25519 | 271 of 271 | not run |
| xwing, `-d:mixMessageSize=3968` | 272 of 272 | 143 of 148 |
| mlkem1024, `-d:mixMessageSize=3968` | 270 of 270 | not run |
| xwing, `-d:mixOutfoxPadWire` | 272 of 272 | 148 of 148 |

The count differs by one between X-Wing and the other KEMs because of an
X-Wing-only test in `test_kem.nim`, and by one more for ML-KEM-1024 at 3968
because two reply-capacity tests are replaced by one that checks the clear
error (below).

**The component failures are real limits of the format, not flaky tests.** All
of them are tests that need more reply capacity than the build has:

- mlkem1024 at 8192 (one SURB per message): the four tests in
  `component/test_node_failures.nim` that send two SURBs fail with "too many
  SURBs: 2 requested, at most 1 of 5217 bytes fit in a 8192-byte message"
  (three directly, one by timing out waiting for the second reply).
- xwing at 3968 (one SURB, 91 bytes left): the same four, plus "length-prefixed
  protocol - verify readLp fix", which sends 90 bytes with one SURB where the
  capacity after the codec name is 75.

So redundant reply paths (two SURBs in one message), which this library's
tests treat as a normal feature, need `mixMessageSize` of about 8 KB with
X-Wing or ML-KEM-768 and about 10.5 KB with ML-KEM-1024.

Test changes:

- `tests/test_sphinx.nim` is replaced by `tests/test_outfox.nim` (45 tests
  against 43). Ported: wrap/process, message sizes, SURB create/use/sizes,
  tampered payload, invalid MAC, duplicate tag, replay cache capacity,
  checkReplay, reused shared secret, bad arguments, and the whole key-rotation
  suite. Sphinx-specific cases with no Outfox equivalent are not ported: alpha
  encoding (all-zero, low-order and high-bit alpha, zero supplied shared
  secret: point validation now belongs to the KEM, `test_kem.nim`) and the
  exit-padding layout test (Outfox has no header padding). New: ciphertext
  tampering (including the X25519 high bit), wrong key, KDF context binding,
  truncated and extended headers, per-hop sizes, shorter paths, request layer
  passed off as a reply, SURB serialization, wrong reply key, wire encoding.
- Adapted to the wire format: `test_serialization.nim` (header, routing
  information and packet layout; SURB counts follow `MaxSurbsPerMessage`),
  `test_key_rotation.nim` (decapsulate instead of multiply),
  `test_local_multiaddr.nim`, `test_surb_store.nim`, `test_public_api.nim`,
  `mock_mix.nim`, `component/test_hop_backoff.nim`,
  `component/test_key_rotation.nim` (key types and renamed procedures only),
  `test_cover_traffic.nim`, `component/test_cover_traffic.nim`,
  `component/test_security.nim` (`PacketSize` became `WirePacketSize`, which is
  the same number unless `-d:mixOutfoxPadWire` is set).
- **Changes that reduce what a test covers** (each a consequence of SURB size):
  1. `component/test_node_failures.nim`, "a send that never leaves the node
     releases its credentials": asked for 4 SURBs, now `min(4,
     MaxSurbsPerMessage)` (2 with the defaults). Four Outfox SURBs do not fit
     any message under 15.5 KB, and the request would fail at the size check
     before reaching the send path the test is about. The test therefore
     checks the release of 2 credentials instead of 4.
  2. `test_mix_message.nim`: the "two SURBs cost twice one SURB" check is
     compiled only when two fit (`MaxSurbsPerMessage >= 2`: not for ML-KEM-1024
     at 8192), and the two reply-capacity send tests only when one fits; when
     none fits a new test checks that the send fails with "SURBs are not
     available in this build" and counts `INVALID_SIZE`. With the default
     build all original checks run, plus two stricter ones (the per-SURB cost
     equals `SurbSize`; one more SURB than fits is an error).
  No timeout was raised and no test is skipped at run time.

## 9. Not done / open

- No formal analysis of the free-route leak or of the padded mode beyond the
  reasoning in sections 4 and 5.
- Component tests were run for xwing (default, padded-wire, 3968) and
  mlkem1024 (default size) only.
- Path length is fixed at 3 on the wire. Variable-length paths would need a
  design decision about what length reveals; the format code accepts 1 to 3
  layers but the protocol never builds fewer than 3.
- A SURB can only be used with the message size it was built for, and SURBs
  are not usable at all in small-message builds; there is no separate "reply
  header" transport outside the message payload, which is what would make
  SURBs practical at 3968.
- Comments and some identifiers in modules whose logic did not change
  (`mix_protocol.nim` variables named `sphinxPacket`, metric label
  `INVALID_SPHINX`, error kind `SphinxRecoveryFailed`, comments in `pool.nim`,
  `spam_protection.nim`, `cover_traffic.nim`, `lioness.nim`, `padding.nim`)
  still say "Sphinx". The metric label and error kind are public names and
  were left alone on purpose.
- `docs/post-quantum.md` is unchanged; its rule "keep MessageSize at 3968" does
  not hold on this branch (section 2).
- Distribution of the larger public keys (1.2 to 1.6 KB per mix key: records,
  discovery) is not addressed.
- The KEM code is the `pq/base` layer as is: not constant-time audited here.
