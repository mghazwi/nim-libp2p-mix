# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Packet-format benchmark shared by every post-quantum branch.
##
## Build and run (from the repository root):
##   nim c -d:release --mm:refc --threads:on -r benchmarks/bench_packet.nim
##   BENCH_ITERS=500 ./benchmarks/bench_packet        # more iterations
##
## It prints one JSON object on the last line of stdout. The KEYS of that
## object are the contract between branches: a branch that changes the packet
## format adapts the "format adapter" section below and nothing else, so that
## every branch reports the same measurements. A measurement a format cannot
## provide is reported as null, with the reason in "notes".
##
## Sizes are in bytes. Times are medians in microseconds on one core.

import std/[algorithm, json, monotimes, os, strutils, times]
import results
import libp2p/crypto/crypto
import ../libp2p_mix/[delay, mix_keys, serialization, sphinx, tag_manager]
import ../libp2p_mix/pq/kem

# ---------------------------------------------------------------------------
# Format adapter: the only section a packet-format branch should need to edit.
# ---------------------------------------------------------------------------

import ../libp2p_mix/curve25519
import ../libp2p_mix/pq/ctidh
from libp2p/crypto/curve25519 import Curve25519Key, random, public

const
  FormatName = "sphinx-nike-hybrid" ## packet format of this branch
  KeyScheme = "x25519+" & CtidhName ## public-key scheme the format is built with
  HopCount = PathLength ## hops in a path (L)
  MaxHops = r ## maximum path length the header is padded for
  BenchHeaderSize = HeaderSize
  BenchPacketSize = PacketSize
  BenchMessageSize = MessageSize ## application bytes one packet carries
  BenchSurbSize = SurbSize ## one SURB as embedded in a payload
  BenchPublicKeySize = MixPublicKeySize ## what a node publishes per mix key

proc primitiveNotes(): seq[string] =
  ## The cost of the primitives the packet times are made of, measured in this
  ## same build (medians, microseconds; BENCH_PRIM_ITERS iterations, default 15).
  let
    iters = parseInt(getEnv("BENCH_PRIM_ITERS", "15"))
    rng = newRng()
  proc median(samples: var seq[float]): string =
    samples.sort()
    formatFloat(samples[samples.len div 2], ffDecimal, 1)

  template sample(samples: var seq[float], body: untyped) =
    let t0 = getMonoTime()
    body
    samples.add(float((getMonoTime() - t0).inNanoseconds) / 1000.0)

  var keygenT, publicT, actionT, validateT, blindDeriveT, blindT, x25519T: seq[float]
  var seed: CtidhSeed
  rng.generate(seed)
  let
    peer = CtidhPrivateKey.generate(seed)
    peerPublic = peer.public()
    hybridPublic = generateMixKeyPair(rng).expect("keygen").publicKey
  var secret: MixSharedSecret
  for i in 0 ..< iters:
    rng.generate(seed)
    var sk: CtidhPrivateKey
    sample(keygenT):
      sk = CtidhPrivateKey.generate(seed)
    var pk: CtidhPublicKey
    sample(publicT):
      pk = sk.public()
    sample(actionT):
      discard actionUnchecked(peerPublic, sk)
    sample(validateT):
      doAssert pk.isValid()
    rng.generate(secret)
    var blinder: MixPrivateKey
    sample(blindDeriveT):
      blinder = deriveBlinder(hybridPublic, secret)
    sample(blindT):
      discard act(hybridPublic, blinder).expect("blind")
    let
      scalar = Curve25519Key.random(rng)
      point = public(Curve25519Key.random(rng))
    sample(x25519T):
      discard multiplyPointWithSecret(point, scalar)

  @[
    "ctidh backend: " & ctidhBackendName() & ", field size " & $CtidhBits &
      " bits, untuned velusqrt steps",
    "primitives_us (median of " & $iters & "): ctidh_private_keygen_seeded=" &
      median(keygenT) & " ctidh_public_key=" & median(publicT) & " ctidh_group_action=" &
      median(actionT) & " ctidh_validate=" & median(validateT) & " blinder_derivation=" &
      median(blindDeriveT) & " hybrid_blind(x25519+ctidh)=" & median(blindT) &
      " x25519_scalarmult=" & median(x25519T),
    "mix_keygen is a full hybrid key pair (1 ctidh action); wrap and surb_create are 9 ctidh actions + 3 validations for 3 hops; an intermediate hop is 1 validation + 2 actions; the exit hop is 1 validation + 1 action",
    "kem_reference is the unrelated KEM layer of pq/base, not used by this format",
  ]

let FormatNotes = primitiveNotes()

type Path = object
  privateKeys: seq[MixPrivateKey]
  publicKeys: seq[MixPublicKey]
  delays: seq[Delay]
  hops: seq[Hop]
  dest: Hop

proc newPath(rng: Rng): Path =
  for _ in 0 ..< HopCount:
    let (sk, pk) = generateMixKeyPair(rng).expect("keygen")
    result.privateKeys.add(sk)
    result.publicKeys.add(pk)
    result.delays.add(NoDelay)
    result.hops.add(Hop.init(newSeq[byte](AddrSize)))
  result.dest = Hop.init(newSeq[byte](AddrSize))

proc benchKeygen(rng: Rng) =
  discard generateMixKeyPair(rng).expect("keygen")

proc benchWrap(path: Path, message: seq[byte], rng: Rng): seq[byte] =
  ## Build one forward packet; returns its wire bytes.
  wrapInSphinxPacket(message, path.publicKeys, path.delays, path.hops, path.dest, rng)
    .expect("wrap")
    .serialize()

proc benchProcess(
    path: Path, hop: int, wire: seq[byte], tm: var TagManager
): seq[byte] =
  ## Process `wire` at hop `hop` (0-based), including parsing and the replay
  ## check. Returns the wire bytes for the next hop, or the delivered message
  ## at the last hop.
  let packet = SphinxPacket.deserialize(wire).expect("deserialize")
  let res = processSphinxPacket(packet, path.privateKeys[hop], tm).expect("process")
  case res.status
  of Intermediate:
    res.serializedSphinxPacket
  of Exit:
    res.messageChunk
  of Reply:
    res.delta_prime
  else:
    raiseAssert "unexpected status " & $res.status & " at hop " & $hop

type BuiltSurb = ref object
  surb: SURB
  credential: ReplyCredential

proc expectMove[T, E](res: sink Result[T, E], message: string): T =
  ## Extract an owned value, including values that prohibit copies.
  move(res.expect(message))

proc benchCreateSurb(path: Path, rng: Rng): BuiltSurb =
  var id: SURBIdentifier
  rng.generate(id)
  var created = createSURB(path.publicKeys, path.delays, path.hops, id, rng).expectMove(
      "create SURB"
    )
  result = BuiltSurb(surb: created.surb)
  result.credential = move(created.credential)

proc benchUseSurb(built: BuiltSurb, message: seq[byte]): seq[byte] =
  useSURB(built.surb, message).serialize()

proc benchRecoverReply(built: BuiltSurb, delivered: seq[byte]): seq[byte] =
  recoverSphinxReply(
    built.credential,
    RawSurbReply(identifier: built.credential.identifier, encryptedPayload: delivered),
  )
    .expect("recover reply")

const HasSurbs = true

# ---------------------------------------------------------------------------
# Harness: identical on every branch.
# ---------------------------------------------------------------------------

proc medianMicros(samples: var seq[float]): float =
  samples.sort()
  samples[samples.len div 2]

template timeIt(samples: var seq[float], body: untyped) =
  let t0 = getMonoTime()
  body
  samples.add(float((getMonoTime() - t0).inNanoseconds) / 1000.0)

proc round2(x: float): float =
  parseFloat(formatFloat(x, ffDecimal, 2))

proc main() =
  let
    iters = parseInt(getEnv("BENCH_ITERS", "200"))
    rng = newRng()
    path = newPath(rng)
  var message = newSeq[byte](BenchMessageSize)
  rng.generate(message)

  var
    keygenT, wrapT, exitT, surbCreateT, surbUseT, surbRecoverT: seq[float]
    hopT = newSeq[seq[float]](HopCount)
    tm = TagManager.new()

  for _ in 0 ..< iters:
    timeIt(keygenT):
      benchKeygen(rng)

  for _ in 0 ..< iters:
    var wire: seq[byte]
    timeIt(wrapT):
      wire = benchWrap(path, message, rng)
    doAssert wire.len == BenchPacketSize or FormatName != "sphinx-nike"
    for hop in 0 ..< HopCount:
      var next: seq[byte]
      timeIt(hopT[hop]):
        next = benchProcess(path, hop, wire, tm)
      wire = next
    doAssert wire == message, "forward path did not deliver the message"

  when HasSurbs:
    for _ in 0 ..< iters:
      var built: BuiltSurb
      timeIt(surbCreateT):
        built = benchCreateSurb(path, rng)
      var wire: seq[byte]
      timeIt(surbUseT):
        wire = benchUseSurb(built, message)
      for hop in 0 ..< HopCount:
        wire = benchProcess(path, hop, wire, tm)
      var recovered: seq[byte]
      timeIt(surbRecoverT):
        recovered = benchRecoverReply(built, wire)
      doAssert recovered == message, "reply path did not deliver the message"

  var middle: seq[float]
  for hop in 0 ..< HopCount - 1:
    middle.add(hopT[hop])
  exitT = hopT[HopCount - 1]

  # KEM primitives for the scheme selected with -d:mixKem, for reference.
  var kemKeygenT, kemEncapsT, kemDecapsT: seq[float]
  for _ in 0 ..< iters:
    var kp: tuple[privateKey: KemPrivateKey, publicKey: KemPublicKey]
    timeIt(kemKeygenT):
      kp = kemKeygen(rng).expect("kem keygen")
    var enc: tuple[ciphertext: KemCiphertext, sharedSecret: KemSharedSecret]
    timeIt(kemEncapsT):
      enc = kemEncaps(kp.publicKey, rng).expect("kem encaps")
    timeIt(kemDecapsT):
      doAssert kemDecaps(kp.privateKey, enc.ciphertext).expect("kem decaps") ==
        enc.sharedSecret

  let surbsPerMessage =
    if BenchSurbSize > 0:
      max(0, (BenchMessageSize - SurbLenSize - 1) div BenchSurbSize)
    else:
      0

  let report = %*{
    "format": FormatName,
    "key_scheme": KeyScheme,
    "hops": HopCount,
    "max_hops": MaxHops,
    "iterations": iters,
    "sizes_bytes": {
      "header": BenchHeaderSize,
      "packet": BenchPacketSize,
      "message_capacity": BenchMessageSize,
      "overhead": BenchPacketSize - BenchMessageSize,
      "surb": BenchSurbSize,
      "surbs_per_message": surbsPerMessage,
      "mix_public_key": BenchPublicKeySize,
    },
    "times_us": {
      "mix_keygen": round2(medianMicros(keygenT)),
      "wrap": round2(medianMicros(wrapT)),
      "process_intermediate_hop": round2(medianMicros(middle)),
      "process_exit_hop": round2(medianMicros(exitT)),
      "surb_create": (if HasSurbs: %round2(medianMicros(surbCreateT))
      else: newJNull()),
      "surb_use": (if HasSurbs: %round2(medianMicros(surbUseT)) else: newJNull()),
      "surb_recover":
        (if HasSurbs: %round2(medianMicros(surbRecoverT)) else: newJNull()),
    },
    "kem_reference": {
      "scheme": KemName,
      "public_key_bytes": KemPublicKeySize,
      "ciphertext_bytes": KemCiphertextSize,
      "keygen_us": round2(medianMicros(kemKeygenT)),
      "encaps_us": round2(medianMicros(kemEncapsT)),
      "decaps_us": round2(medianMicros(kemDecapsT)),
    },
    "notes": FormatNotes,
  }
  echo $report

main()
