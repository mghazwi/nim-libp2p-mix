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
import ../libp2p_mix/[delay, mix_keys, serialization, outfox, tag_manager]
import ../libp2p_mix/pq/kem

# ---------------------------------------------------------------------------
# Format adapter: the only section a packet-format branch should need to edit.
# ---------------------------------------------------------------------------

const
  FormatName = "outfox" ## packet format of this branch
  KeyScheme = KemName ## public-key scheme the format is built with
  HopCount = PathLength ## hops in a path (L)
  MaxHops = PathLength ## Outfox has no padding for longer paths: fixed L
  BenchHeaderSize = HeaderSize ## at the first hop; one layer less per hop
  BenchPacketSize = WirePacketSize ## at the first hop (the largest on the wire)
  BenchMessageSize = MessageSize ## application bytes one packet carries
  BenchSurbSize = SurbSize ## one SURB as embedded in a payload
  BenchPublicKeySize = MixPublicKeySize ## what a node publishes per mix key
  ReplyDataWithOneSurb = MessageSize - 2 - 1 - SurbLenSize - SurbSize
    ## Bytes left for data next to one SURB: message, minus the padding length
    ## field, a one-byte codec length (empty codec) and the SURB count byte.
  MinUsefulReplyData = 256
  HasSurbs = ReplyDataWithOneSurb >= MinUsefulReplyData
    ## Below this the build is treated as forward-only and SURB timings are null.

proc perHop(size: proc(layers: int): int {.noSideEffect.}): string =
  for layers in countdown(PathLength, 1):
    if result.len > 0:
      result.add("/")
    result.add($size(layers))

let FormatNotes: seq[string] = block:
  var notes = @[
    "sizes.header and sizes.packet are at the FIRST hop; the packet loses " & $LayerSize &
      " bytes (one layer) at each hop",
    "header bytes at hop 1/2/3: " & perHop(headerSize),
    "packet bytes at hop 1/2/3: " & perHop(packetSize) & (
      if PadWire:
      " before padding; on the wire every hop carries " & $WirePacketSize &
        " (-d:mixOutfoxPadWire)"
      else: ""
    ),
    "layer = KEM ciphertext " & $CiphertextSize & " + routing info " & $RoutingInfoSize &
      " + tag " & $GammaSize,
    "mixMessageSize=" & $MessageSize &
      " (compile-time; this branch defaults to 8192, the classical format uses 3968)",
    "max_hops equals hops: an Outfox header is not padded for longer paths",
    "times include wire encoding/decoding and the replay-tag check, as on the base branch",
  ]
  if HasSurbs:
    notes.add(
      "next to one SURB a message carries " & $ReplyDataWithOneSurb & " bytes of data"
    )
  elif MaxSurbsPerMessage == 0:
    notes.add(
      "forward-only build: one SURB (" & $SurbSize & " B) does not fit a " & $MessageSize &
        "-byte message, so SURB embedding returns an error and surb timings are null"
    )
  else:
    notes.add(
      "treated as forward-only: one SURB (" & $SurbSize & " B) fits a " & $MessageSize &
        "-byte message but leaves only " & $ReplyDataWithOneSurb & " bytes of data (< " &
        $MinUsefulReplyData &
        "), so surb timings are null; surbs_per_message is the arithmetic count"
    )
  notes

let adapterRng = newRng() ## for the random wire padding of -d:mixOutfoxPadWire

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
  let packet = wrapInOutfoxPacket(
      message, path.publicKeys, path.delays, path.hops, path.dest, rng
    )
    .expect("wrap")
  toWire(packet.serialize(), rng).expect("wire")

proc benchProcess(
    path: Path, hop: int, wire: seq[byte], tm: var TagManager
): seq[byte] =
  ## Process `wire` at hop `hop` (0-based), including parsing and the replay
  ## check. Returns the wire bytes for the next hop, or the delivered message
  ## at the last hop.
  let packet = OutfoxPacket.fromWire(wire).expect("deserialize")
  var res = processOutfoxPacket(packet, path.privateKeys[hop], path.publicKeys[hop], tm)
    .expect("process")
  case res.status
  of Intermediate:
    toWire(move(res.serializedPacket), adapterRng).expect("wire")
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
  toWire(useSURB(built.surb, message).serialize(), adapterRng).expect("wire")

proc benchRecoverReply(built: BuiltSurb, delivered: seq[byte]): seq[byte] =
  recoverOutfoxReply(
    built.credential,
    RawSurbReply(identifier: built.credential.identifier, encryptedPayload: delivered),
  )
    .expect("recover reply")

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
