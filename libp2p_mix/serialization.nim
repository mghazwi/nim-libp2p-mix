# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Wire encoding of the Outfox packet format (arXiv 2412.19937) as used by this
## library. See docs/pq-outfox.md for the layout and the reasoning.
##
## An Outfox header is nested: the header for hop i is
##
##   c_i || beta_i || gamma_i
##
## where c_i is a KEM ciphertext for hop i, beta_i is the encryption of hop i's
## routing information followed by the complete header of hop i+1, and gamma_i
## authenticates beta_i. Each hop strips one layer, so a header (and with it the
## packet) is `LayerSize` bytes shorter after each hop. There is no filler.

import results
import nimcrypto/utils # burnMem
import libp2p/crypto/crypto
import ./delay
import ./pq/kem

const
  k* = 16 # Security parameter: payload integrity prefix, SURB identifier
  SymKeySize* = 32
    # Symmetric key size. 256-bit keys keep ~128-bit security against Grover
    # search.
  PathLength* = 3 # Path length (L): number of Outfox layers of a packet
  t* = 6 # t.k - combined length of next hop address and delay
  AddrSize* = (t * k) - DelaySize # Address size
  CiphertextSize* = KemCiphertextSize # c: one KEM ciphertext per layer
  GammaSize* = 32
    # Header tag: untruncated HMAC-SHA-256. The paper asks for a committing
    # AEAD; a 2k-bit tag gives ~128-bit collision resistance for commitment.
  RoutingTypeSize = 1
  RoutingInfoSize* = RoutingTypeSize + AddrSize + DelaySize
    # One hop's routing information: type || address (or SURB id) || delay
  LayerSize* = CiphertextSize + RoutingInfoSize + GammaSize
    # Bytes one layer adds to a header, and that a hop removes from a packet
  HeaderSize* = PathLength * LayerSize # Header at the first hop (the largest)

const mixMessageSize* {.intdefine.} = 8192
  ## Application bytes per packet (`-d:mixMessageSize=N`). The classical format
  ## uses 3968. An Outfox SURB holds a whole first-hop header, so the default
  ## is larger: see docs/pq-outfox.md for how 8192 was chosen. Building with
  ## 3968 works; SURBs then fit only if `MaxSurbsPerMessage` is not zero.

const
  MessageSize* = mixMessageSize # Size of the message itself
  PayloadSize* = MessageSize + k # Total payload size (never changes en route)
  PacketSize* = HeaderSize + PayloadSize # Packet at the first hop (the largest)
  SurbSize* = HeaderSize + AddrSize + SymKeySize
    # Size of a surb packet inside the message payload
  SurbLenSize* = 1 # Size of the field storing the number of surbs
  SurbIdLen* = k # Size of the identifier used when sending a message with surb
  MaxSurbsPerMessage* = min(255, max(0, (MessageSize - SurbLenSize - 1) div SurbSize))
    # SURBs that fit in one message next to at least one byte of data

  PadWire* = defined(mixOutfoxPadWire)
    ## `-d:mixOutfoxPadWire`: every packet is padded on the wire to the size of
    ## a first-hop packet, so a link observer does not see it shrink. A node
    ## still learns its position. See docs/pq-outfox.md.
  WireLayersSize = (if PadWire: 1 else: 0)
  WirePacketSize* = PacketSize + WireLayersSize # Largest packet on the wire

static:
  doAssert MessageSize >= 256, "mixMessageSize must be at least 256"
  doAssert MessageSize <= 65536, "mixMessageSize must be at most 65536"

func headerSize*(layers: int): int =
  ## Size of a header that still has `layers` layers.
  layers * LayerSize

func packetSize*(layers: int): int =
  ## Size of a packet whose header still has `layers` layers.
  headerSize(layers) + PayloadSize

type Header* = object
  ## An Outfox header, opaque to everyone but the hop it is addressed to.
  ## Its length is a multiple of `LayerSize`.
  bytes*: seq[byte]

proc init*(T: typedesc[Header], bytes: sink seq[byte]): T =
  T(bytes: bytes)

func layers*(header: Header): int =
  ## Number of layers left, 0 if the length is not a valid header length.
  if header.bytes.len == 0 or header.bytes.len mod LayerSize != 0 or
      header.bytes.len > HeaderSize:
    return 0
  header.bytes.len div LayerSize

proc serialize*(header: Header): seq[byte] =
  header.bytes

proc deserialize*(
    T: typedesc[Header], serializedHeader: openArray[byte]
): Result[T, string] =
  let header = Header(bytes: @serializedHeader)
  if header.layers == 0:
    return err(
      "Serialized header must be 1 to " & $PathLength & " layers of " & $LayerSize &
        " bytes"
    )
  ok(header)

type Message* = seq[byte]

proc serialize*(message: Message): seq[byte] =
  doAssert message.len() == MessageSize,
    "Message must be exactly " & $(MessageSize) & " bytes"

  var res = newSeq[byte](k) # Prepend k bytes of zero padding
  res.add(message)
  return res

proc deserialize*(
    T: typedesc[Message], serializedMessage: openArray[byte]
): Result[T, string] =
  if len(serializedMessage) != PayloadSize:
    return err("Serialized message must be exactly " & $PayloadSize & " bytes")
  return ok(serializedMessage[k ..^ 1])

type Hop* = object
  MultiAddress: seq[byte]

proc init*(T: typedesc[Hop], multiAddress: seq[byte]): T =
  T(
    MultiAddress:
      if multiAddress == newSeq[byte](AddrSize):
        @[]
      else:
        multiAddress
  )

proc get*(hop: Hop): seq[byte] =
  return hop.MultiAddress

proc serialize*(hop: Hop): seq[byte] =
  if hop.MultiAddress.len == 0:
    return newSeq[byte](AddrSize)

  doAssert len(hop.MultiAddress) == AddrSize,
    "MultiAddress must be exactly " & $AddrSize & " bytes"

  return hop.MultiAddress

proc deserialize*(T: typedesc[Hop], data: openArray[byte]): Result[T, string] =
  if len(data) != AddrSize:
    return err("MultiAddress must be exactly " & $AddrSize & " bytes")
  ok(
    T(
      MultiAddress:
        if data == newSeq[byte](AddrSize):
          @[]
        else:
          @data
    )
  )

type RoutingType* {.pure.} = enum
  ## What the hop that opens a layer does with the packet.
  Forward = 1 ## Send the inner packet to `Addr` after `Delay`
  Exit = 2 ## Last layer of a request: deliver the message to `Addr`
  Reply = 3 ## Last layer of a reply: `Addr` starts with the SURB identifier

type RoutingInfo* = object ## One hop's routing information (the paper's R_i).
  Kind*: RoutingType
  Addr*: Hop
  Delay*: Delay

proc init*(T: typedesc[RoutingInfo], kind: RoutingType, address: Hop, delay: Delay): T =
  T(Kind: kind, Addr: address, Delay: delay)

proc serialize*(info: RoutingInfo): seq[byte] =
  @[byte(ord(info.Kind))] & info.Addr.serialize() & info.Delay.toBytes()

proc readBytes(
    data: openArray[byte], offset: var int, readSize: Opt[int] = Opt.none(int)
): Result[seq[byte], string] =
  if data.len < offset:
    return err("not enough data")

  let size = readSize.valueOr:
    let slice = data[offset .. ^1]
    offset = data.len
    return ok(slice)

  if data.len < offset + size:
    return err("not enough data")
  let slice = data[offset ..< offset + size]
  offset += size
  return ok(slice)

proc deserialize*(T: typedesc[RoutingInfo], data: openArray[byte]): Result[T, string] =
  if len(data) != RoutingInfoSize:
    return err("Routing info must be exactly " & $RoutingInfoSize & " bytes")
  if data[0] < byte(ord(RoutingType.low)) or data[0] > byte(ord(RoutingType.high)):
    return err("Unknown routing type")
  let hop = Hop.deserialize(data[RoutingTypeSize ..< RoutingTypeSize + AddrSize]).valueOr:
    return err("Deserialize hop error: " & error)
  ok(
    RoutingInfo(
      Kind: RoutingType(data[0]),
      Addr: hop,
      Delay: Delay.fromBytes(data[RoutingTypeSize + AddrSize ..< RoutingInfoSize]),
    )
  )

type OutfoxPacket* = object
  Hdr*: Header
  Payload*: seq[byte]

proc init*(T: typedesc[OutfoxPacket], header: Header, payload: seq[byte]): T =
  T(Hdr: header, Payload: payload)

proc get*(packet: OutfoxPacket): (Header, seq[byte]) =
  (packet.Hdr, packet.Payload)

proc serialize*(packet: OutfoxPacket): seq[byte] =
  ## header || payload. The length tells how many layers the header has.
  packet.Hdr.bytes & packet.Payload

proc deserialize*(T: typedesc[OutfoxPacket], data: openArray[byte]): Result[T, string] =
  let headerLen = data.len - PayloadSize
  if headerLen < LayerSize or headerLen > HeaderSize or headerLen mod LayerSize != 0:
    return err(
      "Outfox packet size must be " & $PayloadSize & " plus 1 to " & $PathLength &
        " layers of " & $LayerSize & " bytes"
    )
  ok(
    OutfoxPacket(
      Hdr: Header(bytes: data[0 ..< headerLen]), Payload: data[headerLen ..^ 1]
    )
  )

proc toWire*(serialized: sink seq[byte], rng: Rng): Result[seq[byte], string] =
  ## Encode a serialized packet for the wire. Without `-d:mixOutfoxPadWire`
  ## this is the packet itself. With it, the result is always `WirePacketSize`
  ## bytes: layers(1) || packet || random padding. The padding is not
  ## authenticated; the receiving hop drops it.
  when PadWire:
    if rng.isNil:
      return err("rng must not be nil")
    let headerLen = serialized.len - PayloadSize
    if headerLen < LayerSize or headerLen > HeaderSize or headerLen mod LayerSize != 0:
      return err("not a serialized Outfox packet")
    var wire = newSeqUninit[byte](WirePacketSize)
    wire[0] = byte(headerLen div LayerSize)
    copyMem(addr wire[1], addr serialized[0], serialized.len)
    if 1 + serialized.len < wire.len:
      rng.generate(wire.toOpenArray(1 + serialized.len, wire.high))
    ok(wire)
  else:
    ok(serialized)

proc fromWire*(T: typedesc[OutfoxPacket], data: openArray[byte]): Result[T, string] =
  ## Decode what `toWire` wrote.
  when PadWire:
    if data.len != WirePacketSize:
      return err("Outfox wire packet must be exactly " & $WirePacketSize & " bytes")
    let layers = int(data[0])
    if layers < 1 or layers > PathLength:
      return err("invalid layer count")
    OutfoxPacket.deserialize(data.toOpenArray(1, packetSize(layers)))
  else:
    OutfoxPacket.deserialize(data)

type
  Key* = seq[byte]

  SURBIdentifier* = array[SurbIdLen, byte]

  SURB* = object
    hop*: Hop
    header*: Header
    key*: Key

proc serializeSurb*(surb: SURB): Result[seq[byte], string] =
  if surb.key.len != SymKeySize:
    return err("SURB key must be exactly " & $SymKeySize & " bytes")
  if surb.hop.MultiAddress.len notin [0, AddrSize]:
    return err("invalid SURB hop address length")
  if surb.header.bytes.len != HeaderSize:
    return err("invalid SURB header dimensions")
  ok(surb.hop.serialize() & surb.header.serialize() & surb.key)

proc deserializeSurb*(data: openArray[byte]): Result[SURB, string] =
  if data.len != SurbSize:
    return err("Serialized SURB must be exactly " & $SurbSize & " bytes")

  var offset = 0
  let
    hop = ?Hop.deserialize(?data.readBytes(offset, Opt.some(AddrSize)))
    header = ?Header.deserialize(?data.readBytes(offset, Opt.some(HeaderSize)))
    key = ?data.readBytes(offset, Opt.some(SymKeySize))
  ok(SURB(hop: hop, header: header, key: key))

proc surbCapacityError*(count: int): string =
  if MaxSurbsPerMessage == 0:
    "SURBs are not available in this build: one SURB is " & $SurbSize &
      " bytes and a message is " & $MessageSize &
      " bytes (rebuild with a larger -d:mixMessageSize)"
  else:
    "too many SURBs: " & $count & " requested, at most " & $MaxSurbsPerMessage & " of " &
      $SurbSize & " bytes fit in a " & $MessageSize & "-byte message"

proc serializeMessageWithSURBs*(
    msg: seq[byte], surbs: seq[SURB]
): Result[seq[byte], string] =
  if surbs.len > MaxSurbsPerMessage:
    return err(surbCapacityError(surbs.len))

  var encoded = @[byte(surbs.len)]
  for surb in surbs:
    encoded.add(?surb.serializeSurb())
  encoded.add(msg)
  ok(encoded)

proc extractSURBs*(msg: seq[byte]): Result[(seq[SURB], seq[byte]), string] =
  var offset = 0
  let surbsLenBytes = ?readBytes(msg, offset, Opt.some(1))
  let surbsLen = int(surbsLenBytes[0])

  if surbsLen > MaxSurbsPerMessage:
    return err(surbCapacityError(surbsLen))

  var surbs: seq[SURB] = newSeq[SURB](surbsLen)
  for i in 0 ..< surbsLen:
    surbs[i] = ?deserializeSurb(?readBytes(msg, offset, Opt.some(SurbSize)))
  let msg = ?readBytes(msg, offset)
  return ok((surbs, msg))
