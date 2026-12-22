# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import results
import ./delay
import ./pq/kem

const
  mixMessageSize* {.intdefine.} = 0
    ## `-d:mixMessageSize=N`: application bytes per packet (`MessageSize`).
    ## 0 (the default) sizes the message automatically, see `MessageSize`.
  mixMaxHops* {.intdefine.} = 5
    ## `-d:mixMaxHops=N`: the maximum path length `r` the header is padded for.
    ## The header carries one KEM ciphertext per possible hop, so a smaller `r`
    ## shrinks it (and every SURB) by one routing block per hop given up.
  mixSurbCapacity* {.intdefine.} = 1
    ## `-d:mixSurbCapacity=N`: with automatic sizing, the number of SURBs that
    ## must fit in one message next to `AutoSizeMinData` bytes of data.

const
  k* = 16 # Security parameter: MAC tag, integrity prefix and header block unit
  SymKeySize* = 32
    # Symmetric key size. 256-bit keys keep ~128-bit security against Grover
    # search; tags and the block unit `k` stay 128-bit (no quantum speed-up
    # applies to guessing a tag online).
  r* = mixMaxHops # Maximum path length (5 unless set with -d:mixMaxHops)
  t* = 6 # t.k - combined length of next hop address and delay
  AlphaSize* = KemCiphertextSize
    # KEM Sphinx: the header's first element is the KEM ciphertext for the hop
    # that receives the packet (it takes the place of the group element alpha).
  GammaSize* = 16 # Output of HMAC-SHA-256, truncated to 16 bytes
  AddrSize* = (t * k) - DelaySize # Address size
  RoutingBlockSize* = ((t + 1) * k) + AlphaSize
    # What one intermediate hop consumes from beta: next hop address, delay,
    # the next hop's gamma and the next hop's KEM ciphertext.
  FinalBlockSize* = (t + 2) * k
    # What the last hop needs at least: destination address, delay, SURB id and
    # the k zero bytes that mark the last hop. It carries no ciphertext.
  BetaSize* = ((r - 1) * RoutingBlockSize) + FinalBlockSize # bytes
  HeaderSize* = AlphaSize + BetaSize + GammaSize # Total header size
  SurbSize* = HeaderSize + AddrSize + SymKeySize
    # Size of a surb packet inside the message payload
  SurbLenSize* = 1 # Size of the field storing the number of surbs
  SurbIdLen* = k # Size of the identifier used when sending a message with surb
  PaddingLengthSize* = 2 # Length prefix that `padding.addPadding` writes
  ClassicMessageSize* = 3968 # MessageSize of the classical format (LIP-183)
  AutoSizeMinData* = 1024
    # With automatic sizing, bytes left for codec and data next to the SURBs.
  AutoSizeStep* = 2048 # Automatic sizes are rounded up to a multiple of this.

func autoMessageSize(surbs: int): int {.compileTime.} =
  ## Smallest multiple of AutoSizeStep, and at least ClassicMessageSize, that
  ## holds the padding prefix, `surbs` embedded SURBs and AutoSizeMinData bytes.
  let needed = PaddingLengthSize + SurbLenSize + (surbs * SurbSize) + AutoSizeMinData
  max(ClassicMessageSize, ((needed + AutoSizeStep - 1) div AutoSizeStep) * AutoSizeStep)

when mixMaxHops < 1 or mixMaxHops > 16:
  {.error: "-d:mixMaxHops must be in 1 .. 16".}
when mixSurbCapacity < 0 or mixSurbCapacity > 255:
  {.error: "-d:mixSurbCapacity must be in 0 .. 255".}

const
  MessageSize* =
    if mixMessageSize != 0:
      mixMessageSize
    else:
      autoMessageSize(mixSurbCapacity)
    ## Application bytes per packet. The classical format has 3968. A SURB holds
    ## a whole header, which with a post-quantum KEM is larger than that, so by
    ## default the message is sized to hold `mixSurbCapacity` SURBs (default 1)
    ## and some data. `-d:mixMessageSize=3968` gives the classical message
    ## size; SURBs then cannot be embedded unless SurbSize is small enough.
  PayloadSize* = MessageSize + k # Total payload size
  PacketSize* = HeaderSize + PayloadSize # Total packet size
  MaxSurbsPerMessage* = max(0, (MessageSize - SurbLenSize - 1) div SurbSize)
    ## Upper bound on the SURBs one message can embed (the codec and padding
    ## prefix take a little more, see `getMaxMessageSizeForCodec`).

when MessageSize < 256:
  {.error: "-d:mixMessageSize must be at least 256".}
when MessageSize - PaddingLengthSize > 65535:
  {.
    error:
      "-d:mixMessageSize (or the size derived from -d:mixSurbCapacity) is too " &
      "large: the padding length prefix is 16 bits, so at most 65537"
  .}
when RoutingBlockSize mod 16 != 0 or BetaSize mod 16 != 0:
  {.error: "header blocks must be multiples of the AES block size".}

type Header* = object
  Alpha*: seq[byte]
  Beta*: seq[byte]
  Gamma*: seq[byte]

proc init*(
    T: typedesc[Header], alpha: seq[byte], beta: seq[byte], gamma: seq[byte]
): T =
  return T(Alpha: alpha, Beta: beta, Gamma: gamma)

proc get*(header: Header): (seq[byte], seq[byte], seq[byte]) =
  (header.Alpha, header.Beta, header.Gamma)

proc serialize*(header: Header): seq[byte] =
  doAssert header.Alpha.len == AlphaSize,
    "Alpha must be exactly " & $AlphaSize & " bytes"
  doAssert header.Beta.len == BetaSize, "Beta must be exactly " & $BetaSize & " bytes"
  doAssert header.Gamma.len == GammaSize,
    "Gamma must be exactly " & $GammaSize & " bytes"
  return header.Alpha & header.Beta & header.Gamma

proc deserialize*(
    T: typedesc[Header], serializedHeader: openArray[byte]
): Result[T, string] =
  if len(serializedHeader) < HeaderSize:
    return err("Serialized header must be exactly " & $HeaderSize & " bytes")

  let header = Header(
    Alpha: serializedHeader[0 .. (AlphaSize - 1)],
    Beta: serializedHeader[AlphaSize .. (AlphaSize + BetaSize - 1)],
    Gamma: serializedHeader[(AlphaSize + BetaSize) .. (HeaderSize - 1)],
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

type RoutingInfo* = object
  ## What an intermediate hop finds when it decrypts beta:
  ## `addr | delay | gamma' | ciphertext' | beta'`, where the primed values make
  ## up the header for the next hop.
  Addr: Hop
  Delay: Delay
  Gamma: seq[byte]
  Ciphertext: seq[byte] ## The next hop's KEM ciphertext (the next header's alpha)
  Beta: seq[byte]

const RoutingInfoBetaSize* = BetaSize - RoutingBlockSize
  ## The part of the next hop's beta that a routing block carries. The hop
  ## processing it restores the missing RoutingBlockSize bytes (the filler).

proc init*(
    T: typedesc[RoutingInfo],
    address: Hop,
    delay: Delay,
    gamma: seq[byte],
    ciphertext: seq[byte],
    beta: seq[byte],
): T =
  return
    T(Addr: address, Delay: delay, Gamma: gamma, Ciphertext: ciphertext, Beta: beta)

proc getRoutingInfo*(info: RoutingInfo): (Hop, Delay, seq[byte], seq[byte], seq[byte]) =
  (info.Addr, info.Delay, info.Gamma, info.Ciphertext, info.Beta)

proc serialize*(info: RoutingInfo): seq[byte] =
  doAssert info.Gamma.len() == GammaSize,
    "Gamma must be exactly " & $GammaSize & " bytes"
  doAssert info.Ciphertext.len() == AlphaSize,
    "Ciphertext must be exactly " & $AlphaSize & " bytes"
  doAssert info.Beta.len() == RoutingInfoBetaSize,
    "Beta must be exactly " & $RoutingInfoBetaSize & " bytes"

  let addrBytes = info.Addr.serialize()

  return addrBytes & info.Delay.toBytes() & info.Gamma & info.Ciphertext & info.Beta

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
  if len(data) != BetaSize + RoutingBlockSize:
    return err("Data must be exactly " & $(BetaSize + RoutingBlockSize) & " bytes")

  let hop = Hop.deserialize(data[0 .. AddrSize - 1]).valueOr:
    return err("Deserialize hop error: " & error)

  var offset: int = AddrSize
  return ok(
    RoutingInfo(
      Addr: hop,
      Delay: Delay.fromBytes(?data.readBytes(offset, Opt.some(DelaySize))),
      Gamma: ?data.readBytes(offset, Opt.some(GammaSize)),
      Ciphertext: ?data.readBytes(offset, Opt.some(AlphaSize)),
      Beta: ?data.readBytes(offset, Opt.some(BetaSize)),
    )
  )

type SphinxPacket* = object
  Hdr*: Header
  Payload*: seq[byte]

proc init*(T: typedesc[SphinxPacket], header: Header, payload: seq[byte]): T =
  T(Hdr: header, Payload: payload)

proc get*(packet: SphinxPacket): (Header, seq[byte]) =
  (packet.Hdr, packet.Payload)

proc serialize*(packet: SphinxPacket): seq[byte] =
  let headerBytes = packet.Hdr.serialize()
  return headerBytes & packet.Payload

proc deserialize*(T: typedesc[SphinxPacket], data: openArray[byte]): Result[T, string] =
  if len(data) != PacketSize:
    return err("Sphinx packet size must be exactly " & $PacketSize & " bytes")

  let header = ?Header.deserialize(data)

  return ok(SphinxPacket(Hdr: header, Payload: data[HeaderSize ..^ 1]))

type
  Secret* = seq[seq[byte]]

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
  if surb.header.Alpha.len != AlphaSize or surb.header.Beta.len != BetaSize or
      surb.header.Gamma.len != GammaSize:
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

proc serializeMessageWithSURBs*(
    msg: seq[byte], surbs: seq[SURB]
): Result[seq[byte], string] =
  if surbs.len > MaxSurbsPerMessage:
    return err(
      "too many SURBs: a " & $MessageSize & "-byte message holds at most " &
        $MaxSurbsPerMessage & " SURBs of " & $SurbSize & " bytes"
    )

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
    return err("too many SURBs")

  var surbs: seq[SURB] = newSeq[SURB](surbsLen)
  for i in 0 ..< surbsLen:
    surbs[i] = ?deserializeSurb(?readBytes(msg, offset, Opt.some(SurbSize)))
  let msg = ?readBytes(msg, offset)
  return ok((surbs, msg))
