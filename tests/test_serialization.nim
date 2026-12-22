# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import results, std/[sequtils, strutils]
import libp2p_mix/[serialization, delay]
import ./tools/[unittest]

proc makeSurb(seed: byte): SURB =
  SURB(
    hop: Hop.init(newSeq[byte](AddrSize)),
    header: Header.init(newSeqWith(HeaderSize, seed)),
    key: newSeqWith(SymKeySize, seed),
  )

suite "serialization_tests":
  test "serialize_and_deserialize_header":
    for layers in 1 .. PathLength:
      let header = Header.init(newSeqWith(headerSize(layers), 7'u8))
      let deserialized = Header.deserialize(header.serialize()).expect("header")
      check:
        header.serialize().len == layers * LayerSize
        deserialized.bytes == header.bytes
        deserialized.layers == layers

  test "serialize_and_deserialize_message":
    let message = Message(newSeq[byte](MessageSize))
    let serialized = message.serialize()
    let deserialized =
      Message.deserialize(serialized).expect("Failed to deserialize message")

    check message == deserialized

  test "serialize_and_deserialize_hop":
    let hop = Hop.init(newSeq[byte](AddrSize))
    let serialized = hop.serialize()
    let deserialized = Hop.deserialize(serialized).expect("Failed to deserialize hop")

    check hop.get() == deserialized.get()

  test "serialize_and_deserialize_routing_info":
    for kind in RoutingType:
      let routingInfo =
        RoutingInfo.init(kind, Hop.init(newSeqWith(AddrSize, 3'u8)), Delay(513))
      let serialized = routingInfo.serialize()
      let deserialized =
        RoutingInfo.deserialize(serialized).expect("Failed to deserialize routing info")

      check:
        serialized.len == RoutingInfoSize
        deserialized.Kind == kind
        deserialized.Addr.get() == routingInfo.Addr.get()
        deserialized.Delay == Delay(513)

  test "RoutingInfo deserialize rejects bad input":
    var serialized = RoutingInfo.init(RoutingType.Forward, Hop(), NoDelay).serialize()
    check:
      RoutingInfo.deserialize(serialized[0 ..^ 2]).isErr()
      RoutingInfo.deserialize(serialized & @[0'u8]).isErr()
    serialized[0] = 0
    check RoutingInfo.deserialize(serialized).isErr()
    serialized[0] = 4
    check RoutingInfo.deserialize(serialized).isErr()

  test "serialize_and_deserialize_outfox_packet":
    for layers in 1 .. PathLength:
      let
        header = Header.init(newSeqWith(headerSize(layers), byte(layers)))
        payload = newSeqWith(PayloadSize, 9'u8)
        packet = OutfoxPacket.init(header, payload)

      let serialized = packet.serialize()

      let deserializedSP = OutfoxPacket.deserialize(serialized).expect(
          "Failed to deserialize outfox packet"
        )

      check:
        serialized.len == packetSize(layers)
        header.bytes == deserializedSP.Hdr.bytes
        payload == deserializedSP.Payload

  test "serializeSurb and deserializeSurb round-trip":
    let
      surb = makeSurb(0xAA)
      serialized = surb.serializeSurb().expect("serialize SURB")
      deserialized = deserializeSurb(serialized).expect("Failed to deserialize SURB")

    check:
      serialized.len == SurbSize
      deserialized.hop.get() == surb.hop.get()
      deserialized.header.bytes == surb.header.bytes
      deserialized.key == surb.key

  test "serializeSurb rejects malformed fields":
    var surb = makeSurb(0xAA)
    surb.key.setLen(0)
    check surb.serializeSurb().isErr
    check serializeMessageWithSURBs(@[], @[surb]).isErr
    surb = makeSurb(0xAA)
    surb.hop = Hop.init(@[1.byte])
    check surb.serializeSurb().isErr
    surb = makeSurb(0xAA)
    surb.header.bytes.setLen(HeaderSize - LayerSize)
    check surb.serializeSurb().isErr

  test "deserializeSurb rejects wrong-size input":
    check:
      deserializeSurb(newSeq[byte](SurbSize - 1)).isErr()
      deserializeSurb(newSeq[byte](SurbSize + 1)).isErr()

  test "serializeMessageWithSURBs and extractSURBs round-trip":
    # An Outfox SURB holds a whole header, so the count that fits depends on the
    # KEM and on -d:mixMessageSize.
    for count in 0 .. min(2, MaxSurbsPerMessage):
      let
        msg = @[1'u8, 2, 3, 4, 5]
        surbs = (0 ..< count).mapIt(makeSurb(byte(0xAA + it)))
        serialized = serializeMessageWithSURBs(msg, surbs).expect("serialize error")
        (extractedSurbs, extractedMsg) =
          extractSURBs(serialized).expect("extract error")

      check:
        serialized.len == SurbLenSize + count * SurbSize + msg.len
        extractedSurbs.len == count
        extractedMsg == msg
      for i in 0 ..< count:
        check:
          extractedSurbs[i].header.bytes == surbs[i].header.bytes
          extractedSurbs[i].key == surbs[i].key

  test "serializeMessageWithSURBs rejects too many SURBs":
    let tooMany = newSeqWith(MaxSurbsPerMessage + 1, makeSurb(0x01))
    let res = serializeMessageWithSURBs(@[], tooMany)
    check:
      res.isErr()
      res.error == surbCapacityError(MaxSurbsPerMessage + 1)
      res.error.startsWith(
        if MaxSurbsPerMessage == 0: "SURBs are not available" else: "too many SURBs"
      )

  test "extractSURBs rejects too many declared SURBs":
    let data = @[byte(MaxSurbsPerMessage + 1)] & newSeq[byte](100)
    let res = extractSURBs(data)
    check:
      res.isErr()
      res.error == surbCapacityError(MaxSurbsPerMessage + 1)

  test "Header deserialize rejects undersized input":
    let tooShort = newSeq[byte](HeaderSize - 1)
    check:
      Header.deserialize(tooShort).isErr()
      Header.deserialize(newSeq[byte](0)).isErr()
      Header.deserialize(newSeq[byte](HeaderSize + LayerSize)).isErr()

  test "OutfoxPacket deserialize rejects wrong-size input":
    let tooShort = newSeq[byte](PacketSize - 1)
    let tooLong = newSeq[byte](PacketSize + 1)
    check:
      OutfoxPacket.deserialize(tooShort).isErr()
      OutfoxPacket.deserialize(tooLong).isErr()
      OutfoxPacket.deserialize(newSeq[byte](PayloadSize)).isErr()
      OutfoxPacket.deserialize(newSeq[byte](PacketSize + LayerSize)).isErr()

  test "Message deserialize rejects wrong-size input":
    let tooShort = newSeq[byte](PayloadSize - 1)
    let tooLong = newSeq[byte](PayloadSize + 1)
    check:
      Message.deserialize(tooShort).isErr()
      Message.deserialize(tooLong).isErr()
