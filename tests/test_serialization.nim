# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import results, std/[sequtils, strutils]
import libp2p_mix/[serialization, delay]
import ./tools/[unittest]

proc makeSurb(seed: byte): SURB =
  SURB(
    hop: Hop.init(newSeq[byte](AddrSize)),
    header: Header.init(
      newSeqWith(AlphaSize, seed),
      newSeqWith(BetaSize, seed),
      newSeqWith(GammaSize, seed),
    ),
    key: newSeqWith(SymKeySize, seed),
  )

suite "serialization_tests":
  test "serialize_and_deserialize_header":
    let header = Header.init(
      newSeq[byte](AlphaSize), newSeq[byte](BetaSize), newSeq[byte](GammaSize)
    )
    let serialized = header.serialize()

    check serialized.len() == HeaderSize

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
    let routingInfo = RoutingInfo.init(
      Hop.init(newSeq[byte](AddrSize)),
      NoDelay,
      newSeqWith(GammaSize, 0x11'u8),
      newSeqWith(AlphaSize, 0x22'u8),
      newSeqWith(RoutingInfoBetaSize, 0x33'u8),
    )
    let serialized = routingInfo.serialize()
    check serialized.len == BetaSize
    let suffixLength = RoutingBlockSize
    let suffix = newSeq[byte](suffixLength)
    let deserialized = RoutingInfo.deserialize(serialized & suffix).expect(
        "Failed to deserialize routing info"
      )
    let
      (hop, delay, gamma, ciphertext, beta) = getRoutingInfo(routingInfo)
      (dHop, dDelay, dGamma, dCiphertext, dBeta) = getRoutingInfo(deserialized)

    check:
      hop.get() == dHop.get()
      delay == dDelay
      gamma == dGamma
      ciphertext == dCiphertext
      dBeta.len == BetaSize
      beta == dBeta[0 .. RoutingInfoBetaSize - 1]
      RoutingInfo.deserialize(serialized).isErr()

  test "serialize_and_deserialize_sphinx_packet":
    let
      header = Header.init(
        newSeq[byte](AlphaSize), newSeq[byte](BetaSize), newSeq[byte](GammaSize)
      )
      payload = newSeq[byte](PayloadSize)
      packet = SphinxPacket.init(header, payload)

    let serialized = packet.serialize()

    let deserializedSP =
      SphinxPacket.deserialize(serialized).expect("Failed to deserialize sphinx packet")

    check:
      header.Alpha == deserializedSP.Hdr.Alpha
      header.Beta == deserializedSP.Hdr.Beta
      header.Gamma == deserializedSP.Hdr.Gamma
      payload == deserializedSP.Payload

  test "serializeSurb and deserializeSurb round-trip":
    let
      surb = makeSurb(0xAA)
      serialized = surb.serializeSurb().expect("serialize SURB")
      deserialized = deserializeSurb(serialized).expect("Failed to deserialize SURB")

    check:
      serialized.len == SurbSize
      deserialized.hop.get() == surb.hop.get()
      deserialized.header.Alpha == surb.header.Alpha
      deserialized.header.Beta == surb.header.Beta
      deserialized.header.Gamma == surb.header.Gamma
      deserialized.key == surb.key

  test "serializeSurb rejects malformed fields":
    var surb = makeSurb(0xAA)
    surb.key.setLen(0)
    check surb.serializeSurb().isErr
    check serializeMessageWithSURBs(@[], @[surb]).isErr
    surb = makeSurb(0xAA)
    surb.header.Alpha.setLen(AlphaSize - 1)
    check surb.serializeSurb().isErr
    surb = makeSurb(0xAA)
    surb.header.Beta.add(0'u8)
    check surb.serializeSurb().isErr
    surb = makeSurb(0xAA)
    surb.hop = Hop.init(@[1.byte])
    check surb.serializeSurb().isErr
    surb = makeSurb(0xAA)
    surb.header.Alpha.setLen(0)
    check surb.serializeSurb().isErr

  test "deserializeSurb rejects wrong-size input":
    check:
      deserializeSurb(newSeq[byte](SurbSize - 1)).isErr()
      deserializeSurb(newSeq[byte](SurbSize + 1)).isErr()

  test "serializeMessageWithSURBs and extractSURBs round-trip":
    # A SURB holds a whole header, so how many fit depends on the KEM and on
    # the message size of this build (2 in the classical format's test).
    let
      msg = @[1'u8, 2, 3, 4, 5]
      count = min(2, MaxSurbsPerMessage)
      surbs = @[makeSurb(0xAA), makeSurb(0xBB)][0 ..< count]
      serialized = serializeMessageWithSURBs(msg, surbs).expect("serialize error")
      (extractedSurbs, extractedMsg) = extractSURBs(serialized).expect("extract error")

    check:
      extractedSurbs.len == count
      extractedMsg == msg
      serialized.len == SurbLenSize + count * SurbSize + msg.len
    for i in 0 ..< count:
      check:
        extractedSurbs[i].header.Alpha == surbs[i].header.Alpha
        extractedSurbs[i].header.Beta == surbs[i].header.Beta
        extractedSurbs[i].header.Gamma == surbs[i].header.Gamma
        extractedSurbs[i].key == surbs[i].key

  test "serializeMessageWithSURBs rejects too many SURBs":
    let maxSurbs = max(0, (MessageSize - SurbLenSize - 1) div SurbSize)
    check maxSurbs == MaxSurbsPerMessage
    let tooMany = newSeqWith(maxSurbs + 1, makeSurb(0x01))
    let res = serializeMessageWithSURBs(@[], tooMany)
    check:
      res.isErr()
      res.error.startsWith("too many SURBs")

  test "extractSURBs rejects too many declared SURBs":
    let maxSurbs = MaxSurbsPerMessage
    let data = @[byte(maxSurbs + 1)] & newSeq[byte](100)
    let res = extractSURBs(data)
    check:
      res.isErr()
      res.error == "too many SURBs"

  test "Header deserialize rejects undersized input":
    let tooShort = newSeq[byte](HeaderSize - 1)
    check:
      Header.deserialize(tooShort).isErr()

  test "SphinxPacket deserialize rejects wrong-size input":
    let tooShort = newSeq[byte](PacketSize - 1)
    let tooLong = newSeq[byte](PacketSize + 1)
    check:
      SphinxPacket.deserialize(tooShort).isErr()
      SphinxPacket.deserialize(tooLong).isErr()

  test "Message deserialize rejects wrong-size input":
    let tooShort = newSeq[byte](PayloadSize - 1)
    let tooLong = newSeq[byte](PayloadSize + 1)
    check:
      Message.deserialize(tooShort).isErr()
      Message.deserialize(tooLong).isErr()
