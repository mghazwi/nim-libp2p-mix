# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import random, results
import chronos
import libp2p/crypto/crypto
import libp2p_mix/[key_rotation, mix_keys, serialization, outfox, tag_manager, delay]
import libp2p_mix/pq/kem
import ./tools/[unittest, crypto]

type Keys = tuple[privateKey: MixPrivateKey, publicKey: MixPublicKey]

proc keyPair(): Keys =
  generateMixKeyPair(rng()).expect("generate keypair error")

proc hopAddr(fill: byte): Hop =
  var bytes = newSeq[byte](AddrSize)
  for b in bytes.mitems:
    b = fill
  Hop.init(bytes)

# Helper function to create dummy data
proc createDummyData(
    hopCount: int = PathLength
): (Message, seq[MixPrivateKey], seq[MixPublicKey], seq[Delay], seq[Hop], Hop) =
  var
    privateKeys: seq[MixPrivateKey]
    publicKeys: seq[MixPublicKey]
    delay: seq[Delay]
    hops: seq[Hop]
  for i in 0 ..< hopCount:
    let pair = keyPair()
    privateKeys.add(pair.privateKey)
    publicKeys.add(pair.publicKey)
    delay.add(Delay(10 * (i + 1)))
    hops.add(hopAddr(byte(i + 1)))
  var message = newSeq[byte](MessageSize)
  rng().generate(message)
  return (message, privateKeys, publicKeys, delay, hops, hopAddr(0xdd))

template randomI(): SURBIdentifier =
  rng().generate(SURBIdentifier)

proc reparse(bytes: seq[byte]): OutfoxPacket =
  OutfoxPacket.deserialize(bytes).expect("deserialize error")

suite "Outfox Tests":
  var tm: TagManager

  setup:
    tm = TagManager.new()

  teardown:
    tm.stopSoon()

  test "sizes follow the nested layout":
    check:
      LayerSize == KemCiphertextSize + RoutingInfoSize + GammaSize
      HeaderSize == PathLength * LayerSize
      PacketSize == HeaderSize + PayloadSize
      PayloadSize == MessageSize + k
      SurbSize == AddrSize + HeaderSize + SymKeySize
      packetSize(PathLength) == PacketSize
      packetSize(1) == LayerSize + PayloadSize

  test "outfox wrap and process":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()

    let sp = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "outfox wrap error"
      )
    var packetBytes = sp.serialize()
    check packetBytes.len == PacketSize

    for i in 0 ..< PathLength:
      # The packet loses one layer at each hop.
      check packetBytes.len == packetSize(PathLength - i)
      let processed = processOutfoxPacket(
          reparse(packetBytes), privateKeys[i], publicKeys[i], tm
        )
        .expect("Outfox processing error")
      if i < PathLength - 1:
        check:
          processed.status == Intermediate
          processed.nextHop == hops[i + 1]
          processed.delay == delay[i]
        packetBytes = processed.serializedPacket
      else:
        check:
          processed.status == Exit
          processed.destination == dest
          processed.messageChunk == message
    check tm.len == PathLength

  test "an empty destination means the exit is the destination":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData(1)
    let sp = wrapInOutfoxPacket(message, publicKeys, delay, hops, Hop(), rng()).expect(
        "outfox wrap error"
      )
    let processed =
      processOutfoxPacket(sp, privateKeys[0], publicKeys[0], tm).expect("processing")
    check:
      sp.serialize().len == packetSize(1)
      processed.status == Exit
      processed.destination == Hop()
      processed.messageChunk == message

  test "paths shorter than PathLength are processed":
    for hopCount in 1 .. PathLength:
      let (message, privateKeys, publicKeys, delay, hops, dest) =
        createDummyData(hopCount)
      var packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng())
        .expect("outfox wrap error")
      check packet.Hdr.layers == hopCount
      for i in 0 ..< hopCount:
        let processed = processOutfoxPacket(packet, privateKeys[i], publicKeys[i], tm)
          .expect("processing")
        if i < hopCount - 1:
          check processed.status == Intermediate
          packet = reparse(processed.serializedPacket)
        else:
          check:
            processed.status == Exit
            processed.messageChunk == message

  test "two packets over the same path share no header bytes by construction":
    let (message, _, publicKeys, delay, hops, dest) = createDummyData()
    let
      a = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()
      b = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()
    check:
      a.Hdr.bytes != b.Hdr.bytes
      a.Hdr.bytes[0 ..< CiphertextSize] != b.Hdr.bytes[0 ..< CiphertextSize]
      a.Payload != b.Payload

  test "outfox exit rejects tampered payload":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    var packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng())
      .expect("outfox wrap error")
    # Any change to the payload garbles the whole LIONESS block, including the
    # zero prefix, whichever hop it is made before.
    packet.Payload[^1] = packet.Payload[^1] xor 0x01

    for i in 0 ..< PathLength - 1:
      let processed = processOutfoxPacket(packet, privateKeys[i], publicKeys[i], tm)
        .expect("processing")
      check processed.status == Intermediate
      packet = reparse(processed.serializedPacket)

    let last = processOutfoxPacket(packet, privateKeys[^1], publicKeys[^1], tm)
    check:
      last.isErr
      last.error == "payload integrity check failed"

  test "outfox wrap rejects bad arguments":
    let (message, _, publicKeys, delay, hops, dest) = createDummyData()
    let noKeys: seq[MixPublicKey] = @[]
    let noDelays: seq[Delay] = @[]
    let noHops: seq[Hop] = @[]
    check:
      wrapInOutfoxPacket(message, noKeys, noDelays, noHops, dest, rng()).isErr
      wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, nil).isErr
      wrapInOutfoxPacket(message, publicKeys, delay[0 .. 1], hops, dest, rng()).isErr
      wrapInOutfoxPacket(message, publicKeys, delay, hops[0 .. 1], dest, rng()).isErr
      wrapInOutfoxPacket(message[0 ..^ 2], publicKeys, delay, hops, dest, rng()).isErr

  test "more hops than PathLength are rejected":
    let (message, _, publicKeys, delay, hops, dest) = createDummyData(PathLength + 1)
    check wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).isErr

  test "a layer built for another key gives InvalidMAC and stores no tag":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()
    # Decapsulating with the wrong key does not fail for ML-KEM (implicit
    # rejection); the header tag is what rejects the packet.
    let processed = processOutfoxPacket(packet, privateKeys[1], publicKeys[1], tm)
      .expect("processing")
    check:
      processed.status == InvalidMAC
      tm.len == 0

  test "the KDF context binds the hop's public key":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()
    # Right private key (so the right shared secret), wrong public key.
    let processed = processOutfoxPacket(packet, privateKeys[0], publicKeys[1], tm)
      .expect("processing")
    check:
      processed.status == InvalidMAC
      tm.len == 0

  test "invalid MAC with replay precheck does not add tag":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    var packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()
    packet.Hdr.bytes[^1] = packet.Hdr.bytes[^1] xor 0x01

    let replay = checkReplay(packet, privateKeys[0], tm).expect("checkReplay")
    check not replay.isReplay
    let processed = processOutfoxPacket(
        packet, privateKeys[0], publicKeys[0], tm, Opt.some(replay.sharedSecret)
      )
      .expect("processing")
    check:
      processed.status == InvalidMAC
      tm.len == 0

  test "a tampered KEM ciphertext invalidates the header":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()
    # First and last byte: for the hybrid schemes these are in the ML-KEM part
    # and in the X25519 part of the ciphertext.
    # 0x80 on the last byte is the X25519 high bit, which the curve operation
    # ignores: the KEM binds the secret to the ciphertext bytes all the same.
    for (index, mask) in [
      (0, 0x04'u8),
      (CiphertextSize div 2, 0x04'u8),
      (CiphertextSize - 1, 0x04'u8),
      (CiphertextSize - 1, 0x80'u8),
    ]:
      var tampered = packet
      tampered.Hdr.bytes[index] = tampered.Hdr.bytes[index] xor mask
      let processed = processOutfoxPacket(tampered, privateKeys[0], publicKeys[0], tm)
        .expect("processing")
      check processed.status == InvalidMAC
    check tm.len == 0

  test "tampering anywhere in beta or gamma invalidates the header":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()
    let positions = [
      CiphertextSize, # routing type
      CiphertextSize + 1, # next hop address
      CiphertextSize + RoutingInfoSize - 1, # delay
      CiphertextSize + RoutingInfoSize, # inner header: next KEM ciphertext
      HeaderSize - GammaSize - 1, # end of beta
      HeaderSize - GammaSize, # gamma
      HeaderSize - 1,
    ]
    for index in positions:
      var tampered = packet
      tampered.Hdr.bytes[index] = tampered.Hdr.bytes[index] xor 0x80
      let processed = processOutfoxPacket(tampered, privateKeys[0], publicKeys[0], tm)
        .expect("processing")
      check processed.status == InvalidMAC
    check tm.len == 0

  test "a header with a layer cut off or added is rejected":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()

    # Cutting whole layers keeps the length valid; the tag covers all of beta.
    var cut = packet
    cut.Hdr.bytes.setLen(HeaderSize - LayerSize)
    check processOutfoxPacket(cut, privateKeys[0], publicKeys[0], tm).get().status ==
      InvalidMAC

    var odd = packet
    odd.Hdr.bytes.setLen(HeaderSize - 1)
    check processOutfoxPacket(odd, privateKeys[0], publicKeys[0], tm).isErr

    var long = packet
    long.Hdr.bytes.add(newSeq[byte](LayerSize))
    check:
      processOutfoxPacket(long, privateKeys[0], publicKeys[0], tm).isErr
      OutfoxPacket.deserialize(packet.serialize() & newSeq[byte](LayerSize)).isErr
      OutfoxPacket.deserialize(packet.serialize()[0 ..^ 2]).isErr
      OutfoxPacket.deserialize(newSeq[byte](PayloadSize)).isErr
      tm.len == 0

  test "outfox process duplicate tag":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()

    check:
      processOutfoxPacket(packet, privateKeys[0], publicKeys[0], tm).get().status ==
        Intermediate
      processOutfoxPacket(packet, privateKeys[0], publicKeys[0], tm).get().status ==
        Duplicate
      tm.len == 1

  test "outfox reports replay cache capacity separately from duplicates":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    var small = TagManager.new(maxTags = 1, autoStart = false)
    let
      first = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()
      second = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()
    check:
      processOutfoxPacket(first, privateKeys[0], publicKeys[0], small).get().status ==
        Intermediate
      processOutfoxPacket(second, privateKeys[0], publicKeys[0], small).get().status ==
        ReplayCacheFull
      processOutfoxPacket(first, privateKeys[0], publicKeys[0], small).get().status ==
        Duplicate

  test "checkReplay does not add tags before processing":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()

    let first = checkReplay(packet, privateKeys[0], tm).expect("checkReplay")
    check:
      not first.isReplay
      tm.len == 0
    let second = checkReplay(packet, privateKeys[0], tm).expect("checkReplay")
    check:
      not second.isReplay
      second.sharedSecret == first.sharedSecret

    check processOutfoxPacket(
      packet, privateKeys[0], publicKeys[0], tm, Opt.some(first.sharedSecret)
    )
      .get().status == Intermediate
    check:
      tm.len == 1
      checkReplay(packet, privateKeys[0], tm).expect("checkReplay").isReplay

  test "processOutfoxPacket with reused sharedSecret":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()
    let replay = checkReplay(packet, privateKeys[0], tm).expect("checkReplay")

    var other = TagManager.new(autoStart = false)
    let
      reused = processOutfoxPacket(
          packet, privateKeys[0], publicKeys[0], tm, Opt.some(replay.sharedSecret)
        )
        .expect("processing")
      fresh = processOutfoxPacket(packet, privateKeys[0], publicKeys[0], other).expect(
          "processing"
        )
    check:
      reused.status == Intermediate
      fresh.status == Intermediate
      reused.serializedPacket == fresh.serializedPacket

  test "outfox wrap and process message sizes":
    let MessageSizes = @[32, 64, 128, 256, 512]
    for size in MessageSizes:
      let (_, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
      var message = newSeq[byte](MessageSize)
      randomize()
      for i in 0 ..< size:
        message[i] = byte(rand(255))

      var packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng())
        .expect("Outfox wrap error")
      for i in 0 ..< PathLength:
        let processed = processOutfoxPacket(packet, privateKeys[i], publicKeys[i], tm)
          .expect("Outfox processing error")
        if i < PathLength - 1:
          check:
            processed.status == Intermediate
            processed.serializedPacket.len == packetSize(PathLength - i - 1)
          packet = reparse(processed.serializedPacket)
        else:
          check:
            processed.status == Exit
            processed.messageChunk == message

  test "create and use surb":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()

    var created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
        "Create SURB error"
      )
    check:
      created.surb.hop == hops[0]
      created.surb.header.bytes.len == HeaderSize
      created.surb.key.len == SymKeySize
      created.surb.serializeSurb().get().len == SurbSize

    var packetBytes = useSURB(created.surb, message).serialize()
    # A reply is the same size as a request at every hop.
    check packetBytes.len == PacketSize

    var replyPayload: seq[byte]
    for i in 0 ..< PathLength:
      check packetBytes.len == packetSize(PathLength - i)
      let processed = processOutfoxPacket(
          reparse(packetBytes), privateKeys[i], publicKeys[i], tm
        )
        .expect("Outfox processing error")
      if i < PathLength - 1:
        check:
          processed.status == Intermediate
          processed.nextHop == hops[i + 1]
          processed.delay == delay[i]
        packetBytes = processed.serializedPacket
      else:
        check:
          processed.status == Reply
          processed.id == created.credential.identifier
        replyPayload = processed.delta_prime

    let rawReply = RawSurbReply(
      identifier: created.credential.identifier, encryptedPayload: replyPayload
    )

    var wrongId = rawReply.identifier
    wrongId[0] = wrongId[0] xor 0x01
    check recoverOutfoxReply(
      created.credential,
      RawSurbReply(identifier: wrongId, encryptedPayload: rawReply.encryptedPayload),
    ).isErr

    check recoverOutfoxReply(created.credential, rawReply).get() == message
    created.credential.wipe()
    check recoverOutfoxReply(created.credential, rawReply).isErr

  test "create and use surb message sizes":
    let messageSizes = @[32, 64, 128, 256, 512]
    for size in messageSizes:
      let (_, privateKeys, publicKeys, delay, hops, _) = createDummyData()
      var message = newSeq[byte](MessageSize)
      randomize()
      for i in 0 ..< size:
        message[i] = byte(rand(255))

      let created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
          "Create SURB error"
        )
      var packetBytes = useSURB(created.surb, message).serialize()
      check packetBytes.len == PacketSize

      for i in 0 ..< PathLength:
        let processed = processOutfoxPacket(
            reparse(packetBytes), privateKeys[i], publicKeys[i], tm
          )
          .expect("Outfox processing error")
        if i < PathLength - 1:
          check:
            processed.status == Intermediate
            processed.serializedPacket.len == packetSize(PathLength - i - 1)
          packetBytes = processed.serializedPacket
        else:
          check processed.status == Reply
          let msg = recoverOutfoxReply(
              created.credential,
              RawSurbReply(
                identifier: created.credential.identifier,
                encryptedPayload: processed.delta_prime,
              ),
            )
            .expect("Reply processing failed")
          check msg == message

  test "a SURB survives serialization":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()
    var created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
        "Create SURB error"
      )
    let surb = deserializeSurb(created.surb.serializeSurb().get()).expect("surb")
    var packet = useSURB(surb, message)
    for i in 0 ..< PathLength - 1:
      packet = reparse(
        processOutfoxPacket(packet, privateKeys[i], publicKeys[i], tm)
          .get().serializedPacket
      )
    let last = processOutfoxPacket(packet, privateKeys[^1], publicKeys[^1], tm).get()
    check:
      last.status == Reply
      recoverOutfoxReply(
        created.credential,
        RawSurbReply(identifier: last.id, encryptedPayload: last.delta_prime),
      )
        .get() == message

  test "surb reply rejects tampered payload":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()
    var created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
        "Create SURB error"
      )
    var packet = useSURB(created.surb, message)
    for i in 0 ..< PathLength - 1:
      let processed =
        processOutfoxPacket(packet, privateKeys[i], publicKeys[i], tm).get()
      packet = reparse(processed.serializedPacket)
      if i == 0:
        packet.Payload[10] = packet.Payload[10] xor 0x01 # modified in transit
    let last = processOutfoxPacket(packet, privateKeys[^1], publicKeys[^1], tm).get()
    check last.status == Reply
    let recovered = recoverOutfoxReply(
      created.credential,
      RawSurbReply(identifier: last.id, encryptedPayload: last.delta_prime),
    )
    check:
      recovered.isErr
      recovered.error == "reply payload integrity check failed"
      recoverOutfoxReply(
        created.credential,
        RawSurbReply(identifier: last.id, encryptedPayload: last.delta_prime[0 ..^ 2]),
      ).isErr

  test "a reply encrypted with the wrong key is rejected":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()
    var created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
        "Create SURB error"
      )
    var surb = created.surb
    surb.key[0] = surb.key[0] xor 0x01
    var packet = useSURB(surb, message)
    for i in 0 ..< PathLength - 1:
      packet = reparse(
        processOutfoxPacket(packet, privateKeys[i], publicKeys[i], tm)
          .get().serializedPacket
      )
    let last = processOutfoxPacket(packet, privateKeys[^1], publicKeys[^1], tm).get()
    check recoverOutfoxReply(
      created.credential,
      RawSurbReply(identifier: last.id, encryptedPayload: last.delta_prime),
    ).isErr

  test "create surb rejects bad arguments":
    let (_, _, publicKeys, delay, hops, _) = createDummyData()
    let noKeys: seq[MixPublicKey] = @[]
    let noDelays: seq[Delay] = @[]
    let noHops: seq[Hop] = @[]
    check:
      createSURB(noKeys, noDelays, noHops, randomI(), rng()).isErr
      createSURB(publicKeys, delay, hops, default(SURBIdentifier), rng()).isErr
      createSURB(publicKeys, delay, hops, randomI(), nil).isErr
      createSURB(publicKeys, delay[0 .. 1], hops, randomI(), rng()).isErr

  test "surb outfox process invalid mac":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()
    var created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
        "Create SURB error"
      )
    var packet = useSURB(created.surb, message)
    packet.Hdr.bytes[CiphertextSize + 5] = packet.Hdr.bytes[CiphertextSize + 5] xor 0x01
    check:
      processOutfoxPacket(packet, privateKeys[0], publicKeys[0], tm).get().status ==
        InvalidMAC
      tm.len == 0

  test "surb outfox process duplicate tag":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()
    var created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
        "Create SURB error"
      )
    let packet = useSURB(created.surb, message)
    check:
      processOutfoxPacket(packet, privateKeys[0], publicKeys[0], tm).get().status ==
        Intermediate
      processOutfoxPacket(packet, privateKeys[0], publicKeys[0], tm).get().status ==
        Duplicate

  test "a request layer cannot be passed off as a reply layer":
    # The routing type is inside the authenticated header, and a Reply layer
    # leaves the payload untouched, so the exit check cannot be skipped by
    # changing the type in transit.
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData(1)
    var packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()
    packet.Hdr.bytes[CiphertextSize] = packet.Hdr.bytes[CiphertextSize] xor 0x01
    check processOutfoxPacket(packet, privateKeys[0], publicKeys[0], tm).get().status ==
      InvalidMAC

  test "wire encoding round trip":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let packet = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).get()
    var serialized = packet.serialize()
    for i in 0 ..< PathLength:
      let wire = toWire(serialized, rng()).expect("toWire")
      when PadWire:
        check wire.len == WirePacketSize
      else:
        check wire.len == packetSize(PathLength - i)
      let decoded = OutfoxPacket.fromWire(wire).expect("fromWire")
      check decoded.serialize() == serialized
      let processed = processOutfoxPacket(decoded, privateKeys[i], publicKeys[i], tm)
        .expect("processing")
      if i < PathLength - 1:
        serialized = processed.serializedPacket
      else:
        check processed.status == Exit
    check:
      OutfoxPacket.fromWire(newSeq[byte](WirePacketSize + 1)).isErr
      OutfoxPacket.fromWire(newSeq[byte](0)).isErr
    when PadWire:
      var bad = toWire(packet.serialize(), rng()).get()
      bad[0] = byte(PathLength + 1)
      check OutfoxPacket.fromWire(bad).isErr
      bad[0] = 0
      check OutfoxPacket.fromWire(bad).isErr

suite "Outfox Key Rotation":
  let start = Moment.init(1_000_000, Second)

  var
    config: KeyRotationConfig
    ring: MixKeyRing

  template rotated(): Moment =
    ## After the first rotation: the current key, and the key it replaced.
    start + config.rotationInterval

  setup:
    config = KeyRotationConfig.init().expect("default config")
    ring = MixKeyRing.new(config, rng(), replayTableCapacity = 16)
    ring.update(start)
    ring.update(rotated())

  proc packetFor(firstHopKey: MixPublicKey): OutfoxPacket =
    ## A packet whose first hop is built for firstHopKey.
    var (message, _, publicKeys, delay, hops, dest) = createDummyData()
    publicKeys[0] = firstHopKey
    let sp = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "outfox wrap error"
      )
    OutfoxPacket.deserialize(sp.serialize()).expect("deserialize error")

  test "matchKey finds the key the packet was built for":
    let candidates = ring.candidates(rotated())
    check candidates.len == 2

    for key in candidates:
      let match =
        matchKey(packetFor(key.publicKey), candidates).expect("matchKey error")
      check:
        match.status == KeyMatched
        match.key == key

  test "matchKey stores no tag":
    let candidates = ring.candidates(rotated())
    let match =
      matchKey(packetFor(candidates[1].publicKey), candidates).expect("matchKey error")
    check:
      match.status == KeyMatched
      candidates[0].tagCount == 0
      candidates[1].tagCount == 0

  test "a packet built for no candidate stores no tag":
    let candidates = ring.candidates(rotated())
    let (_, otherKey) = keyPair()
    let packet = packetFor(otherKey)

    check:
      matchKey(packet, candidates).expect("matchKey error").status == NoKeyMatched
      candidates[0].tagCount == 0
      candidates[1].tagCount == 0

  test "the tag is stored only in the matched key's replay table":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[1].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")

    let processed = processOutfoxPacket(packet, match).expect("processing error")
    check:
      processed.status == Intermediate
      candidates[0].tagCount == 0
      candidates[1].tagCount == 1

  test "processing a match consumes it":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")

    discard processOutfoxPacket(packet, match).expect("processing error")
    check:
      match.status == NoKeyMatched
      processOutfoxPacket(packet, match).error == "Unmatched packet: NoKeyMatched"

  test "wiping a match leaves nothing to process":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")
    check match.status == KeyMatched

    match.wipe()
    check:
      match.status == NoKeyMatched
      processOutfoxPacket(packet, match).error == "Unmatched packet: NoKeyMatched"
      candidates[0].tagCount == 0

  test "processOutfoxPacket rejects an unmatched packet":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var first = matchKey(packet, candidates).expect("matchKey error")
    discard processOutfoxPacket(packet, first).expect("processing error")

    var match = matchKey(packet, candidates).expect("matchKey error")
    check:
      match.status == KeyReplayed
      processOutfoxPacket(packet, match).error == "Unmatched packet: KeyReplayed"

  test "a tampered ciphertext matches no key and stores no tag":
    var packet = packetFor(ring.currentPublicKey().get())
    packet.Hdr.bytes[0] = packet.Hdr.bytes[0] xor 0x01
    let candidates = ring.candidates(rotated())

    check:
      matchKey(packet, candidates).expect("matchKey error").status == NoKeyMatched
      candidates[0].tagCount == 0
      candidates[1].tagCount == 0

  test "matchKey rejects a header of invalid length":
    var packet = packetFor(ring.currentPublicKey().get())
    packet.Hdr.bytes.setLen(HeaderSize - 1)
    check matchKey(packet, ring.candidates(rotated())).isErr

  test "a SURB reply is matched and recovered under the issuer's ring key":
    var (message, _, publicKeys, delay, hops, _) = createDummyData(1)
    let candidates = ring.candidates(rotated())
    publicKeys[0] = candidates[1].publicKey
    var created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
        "Create SURB error"
      )
    let packet = useSURB(created.surb, message)
    var match = matchKey(packet, candidates).expect("matchKey error")
    check match.status == KeyMatched
    let processed = processOutfoxPacket(packet, match).expect("processing error")
    check:
      processed.status == Reply
      recoverOutfoxReply(
        created.credential,
        RawSurbReply(identifier: processed.id, encryptedPayload: processed.delta_prime),
      )
        .get() == message

  test "a match applied to another packet stores no tag":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")

    check:
      processOutfoxPacket(packetFor(candidates[0].publicKey), match)
        .expect("processing error").status == InvalidMAC
      candidates[0].tagCount == 0

  test "a replay is detected under the current key":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")
    discard processOutfoxPacket(packet, match).expect("processing error")

    check matchKey(packet, candidates).expect("matchKey error").status == KeyReplayed

  test "a replay is detected under an old key":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[1].publicKey)
    var
      match = matchKey(packet, candidates).expect("matchKey error")
      matchedBeforeFirst = matchKey(packet, candidates).expect("matchKey error")
    discard processOutfoxPacket(packet, match).expect("processing error")

    check:
      matchKey(packet, candidates).expect("matchKey error").status == KeyReplayed
      processOutfoxPacket(packet, matchedBeforeFirst).expect("processing error").status ==
        Duplicate

  test "a key destroyed after matchKey does not process the packet":
    let candidates = ring.candidates(rotated())
    let replaced = candidates[1]

    let packet = packetFor(replaced.publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")
    check match.key == replaced

    ring.update(rotated() + config.graceWindow)
    check:
      replaced.isDestroyed
      processOutfoxPacket(packet, match).error == "Destroyed mix key"
      matchKey(packet, candidates).expect("matchKey error").status == NoKeyMatched

  test "a full replay table discards new packets and still detects replays":
    let small = MixKeyRing.new(config, rng(), replayTableCapacity = 1)
    small.update(start)
    let key = small.candidates(start)[0]
    let
      candidates = @[key]
      first = packetFor(key.publicKey)
      second = packetFor(key.publicKey)
    var
      firstMatch = matchKey(first, candidates).expect("matchKey error")
      secondMatch = matchKey(second, candidates).expect("matchKey error")

    check:
      processOutfoxPacket(first, firstMatch).expect("processing error").status ==
        Intermediate
      processOutfoxPacket(second, secondMatch).expect("processing error").status ==
        ReplayCacheFull
      key.tagCount == 1
      matchKey(second, candidates).expect("matchKey error").status == KeyTableFull
      matchKey(first, candidates).expect("matchKey error").status == KeyReplayed

  test "a packet is processed end to end under each hop's current key":
    let (message, _, _, delay, hops, dest) = createDummyData()
    var
      rings: seq[MixKeyRing]
      publicKeys: seq[MixPublicKey]
    for _ in 0 ..< PathLength:
      let hopRing = MixKeyRing.new(config, rng(), replayTableCapacity = 16)
      hopRing.update(start)
      rings.add(hopRing)
      publicKeys.add(hopRing.currentPublicKey().get())

    let sp = wrapInOutfoxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "outfox wrap error"
      )
    var packet = OutfoxPacket.deserialize(sp.serialize()).expect("deserialize error")

    for i, hopRing in rings:
      var match = matchKey(packet, hopRing.candidates(start)).expect("matchKey error")
      check match.status == KeyMatched
      let processed = processOutfoxPacket(packet, match).expect("processing error")
      if i < rings.high:
        check processed.status == Intermediate
        packet = OutfoxPacket.deserialize(processed.serializedPacket).expect(
            "deserialize error"
          )
      else:
        check:
          processed.status == Exit
          processed.messageChunk == message
