# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import random, results
import chronos
import libp2p/crypto/crypto
import
  libp2p_mix/[key_rotation, mix_keys, serialization, sphinx, tag_manager, delay]
import libp2p_mix/pq/kem
from libp2p_mix/crypto import aes_ctr, kdf, kdfIv
import ./tools/[unittest, crypto]

# Helper function to pad/truncate message
proc addPadding(message: openArray[byte], size: int): seq[byte] =
  if message.len >= size:
    return message[0 .. size - 1] # Truncate if larger
  else:
    result = @message
    let paddingLength = size - message.len
    result.add(newSeq[byte](paddingLength)) # Pad with zeros

# Helper function to create dummy data
proc createDummyData(
    pathLen: int = PathLength
): (Message, seq[MixPrivateKey], seq[MixPublicKey], seq[Delay], seq[Hop], Hop) =
  var
    privateKeys: seq[MixPrivateKey]
    publicKeys: seq[MixPublicKey]
    delay: seq[Delay]
    hops: seq[Hop]
  for _ in 0 ..< pathLen:
    let (privateKey, publicKey) =
      generateMixKeyPair(rng()).expect("generate keypair error")
    privateKeys.add(privateKey)
    publicKeys.add(publicKey)
    delay.add(NoDelay)
    hops.add(Hop.init(newSeq[byte](AddrSize)))

  let
    message = newSeq[byte](MessageSize)
    dest = Hop.init(newSeq[byte](AddrSize))
  return (message, privateKeys, publicKeys, delay, hops, dest)

template randomI(): SURBIdentifier =
  rng().generate(SURBIdentifier)

proc toCt(alpha: seq[byte]): MixCiphertext =
  doAssert alpha.len == MixCiphertextSize
  copyMem(addr result[0], unsafeAddr alpha[0], MixCiphertextSize)

proc hopSecret(packet: SphinxPacket, key: MixPrivateKey): seq[byte] =
  ## The secret the holder of `key` decapsulates from the packet's header.
  let (header, _) = packet.get()
  let (alpha, _, _) = header.get()
  @(kemDecaps(key, alpha.toCt()).expect("decapsulation"))

proc decodeBeta(packet: SphinxPacket, key: MixPrivateKey): seq[byte] =
  ## Beta as the holder of `key` decrypts it, without the zero extension.
  let (header, _) = packet.get()
  let (_, beta, _) = header.get()
  let secret = hopSecret(packet, key)
  proc headerKey(label: string): seq[byte] =
    kdf(@(label.toOpenArrayByte(0, label.high)) & secret)

  proc headerIv(label: string): seq[byte] =
    kdfIv(@(label.toOpenArrayByte(0, label.high)) & secret)

  aes_ctr(headerKey("aes_key"), headerIv("iv"), beta)

proc exitPadding(
    packet: SphinxPacket, key: MixPrivateKey, pathLen: int = PathLength
): seq[byte] =
  let decoded = decodeBeta(packet, key)
  let start = AddrSize + DelaySize + SurbIdLen
  let fillerStart = BetaSize - (pathLen - 1) * RoutingBlockSize
  decoded[start ..< fillerStart]

proc isRejected(res: Result[ProcessedSphinxPacket, string]): bool =
  ## A header that must not be accepted is either refused outright or fails
  ## its MAC. Which of the two depends on the KEM: ML-KEM decapsulation never
  ## fails (implicit rejection), X25519 fails on a low-order point.
  res.isErr() or res.get().status == InvalidMAC

# Unit tests for sphinx.nim
suite "Sphinx Tests":
  var tm: TagManager

  setup:
    tm = TagManager.new()

  teardown:
    clearTags(tm)

  test "forward and SURB exits use a zero prefix and fresh random padding":
    let (message, privateKeys, publicKeys, delays, hops, dest) = createDummyData()
    for isReply in [false, true]:
      var previous: seq[byte]
      for sample in 0 .. 1:
        var packet =
          if isReply:
            let built = createSURB(publicKeys, delays, hops, randomI(), rng())
              .expectMove("create SURB")
            useSURB(built.surb, message)
          else:
            wrapInSphinxPacket(message, publicKeys, delays, hops, dest, rng()).get()
        for i in 0 ..< PathLength - 1:
          let step = processSphinxPacket(packet, privateKeys[i], tm).get()
          require step.status == Intermediate
          packet = SphinxPacket.deserialize(step.serializedSphinxPacket).get()

        let padding = exitPadding(packet, privateKeys[^1])
        check padding[0 ..< k] == newSeq[byte](k)
        # With -d:mixMaxHops equal to the path length there is no room left
        # for padding after the marker.
        check padding.len == (r - PathLength) * RoutingBlockSize + k
        when PathLength < r:
          let unused = padding[k .. ^1]
          check unused != newSeq[byte](unused.len)
          if sample > 0:
            check unused != previous
          previous = unused
        let terminal = processSphinxPacket(packet, privateKeys[^1], tm).get()
        check terminal.status == (if isReply: Reply else: Exit)

  test "sphinx wrap and process":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()

    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    let packetBytes = sp.serialize()

    check packetBytes.len == PacketSize

    let packet = SphinxPacket.deserialize(packetBytes).expect("Sphinx wrap error")

    let processedSP1 =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")

    check:
      processedSP1.status == Intermediate
      processedSP1.serializedSphinxPacket.len == PacketSize

    let processedPacket1 = SphinxPacket
      .deserialize(processedSP1.serializedSphinxPacket)
      .expect("Sphinx wrap error")

    let processedSP2 = processSphinxPacket(processedPacket1, privateKeys[1], tm).expect(
        "Sphinx processing error"
      )

    check:
      processedSP2.status == Intermediate
      processedSP2.serializedSphinxPacket.len == PacketSize

    let processedPacket2 = SphinxPacket
      .deserialize(processedSP2.serializedSphinxPacket)
      .expect("Sphinx wrap error")

    let processedSP3 = processSphinxPacket(processedPacket2, privateKeys[2], tm).expect(
        "Sphinx processing error"
      )

    check:
      processedSP3.status == Exit
      processedSP3.messageChunk == message

  test "sphinx exit rejects tampered payload":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()

    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()
    check packetBytes.len == PacketSize

    # Flip a byte in the payload (delta) region. The header and its MAC are
    # untouched, so the packet still routes hop-to-hop; the LIONESS wide-block
    # PRP scrambles the whole payload, so only the exit's zero-prefix integrity
    # check should catch the tampering.
    check packetBytes.len > HeaderSize + 500
    packetBytes[HeaderSize + 500] = packetBytes[HeaderSize + 500] xor 0x01

    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    let sp1 = processSphinxPacket(packet, privateKeys[0], tm).expect("hop0 error")
    check sp1.status == Intermediate

    let p1 =
      SphinxPacket.deserialize(sp1.serializedSphinxPacket).expect("deserialize error")
    let sp2 = processSphinxPacket(p1, privateKeys[1], tm).expect("hop1 error")
    check sp2.status == Intermediate

    let p2 =
      SphinxPacket.deserialize(sp2.serializedSphinxPacket).expect("deserialize error")

    # Exit must reject the tampered payload (integrity prefix no longer zero).
    check processSphinxPacket(p2, privateKeys[2], tm).isErr

  test "sphinx wrap empty public keys":
    let (message, _, _, delay, _, dest) = createDummyData()
    check wrapInSphinxPacket(message, @[], delay, @[], dest, rng()).isErr

  test "sphinx_wrap_requires_rng":
    let (message, _, publicKeys, delay, hops, dest) = createDummyData()
    check wrapInSphinxPacket(message, publicKeys, delay, hops, dest, nil).error ==
      "rng must not be nil"

  test "sphinx_process_invalid_mac":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "Sphinx wrap error"
      )
    let packetBytes = sp.serialize()

    check packetBytes.len == PacketSize

    # Corrupt the MAC for testing
    var tamperedPacketBytes = packetBytes
    tamperedPacketBytes[0] = packetBytes[0] xor 0x01

    let tamperedPacket =
      SphinxPacket.deserialize(tamperedPacketBytes).expect("Sphinx wrap error")
    let invalidMacPkt = processSphinxPacket(tamperedPacket, privateKeys[0], tm).expect(
        "Sphinx processing error"
      )

    check invalidMacPkt.status == InvalidMAC
    check tm.len == 0

  test "invalid MAC with replay precheck does not add tag":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    # Keep alpha valid but break the authenticated beta data.
    packetBytes[AlphaSize] = packetBytes[AlphaSize] xor 0x01

    let tamperedPacket =
      SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    let replay =
      checkReplay(tamperedPacket, privateKeys[0], tm).expect("checkReplay error")
    check:
      not replay.isReplay
      tm.len == 0

    let processed = processSphinxPacket(
        tamperedPacket, privateKeys[0], tm, Opt.some(replay.sharedSecret)
      )
      .expect("processing error")
    check:
      processed.status == InvalidMAC
      tm.len == 0

    let replayAgain =
      checkReplay(tamperedPacket, privateKeys[0], tm).expect("checkReplay error")
    check not replayAgain.isReplay

  test "all-zero ciphertext is rejected and stores no tag":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    for i in 0 ..< AlphaSize:
      packetBytes[i] = 0

    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    # ML-KEM decapsulates any ciphertext to some secret, so the packet is
    # refused by the MAC; the X25519 baseline refuses the zero point itself.
    let replay = checkReplay(packet, privateKeys[0], tm)
    check replay.isErr() or not replay.get().isReplay
    when Kem == KemX25519:
      check replay.isErr()
      check processSphinxPacket(packet, privateKeys[0], tm).isErr()
    check processSphinxPacket(packet, privateKeys[0], tm).isRejected()

    var zeroSecret: MixSharedSecret
    check processSphinxPacket(packet, privateKeys[0], tm, Opt.some(zeroSecret))
      .isRejected()
    check tm.len == 0

  test "zero supplied sharedSecret is rejected":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    let packet = SphinxPacket.deserialize(sp.serialize()).expect("deserialize error")
    var zeroSecret: MixSharedSecret

    # A KEM secret is a hash output with no forbidden value; a secret that is
    # not the packet's fails the MAC.
    check processSphinxPacket(packet, privateKeys[0], tm, Opt.some(zeroSecret))
      .isRejected()
    check tm.len == 0

  test "low-order X25519 ciphertext part is rejected":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    # u = 1 is canonical and non-zero, but low-order for Curve25519. The
    # X25519 part, where the KEM has one, is the last 32 bytes of the
    # ciphertext; for a pure ML-KEM scheme this just corrupts the ciphertext.
    for i in AlphaSize - 32 ..< AlphaSize:
      packetBytes[i] = 0
    packetBytes[AlphaSize - 32] = 1

    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    when Kem == KemX25519:
      check checkReplay(packet, privateKeys[0], tm).isErr()
      check processSphinxPacket(packet, privateKeys[0], tm).isErr()
    check processSphinxPacket(packet, privateKeys[0], tm).isRejected()
    check tm.len == 0

  test "tampered ciphertext is rejected even when a valid sharedSecret is supplied":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    # The real shared secret for hop 0, derived from the untampered packet.
    # checkReplay does not store a tag, so tm stays clean.
    let goodPacket = SphinxPacket.deserialize(packetBytes).expect("deserialize error")
    let (_, validSecret) =
      checkReplay(goodPacket, privateKeys[0], tm).expect("checkReplay error")

    # The MAC covers the ciphertext, so a caller that supplies the secret of
    # another header cannot get a modified ciphertext accepted.
    for position in [0, AlphaSize div 2, AlphaSize - 1]:
      var tampered = packetBytes
      tampered[position] = tampered[position] xor 0x01
      let packet = SphinxPacket.deserialize(tampered).expect("deserialize error")
      check processSphinxPacket(packet, privateKeys[0], tm, Opt.some(validSecret))
        .isRejected()
    check tm.len == 0

  test "tampered ciphertext invalidates MAC and stores no tag":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    let packetBytes = sp.serialize()

    for position in [0, 1, AlphaSize div 2, AlphaSize - 2]:
      var tampered = packetBytes
      tampered[position] = tampered[position] xor 0x04
      let packet = SphinxPacket.deserialize(tampered).expect("deserialize error")
      let replay = checkReplay(packet, privateKeys[0], tm)
      check replay.isErr() or not replay.get().isReplay
      check processSphinxPacket(packet, privateKeys[0], tm).isRejected()
    check tm.len == 0

    # The untampered packet is still accepted afterwards.
    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")
    check processSphinxPacket(packet, privateKeys[0], tm).get().status == Intermediate
    check tm.len == 1

  test "a packet processed with another node's key fails the MAC and stores no tag":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let packet = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng())
      .expect("sphinx wrap error")
    let (otherKey, _) = generateMixKeyPair(rng()).expect("generate keypair error")

    let processed = processSphinxPacket(packet, otherKey, tm).expect("processing error")
    check:
      processed.status == InvalidMAC
      tm.len == 0
    # A hop cannot open a layer that is not its own either.
    check processSphinxPacket(packet, privateKeys[1], tm).get().status == InvalidMAC
    check tm.len == 0

  test "tampered Beta invalidates MAC":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    # Tamper a byte in Beta
    packetBytes[AlphaSize] = packetBytes[AlphaSize] xor 0x01

    let tamperedPacket =
      SphinxPacket.deserialize(packetBytes).expect("deserialize error")
    let processed =
      processSphinxPacket(tamperedPacket, privateKeys[0], tm).expect("processing error")

    check processed.status == InvalidMAC

  test "tampered Gamma invalidates MAC":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    # Tamper a byte in Gamma
    let gammaOffset = AlphaSize + BetaSize
    packetBytes[gammaOffset] = packetBytes[gammaOffset] xor 0x01

    let tamperedPacket =
      SphinxPacket.deserialize(packetBytes).expect("deserialize error")
    let processed =
      processSphinxPacket(tamperedPacket, privateKeys[0], tm).expect("processing error")

    check processed.status == InvalidMAC

  test "tampered Delta passes MAC but corrupts message":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packetBytes = sp.serialize()

    # Tamper a byte in Delta
    packetBytes[HeaderSize] = packetBytes[HeaderSize] xor 0x01

    let tamperedPacket =
      SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    # MAC passes at intermediate hops - proving MAC only covers Beta, not Delta
    let processedSP1 =
      processSphinxPacket(tamperedPacket, privateKeys[0], tm).expect("processing error")
    check processedSP1.status == Intermediate

    let packet2 = SphinxPacket.deserialize(processedSP1.serializedSphinxPacket).expect(
        "deserialize error"
      )
    let processedSP2 =
      processSphinxPacket(packet2, privateKeys[1], tm).expect("processing error")
    check processedSP2.status == Intermediate

    # At exit, the delta integrity check catches the corruption (not MAC)
    let packet3 = SphinxPacket.deserialize(processedSP2.serializedSphinxPacket).expect(
        "deserialize error"
      )
    let exitResult = processSphinxPacket(packet3, privateKeys[2], tm)
    check:
      exitResult.isErr()
      exitResult.error() == "payload integrity check failed"

  test "sphinx process duplicate tag":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()

    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "Sphinx wrap error"
      )
    let packetBytes = sp.serialize()

    check packetBytes.len == PacketSize

    let packet = SphinxPacket.deserialize(packetBytes).expect("Sphinx wrap error")

    # Process the packet twice to test duplicate tag handling
    let processedSP1 =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")

    check processedSP1.status == Intermediate

    let processedSP2 =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")

    check processedSP2.status == Duplicate

  test "sphinx reports replay cache capacity separately from duplicates":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let packet = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng())
      .expect("Sphinx wrap error")
    var bounded = TagManager.new(maxTags = 1, autoStart = false)
    bounded.addTag(default(Tag))

    let processed = processSphinxPacket(packet, privateKeys[0], bounded).expect(
        "Sphinx processing error"
      )

    check processed.status == ReplayCacheFull

  test "ciphertext high-bit malleability is rejected":
    # For KEMs with an X25519 part the last ciphertext byte holds the RFC 7748
    # masked top bit: flipping it gives other ciphertext bytes but the same
    # X25519 output. The combiner hashes the ciphertext, so the secret (and
    # with it the replay tag) changes and the MAC rejects the copy; it is not a
    # second valid encoding of the same packet. For pure ML-KEM the flip is an
    # ordinary ciphertext modification.
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()

    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "Sphinx wrap error"
      )
    let packetBytes = sp.serialize()

    # seq assignment copies, so flipping malleatedBytes leaves packetBytes intact
    var malleatedBytes = packetBytes
    malleatedBytes[AlphaSize - 1] = packetBytes[AlphaSize - 1] xor 0x80
    check malleatedBytes != packetBytes

    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")
    let malleated = SphinxPacket.deserialize(malleatedBytes).expect("deserialize error")

    check hopSecret(packet, privateKeys[0]) != hopSecret(malleated, privateKeys[0])

    let first =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")
    check first.status == Intermediate

    check processSphinxPacket(malleated, privateKeys[0], tm).isRejected()
    check tm.len == 1

  test "checkReplay then process rejects ciphertext high-bit malleability":
    # Same malleability as the test above, exercised through the production path:
    # mix_protocol calls checkReplay (read-only) then processSphinxPacket.
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    let packetBytes = sp.serialize()

    # seq assignment copies, so flipping malleatedBytes leaves packetBytes intact
    var malleatedBytes = packetBytes
    malleatedBytes[AlphaSize - 1] = packetBytes[AlphaSize - 1] xor 0x80
    check malleatedBytes != packetBytes

    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")
    let malleated = SphinxPacket.deserialize(malleatedBytes).expect("deserialize error")

    # Original packet: checkReplay reports no replay, then processSphinxPacket stores
    # the H(s) tag post-MAC (mirroring the mix_protocol pre-validated path).
    let first = checkReplay(packet, privateKeys[0], tm).expect("checkReplay error")
    check not first.isReplay

    let processed = processSphinxPacket(
        packet, privateKeys[0], tm, Opt.some(first.sharedSecret)
      )
      .expect("processing error")
    check processed.status == Intermediate

    # The malleated copy has another secret: it is not flagged as a replay, and
    # processing it fails the MAC.
    let second = checkReplay(malleated, privateKeys[0], tm).expect("checkReplay error")
    check:
      not second.isReplay
      processSphinxPacket(
        malleated, privateKeys[0], tm, Opt.some(second.sharedSecret)
      ).isRejected()
      tm.len == 1

  test "sphinx wrap and process message sizes":
    let MessageSizes = @[32, 64, 128, 256, 512]
    for size in MessageSizes:
      let (_, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
      var message = newSeq[byte](size)
      randomize()
      for i in 0 ..< size:
        message[i] = byte(rand(256))
      let paddedMessage = addPadding(message, MessageSize)

      let sp = wrapInSphinxPacket(paddedMessage, publicKeys, delay, hops, dest, rng())
        .expect("Sphinx wrap error")
      let packetBytes = sp.serialize()

      check packetBytes.len == PacketSize

      let packet = SphinxPacket.deserialize(packetBytes).expect("Sphinx wrap error")

      let processedSP1 = processSphinxPacket(packet, privateKeys[0], tm).expect(
          "Sphinx processing error"
        )

      check:
        processedSP1.status == Intermediate
        processedSP1.serializedSphinxPacket.len == PacketSize

      let processedPacket1 = SphinxPacket
        .deserialize(processedSP1.serializedSphinxPacket)
        .expect("Sphinx wrap error")

      let processedSP2 = processSphinxPacket(processedPacket1, privateKeys[1], tm)
        .expect("Sphinx processing error")

      check:
        processedSP2.status == Intermediate
        processedSP2.serializedSphinxPacket.len == PacketSize

      let processedPacket2 = SphinxPacket
        .deserialize(processedSP2.serializedSphinxPacket)
        .expect("Sphinx wrap error")

      let processedSP3 = processSphinxPacket(processedPacket2, privateKeys[2], tm)
        .expect("Error in Sphinx processing")

      check:
        processedSP3.status == Exit
        processedSP3.messageChunk == paddedMessage

  test "create and use surb":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()

    var created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
        "Create SURB error"
      )
    let packetBytes = useSURB(created.surb, message).serialize()

    check packetBytes.len == PacketSize

    let packet = SphinxPacket.deserialize(packetBytes).expect("Sphinx wrap error")
    let processedSP1 =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")

    check:
      processedSP1.status == Intermediate
      processedSP1.serializedSphinxPacket.len == PacketSize

    let processedPacket1 = SphinxPacket
      .deserialize(processedSP1.serializedSphinxPacket)
      .expect("Sphinx wrap error")

    let processedSP2 = processSphinxPacket(processedPacket1, privateKeys[1], tm).expect(
        "Sphinx processing error"
      )

    check:
      processedSP2.status == Intermediate
      processedSP2.serializedSphinxPacket.len == PacketSize

    let processedPacket2 = SphinxPacket
      .deserialize(processedSP2.serializedSphinxPacket)
      .expect("Sphinx wrap error")

    let processedSP3 = processSphinxPacket(processedPacket2, privateKeys[2], tm).expect(
        "Sphinx processing error"
      )

    check processedSP3.status == Reply

    let rawReply = RawSurbReply(
      identifier: created.credential.identifier,
      encryptedPayload: processedSP3.delta_prime,
    )

    var wrongId = rawReply.identifier
    wrongId[0] = wrongId[0] xor 0x01
    check recoverSphinxReply(
      created.credential,
      RawSurbReply(identifier: wrongId, encryptedPayload: rawReply.encryptedPayload),
    ).isErr

    check recoverSphinxReply(created.credential, rawReply).get() == message
    created.credential.wipe()
    check recoverSphinxReply(created.credential, rawReply).isErr

  test "surb reply rejects tampered payload":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()

    let created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
        "Create SURB error"
      )
    var packetBytes = useSURB(created.surb, message).serialize()
    check packetBytes.len == PacketSize

    # Flip a byte in the reply payload (delta). Routing is unaffected, so the
    # packet still reaches Reply status; the integrity-prefix check in
    # recoverSphinxReply must reject it after the return-path layers are removed.
    check packetBytes.len > HeaderSize + 500
    packetBytes[HeaderSize + 500] = packetBytes[HeaderSize + 500] xor 0x01

    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    let sp1 = processSphinxPacket(packet, privateKeys[0], tm).expect("hop0 error")
    check sp1.status == Intermediate

    let p1 =
      SphinxPacket.deserialize(sp1.serializedSphinxPacket).expect("deserialize error")
    let sp2 = processSphinxPacket(p1, privateKeys[1], tm).expect("hop1 error")
    check sp2.status == Intermediate

    let p2 =
      SphinxPacket.deserialize(sp2.serializedSphinxPacket).expect("deserialize error")
    let sp3 = processSphinxPacket(p2, privateKeys[2], tm).expect("hop2 error")
    check sp3.status == Reply

    # The tampered reply must be rejected by the integrity check.
    check recoverSphinxReply(
      created.credential,
      RawSurbReply(
        identifier: created.credential.identifier, encryptedPayload: sp3.delta_prime
      ),
    ).isErr

  test "create surb empty public keys":
    let (_, _, _, delay, _, _) = createDummyData()
    check createSURB(@[], delay, @[], randomI(), rng()).isErr()

  test "create surb with zero id returns error":
    let (_, _, publicKeys, delay, hops, _) = createDummyData()
    let zeroId = default(SURBIdentifier)
    let res = createSURB(publicKeys, delay, hops, zeroId, rng())
    check:
      res.isErr()
      res.error == "id should be initialized"

  test "create surb with nil rng returns error":
    let (_, _, publicKeys, delay, hops, _) = createDummyData()
    let res = createSURB(publicKeys, delay, hops, randomI(), nil)
    check:
      res.isErr()
      res.error == "rng must not be nil"

  test "surb sphinx process invalid mac":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()

    let surb = createSURB(publicKeys, delay, hops, randomI(), rng())
      .expect("Create SURB error").surb

    let packetBytes = useSURB(surb, message).serialize()

    check packetBytes.len == PacketSize

    # Corrupt the MAC for testing
    var tamperedPacketBytes = packetBytes
    tamperedPacketBytes[0] = packetBytes[0] xor 0x01

    let tamperedPacket =
      SphinxPacket.deserialize(tamperedPacketBytes).expect("Sphinx wrap error")

    let processedSP1 = processSphinxPacket(tamperedPacket, privateKeys[0], tm).expect(
        "Sphinx processing error"
      )

    check processedSP1.status == InvalidMAC

  test "surb sphinx process duplicate tag":
    let (message, privateKeys, publicKeys, delay, hops, _) = createDummyData()

    let surb = createSURB(publicKeys, delay, hops, randomI(), rng())
      .expect("Create SURB error").surb

    let packetBytes = useSURB(surb, message).serialize()

    check packetBytes.len == PacketSize

    let packet = SphinxPacket.deserialize(packetBytes).expect("Sphinx wrap error")

    # Process the packet twice to test duplicate tag handling
    let processedSP1 =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")

    check processedSP1.status == Intermediate

    let processedSP2 =
      processSphinxPacket(packet, privateKeys[0], tm).expect("Sphinx processing error")

    check processedSP2.status == Duplicate

  test "create and use surb message sizes":
    let messageSizes = @[32, 64, 128, 256, 512]
    for size in messageSizes:
      let (_, privateKeys, publicKeys, delay, hops, _) = createDummyData()
      var message = newSeq[byte](size)
      randomize()
      for i in 0 ..< size:
        message[i] = byte(rand(256))
      let paddedMessage = addPadding(message, MessageSize)

      let created = createSURB(publicKeys, delay, hops, randomI(), rng()).expectMove(
          "Create SURB error"
        )

      let packetBytes = useSURB(created.surb, Message(paddedMessage)).serialize()

      check packetBytes.len == PacketSize

      let packet = SphinxPacket.deserialize(packetBytes).expect("Sphinx wrap error")

      let processedSP1 = processSphinxPacket(packet, privateKeys[0], tm).expect(
          "Sphinx processing error"
        )

      check:
        processedSP1.status == Intermediate
        processedSP1.serializedSphinxPacket.len == PacketSize

      let processedPacket1 = SphinxPacket
        .deserialize(processedSP1.serializedSphinxPacket)
        .expect("Sphinx wrap error")

      let processedSP2 = processSphinxPacket(processedPacket1, privateKeys[1], tm)
        .expect("Sphinx processing error")

      check:
        processedSP2.status == Intermediate
        processedSP2.serializedSphinxPacket.len == PacketSize

      let processedPacket2 = SphinxPacket
        .deserialize(processedSP2.serializedSphinxPacket)
        .expect("Sphinx wrap error")

      let processedSP3 = processSphinxPacket(processedPacket2, privateKeys[2], tm)
        .expect("Sphinx processing error")

      check processedSP3.status == Reply

      let msg = recoverSphinxReply(
          created.credential,
          RawSurbReply(
            identifier: created.credential.identifier,
            encryptedPayload: processedSP3.delta_prime,
          ),
        )
        .expect("Reply processing failed")

      check paddedMessage == msg

  test "checkReplay does not add tags before processing":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    let packet = SphinxPacket.deserialize(sp.serialize()).expect("deserialize error")

    # First check - not a replay
    let first = checkReplay(packet, privateKeys[0], tm).expect("checkReplay error")
    check:
      not first.isReplay
      tm.len == 0

    # Prechecking does not add unauthenticated replay tags.
    let second = checkReplay(packet, privateKeys[0], tm).expect("checkReplay error")
    check:
      not second.isReplay
      tm.len == 0

    # Shared secret should be the same both times
    check first.sharedSecret == second.sharedSecret

    let processed = processSphinxPacket(
        packet, privateKeys[0], tm, Opt.some(first.sharedSecret)
      )
      .expect("processing error")
    check processed.status == Intermediate

    let third = checkReplay(packet, privateKeys[0], tm).expect("checkReplay error")
    check third.isReplay

  test "processSphinxPacket with reused sharedSecret":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    let packet = SphinxPacket.deserialize(sp.serialize()).expect("deserialize error")

    # Normal path
    let normal =
      processSphinxPacket(packet, privateKeys[0], tm).expect("normal processing error")

    # Reused sharedSecret
    var tm2 = TagManager.new(autoStart = false)
    let replay = checkReplay(packet, privateKeys[0], tm2).expect("checkReplay error")
    check not replay.isReplay

    let reused = processSphinxPacket(
        packet, privateKeys[0], tm2, Opt.some(replay.sharedSecret)
      )
      .expect("reused processing error")

    check:
      normal.status == reused.status
      normal.serializedSphinxPacket == reused.serializedSphinxPacket

suite "KEM Sphinx format":
  var tm: TagManager

  setup:
    tm = TagManager.new()

  teardown:
    clearTags(tm)

  test "sizes follow from the KEM ciphertext size":
    check:
      AlphaSize == KemCiphertextSize
      RoutingBlockSize == AddrSize + DelaySize + GammaSize + KemCiphertextSize
      BetaSize == (r - 1) * RoutingBlockSize + AddrSize + DelaySize + SurbIdLen + k
      HeaderSize == KemCiphertextSize + BetaSize + GammaSize
      PacketSize == HeaderSize + k + MessageSize
      SurbSize == HeaderSize + AddrSize + SymKeySize
      MixPublicKeySize == KemPublicKeySize

  test "every path length up to r traverses with a constant header size":
    for pathLen in 1 .. r:
      var (message, privateKeys, publicKeys, delay, hops, dest) =
        createDummyData(pathLen)
      rng().generate(message)
      for i in 0 ..< pathLen:
        var address = newSeq[byte](AddrSize)
        rng().generate(address)
        hops[i] = Hop.init(address)
        delay[i] = uint16(i + 1)
      delay[^1] = NoDelay # the exit is recognised by a zero delay and SURB id

      var packet = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng())
        .expect("sphinx wrap error")
      for i in 0 ..< pathLen:
        let wire = packet.serialize()
        check wire.len == PacketSize
        let processed = processSphinxPacket(packet, privateKeys[i], tm).expect(
            "processing error"
          )
        if i < pathLen - 1:
          require processed.status == Intermediate
          check:
            processed.nextHop == hops[i + 1]
            processed.delay == delay[i]
            processed.serializedSphinxPacket.len == PacketSize
          packet = SphinxPacket.deserialize(processed.serializedSphinxPacket).expect(
              "deserialize error"
            )
        else:
          require processed.status == Exit
          check:
            processed.destination == dest
            processed.messageChunk == message
      check tm.len == pathLen
      clearTags(tm)

  test "every path length up to r carries a SURB reply":
    for pathLen in 1 .. r:
      var (message, privateKeys, publicKeys, delay, hops, _) = createDummyData(pathLen)
      rng().generate(message)
      let id = randomI()
      let built =
        createSURB(publicKeys, delay, hops, id, rng()).expectMove("create SURB")
      check built.surb.serializeSurb().get().len == SurbSize

      var packet = useSURB(built.surb, message)
      for i in 0 ..< pathLen:
        check packet.serialize().len == PacketSize
        let processed = processSphinxPacket(packet, privateKeys[i], tm).expect(
            "processing error"
          )
        if i < pathLen - 1:
          require processed.status == Intermediate
          packet = SphinxPacket.deserialize(processed.serializedSphinxPacket).expect(
              "deserialize error"
            )
        else:
          require processed.status == Reply
          check processed.id == id
          let recovered = recoverSphinxReply(
            built.credential,
            RawSurbReply(identifier: id, encryptedPayload: processed.delta_prime),
          )
          check recovered.get() == message
      clearTags(tm)

  test "the last hop sees a zero marker and random padding whatever the path length":
    for pathLen in 1 .. r:
      let (message, privateKeys, publicKeys, delay, hops, dest) =
        createDummyData(pathLen)
      var packet = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng())
        .expect("sphinx wrap error")
      for i in 0 ..< pathLen - 1:
        let step = processSphinxPacket(packet, privateKeys[i], tm).get()
        require step.status == Intermediate
        packet = SphinxPacket.deserialize(step.serializedSphinxPacket).get()
      let padding = exitPadding(packet, privateKeys[^1], pathLen)
      check:
        padding.len == (r - pathLen) * RoutingBlockSize + k
        padding[0 ..< k] == newSeq[byte](k)
      if pathLen < r:
        check padding[k .. ^1] != newSeq[byte](padding.len - k)
      clearTags(tm)

  test "each hop finds the next hop's ciphertext in its routing block":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    var packet = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng())
      .expect("sphinx wrap error")
    var seen: seq[seq[byte]]
    for i in 0 ..< PathLength - 1:
      let decoded = decodeBeta(packet, privateKeys[i])
      let offset = AddrSize + DelaySize + GammaSize
      let nextCiphertext = decoded[offset ..< offset + AlphaSize]
      let step = processSphinxPacket(packet, privateKeys[i], tm).get()
      require step.status == Intermediate
      packet = SphinxPacket.deserialize(step.serializedSphinxPacket).get()
      # The next header starts with exactly that ciphertext, and it is
      # unrelated to the ciphertexts of the hops before it.
      check packet.get()[0].get()[0] == nextCiphertext
      check nextCiphertext notin seen
      seen.add(nextCiphertext)

  test "two packets over the same path share no header bytes by construction":
    let (message, _, publicKeys, delay, hops, dest) = createDummyData()
    let
      first = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).get()
      second = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).get()
    check:
      first.get()[0].get()[0] != second.get()[0].get()[0]
      first.get()[0].get()[1] != second.get()[0].get()[1]
      first.get()[0].get()[2] != second.get()[0].get()[2]

  test "paths longer than r and mismatched inputs are refused":
    let (message, _, publicKeys, delay, hops, dest) = createDummyData(r + 1)
    check:
      wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).isErr()
      createSURB(publicKeys, delay, hops, randomI(), rng()).isErr()
      wrapInSphinxPacket(
        message, publicKeys[0 ..< 3], delay[0 ..< 2], hops[0 ..< 3], dest, rng()
      )
      .isErr()
      wrapInSphinxPacket(
        message, publicKeys[0 ..< 3], delay[0 ..< 3], hops[0 ..< 2], dest, rng()
      )
      .isErr()
      createSURB(publicKeys[0 ..< 3], delay[0 ..< 2], hops[0 ..< 3], randomI(), rng())
      .isErr()
      wrapInSphinxPacket(
        message[0 ..< MessageSize - 1],
        publicKeys[0 ..< 3],
        delay[0 ..< 3],
        hops[0 ..< 3],
        dest,
        rng(),
      )
      .isErr()

  test "an invalid mix public key is an error, not a crash":
    var (message, _, publicKeys, delay, hops, dest) = createDummyData()
    # ML-KEM rejects a public key whose coefficients are not reduced (FIPS 203
    # input check); the X25519 baseline rejects a low-order point.
    for i in 0 ..< MixPublicKeySize:
      publicKeys[1][i] = (if KemIsPostQuantum: 0xff'u8 else: 0x00'u8)
    let wrapped = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng())
    check wrapped.isErr()
    let surb = createSURB(publicKeys, delay, hops, randomI(), rng())
    check surb.isErr()

  test "a header of the wrong size is refused":
    let (message, privateKeys, publicKeys, delay, hops, dest) = createDummyData()
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).get()
    let (header, payload) = sp.get()
    let (alpha, beta, gamma) = header.get()

    let shortAlpha =
      SphinxPacket.init(Header.init(alpha[0 ..< alpha.len - 1], beta, gamma), payload)
    check:
      processSphinxPacket(shortAlpha, privateKeys[0], tm).isErr()
      checkReplay(shortAlpha, privateKeys[0], tm).isErr()

    let longAlpha = SphinxPacket.init(Header.init(alpha & @[0'u8], beta, gamma), payload)
    check processSphinxPacket(longAlpha, privateKeys[0], tm).isErr()

    let shortBeta =
      SphinxPacket.init(Header.init(alpha, beta[0 ..< beta.len - 1], gamma), payload)
    check processSphinxPacket(shortBeta, privateKeys[0], tm).isRejected()

    check:
      SphinxPacket.deserialize(sp.serialize() & @[0'u8]).isErr()
      SphinxPacket.deserialize(sp.serialize()[0 ..< PacketSize - 1]).isErr()
      tm.len == 0

suite "Sphinx Key Rotation":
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

  proc packetFor(firstHopKey: MixPublicKey): SphinxPacket =
    ## A packet whose first hop is built for firstHopKey.
    var (message, _, publicKeys, delay, hops, dest) = createDummyData()
    publicKeys[0] = firstHopKey
    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    SphinxPacket.deserialize(sp.serialize()).expect("deserialize error")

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
    let (_, otherKey) = generateMixKeyPair(rng()).expect("generate keypair error")
    let packet = packetFor(otherKey)

    check:
      matchKey(packet, candidates).expect("matchKey error").status == NoKeyMatched
      candidates[0].tagCount == 0
      candidates[1].tagCount == 0

  test "the tag is stored only in the matched key's replay table":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[1].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")

    let processed = processSphinxPacket(packet, match).expect("processing error")
    check:
      processed.status == Intermediate
      candidates[0].tagCount == 0
      candidates[1].tagCount == 1

  test "processing a match consumes it":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")

    discard processSphinxPacket(packet, match).expect("processing error")
    check:
      match.status == NoKeyMatched
      processSphinxPacket(packet, match).error == "Unmatched packet: NoKeyMatched"

  test "wiping a match leaves nothing to process":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")
    check match.status == KeyMatched

    match.wipe()
    check:
      match.status == NoKeyMatched
      processSphinxPacket(packet, match).error == "Unmatched packet: NoKeyMatched"
      candidates[0].tagCount == 0

  test "processSphinxPacket rejects an unmatched packet":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var first = matchKey(packet, candidates).expect("matchKey error")
    discard processSphinxPacket(packet, first).expect("processing error")

    var match = matchKey(packet, candidates).expect("matchKey error")
    check:
      match.status == KeyReplayed
      processSphinxPacket(packet, match).error == "Unmatched packet: KeyReplayed"

  test "matchKey matches no key for an all-zero ciphertext":
    var packetBytes = packetFor(ring.currentPublicKey().get()).serialize()
    for i in 0 ..< AlphaSize:
      packetBytes[i] = 0
    let packet = SphinxPacket.deserialize(packetBytes).expect("deserialize error")

    let candidates = ring.candidates(rotated())
    let match = matchKey(packet, candidates)
    # The X25519 baseline refuses the low-order point; ML-KEM decapsulates it
    # to a secret that fails the MAC under every key.
    when Kem == KemX25519:
      check match.isErr
    check:
      match.isErr or match.get().status == NoKeyMatched
      candidates[0].tagCount == 0
      candidates[1].tagCount == 0

  test "a tampered ciphertext matches no key and is not taken for a replay":
    let candidates = ring.candidates(rotated())
    for target in 0 .. 1:
      let packet = packetFor(candidates[target].publicKey)
      # Store the packet's tag under the key it was built for.
      var match = matchKey(packet, candidates).expect("matchKey error")
      check processSphinxPacket(packet, match).expect("processing error").status ==
        Intermediate

      # Implicit rejection gives each candidate another pseudorandom secret for
      # the modified ciphertext: no MAC verifies, no stored tag matches, and
      # nothing is written to either replay table.
      var tamperedBytes = packet.serialize()
      tamperedBytes[3] = tamperedBytes[3] xor 0x10
      let tampered = SphinxPacket.deserialize(tamperedBytes).expect("deserialize error")
      check:
        matchKey(tampered, candidates).expect("matchKey error").status == NoKeyMatched
        candidates[target].tagCount == 1
        candidates[1 - target].tagCount == (if target == 0: 0 else: 1)
        matchKey(packet, candidates).expect("matchKey error").status == KeyReplayed
      # A fresh packet for the same key is unaffected.
      check matchKey(packetFor(candidates[target].publicKey), candidates)
        .expect("matchKey error").status == KeyMatched

  test "trying a wrong key first does not block the right key":
    # The current key is tried first on a packet built for the old key. Its
    # decapsulation succeeds with an unrelated secret, which must neither
    # match nor leave a tag behind that would later hide a real packet.
    let candidates = ring.candidates(rotated())
    for _ in 0 ..< 3:
      let packet = packetFor(candidates[1].publicKey)
      var match = matchKey(packet, candidates).expect("matchKey error")
      check:
        match.status == KeyMatched
        match.key == candidates[1]
      check processSphinxPacket(packet, match).expect("processing error").status ==
        Intermediate
    check:
      candidates[0].tagCount == 0
      candidates[1].tagCount == 3

  test "a match applied to another packet stores no tag":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")

    check:
      processSphinxPacket(packetFor(candidates[0].publicKey), match)
        .expect("processing error").status == InvalidMAC
      candidates[0].tagCount == 0

  test "a replay is detected under the current key":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[0].publicKey)
    var match = matchKey(packet, candidates).expect("matchKey error")
    discard processSphinxPacket(packet, match).expect("processing error")

    check matchKey(packet, candidates).expect("matchKey error").status == KeyReplayed

  test "a replay is detected under an old key":
    let candidates = ring.candidates(rotated())
    let packet = packetFor(candidates[1].publicKey)
    var
      match = matchKey(packet, candidates).expect("matchKey error")
      matchedBeforeFirst = matchKey(packet, candidates).expect("matchKey error")
    discard processSphinxPacket(packet, match).expect("processing error")

    check:
      matchKey(packet, candidates).expect("matchKey error").status == KeyReplayed
      processSphinxPacket(packet, matchedBeforeFirst).expect("processing error").status ==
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
      processSphinxPacket(packet, match).error == "Destroyed mix key"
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
      processSphinxPacket(first, firstMatch).expect("processing error").status ==
        Intermediate
      processSphinxPacket(second, secondMatch).expect("processing error").status ==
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

    let sp = wrapInSphinxPacket(message, publicKeys, delay, hops, dest, rng()).expect(
        "sphinx wrap error"
      )
    var packet = SphinxPacket.deserialize(sp.serialize()).expect("deserialize error")

    for i, hopRing in rings:
      var match = matchKey(packet, hopRing.candidates(start)).expect("matchKey error")
      check match.status == KeyMatched
      let processed = processSphinxPacket(packet, match).expect("processing error")
      if i < rings.high:
        check processed.status == Intermediate
        packet = SphinxPacket.deserialize(processed.serializedSphinxPacket).expect(
            "deserialize error"
          )
      else:
        check:
          processed.status == Exit
          processed.messageChunk == message
