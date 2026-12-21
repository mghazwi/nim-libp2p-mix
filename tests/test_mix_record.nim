# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, results, sequtils
import libp2p/[crypto/crypto, crypto/secp, multiaddress, peerid, peerstore, switch]
import libp2p_mix
import libp2p_mix/[key_rotation, mix_keys, mix_node, mix_protocol, mix_record, pool]
import ./tools/[unittest, crypto]
import ./utils

const
  T0 = 1_800_000_000'u64 # an arbitrary "now", Unix seconds
  Lifetime = 3600'u64

template maddr(ma: string): MultiAddress =
  MultiAddress.init(ma).tryGet()

proc newSigner(): MixRecordSigner =
  MixRecordSigner.generate(SkPrivateKey.random(rng()), rng()).expect("signer")

proc newMixKey(): MixPublicKey =
  generateMixKeyPair(rng()).expect("mix key").publicKey

proc newRecord(
    signer: MixRecordSigner, now = T0, lifetime = Lifetime
): SignedMixRecord =
  signer.signRecord(newMixKey(), [maddr("/ip4/10.0.0.1/tcp/4242")], lifetime, now).expect(
    "sign record"
  )

proc resign(signer: MixRecordSigner, record: MixRecord): SignedMixRecord =
  ## Sign an arbitrary record body with the signer's keys.
  var key = signer.privateKey
  defer:
    key.clear()
  record.sign(key, rng()).expect("sign")

suite "Signed mix record (" & HybridSigName & ", mix key " & MixKeySchemeName & ")":
  test "sign then verify":
    let signer = newSigner()
    let signed = signer.newRecord()
    check:
      signed.verify(T0).isOk
      signed.record.peerId == signer.peerId
      signed.record.notBefore == T0
      signed.record.notAfter == T0 + Lifetime
      signed.record.sigKey == signer.publicKey

  test "encoding round trips and has the documented size":
    let signer = newSigner()
    let signed = signer.newRecord()
    let encoded = signed.encode().expect("encode")
    let decoded = SignedMixRecord.decode(encoded).expect("decode")
    check:
      decoded.verify(T0).isOk
      decoded.record.peerId == signed.record.peerId
      decoded.record.seqNo == signed.record.seqNo
      decoded.record.notBefore == signed.record.notBefore
      decoded.record.notAfter == signed.record.notAfter
      decoded.record.mixPubKey == signed.record.mixPubKey
      decoded.record.addrs == signed.record.addrs
      decoded.record.sigKey == signed.record.sigKey
      decoded.signature == signed.signature
      decoded.encode().expect("encode") == encoded
      encoded.len == encodedSize([signed.record.addrs[0].bytes().len])
      # version, PeerId, three u64, scheme name, mix key, one 8-byte address,
      # signature scheme name, hybrid public key, hybrid signature
      encoded.len ==
        1 + 40 + 24 + (1 + MixKeySchemeName.len) + (2 + MixPublicKeySize) + 1 + (1 + 8) +
        (1 + HybridSigName.len) + HybridPublicKeySize + HybridSignatureSize

  test "several addresses round trip in order":
    let signer = newSigner()
    let addrs = @[
      maddr("/ip4/10.0.0.1/tcp/4242"),
      maddr("/ip4/10.0.0.1/udp/4243/quic-v1"),
      maddr("/ip6/::1/tcp/4244"),
    ]
    let signed = signer.signRecord(newMixKey(), addrs, Lifetime, T0).expect("sign")
    let decoded =
      SignedMixRecord.decode(signed.encode().expect("encode")).expect("decode")
    check:
      decoded.record.addrs == addrs
      decoded.verify(T0).isOk
      decoded.toMixPubInfo().multiAddr == addrs[0]

  test "a bad classical signature is rejected":
    let signer = newSigner()
    var signed = signer.newRecord()
    signed.signature[5] = signed.signature[5] xor 0x01
    check signed.verify(T0) == Result[void, MixRecordError].err(
      RecordBadClassicalSignature
    )

  test "a bad post-quantum signature is rejected":
    let signer = newSigner()
    var signed = signer.newRecord()
    signed.signature[64 + 100] = signed.signature[64 + 100] xor 0x01
    check signed.verify(T0) == Result[void, MixRecordError].err(RecordBadPqSignature)

  test "changing any signed field invalidates the record":
    let signer = newSigner()
    let signed = signer.newRecord()
    block:
      var bad = signed
      bad.record.seqNo += 1
      check bad.verify(T0).isErr
    block:
      var bad = signed
      bad.record.notAfter += 1
      check bad.verify(T0).isErr
    block:
      var bad = signed
      bad.record.notBefore -= 1
      check bad.verify(T0).isErr
    block:
      var bad = signed
      bad.record.mixPubKey = newMixKey()
      check bad.verify(T0).isErr
    block:
      var bad = signed
      bad.record.addrs = @[maddr("/ip4/10.0.0.2/tcp/4242")]
      check bad.verify(T0).isErr
    block:
      var bad = signed
      bad.record.addrs.add(maddr("/ip4/10.0.0.2/tcp/4242"))
      check bad.verify(T0).isErr

  test "flipping any single byte of the encoding is caught":
    let signer = newSigner()
    let encoded = signer.newRecord().encode().expect("encode")
    # Every byte of the fields before the keys, then a sample of the rest.
    var positions = toSeq(0 ..< 120)
    var pos = 120
    while pos < encoded.len:
      positions.add(pos)
      pos += 97
    positions.add(encoded.len - 1)
    for pos in positions:
      var bad = encoded
      bad[pos] = bad[pos] xor 0x01
      let decoded = SignedMixRecord.decode(bad)
      checkpoint("byte " & $pos)
      check decoded.isErr or decoded.get().verify(T0).isErr

  test "swapped keys are rejected":
    let a = newSigner()
    let b = newSigner()
    let signedA = a.newRecord()
    let signedB = b.newRecord()

    # A's record with B's ML-DSA key: the classical signature covered A's key.
    block:
      var bad = signedA
      bad.record.sigKey.pq = b.publicKey.pq
      check bad.verify(T0) == Result[void, MixRecordError].err(
        RecordBadClassicalSignature
      )
    # ... and also with the ML-DSA half of a signature B made.
    block:
      var bad = signedA
      bad.record.sigKey.pq = b.publicKey.pq
      for i in 64 ..< HybridSignatureSize:
        bad.signature[i] = signedB.signature[i]
      check bad.verify(T0).isErr
    # A's record with B's secp256k1 key no longer matches A's PeerId.
    block:
      var bad = signedA
      bad.record.sigKey.classical = b.publicKey.classical
      check bad.verify(T0) == Result[void, MixRecordError].err(RecordPeerIdMismatch)
    # B signs, with its own two keys, a record that only swaps in A's PeerId.
    block:
      var bad = signedB
      bad.record.peerId = a.peerId
      check bad.verify(T0) == Result[void, MixRecordError].err(RecordPeerIdMismatch)

  test "a record for another node's PeerId cannot be signed or verified":
    let a = newSigner()
    let b = newSigner()
    var record = a.newRecord().record
    record.peerId = b.peerId
    var key = a.privateKey
    defer:
      key.clear()
    check record.sign(key, rng()).isErr

    # An attacker with its own ML-DSA key and B's PeerId, but A's secp256k1 key.
    var forged = a.newRecord()
    forged.record.peerId = b.peerId
    check forged.verify(T0) == Result[void, MixRecordError].err(RecordPeerIdMismatch)

  test "validity window":
    let signer = newSigner()
    let signed = signer.newRecord()
    check:
      signed.verify(T0).isOk
      signed.verify(T0 + Lifetime).isOk
      signed.verify(T0 + Lifetime + 1) == Result[void, MixRecordError].err(
        RecordExpired
      )
      # Up to the clock skew before not-before is accepted, no more.
      signed.verify(T0 - DefaultRecordClockSkew).isOk
      signed.verify(T0 - DefaultRecordClockSkew - 1) ==
        Result[void, MixRecordError].err(RecordNotYetValid)
      signed.verify(T0 - 1, clockSkew = 0) == Result[void, MixRecordError].err(
        RecordNotYetValid
      )
      signed.verify(0) == Result[void, MixRecordError].err(RecordNotYetValid)
      signed.verify(high(uint64)) == Result[void, MixRecordError].err(RecordExpired)

  test "a window that ends before it starts is refused":
    let signer = newSigner()
    var record = signer.newRecord().record
    record.notAfter = record.notBefore - 1
    var key = signer.privateKey
    defer:
      key.clear()
    check record.sign(key, rng()).isErr
    var signed = signer.newRecord()
    signed.record.notAfter = signed.record.notBefore - 1
    check signed.verify(T0) == Result[void, MixRecordError].err(RecordInvalidWindow)

  test "truncated encodings are rejected":
    let signer = newSigner()
    let encoded = signer.newRecord().encode().expect("encode")
    for len in 0 ..< encoded.len:
      if SignedMixRecord.decode(encoded.toOpenArray(0, len - 1)).isOk:
        checkpoint("prefix of " & $len & " bytes was accepted")
        fail()
        break

  test "extended encodings are rejected":
    let signer = newSigner()
    let encoded = signer.newRecord().encode().expect("encode")
    check:
      SignedMixRecord.decode(encoded & @[0'u8]).isErr
      SignedMixRecord.decode(encoded & encoded).isErr

  test "unknown versions are rejected":
    let signer = newSigner()
    let encoded = signer.newRecord().encode().expect("encode")
    for version in [0'u8, 2, 255]:
      var bad = encoded
      bad[0] = version
      check SignedMixRecord.decode(bad).isErr

  test "wrong scheme names and key lengths are rejected":
    let signer = newSigner()
    let encoded = signer.newRecord().encode().expect("encode")
    let schemeOffset = 1 + 40 + 24 # length byte of the mix key scheme name
    let keyLenOffset = schemeOffset + 1 + MixKeySchemeName.len
    check:
      encoded[schemeOffset] == byte(MixKeySchemeName.len)
      encoded[keyLenOffset] == byte(MixPublicKeySize shr 8)
      encoded[keyLenOffset + 1] == byte(MixPublicKeySize and 0xff)
    block: # another mix key scheme name of the same length
      var bad = encoded
      bad[schemeOffset + 1] = bad[schemeOffset + 1] xor 0x20
      check SignedMixRecord.decode(bad).isErr
    block: # a shorter mix key, with the encoding otherwise consistent
      var bad = encoded
      bad[keyLenOffset + 1] = byte((MixPublicKeySize - 1) and 0xff)
      bad[keyLenOffset] = byte((MixPublicKeySize - 1) shr 8)
      bad.delete(keyLenOffset + 2)
      check SignedMixRecord.decode(bad).isErr
    block: # a longer mix key
      var bad = encoded
      bad[keyLenOffset + 1] = byte((MixPublicKeySize + 1) and 0xff)
      bad[keyLenOffset] = byte((MixPublicKeySize + 1) shr 8)
      bad.insert(0'u8, keyLenOffset + 2)
      check SignedMixRecord.decode(bad).isErr
    let sigNameOffset = keyLenOffset + 2 + MixPublicKeySize + 1 + 1 + 8
    check encoded[sigNameOffset] == byte(HybridSigName.len)
    block: # another signature scheme name
      var bad = encoded
      bad[sigNameOffset + HybridSigName.len] = byte('4')
      check SignedMixRecord.decode(bad).isErr
    block: # an uncompressed-form marker on the secp256k1 key
      var bad = encoded
      bad[sigNameOffset + 1 + HybridSigName.len] = 0x04
      check SignedMixRecord.decode(bad).isErr

  test "bad address lists are rejected":
    let signer = newSigner()
    check:
      signer.signRecord(newMixKey(), [], Lifetime, T0).isErr
      signer
      .signRecord(
        newMixKey(), newSeqWith(MaxRecordAddrs + 1, maddr("/ip4/1.2.3.4/tcp/1")), Lifetime,
        T0,
      ).isErr
    let encoded = signer.newRecord().encode().expect("encode")
    let countOffset = 1 + 40 + 24 + 1 + MixKeySchemeName.len + 2 + MixPublicKeySize
    check encoded[countOffset] == 1
    block: # zero addresses
      var bad = encoded
      bad[countOffset] = 0
      check SignedMixRecord.decode(bad).isErr
    block: # bytes that are not a multiaddr
      var bad = encoded
      bad[countOffset + 2] = 0xff
      check SignedMixRecord.decode(bad).isErr

  test "sequence numbers increase and follow the clock":
    let signer = newSigner()
    let a = signer.newRecord(now = T0)
    let b = signer.newRecord(now = T0)
    let c = signer.newRecord(now = T0 - 100) # the clock stepped back
    let d = signer.newRecord(now = T0 + 5)
    check:
      a.record.seqNo == T0 * 1000
      b.record.seqNo == a.record.seqNo + 1
      c.record.seqNo == b.record.seqNo + 1
      d.record.seqNo == (T0 + 5) * 1000
      signer.lastSeqNo == d.record.seqNo
    # A restarted node (a new signer object with the same keys) signs above
    # what it signed before, as long as its clock moved on.
    var key = signer.privateKey
    let restarted = MixRecordSigner.new(key, rng()).expect("signer")
    key.clear()
    check restarted.newRecord(now = T0 + 6).record.seqNo > d.record.seqNo

  test "a signer continues from a stored sequence number":
    let signer = newSigner()
    var key = signer.privateKey
    defer:
      key.clear()
    # The previous run signed with a clock far ahead; this run's clock is right.
    let resumed =
      MixRecordSigner.new(key, rng(), lastSeqNo = (T0 + 1_000_000) * 1000).expect("signer")
    check resumed.newRecord(now = T0).record.seqNo == (T0 + 1_000_000) * 1000 + 1
    let exhausted =
      MixRecordSigner.new(key, rng(), lastSeqNo = high(uint64)).expect("signer")
    check exhausted.signRecord(newMixKey(), [maddr("/ip4/10.0.0.1/tcp/1")], 1, T0).isErr

  test "a zero lifetime is refused":
    let signer = newSigner()
    check signer.signRecord(newMixKey(), [maddr("/ip4/10.0.0.1/tcp/1")], 0, T0).isErr

suite "MixNodePool - signed records":
  var
    peerStore {.threadvar.}: PeerStore
    pool {.threadvar.}: MixNodePool
    signer {.threadvar.}: MixRecordSigner

  setup:
    peerStore = PeerStore.new()
    pool = MixNodePool.new(peerStore)
    signer = newSigner()

  test "a valid record is added":
    let signed = signer.newRecord()
    check:
      pool.addSigned(signed, T0).isOk
      pool.len == 1
      pool.get(signer.peerId).expect("in pool") == signed.toMixPubInfo()
      peerStore[MixPubKeyBook][signer.peerId] == signed.record.mixPubKey
      peerStore[AddressBook][signer.peerId] == signed.record.addrs
      peerStore[KeyBook][signer.peerId].skkey == signer.publicKey.classical
      pool.sigKeyPin(signer.peerId) == Opt.some(pinOf(signer.publicKey.pq))

  test "an encoded record is parsed and added, a malformed one is not":
    let encoded = signer.newRecord().encode().expect("encode")
    check:
      pool.addSigned(encoded.toOpenArray(0, encoded.len - 2), T0) ==
        Result[void, MixRecordError].err(RecordMalformed)
      pool.addSigned(encoded & @[0'u8], T0) == Result[void, MixRecordError].err(
        RecordMalformed
      )
      pool.len == 0
      pool.addSigned(encoded, T0).isOk
      pool.len == 1

  test "records with bad signatures are not added and pin nothing":
    var badClassical = signer.newRecord()
    badClassical.signature[0] = badClassical.signature[0] xor 0x01
    var badPq = signer.newRecord()
    badPq.signature[HybridSignatureSize - 1] =
      badPq.signature[HybridSignatureSize - 1] xor 0x01
    check:
      pool.addSigned(badClassical, T0) == Result[void, MixRecordError].err(
        RecordBadClassicalSignature
      )
      pool.addSigned(badPq, T0) == Result[void, MixRecordError].err(RecordBadPqSignature)
      pool.len == 0
      pool.sigKeyPin(signer.peerId).isNone
      peerStore[MixPubKeyBook][signer.peerId] == default(MixPublicKey)

  test "expired and not yet valid records are not added":
    let signed = signer.newRecord()
    check:
      pool.addSigned(signed, T0 + Lifetime + 1) == Result[void, MixRecordError].err(
        RecordExpired
      )
      pool.addSigned(signed, T0 - DefaultRecordClockSkew - 1) ==
        Result[void, MixRecordError].err(RecordNotYetValid)
      pool.len == 0
      pool.sigKeyPin(signer.peerId).isNone

  test "a newer record replaces an older one, and rollback is rejected":
    let older = signer.newRecord(now = T0)
    let newer = signer.newRecord(now = T0 + 10)
    check:
      pool.addSigned(older, T0 + 10).isOk
      pool.addSigned(newer, T0 + 10).isOk
      pool.get(signer.peerId).expect("in pool").mixPubKey == newer.record.mixPubKey
      # The older record is still inside its own validity window.
      older.verify(T0 + 10).isOk
      pool.addSigned(older, T0 + 10) == Result[void, MixRecordError].err(RecordRollback)
      pool.get(signer.peerId).expect("in pool").mixPubKey == newer.record.mixPubKey

  test "the same record again is accepted, a different one with its number is not":
    let signed = signer.newRecord()
    var other = signed.record
    other.mixPubKey = newMixKey()
    let conflicting = signer.resign(other)
    check:
      conflicting.record.seqNo == signed.record.seqNo
      conflicting.verify(T0).isOk
      pool.addSigned(signed, T0).isOk
      pool.addSigned(signed, T0).isOk
      pool.addSigned(conflicting, T0) == Result[void, MixRecordError].err(
        RecordSeqConflict
      )
      pool.get(signer.peerId).expect("in pool").mixPubKey == signed.record.mixPubKey
    # Signatures are randomised, so re-signing the same content also conflicts.
    check pool.addSigned(signer.resign(signed.record), T0) ==
      Result[void, MixRecordError].err(RecordSeqConflict)

  test "a different ML-DSA key for a pinned peer is rejected":
    # The same libp2p identity with another ML-DSA key: what an attacker who
    # can forge secp256k1 signatures would present.
    var libp2pKey = signer.privateKey.classical
    let impostor = MixRecordSigner.generate(libp2pKey, rng()).expect("signer")
    check:
      impostor.peerId == signer.peerId
      impostor.publicKey.pq != signer.publicKey.pq

    let honest = signer.newRecord(now = T0)
    let forged = impostor.newRecord(now = T0 + 10)
    check:
      forged.verify(T0 + 10).isOk # a valid record by itself
      pool.addSigned(honest, T0).isOk
      pool.addSigned(forged, T0 + 10) == Result[void, MixRecordError].err(
        RecordSigKeyMismatch
      )
      pool.get(signer.peerId).expect("in pool").mixPubKey == honest.record.mixPubKey
      pool.sigKeyPin(signer.peerId) == Opt.some(pinOf(signer.publicKey.pq))

    # The application can accept a key change explicitly.
    check:
      pool.addSigned(forged, T0 + 10, allowSigKeyChange = true).isOk
      pool.sigKeyPin(signer.peerId) == Opt.some(pinOf(impostor.publicKey.pq))
      pool.get(signer.peerId).expect("in pool").mixPubKey == forged.record.mixPubKey
      # From then on the previous key is the one that mismatches.
      pool.addSigned(signer.newRecord(now = T0 + 20), T0 + 20) ==
        Result[void, MixRecordError].err(RecordSigKeyMismatch)

  test "allowing a key change does not allow a rollback":
    var libp2pKey = signer.privateKey.classical
    let rekeyed = MixRecordSigner.generate(libp2pKey, rng()).expect("signer")
    let old = rekeyed.newRecord(now = T0)
    check:
      pool.addSigned(signer.newRecord(now = T0 + 10), T0 + 10).isOk
      pool.addSigned(old, T0 + 10, allowSigKeyChange = true) ==
        Result[void, MixRecordError].err(RecordRollback)
      pool.sigKeyPin(signer.peerId) == Opt.some(pinOf(signer.publicKey.pq))

  test "a key pinned in advance protects the first contact":
    var libp2pKey = signer.privateKey.classical
    let impostor = MixRecordSigner.generate(libp2pKey, rng()).expect("signer")
    pool.pinSigKey(signer.peerId, signer.publicKey.pq)
    check:
      pool.addSigned(impostor.newRecord(), T0) == Result[void, MixRecordError].err(
        RecordSigKeyMismatch
      )
      pool.len == 0
      pool.addSigned(signer.newRecord(), T0).isOk
      pool.len == 1

  test "unpinning makes the next record a first contact":
    var libp2pKey = signer.privateKey.classical
    let rekeyed = MixRecordSigner.generate(libp2pKey, rng()).expect("signer")
    check pool.addSigned(signer.newRecord(now = T0 + 10), T0 + 10).isOk
    pool.unpinSigKey(signer.peerId)
    check:
      pool.sigKeyPin(signer.peerId).isNone
      pool.addSigned(rekeyed.newRecord(now = T0), T0 + 10).isOk
      pool.sigKeyPin(signer.peerId) == Opt.some(pinOf(rekeyed.publicKey.pq))

  test "removing a node keeps its pin and its sequence number":
    var libp2pKey = signer.privateKey.classical
    let impostor = MixRecordSigner.generate(libp2pKey, rng()).expect("signer")
    let older = signer.newRecord(now = T0)
    let newer = signer.newRecord(now = T0 + 10)
    check:
      pool.addSigned(newer, T0 + 10).isOk
      pool.remove(signer.peerId)
      pool.len == 0
      pool.addSigned(older, T0 + 10) == Result[void, MixRecordError].err(RecordRollback)
      pool.addSigned(impostor.newRecord(now = T0 + 20), T0 + 20) ==
        Result[void, MixRecordError].err(RecordSigKeyMismatch)
      pool.len == 0
      # The record it had can come back.
      pool.addSigned(newer, T0 + 10).isOk
      pool.len == 1

  test "a record without an address the mix can use is rejected":
    let signed = signer.signRecord(newMixKey(), [maddr("/ip6/::1/tcp/4242")], Lifetime, T0).expect(
        "sign"
      )
    check:
      signed.verify(T0).isOk
      pool.addSigned(signed, T0) == Result[void, MixRecordError].err(RecordNoHopAddress)
      pool.len == 0
      pool.sigKeyPin(signer.peerId).isNone

  test "an entry stops being used when its record expires":
    let signed = signer.newRecord(now = T0, lifetime = 100)
    let added = Moment.now()
    check:
      pool.addSigned(signed, T0).isOk
      pool.getHop(signer.peerId, added + 90.seconds).isSome
      pool.getHop(signer.peerId, added + 102.seconds).isNone
      pool.peerIds(added + 90.seconds) == @[signer.peerId]
      pool.peerIds(added + 102.seconds).len == 0
      pool.len(added + 102.seconds) == 0
      pool.staleAt(signer.peerId).isSome
      pool.staleAt(signer.peerId).get() <= added + 101.seconds
      pool.staleAt(signer.peerId).get() >= added + 99.seconds
    # Part of the window is already used up when the record is added late.
    let late = signer.newRecord(now = T0 + 1, lifetime = 100)
    let addedLate = Moment.now()
    check:
      pool.addSigned(late, T0 + 61).isOk
      pool.getHop(signer.peerId, addedLate + 30.seconds).isSome
      pool.getHop(signer.peerId, addedLate + 42.seconds).isNone

  test "with a maximum record age the earlier of the two limits applies":
    let agedPool = MixNodePool.new(peerStore, maxRecordAge = Opt.some(50.seconds))
    let added = Moment.now()
    check:
      agedPool.addSigned(signer.newRecord(now = T0, lifetime = 100), T0).isOk
      agedPool.getHop(signer.peerId, added + 40.seconds).isSome
      agedPool.getHop(signer.peerId, added + 52.seconds).isNone
    let other = newSigner()
    check:
      agedPool.addSigned(other.newRecord(now = T0, lifetime = 20), T0).isOk
      agedPool.getHop(other.peerId, added + 10.seconds).isSome
      agedPool.getHop(other.peerId, added + 22.seconds).isNone

  test "by default unsigned entries still work":
    let unsignedInfo = MixNodeInfo.generateRandom(4300, rng()).toMixPubInfo()
    pool.add(unsignedInfo)
    check:
      not pool.requiresSignedRecords
      pool.tryAdd(unsignedInfo).isOk
      pool.addSigned(signer.newRecord(), T0).isOk
      pool.len == 2
      pool.get(unsignedInfo.peerId).expect("in pool") == unsignedInfo

  test "by default an unsigned entry cannot replace a pinned peer's mix key":
    let signed = signer.newRecord()
    check pool.addSigned(signed, T0).isOk
    var unsignedInfo = signed.toMixPubInfo()
    unsignedInfo.mixPubKey = newMixKey()
    pool.add(unsignedInfo)
    check:
      pool.tryAdd(unsignedInfo) == Result[void, MixRecordError].err(
        RecordUnsignedRefused
      )
      pool.get(signer.peerId).expect("in pool").mixPubKey == signed.record.mixPubKey
      # The same key, for example with another address, is harmless.
      pool.tryAdd(signed.toMixPubInfo()).isOk

  test "requiring signed records refuses unsigned entries":
    let strictPool = MixNodePool.new(peerStore, requireSignedRecords = true)
    let unsignedInfo = MixNodeInfo.generateRandom(4300, rng()).toMixPubInfo()
    strictPool.add(unsignedInfo)
    strictPool.add(@[unsignedInfo])
    check:
      strictPool.requiresSignedRecords
      strictPool.tryAdd(unsignedInfo) == Result[void, MixRecordError].err(
        RecordUnsignedRefused
      )
      strictPool.len == 0
      strictPool.peerIds().len == 0
      strictPool.get(unsignedInfo.peerId).isNone
      strictPool.getHop(unsignedInfo).isNone
      peerStore[MixPubKeyBook][unsignedInfo.peerId] == default(MixPublicKey)

  test "requiring signed records accepts signed ones":
    let strictPool = MixNodePool.new(peerStore, requireSignedRecords = true)
    let signed = signer.newRecord()
    check:
      strictPool.addSigned(signed, T0).isOk
      strictPool.len == 1
      strictPool.peerIds() == @[signer.peerId]
      strictPool.countUsable() == 1
      strictPool.get(signer.peerId).expect("in pool") == signed.toMixPubInfo()
      strictPool.getHop(signed.toMixPubInfo()).isSome

  test "requiring signed records ignores keys written into the peer store":
    let strictPool = MixNodePool.new(peerStore, requireSignedRecords = true)
    let signed = signer.newRecord()
    let stranger = MixNodeInfo.generateRandom(4300, rng()).toMixPubInfo()
    check strictPool.addSigned(signed, T0).isOk

    # A key for a peer without a record.
    peerStore[MixPubKeyBook][stranger.peerId] = stranger.mixPubKey
    peerStore[AddressBook][stranger.peerId] = @[stranger.multiAddr]
    peerStore[KeyBook][stranger.peerId] =
      PublicKey(scheme: Secp256k1, skkey: stranger.libp2pPubKey)
    check:
      strictPool.get(stranger.peerId).isNone
      strictPool.peerIds() == @[signer.peerId]
      strictPool.len == 1

    # Another key over the one a record gave.
    let substitute = newMixKey()
    peerStore[MixPubKeyBook][signer.peerId] = substitute
    var substituted = signed.toMixPubInfo()
    substituted.mixPubKey = substitute
    check:
      strictPool.get(signer.peerId).isNone
      strictPool.getHop(substituted).isNone
      strictPool.len == 0
    # The record again puts the signed key back.
    check:
      strictPool.addSigned(signed, T0).isOk
      strictPool.get(signer.peerId).expect("in pool").mixPubKey ==
        signed.record.mixPubKey

  test "requiring signed records drops an entry when its record expires":
    let strictPool = MixNodePool.new(peerStore, requireSignedRecords = true)
    let added = Moment.now()
    check:
      strictPool.addSigned(signer.newRecord(now = T0, lifetime = 100), T0).isOk
      strictPool.getHop(signer.peerId, added + 90.seconds).isSome
      strictPool.getHop(signer.peerId, added + 102.seconds).isNone

suite "Signed mix records - key rotation":
  proc newNode(
      keyRing = Opt.none(MixKeyRing)
  ): tuple[node: MixProtocol, signer: MixRecordSigner] =
    let info = MixNodeInfo.generateRandom(4300, rng())
    let node = MixProtocol.new(
      info, createSwitch(info.multiAddr, Opt.some(info.libp2pPrivKey)), keyRing = keyRing
    )
    (node, MixRecordSigner.generate(info.libp2pPrivKey, rng()).expect("signer"))

  test "the record lifetime follows the rotation timings":
    let config = KeyRotationConfig.init().expect("default config")
    check:
      config.recordLifetime == 135.minutes # 2 * 1 h + 15 min
      # Packets built in the record's last second still arrive in time.
      config.recordLifetime + 2 * config.maxTransit < config.acceptanceWindow
    let ring = MixKeyRing.new(config, rng(), replayTableCapacity = 16)
    check:
      newNode(Opt.some(ring)).node.signedRecordLifetime == 135.minutes
      newNode().node.signedRecordLifetime == DefaultStaticRecordLifetime

  test "a node without a key ring signs its fixed key":
    let (node, signer) = newNode()
    var published: seq[SignedMixRecord]
    node
    .onSignedMixRecord(
      signer,
      proc(record: SignedMixRecord) {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          published.add(record),
    )
    .expect("handler set")
    check published.len == 1
    let signed = node.localSignedMixRecord(signer, now = T0).expect("record")
    check:
      published[0].verify().isOk
      signed.verify(T0).isOk
      signed.toMixPubInfo() == node.localMixPubInfo().expect("info")
      signed.record.notAfter - signed.record.notBefore == 24'u64 * 3600
      signed.record.seqNo > published[0].record.seqNo

  test "a signer for another identity is refused":
    let (node, _) = newNode()
    let other = newSigner()
    check:
      node.localSignedMixRecord(other).isErr
      node.localSignedMixRecord(nil).isErr
      node
      .onSignedMixRecord(
        other,
        proc(record: SignedMixRecord) {.gcsafe, raises: [].} =
          discard,
      ).isErr

  test "there is no record while the ring holds no key":
    let ring = MixKeyRing.new(
      KeyRotationConfig.init().expect("default config"), rng(), replayTableCapacity = 16
    )
    let (node, signer) = newNode(Opt.some(ring))
    check node.localSignedMixRecord(signer).isErr

  test "each rotation gives a fresh record, and an old one is then rejected":
    let config = KeyRotationConfig.init().expect("default config")
    let ring = MixKeyRing.new(config, rng(), replayTableCapacity = 16)
    let (node, signer) = newNode(Opt.some(ring))
    var published: seq[SignedMixRecord]
    node
    .onSignedMixRecord(
      signer,
      proc(record: SignedMixRecord) {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          published.add(record),
    )
    .expect("handler set")
    check published.len == 0 # no key yet

    let start = Moment.now()
    var keys: seq[MixPublicKey]
    for round in 0 ..< 3:
      ring.update(start + config.rotationInterval * round)
      keys.add(ring.currentPublicKey().expect("current key"))
    # An update inside the interval does not rotate, so signs nothing.
    ring.update(start + config.rotationInterval * 2 + 1.minutes)

    check:
      published.len == 3
      keys[0] != keys[1]
      keys[1] != keys[2]
    let now = unixNow()
    for i, signed in published:
      check:
        signed.verify(now).isOk
        signed.record.mixPubKey == keys[i]
        signed.record.peerId == node.switch.peerInfo.peerId
        signed.record.notAfter - signed.record.notBefore ==
          uint64(config.recordLifetime.seconds)
      if i > 0:
        check signed.record.seqNo > published[i - 1].record.seqNo
    check node.localSignedMixRecord(signer).expect("record").record.mixPubKey == keys[2]

    # Another node's pool takes each record as it is published.
    let pool = MixNodePool.new(PeerStore.new(), requireSignedRecords = true)
    for i, signed in published:
      check:
        pool.addSigned(signed.encode().expect("encode"), now).isOk
        pool.get(signer.peerId).expect("in pool").mixPubKey == keys[i]
    # The replaced records are all still inside their validity windows, and
    # all are refused once a newer one was accepted.
    for signed in published[0 .. 1]:
      check:
        signed.verify(now).isOk
        pool.addSigned(signed, now) == Result[void, MixRecordError].err(RecordRollback)
    check pool.get(signer.peerId).expect("in pool").mixPubKey == keys[2]

    # A pool that only ever saw an old record cannot tell: this is what the
    # validity window, not the sequence number, bounds.
    let latePool = MixNodePool.new(PeerStore.new(), requireSignedRecords = true)
    check:
      latePool.addSigned(published[0], now).isOk
      latePool.addSigned(published[0], now + uint64(config.recordLifetime.seconds) + 1) ==
        Result[void, MixRecordError].err(RecordExpired)
