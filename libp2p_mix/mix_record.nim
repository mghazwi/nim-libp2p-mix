# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Signed mix key records: a node's statement "this PeerId, for this period,
## uses this mix public key at these addresses", under a hybrid secp256k1 +
## ML-DSA signature (`pq/hybrid_sig`).
##
## Wire format, version 1 (integers big-endian):
##
## ======  ==========================================================
## bytes   field
## ======  ==========================================================
## 1       version = 1
## 1 + n   PeerId (length, bytes)
## 8       sequence number
## 8       not-before, Unix seconds
## 8       not-after, Unix seconds
## 1 + n   mix key scheme name (length, ASCII), e.g. "x25519-nike"
## 2 + n   mix public key (length, bytes)
## 1       number of addresses, 1..MaxRecordAddrs
## 1 + n   each address (length, binary multiaddr)
## 1 + n   signature scheme name (length, ASCII), e.g. "secp256k1+ml-dsa-65"
## 33      secp256k1 public key, compressed
## P       ML-DSA public key (1952 for ML-DSA-65, 2592 for ML-DSA-87)
## 64 + S  hybrid signature: secp256k1 r||s, then ML-DSA (S = 3309 or 4627)
## ======  ==========================================================
##
## The hybrid signature covers every byte before it, under the label
## "mix-record". Parsing is strict: an unknown version, a scheme name or key
## length other than this build's, a non-canonical multiaddr, a truncated
## input or trailing bytes are all errors.
##
## Times are wall-clock Unix seconds, since a record is read on other machines.

{.push raises: [], gcsafe.}

import std/[times, typetraits]
import results
import stew/endians2
import libp2p/[multiaddress, peerid]
import libp2p/crypto/crypto
import libp2p/crypto/secp
import ./[mix_keys, mix_node]
import ./pq/hybrid_sig

export results, hybrid_sig

const
  MixRecordVersion* = 1'u8
  MixRecordLabel* = "mix-record"
  MaxRecordAddrs* = 8
  MaxRecordAddrSize* = 255
  DefaultRecordClockSkew* = 60'u64
    ## Seconds a record's not-before may lie in the verifier's future.

static:
  doAssert MixKeySchemeName.len <= 255
  doAssert MixPublicKeySize <= int(high(uint16))
  doAssert sizeof(MixPublicKey) == MixPublicKeySize
  doAssert supportsCopyMem(MixPublicKey)

type
  MixRecord* = object ## What a node states about itself. The signed content.
    peerId*: PeerId
    seqNo*: uint64
      ## Higher replaces lower. A node never signs two different records with
      ## the same number.
    notBefore*: uint64 ## Unix seconds
    notAfter*: uint64 ## Unix seconds, inclusive
    mixPubKey*: MixPublicKey
    addrs*: seq[MultiAddress] ## Hop addresses, most preferred first
    sigKey*: HybridPublicKey
      ## `classical` is the libp2p identity key the PeerId is derived from;
      ## `pq` is the node's ML-DSA key.

  SignedMixRecord* = object
    record*: MixRecord
    signature*: HybridSignature

  MixRecordError* = enum
    RecordMalformed = "malformed record"
    RecordPeerIdMismatch = "PeerId does not match the secp256k1 key"
    RecordInvalidWindow = "not-after is before not-before"
    RecordNotYetValid = "record is not yet valid"
    RecordExpired = "record has expired"
    RecordBadClassicalSignature = "secp256k1 signature does not verify"
    RecordBadPqSignature = "ML-DSA signature does not verify"
    RecordRollback = "a record with a higher sequence number was already accepted"
    RecordSeqConflict =
      "a different record with this sequence number was already accepted"
    RecordSigKeyMismatch = "ML-DSA key differs from the one pinned for this peer"
    RecordNoHopAddress = "record has no usable hop address"
    RecordUnsignedRefused = "unsigned mix key refused"

func mixKeyBytes(key: MixPublicKey): array[MixPublicKeySize, byte] =
  copyMem(addr result[0], unsafeAddr key, MixPublicKeySize)

func mixKeyFromBytes(data: openArray[byte]): MixPublicKey =
  doAssert data.len == MixPublicKeySize
  copyMem(addr result, unsafeAddr data[0], MixPublicKeySize)

func encodeBody(record: MixRecord): Result[seq[byte], string] =
  ## Everything the signature covers.
  let peerIdBytes = record.peerId.data
  if peerIdBytes.len == 0 or peerIdBytes.len > 255:
    return err("invalid PeerId")
  if record.addrs.len == 0 or record.addrs.len > MaxRecordAddrs:
    return err("a record carries 1 to " & $MaxRecordAddrs & " addresses")
  var res = newSeqOfCap[byte](256 + MixPublicKeySize + HybridPublicKeySize)
  res.add(MixRecordVersion)
  res.add(byte(peerIdBytes.len))
  res.add(peerIdBytes)
  res.add(record.seqNo.toBytesBE())
  res.add(record.notBefore.toBytesBE())
  res.add(record.notAfter.toBytesBE())
  res.add(byte(MixKeySchemeName.len))
  res.add(MixKeySchemeName.toOpenArrayByte(0, MixKeySchemeName.high))
  res.add(uint16(MixPublicKeySize).toBytesBE())
  res.add(mixKeyBytes(record.mixPubKey))
  res.add(byte(record.addrs.len))
  for ma in record.addrs:
    let maBytes = ma.bytes()
    if maBytes.len == 0 or maBytes.len > MaxRecordAddrSize:
      return err("address must be 1 to " & $MaxRecordAddrSize & " bytes")
    res.add(byte(maBytes.len))
    res.add(maBytes)
  res.add(byte(HybridSigName.len))
  res.add(HybridSigName.toOpenArrayByte(0, HybridSigName.high))
  res.add(record.sigKey.toBytes())
  ok(res)

func encode*(signed: SignedMixRecord): Result[seq[byte], string] =
  var res = ?encodeBody(signed.record)
  res.add(signed.signature)
  ok(res)

func encodedSize*(addrSizes: openArray[int]): int =
  ## Size of an encoded record for a 39-byte PeerId and addresses of the given
  ## binary lengths, with this build's mix key and signature schemes.
  result =
    1 + (1 + 39) + 8 + 8 + 8 + (1 + MixKeySchemeName.len) + (2 + MixPublicKeySize) + 1 +
    (1 + HybridSigName.len) + HybridPublicKeySize + HybridSignatureSize
  for size in addrSizes:
    result += 1 + size

type Reader = object
  data: seq[byte]
  pos: int

func take(reader: var Reader, n: int): Result[seq[byte], string] =
  if n < 0 or reader.pos + n > reader.data.len:
    return err("record truncated")
  let res = reader.data[reader.pos ..< reader.pos + n]
  reader.pos += n
  ok(res)

func takeByte(reader: var Reader): Result[byte, string] =
  ok((?reader.take(1))[0])

func takeU64(reader: var Reader): Result[uint64, string] =
  ok(uint64.fromBytesBE(?reader.take(8)))

func decode*(
    T: typedesc[SignedMixRecord], data: openArray[byte]
): Result[SignedMixRecord, string] =
  ## Parse a version 1 record. This checks the format only; call `verify`.
  var reader = Reader(data: @data)
  var res: SignedMixRecord

  let version = ?reader.takeByte()
  if version != MixRecordVersion:
    return err("unsupported record version " & $version)

  let peerIdLen = int(?reader.takeByte())
  if peerIdLen == 0:
    return err("empty PeerId")
  res.record.peerId = PeerId.init(?reader.take(peerIdLen)).valueOr:
    return err("invalid PeerId")

  res.record.seqNo = ?reader.takeU64()
  res.record.notBefore = ?reader.takeU64()
  res.record.notAfter = ?reader.takeU64()

  let schemeName = ?reader.take(int(?reader.takeByte()))
  if schemeName != MixKeySchemeName.toOpenArrayByte(0, MixKeySchemeName.high):
    return err("mix key scheme is not " & MixKeySchemeName)
  let mixKeyLen = int(uint16.fromBytesBE(?reader.take(2)))
  if mixKeyLen != MixPublicKeySize:
    return err("mix public key must be " & $MixPublicKeySize & " bytes")
  res.record.mixPubKey = mixKeyFromBytes(?reader.take(mixKeyLen))

  let addrCount = int(?reader.takeByte())
  if addrCount == 0 or addrCount > MaxRecordAddrs:
    return err("a record carries 1 to " & $MaxRecordAddrs & " addresses")
  for _ in 0 ..< addrCount:
    let maLen = int(?reader.takeByte())
    if maLen == 0:
      return err("empty address")
    let maBytes = ?reader.take(maLen)
    let ma = MultiAddress.init(maBytes).valueOr:
      return err("invalid multiaddress")
    if ma.bytes() != maBytes:
      return err("multiaddress is not in canonical form")
    res.record.addrs.add(ma)

  let sigName = ?reader.take(int(?reader.takeByte()))
  if sigName != HybridSigName.toOpenArrayByte(0, HybridSigName.high):
    return err("signature scheme is not " & HybridSigName)
  res.record.sigKey = ?HybridPublicKey.fromBytes(?reader.take(HybridPublicKeySize))

  let sigBytes = ?reader.take(HybridSignatureSize)
  for i in 0 ..< HybridSignatureSize:
    res.signature[i] = sigBytes[i]

  if reader.pos != reader.data.len:
    return err("trailing bytes after record")
  ok(res)

proc sign*(
    record: MixRecord, privateKey: HybridPrivateKey, rng: Rng
): Result[SignedMixRecord, string] =
  ## Sign `record`, whose `sigKey` must be the public key of `privateKey` and
  ## whose PeerId must be derived from the secp256k1 key.
  if record.notAfter < record.notBefore:
    return err($RecordInvalidWindow)
  if not record.peerId.match(
    PublicKey(scheme: Secp256k1, skkey: record.sigKey.classical)
  ):
    return err($RecordPeerIdMismatch)
  let body = ?encodeBody(record)
  let signature = ?hybridSign(
    privateKey,
    record.sigKey,
    MixRecordLabel.toOpenArrayByte(0, MixRecordLabel.high),
    body,
    rng,
  )
  ok(SignedMixRecord(record: record, signature: signature))

func checkWindow*(
    record: MixRecord, now: uint64, clockSkew: uint64 = DefaultRecordClockSkew
): Result[void, MixRecordError] =
  ## `now` is in Unix seconds. A record is accepted up to `clockSkew` seconds
  ## before its not-before. There is no allowance after not-after: a node stops
  ## accepting a key at a fixed time after it replaced it, and a late clock
  ## must not stretch that.
  if record.notAfter < record.notBefore:
    return err(RecordInvalidWindow)
  if record.notBefore > now and record.notBefore - now > clockSkew:
    return err(RecordNotYetValid)
  if now > record.notAfter:
    return err(RecordExpired)
  ok()

proc verifySignature*(signed: SignedMixRecord): Result[void, MixRecordError] =
  ## Checks that the PeerId is derived from the record's secp256k1 key and that
  ## both signatures verify. It does not look at the validity window.
  if not signed.record.peerId.match(
    PublicKey(scheme: Secp256k1, skkey: signed.record.sigKey.classical)
  ):
    return err(RecordPeerIdMismatch)
  let body = encodeBody(signed.record).valueOr:
    return err(RecordMalformed)
  let res = hybridVerify(
    signed.record.sigKey,
    MixRecordLabel.toOpenArrayByte(0, MixRecordLabel.high),
    body,
    signed.signature,
  )
  if res.isErr:
    return
      case res.error
      of HybridBadClassicalSignature:
        err(RecordBadClassicalSignature)
      of HybridBadPqSignature:
        err(RecordBadPqSignature)
      of HybridBadLabel:
        err(RecordMalformed)
  ok()

proc unixNow*(): uint64 =
  let now = getTime().toUnix()
  if now < 0:
    0'u64
  else:
    uint64(now)

proc verify*(
    signed: SignedMixRecord,
    now: uint64 = unixNow(),
    clockSkew: uint64 = DefaultRecordClockSkew,
): Result[void, MixRecordError] =
  ## Validity window, PeerId/key consistency and both signatures. This is what
  ## one record can prove alone; rollback and key pinning need state and are
  ## checked by `MixNodePool.addSigned`.
  ?signed.record.checkWindow(now, clockSkew)
  signed.verifySignature()

func toMixPubInfo*(signed: SignedMixRecord): MixPubInfo =
  ## The record as the unsigned type the rest of the library uses, with its
  ## first address. Only meaningful after `verify`.
  MixPubInfo.init(
    signed.record.peerId,
    (if signed.record.addrs.len > 0: signed.record.addrs[0]
    else: MultiAddress()),
    signed.record.mixPubKey,
    signed.record.sigKey.classical,
  )

# Signing side

type MixRecordSigner* = ref object
  ## A node's record signing key and its sequence counter. One per node.
  privateKey: HybridPrivateKey
  publicKey: HybridPublicKey
  peerId: PeerId
  rng: Rng
  lastSeqNo: uint64

proc new*(
    T: typedesc[MixRecordSigner],
    privateKey: HybridPrivateKey,
    rng: Rng,
    lastSeqNo: uint64 = 0,
): Result[MixRecordSigner, string] =
  ## A signer from stored keys. The PeerId is the one derived from the
  ## secp256k1 key. Pass the stored `lastSeqNo` of the previous run, if the
  ## node keeps it, so that numbering continues even if the clock went back.
  if rng.isNil:
    return err("rng must not be nil")
  let publicKey = ?privateKey.publicKey()
  let peerId = PeerId.init(PublicKey(scheme: Secp256k1, skkey: publicKey.classical)).valueOr:
    return err("could not derive PeerId")
  ok(
    MixRecordSigner(
      privateKey: privateKey,
      publicKey: publicKey,
      peerId: peerId,
      rng: rng,
      lastSeqNo: lastSeqNo,
    )
  )

proc generate*(
    T: typedesc[MixRecordSigner], libp2pPrivKey: SkPrivateKey, rng: Rng
): Result[MixRecordSigner, string] =
  ## A signer for the node with identity key `libp2pPrivKey`, with a fresh
  ## ML-DSA key. The ML-DSA key is the node's long-term record key: other nodes
  ## pin it, so store it (`privateKey`) and reuse it across restarts.
  var (privateKey, _) = ?HybridPrivateKey.generate(libp2pPrivKey, rng)
  defer:
    privateKey.clear()
  MixRecordSigner.new(privateKey, rng)

func publicKey*(signer: MixRecordSigner): HybridPublicKey =
  signer.publicKey

func peerId*(signer: MixRecordSigner): PeerId =
  signer.peerId

func privateKey*(signer: MixRecordSigner): HybridPrivateKey =
  ## For storing the key. The caller wipes its copy with `clear`.
  signer.privateKey

func lastSeqNo*(signer: MixRecordSigner): uint64 =
  signer.lastSeqNo

proc destroy*(signer: MixRecordSigner) =
  signer.privateKey.clear()

proc nextSeqNo(signer: MixRecordSigner, now: uint64): Result[uint64, string] =
  ## Strictly increasing, and seeded from the clock (milliseconds) so that a
  ## restarted node, which has forgotten its counter, still signs numbers above
  ## the ones it used before.
  if signer.lastSeqNo == high(uint64):
    return err("sequence numbers exhausted")
  signer.lastSeqNo = max(signer.lastSeqNo + 1, now * 1000)
  ok(signer.lastSeqNo)

proc signRecord*(
    signer: MixRecordSigner,
    mixPubKey: MixPublicKey,
    addrs: openArray[MultiAddress],
    lifetime: uint64,
    now: uint64 = unixNow(),
): Result[SignedMixRecord, string] =
  ## A fresh record for `mixPubKey`, valid from `now` for `lifetime` seconds,
  ## with the next sequence number.
  if lifetime == 0:
    return err("record lifetime must be > 0")
  if now > high(uint64) div 1000 or lifetime > high(uint64) - now:
    return err("time out of range")
  let record = MixRecord(
    peerId: signer.peerId,
    seqNo: ?signer.nextSeqNo(now),
    notBefore: now,
    notAfter: now + lifetime,
    mixPubKey: mixPubKey,
    addrs: @addrs,
    sigKey: signer.publicKey,
  )
  record.sign(signer.privateKey, signer.rng)
