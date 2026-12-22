# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Hybrid signature: secp256k1 ECDSA (the libp2p identity key) AND ML-DSA
## (`pq/sig`). A hybrid signature is valid only if both component signatures
## verify, so it stays unforgeable as long as either scheme does.
##
## Both components sign the same byte string
##
##   u8 len || domain || u8 len || label || pk_secp (33) || pk_mldsa || u64 len || msg
##
## where `domain` names this construction and both algorithms, and `label`
## names the caller's use (for example "mix-record"). Binding both public keys
## means a component signature cannot be moved under a different key pairing;
## the ML-DSA component additionally uses `domain` as its FIPS 204 context
## string, so it does not verify as a plain ML-DSA signature of any message.
##
## Serialised sizes are fixed:
##   public key  33 + PqSigPublicKeySize   (compressed secp256k1 || ML-DSA)
##   signature   64 + PqSignatureSize      (raw r||s secp256k1 || ML-DSA)

{.push raises: [], gcsafe.}

import results
import stew/endians2
import nimcrypto/utils # burnMem
import secp256k1 except Rng
import libp2p/crypto/crypto
import libp2p/crypto/secp as lpsecp except SkRawSignatureSize, SkRawPublicKeySize
import ./sig

export results, sig

const
  HybridSigName* = "secp256k1+" & PqSigName
  HybridSigDomain* = "libp2p-mix/hybrid-sig/v1/" & HybridSigName
  ClassicalSigPublicKeySize* = SkRawCompressedPublicKeySize # 33
  ClassicalSignatureSize* = secp256k1.SkRawSignatureSize # 64, r || s
  HybridPublicKeySize* = ClassicalSigPublicKeySize + PqSigPublicKeySize
  HybridSignatureSize* = ClassicalSignatureSize + PqSignatureSize
  HybridMaxLabelSize* = 255

static:
  doAssert HybridSigDomain.len <= PqSigMaxContextSize

type
  HybridPublicKey* = object
    classical*: lpsecp.SkPublicKey
    pq*: PqSigPublicKey

  HybridPrivateKey* = object ## Wipe with `clear` when no longer needed.
    classical*: lpsecp.SkPrivateKey
    pq*: PqSigPrivateKey

  HybridSignature* = array[HybridSignatureSize, byte]

  HybridSigError* = enum
    HybridBadClassicalSignature = "secp256k1 signature does not verify"
    HybridBadPqSignature = "ML-DSA signature does not verify"
    HybridBadLabel = "label longer than 255 bytes"

func `==`*(a, b: HybridPublicKey): bool =
  a.classical == b.classical and a.pq == b.pq

proc clear*(key: var HybridPrivateKey) =
  key.classical.clear()
  burnMem(key.pq)

proc publicKey*(key: HybridPrivateKey): Result[HybridPublicKey, string] =
  ok(
    HybridPublicKey(
      classical: key.classical.getPublicKey(), pq: ?pqSigPublicKey(key.pq)
    )
  )

proc generate*(
    T: typedesc[HybridPrivateKey], classical: lpsecp.SkPrivateKey, rng: Rng
): Result[tuple[privateKey: HybridPrivateKey, publicKey: HybridPublicKey], string] =
  ## A hybrid key made of an existing secp256k1 key (the libp2p identity key)
  ## and a fresh ML-DSA key.
  var (pqSk, pqPk) = ?pqSigKeygen(rng)
  defer:
    burnMem(pqSk)
  ok(
    (
      HybridPrivateKey(classical: classical, pq: pqSk),
      HybridPublicKey(classical: classical.getPublicKey(), pq: pqPk),
    )
  )

func toBytes*(key: HybridPublicKey): array[HybridPublicKeySize, byte] =
  result[0 ..< ClassicalSigPublicKeySize] =
    secp256k1.SkPublicKey(key.classical).toRawCompressed()
  result[ClassicalSigPublicKeySize ..< HybridPublicKeySize] = key.pq

func fromBytes*(
    T: typedesc[HybridPublicKey], data: openArray[byte]
): Result[HybridPublicKey, string] =
  if data.len != HybridPublicKeySize:
    return err("hybrid public key must be " & $HybridPublicKeySize & " bytes")
  # Only the 33-byte compressed form: one encoding per key.
  if data[0] != 0x02 and data[0] != 0x03:
    return err("secp256k1 public key is not in compressed form")
  let classical = lpsecp.SkPublicKey.init(
    data.toOpenArray(0, ClassicalSigPublicKeySize - 1)
  ).valueOr:
    return err("invalid secp256k1 public key")
  var res = HybridPublicKey(classical: classical)
  for i in 0 ..< PqSigPublicKeySize:
    res.pq[i] = data[ClassicalSigPublicKeySize + i]
  ok(res)

func signedBytes(
    label: openArray[byte], publicKey: HybridPublicKey, msg: openArray[byte]
): seq[byte] =
  ## The byte string both component signatures cover. Every variable-length
  ## field is length-prefixed, so distinct inputs give distinct strings.
  result = newSeqOfCap[byte](
    2 + HybridSigDomain.len + label.len + HybridPublicKeySize + 8 + msg.len
  )
  result.add(byte(HybridSigDomain.len))
  result.add(HybridSigDomain.toOpenArrayByte(0, HybridSigDomain.high))
  result.add(byte(label.len))
  result.add(label)
  result.add(publicKey.toBytes())
  result.add(uint64(msg.len).toBytesBE())
  result.add(msg)

proc hybridSign*(
    privateKey: HybridPrivateKey,
    publicKey: HybridPublicKey,
    label: openArray[byte],
    msg: openArray[byte],
    rng: Rng,
): Result[HybridSignature, string] =
  ## Sign `msg` for use `label` with both keys. `publicKey` must be the public
  ## key of `privateKey` (it is bound into the signed bytes; a mismatch gives a
  ## signature that does not verify).
  if label.len > HybridMaxLabelSize:
    return err($HybridBadLabel)
  let toSign = signedBytes(label, publicKey, msg)
  let pqSig = ?pqSign(
    privateKey.pq, toSign, HybridSigDomain.toOpenArrayByte(0, HybridSigDomain.high), rng
  )
  let classicalSig = lpsecp.sign(privateKey.classical, toSign)
  var res: HybridSignature
  res[0 ..< ClassicalSignatureSize] = secp256k1.SkSignature(classicalSig).toRaw()
  res[ClassicalSignatureSize ..< HybridSignatureSize] = pqSig
  ok(res)

proc hybridVerify*(
    publicKey: HybridPublicKey,
    label: openArray[byte],
    msg: openArray[byte],
    signature: HybridSignature,
): Result[void, HybridSigError] =
  ## Ok only if BOTH component signatures verify. Both are always checked.
  if label.len > HybridMaxLabelSize:
    return err(HybridBadLabel)
  let toVerify = signedBytes(label, publicKey, msg)

  var pqSig: PqSignature
  for i in 0 ..< PqSignatureSize:
    pqSig[i] = signature[ClassicalSignatureSize + i]
  let pqOk = pqVerify(
    publicKey.pq,
    toVerify,
    HybridSigDomain.toOpenArrayByte(0, HybridSigDomain.high),
    pqSig,
  )

  # libsecp256k1 only accepts the low-S form, so the classical part has one
  # valid encoding per (r, s).
  let classicalSig =
    secp256k1.SkSignature.fromRaw(signature.toOpenArray(0, ClassicalSignatureSize - 1))
  let classicalOk =
    classicalSig.isOk and
    lpsecp.verify(lpsecp.SkSignature(classicalSig.get()), toVerify, publicKey.classical)

  if not classicalOk:
    return err(HybridBadClassicalSignature)
  if not pqOk:
    return err(HybridBadPqSignature)
  ok()
