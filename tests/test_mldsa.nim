# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[json, os]
import results
import nimcrypto/utils
import libp2p/crypto/crypto
import libp2p_mix/pq/[mldsa, sig]
import ./tools/[unittest, crypto]

proc toArr[N: static int](hex: string): array[N, byte] =
  let bytes = utils.fromHex(hex)
  doAssert bytes.len == N, "vector field has " & $bytes.len & " bytes, want " & $N
  for i in 0 ..< N:
    result[i] = bytes[i]

# NIST ACVP vectors (usnistgov/ACVP-Server); see tests/vectors/extract_mldsa_acvp.py.
const acvpJson = staticRead(currentSourcePath().parentDir() / "vectors" / "mldsa_acvp.json")

template acvpSuite(
    setName: string,
    keypairP, signP, verifyP, pkFromSkP: untyped,
    pkSize, skSize, sigSize: static int,
) =
  suite "ML-DSA known-answer tests (" & setName & ", NIST ACVP)":
    let vectors = parseJson(acvpJson)[setName]

    test "keyGen: seed gives the expected key pair":
      check vectors["keyGen"].len >= 2
      for v in vectors["keyGen"]:
        var pk: array[pkSize, byte]
        var sk: array[skSize, byte]
        check:
          keypairP(pk, sk, toArr[MlDsaSeedSize](v["seed"].getStr))
          pk == toArr[pkSize](v["pk"].getStr)
          sk == toArr[skSize](v["sk"].getStr)

    test "sigGen: deterministic and hedged signatures match":
      check vectors["sigGen"].len >= 4
      var sawDeterministic, sawHedged = false
      for v in vectors["sigGen"]:
        if v["deterministic"].getBool:
          sawDeterministic = true
        else:
          sawHedged = true
        let
          sk = toArr[skSize](v["sk"].getStr)
          msg = utils.fromHex(v["message"].getStr)
          ctx = utils.fromHex(v["context"].getStr)
        var sig: array[sigSize, byte]
        check:
          signP(sig, msg, ctx, toArr[MlDsaRndSize](v["rnd"].getStr), sk)
          sig == toArr[sigSize](v["signature"].getStr)
        # The signature also verifies under the public key derived from sk.
        var pk: array[pkSize, byte]
        check:
          pkFromSkP(pk, sk)
          verifyP(sig, msg, ctx, pk)
      check:
        sawDeterministic
        sawHedged

    test "sigVer: valid signatures accepted, modified ones rejected":
      var accepted, rejected = 0
      for v in vectors["sigVer"]:
        let res = verifyP(
          toArr[sigSize](v["signature"].getStr),
          utils.fromHex(v["message"].getStr),
          utils.fromHex(v["context"].getStr),
          toArr[pkSize](v["pk"].getStr),
        )
        checkpoint("tcId " & $v["tcId"].getInt & ": " & v["reason"].getStr)
        check res == v["testPassed"].getBool
        if res:
          accepted.inc
        else:
          rejected.inc
      check:
        accepted >= 1
        rejected >= 3

acvpSuite(
  "ML-DSA-65", mlDsa65Keypair, mlDsa65Sign, mlDsa65Verify, mlDsa65PublicFromSecret,
  MlDsa65PublicKeySize, MlDsa65SecretKeySize, MlDsa65SignatureSize,
)
acvpSuite(
  "ML-DSA-87", mlDsa87Keypair, mlDsa87Sign, mlDsa87Verify, mlDsa87PublicFromSecret,
  MlDsa87PublicKeySize, MlDsa87SecretKeySize, MlDsa87SignatureSize,
)

suite "PQ signature (" & PqSigName & ")":
  test "sizes match FIPS 204":
    when PqSig == PqSigMlDsa65:
      check:
        PqSigPublicKeySize == 1952
        PqSigPrivateKeySize == 4032
        PqSignatureSize == 3309
    else:
      check:
        PqSigPublicKeySize == 2592
        PqSigPrivateKeySize == 4896
        PqSignatureSize == 4627

  test "sign then verify":
    let (sk, pk) = pqSigKeygen(rng()).expect("keygen")
    let msg = @[1'u8, 2, 3]
    let sig = pqSign(sk, msg, "ctx".toOpenArrayByte(0, 2), rng()).expect("sign")
    check pqVerify(pk, msg, "ctx".toOpenArrayByte(0, 2), sig)

  test "empty message and empty context":
    let (sk, pk) = pqSigKeygen(rng()).expect("keygen")
    let sig = pqSign(sk, [], [], rng()).expect("sign")
    check:
      pqVerify(pk, [], [], sig)
      not pqVerify(pk, [0'u8], [], sig)

  test "wrong message, context, key or signature is rejected":
    let (sk, pk) = pqSigKeygen(rng()).expect("keygen")
    let (_, otherPk) = pqSigKeygen(rng()).expect("keygen")
    let msg = @[1'u8, 2, 3]
    let ctx = @[9'u8]
    let sig = pqSign(sk, msg, ctx, rng()).expect("sign")
    check:
      pqVerify(pk, msg, ctx, sig)
      not pqVerify(pk, @[1'u8, 2, 4], ctx, sig)
      not pqVerify(pk, msg, @[8'u8], sig)
      not pqVerify(pk, msg, [], sig)
      not pqVerify(otherPk, msg, ctx, sig)
    for pos in [0, PqSignatureSize div 2, PqSignatureSize - 1]:
      var bad = sig
      bad[pos] = bad[pos] xor 0x01
      check not pqVerify(pk, msg, ctx, bad)

  test "hedged signatures differ, derandomized ones repeat":
    let (sk, pk) = pqSigKeygen(rng()).expect("keygen")
    let msg = @[5'u8]
    let a = pqSign(sk, msg, [], rng()).expect("sign")
    let b = pqSign(sk, msg, [], rng()).expect("sign")
    var rnd: PqSigRnd
    let c = pqSignDerand(sk, msg, [], rnd).expect("sign")
    let d = pqSignDerand(sk, msg, [], rnd).expect("sign")
    check:
      a != b
      c == d
      pqVerify(pk, msg, [], a)
      pqVerify(pk, msg, [], b)
      pqVerify(pk, msg, [], c)

  test "context longer than 255 bytes is refused":
    let (sk, pk) = pqSigKeygen(rng()).expect("keygen")
    let longCtx = newSeq[byte](256)
    var sig: PqSignature
    check:
      pqSign(sk, [], longCtx, rng()).isErr
      not pqVerify(pk, [], longCtx, sig)

  test "public key is recovered from the private key":
    let (sk, pk) = pqSigKeygen(rng()).expect("keygen")
    check pqSigPublicKey(sk).expect("pk from sk") == pk
    var bad = sk
    # Bytes 64..127 hold tr = H(pk); a private key with a wrong tr is rejected.
    bad[70] = bad[70] xor 0xff
    check pqSigPublicKey(bad).isErr

  test "nil rng is refused":
    var sk: PqSigPrivateKey
    check:
      pqSigKeygen(nil).isErr
      pqSign(sk, [], [], nil).isErr
