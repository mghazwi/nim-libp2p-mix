# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import results
import libp2p/crypto/[crypto, secp]
import libp2p_mix/pq/hybrid_sig
import ./tools/[unittest, crypto]

const label = "test-label"

template lbl(): untyped =
  label.toOpenArrayByte(0, label.high)

proc newKey(): (HybridPrivateKey, HybridPublicKey) =
  HybridPrivateKey.generate(SkPrivateKey.random(rng()), rng()).expect("keygen")

suite "Hybrid signature (" & HybridSigName & ")":
  test "sizes are fixed":
    check:
      HybridSignatureSize == 64 + PqSignatureSize
      HybridPublicKeySize == 33 + PqSigPublicKeySize
    when PqSig == PqSigMlDsa65:
      check HybridSignatureSize == 3373
    else:
      check HybridSignatureSize == 4691

  test "sign then verify":
    let (sk, pk) = newKey()
    let msg = @[1'u8, 2, 3]
    let sig = hybridSign(sk, pk, lbl, msg, rng()).expect("sign")
    check:
      hybridVerify(pk, lbl, msg, sig).isOk
      sk.publicKey().expect("public key") == pk

  test "a bad classical component is rejected":
    let (sk, pk) = newKey()
    let msg = @[1'u8, 2, 3]
    let sig = hybridSign(sk, pk, lbl, msg, rng()).expect("sign")
    for pos in [0, 31, 32, 63]:
      var bad = sig
      bad[pos] = bad[pos] xor 0x01
      let res = hybridVerify(pk, lbl, msg, bad)
      check:
        res.isErr
        res.error == HybridBadClassicalSignature

  test "a bad post-quantum component is rejected":
    let (sk, pk) = newKey()
    let msg = @[1'u8, 2, 3]
    let sig = hybridSign(sk, pk, lbl, msg, rng()).expect("sign")
    for pos in [64, 64 + PqSignatureSize div 2, HybridSignatureSize - 1]:
      var bad = sig
      bad[pos] = bad[pos] xor 0x01
      let res = hybridVerify(pk, lbl, msg, bad)
      check:
        res.isErr
        res.error == HybridBadPqSignature

  test "a different message or label is rejected":
    let (sk, pk) = newKey()
    let msg = @[1'u8, 2, 3]
    let sig = hybridSign(sk, pk, lbl, msg, rng()).expect("sign")
    check:
      hybridVerify(pk, lbl, @[1'u8, 2], sig).isErr
      hybridVerify(pk, "other".toOpenArrayByte(0, 4), msg, sig).isErr
      hybridVerify(pk, [], msg, sig).isErr

  test "label and message boundaries are not ambiguous":
    let (sk, pk) = newKey()
    let sig = hybridSign(sk, pk, @[1'u8, 2], @[3'u8], rng()).expect("sign")
    check:
      hybridVerify(pk, @[1'u8, 2], @[3'u8], sig).isOk
      hybridVerify(pk, @[1'u8], @[2'u8, 3], sig).isErr

  test "component signatures cannot be reused under another key pairing":
    # A and B each sign the same message. Mixing A's classical key with B's
    # post-quantum key (and the matching halves of the two signatures) must
    # fail for BOTH halves, because each half signed over its own key pair.
    let (skA, pkA) = newKey()
    let (skB, pkB) = newKey()
    let msg = @[7'u8, 7, 7]
    let sigA = hybridSign(skA, pkA, lbl, msg, rng()).expect("sign")
    let sigB = hybridSign(skB, pkB, lbl, msg, rng()).expect("sign")

    let mixedPk = HybridPublicKey(classical: pkA.classical, pq: pkB.pq)
    var mixedSig: HybridSignature
    mixedSig[0 ..< 64] = sigA.toOpenArray(0, 63)
    mixedSig[64 ..< HybridSignatureSize] = sigB.toOpenArray(64, HybridSignatureSize - 1)
    let res = hybridVerify(mixedPk, lbl, msg, mixedSig)
    check:
      res.isErr
      res.error == HybridBadClassicalSignature
      hybridVerify(pkA, lbl, msg, mixedSig).error == HybridBadPqSignature
      hybridVerify(pkB, lbl, msg, mixedSig).error == HybridBadClassicalSignature

    # The same with a key the attacker fully controls on one side: sign with
    # (classical A, pq B) honestly, then present it under A's real pairing.
    let skMixed = HybridPrivateKey(classical: skA.classical, pq: skB.pq)
    let sigMixed = hybridSign(skMixed, mixedPk, lbl, msg, rng()).expect("sign")
    check:
      hybridVerify(mixedPk, lbl, msg, sigMixed).isOk
      hybridVerify(pkA, lbl, msg, sigMixed).isErr
      hybridVerify(pkB, lbl, msg, sigMixed).isErr

  test "the ML-DSA half is not a plain ML-DSA signature of the message":
    let (sk, pk) = newKey()
    let msg = @[1'u8, 2, 3]
    let sig = hybridSign(sk, pk, lbl, msg, rng()).expect("sign")
    var pqSig: PqSignature
    pqSig[0 ..< PqSignatureSize] = sig.toOpenArray(64, HybridSignatureSize - 1)
    check:
      not pqVerify(pk.pq, msg, [], pqSig)
      not pqVerify(
        pk.pq, msg, HybridSigDomain.toOpenArrayByte(0, HybridSigDomain.high), pqSig
      )

  test "signing with the wrong public key gives an invalid signature":
    let (skA, pkA) = newKey()
    let (_, pkB) = newKey()
    let msg = @[1'u8]
    let sig = hybridSign(skA, pkB, lbl, msg, rng()).expect("sign")
    check:
      hybridVerify(pkA, lbl, msg, sig).isErr
      hybridVerify(pkB, lbl, msg, sig).isErr

  test "public key serialisation round trips and is strict":
    let (_, pk) = newKey()
    let bytes = pk.toBytes()
    check:
      bytes.len == HybridPublicKeySize
      HybridPublicKey.fromBytes(bytes).expect("decode") == pk
      HybridPublicKey.fromBytes(bytes.toOpenArray(0, HybridPublicKeySize - 2)).isErr
      HybridPublicKey.fromBytes(@bytes & @[0'u8]).isErr
    var bad = bytes
    bad[0] = 0x04 # uncompressed marker
    check HybridPublicKey.fromBytes(bad).isErr
    bad[0] = 0x00
    check HybridPublicKey.fromBytes(bad).isErr

  test "an over-long label is refused":
    let (sk, pk) = newKey()
    let longLabel = newSeq[byte](256)
    var sig: HybridSignature
    check:
      hybridSign(sk, pk, longLabel, [], rng()).isErr
      hybridVerify(pk, longLabel, [], sig).error == HybridBadLabel

  test "clear wipes the post-quantum private key":
    var (sk, _) = newKey()
    sk.clear()
    var zero: PqSigPrivateKey
    check sk.pq == zero
