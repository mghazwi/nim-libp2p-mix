# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import std/[json, os]
import results
import nimcrypto/[keccak, utils]
import libp2p/crypto/crypto
import libp2p_mix/pq/kem
import ./tools/[unittest, crypto]

suite "KEM (" & KemName & ")":
  test "sizes are consistent":
    check:
      KemSharedSecretSize == 32
      KemPublicKeySize > 0
      KemCiphertextSize > 0
    when Kem == KemXWing:
      check:
        KemPublicKeySize == 1216
        KemCiphertextSize == 1120
    when Kem == KemMlKem1024:
      check:
        KemPublicKeySize == 1568
        KemCiphertextSize == 1568

  test "encapsulate then decapsulate agrees":
    for _ in 0 ..< 20:
      let (sk, pk) = kemKeygen(rng()).expect("keygen")
      let (ct, ss) = kemEncaps(pk, rng()).expect("encaps")
      check kemDecaps(sk, ct).expect("decaps") == ss

  test "encapsulation is randomized":
    let (_, pk) = kemKeygen(rng()).expect("keygen")
    let a = kemEncaps(pk, rng()).expect("encaps")
    let b = kemEncaps(pk, rng()).expect("encaps")
    check:
      a.ciphertext != b.ciphertext
      a.sharedSecret != b.sharedSecret

  test "a tampered ciphertext gives a different secret or an error":
    let (sk, pk) = kemKeygen(rng()).expect("keygen")
    let (ct, ss) = kemEncaps(pk, rng()).expect("encaps")
    for pos in [0, KemCiphertextSize div 2, KemCiphertextSize - 1]:
      var bad = ct
      bad[pos] = bad[pos] xor 0x01
      let res = kemDecaps(sk, bad)
      check res.isErr or res.get() != ss

  test "the wrong private key gives a different secret":
    let (_, pk) = kemKeygen(rng()).expect("keygen")
    let (otherSk, _) = kemKeygen(rng()).expect("keygen")
    let (ct, ss) = kemEncaps(pk, rng()).expect("encaps")
    let res = kemDecaps(otherSk, ct)
    check res.isErr or res.get() != ss

  test "derandomized operations are deterministic":
    var kseed: KemKeygenSeed
    var eseed: KemEncapsSeed
    rng().generate(kseed)
    rng().generate(eseed)
    let k1 = kemKeygenDerand(kseed).expect("keygen")
    let k2 = kemKeygenDerand(kseed).expect("keygen")
    check:
      k1.publicKey == k2.publicKey
      k1.privateKey == k2.privateKey
      kemEncapsDerand(k1.publicKey, eseed).expect("encaps") ==
        kemEncapsDerand(k2.publicKey, eseed).expect("encaps")

  when Kem == KemXWing:
    test "X-Wing matches the draft test vectors":
      # draft-connolly-cfrg-xwing-kem, spec/test-vectors.json
      const vectorsJson =
        staticRead(currentSourcePath().parentDir() / "vectors" / "xwing.json")
      let vectors = parseJson(vectorsJson)
      check vectors.len == 3
      for v in vectors:
        let seed = fromHex(v["seed"].getStr())
        # X-Wing expands the 32-byte decapsulation key with SHAKE256 into
        # ML-KEM coins (64 bytes) and the X25519 scalar (32 bytes).
        var expanded: KemKeygenSeed
        var shake: shake256
        shake.init()
        shake.update(seed)
        shake.xof()
        discard shake.output(expanded)
        shake.clear()

        let (sk, pk) = kemKeygenDerand(expanded).expect("keygen")
        check @pk == fromHex(v["pk"].getStr())

        var eseed: KemEncapsSeed
        let eseedBytes = fromHex(v["eseed"].getStr())
        check eseedBytes.len == KemEncapsSeedSize
        copyMem(addr eseed[0], unsafeAddr eseedBytes[0], KemEncapsSeedSize)
        let (ct, ss) = kemEncapsDerand(pk, eseed).expect("encaps")
        check:
          @ct == fromHex(v["ct"].getStr())
          @ss == fromHex(v["ss"].getStr())
          @(kemDecaps(sk, ct).expect("decaps")) == fromHex(v["ss"].getStr())
