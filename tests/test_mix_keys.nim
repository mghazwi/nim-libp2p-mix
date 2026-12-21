{.used.}

import results
import libp2p/crypto/crypto
import libp2p_mix/[curve25519, mix_keys]
import ./tools/[unittest, crypto]

const X25519Size = FieldElementSize

suite "hybrid X25519 + CTIDH mix keys":
  test "sizes are the two schemes side by side":
    check:
      MixPublicKeySize == X25519Size + CtidhPublicKeySize
      MixPrivateKeySize == X25519Size + CtidhPrivateKeySize
      MixSharedSecretSize == 32

  test "key pairs are fresh and consistent":
    let
      a = generateMixKeyPair(rng()).expect("keygen")
      b = generateMixKeyPair(rng()).expect("keygen")
    check:
      a.publicKey != b.publicKey
      a.privateKey != b.privateKey
      mixPublicKey(a.privateKey) == a.publicKey
      validateMixElement(a.publicKey).isOk()
      generateMixKeyPair(nil).isErr()

  test "both sides derive the same shared secret":
    let
      node = generateMixKeyPair(rng()).expect("keygen")
      sender = generateMixKeyPair(rng()).expect("keygen")
      alpha = sender.publicKey
      # hop: its private key on alpha. sender: its private key on the hop key.
      hopSecret = mixSharedSecret(alpha, node.privateKey).expect("hop secret")
      senderSecret =
        combineSharedSecret(act(node.publicKey, sender.privateKey).expect("act"), alpha)
    check:
      hopSecret == senderSecret
      hopSecret != default(MixSharedSecret)

  test "blinding commutes with the key exchange, as Sphinx needs":
    let
      node = generateMixKeyPair(rng()).expect("keygen")
      sender = generateMixKeyPair(rng()).expect("keygen")
      alpha0 = sender.publicKey
      s0 = rng().generate(MixSharedSecret)
      blinder = deriveBlinder(alpha0, s0)
      # previous hop: blinds alpha and forwards it
      alpha1 = act(alpha0, blinder).expect("blind")
      # this hop: its private key on the blinded alpha
      hopRaw = act(alpha1, node.privateKey).expect("act")
      # sender: ephemeral key, then the blinder, on the hop's public key
      senderRaw = act(act(node.publicKey, sender.privateKey).expect("act"), blinder).expect(
        "blind"
      )
    check:
      hopRaw == senderRaw
      validateMixElement(alpha1).isOk()
      alpha1[0 ..< X25519Size] != alpha0[0 ..< X25519Size]
      alpha1[X25519Size ..< MixPublicKeySize] != alpha0[X25519Size ..< MixPublicKeySize]

  test "the blinding factor is deterministic and depends on alpha and the secret":
    let
      alpha = generateMixKeyPair(rng()).expect("keygen").publicKey
      other = generateMixKeyPair(rng()).expect("keygen").publicKey
      s1 = rng().generate(MixSharedSecret)
      s2 = rng().generate(MixSharedSecret)
      b = deriveBlinder(alpha, s1)
    check:
      b == deriveBlinder(alpha, s1)
      b != deriveBlinder(alpha, s2)
      b != deriveBlinder(other, s1)
      # both halves change
      b[0 ..< X25519Size] != deriveBlinder(alpha, s2)[0 ..< X25519Size]
      b[X25519Size ..< MixPrivateKeySize] !=
        deriveBlinder(alpha, s2)[X25519Size ..< MixPrivateKeySize]

  test "the shared secret depends on both key exchanges and on alpha":
    let
      alpha = generateMixKeyPair(rng()).expect("keygen").publicKey
      raw = generateMixKeyPair(rng()).expect("keygen").publicKey
      s = combineSharedSecret(raw, alpha)
    var
      otherX = raw
      otherC = raw
      otherAlpha = alpha
    otherX[0] = otherX[0] xor 1
    otherC[MixPublicKeySize - 1] = otherC[MixPublicKeySize - 1] xor 1
    otherAlpha[X25519Size] = otherAlpha[X25519Size] xor 1
    check:
      combineSharedSecret(otherX, alpha) != s
      combineSharedSecret(otherC, alpha) != s
      combineSharedSecret(raw, otherAlpha) != s

  test "elements from outside are validated in both halves":
    let good = generateMixKeyPair(rng()).expect("keygen").publicKey
    check validateMixElement(good).isOk()

    check validateMixElement(good[0 ..< MixPublicKeySize - 1]).isErr() # wrong size

    var zeroX = good
    for i in 0 ..< X25519Size:
      zeroX[i] = 0
    check validateMixElement(zeroX).isErr() # all-zero X25519 value

    var nonCanonicalX = good
    for i in 0 ..< X25519Size:
      nonCanonicalX[i] = 0xff
    check validateMixElement(nonCanonicalX).isErr() # X25519 value >= p

    var baseCurve = good
    for i in X25519Size ..< MixPublicKeySize:
      baseCurve[i] = 0
    check validateMixElement(baseCurve).isErr() # CTIDH base curve

    var tooLarge = good
    for i in X25519Size ..< MixPublicKeySize:
      tooLarge[i] = 0xff
    check validateMixElement(tooLarge).isErr() # CTIDH coefficient >= p

    var ordinaryCurve = good
    ordinaryCurve[X25519Size] = ordinaryCurve[X25519Size] xor 1
    check validateMixElement(ordinaryCurve).isErr() # not supersingular

  test "a low-order X25519 element is refused by the action":
    let node = generateMixKeyPair(rng()).expect("keygen")
    var lowOrder = node.publicKey
    for i in 0 ..< X25519Size:
      lowOrder[i] = 0
    lowOrder[0] = 1 # u = 1: canonical, non-zero, order 4
    check:
      validateMixElement(lowOrder).isOk()
      act(lowOrder, node.privateKey).isErr()
      mixSharedSecret(lowOrder, node.privateKey).isErr()
