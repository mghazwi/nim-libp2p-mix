{.used.}

import ../libp2p_mix/pq/ctidh
import ./tools/[unittest]

proc seedOf(b: byte): CtidhSeed =
  for i in 0 ..< result.len:
    result[i] = b + byte(i)

suite "ctidh":
  test "the C library matches the declared sizes":
    check ctidhSelfCheck()

  test "seeded key generation is deterministic and seed dependent":
    let
      a1 = CtidhPrivateKey.generate(seedOf(1))
      a2 = CtidhPrivateKey.generate(seedOf(1))
      b = CtidhPrivateKey.generate(seedOf(2))
    check:
      a1 == a2
      a1 != b
      a1 != default(CtidhPrivateKey)

  test "both sides derive the same secret":
    let
      a = CtidhPrivateKey.generate(seedOf(3))
      b = CtidhPrivateKey.generate(seedOf(4))
      pa = a.public()
      pb = b.public()
    check:
      pa.isValid()
      pb.isValid()
      pa != pb
      not pa.isBaseCurve()
      actionUnchecked(pb, a) == actionUnchecked(pa, b)

  test "the action commutes, so blinding agrees on both sides":
    let
      x = CtidhPrivateKey.generate(seedOf(5))
      node = CtidhPrivateKey.generate(seedOf(6))
      blind = CtidhPrivateKey.generate(seedOf(7))
      alpha = x.public()
      # hop: blinds the element it received
      alphaNext = actionUnchecked(alpha, blind)
      # sender: blinds the secret it shares with a later node
      senderSecret = actionUnchecked(actionUnchecked(node.public(), x), blind)
    check:
      alphaNext.isValid()
      actionUnchecked(alphaNext, node) == senderSecret

  test "invalid public keys are rejected":
    var ones: CtidhPublicKey
    for i in 0 ..< ones.len:
      ones[i] = 0xff # A >= p
    check not ones.isValid()

    # A random field element is supersingular with negligible probability.
    var notSupersingular = CtidhPrivateKey.generate(seedOf(8)).public()
    notSupersingular[0] = notSupersingular[0] xor 1
    check not notSupersingular.isValid()

    # A = 0 is the base curve: valid, and flagged separately.
    check:
      default(CtidhPublicKey).isValid()
      default(CtidhPublicKey).isBaseCurve()
