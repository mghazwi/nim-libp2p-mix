# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## The mix key types that the rest of the protocol (key ring, node pool, node
## info, path building) is written against, and the key agreement behind them.
##
## On this branch the key agreement is a hybrid non-interactive key exchange
## (NIKE): X25519 together with CTIDH (`pq/ctidh`), as in Katzenpost's
## post-quantum "NIKE Sphinx". Every value is the X25519 part followed by the
## CTIDH part:
##
##   public key / Sphinx alpha:  X25519 u-coordinate (32) || CTIDH curve
##   private key / blinder:      X25519 scalar (32)       || CTIDH exponents
##
## `act` applies a private key to an element in both groups. It is the key
## exchange (private key on the peer's public key) and the Sphinx blinding (a
## derived private key on alpha or on a shared element); the two commute in
## each group, which is what lets a sender precompute what every hop will see.

{.push raises: [].}

import results
import nimcrypto/[sha2, utils]
import libp2p/crypto/[crypto, curve25519]
import ./curve25519
import ./pq/ctidh

export results
export CtidhBits, CtidhPublicKeySize, CtidhPrivateKeySize, mixCtidh, mixCtidhBackend

const
  X25519Size = FieldElementSize
  MixPublicKeySize* = X25519Size + CtidhPublicKeySize
  MixPrivateKeySize* = X25519Size + CtidhPrivateKeySize
  MixSharedSecretSize* = 32
  MixKeySchemeName* = "x25519+" & CtidhName & "-nike"

type
  MixPublicKey* = array[MixPublicKeySize, byte]
    ## A mix node's public key, as published. A Sphinx alpha and the raw output
    ## of the key exchange have the same form.
  MixPrivateKey* = array[MixPrivateKeySize, byte]
    ## The matching private key. Sphinx blinding factors have the same form.
  MixSharedSecret* = array[MixSharedSecretSize, byte]
    ## The per-hop Sphinx secret `s` that both sides derive.

const
  CombinerLabel = "libp2p-mix/sphinx-nike/x25519+" & CtidhName & "/secret/v1"
  BlinderSeedLabel = "libp2p-mix/sphinx-nike/x25519+" & CtidhName & "/blind/v1"
  BlinderX25519Label = "libp2p-mix/sphinx-nike/blind-x25519/v1"
  BlinderCtidhLabel = "libp2p-mix/sphinx-nike/blind-ctidh/v1"

func x25519Part(key: MixPublicKey | MixPrivateKey): FieldElement =
  copyMem(addr result[0], unsafeAddr key[0], X25519Size)

func ctidhPart(key: MixPublicKey): CtidhPublicKey =
  copyMem(addr result[0], unsafeAddr key[X25519Size], CtidhPublicKeySize)

func ctidhPart(key: MixPrivateKey): CtidhPrivateKey =
  copyMem(addr result[0], unsafeAddr key[X25519Size], CtidhPrivateKeySize)

func join(x: FieldElement, c: CtidhPublicKey): MixPublicKey =
  copyMem(addr result[0], unsafeAddr x[0], X25519Size)
  copyMem(addr result[X25519Size], unsafeAddr c[0], CtidhPublicKeySize)

func join(x: FieldElement, c: CtidhPrivateKey): MixPrivateKey =
  copyMem(addr result[0], unsafeAddr x[0], X25519Size)
  copyMem(addr result[X25519Size], unsafeAddr c[0], CtidhPrivateKeySize)

proc labelledHash(label: string, a, b: openArray[byte]): array[32, byte] =
  ## SHA-256(label || a || b), without copying the inputs.
  var ctx: sha256
  ctx.init()
  ctx.update(label.toOpenArrayByte(0, label.high))
  ctx.update(a)
  ctx.update(b)
  result = ctx.finish().data
  ctx.clear()

proc labelledHash(label: string, a: openArray[byte]): array[32, byte] =
  labelledHash(label, a, default(array[0, byte]))

proc mixPublicKey*(privateKey: MixPrivateKey): MixPublicKey =
  ## The public key of `privateKey`. One X25519 base multiplication and one
  ## CTIDH action.
  var
    x = privateKey.x25519Part()
    c = privateKey.ctidhPart()
  defer:
    burnMem(x)
    burnMem(c)
  join(public(x), c.public())

proc generateMixPrivateKey*(rng: Rng): Result[MixPrivateKey, string] =
  ## A fresh private key from `rng`, without its public key.
  if rng.isNil:
    return err("rng must not be nil")
  var
    x = Curve25519Key.random(rng)
    seed: CtidhSeed
  rng.generate(seed)
  var c = CtidhPrivateKey.generate(seed)
  defer:
    burnMem(x)
    burnMem(seed)
    burnMem(c)
  ok(join(x, c))

proc generateMixKeyPair*(
    rng: Rng
): Result[tuple[privateKey: MixPrivateKey, publicKey: MixPublicKey], string] =
  ## Generate a mix key pair from `rng`.
  var privateKey = ?generateMixPrivateKey(rng)
  defer:
    burnMem(privateKey)
  ok((privateKey, mixPublicKey(privateKey)))

proc validateMixElement*(bytes: openArray[byte]): Result[MixPublicKey, string] =
  ## Check a public key or Sphinx alpha received from someone else, before any
  ## private key is applied to it.
  ##
  ## X25519 part: not all zero and canonical, as before. CTIDH part: a
  ## canonical encoding of a supersingular curve (`isValid`, a few percent of
  ## an action), and not the base curve. The curve check is what stops an
  ## attacker from making a node run its private key, or a blinding factor
  ## derived from its secret, on a curve outside the group; it is not optional.
  if bytes.len != MixPublicKeySize:
    return err("Mix group element must be " & $MixPublicKeySize & " bytes")
  discard bytesToAlphaFieldElement(bytes.toOpenArray(0, X25519Size - 1)).valueOr:
    return err("X25519 part: " & error)
  var element: MixPublicKey
  copyMem(addr element[0], unsafeAddr bytes[0], MixPublicKeySize)
  let c = element.ctidhPart()
  if c.isBaseCurve():
    return err("CTIDH part must not be the base curve")
  if not c.isValid():
    return err("CTIDH part is not a valid public key")
  ok(element)

proc act*(
    element: MixPublicKey, privateKey: MixPrivateKey
): Result[MixPublicKey, string] =
  ## `privateKey` applied to `element` in both groups: an X25519 scalar
  ## multiplication and a CTIDH action. With a node or ephemeral private key
  ## this is the raw key exchange output; with a blinding factor it is the
  ## Sphinx blinding.
  ##
  ## `element` MUST be valid: returned by `validateMixElement`, or by `act` or
  ## `mixPublicKey`. Fails if the X25519 result is all zero (a low-order
  ## input), which is where that check is observable for X25519.
  var
    scalar = privateKey.x25519Part()
    exponents = privateKey.ctidhPart()
    x = multiplyPointWithSecret(element.x25519Part(), scalar)
    c = actionUnchecked(element.ctidhPart(), exponents)
  defer:
    burnMem(scalar)
    burnMem(exponents)
    burnMem(x)
    burnMem(c)
  if x.isZeroFieldElement():
    return err("low-order X25519 element")
  ok(join(x, c))

proc combineSharedSecret*(raw: MixPublicKey, alpha: MixPublicKey): MixSharedSecret =
  ## The per-hop Sphinx secret:
  ##   s = SHA-256(label || x25519 secret || ctidh secret || alpha)
  ## where `raw` is the key exchange output for `alpha` (as the hop sees it).
  ## An attacker has to recover both secrets to learn `s`. Katzenpost feeds the
  ## bare concatenation of the two secrets to its KDF; here they are hashed
  ## together with alpha first, so that `s` keeps the 32-byte form the rest of
  ## the packet processing expects and is bound to the element it came from.
  labelledHash(CombinerLabel, raw, alpha)

proc deriveBlinder*(alpha: MixPublicKey, secret: MixSharedSecret): MixPrivateKey =
  ## The blinding factor a hop applies to `alpha` before forwarding, as the
  ## sender predicts it: derived from H(alpha || s), as in the classical
  ## format. The X25519 scalar is one hash of that seed; the CTIDH exponent
  ## vector is a private key generated deterministically from another, so it is
  ## distributed like any CTIDH private key and stays inside the key space the
  ## constant-time action is built for.
  var
    seed = labelledHash(BlinderSeedLabel, alpha, secret)
    scalar = labelledHash(BlinderX25519Label, seed)
    ctidhSeed = labelledHash(BlinderCtidhLabel, seed)
    exponents = CtidhPrivateKey.generate(ctidhSeed)
  defer:
    burnMem(seed)
    burnMem(scalar)
    burnMem(ctidhSeed)
    burnMem(exponents)
  join(scalar, exponents)

proc mixSharedSecret*(
    alpha: MixPublicKey, privateKey: MixPrivateKey
): Result[MixSharedSecret, string] =
  ## The secret a hop holding `privateKey` shares with the sender of `alpha`.
  ## `alpha` MUST have passed `validateMixElement`.
  var raw = ?act(alpha, privateKey)
  defer:
    burnMem(raw)
  ok(combineSharedSecret(raw, alpha))
