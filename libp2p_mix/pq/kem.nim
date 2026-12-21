# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Key encapsulation mechanism (KEM) used by the post-quantum packet formats.
##
## One scheme is selected at compile time with `-d:mixKem=<name>`:
##
## ================  ====================================================
## `xwing` (default) X-Wing: ML-KEM-768 + X25519 (draft-connolly-cfrg-xwing-kem)
## `mlkem768`        ML-KEM-768 alone (FIPS 203, NIST level 3)
## `mlkem1024`       ML-KEM-1024 alone (FIPS 203, NIST level 5, CNSA 2.0)
## `mlkem1024x25519` ML-KEM-1024 + X25519 with the X-Wing combiner (experimental)
## `x25519`          X25519 as a KEM (classical baseline, NOT post-quantum)
## ================  ====================================================
##
## All schemes expose the same fixed-size byte-array types, so a packet format
## written against this module is measured with every scheme by rebuilding.
##
## Private keys are stored expanded (ready for decapsulation), not as seeds, so
## that a hop does one decapsulation per packet and no key expansion.

{.push raises: [], gcsafe.}

import results
import nimcrypto/[keccak, utils]
import libp2p/crypto/[crypto, curve25519]
import ./mlkem

export results

const mixKem* {.strdefine.} = "xwing"

type KemScheme* = enum
  KemX25519 = "x25519"
  KemMlKem768 = "mlkem768"
  KemMlKem1024 = "mlkem1024"
  KemXWing = "xwing"
  KemMlKem1024X25519 = "mlkem1024x25519"

const Kem* =
  case mixKem
  of "x25519": KemX25519
  of "mlkem768": KemMlKem768
  of "mlkem1024": KemMlKem1024
  of "xwing": KemXWing
  of "mlkem1024x25519": KemMlKem1024X25519
  else: KemXWing

when mixKem notin ["x25519", "mlkem768", "mlkem1024", "xwing", "mlkem1024x25519"]:
  {.error: "unknown -d:mixKem value: " & mixKem.}

const
  X = Curve25519KeySize
  KemName* = $Kem
  KemIsPostQuantum* = Kem != KemX25519
  KemIsHybrid* = Kem in {KemXWing, KemMlKem1024X25519}
  KemSharedSecretSize* = 32

  # ML-KEM part (zero-sized for x25519).
  MPk =
    case Kem
    of KemX25519: 0
    of KemMlKem768, KemXWing: MlKem768PublicKeySize
    of KemMlKem1024, KemMlKem1024X25519: MlKem1024PublicKeySize
  MSk =
    case Kem
    of KemX25519: 0
    of KemMlKem768, KemXWing: MlKem768SecretKeySize
    of KemMlKem1024, KemMlKem1024X25519: MlKem1024SecretKeySize
  MCt =
    case Kem
    of KemX25519: 0
    of KemMlKem768, KemXWing: MlKem768CiphertextSize
    of KemMlKem1024, KemMlKem1024X25519: MlKem1024CiphertextSize
  # X25519 part (zero-sized for the pure ML-KEM schemes).
  hasX = Kem in {KemX25519, KemXWing, KemMlKem1024X25519}
  hasM = Kem != KemX25519
  XLen = if hasX: X else: 0

  KemPublicKeySize* = MPk + XLen ## pk_M || pk_X
  KemCiphertextSize* = MCt + XLen ## ct_M || ct_X
  KemPrivateKeySize* = MSk + 2 * XLen ## sk_M || sk_X || pk_X (expanded form)
  KemKeygenSeedSize* = (if hasM: MlKemSeedSize else: 0) + XLen
  KemEncapsSeedSize* = (if hasM: MlKemEncapsSeedSize else: 0) + XLen

  # draft-connolly-cfrg-xwing-kem: XWingLabel = "\./" || "/^\"
  XWingLabel = [0x5c'u8, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]
  HybridLabel = "mix-mlkem1024-x25519-v1"
  X25519KemLabel = "mix-x25519-kem-v1"

type
  KemPublicKey* = array[KemPublicKeySize, byte]
  KemPrivateKey* = array[KemPrivateKeySize, byte]
  KemCiphertext* = array[KemCiphertextSize, byte]
  KemSharedSecret* = array[KemSharedSecretSize, byte]
  KemKeygenSeed* = array[KemKeygenSeedSize, byte]
  KemEncapsSeed* = array[KemEncapsSeedSize, byte]

func isZero(a: openArray[byte]): bool =
  var acc = 0'u8
  for b in a:
    acc = acc or b
  acc == 0

proc x25519(scalar, point: Curve25519Key): Curve25519Key =
  result = point
  Curve25519.mul(result, scalar)

proc combine(
    ssM: openArray[byte], ssX, ctX, pkX: Curve25519Key
): KemSharedSecret =
  ## Shared-secret combiner.
  ## - X-Wing: SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel), as in the draft.
  ## - mlkem1024x25519: the same construction with a distinct label.
  ## - x25519: SHA3-256(ss_X || ct_X || pk_X || label), binding the secret to the
  ##   ciphertext and recipient as a DHKEM does.
  var h: sha3_256
  h.init()
  if hasM:
    h.update(ssM)
  h.update(ssX)
  h.update(ctX)
  h.update(pkX)
  case Kem
  of KemXWing:
    h.update(XWingLabel)
  of KemMlKem1024X25519:
    h.update(HybridLabel.toOpenArrayByte(0, HybridLabel.high))
  else:
    h.update(X25519KemLabel.toOpenArrayByte(0, X25519KemLabel.high))
  result = h.finish().data
  h.clear()

proc kemKeygenDerand*(
    seed: KemKeygenSeed
): Result[tuple[privateKey: KemPrivateKey, publicKey: KemPublicKey], string] =
  ## Deterministic key generation. `seed` is `mlkem_coins(64) || x25519_scalar(32)`,
  ## with the part a scheme does not use left out.
  var res: tuple[privateKey: KemPrivateKey, publicKey: KemPublicKey]
  when hasM:
    var
      pkM: array[MPk, byte]
      skM: array[MSk, byte]
      coins: array[MlKemSeedSize, byte]
    copyMem(addr coins[0], unsafeAddr seed[0], MlKemSeedSize)
    let okM =
      when MPk == MlKem768PublicKeySize:
        mlKem768Keypair(pkM, skM, coins)
      else:
        mlKem1024Keypair(pkM, skM, coins)
    burnMem(coins)
    if not okM:
      burnMem(skM)
      return err("ML-KEM key generation failed")
    copyMem(addr res.publicKey[0], addr pkM[0], MPk)
    copyMem(addr res.privateKey[0], addr skM[0], MSk)
    burnMem(skM)
  when hasX:
    var skX: Curve25519Key
    copyMem(addr skX[0], unsafeAddr seed[KemKeygenSeedSize - X], X)
    let pkX = public(skX)
    copyMem(addr res.publicKey[MPk], unsafeAddr pkX[0], X)
    copyMem(addr res.privateKey[MSk], addr skX[0], X)
    copyMem(addr res.privateKey[MSk + X], unsafeAddr pkX[0], X)
    burnMem(skX)
  ok(res)

proc kemKeygen*(
    rng: Rng
): Result[tuple[privateKey: KemPrivateKey, publicKey: KemPublicKey], string] =
  if rng.isNil:
    return err("rng must not be nil")
  var seed: KemKeygenSeed
  rng.generate(seed)
  defer:
    burnMem(seed)
  kemKeygenDerand(seed)

proc kemEncapsDerand*(
    publicKey: KemPublicKey, seed: KemEncapsSeed
): Result[tuple[ciphertext: KemCiphertext, sharedSecret: KemSharedSecret], string] =
  ## Deterministic encapsulation. `seed` is `mlkem_coins(32) || x25519_ephemeral(32)`.
  var
    res: tuple[ciphertext: KemCiphertext, sharedSecret: KemSharedSecret]
    ssM: array[MlKemSharedSecretSize, byte]
  defer:
    burnMem(ssM)
  when hasM:
    var
      pkM: array[MPk, byte]
      ctM: array[MCt, byte]
      coins: array[MlKemEncapsSeedSize, byte]
    copyMem(addr pkM[0], unsafeAddr publicKey[0], MPk)
    copyMem(addr coins[0], unsafeAddr seed[0], MlKemEncapsSeedSize)
    let okM =
      when MPk == MlKem768PublicKeySize:
        mlKem768Encaps(ctM, ssM, pkM, coins)
      else:
        mlKem1024Encaps(ctM, ssM, pkM, coins)
    burnMem(coins)
    if not okM:
      return err("invalid ML-KEM public key")
    copyMem(addr res.ciphertext[0], addr ctM[0], MCt)
  when hasX:
    var
      ekX, pkX: Curve25519Key
    copyMem(addr ekX[0], unsafeAddr seed[KemEncapsSeedSize - X], X)
    copyMem(addr pkX[0], unsafeAddr publicKey[MPk], X)
    let ctX = public(ekX)
    var ssX = x25519(ekX, pkX)
    burnMem(ekX)
    defer:
      burnMem(ssX)
    when not hasM:
      # Without a second component nothing else protects against a low-order
      # public key forcing a known secret.
      if ssX.isZero():
        return err("invalid X25519 public key")
    copyMem(addr res.ciphertext[MCt], unsafeAddr ctX[0], X)
    res.sharedSecret = combine(ssM, ssX, ctX, pkX)
  else:
    res.sharedSecret = ssM
  ok(res)

proc kemEncaps*(
    publicKey: KemPublicKey, rng: Rng
): Result[tuple[ciphertext: KemCiphertext, sharedSecret: KemSharedSecret], string] =
  if rng.isNil:
    return err("rng must not be nil")
  var seed: KemEncapsSeed
  rng.generate(seed)
  defer:
    burnMem(seed)
  kemEncapsDerand(publicKey, seed)

proc kemDecaps*(
    privateKey: KemPrivateKey, ciphertext: KemCiphertext
): Result[KemSharedSecret, string] =
  ## Decapsulate. A tampered ML-KEM ciphertext does not fail here: it yields an
  ## unrelated secret (implicit rejection), which the packet MAC then rejects.
  var
    res: KemSharedSecret
    ssM: array[MlKemSharedSecretSize, byte]
  defer:
    burnMem(ssM)
  when hasM:
    var
      skM: array[MSk, byte]
      ctM: array[MCt, byte]
    copyMem(addr skM[0], unsafeAddr privateKey[0], MSk)
    copyMem(addr ctM[0], unsafeAddr ciphertext[0], MCt)
    let okM =
      when MPk == MlKem768PublicKeySize:
        mlKem768Decaps(ssM, ctM, skM)
      else:
        mlKem1024Decaps(ssM, ctM, skM)
    burnMem(skM)
    if not okM:
      return err("invalid ML-KEM private key")
  when hasX:
    var
      skX, pkX, ctX: Curve25519Key
    copyMem(addr skX[0], unsafeAddr privateKey[MSk], X)
    copyMem(addr pkX[0], unsafeAddr privateKey[MSk + X], X)
    copyMem(addr ctX[0], unsafeAddr ciphertext[MCt], X)
    var ssX = x25519(skX, ctX)
    burnMem(skX)
    defer:
      burnMem(ssX)
    when not hasM:
      if ssX.isZero():
        return err("invalid X25519 ciphertext")
    res = combine(ssM, ssX, ctX, pkX)
  else:
    res = ssM
  ok(res)
