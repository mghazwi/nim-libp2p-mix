# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## The post-quantum signature scheme used for signed mix key records.
##
## One scheme is selected at compile time with `-d:mixSig=<name>`:
##
## ===================  =================================================
## `mldsa65` (default)  ML-DSA-65 (FIPS 204, NIST category 3)
## `mldsa87`            ML-DSA-87 (FIPS 204, NIST category 5, CNSA 2.0)
## ===================  =================================================
##
## Both expose the same fixed-size byte-array types. Signing is hedged: each
## signature takes 32 fresh random bytes from the caller's `Rng`, so a weak
## random number generator degrades to the deterministic variant rather than
## leaking the key.

{.push raises: [], gcsafe.}

import results
import nimcrypto/utils # burnMem
import libp2p/crypto/crypto
import ./mldsa

export results

const mixSig* {.strdefine.} = "mldsa65"

type PqSigScheme* = enum
  PqSigMlDsa65 = "mldsa65"
  PqSigMlDsa87 = "mldsa87"

when mixSig notin ["mldsa65", "mldsa87"]:
  {.error: "unknown -d:mixSig value: " & mixSig.}

const PqSig* =
  case mixSig
  of "mldsa87": PqSigMlDsa87
  else: PqSigMlDsa65

const
  PqSigName* =
    case PqSig
    of PqSigMlDsa65: "ml-dsa-65"
    of PqSigMlDsa87: "ml-dsa-87"
  PqSigPublicKeySize* =
    case PqSig
    of PqSigMlDsa65: MlDsa65PublicKeySize
    of PqSigMlDsa87: MlDsa87PublicKeySize
  PqSigPrivateKeySize* =
    case PqSig
    of PqSigMlDsa65: MlDsa65SecretKeySize
    of PqSigMlDsa87: MlDsa87SecretKeySize
  PqSignatureSize* =
    case PqSig
    of PqSigMlDsa65: MlDsa65SignatureSize
    of PqSigMlDsa87: MlDsa87SignatureSize
  PqSigSeedSize* = MlDsaSeedSize
  PqSigRndSize* = MlDsaRndSize
  PqSigMaxContextSize* = MlDsaMaxContextSize

type
  PqSigPublicKey* = array[PqSigPublicKeySize, byte]
  PqSigPrivateKey* = array[PqSigPrivateKeySize, byte]
    ## The expanded FIPS 204 private key. Wipe it with `burnMem` after use.
  PqSignature* = array[PqSignatureSize, byte]
  PqSigSeed* = array[PqSigSeedSize, byte]
  PqSigRnd* = array[PqSigRndSize, byte]

proc pqSigKeygenDerand*(
    seed: PqSigSeed
): Result[tuple[privateKey: PqSigPrivateKey, publicKey: PqSigPublicKey], string] =
  ## Deterministic key generation. The seed is as secret as the private key.
  var res: tuple[privateKey: PqSigPrivateKey, publicKey: PqSigPublicKey]
  let ok =
    when PqSig == PqSigMlDsa65:
      mlDsa65Keypair(res.publicKey, res.privateKey, seed)
    else:
      mlDsa87Keypair(res.publicKey, res.privateKey, seed)
  if not ok:
    burnMem(res.privateKey)
    return err("ML-DSA key generation failed")
  ok(res)

proc pqSigKeygen*(
    rng: Rng
): Result[tuple[privateKey: PqSigPrivateKey, publicKey: PqSigPublicKey], string] =
  if rng.isNil:
    return err("rng must not be nil")
  var seed: PqSigSeed
  rng.generate(seed)
  defer:
    burnMem(seed)
  pqSigKeygenDerand(seed)

proc pqSignDerand*(
    privateKey: PqSigPrivateKey,
    msg: openArray[byte],
    ctx: openArray[byte],
    rnd: PqSigRnd,
): Result[PqSignature, string] =
  ## Sign with caller-chosen `rnd`. All-zero `rnd` is deterministic ML-DSA.
  if ctx.len > PqSigMaxContextSize:
    return err("signature context longer than 255 bytes")
  var sig: PqSignature
  let ok =
    when PqSig == PqSigMlDsa65:
      mlDsa65Sign(sig, msg, ctx, rnd, privateKey)
    else:
      mlDsa87Sign(sig, msg, ctx, rnd, privateKey)
  if not ok:
    return err("ML-DSA signing failed")
  ok(sig)

proc pqSign*(
    privateKey: PqSigPrivateKey, msg: openArray[byte], ctx: openArray[byte], rng: Rng
): Result[PqSignature, string] =
  ## Hedged signature: 32 fresh random bytes go into each signature.
  if rng.isNil:
    return err("rng must not be nil")
  var rnd: PqSigRnd
  rng.generate(rnd)
  defer:
    burnMem(rnd)
  pqSignDerand(privateKey, msg, ctx, rnd)

proc pqVerify*(
    publicKey: PqSigPublicKey,
    msg: openArray[byte],
    ctx: openArray[byte],
    sig: PqSignature,
): bool =
  when PqSig == PqSigMlDsa65:
    mlDsa65Verify(sig, msg, ctx, publicKey)
  else:
    mlDsa87Verify(sig, msg, ctx, publicKey)

proc pqSigPublicKey*(privateKey: PqSigPrivateKey): Result[PqSigPublicKey, string] =
  ## The public key of a private key, or an error if the private key is not
  ## well formed. Use it when loading a stored private key.
  var pk: PqSigPublicKey
  let ok =
    when PqSig == PqSigMlDsa65:
      mlDsa65PublicFromSecret(pk, privateKey)
    else:
      mlDsa87PublicFromSecret(pk, privateKey)
  if not ok:
    return err("malformed ML-DSA private key")
  ok(pk)
