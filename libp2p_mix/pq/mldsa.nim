# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## ML-DSA-65 and ML-DSA-87 (FIPS 204) through the mldsa-native C
## implementation (git submodule `vendor/mldsa-native`, glue in `pq/c/`). Only the entry points that take
## their randomness from the caller are bound.
##
## Signing is the "pure" external interface of FIPS 204 (Algorithm 2): the
## message is prefixed with `0x00 || len(ctx) || ctx` and signed with
## `ML-DSA.Sign_internal`. `rnd` is the 32-byte per-signature randomness:
## fresh random bytes for the hedged variant, 32 zero bytes for the
## deterministic one.

{.push raises: [], gcsafe.}

import std/os

const
  glueDir = currentSourcePath().parentDir() / "c"
  upstreamDir =
    currentSourcePath().parentDir().parentDir().parentDir() / "vendor" / "mldsa-native" /
    "mldsa"

when not fileExists(upstreamDir / "mldsa_native.c"):
  {.error: "vendor/mldsa-native is empty: run `git submodule update --init`".}

{.passc: "-I" & quoteShell(glueDir) & " -I" & quoteShell(upstreamDir).}
{.compile: glueDir / "mldsa_native_all.c".}

const
  MlDsaSeedSize* = 32 ## keygen seed (xi)
  MlDsaRndSize* = 32 ## per-signature randomness (rnd)
  MlDsaMaxContextSize* = 255

  MlDsa65PublicKeySize* = 1952
  MlDsa65SecretKeySize* = 4032
  MlDsa65SignatureSize* = 3309

  MlDsa87PublicKeySize* = 2592
  MlDsa87SecretKeySize* = 4896
  MlDsa87SignatureSize* = 4627

proc mldsa65_keypair_internal(pk, sk, seed: ptr byte): cint {.importc, cdecl.}
proc mldsa65_signature_internal(
  sig: ptr byte,
  m: ptr byte,
  mlen: csize_t,
  pre: ptr byte,
  prelen: csize_t,
  rnd, sk: ptr byte,
  externalmu: cint,
): cint {.importc, cdecl.}

proc mldsa65_verify(
  sig: ptr byte,
  m: ptr byte,
  mlen: csize_t,
  ctx: ptr byte,
  ctxlen: csize_t,
  pk: ptr byte,
): cint {.importc, cdecl.}

proc mldsa65_pk_from_sk(pk, sk: ptr byte): cint {.importc, cdecl.}

proc mldsa87_keypair_internal(pk, sk, seed: ptr byte): cint {.importc, cdecl.}
proc mldsa87_signature_internal(
  sig: ptr byte,
  m: ptr byte,
  mlen: csize_t,
  pre: ptr byte,
  prelen: csize_t,
  rnd, sk: ptr byte,
  externalmu: cint,
): cint {.importc, cdecl.}

proc mldsa87_verify(
  sig: ptr byte,
  m: ptr byte,
  mlen: csize_t,
  ctx: ptr byte,
  ctxlen: csize_t,
  pk: ptr byte,
): cint {.importc, cdecl.}

proc mldsa87_pk_from_sk(pk, sk: ptr byte): cint {.importc, cdecl.}

func ptrOrNil(data: openArray[byte]): ptr byte =
  if data.len == 0:
    nil
  else:
    unsafeAddr data[0]

template defineMlDsa(
    name, keypairC, signC, verifyC, pkFromSkC: untyped,
    pkSize, skSize, sigSize: static int,
) =
  proc `name Keypair`*(
      pk: var array[pkSize, byte],
      sk: var array[skSize, byte],
      seed: array[MlDsaSeedSize, byte],
  ): bool =
    ## Deterministic key generation from a 32-byte seed
    ## (FIPS 204 Algorithm 6, ML-DSA.KeyGen_internal).
    keypairC(addr pk[0], addr sk[0], unsafeAddr seed[0]) == 0

  proc `name Sign`*(
      sig: var array[sigSize, byte],
      msg: openArray[byte],
      ctx: openArray[byte],
      rnd: array[MlDsaRndSize, byte],
      sk: array[skSize, byte],
  ): bool =
    ## Pure ML-DSA signature of `msg` under context string `ctx` (at most 255
    ## bytes). On failure `sig` is zeroed and false is returned.
    if ctx.len > MlDsaMaxContextSize:
      return false
    # M' = 0x00 || len(ctx) || ctx || msg; the prefix is passed separately.
    var pre: array[2 + MlDsaMaxContextSize, byte]
    pre[0] = 0
    pre[1] = byte(ctx.len)
    for i in 0 ..< ctx.len:
      pre[2 + i] = ctx[i]
    signC(
      addr sig[0],
      ptrOrNil(msg),
      csize_t(msg.len),
      addr pre[0],
      csize_t(2 + ctx.len),
      unsafeAddr rnd[0],
      unsafeAddr sk[0],
      0,
    ) == 0

  proc `name Verify`*(
      sig: array[sigSize, byte],
      msg: openArray[byte],
      ctx: openArray[byte],
      pk: array[pkSize, byte],
  ): bool =
    ## True only if `sig` is a valid pure ML-DSA signature of `msg` under
    ## context `ctx` for `pk` (FIPS 204 Algorithm 3).
    if ctx.len > MlDsaMaxContextSize:
      return false
    verifyC(
      unsafeAddr sig[0],
      ptrOrNil(msg),
      csize_t(msg.len),
      ptrOrNil(ctx),
      csize_t(ctx.len),
      unsafeAddr pk[0],
    ) == 0

  proc `name PublicFromSecret`*(
      pk: var array[pkSize, byte], sk: array[skSize, byte]
  ): bool =
    ## Recompute the public key from a secret key, checking the secret key's
    ## internal consistency. Use it to validate an imported secret key.
    pkFromSkC(addr pk[0], unsafeAddr sk[0]) == 0

defineMlDsa(
  mlDsa65, mldsa65_keypair_internal, mldsa65_signature_internal, mldsa65_verify,
  mldsa65_pk_from_sk, MlDsa65PublicKeySize, MlDsa65SecretKeySize, MlDsa65SignatureSize,
)
defineMlDsa(
  mlDsa87, mldsa87_keypair_internal, mldsa87_signature_internal, mldsa87_verify,
  mldsa87_pk_from_sk, MlDsa87PublicKeySize, MlDsa87SecretKeySize, MlDsa87SignatureSize,
)
