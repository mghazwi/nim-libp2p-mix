# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## ML-KEM-768 and ML-KEM-1024 (FIPS 203) through the mlkem-native C
## implementation (git submodule `vendor/mlkem-native`, glue in `pq/c/`). Only the derandomized entry points are
## bound: every caller supplies its own randomness.

{.push raises: [], gcsafe.}

import std/os

const
  glueDir = currentSourcePath().parentDir() / "c"
  upstreamDir =
    currentSourcePath().parentDir().parentDir().parentDir() / "vendor" / "mlkem-native" /
    "mlkem"

when not fileExists(upstreamDir / "mlkem_native.c"):
  {.error: "vendor/mlkem-native is empty: run `git submodule update --init`".}

{.passc: "-I" & quoteShell(glueDir) & " -I" & quoteShell(upstreamDir).}
{.compile: glueDir / "mlkem_native_all.c".}

const
  MlKemSeedSize* = 64 ## keygen coins (d || z)
  MlKemEncapsSeedSize* = 32 ## encapsulation coins (m)
  MlKemSharedSecretSize* = 32

  MlKem768PublicKeySize* = 1184
  MlKem768SecretKeySize* = 2400
  MlKem768CiphertextSize* = 1088

  MlKem1024PublicKeySize* = 1568
  MlKem1024SecretKeySize* = 3168
  MlKem1024CiphertextSize* = 1568

proc mlkem768_keypair_derand(pk, sk, coins: ptr byte): cint {.importc, cdecl.}
proc mlkem768_enc_derand(ct, ss, pk, coins: ptr byte): cint {.importc, cdecl.}
proc mlkem768_dec(ss, ct, sk: ptr byte): cint {.importc, cdecl.}
proc mlkem1024_keypair_derand(pk, sk, coins: ptr byte): cint {.importc, cdecl.}
proc mlkem1024_enc_derand(ct, ss, pk, coins: ptr byte): cint {.importc, cdecl.}
proc mlkem1024_dec(ss, ct, sk: ptr byte): cint {.importc, cdecl.}

template defineMlKem(
    name, keypairC, encC, decC: untyped, pkSize, skSize, ctSize: static int
) =
  proc `name Keypair`*(
      pk: var array[pkSize, byte],
      sk: var array[skSize, byte],
      coins: array[MlKemSeedSize, byte],
  ): bool =
    ## Deterministic key generation from 64 bytes of randomness.
    keypairC(addr pk[0], addr sk[0], unsafeAddr coins[0]) == 0

  proc `name Encaps`*(
      ct: var array[ctSize, byte],
      ss: var array[MlKemSharedSecretSize, byte],
      pk: array[pkSize, byte],
      coins: array[MlKemEncapsSeedSize, byte],
  ): bool =
    ## Deterministic encapsulation. Returns false when `pk` fails the FIPS 203
    ## modulus check.
    encC(addr ct[0], addr ss[0], unsafeAddr pk[0], unsafeAddr coins[0]) == 0

  proc `name Decaps`*(
      ss: var array[MlKemSharedSecretSize, byte],
      ct: array[ctSize, byte],
      sk: array[skSize, byte],
  ): bool =
    ## Decapsulation with implicit rejection: an invalid ciphertext yields a
    ## pseudorandom secret, not an error. Returns false only when `sk` fails
    ## the FIPS 203 hash check.
    decC(addr ss[0], unsafeAddr ct[0], unsafeAddr sk[0]) == 0

defineMlKem(
  mlKem768, mlkem768_keypair_derand, mlkem768_enc_derand, mlkem768_dec,
  MlKem768PublicKeySize, MlKem768SecretKeySize, MlKem768CiphertextSize,
)
defineMlKem(
  mlKem1024, mlkem1024_keypair_derand, mlkem1024_enc_derand, mlkem1024_dec,
  MlKem1024PublicKeySize, MlKem1024SecretKeySize, MlKem1024CiphertextSize,
)
