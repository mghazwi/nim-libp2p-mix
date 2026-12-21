# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## CTIDH, a post-quantum non-interactive key exchange built on the CSIDH
## isogeny group action, through the highctidh C implementation
## (git submodule `vendor/highctidh`, wrapper in `pq/c/mix_ctidh.c`).
##
## Compile-time choices:
## - `-d:mixCtidh=512|1024|2048`: the field size (default 1024).
## - `-d:mixCtidhBackend=asm|portable`: the field arithmetic. `asm` is upstream's
##   x86-64 assembly (needs BMI2 and ADX at run time); `portable` is the
##   fiat-crypto generated C. The default is `asm` on x86-64 Linux and
##   `portable` elsewhere. 2048 is only wired up for the `asm` backend.
##
## A public key is a supersingular Montgomery curve y^2 = x^3 + Ax^2 + x over
## F_p, sent as the little-endian bytes of A in Montgomery form. A private key
## is a vector of small signed exponents, one byte per prime. "Action" applies
## a private key to a curve; actions commute, which gives both the key exchange
## and the Sphinx blinding.
##
## The action and the validation draw their internal randomness (Elligator
## points, dummy-isogeny coins) from the operating system through highctidh's
## own `randombytes`, not from the caller's `Rng`. Key generation takes all its
## randomness from the seed it is given.

{.push raises: [], gcsafe.}

import std/os
import nimcrypto/keccak

const
  mixCtidh* {.intdefine.} = 1024
  defaultBackend =
    when defined(amd64) and defined(linux) and not defined(mixCtidhPortable):
      "asm"
    else:
      "portable"
  mixCtidhBackend* {.strdefine.} = defaultBackend

when mixCtidh notin [512, 1024, 2048]:
  {.error: "-d:mixCtidh must be 512, 1024 or 2048".}
when mixCtidhBackend notin ["asm", "portable"]:
  {.error: "-d:mixCtidhBackend must be asm or portable".}
when mixCtidhBackend == "asm" and not defined(amd64):
  {.error: "the highctidh assembly backend is x86-64 only".}
when mixCtidhBackend == "portable" and mixCtidh == 2048:
  {.error: "CTIDH-2048 is only wired up for the asm backend".}
when cpuEndian != littleEndian:
  # Seeded key generation writes 32-bit words in host order, so the same seed
  # would give another key on a big-endian host and Sphinx blinding would not
  # agree between hops.
  {.error: "the CTIDH binding supports little-endian hosts only".}

const
  CtidhBits* = mixCtidh
  CtidhPublicKeySize* =
    when mixCtidh == 512:
      64
    elif mixCtidh == 1024:
      128
    else:
      256
  CtidhPrivateKeySize* =
    when mixCtidh == 512:
      74
    elif mixCtidh == 1024:
      130
    else:
      231
  CtidhSeedSize* = 32
  CtidhName* = "ctidh" & $mixCtidh

  glueDir = currentSourcePath().parentDir() / "c"
  srcDir =
    currentSourcePath().parentDir().parentDir().parentDir() / "vendor" / "highctidh" /
    "src"
  bitsStr = $mixCtidh
  cFlags =
    "-I" & quoteShell(srcDir) & " -fwrapv -DBITS=" & bitsStr &
    " '-DNAMESPACEBITS(x)=highctidh_" & bitsStr & "_##x'" &
    " '-DNAMESPACEGENERIC(x)=highctidh_##x'" & " -DHIGHCTIDH_PORTABLE=" &
    (if mixCtidhBackend == "portable": "1" else: "0") &
    (when defined(linux): " -DGETRANDOM" else: "")

when not fileExists(srcDir / "csidh.c"):
  {.error: "vendor/highctidh is empty: run `git submodule update --init`".}

template compileC(file: static string) =
  {.compile(file, cFlags).}

compileC(srcDir / "crypto_classify.c")
compileC(srcDir / "crypto_declassify.c")
compileC(srcDir / "randombytes.c")
compileC(srcDir / "random.c")
compileC(srcDir / "int32_sort.c")
compileC(srcDir / "steps.c")
compileC(srcDir / "steps_untuned.c")
compileC(srcDir / "poly.c")
compileC(srcDir / "mont.c")
compileC(srcDir / "elligator.c")
compileC(srcDir / "skgen.c")
compileC(srcDir / "validate.c")
compileC(srcDir / "csidh.c")
compileC(srcDir / ("primes" & bitsStr & ".c"))
compileC(srcDir / ("fp_inv" & bitsStr & ".c"))
compileC(srcDir / ("fp_sqrt" & bitsStr & ".c"))
when mixCtidhBackend == "portable":
  compileC(srcDir / "fp2fiat.c")
  compileC(srcDir / ("fiat_p" & bitsStr & ".c"))
else:
  # Upstream's assembly has no .note.GNU-stack section; without this flag the
  # linker would mark the whole program's stack executable.
  {.compile(srcDir / ("uintbig" & bitsStr & ".S"), cFlags & " -Wa,--noexecstack").}
  {.compile(srcDir / ("fp" & bitsStr & ".S"), cFlags & " -Wa,--noexecstack").}
compileC(glueDir / "mix_ctidh.c")

type
  CtidhPublicKey* = array[CtidhPublicKeySize, byte]
  CtidhPrivateKey* = array[CtidhPrivateKeySize, byte]
  CtidhSeed* = array[CtidhSeedSize, byte]

  FillRandom = proc(outbuf: pointer, outsz: csize_t, context: uint) {.cdecl.}

proc mix_ctidh_public_key_bytes(): csize_t {.importc, cdecl.}
proc mix_ctidh_private_key_bytes(): csize_t {.importc, cdecl.}
proc mix_ctidh_bits(): cint {.importc, cdecl.}
proc mix_ctidh_portable(): cint {.importc, cdecl.}
proc mix_ctidh_keygen(sk: ptr byte, ctx: uint, rng: FillRandom) {.importc, cdecl.}
proc mix_ctidh_validate(pk: ptr byte): cint {.importc, cdecl.}
proc mix_ctidh_action(outKey, inKey, sk: ptr byte) {.importc, cdecl.}

const SeedDomain = "libp2p-mix/ctidh-keygen/v1"

proc fillFromXof(outbuf: pointer, outsz: csize_t, context: uint) {.cdecl.} =
  ## highctidh's RNG callback: the next `outsz` bytes of the SHAKE256 stream.
  if outsz > 0:
    let xof = cast[ptr shake256](context)
    discard xof[].output(cast[ptr byte](outbuf), uint(outsz))

proc generate*(T: typedesc[CtidhPrivateKey], seed: CtidhSeed): CtidhPrivateKey =
  ## The private key that `seed` determines: uniform over the CTIDH key space
  ## when the seed is uniform. The key generation's randomness is the SHAKE256
  ## stream of (domain || seed).
  ##
  ## highctidh samples by rejection, so the number of stream bytes consumed
  ## (and with it the running time) depends on the rejected candidates. Those
  ## are independent of the accepted key, which is the usual argument for why
  ## this does not leak it.
  var xof: shake256
  xof.init()
  xof.update(SeedDomain.toOpenArrayByte(0, SeedDomain.high))
  xof.update(seed)
  xof.xof()
  mix_ctidh_keygen(addr result[0], cast[uint](addr xof), fillFromXof)
  xof.clear()

proc public*(sk: CtidhPrivateKey): CtidhPublicKey =
  ## The public key of `sk`: `sk` acting on the base curve.
  mix_ctidh_action(addr result[0], nil, addr sk[0])

proc isValid*(pk: CtidhPublicKey): bool =
  ## True if `pk` is the canonical encoding of a supersingular curve, the only
  ## values the action may be applied to. Costs a few percent of an action.
  mix_ctidh_validate(addr pk[0]) == 1

proc actionUnchecked*(pk: CtidhPublicKey, sk: CtidhPrivateKey): CtidhPublicKey =
  ## `sk` acting on `pk`. `pk` MUST be known to be valid: either `isValid`
  ## returned true for it, or it is the output of an action on a valid key.
  mix_ctidh_action(addr result[0], addr pk[0], addr sk[0])

func isBaseCurve*(pk: CtidhPublicKey): bool =
  ## True for the all-zero encoding, the base curve (A = 0). It is a valid
  ## curve, but as a peer's element it makes the "shared" secret equal to the
  ## other side's public key.
  var acc = 0'u8
  for b in pk:
    acc = acc or b
  acc == 0

proc ctidhBackendName*(): string =
  ## The field arithmetic this binary was built with, as the C code reports it.
  if mix_ctidh_portable() == 1: "portable-c (fiat-crypto)" else: "x86-64 assembly"

proc ctidhSelfCheck*(): bool =
  ## True if the C library was built for the sizes this module declares.
  int(mix_ctidh_public_key_bytes()) == CtidhPublicKeySize and
    int(mix_ctidh_private_key_bytes()) == CtidhPrivateKeySize and
    int(mix_ctidh_bits()) == CtidhBits
