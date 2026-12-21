# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Primitive costs behind the hybrid NIKE Sphinx format, for the CTIDH field
## size and backend this binary is built with:
##   nim c -d:release --threads:on -d:mixCtidh=1024 -d:mixCtidhBackend=asm \
##     -r benchmarks/bench_ctidh.nim
##   BENCH_ITERS=50 ./bench_ctidh
##
## Prints one JSON object. Every operation is reported twice, as the median
## wall-clock time and the median CPU time of the calling thread, in
## microseconds: on a machine shared with other work the CPU time is the
## steadier of the two.

import std/[algorithm, json, monotimes, os, posix, strutils, times]
import results
import libp2p/crypto/crypto
from libp2p/crypto/curve25519 import Curve25519Key, random, public
import ../libp2p_mix/[curve25519, mix_keys]
import ../libp2p_mix/pq/ctidh

type Samples = object
  wall, cpu: seq[float]

proc threadCpuMicros(): float =
  var ts: Timespec
  discard clock_gettime(CLOCK_THREAD_CPUTIME_ID, ts)
  float(ts.tv_sec) * 1e6 + float(ts.tv_nsec) / 1e3

template sample(s: var Samples, body: untyped) =
  let
    w0 = getMonoTime()
    c0 = threadCpuMicros()
  body
  s.cpu.add(threadCpuMicros() - c0)
  s.wall.add(float((getMonoTime() - w0).inNanoseconds) / 1000.0)

proc median(xs: seq[float]): float =
  var sorted = xs
  sorted.sort()
  parseFloat(formatFloat(sorted[sorted.len div 2], ffDecimal, 1))

proc report(s: Samples): JsonNode =
  %*{"wall_us": median(s.wall), "cpu_us": median(s.cpu)}

proc main() =
  let
    iters = parseInt(getEnv("BENCH_ITERS", "30"))
    rng = newRng()
  doAssert ctidhSelfCheck()

  var
    keygen, publicKey, action, validate, validateBad: Samples
    blinderDerive, hybridBlind, hybridKeygen, hybridValidate, hybridSecret: Samples
    x25519: Samples
    seed: CtidhSeed
  rng.generate(seed)
  let
    peer = CtidhPrivateKey.generate(seed).public()
    hybrid = generateMixKeyPair(rng).expect("keygen")

  for _ in 0 ..< iters:
    rng.generate(seed)
    var sk: CtidhPrivateKey
    sample(keygen):
      sk = CtidhPrivateKey.generate(seed)
    var pk: CtidhPublicKey
    sample(publicKey):
      pk = sk.public()
    sample(action):
      discard actionUnchecked(peer, sk)
    sample(validate):
      doAssert pk.isValid()
    var bad = pk
    bad[0] = bad[0] xor 1
    sample(validateBad):
      doAssert not bad.isValid()

    var secret: MixSharedSecret
    rng.generate(secret)
    var blinder: MixPrivateKey
    sample(blinderDerive):
      blinder = deriveBlinder(hybrid.publicKey, secret)
    sample(hybridBlind):
      discard act(hybrid.publicKey, blinder).expect("blind")
    sample(hybridKeygen):
      discard generateMixKeyPair(rng).expect("keygen")
    sample(hybridValidate):
      discard validateMixElement(hybrid.publicKey).expect("valid")
    sample(hybridSecret):
      discard mixSharedSecret(hybrid.publicKey, blinder).expect("secret")

    let
      scalar = Curve25519Key.random(rng)
      point = public(Curve25519Key.random(rng))
    sample(x25519):
      discard multiplyPointWithSecret(point, scalar)

  echo $(
    %*{
      "ctidh_bits": CtidhBits,
      "backend": ctidhBackendName(),
      "iterations": iters,
      "ctidh_public_key_bytes": CtidhPublicKeySize,
      "ctidh_private_key_bytes": CtidhPrivateKeySize,
      "ctidh_private_keygen_seeded": report(keygen),
      "ctidh_public_key_from_private": report(publicKey),
      "ctidh_group_action": report(action),
      "ctidh_validate_valid_key": report(validate),
      "ctidh_validate_invalid_key": report(validateBad),
      "blinder_derivation": report(blinderDerive),
      "hybrid_blind": report(hybridBlind),
      "hybrid_keygen": report(hybridKeygen),
      "hybrid_validate": report(hybridValidate),
      "hybrid_shared_secret": report(hybridSecret),
      "x25519_scalarmult": report(x25519),
    }
  )

main()
