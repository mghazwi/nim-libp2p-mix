# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Signed mix record benchmark: signature sizes and times, and record sizes.
##
## Build and run (from the repository root):
##   nim c -d:release --threads:on -r benchmarks/bench_records.nim
##   nim c -d:release --threads:on -d:mixSig=mldsa87 -r benchmarks/bench_records.nim
##   BENCH_ITERS=1000 ./benchmarks/bench_records
##
## It prints one JSON object on the last line of stdout. The raw ML-DSA-65 and
## ML-DSA-87 numbers are measured in every build; the hybrid signature and the
## record are those of the build's `-d:mixSig`. Sizes are in bytes, times are
## medians in microseconds on one core.

import std/[algorithm, json, monotimes, os, strutils, times]
import results
import libp2p/crypto/[crypto, secp]
import libp2p/multiaddress
import ../libp2p_mix/[key_rotation, mix_keys, mix_record]
import ../libp2p_mix/pq/[hybrid_sig, mldsa, sig]
import chronos/timer

template medianMicros(iters: int, code: untyped): float =
  var samples = newSeq[float](iters)
  for i in 0 ..< iters:
    let start = getMonoTime()
    code
    samples[i] = float((getMonoTime() - start).inNanoseconds) / 1000.0
  samples.sort()
  samples[iters div 2]

template round1(x: float): float =
  float(int(x * 10 + 0.5)) / 10

template benchMlDsa(
    keypairP, signP, verifyP: untyped, pkSize, skSize, sigSize: static int
): JsonNode =
  block:
    var pk: array[pkSize, byte]
    var sk: array[skSize, byte]
    var signature: array[sigSize, byte]
    var seed: array[MlDsaSeedSize, byte]
    var rnd: array[MlDsaRndSize, byte]
    let keygenUs = medianMicros(iters):
      benchRng.generate(seed)
      doAssert keypairP(pk, sk, seed)
    # Signing time depends on how many attempts the rejection loop takes, so
    # each iteration signs with fresh randomness.
    let signUs = medianMicros(iters):
      benchRng.generate(rnd)
      doAssert signP(signature, msgBody, ctx, rnd, sk)
    let verifyUs = medianMicros(iters):
      doAssert verifyP(signature, msgBody, ctx, pk)
    %*{
      "public_key_bytes": pkSize,
      "private_key_bytes": skSize,
      "signature_bytes": sigSize,
      "keygen_us": round1(keygenUs),
      "sign_us": round1(signUs),
      "verify_us": round1(verifyUs),
    }

proc main() =
  let iters = parseInt(getEnv("BENCH_ITERS", "400"))
  let benchRng = newRng()
  let ctx = @[byte 1, 2, 3]

  # A realistic message: the signed part of a record.
  let signer =
    MixRecordSigner.generate(SkPrivateKey.random(benchRng), benchRng).expect("signer")
  let hopAddr = MultiAddress.init("/ip4/203.0.113.7/tcp/4242").tryGet()
  let mixKey = generateMixKeyPair(benchRng).expect("keygen").publicKey
  let lifetime =
    uint64(KeyRotationConfig.init().expect("config").recordLifetime.seconds)
  let signed = signer.signRecord(mixKey, [hopAddr], lifetime).expect("sign")
  let encoded = signed.encode().expect("encode")
  let msgBody = encoded[0 ..< encoded.len - HybridSignatureSize]

  let mldsa65 = benchMlDsa(
    mlDsa65Keypair, mlDsa65Sign, mlDsa65Verify, MlDsa65PublicKeySize,
    MlDsa65SecretKeySize, MlDsa65SignatureSize,
  )
  let mldsa87 = benchMlDsa(
    mlDsa87Keypair, mlDsa87Sign, mlDsa87Verify, MlDsa87PublicKeySize,
    MlDsa87SecretKeySize, MlDsa87SignatureSize,
  )

  # secp256k1 alone, as libp2p uses it (SHA-256 then ECDSA).
  let skKey = SkPrivateKey.random(benchRng)
  let skPub = skKey.getPublicKey()
  var skSig = skKey.sign(msgBody)
  let secpSignUs = medianMicros(iters):
    skSig = skKey.sign(msgBody)
  let secpVerifyUs = medianMicros(iters):
    doAssert skSig.verify(msgBody, skPub)

  # Hybrid signature and the whole record, for this build's scheme.
  var hybridKey = signer.privateKey
  let label = @[byte 1]
  var hybridSig =
    hybridSign(hybridKey, signer.publicKey, label, msgBody, benchRng).expect("sign")
  let hybridSignUs = medianMicros(iters):
    hybridSig =
      hybridSign(hybridKey, signer.publicKey, label, msgBody, benchRng).expect("sign")
  let hybridVerifyUs = medianMicros(iters):
    doAssert hybridVerify(signer.publicKey, label, msgBody, hybridSig).isOk
  hybridKey.clear()

  var record = signed
  let recordSignUs = medianMicros(iters):
    record = signer.signRecord(mixKey, [hopAddr], lifetime).expect("sign")
  let recordEncodeUs = medianMicros(iters):
    discard record.encode().expect("encode")
  let recordDecodeVerifyUs = medianMicros(iters):
    doAssert SignedMixRecord.decode(encoded).expect("decode").verify().isOk

  # Record size for other mix key sizes: everything but the key is the same.
  # The scheme-name field is counted with this build's name; another scheme's
  # name changes the total by the difference in name length.
  let addrBytes = hopAddr.bytes().len
  let sizeWithoutKey = encoded.len - MixPublicKeySize
  let rotationsPerDay = int(86400 div DefaultRotationInterval.seconds)
  proc sizeFor(keySize: int): JsonNode =
    %*{
      "mix_key_bytes": keySize,
      "record_bytes": sizeWithoutKey + keySize,
      "bytes_per_node_per_day": (sizeWithoutKey + keySize) * rotationsPerDay,
    }

  let res = %*{
    "option": "signed-mix-records",
    "sig_scheme": HybridSigName,
    "mix_key_scheme": MixKeySchemeName,
    "iterations": iters,
    "signed_message_bytes": msgBody.len,
    "mldsa65": mldsa65,
    "mldsa87": mldsa87,
    "secp256k1": {
      "public_key_bytes": 33,
      "signature_bytes": 64,
      "sign_us": round1(secpSignUs),
      "verify_us": round1(secpVerifyUs),
    },
    "hybrid": {
      "public_key_bytes": HybridPublicKeySize,
      "signature_bytes": HybridSignatureSize,
      "sign_us": round1(hybridSignUs),
      "verify_us": round1(hybridVerifyUs),
    },
    "record": {
      "address_bytes": addrBytes,
      "address": $hopAddr,
      "peer_id_bytes": 39,
      "encoded_bytes_this_build": encoded.len,
      "overhead_without_mix_key_bytes": sizeWithoutKey,
      "sign_us": round1(recordSignUs),
      "encode_us": round1(recordEncodeUs),
      "decode_and_verify_us": round1(recordDecodeVerifyUs),
      "validity_seconds": lifetime,
      "rotation_interval_seconds": DefaultRotationInterval.seconds,
      "records_per_node_per_day": rotationsPerDay,
      "by_mix_key": {
        "x25519_32": sizeFor(32),
        "xwing_1216": sizeFor(1216),
        "mlkem1024_1568": sizeFor(1568),
      },
    },
  }
  doAssert encoded.len == encodedSize([addrBytes])
  echo $res

main()
