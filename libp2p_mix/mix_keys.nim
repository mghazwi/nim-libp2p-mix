# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## The mix key types that the rest of the protocol (key ring, node pool, node
## info, path building) is written against. A packet format that uses another
## key type redefines them here; nothing outside the packet format should name
## a concrete key type.
##
## On this branch (KEM Sphinx) a mix key is a KEM key pair of the scheme chosen
## with `-d:mixKem=` (see `pq/kem`). The sender encapsulates to each hop's
## public key; a hop decapsulates the ciphertext in the header with its private
## key. See docs/pq-kem-sphinx.md.

{.push raises: [].}

import results
import nimcrypto/utils # burnMem
import libp2p/crypto/crypto
import ./pq/kem

export results

type
  MixPublicKey* = KemPublicKey ## A mix node's public key, as published.
  MixPrivateKey* = KemPrivateKey ## The matching private key (expanded form).
  MixCiphertext* = KemCiphertext ## What a sender puts in the header for one hop.
  MixSharedSecret* = KemSharedSecret
    ## The per-hop secret `s` all per-hop keys and the replay tag derive from.

const
  MixPublicKeySize* = sizeof(MixPublicKey)
  MixPrivateKeySize* = sizeof(MixPrivateKey)
  MixCiphertextSize* = sizeof(MixCiphertext)
  MixSharedSecretSize* = sizeof(MixSharedSecret)
  MixKeySchemeName* = KemName

proc generateMixKeyPair*(
    rng: Rng
): Result[tuple[privateKey: MixPrivateKey, publicKey: MixPublicKey], string] =
  ## Generate a mix key pair from `rng`.
  kemKeygen(rng)

proc isValidMixPublicKey*(publicKey: MixPublicKey): bool =
  ## Whether a sender can encapsulate to `publicKey`. Unlike an X25519 key, not
  ## every byte string of the right size is a KEM public key: ML-KEM requires
  ## the canonical encoding (FIPS 203 §7.2 modulus check), and the X25519
  ## baseline refuses low-order points. The check is a trial encapsulation with
  ## a fixed seed whose result is discarded.
  var seed: KemEncapsSeed
  var enc = kemEncapsDerand(publicKey, seed).valueOr:
    return false
  burnMem(enc.sharedSecret)
  true
