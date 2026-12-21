# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## The mix key types that the rest of the protocol (key ring, node pool, node
## info, path building) is written against.
##
## On this branch (Outfox packet format) a mix key is a KEM key pair of the
## scheme chosen with `-d:mixKem=` (see `pq/kem`): the sender encapsulates to a
## hop's public key, and the hop decapsulates with its private key.

{.push raises: [].}

import results
import libp2p/crypto/crypto
import ./pq/kem

export results

type
  MixPublicKey* = KemPublicKey ## A mix node's public key, as published.
  MixPrivateKey* = KemPrivateKey
    ## The matching private key, in expanded (decapsulation-ready) form.

const
  MixPublicKeySize* = sizeof(MixPublicKey)
  MixPrivateKeySize* = sizeof(MixPrivateKey)
  MixKeySchemeName* = KemName

proc generateMixKeyPair*(
    rng: Rng
): Result[tuple[privateKey: MixPrivateKey, publicKey: MixPublicKey], string] =
  ## Generate a mix key pair from `rng`.
  kemKeygen(rng)
