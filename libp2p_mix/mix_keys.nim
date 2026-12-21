# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## The mix key types that the rest of the protocol (key ring, node pool, node
## info, path building) is written against. A packet format that uses another
## key type (for example a KEM key from `pq/kem`) redefines them here; nothing
## outside the packet format should name a concrete key type.

{.push raises: [].}

import results
import libp2p/crypto/[crypto, curve25519]
import ./curve25519

export results

type
  MixPublicKey* = FieldElement ## A mix node's public key, as published.
  MixPrivateKey* = FieldElement ## The matching private key.

const
  MixPublicKeySize* = sizeof(MixPublicKey)
  MixPrivateKeySize* = sizeof(MixPrivateKey)
  MixKeySchemeName* = "x25519-nike"

proc generateMixKeyPair*(
    rng: Rng
): Result[tuple[privateKey: MixPrivateKey, publicKey: MixPublicKey], string] =
  ## Generate a mix key pair from `rng`.
  if rng.isNil:
    return err("rng must not be nil")
  let privateKey = Curve25519Key.random(rng)
  ok((privateKey, public(privateKey)))
