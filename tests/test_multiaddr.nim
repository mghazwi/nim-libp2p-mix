# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import results
import libp2p_mix/[serialization, multiaddr]
import libp2p/[peerid, multiaddress]
import libp2p/crypto/crypto
import ./tools/[unittest, crypto]

template maddr(ma: string): MultiAddress =
  MultiAddress.init(ma).tryGet()

proc maddrConversionShouldFail(ma: string, msg: string) =
  test msg:
    let peerId = PeerId.random(rng()).expect("could not generate peerId")
    let ma = MultiAddress.init(ma).expect("could not initialize multiaddr")
    check:
      multiAddrToBytes(peerId, ma).isErr

suite "Utils tests":
  test "multiaddress conversion":
    let multiAddrs = [
      "/ip4/0.0.0.0/tcp/4242", "/ip4/10.0.0.1/tcp/1234",
      "/ip4/192.168.1.1/udp/8080/quic-v1",
      "/ip4/10.0.0.1/tcp/1234/p2p/16Uiu2HAmDHw4mwBdEjxjJPhrt8Eq1kvDjXAuwkqCmhNiz363AFV2/p2p-circuit",
      "/ip4/10.0.0.1/udp/1234/quic-v1/p2p/16Uiu2HAmDHw4mwBdEjxjJPhrt8Eq1kvDjXAuwkqCmhNiz363AFV2/p2p-circuit",
    ]

    for multiAddr in multiAddrs:
      let
        ma = maddr(multiAddr)
        peerId = PeerId.random(rng()).expect("could not generate peerId")
        multiAddrBytes = multiAddrToBytes(peerId, ma).expect("conversion failed")

      check multiAddrBytes.len == AddrSize

      let (dPeerId, deserializedMa) =
        bytesToMultiAddr(multiAddrBytes).expect("conversion failed")

      check:
        deserializedMa == ma
        dPeerId == peerId

  maddrConversionShouldFail("/ip4/0.0.0.0/tcp/4242/quic-v1/", "invalid protocol")

  maddrConversionShouldFail("/ip4/0.0.0.0", "invalid multiaddress format")

  maddrConversionShouldFail(
    "/ip4/0.0.0.0/tcp/4242/p2p-circuit", "invalid multiaddress format circuit relay"
  )

  maddrConversionShouldFail(
    "/ip4/0.0.0.0/tcp/4242/p2p/QmcycySVeRSftFQGM392xCqDh6UUbhSU9ykNpxrFBPX3gJ/p2p-circuit",
    "invalid peerId in circuit relay addr",
  )

  test "invalid address length":
    let invalidBytes = newSeq[byte](AddrSize - 1)
    check:
      bytesToMultiAddr(invalidBytes).isErr

  # PeerIds other than the 39-byte secp256k1 form (opt-in, `allowAnyPeerId`).

  proc peerIdOf(scheme: PKScheme): PeerId =
    PeerId.init(PrivateKey.random(scheme, rng()).expect("key")).expect("peerId")

  test "PeerId lengths by key type":
    check:
      peerIdOf(Secp256k1).data.len == 39 # identity multihash of a 37-byte key
      peerIdOf(Ed25519).data.len == 38 # identity multihash of a 36-byte key
      peerIdOf(RSA).data.len == 34 # SHA-256 multihash, as for any key over 42 bytes

  test "other PeerIds are refused unless allowed":
    let ma = maddr("/ip4/10.0.0.1/tcp/1234")
    for scheme in [Ed25519, RSA]:
      let peerId = peerIdOf(scheme)
      check:
        multiAddrToBytes(peerId, ma).isErr
        multiAddrToBytes(peerId, ma, allowAnyPeerId = true).isOk

  test "a 39-byte PeerId is encoded the same with and without allowAnyPeerId":
    let relayed = maddr(
      "/ip4/10.0.0.1/tcp/1234/p2p/16Uiu2HAmDHw4mwBdEjxjJPhrt8Eq1kvDjXAuwkqCmhNiz363AFV2/p2p-circuit"
    )
    let peerId = peerIdOf(Secp256k1)
    for ma in [maddr("/ip4/10.0.0.1/tcp/1234"), relayed]:
      check multiAddrToBytes(peerId, ma).expect("encode") ==
        multiAddrToBytes(peerId, ma, allowAnyPeerId = true).expect("encode")

  test "direct addresses round trip for every PeerId form":
    for scheme in [Secp256k1, Ed25519, RSA]:
      for multiAddr in ["/ip4/10.0.0.1/tcp/1234", "/ip4/192.168.1.1/udp/8080/quic-v1"]:
        let
          ma = maddr(multiAddr)
          peerId = peerIdOf(scheme)
          bytes = multiAddrToBytes(peerId, ma, allowAnyPeerId = true).expect("encode")
        check bytes.len == AddrSize
        let (dPeerId, dMa) = bytesToMultiAddr(bytes).expect("decode")
        check:
          dPeerId == peerId
          dMa == ma

  test "circuit relay addresses round trip for every pair of PeerId forms":
    for relayScheme in [Secp256k1, Ed25519, RSA]:
      for scheme in [Secp256k1, Ed25519, RSA]:
        let
          relayId = peerIdOf(relayScheme)
          peerId = peerIdOf(scheme)
          ma = maddr("/ip4/10.0.0.1/tcp/1234/p2p/" & $relayId & "/p2p-circuit")
          bytes = multiAddrToBytes(peerId, ma, allowAnyPeerId = true).expect("encode")
        check bytes.len == AddrSize
        let (dPeerId, dMa) = bytesToMultiAddr(bytes).expect("decode")
        check:
          dPeerId == peerId
          dMa == ma

  test "the address field has room for two 39-byte PeerIds but not two 44-byte ones":
    # ip4 + protocol + port take 7 bytes, so two PeerIds share AddrSize - 7.
    check:
      AddrSize - 7 >= 2 * 39
      AddrSize - 7 >= 44 + 39
      AddrSize - 7 < 2 * 44 # 44 = identity multihash of the largest inline key

  test "malformed PeerId lengths in an address are rejected":
    let peerId = peerIdOf(Secp256k1)
    let good =
      multiAddrToBytes(peerId, maddr("/ip4/10.0.0.1/tcp/1234")).expect("encode")
    block: # a length that runs past the field
      var bad = good
      bad[8] = 0x7f
      check bytesToMultiAddr(bad).isErr
    block: # no PeerId at all
      check bytesToMultiAddr(newSeq[byte](AddrSize)).isErr
    block: # an empty digest
      var bad = newSeq[byte](AddrSize)
      bad[0] = 10
      bad[6] = 1
      check bytesToMultiAddr(bad).isErr
    block: # stray bytes after the PeerId that are not a second PeerId
      var bad = good
      bad[AddrSize - 1] = 1
      check bytesToMultiAddr(bad).isErr
