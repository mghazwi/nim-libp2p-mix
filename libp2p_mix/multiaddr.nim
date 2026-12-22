# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import results, sugar, sequtils, strutils
import ./serialization
import stew/endians2
import libp2p/[multicodec, multiaddress, peerid]

const
  PeerIdByteLen = 39 # secp256k1 identity-multihash PeerId length
  PeerIdOffset = 7 # ip4 (4) + protocol (1) + port (2)
  MultihashHeaderLen = 2
    # A PeerId is a multihash: a code and a digest length, one byte each for
    # every PeerId libp2p produces, then the digest.
  MinMultiAddrComponentLen = 2
  MaxMultiAddrComponentLen = 5 # quic + circuit relay

# TODO: Add support for ipv6, dns, dns4,  ws/wss/sni support

proc getBaseTransport*(
    multiAddr: MultiAddress
): Result[MultiAddress, string] {.raises: [].} =
  ## Extracts the base transport portion of a multiaddress, stripping any
  ## circuit-relay suffix (/p2p/<relay>/p2p-circuit).
  ## Returns the base address (e.g., /ip4/.../tcp/... or /ip4/.../udp/.../quic-v1).
  let sma = multiAddr.items().toSeq()

  if not (sma.len >= MinMultiAddrComponentLen and sma.len <= MaxMultiAddrComponentLen):
    return err("Invalid multiaddress format")

  let isCircuitRelay = ?multiAddr.contains(multiCodec("p2p-circuit")).mapErr(x => $x)
  let baseP2PEndIdx = if isCircuitRelay: 3 else: 1

  try:
    if sma.len - baseP2PEndIdx < 0:
      return err("Invalid multiaddress format")
    ok(sma[0 .. sma.len - baseP2PEndIdx].mapIt(it.tryGet()).foldl(a & b))
  except LPError as exc:
    err("Could not obtain base address: " & exc.msg)

func wellFormedPeerId(peerId: PeerId): bool =
  ## Whether the PeerId's own length byte gives its length, which is what lets
  ## `bytesToMultiAddr` find where it ends.
  peerId.data.len > MultihashHeaderLen and peerId.data[0] < 0x80 and
    peerId.data[1] < 0x80 and peerId.data.len == MultihashHeaderLen + int(
    peerId.data[1]
  )

proc multiAddrToBytes*(
    peerId: PeerId, multiAddr: MultiAddress, allowAnyPeerId: bool = false
): Result[seq[byte], string] {.raises: [].} =
  ## Encodes a hop address into the `AddrSize` bytes of a Sphinx routing block:
  ## ip4 (4), protocol (1), port (2), then one PeerId, or for a circuit relay
  ## route the relay's PeerId followed by the node's, then zero padding.
  ##
  ## By default only 39-byte secp256k1 PeerIds are accepted. With
  ## `allowAnyPeerId`, any PeerId is accepted that fits: each PeerId is written
  ## at its own length, and the decoder reads that length from the PeerId's
  ## multihash header. A 39-byte PeerId is encoded the same either way.
  var ma = multiAddr
  var res: seq[byte] = @[]

  let baseAddr = ?getBaseTransport(multiAddr)

  # Only IPV4 is supported
  let isCircuitRelay = ?ma.contains(multiCodec("p2p-circuit")).mapErr(x => $x)

  let isQuic = QUIC_V1_IP4.match(baseAddr)
  let isTCP = TCP_IP4.match(baseAddr)

  if not (isTCP or isQuic):
    return err("Unsupported protocol")

  # 4 bytes for the IP
  let ip = ?ma.getPart(multiCodec("ip4")).value().protoArgument().mapErr(x => $x)
  res.add(ip)

  var port: string
  if isQuic:
    res.add(1.byte) # Protocol byte
    let udpPortPart = ma.getPart(multiCodec("udp")).value()
    port = $udpPortPart
  elif isTCP:
    res.add(0.byte) # Protocol byte
    let tcpPortPart = ma.getPart(multiCodec("tcp")).value()
    port = $tcpPortPart
  let portNum = ?catch(port.split('/')[2].parseInt()).mapErr(x => x.msg)
  res.add(portNum.uint16.toBytesBE())

  if isCircuitRelay:
    let relayIdPart = ?ma.getPart(multiCodec("p2p")).mapErr(x => $x)
    let relayIdBytes = ?relayIdPart.protoArgument().mapErr(x => $x)
    let relayId = ?PeerId.init(relayIdBytes).mapErr(x => $x)
    if allowAnyPeerId:
      if not wellFormedPeerId(relayId):
        return err("unsupported relay PeerId encoding")
    elif relayId.data.len != PeerIdByteLen:
      return err("unsupported PeerId key type, only Secp256k1 keys are supported")
    res.add(relayId.data)

  # PeerID (39 bytes for a secp256k1 key)
  if allowAnyPeerId:
    if not wellFormedPeerId(peerId):
      return err("unsupported PeerId encoding")
  elif peerId.data.len != PeerIdByteLen:
    return err("Unsupported PeerId key type, only Secp256k1 keys are supported")
  res.add(peerId.data)

  if res.len > AddrSize:
    return err("Address must be <= " & $AddrSize & " bytes")

  return ok(res & newSeq[byte](AddrSize - res.len))

proc bytesToMultiAddr*(bytes: openArray[byte]): MaResult[(PeerId, MultiAddress)] =
  if bytes.len != AddrSize:
    return err("Address must be exactly " & $AddrSize & " bytes")

  let
    ip = bytes[0 .. 3].mapIt($it).join(".")
    protocol = if bytes[4] == 0: "tcp" else: "udp"
    quic = if bytes[4] == 1: "/quic-v1" else: ""
    port = uint16.fromBytesBE(bytes[5 .. 6])
    # Each PeerId is as long as its multihash header says: 39 bytes for a
    # secp256k1 key, 34 for a SHA-256 PeerId, and so on.
    peerId1Len = MultihashHeaderLen + int(bytes[PeerIdOffset + 1])
    peerId2Offset = PeerIdOffset + peerId1Len

  if bytes[PeerIdOffset] >= 0x80 or bytes[PeerIdOffset + 1] >= 0x80 or
      peerId1Len == MultihashHeaderLen or peerId2Offset > AddrSize:
    return err("Invalid PeerId length in address")

  let
    # peerId1 represents the circuit relay server addr if p2p-circuit addr, otherwise it's the node's actual peerId
    peerId1Bytes = bytes[PeerIdOffset ..< peerId2Offset]
    rest = bytes[peerId2Offset ..< AddrSize]
    hasRelay = rest.anyIt(it != 0)
    peerId2Len =
      if hasRelay and rest.len >= MultihashHeaderLen and rest[0] < 0x80 and
          rest[1] < 0x80:
        MultihashHeaderLen + int(rest[1])
      else:
        0
  if hasRelay and (peerId2Len <= MultihashHeaderLen or peerId2Len > rest.len):
    return err("Invalid PeerId length in address")
  let peerId2Bytes = rest[0 ..< peerId2Len]

  let ma = ?MultiAddress.init("/ip4/" & ip & "/" & protocol & "/" & $port & quic)

  return
    if hasRelay:
      # Has circuit relay address
      let relayIdMa = ?MultiAddress.init(multiCodec("p2p"), peerId1Bytes)
      let p2pCircuitMa = ?MultiAddress.init(multiCodec("p2p-circuit"))
      let peerId = ?PeerId.init(peerId2Bytes).mapErr(x => $x)
      ok((peerId, ?(ma & relayIdMa & p2pCircuitMa).catch().mapErr(x => x.msg)))
    else:
      let peerId = ?PeerId.init(peerId1Bytes).mapErr(x => $x)
      ok((peerId, ma))
