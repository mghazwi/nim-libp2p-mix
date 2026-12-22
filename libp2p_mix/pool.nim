# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## Mix Node Pool Management
##
## This module provides an abstraction layer for managing mix node information.
## It encapsulates access to the peerStore's MixPubKeyBook, AddressBook, and KeyBook,
## providing a clean interface for the mix protocol to interact with mix node data.

import std/[sequtils, tables]
import chronos, chronicles, results
import nimcrypto/sha2
import libp2p/peerstore
import libp2p/peerid
import libp2p/multiaddress
import libp2p/peeraddrpolicy
import libp2p/wire
import libp2p/crypto/crypto
import libp2p/crypto/curve25519
import ./[mix_keys, mix_node, mix_record]
import ./pq/hybrid_sig
import ./multiaddr as mix_multiaddr

export mix_node.MixPubInfo
export mix_record.SignedMixRecord, mix_record.MixRecordError

logScope:
  topics = "mix_pool"

type MixPubKeyBook* = ref object of PeerBook[MixPublicKey]
  ## Tracks Curve25519 mix public keys per peer. Defined here so the mix
  ## package owns its peer-store extension and libp2p core stays free of
  ## mix-specific types.

func hopHost(maddr: MultiAddress): Opt[TransportAddress] =
  ## Returns the IP address and the port that a node dials to reach the hop
  ## address `maddr`, which for a circuit relay route is the relay's address.
  ## The result is none when the mix protocol does not support `maddr`.
  ## Mix protocol supports IPv4 addresses with TCP or QUIC-v1 transports,
  ## including circuit-relay addresses that use these transports.
  ## It is also none for port 0 and for a multicast or broadcast address, since
  ## no node can dial these.
  ## The wildcard address `0.0.0.0` is left to the policy, because local test nodes
  ## announce it and `publicHopAddressPolicy` refuses it.
  let transport = mix_multiaddr.getBaseTransport(maddr).valueOr:
    return Opt.none(TransportAddress)
  if not (TCP_IP4.match(transport) or QUIC_V1_IP4.match(transport)):
    return Opt.none(TransportAddress)
  let host = initTAddress(transport).valueOr:
    return Opt.none(TransportAddress)
  if host.port == Port(0) or host.isMulticast() or host.isBroadcast():
    return Opt.none(TransportAddress)
  Opt.some(host)

const publicHopAddressPolicy* = proc(maddr: MultiAddress): bool {.gcsafe, raises: [].} =
  ## Accepts a hop address that any node on the public network can dial, that is,
  ## an IPv4 address that the public network routes.
  ## A circuit relay route must go through a relay with such an address, while
  ## libp2p's `publicRoutableAddressPolicy` accepts a route through any relay.
  let host = hopHost(maddr).valueOr:
    return false
  host.isGlobal()

type
  SigKeyPin* = MDigest[256]
    ## SHA-256 of a peer's ML-DSA public key: what the pool remembers of the
    ## key it first accepted for the peer.

  SignedEntry = object ## What the pool keeps of the signed record in use for a peer.
    mixPubKey: MixPublicKey
    expiresAt: Moment ## The record's not-after on this node's monotonic clock

  SeqState = object
    seqNo: uint64
    digest: MDigest[256] ## SHA-256 of the encoded record with that number

func pinOf*(key: PqSigPublicKey): SigKeyPin =
  sha256.digest(key)

type MixNodePool* = ref object
  ## Manages mix node public information through the peerStore.
  ## This abstraction allows the mix protocol to interact with mix node data
  ## without directly coupling to peerStore implementation details.
  ##
  ## Future enhancements:
  ## - Peer scoring: Track node reliability, latency, and performance metrics
  ## - Pool maintenance: Automatic pruning of stale/unresponsive nodes
  peerStore: PeerStore
  hopAddressPolicy: PeerAddressPolicy
    ## Decides which addresses of a pool member can be its hop address, that is, the
    ## address that the previous node on a path dials.
  maxRecordAge: Opt[Duration]
  obtainedAt: Table[PeerId, Moment] ## When each MixPubKeyBook entry was last set
  requireSignedRecords: bool
    ## Only mix keys that arrived in a verified signed record are used.
  signedEntries: Table[PeerId, SignedEntry]
  sigKeyPins: Table[PeerId, SigKeyPin]
    ## Kept when a node is removed, so that a pin outlives pool membership.
  seqStates: Table[PeerId, SeqState] ## Highest record accepted per peer; kept likewise
  recordClockSkew: uint64

proc new*(
    T: typedesc[MixNodePool],
    peerStore: PeerStore,
    hopAddressPolicy: PeerAddressPolicy = defaultAddressPolicy,
    maxRecordAge: Opt[Duration] = Opt.none(Duration),
    requireSignedRecords: bool = false,
    recordClockSkew: uint64 = DefaultRecordClockSkew,
): T {.raises: [].} =
  ## Create a new MixNodePool instance backed by the given peerStore.
  ## A nil `hopAddressPolicy` is replaced by the default policy, which accepts any
  ## address, so the pool can call the policy without a nil check.
  ##
  ## With maxRecordAge, a node is left out once its MixPubKeyBook entry was
  ## last set longer ago, until it is set again (Mix Key Rotation spec §5).
  ## Entries already in the book count as never set.
  ##
  ## With requireSignedRecords, the pool only uses a mix key that came in a
  ## signed record accepted by `addSigned` and still inside its validity
  ## window: `add` of an unsigned `MixPubInfo` is refused, and a key written
  ## straight into the peer store's MixPubKeyBook is ignored. Without it
  ## (the default) unsigned and signed entries coexist, except that an
  ## unsigned entry cannot replace the mix key of a peer whose signing key is
  ## pinned.
  let policy = if hopAddressPolicy.isNil(): defaultAddressPolicy else: hopAddressPolicy
  let pool = T(
    peerStore: peerStore,
    hopAddressPolicy: policy,
    maxRecordAge: maxRecordAge,
    requireSignedRecords: requireSignedRecords,
    recordClockSkew: recordClockSkew,
  )
  if maxRecordAge.isSome:
    peerStore[MixPubKeyBook].addHandler(
      proc(peerId: PeerId) {.gcsafe, raises: [].} =
        if peerId in pool.peerStore[MixPubKeyBook]:
          pool.obtainedAt[peerId] = Moment.now()
        else:
          pool.obtainedAt.del(peerId)
    )
  pool

proc staleAt*(pool: MixNodePool, peerId: PeerId): Opt[Moment] {.raises: [].} =
  ## When the node's entry becomes too old, or none without maxRecordAge or an
  ## entry set since the pool was created. For a node added from a signed
  ## record this is also no later than the record's not-after.
  var res = Opt.none(Moment)
  if pool.maxRecordAge.isSome:
    pool.obtainedAt.withValue(peerId, obtainedAt):
      res = Opt.some(obtainedAt[] + pool.maxRecordAge.get())
  pool.signedEntries.withValue(peerId, entry):
    res = Opt.some(min(entry.expiresAt, res.get(entry.expiresAt)))
  res

proc staleAt*(
    pool: MixNodePool, peerIds: openArray[PeerId]
): Opt[Moment] {.raises: [].} =
  ## When the first of these nodes' entries becomes too old, or none if none of
  ## them has an age.
  var first = Opt.none(Moment)
  for peerId in peerIds:
    let staleAt = pool.staleAt(peerId).valueOr:
      continue
    first = Opt.some(min(staleAt, first.get(staleAt)))
  first

func requiresSignedRecords*(pool: MixNodePool): bool {.raises: [].} =
  pool.requireSignedRecords

proc hasSignedKey(
    pool: MixNodePool, peerId: PeerId, mixPubKey: MixPublicKey
): bool {.raises: [].} =
  ## Whether `mixPubKey` is the key of the signed record in use for `peerId`.
  pool.signedEntries.withValue(peerId, entry):
    return entry.mixPubKey == mixPubKey
  false

proc isFresh(pool: MixNodePool, peerId: PeerId, now: Moment): bool {.raises: [].} =
  var signed = false
  pool.signedEntries.withValue(peerId, entry):
    signed = true
    if now > entry.expiresAt:
      return false
  if pool.requireSignedRecords and
      not (signed and pool.hasSignedKey(peerId, pool.peerStore[MixPubKeyBook][peerId])):
    # No signed record, or the book entry is not the one the record gave.
    return false
  if pool.maxRecordAge.isNone:
    return true
  pool.obtainedAt.withValue(peerId, obtainedAt):
    return now <= obtainedAt[] + pool.maxRecordAge.get()
  false

func checksEveryEntry(pool: MixNodePool): bool {.raises: [].} =
  ## Whether listing the pool has to look at each entry's freshness.
  pool.maxRecordAge.isSome or pool.requireSignedRecords or pool.signedEntries.len > 0

proc store(pool: MixNodePool, info: MixPubInfo) =
  pool.peerStore[MixPubKeyBook][info.peerId] = info.mixPubKey

  # Add address if not already present.
  # Infinite confidence prevents the libp2p v2.0.0 1h auto-prune from
  # evicting mix node addresses we curated from discovery/static config.
  let existingAddrs = pool.peerStore[AddressBook][info.peerId]
  if info.multiAddr notin existingAddrs:
    pool.peerStore[AddressBook].set(
      info.peerId, existingAddrs & @[info.multiAddr], AddressConfidence.Infinite
    )

  # Only set key if peer has no key yet
  let existingKey = pool.peerStore[KeyBook][info.peerId]
  if existingKey.scheme != Secp256k1:
    pool.peerStore[KeyBook][info.peerId] =
      PublicKey(scheme: Secp256k1, skkey: info.libp2pPubKey)

proc tryAdd*(pool: MixNodePool, info: MixPubInfo): Result[void, MixRecordError] =
  ## Add a mix node from unsigned information.
  ## MixPubKeyBook entry is always updated.
  ## Address is added to AddressBook if not already present.
  ## KeyBook is only set if not already present (to avoid overwriting
  ## keys set by the Identify protocol).
  ##
  ## Refused when the pool requires signed records, and when the peer's
  ## signing key is pinned and `info` would change its mix key: once a peer is
  ## known to sign its records, nothing unsigned replaces its key.
  if pool.requireSignedRecords:
    return err(RecordUnsignedRefused)
  if info.peerId in pool.sigKeyPins and
      not pool.hasSignedKey(info.peerId, info.mixPubKey):
    return err(RecordUnsignedRefused)
  if not pool.hasSignedKey(info.peerId, info.mixPubKey):
    # The entry is no longer the signed one, so the signed record's expiry
    # no longer describes it.
    pool.signedEntries.del(info.peerId)
  pool.store(info)
  ok()

proc add*(pool: MixNodePool, info: MixPubInfo) =
  ## `tryAdd`, for callers that do not look at the outcome. A refusal is logged.
  let res = pool.tryAdd(info)
  if res.isErr:
    warn "Unsigned mix key not added", peerId = info.peerId, reason = $res.error

func toDuration(seconds: uint64): Duration =
  ## Saturates far below the range of Moment, so adding it to now is safe.
  const cap = 100'u64 * 365 * 24 * 3600
  chronos.seconds(int64(min(seconds, cap)))

proc addSigned*(
    pool: MixNodePool,
    signed: SignedMixRecord,
    now: uint64 = unixNow(),
    allowSigKeyChange: bool = false,
): Result[void, MixRecordError] =
  ## Add or update a mix node from a signed record. `now` is in Unix seconds.
  ## The record is accepted only if
  ## - it is inside its validity window,
  ## - its ML-DSA key is the one pinned for the peer, when one is pinned
  ##   (the first accepted record pins it; `allowSigKeyChange` replaces the pin),
  ## - its sequence number is not below the highest accepted for the peer, and
  ##   a record with the same number is the same record,
  ## - its PeerId is derived from its secp256k1 key, and both the secp256k1 and
  ##   the ML-DSA signature verify,
  ## - it has an address the mix protocol can encode as a hop address.
  ## Nothing is stored unless every check passes.
  ?signed.record.checkWindow(now, pool.recordClockSkew)

  let peerId = signed.record.peerId
  let pin = pinOf(signed.record.sigKey.pq)
  if not allowSigKeyChange:
    pool.sigKeyPins.withValue(peerId, pinned):
      if pinned[] != pin:
        return err(RecordSigKeyMismatch)

  let encoded = signed.encode().valueOr:
    return err(RecordMalformed)
  let digest = sha256.digest(encoded)
  var repeated = false
  pool.seqStates.withValue(peerId, state):
    if signed.record.seqNo < state.seqNo:
      return err(RecordRollback)
    if signed.record.seqNo == state.seqNo:
      if state.digest != digest:
        return err(RecordSeqConflict)
      repeated = true

  # The expensive check last, so that a stale or mispinned record costs little.
  ?signed.verifySignature()

  var usable = false
  for ma in signed.record.addrs:
    if mix_multiaddr.multiAddrToBytes(peerId, ma).isOk:
      usable = true
      break
  if not usable:
    return err(RecordNoHopAddress)

  pool.sigKeyPins[peerId] = pin
  pool.seqStates[peerId] = SeqState(seqNo: signed.record.seqNo, digest: digest)
  pool.signedEntries[peerId] = SignedEntry(
    mixPubKey: signed.record.mixPubKey,
    expiresAt: Moment.now() + toDuration(signed.record.notAfter - now),
  )
  if repeated and pool.peerStore[MixPubKeyBook][peerId] == signed.record.mixPubKey:
    # The same record again: nothing new was learned, so the entry's age (which
    # tracks how recently the key was obtained) is left alone.
    return ok()
  for ma in signed.record.addrs:
    pool.store(
      MixPubInfo.init(
        peerId, ma, signed.record.mixPubKey, signed.record.sigKey.classical
      )
    )
  ok()

proc addSigned*(
    pool: MixNodePool, encoded: openArray[byte], now: uint64 = unixNow()
): Result[void, MixRecordError] =
  ## Parse then add a record as received from the network.
  let signed = SignedMixRecord.decode(encoded).valueOr:
    debug "Malformed mix record", reason = error
    return err(RecordMalformed)
  pool.addSigned(signed, now)

proc sigKeyPin*(pool: MixNodePool, peerId: PeerId): Opt[SigKeyPin] {.raises: [].} =
  ## The pin for the peer's ML-DSA key, if any.
  pool.sigKeyPins.withValue(peerId, pin):
    return Opt.some(pin[])
  Opt.none(SigKeyPin)

proc pinSigKey*(pool: MixNodePool, peerId: PeerId, pin: SigKeyPin) {.raises: [].} =
  ## Pin a peer's ML-DSA key before any record from it is seen, from a source
  ## the application trusts (a bootstrap list, a signed directory, an
  ## out-of-band exchange). This is what protects the first contact.
  pool.sigKeyPins[peerId] = pin

proc pinSigKey*(pool: MixNodePool, peerId: PeerId, key: PqSigPublicKey) {.raises: [].} =
  pool.pinSigKey(peerId, pinOf(key))

proc unpinSigKey*(pool: MixNodePool, peerId: PeerId) {.raises: [].} =
  ## Forget the pin and the sequence number for a peer, so that its next record
  ## is treated as a first contact. The peer's current entry stays until it
  ## expires or is removed.
  pool.sigKeyPins.del(peerId)
  pool.seqStates.del(peerId)

proc add*(pool: MixNodePool, infos: seq[MixPubInfo]) =
  ## Add multiple mix nodes to the pool.
  for info in infos:
    pool.add(info)

proc remove*(pool: MixNodePool, peerId: PeerId): bool =
  ## Remove a mix node from the pool. Returns true if the node was present.
  ## Its signing key pin and highest sequence number are kept, so that
  ## removing a node does not let an old or re-keyed record back in.
  pool.signedEntries.del(peerId)
  pool.peerStore[MixPubKeyBook].del(peerId)
  # Preserve AddressBook/KeyBook entries used by other protocols.

type MixHop* = object ## A pool member that a path can use.
  info*: MixPubInfo
  addrBytes*: seq[byte] ## Its hop address, encoded for the Sphinx header.

proc hopAddressBytes(
    pool: MixNodePool, peerId: PeerId, maddr: MultiAddress
): Opt[seq[byte]] =
  ## Returns `maddr` encoded for the Sphinx header, or none if a path cannot use it
  ## as the hop address of `peerId`.
  if hopHost(maddr).isNone() or not pool.hopAddressPolicy(maddr):
    return Opt.none(seq[byte])
  mix_multiaddr.multiAddrToBytes(peerId, maddr).optValue()

proc getHop*(
    pool: MixNodePool, info: MixPubInfo, now: Moment = Moment.now()
): Opt[MixHop] {.raises: [].} =
  ## Validate an explicit destination with the same address policy as pool hops,
  ## without adding it to the pool or changing the peer store.
  # With rotation enabled, explicit routing must use a currently known key.
  # An address override must not refresh or bypass the key record's age.
  if pool.maxRecordAge.isSome and (
    not pool.isFresh(info.peerId, now) or
    pool.peerStore[MixPubKeyBook][info.peerId] != info.mixPubKey
  ):
    return Opt.none(MixHop)
  # When signed records are required, an explicit destination must name the
  # key of a signed record that is still valid.
  if pool.requireSignedRecords and
      not (
        pool.isFresh(info.peerId, now) and pool.hasSignedKey(
          info.peerId, info.mixPubKey
        )
      ):
    return Opt.none(MixHop)
  let addrBytes = pool.hopAddressBytes(info.peerId, info.multiAddr).valueOr:
    return Opt.none(MixHop)
  Opt.some(MixHop(info: info, addrBytes: addrBytes))

type HopAddress = tuple[multiAddr: MultiAddress, addrBytes: seq[byte]]
  ## A hop address together with its encoding for the Sphinx header.

proc selectHopAddress(pool: MixNodePool, peerId: PeerId): Opt[HopAddress] =
  ## Returns the first address of `peerId` that a path can use as its hop address.
  ## Direct addresses are tried before circuit relay routes, because a relayed
  ## connection has a time limit and a data limit, and a write past the data limit
  ## silently loses the packet.
  ## Within each group, the last dialed address is tried before the AddressBook.
  let lastDialedAddr = pool.peerStore[LastSeenOutboundBook][peerId]
  let storedAddrs = pool.peerStore[AddressBook][peerId]
  for relayed in [false, true]:
    if lastDialedAddr.isSome:
      let lastDialed = lastDialedAddr.get()
      if isCircuitRelayMA(lastDialed) == relayed:
        let addrBytes = pool.hopAddressBytes(peerId, lastDialed)
        if addrBytes.isSome:
          return Opt.some((lastDialed, addrBytes.get()))
    for maddr in storedAddrs:
      if isCircuitRelayMA(maddr) == relayed:
        let addrBytes = pool.hopAddressBytes(peerId, maddr)
        if addrBytes.isSome:
          return Opt.some((maddr, addrBytes.get()))
  Opt.none(HopAddress)

proc getHop*(
    pool: MixNodePool, peerId: PeerId, now: Moment = Moment.now()
): Opt[MixHop] {.raises: [].} =
  ## Get MixPubInfo for a peer together with its hop address already encoded for the
  ## Sphinx header, so that a path builder does not have to encode it again.
  ## Returns none if the peer is not in the pool, its entry is too old, or it has no
  ## key or no hop address.
  let mixPubKey = pool.peerStore[MixPubKeyBook][peerId]
  if mixPubKey == default(MixPublicKey) or not pool.isFresh(peerId, now):
    return Opt.none(MixHop)

  let pubKey = pool.peerStore[KeyBook][peerId]
  if pubKey.scheme != Secp256k1:
    return Opt.none(MixHop)

  let hopAddr = pool.selectHopAddress(peerId).valueOr:
    return Opt.none(MixHop)

  Opt.some(
    MixHop(
      info: MixPubInfo.init(peerId, hopAddr.multiAddr, mixPubKey, pubKey.skkey),
      addrBytes: hopAddr.addrBytes,
    )
  )

proc get*(
    pool: MixNodePool, peerId: PeerId, now: Moment = Moment.now()
): Opt[MixPubInfo] {.raises: [].} =
  ## Get MixPubInfo for a peer.
  ## Returns none if the peer is not in the pool, its entry is too old, or it has no
  ## key or no hop address.
  let hop = pool.getHop(peerId, now).valueOr:
    return Opt.none(MixPubInfo)
  Opt.some(hop.info)

proc peerIds*(
    pool: MixNodePool, now: Moment = Moment.now()
): seq[PeerId] {.raises: [].} =
  ## Get all peer IDs in the mix node pool, leaving out entries that are too old.
  if not pool.checksEveryEntry():
    return pool.peerStore[MixPubKeyBook].book.keys.toSeq()
  var peerIds: seq[PeerId]
  for peerId in pool.peerStore[MixPubKeyBook].book.keys:
    if pool.isFresh(peerId, now):
      peerIds.add(peerId)
  peerIds

proc len*(pool: MixNodePool, now: Moment = Moment.now()): int {.raises: [].} =
  ## Get the number of mix nodes in the pool, leaving out entries that are too
  ## old.
  if not pool.checksEveryEntry():
    return pool.peerStore[MixPubKeyBook].len
  var count = 0
  for peerId in pool.peerStore[MixPubKeyBook].book.keys:
    if pool.isFresh(peerId, now):
      count += 1
  count

proc countUsable*(pool: MixNodePool): int {.raises: [].} =
  ## Counts the pool members that a path can use, which means reading every member's
  ## hop address.
  pool.peerIds().countIt(pool.getHop(it).isSome())
