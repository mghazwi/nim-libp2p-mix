# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## The Outfox packet format (Piotrowska, Rial, Halpin et al., "Outfox: a Packet
## Format for a Layered Mixnet", arXiv 2412.19937), instantiated with the KEM
## of `pq/kem`, HMAC-SHA-256 as the KDF, AES-256-CTR + HMAC-SHA-256
## (encrypt-then-MAC) as the committing header AEAD and LIONESS as the payload
## cipher.
##
## A packet for hops N_0 .. N_{L-1} is (h_0, ep_0) with, for i = L-1 downto 0:
##
##   (c_i, shk_i)       = KEM.Enc(pk_i)
##   (s^h_i, s^p_i)     = KDF(shk_i, ctx = session id || c_i || pk_i)
##   (beta_i, gamma_i)  = AEAD.Enc(s^h_i, R_i || h_{i+1})        (h_L is empty)
##   h_i                = c_i || beta_i || gamma_i
##   ep_i               = SE.Enc(s^p_i, ep_{i+1})                 (ep_L = 0^k || m)
##
## Hop i decapsulates c_i, derives the keys, opens the AEAD (a failure means
## the packet is not for this key), and forwards (h_{i+1}, SE.Dec(s^p_i, ep_i)).
## The header loses one layer per hop: there is no filler and no padding.
##
## Replay protection is not part of Outfox; it is added here as in the Sphinx
## implementation this replaces: tag = SHA-256(shk), kept in the tag manager or
## in the matched mix key's replay table.

import results
import stew/ctops
import nimcrypto/[sha2, hmac, utils]
import ./[crypto, delay, key_rotation, lioness, mix_keys, serialization, tag_manager]
import ./pq/kem
import libp2p/crypto/crypto as libp2p_crypto

export PathLength

const
  SessionId = "libp2p-mix/outfox/v1/" & KemName
    ## The KDF context's session identifier: protocol, version and KEM scheme.
  HeaderEncLabel = "outfox header enc"
  HeaderMacLabel = "outfox header mac"
  PayloadLabel = "outfox payload"

type ProcessingStatus* = enum
  Exit
  Intermediate
  Reply
  Duplicate
  ReplayCacheFull
  InvalidMAC

type
  SymKey = array[SymKeySize, byte]

  LayerKeys = object ## The keys of one layer, all derived from its KEM secret.
    headerEnc: SymKey ## s^h, encryption half: AES-256-CTR key
    headerMac: SymKey ## s^h, authentication half: HMAC-SHA-256 key
    payload: SymKey ## s^p: LIONESS seed

proc wipe(keys: var LayerKeys) {.raises: [].} =
  burnMem(keys.headerEnc)
  burnMem(keys.headerMac)
  burnMem(keys.payload)

proc expandKey(prk: SymKey, label: string): SymKey {.raises: [].} =
  ## HKDF-Expand (RFC 5869) for one 32-byte output block.
  var ctx: HMAC[sha256]
  ctx.init(prk)
  ctx.update(label.toOpenArrayByte(0, label.high))
  ctx.update([1'u8])
  result = ctx.finish().data
  ctx.clear()

proc deriveLayerKeys(
    sharedSecret: KemSharedSecret, ciphertext: openArray[byte], publicKey: MixPublicKey
): LayerKeys {.raises: [].} =
  ## The paper's KDF(shk, ctx) with ctx = session id || c || pk, as HKDF-SHA-256:
  ## the context is hashed into the salt, the shared secret is the input key.
  var h: sha256
  h.init()
  h.update(SessionId.toOpenArrayByte(0, SessionId.high))
  h.update(ciphertext)
  h.update(publicKey)
  let salt = h.finish().data
  h.clear()
  var prk = sha256.hmac(salt, sharedSecret).data
  defer:
    burnMem(prk)
  LayerKeys(
    headerEnc: expandKey(prk, HeaderEncLabel),
    headerMac: expandKey(prk, HeaderMacLabel),
    payload: expandKey(prk, PayloadLabel),
  )

proc headerTag(keys: LayerKeys, beta: openArray[byte]): array[GammaSize, byte] =
  sha256.hmac(keys.headerMac, beta).data

proc headerCrypt(keys: LayerKeys, data: openArray[byte]): seq[byte] =
  ## AES-256-CTR with an all-zero IV. The key is used for this one header
  ## layer only, so no nonce is needed (the paper omits it as well).
  const zeroIv = default(array[AesIvSize, byte])
  aes_ctr(keys.headerEnc, zeroIv, data)

proc computeTag(sharedSecret: KemSharedSecret): Tag {.raises: [].} =
  ## Replay detection tag H(s), as in the Sphinx format (spec Section 8.6.1).
  sha256_hash(sharedSecret)

proc isZeros(data: openArray[byte], startIdx: int, endIdx: int): bool =
  doAssert 0 <= startIdx and endIdx < data.len and startIdx <= endIdx
  var acc = 0'u8
  for i in startIdx .. endIdx:
    acc = acc or data[i]
  acc == 0

proc payloadEncrypt(
    key: openArray[byte], payload: var seq[byte]
): Result[void, string] =
  var lion = Lioness.init(MixLionessScheme, key).valueOr:
    return err("LIONESS init error: " & $error)
  defer:
    lion.clear()
  lion.encrypt(payload).isOkOr:
    return err("LIONESS encrypt error: " & $error)
  ok()

proc payloadDecrypt(
    key: openArray[byte], payload: var seq[byte]
): Result[void, string] =
  var lion = Lioness.init(MixLionessScheme, key).valueOr:
    return err("LIONESS init error: " & $error)
  defer:
    lion.clear()
  lion.decrypt(payload).isOkOr:
    return err("LIONESS decrypt error: " & $error)
  ok()

proc buildHeader(
    publicKeys: openArray[MixPublicKey], routing: openArray[RoutingInfo], rng: Rng
): Result[tuple[header: Header, keys: seq[LayerKeys]], string] =
  ## Build h_0 and return every layer's keys. The caller wipes the keys.
  if publicKeys.len == 0:
    return err("No public keys provided")
  if publicKeys.len > PathLength:
    return err("At most " & $PathLength & " hops are supported")
  if routing.len != publicKeys.len:
    return err("Routing information does not match the number of hops")

  var
    keys = newSeq[LayerKeys](publicKeys.len)
    header: seq[byte]
    done = false
  defer:
    if not done:
      for layerKeys in keys.mitems:
        layerKeys.wipe()

  for i in countdown(publicKeys.high, 0):
    var encapsulated = kemEncaps(publicKeys[i], rng).valueOr:
      return err("Encapsulation to hop " & $i & " failed: " & error)
    keys[i] =
      deriveLayerKeys(encapsulated.sharedSecret, encapsulated.ciphertext, publicKeys[i])
    burnMem(encapsulated.sharedSecret)

    let
      beta = headerCrypt(keys[i], routing[i].serialize() & header)
      gamma = headerTag(keys[i], beta)
    header = @(encapsulated.ciphertext) & beta & @gamma

  done = true
  ok((header: Header.init(header), keys: move(keys)))

type
  ReplyCredential* = object
    ## What the issuer of a SURB keeps to recognise and open the reply (the
    ## paper's idsurb and sksurb).
    identifier: SURBIdentifier
    key: serialization.Key ## s^p of the last layer: the replier's key
    secret: seq[seq[byte]] ## s^p of the layers before it, in path order

  RawSurbReply* = object
    identifier*: SURBIdentifier
    encryptedPayload*: seq[byte]

func identifier*(credential: ReplyCredential): SURBIdentifier {.inline.} =
  credential.identifier

proc wipe*(credential: var ReplyCredential) =
  ## Clear retained reply secrets when their owner retires the credential.
  for secret in credential.secret.mitems:
    burnMem(secret)
  burnMem(credential.key)

proc `=destroy`(credential: var ReplyCredential) =
  credential.wipe()
  `=destroy`(credential.key)
  `=destroy`(credential.secret)

proc `=copy`(dst: var ReplyCredential, src: ReplyCredential) {.error.}
proc `=dup`(src: ReplyCredential): ReplyCredential {.error.}

proc surbIdHop(id: SURBIdentifier): Hop =
  ## The address field of a Reply layer: the SURB identifier, zero padded.
  var bytes = newSeq[byte](AddrSize)
  copyMem(addr bytes[0], unsafeAddr id[0], SurbIdLen)
  Hop.init(bytes)

proc createSURB*(
    publicKeys: openArray[MixPublicKey],
    delay: openArray[Delay],
    hops: openArray[Hop],
    id: SURBIdentifier,
    rng: Rng,
): Result[tuple[surb: SURB, credential: ReplyCredential], string] =
  ## Build a reply header over `hops`, the last of which is the issuer itself.
  ## The SURB is (first hop, h_0, s^p of the last layer); the credential keeps
  ## the identifier and every layer's payload key.
  if rng.isNil:
    return err("rng must not be nil")

  if id == default(SURBIdentifier):
    return err("id should be initialized")

  if hops.len != publicKeys.len or delay.len != publicKeys.len:
    return err("hops and delays must match the number of public keys")

  var routing: seq[RoutingInfo]
  for i in 0 ..< publicKeys.len:
    if i < publicKeys.high:
      routing.add(RoutingInfo.init(RoutingType.Forward, hops[i + 1], delay[i]))
    else:
      routing.add(RoutingInfo.init(RoutingType.Reply, surbIdHop(id), delay[i]))

  var built = buildHeader(publicKeys, routing, rng).valueOr:
    return err("Error in header generation: " & error)
  defer:
    for layerKeys in built.keys.mitems:
      layerKeys.wipe()

  var secret: seq[seq[byte]]
  for i in 0 ..< built.keys.high:
    secret.add(@(built.keys[i].payload))

  return ok(
    (
      surb: SURB(hop: hops[0], header: built.header, key: @(built.keys[^1].payload)),
      credential: ReplyCredential(
        identifier: id, key: @(built.keys[^1].payload), secret: move(secret)
      ),
    )
  )

proc useSURB*(surb: SURB, msg: Message): OutfoxPacket =
  ## The replier encrypts the payload once, with the key in the SURB (the last
  ## layer's payload key), and attaches the SURB's header. Inputs are
  ## structurally valid (|key| = 32, |payload| = PayloadSize >= 2*Mu), so the
  ## LIONESS calls cannot fail here (serialize already asserts the size).
  var delta = msg.serialize()
  payloadEncrypt(surb.key, delta).expect("LIONESS encrypt")
  OutfoxPacket.init(surb.header, delta)

proc recoverOutfoxReply*(
    credential: ReplyCredential, reply: RawSurbReply
): Result[seq[byte], string] =
  if credential.identifier != reply.identifier:
    return err("reply identifier does not match credential")

  # Independent, mutable buffer for in-place LIONESS.
  var delta = @(reply.encryptedPayload)
  if delta.len != PayloadSize:
    return err("reply payload must be exactly " & $PayloadSize & " bytes")

  # Each return hop before the last decrypted the payload once. Re-encrypt in
  # the reverse order, which leaves the replier's single encryption.
  for i in countdown(credential.secret.high, 0):
    ?payloadEncrypt(credential.secret[i], delta)

  # Remove the replier's encryption, made with the last layer's payload key.
  ?payloadDecrypt(credential.key, delta)

  # Verify the k-byte zero prefix so that a modified reply is rejected.
  if not delta.isZeros(0, k - 1):
    return err("reply payload integrity check failed")

  let deserializeMsg = Message.deserialize(delta).valueOr:
    return err("Message deserialization error: " & error)

  return ok(deserializeMsg)

proc wrapInOutfoxPacket*(
    msg: Message,
    publicKeys: openArray[MixPublicKey],
    delay: openArray[Delay],
    hop: openArray[Hop],
    destHop: Hop,
    rng: Rng,
): Result[OutfoxPacket, string] =
  ## Build a request packet. `hop[i]` is the address of the node holding
  ## `publicKeys[i]`; the last node delivers the message to `destHop` (an empty
  ## hop means the last node is the destination).
  if rng.isNil:
    return err("rng must not be nil")

  if hop.len != publicKeys.len or delay.len != publicKeys.len:
    return err("hops and delays must match the number of public keys")

  if msg.len != MessageSize:
    return err("Message must be exactly " & $MessageSize & " bytes")

  var routing: seq[RoutingInfo]
  for i in 0 ..< publicKeys.len:
    if i < publicKeys.high:
      routing.add(RoutingInfo.init(RoutingType.Forward, hop[i + 1], delay[i]))
    else:
      routing.add(RoutingInfo.init(RoutingType.Exit, destHop, delay[i]))

  var built = buildHeader(publicKeys, routing, rng).valueOr:
    return err("Error in header generation: " & error)
  defer:
    for layerKeys in built.keys.mitems:
      layerKeys.wipe()

  # ep_L = 0^k || m, then one LIONESS encryption per layer, innermost first.
  var delta = msg.serialize()
  for i in countdown(built.keys.high, 0):
    ?payloadEncrypt(built.keys[i].payload, delta)

  ok(OutfoxPacket.init(built.header, delta))

type ProcessedOutfoxPacket* = object
  case status*: ProcessingStatus
  of ProcessingStatus.Exit:
    destination*: Hop
    messageChunk*: seq[byte]
  of ProcessingStatus.Intermediate:
    nextHop*: Hop
    delay*: Delay
    serializedPacket*: seq[byte]
      ## The inner packet, one layer shorter. Pass it through `toWire`.
  of ProcessingStatus.Reply:
    id*: SURBIdentifier
    delta_prime*: seq[byte]
  else:
    discard

type HeaderParts = object
  ciphertext: KemCiphertext
  betaStart, betaEnd: int ## beta is header.bytes[betaStart ..< betaEnd]

proc splitHeader(header: Header): Result[HeaderParts, string] =
  if header.layers == 0:
    return err("Invalid header length")
  var parts =
    HeaderParts(betaStart: CiphertextSize, betaEnd: header.bytes.len - GammaSize)
  copyMem(addr parts.ciphertext[0], unsafeAddr header.bytes[0], CiphertextSize)
  ok(parts)

proc isMacValid(header: Header, parts: HeaderParts, keys: LayerKeys): bool =
  let expected =
    headerTag(keys, header.bytes.toOpenArray(parts.betaStart, parts.betaEnd - 1))
  CT.isEqual(expected, header.bytes.toOpenArray(parts.betaEnd, header.bytes.high))

proc peelLayer(
    header: Header, parts: HeaderParts, payload: seq[byte], keys: LayerKeys
): Result[ProcessedOutfoxPacket, string] {.raises: [].} =
  ## Remove one layer of an authenticated packet.
  if payload.len != PayloadSize:
    return err("Payload must be exactly " & $PayloadSize & " bytes")

  var plain =
    headerCrypt(keys, header.bytes.toOpenArray(parts.betaStart, parts.betaEnd - 1))
  let info = RoutingInfo.deserialize(plain.toOpenArray(0, RoutingInfoSize - 1)).valueOr:
    return err("Routing info deserialization error: " & error)
  let innerLen = plain.len - RoutingInfoSize

  case info.Kind
  of RoutingType.Forward:
    if innerLen == 0:
      return err("forward layer without an inner header")
    # `var` forces a real mutable copy, so the shared input payload is not mutated.
    var deltaPrime = payload
    ?payloadDecrypt(keys.payload, deltaPrime)
    var serialized = newSeqOfCap[byte](innerLen + PayloadSize)
    serialized.add(plain.toOpenArray(RoutingInfoSize, plain.high))
    serialized.add(deltaPrime)
    ok(
      ProcessedOutfoxPacket(
        status: Intermediate,
        nextHop: info.Addr,
        delay: info.Delay,
        serializedPacket: serialized,
      )
    )
  of RoutingType.Exit:
    if innerLen != 0:
      return err("exit layer with an inner header")
    var deltaPrime = payload
    ?payloadDecrypt(keys.payload, deltaPrime)
    if not deltaPrime.isZeros(0, k - 1):
      return err("payload integrity check failed")
    let msg = Message.deserialize(deltaPrime).valueOr:
      return err("Message deserialization error: " & error)
    ok(ProcessedOutfoxPacket(status: Exit, destination: info.Addr, messageChunk: msg))
  of RoutingType.Reply:
    if innerLen != 0:
      return err("reply layer with an inner header")
    # The reply was encrypted with this layer's payload key by the replier, and
    # the SURB's issuer removes that in recoverOutfoxReply: nothing to peel here.
    var id: SURBIdentifier
    copyMem(addr id[0], addr plain[1], SurbIdLen)
    ok(ProcessedOutfoxPacket(status: Reply, id: id, delta_prime: payload))

proc peelLayerIfNew(
    tagStatus: TagInsertStatus,
    header: Header,
    parts: HeaderParts,
    payload: seq[byte],
    keys: LayerKeys,
): Result[ProcessedOutfoxPacket, string] {.raises: [].} =
  ## Peel the layer only when the packet's tag was newly stored.
  case tagStatus
  of TagAlreadyPresent:
    ok(ProcessedOutfoxPacket(status: Duplicate))
  of TagCacheFull:
    ok(ProcessedOutfoxPacket(status: ReplayCacheFull))
  of TagAdded:
    peelLayer(header, parts, payload, keys)

proc checkReplay*(
    packet: OutfoxPacket, privateKey: MixPrivateKey, tm: var TagManager
): Result[tuple[isReplay: bool, sharedSecret: KemSharedSecret], string] =
  ## Check if a packet is a replay without doing full processing.
  ## Returns (isReplay, sharedSecret) so that the decapsulation is not repeated.
  ## The tag is not added until the header tag verifies in processOutfoxPacket.
  let parts = ?splitHeader(packet.Hdr)
  let s = ?kemDecaps(privateKey, parts.ciphertext)
  ok((isReplay: isTagSeen(tm, computeTag(s)), sharedSecret: s))

proc processOutfoxPacket*(
    packet: OutfoxPacket,
    privateKey: MixPrivateKey,
    publicKey: MixPublicKey,
    tm: var TagManager,
    sharedSecret: Opt[KemSharedSecret] = Opt.none(KemSharedSecret),
): Result[ProcessedOutfoxPacket, string] {.raises: [].} =
  ## Process a packet with one fixed key pair. `publicKey` is the node's own
  ## public key: it is part of the KDF context.
  let parts = ?splitHeader(packet.Hdr)

  var s = sharedSecret.valueOr:
    ?kemDecaps(privateKey, parts.ciphertext)
  defer:
    burnMem(s)

  let tag = computeTag(s)

  # A supplied sharedSecret comes from checkReplay, which has checked the tag.
  if sharedSecret.isNone and isTagSeen(tm, tag):
    return ok(ProcessedOutfoxPacket(status: Duplicate))

  var keys = deriveLayerKeys(s, parts.ciphertext, publicKey)
  defer:
    keys.wipe()

  if not isMacValid(packet.Hdr, parts, keys):
    return ok(ProcessedOutfoxPacket(status: InvalidMAC))

  # Atomically add the replay tag only after authentication succeeds.
  peelLayerIfNew(tm.tryAddTag(tag), packet.Hdr, parts, packet.Payload, keys)

type
  KeyMatchStatus* = enum
    NoKeyMatched
    KeyMatched
    KeyReplayed
    KeyTableFull

  KeyMatch* = object
    case status*: KeyMatchStatus
    of KeyMatched:
      key*: MixKey
      sharedSecret: KemSharedSecret
    else:
      discard

proc matchKey*(
    packet: OutfoxPacket, candidates: openArray[MixKey]
): Result[KeyMatch, string] {.raises: [].} =
  ## Find the candidate key the packet was built for, without storing its tag,
  ## trying the candidates in order and stopping at the first that has seen the
  ## packet or that it was built for (Mix Key Rotation spec §6). Destroyed keys
  ## never match. KeyTableFull means the packet was built for a key whose replay
  ## table is full (Mix Key Rotation spec §3.4). A KeyMatched packet is
  ## completed by `processOutfoxPacket(packet, match)`.
  ##
  ## Each candidate costs one decapsulation. Decapsulating with the wrong
  ## ML-KEM key does not fail (implicit rejection), so the header tag is what
  ## identifies the key; the KDF context also binds the key's public key.
  let parts = ?splitHeader(packet.Hdr)

  for key in candidates:
    if key.isDestroyed:
      continue
    var secret = ?key.decapsulate(parts.ciphertext)
    var keys = deriveLayerKeys(secret, parts.ciphertext, key.publicKey)
    defer:
      burnMem(secret)
      keys.wipe()

    if key.isTagSeen(computeTag(secret)):
      return ok(KeyMatch(status: KeyReplayed))
    if isMacValid(packet.Hdr, parts, keys):
      if key.isReplayTableFull:
        return ok(KeyMatch(status: KeyTableFull))
      return ok(KeyMatch(status: KeyMatched, key: key, sharedSecret: secret))
  ok(KeyMatch(status: NoKeyMatched))

proc wipe*(match: var KeyMatch) {.raises: [].} =
  ## Wipe the shared secret of a match that is not processed, and reset it to
  ## NoKeyMatched (Mix Key Rotation spec §3.3).
  if match.status == KeyMatched:
    burnMem(match.sharedSecret)
  match = KeyMatch(status: NoKeyMatched)

proc processOutfoxPacket*(
    packet: OutfoxPacket, match: var KeyMatch
): Result[ProcessedOutfoxPacket, string] {.raises: [].} =
  ## Complete a packet `matchKey` matched, storing its tag in the matched key's
  ## replay table. The match is consumed: its shared secret is wiped and its
  ## status reset to NoKeyMatched. The key's acceptance window is not rechecked.
  if match.status != KeyMatched:
    return err("Unmatched packet: " & $match.status)
  defer:
    burnMem(match.sharedSecret)
    match = KeyMatch(status: NoKeyMatched)

  let
    parts = ?splitHeader(packet.Hdr)
    key = match.key

  # The key can be destroyed between matchKey and this call.
  if key.isDestroyed:
    return err("Destroyed mix key")

  var keys = deriveLayerKeys(match.sharedSecret, parts.ciphertext, key.publicKey)
  defer:
    keys.wipe()

  # Rechecked so that a match applied to another packet stores no tag.
  if not isMacValid(packet.Hdr, parts, keys):
    return ok(ProcessedOutfoxPacket(status: InvalidMAC))

  peelLayerIfNew(
    key.addTag(computeTag(match.sharedSecret)), packet.Hdr, parts, packet.Payload, keys
  )
