# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

import results
import stew/ctops
import nimcrypto/utils # burnMem
import
  ./[crypto, delay, key_rotation, lioness, mix_keys, serialization, tag_manager]
import libp2p/crypto/crypto

const PathLength* = 3 # Path length (L)
const PaddingLength = (((t + 1) * (r - PathLength)) + 1) * k

const
  # KDF domain-separation labels used in per-hop key derivation.
  AesKeyLabel = "aes_key" # header (beta) AES key
  IvLabel = "iv" # header (beta) AES IV
  MacKeyLabel = "mac_key" # per-hop MAC key
  PayloadEncKeyLabel = "payload_enc_key" # LIP-183 §4.3: payload delta_key domain

type ProcessingStatus* = enum
  Exit
  Intermediate
  Reply
  Duplicate
  ReplayCacheFull
  InvalidMAC

proc computeAlpha(
    publicKeys: openArray[MixPublicKey], rng: Rng
): Result[(seq[byte], seq[seq[byte]]), string] =
  ## Compute alpha, an ephemeral public value, and the secret shared with each
  ## hop. Each mix node uses its private key and the alpha it receives to derive
  ## the same secret, which is used to decrypt and process one layer of the
  ## packet, and blinds alpha before passing it on.
  ##
  ## With x the ephemeral private key and b_j the blinding factor hop j applies:
  ##   alpha_0 = x * G                       alpha_i = b_i-1 * alpha_i-1
  ##   raw_i   = b_i-1 * ... * b_0 * x * P_i
  ##   s_i     = combine(raw_i, alpha_i)     b_i = deriveBlinder(alpha_i, s_i)
  ## "*" is the hybrid action (`mix_keys.act`). CTIDH has no way to merge
  ## several private keys into one before acting, so raw_i costs i + 1 actions:
  ## L(L+1)/2 + L of them for a path of L hops (9 for L = 3).

  if publicKeys.len == 0:
    return err("No public keys provided")

  var
    s: seq[seq[byte]] = newSeq[seq[byte]](publicKeys.len)
    alpha: MixPublicKey
    blinders: seq[MixPrivateKey] = @[]
  # The blinders include the ephemeral private key, so they are wiped too. The
  # secrets in s are moved out on success and wiped on every early return.
  defer:
    for blinder in blinders.mitems:
      burnMem(blinder)
    for hopSecret in s.mitems:
      burnMem(hopSecret)

  var x = generateMixPrivateKey(rng).valueOr:
    return err("Ephemeral key generation error: " & error)
  blinders.add(x)
  burnMem(x)

  alpha = mixPublicKey(blinders[0])
  let alpha_0 = @alpha

  for i in 0 ..< publicKeys.len:
    if i > 0:
      alpha = act(alpha, blinders[i]).valueOr:
        return err("Alpha blinding error: " & error)

    # A hop key comes from the node directory, so it is checked like any
    # element received from someone else before private values act on it.
    var raw = validateMixElement(publicKeys[i]).valueOr:
      return err("Invalid public key " & $i & ": " & error)
    defer:
      burnMem(raw)
    for blinder in blinders:
      raw = act(raw, blinder).valueOr:
        return err("Invalid public key " & $i & ": " & error)

    var secret = combineSharedSecret(raw, alpha)
    defer:
      burnMem(secret)

    # The last hop does not forward alpha, so it has no blinding factor.
    if i < publicKeys.len - 1:
      var blinder = deriveBlinder(alpha, secret)
      blinders.add(blinder)
      burnMem(blinder)

    s[i] = @secret

  return ok((alpha_0, move(s)))

proc deriveKeyMaterial(keyName: string, s: seq[byte]): seq[byte] =
  @(keyName.toOpenArrayByte(0, keyName.high)) & s

proc deriveKey(label: string, sBytes: seq[byte]): seq[byte] {.raises: [].} =
  ## KDF over label and the shared secret, wiping the input that holds the secret.
  var material = deriveKeyMaterial(label, sBytes)
  defer:
    burnMem(material)
  material.kdf()

proc deriveIv(label: string, sBytes: seq[byte]): seq[byte] {.raises: [].} =
  ## As deriveKey, truncated to the AES-CTR IV size.
  var material = deriveKeyMaterial(label, sBytes)
  defer:
    burnMem(material)
  material.kdfIv()

proc isZeros(data: seq[byte], startIdx: int, endIdx: int): bool =
  doAssert 0 <= startIdx and endIdx < data.len and startIdx <= endIdx
  for i in startIdx .. endIdx:
    if data[i] != 0:
      return false
  return true

proc computeFillerStrings(s: seq[seq[byte]]): Result[seq[byte], string] =
  var filler: seq[byte] = @[] # Start with an empty filler string

  for i in 1 ..< s.len:
    # Derive AES key and IV
    var
      aes_key = deriveKey(AesKeyLabel, s[i - 1])
      iv = deriveIv(IvLabel, s[i - 1])
    defer:
      burnMem(aes_key)
      burnMem(iv)

    # Compute filler string
    let
      fillerLength = (t + 1) * k
      zeroPadding = newSeq[byte](fillerLength)

    filler = aes_ctr_start_index(
      aes_key, iv, filler & zeroPadding, (((t + 1) * (r - i)) + t + 2) * k
    )

  return ok(filler)

proc computeBetaGamma(
    s: seq[seq[byte]],
    hops: openArray[Hop],
    delay: openArray[Delay],
    destHop: Hop,
    id: SURBIdentifier,
    rng: Rng,
): Result[tuple[beta: seq[byte], gamma: seq[byte]], string] =
  ## Calculates the following elements:
  ## - Beta: The nested encrypted routing information. It encodes the next hop address, the forwarding delay, integrity check Gamma for the next hop, and the Beta for subsequent hops.
  ## - Gamma: A message authentication code computed over Beta using the session key derived from Alpha. It ensures header integrity at each hop.
  let sLen = s.len
  var
    beta: seq[byte]
    gamma: seq[byte]

  # Compute filler strings
  let filler = computeFillerStrings(s).valueOr:
    return err("Error in filler generation: " & error)

  for i in countdown(sLen - 1, 0):
    # Derive AES key, MAC key, and IV
    var
      beta_aes_key = deriveKey(AesKeyLabel, s[i])
      mac_key = deriveKey(MacKeyLabel, s[i])
      beta_iv = deriveIv(IvLabel, s[i])
    defer:
      burnMem(beta_aes_key)
      burnMem(mac_key)
      burnMem(beta_iv)

    # Compute Beta and Gamma
    if i == sLen - 1:
      let destBytes = destHop.serialize()
      let delayBytes = delay[i].toBytes()
      # Only the first k zero bytes identify the final hop. The rest is random,
      # so the final hop cannot infer the path length from the offset of the filler.
      var padding = newSeq[byte](PaddingLength)
      rng.generate(padding.toOpenArray(k, padding.high))
      let destPadding = destBytes & delayBytes & @id & padding

      let aes = aes_ctr(beta_aes_key, beta_iv, destPadding)

      beta = aes & filler
    else:
      let routingInfo = RoutingInfo.init(
        hops[i + 1], delay[i], gamma, beta[0 .. (((r * (t + 1)) - t) * k) - 1]
      )

      let serializedRoutingInfo = routingInfo.serialize()

      beta = aes_ctr(beta_aes_key, beta_iv, serializedRoutingInfo)

    gamma = hmac(mac_key, beta)

  return ok((beta: beta, gamma: gamma))

proc computeDelta(s: seq[seq[byte]], msg: Message): Result[seq[byte], string] =
  let sLen = s.len
  var delta: seq[byte]

  for i in countdown(sLen - 1, 0):
    # delta_key = KDF("payload_enc_key", s_i) is the LIONESS seed for this layer.
    var delta_key = sha256DomSepKdf(PayloadEncKeyLabel, s[i])
    defer:
      burnMem(delta_key)

    var lion = Lioness.init(MixLionessScheme, delta_key).valueOr:
      return err("LIONESS init error: " & $error)
    defer:
      lion.clear()

    # The exit layer starts from the plaintext (which already carries the k
    # zero-byte integrity prefix from serialize); inner layers re-encrypt the
    # previous delta. Each layer is one in-place LIONESS encryption.
    if i == sLen - 1:
      delta = msg.serialize()
    lion.encrypt(delta).isOkOr:
      return err("LIONESS encrypt error: " & $error)

  return ok(delta)

type
  ReplyCredential* = object
    identifier: SURBIdentifier
    key: serialization.Key
    secret: serialization.Secret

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

proc createSURB*(
    publicKeys: openArray[MixPublicKey],
    delay: openArray[Delay],
    hops: openArray[Hop],
    id: SURBIdentifier,
    rng: Rng,
): Result[tuple[surb: SURB, credential: ReplyCredential], string] =
  if rng.isNil:
    return err("rng must not be nil")

  if id == default(SURBIdentifier):
    return err("id should be initialized")

  # Compute alpha and shared secrets
  var (alpha_0, s) = computeAlpha(publicKeys, rng).valueOr:
    return err("Error in alpha generation: " & error)
  # The secrets move into the reply credential, or are wiped on failure.
  defer:
    for hopSecret in s.mitems:
      burnMem(hopSecret)

  # Compute beta and gamma
  let (beta_0, gamma_0) = computeBetaGamma(s, hops, delay, Hop(), id, rng).valueOr:
    return err("Error in beta and gamma generation: " & error)

  # Generate key
  var key = newSeqUninit[byte](SymKeySize)
  rng.generate(key)

  return ok(
    (
      surb: SURB(hop: hops[0], header: Header.init(alpha_0, beta_0, gamma_0), key: key),
      credential: ReplyCredential(identifier: id, key: key, secret: move(s)),
    )
  )

proc useSURB*(surb: SURB, msg: Message): SphinxPacket =
  # The reply sender encrypts the payload once, using the reply key k~
  # (surb.key) directly as the LIONESS seed (LIP-183 §6.2.2). Inputs are
  # structurally valid (|k~| = k >= kappa, |payload| = PayloadSize >= 2*Mu), so
  # the LIONESS calls cannot fail here (serialize already asserts the size).
  var delta = msg.serialize()
  var lion = Lioness.init(MixLionessScheme, surb.key).expect("LIONESS init")
  defer:
    lion.clear()
  lion.encrypt(delta).expect("LIONESS encrypt")

  return SphinxPacket.init(surb.header, delta)

proc recoverSphinxReply*(
    credential: ReplyCredential, reply: RawSurbReply
): Result[seq[byte], string] =
  if credential.identifier != reply.identifier:
    return err("reply identifier does not match credential")

  # Independent, mutable buffer for in-place LIONESS.
  var delta = @(reply.encryptedPayload)

  # LIP-183 §7.3 step 1: re-apply the §6.2.1 layered LIONESS *encryption* over the
  # return-path secrets (i = L-1 downto 0), reversing each return hop's
  # decryption so that only the reply sender's initial encryption remains.
  for i in countdown(credential.secret.len - 1, 0):
    var delta_key = sha256DomSepKdf(PayloadEncKeyLabel, credential.secret[i])
    defer:
      burnMem(delta_key)

    var lion = Lioness.init(MixLionessScheme, delta_key).valueOr:
      return err("LIONESS init error: " & $error)
    defer:
      lion.clear()
    lion.encrypt(delta).isOkOr:
      return err("LIONESS encrypt error: " & $error)

  # LIP-183 §7.3 step 2: remove the reply sender's initial encryption, which used
  # the reply key k~ as the LIONESS seed (LIP-183 §6.2.2).
  var lion = Lioness.init(MixLionessScheme, credential.key).valueOr:
    return err("LIONESS init error: " & $error)
  defer:
    lion.clear()
  lion.decrypt(delta).isOkOr:
    return err("LIONESS decrypt error: " & $error)

  # LIP-183 §7.3 step 3: verify the k-byte zero integrity prefix (mirrors the
  # forward-path exit check) before recovering the message, so a tampered reply
  # is rejected instead of silently returning a corrupted message.
  if not delta.isZeros(0, k - 1):
    return err("reply payload integrity check failed")

  let deserializeMsg = Message.deserialize(delta).valueOr:
    return err("Message deserialization error: " & error)

  return ok(deserializeMsg)

proc wrapInSphinxPacket*(
    msg: Message,
    publicKeys: openArray[MixPublicKey],
    delay: openArray[Delay],
    hop: openArray[Hop],
    destHop: Hop,
    rng: Rng,
): Result[SphinxPacket, string] =
  if rng.isNil:
    return err("rng must not be nil")

  # Compute alpha and shared secrets
  var (alpha_0, s) = computeAlpha(publicKeys, rng).valueOr:
    return err("Error in alpha generation: " & error)
  defer:
    for hopSecret in s.mitems:
      burnMem(hopSecret)

  # Compute beta and gamma
  let (beta_0, gamma_0) = computeBetaGamma(
    s, hop, delay, destHop, default(SURBIdentifier), rng
  ).valueOr:
    return err("Error in beta and gamma generation: " & error)

  # Compute delta
  let delta_0 = computeDelta(s, msg).valueOr:
    return err("Error in delta generation: " & error)

  # Serialize sphinx packet
  let sphinxPacket = SphinxPacket.init(Header.init(alpha_0, beta_0, gamma_0), delta_0)

  return ok(sphinxPacket)

type ProcessedSphinxPacket* = object
  case status*: ProcessingStatus
  of ProcessingStatus.Exit:
    destination*: Hop
    messageChunk*: seq[byte]
  of ProcessingStatus.Intermediate:
    nextHop*: Hop
    delay*: Delay
    serializedSphinxPacket*: seq[byte]
  of ProcessingStatus.Reply:
    id*: SURBIdentifier
    delta_prime*: seq[byte]
  else:
    discard

template extractSurbId(data: seq[byte]): SURBIdentifier =
  const startIndex = t * k
  const endIndex = startIndex + SurbIdLen - 1
  doAssert data.len > startIndex and endIndex < data.len
  var id: SURBIdentifier
  copyMem(addr id[0], addr data[startIndex], SurbIdLen)
  id

proc computeTag(sBytes: openArray[byte]): Tag {.raises: [].} =
  ## Compute replay detection tag as H(s) per spec Section 8.6.1 Step 2.
  sha256_hash(sBytes)

type HopSecret* = object
  ## The secret a hop shares with the sender of a packet, together with the
  ## alpha it was derived from. Validating alpha is not free with CTIDH, so a
  ## secret handed back to `processSphinxPacket` carries the element that was
  ## validated, and the packet's alpha only has to be compared with it.
  secret: MixSharedSecret
  alpha: MixPublicKey

func isUnset(s: HopSecret): bool =
  var acc = 0'u8
  for b in s.secret:
    acc = acc or b
  acc == 0

proc wipe*(s: var HopSecret) {.raises: [].} =
  burnMem(s.secret)
  burnMem(s.alpha)

proc computeHopSecret(
    alpha: openArray[byte], privateKey: MixPrivateKey
): Result[HopSecret, string] {.raises: [].} =
  ## Validate alpha and derive the hop's shared secret from it.
  let element = validateMixElement(alpha).valueOr:
    return err("Invalid alpha: " & error)
  # Low-order X25519 inputs collapse that half of the exchange to zero; `act`
  # rejects them after the multiplication, where it is observable.
  let secret = mixSharedSecret(element, privateKey).valueOr:
    return err("Invalid alpha: " & error)
  ok(HopSecret(secret: secret, alpha: element))

proc checkAlpha(
    alpha: openArray[byte], s: HopSecret
): Result[void, string] {.raises: [].} =
  ## A supplied secret is only good for the alpha it was derived from: that is
  ## the element that was validated, and the one that gets blinded.
  if s.isUnset():
    return err("Invalid shared secret: not set")
  if alpha.len != s.alpha.len or not CT.isEqual(alpha, s.alpha):
    return err("Invalid alpha: shared secret was derived from another alpha")
  ok()

proc checkReplay*(
    sphinxPacket: SphinxPacket, privateKey: MixPrivateKey, tm: var TagManager
): Result[tuple[isReplay: bool, sharedSecret: HopSecret], string] =
  ## Check if a Sphinx packet is a replay without doing full processing.
  ## Returns (isReplay, sharedSecret) to enable reuse of the expensive key
  ## agreement. The tag is not added until MAC verification succeeds in
  ## processSphinxPacket.
  let
    (header, _) = sphinxPacket.get()
    (alpha, _, _) = header.get()

  let s = ?computeHopSecret(alpha, privateKey)

  # Compute tag as H(s) per spec
  let tag = computeTag(s.secret)

  ok((isReplay: isTagSeen(tm, tag), sharedSecret: s))

proc isMacValid(beta, gamma, sBytes: seq[byte]): bool {.raises: [].} =
  var mac_key = deriveKey(MacKeyLabel, sBytes)
  defer:
    burnMem(mac_key)

  let expectedMac = hmac(mac_key, beta)
  # CT.isEqual compares only the shared prefix, so reject unequal lengths first.
  gamma.len == expectedMac.len and CT.isEqual(expectedMac, gamma)

proc peelLayer(
    beta, payload: seq[byte], alphaElement: MixPublicKey, sBytes: seq[byte]
): Result[ProcessedSphinxPacket, string] {.raises: [].} =
  ## Remove one layer of an authenticated packet, wiping everything derived from
  ## the shared secret (Mix Key Rotation spec §3.3).
  # Derive AES key and IV for the header (beta)
  var
    beta_aes_key = deriveKey(AesKeyLabel, sBytes)
    beta_iv = deriveIv(IvLabel, sBytes)

  # Decrypt one LIONESS layer of the payload. delta_key = KDF("payload_enc_key", s).
  var delta_key = sha256DomSepKdf(PayloadEncKeyLabel, sBytes)
  defer:
    burnMem(beta_aes_key)
    burnMem(beta_iv)
    burnMem(delta_key)
  # `var` forces a real mutable copy, so the shared input payload is not mutated.
  var delta_prime = payload
  var lion = Lioness.init(MixLionessScheme, delta_key).valueOr:
    return err("LIONESS init error: " & $error)
  defer:
    lion.clear()
  lion.decrypt(delta_prime).isOkOr:
    return err("LIONESS decrypt error: " & $error)

  # Compute B
  let zeroPadding = newSeq[byte]((t + 1) * k)
  let B = aes_ctr(beta_aes_key, beta_iv, beta & zeroPadding)

  # Older writers zeroed the entire padding. Both encodings start with k zeros.
  if B.isZeros((t + 1) * k, (t + 2) * k - 1):
    let hop = Hop.deserialize(B[0 .. AddrSize - 1]).valueOr:
      return err(error)

    if B.isZeros(AddrSize, ((t + 1) * k) - 1):
      if delta_prime.isZeros(0, k - 1):
        let msg = Message.deserialize(delta_prime).valueOr:
          return err("Message deserialization error: " & error)
        return ok(
          ProcessedSphinxPacket(
            status: Exit, destination: hop, messageChunk: msg[0 .. MessageSize - 1]
          )
        )
      else:
        return err("payload integrity check failed")
    elif B.isZeros(0, (t * k) - 1):
      return ok(
        ProcessedSphinxPacket(
          status: Reply, id: B.extractSurbId(), delta_prime: delta_prime
        )
      )
    else:
      return err("final hop is neither a forward exit nor a reply")
  else:
    # Extract routing information from B
    let routingInfo = RoutingInfo.deserialize(B).valueOr:
      return err("Routing info deserialization error: " & error)

    let (address, delay, gamma_prime, beta_prime) = routingInfo.getRoutingInfo()

    # Blind alpha for the next hop. alphaElement was validated before the
    # secret was derived from it, so the action needs no second validation.
    var secret: MixSharedSecret
    doAssert sBytes.len == secret.len
    copyMem(addr secret[0], unsafeAddr sBytes[0], secret.len)
    var blinder = deriveBlinder(alphaElement, secret)
    defer:
      burnMem(secret)
      burnMem(blinder)

    let alpha_prime = act(alphaElement, blinder).valueOr:
      return err("Alpha blinding error: " & error)

    # Serialize sphinx packet
    let sphinxPkt = SphinxPacket.init(
      Header.init(@alpha_prime, beta_prime, gamma_prime),
      delta_prime,
    )

    return ok(
      ProcessedSphinxPacket(
        status: Intermediate,
        nextHop: address,
        delay: delay,
        serializedSphinxPacket: sphinxPkt.serialize(),
      )
    )

proc peelLayerIfNew(
    tagStatus: TagInsertStatus,
    beta, payload: seq[byte],
    alphaElement: MixPublicKey,
    sBytes: seq[byte],
): Result[ProcessedSphinxPacket, string] {.raises: [].} =
  ## Peel the layer only when the packet's tag was newly stored.
  case tagStatus
  of TagAlreadyPresent:
    ok(ProcessedSphinxPacket(status: Duplicate))
  of TagCacheFull:
    ok(ProcessedSphinxPacket(status: ReplayCacheFull))
  of TagAdded:
    peelLayer(beta, payload, alphaElement, sBytes)

proc processSphinxPacket*(
    sphinxPacket: SphinxPacket,
    privateKey: MixPrivateKey,
    tm: var TagManager,
    sharedSecret: Opt[HopSecret] = Opt.none(HopSecret),
): Result[ProcessedSphinxPacket, string] {.raises: [].} =
  let
    (header, payload) = sphinxPacket.get()
    (alpha, beta, gamma) = header.get()

  # Alpha drives the blinding, so it is validated here unless the supplied
  # secret was derived from this very alpha (which validated it).
  var s: HopSecret
  defer:
    s.wipe()
  if sharedSecret.isSome:
    s = sharedSecret.get()
    ?checkAlpha(alpha, s)
  else:
    s = ?computeHopSecret(alpha, privateKey)

  var sBytes = @(s.secret)
  defer:
    burnMem(sBytes)

  # Compute tag as H(s) per spec Section 8.6.1 Step 2
  let tag = computeTag(sBytes)

  # A supplied sharedSecret comes from checkReplay, which has checked the tag.
  if sharedSecret.isNone and isTagSeen(tm, tag):
    return ok(ProcessedSphinxPacket(status: Duplicate))

  if not isMacValid(beta, gamma, sBytes):
    return ok(ProcessedSphinxPacket(status: InvalidMAC))

  # Atomically add the replay tag only after authentication succeeds.
  peelLayerIfNew(tm.tryAddTag(tag), beta, payload, s.alpha, sBytes)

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
      sharedSecret: HopSecret
    else:
      discard

proc matchKey*(
    sphinxPacket: SphinxPacket, candidates: openArray[MixKey]
): Result[KeyMatch, string] {.raises: [].} =
  ## Find the candidate key the packet was built for, without storing its tag,
  ## trying the candidates in order and stopping at the first that has seen the
  ## packet or that it was built for (Mix Key Rotation spec §6). Destroyed keys
  ## never match. KeyTableFull means the packet was built for a key whose replay
  ## table is full (Mix Key Rotation spec §3.4). A KeyMatched packet is
  ## completed by `processSphinxPacket(packet, match)`.
  let
    (header, _) = sphinxPacket.get()
    (alpha, beta, gamma) = header.get()

  # Validated once, whatever the number of candidate keys. Each candidate
  # then costs one key agreement (a CTIDH action).
  let alphaElement = validateMixElement(alpha).valueOr:
    return err("Invalid alpha: " & error)

  for key in candidates:
    if key.isDestroyed:
      continue
    var secret = key.sharedSecret(alphaElement).valueOr:
      return err("Invalid alpha: " & error)
    var sBytes = @secret
    defer:
      burnMem(secret)
      burnMem(sBytes)

    if key.isTagSeen(computeTag(sBytes)):
      return ok(KeyMatch(status: KeyReplayed))
    if isMacValid(beta, gamma, sBytes):
      if key.isReplayTableFull:
        return ok(KeyMatch(status: KeyTableFull))
      return ok(
        KeyMatch(
          status: KeyMatched,
          key: key,
          sharedSecret: HopSecret(secret: secret, alpha: alphaElement),
        )
      )
  ok(KeyMatch(status: NoKeyMatched))

proc wipe*(match: var KeyMatch) {.raises: [].} =
  ## Wipe the shared secret of a match that is not processed, and reset it to
  ## NoKeyMatched (Mix Key Rotation spec §3.3).
  if match.status == KeyMatched:
    match.sharedSecret.wipe()
  match = KeyMatch(status: NoKeyMatched)

proc processSphinxPacket*(
    sphinxPacket: SphinxPacket, match: var KeyMatch
): Result[ProcessedSphinxPacket, string] {.raises: [].} =
  ## Complete a packet `matchKey` matched, storing its tag in the matched key's
  ## replay table. The match is consumed: its shared secret is wiped and its
  ## status reset to NoKeyMatched. The key's acceptance window is not rechecked.
  if match.status != KeyMatched:
    return err("Unmatched packet: " & $match.status)
  defer:
    match.sharedSecret.wipe()
    match = KeyMatch(status: NoKeyMatched)

  let
    (header, payload) = sphinxPacket.get()
    (alpha, beta, gamma) = header.get()
    key = match.key

  # The key can be destroyed between matchKey and this call.
  if key.isDestroyed:
    return err("Destroyed mix key")

  var sBytes = @(match.sharedSecret.secret)
  defer:
    burnMem(sBytes)

  # Rechecked so that a match applied to another packet stores no tag.
  if not isMacValid(beta, gamma, sBytes):
    return ok(ProcessedSphinxPacket(status: InvalidMAC))

  # The MAC does not cover alpha. The match holds the alpha that was validated
  # and that the secret was derived from; the packet must carry that one, since
  # it is the element that gets blinded.
  ?checkAlpha(alpha, match.sharedSecret)

  peelLayerIfNew(
    key.addTag(computeTag(sBytes)), beta, payload, match.sharedSecret.alpha, sBytes
  )
