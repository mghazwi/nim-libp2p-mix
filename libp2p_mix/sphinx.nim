# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

## KEM Sphinx: the Sphinx packet format with the X25519 NIKE and its blinding
## replaced by a KEM (Katzenpost, eprint 2023/1960). The sender encapsulates
## to every hop's mix public key separately. The header starts with the
## ciphertext for the hop that receives it, and each hop's routing block
## carries the ciphertext for the next hop. See docs/pq-kem-sphinx.md.

import results
import stew/ctops
import nimcrypto/utils # burnMem
import
  ./[crypto, delay, key_rotation, lioness, mix_keys, serialization, tag_manager]
import ./pq/kem
import libp2p/crypto/crypto

const PathLength* = 3 # Path length (L) the protocol builds; headers allow 1 .. r

when PathLength > r:
  {.error: "-d:mixMaxHops is smaller than the path length the protocol builds".}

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

proc encapsulateToPath(
    publicKeys: openArray[MixPublicKey], rng: Rng
): Result[tuple[ciphertexts: seq[seq[byte]], secrets: seq[seq[byte]]], string] =
  ## One independent KEM encapsulation per hop. `ciphertexts[i]` is what hop i
  ## decapsulates with its mix private key to obtain `secrets[i]`, from which
  ## all of that hop's keys derive. Nothing links the ciphertexts of a path to
  ## each other, so there is nothing to blind from hop to hop.
  if publicKeys.len == 0:
    return err("No public keys provided")
  if publicKeys.len > r:
    return err("Path longer than the maximum of " & $r & " hops")

  var
    ciphertexts = newSeq[seq[byte]](publicKeys.len)
    s = newSeq[seq[byte]](publicKeys.len)
  # The secrets are moved out on success and wiped on every early return.
  defer:
    for hopSecret in s.mitems:
      burnMem(hopSecret)

  for i in 0 ..< publicKeys.len:
    # Fails for a public key that the KEM rejects (for ML-KEM, one that is not
    # the canonical encoding of a key), such as a corrupt pool record.
    var enc = kemEncaps(publicKeys[i], rng).valueOr:
      return err("Invalid mix public key for hop " & $i & ": " & error)
    ciphertexts[i] = @(enc.ciphertext)
    s[i] = @(enc.sharedSecret)
    burnMem(enc.sharedSecret)

  return ok((ciphertexts: ciphertexts, secrets: move(s)))

proc checkPathInputs(
    pathLen: int, delay: openArray[Delay], hops: openArray[Hop]
): Result[void, string] =
  if delay.len != pathLen:
    return err("Expected " & $pathLen & " delays, got " & $delay.len)
  if hops.len != pathLen:
    return err("Expected " & $pathLen & " hops, got " & $hops.len)
  ok()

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
  ## The filler is what the last hop finds at the end of its beta. Hop j
  ## decrypts `beta || 0^RoutingBlockSize` with a keystream of
  ## BetaSize + RoutingBlockSize bytes and passes on everything after the first
  ## RoutingBlockSize bytes, so each hop appends RoutingBlockSize bytes of its
  ## keystream and re-encrypts what the hops before it appended. After hop i - 1
  ## the filler is i * RoutingBlockSize bytes long and is the tail of the
  ## buffer that hop decrypted, which starts at keystream offset
  ## BetaSize + RoutingBlockSize - i * RoutingBlockSize.
  var filler: seq[byte] = @[] # Start with an empty filler string

  for i in 1 ..< s.len:
    # Derive AES key and IV
    var
      aes_key = deriveKey(AesKeyLabel, s[i - 1])
      iv = deriveIv(IvLabel, s[i - 1])
    defer:
      burnMem(aes_key)
      burnMem(iv)

    let zeroPadding = newSeq[byte](RoutingBlockSize)

    filler = aes_ctr_start_index(
      aes_key, iv, filler & zeroPadding, BetaSize - ((i - 1) * RoutingBlockSize)
    )

  return ok(filler)

proc computeBetaGamma(
    s: seq[seq[byte]],
    ciphertexts: seq[seq[byte]],
    hops: openArray[Hop],
    delay: openArray[Delay],
    destHop: Hop,
    id: SURBIdentifier,
    rng: Rng,
): Result[tuple[beta: seq[byte], gamma: seq[byte]], string] =
  ## Calculates the following elements:
  ## - Beta: The nested encrypted routing information. For each hop it encodes the next hop address, the forwarding delay, the integrity check Gamma for the next hop, the KEM ciphertext for the next hop, and the Beta for subsequent hops.
  ## - Gamma: A message authentication code computed over the hop's ciphertext and Beta using the session key the hop decapsulates. It ensures header integrity at each hop.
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
      # The last hop's beta is this block followed by the filler of
      # (sLen - 1) * RoutingBlockSize bytes, so the padding takes what remains
      # of BetaSize. Only its first k zero bytes identify the final hop. The
      # rest is random, so the final hop cannot infer the path length from the
      # offset of the filler.
      var padding = newSeq[byte](((r - sLen) * RoutingBlockSize) + k)
      if padding.len > k:
        rng.generate(padding.toOpenArray(k, padding.high))
      let destPadding = destBytes & delayBytes & @id & padding

      let aes = aes_ctr(beta_aes_key, beta_iv, destPadding)

      beta = aes & filler
    else:
      let routingInfo = RoutingInfo.init(
        hops[i + 1],
        delay[i],
        gamma,
        ciphertexts[i + 1],
        beta[0 .. RoutingInfoBetaSize - 1],
      )

      let serializedRoutingInfo = routingInfo.serialize()

      beta = aes_ctr(beta_aes_key, beta_iv, serializedRoutingInfo)

    doAssert beta.len == BetaSize
    # The MAC covers the ciphertext the hop receives as well as beta, as in
    # Katzenpost, so the whole header is authenticated explicitly.
    gamma = hmac(mac_key, ciphertexts[i] & beta)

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

  ?checkPathInputs(publicKeys.len, delay, hops)

  # Encapsulate to every hop of the return path
  var (ciphertexts, s) = encapsulateToPath(publicKeys, rng).valueOr:
    return err("Error in KEM encapsulation: " & error)
  # The secrets move into the reply credential, or are wiped on failure.
  defer:
    for hopSecret in s.mitems:
      burnMem(hopSecret)
  let alpha_0 = ciphertexts[0]

  # Compute beta and gamma
  let (beta_0, gamma_0) = computeBetaGamma(
    s, ciphertexts, hops, delay, Hop(), id, rng
  ).valueOr:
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

  if msg.len != MessageSize:
    return err("Message must be exactly " & $MessageSize & " bytes")
  ?checkPathInputs(publicKeys.len, delay, hop)

  # Encapsulate to every hop of the path
  var (ciphertexts, s) = encapsulateToPath(publicKeys, rng).valueOr:
    return err("Error in KEM encapsulation: " & error)
  defer:
    for hopSecret in s.mitems:
      burnMem(hopSecret)
  let alpha_0 = ciphertexts[0]

  # Compute beta and gamma
  let (beta_0, gamma_0) = computeBetaGamma(
    s, ciphertexts, hop, delay, destHop, default(SURBIdentifier), rng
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
  ## With a KEM, s is the decapsulated secret. It is a deterministic function of
  ## the ciphertext and the key, so a replayed header gives the same tag, and
  ## any other ciphertext gives an unrelated one.
  sha256_hash(sBytes)

proc toCiphertext(alpha: openArray[byte]): Result[MixCiphertext, string] {.raises: [].} =
  ## The header's first element as a KEM ciphertext. Only its size can be
  ## checked here: every byte string of the right size is a ciphertext that
  ## decapsulates to something.
  if alpha.len != MixCiphertextSize:
    return err(
      "Invalid KEM ciphertext size: " & $alpha.len & ", expected " & $MixCiphertextSize
    )
  var ct: MixCiphertext
  copyMem(addr ct[0], unsafeAddr alpha[0], MixCiphertextSize)
  ok(ct)

proc computeSharedSecret(
    ciphertext: MixCiphertext, privateKey: MixPrivateKey
): Result[MixSharedSecret, string] {.raises: [].} =
  ## Decapsulate. ML-KEM never fails on a ciphertext it was not sent (implicit
  ## rejection): the result is then a secret unrelated to the sender's, and the
  ## MAC check rejects the packet. The X25519 part of the `x25519` baseline
  ## does fail, on a low-order point.
  let s = kemDecaps(privateKey, ciphertext).valueOr:
    return err("Invalid KEM ciphertext: " & error)
  ok(s)

proc checkReplay*(
    sphinxPacket: SphinxPacket, privateKey: MixPrivateKey, tm: var TagManager
): Result[tuple[isReplay: bool, sharedSecret: MixSharedSecret], string] =
  ## Check if a Sphinx packet is a replay without doing full processing.
  ## Returns (isReplay, sharedSecret) so that the decapsulation is done once.
  ## The tag is not added until MAC verification succeeds in processSphinxPacket.
  let
    (header, _) = sphinxPacket.get()
    (alpha, _, _) = header.get()

  let ciphertext = ?toCiphertext(alpha)

  # Compute shared secret
  var s = ?computeSharedSecret(ciphertext, privateKey)
  defer:
    burnMem(s)

  # Compute tag as H(s) per spec
  let tag = computeTag(s)

  ok((isReplay: isTagSeen(tm, tag), sharedSecret: s))

proc isMacValid(alpha, beta, gamma, sBytes: seq[byte]): bool {.raises: [].} =
  var mac_key = deriveKey(MacKeyLabel, sBytes)
  defer:
    burnMem(mac_key)

  let expectedMac = hmac(mac_key, alpha & beta)
  # CT.isEqual compares only the shared prefix, so reject unequal lengths first.
  gamma.len == expectedMac.len and CT.isEqual(expectedMac, gamma)

proc peelLayer(
    beta, payload: seq[byte], sBytes: seq[byte]
): Result[ProcessedSphinxPacket, string] {.raises: [].} =
  ## Remove one layer of an authenticated packet, wiping everything derived from
  ## the shared secret (Mix Key Rotation spec §3.3).
  if beta.len != BetaSize:
    return err("Beta must be exactly " & $BetaSize & " bytes")
  if payload.len != PayloadSize:
    return err("Payload must be exactly " & $PayloadSize & " bytes")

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

  # Compute B: beta extended by one routing block of zeros, decrypted. The
  # extension turns into the keystream bytes that keep the next beta BetaSize
  # bytes long.
  let zeroPadding = newSeq[byte](RoutingBlockSize)
  let B = aes_ctr(beta_aes_key, beta_iv, beta & zeroPadding)

  # The last hop finds k zero bytes after the address, delay and SURB id. At an
  # intermediate hop these are the first k bytes of the next hop's ciphertext.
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

    let (address, delay, gamma_prime, alpha_prime, beta_prime) =
      routingInfo.getRoutingInfo()

    # The next header starts with the ciphertext the sender made for the next
    # hop. Unlike a blinded group element it is unrelated to the one this hop
    # received.
    let sphinxPkt = SphinxPacket.init(
      Header.init(alpha_prime, beta_prime, gamma_prime), delta_prime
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
    tagStatus: TagInsertStatus, beta, payload: seq[byte], sBytes: seq[byte]
): Result[ProcessedSphinxPacket, string] {.raises: [].} =
  ## Peel the layer only when the packet's tag was newly stored.
  case tagStatus
  of TagAlreadyPresent:
    ok(ProcessedSphinxPacket(status: Duplicate))
  of TagCacheFull:
    ok(ProcessedSphinxPacket(status: ReplayCacheFull))
  of TagAdded:
    peelLayer(beta, payload, sBytes)

proc processSphinxPacket*(
    sphinxPacket: SphinxPacket,
    privateKey: MixPrivateKey,
    tm: var TagManager,
    sharedSecret: Opt[MixSharedSecret] = Opt.none(MixSharedSecret),
): Result[ProcessedSphinxPacket, string] {.raises: [].} =
  let
    (header, payload) = sphinxPacket.get()
    (alpha, beta, gamma) = header.get()

  # Validate the ciphertext even when sharedSecret is supplied.
  let ciphertext = ?toCiphertext(alpha)

  var s = sharedSecret.valueOr:
    ?computeSharedSecret(ciphertext, privateKey)
  var sBytes = @s
  defer:
    burnMem(s)
    burnMem(sBytes)

  # Compute tag as H(s) per spec Section 8.6.1 Step 2
  let tag = computeTag(sBytes)

  # A supplied sharedSecret comes from checkReplay, which has checked the tag.
  if sharedSecret.isNone and isTagSeen(tm, tag):
    return ok(ProcessedSphinxPacket(status: Duplicate))

  # The MAC covers the ciphertext and beta. The ciphertext is also bound
  # through s: with any other ciphertext the hop derives another MAC key.
  if not isMacValid(alpha, beta, gamma, sBytes):
    return ok(ProcessedSphinxPacket(status: InvalidMAC))

  # Atomically add the replay tag only after authentication succeeds.
  peelLayerIfNew(tm.tryAddTag(tag), beta, payload, sBytes)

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
      sharedSecret: MixSharedSecret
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
  ##
  ## Decapsulating with a key the packet was not built for does not fail (ML-KEM
  ## implicit rejection); it gives a secret that is pseudorandom and specific to
  ## that key and ciphertext. So the MAC is what identifies the key, each
  ## candidate costs one decapsulation, and a wrong candidate's tag H(s) is
  ## never stored: nothing is written to a replay table here, and
  ## `processSphinxPacket` stores a tag only under the key whose MAC verified.
  let
    (header, _) = sphinxPacket.get()
    (alpha, beta, gamma) = header.get()

  let ciphertext = ?toCiphertext(alpha)

  for key in candidates:
    if key.isDestroyed:
      continue
    var secret = key.decapsulate(ciphertext).valueOr:
      return err("Invalid KEM ciphertext: " & error)
    var sBytes = @secret
    defer:
      burnMem(secret)
      burnMem(sBytes)

    if key.isTagSeen(computeTag(sBytes)):
      return ok(KeyMatch(status: KeyReplayed))
    if isMacValid(alpha, beta, gamma, sBytes):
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

proc processSphinxPacket*(
    sphinxPacket: SphinxPacket, match: var KeyMatch
): Result[ProcessedSphinxPacket, string] {.raises: [].} =
  ## Complete a packet `matchKey` matched, storing its tag in the matched key's
  ## replay table. The match is consumed: its shared secret is wiped and its
  ## status reset to NoKeyMatched. The key's acceptance window is not rechecked.
  if match.status != KeyMatched:
    return err("Unmatched packet: " & $match.status)
  defer:
    burnMem(match.sharedSecret)
    match = KeyMatch(status: NoKeyMatched)

  let
    (header, payload) = sphinxPacket.get()
    (alpha, beta, gamma) = header.get()
    key = match.key

  discard ?toCiphertext(alpha)

  # The key can be destroyed between matchKey and this call.
  if key.isDestroyed:
    return err("Destroyed mix key")

  var sBytes = @(match.sharedSecret)
  defer:
    burnMem(sBytes)

  # Rechecked so that a match applied to another packet stores no tag.
  if not isMacValid(alpha, beta, gamma, sBytes):
    return ok(ProcessedSphinxPacket(status: InvalidMAC))

  peelLayerIfNew(key.addTag(computeTag(sBytes)), beta, payload, sBytes)
