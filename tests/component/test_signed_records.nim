# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) Status Research & Development GmbH

{.used.}

import chronos, results, sequtils
import libp2p/[protocols/ping, switch]
import libp2p_mix
import libp2p_mix/[delay_strategy, key_rotation, mix_protocol, mix_record, pool]

import ../tools/[lifecycle, unittest, crypto]
import ../utils

type SignedNode = object
  node: MixProtocol
  signer: MixRecordSigner
  ring: Opt[MixKeyRing]

proc setupSignedNodes(
    numNodes: int,
    config = Opt.none(KeyRotationConfig),
    destReadBehavior = Opt.none(tuple[codec: string, callback: DestReadBehavior]),
): seq[SignedNode] =
  ## Nodes whose pools only take signed records. Nothing is in any pool yet.
  for mixNodeInfo in MixNodeInfo.generateRandomMany(numNodes, rng()):
    let ring =
      if config.isSome:
        Opt.some(MixKeyRing.new(config.get(), rng(), replayTableCapacity = 1024))
      else:
        Opt.none(MixKeyRing)
    let switch =
      createSwitch(mixNodeInfo.multiAddr, Opt.some(mixNodeInfo.libp2pPrivKey))
    let node = MixProtocol.new(
      mixNodeInfo,
      switch,
      delayStrategy = Opt.some(DelayStrategy(NoSamplingDelayStrategy.new(rng()))),
      keyRing = ring,
      requireSignedRecords = true,
    )
    if destReadBehavior.isSome():
      let (codec, callback) = destReadBehavior.get()
      node.registerDestReadBehavior(codec, callback)
    switch.mount(node)
    result.add(
      SignedNode(
        node: node,
        signer: MixRecordSigner.generate(mixNodeInfo.libp2pPrivKey, rng()).expect(
          "signer"
        ),
        ring: ring,
      )
    )

proc deliverTo(nodes: seq[SignedNode], sender: int): SignedMixRecordHandler =
  ## Stands in for the network: hands the encoded record of node `sender` to
  ## every other node, which parses and checks it.
  proc(record: SignedMixRecord) {.gcsafe, raises: [].} =
    let encoded = record.encode().expect("encode")
    for index, other in nodes:
      if index != sender:
        let res = other.node.nodePool.addSigned(encoded)
        doAssert res.isOk, "record refused: " & $res.error

proc exchangeRecords(nodes: seq[SignedNode]) =
  for index, entry in nodes:
    entry.node.onSignedMixRecord(entry.signer, nodes.deliverTo(index)).expect(
      "handler set"
    )

suite "Mix Protocol - Signed Mix Records":
  asyncTeardown:
    checkTrackers()

  asyncTest "nodes exchange signed records, then route a message":
    let signedNodes = setupSignedNodes(10)
    let nodes = signedNodes.mapIt(it.node)
    check nodes.allIt(it.nodePool.len == 0)
    signedNodes.exchangeRecords()
    check nodes.allIt(it.nodePool.countUsable() == 9)
    startAndDeferStop(nodes)

    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)

    let conn = nodes[0].toConnection(destNode.toMixDestination(), nrProto.codec).expect(
        "could not build connection"
      )
    let data = @[1.byte, 2, 3, 4, 5]
    await conn.writeLp(data)
    await conn.close()

    let receivedMsg = await nrProto.receivedMessages.get().wait(2.seconds)
    check:
      receivedMsg.data == data
      receivedMsg.connPeerId != nodes[0].switch.peerInfo.peerId

  asyncTest "a reply returns through a SURB between nodes with signed records":
    let signedNodes = setupSignedNodes(
      10, destReadBehavior = Opt.some((codec: PingCodec, callback: readExactly(32)))
    )
    let nodes = signedNodes.mapIt(it.node)
    signedNodes.exchangeRecords()
    startAndDeferStop(nodes)

    let (destNode, pingProto) = await setupDestNode(Ping.new(rng = rng()))
    defer:
      await stopDestNode(destNode)

    let conn = nodes[0]
      .toConnection(
        destNode.toMixDestination(),
        pingProto.codec,
        MixParameters(expectReply: Opt.some(true), numSurbs: Opt.some(byte(1))),
      )
      .expect("could not build connection")
    let response = await pingProto.ping(conn)
    await conn.close()
    check response != 0.seconds

  asyncTest "unsigned keys give a node that requires signed records no path":
    let signedNodes = setupSignedNodes(10)
    let nodes = signedNodes.mapIt(it.node)
    # Every node is told about every other node, without signatures.
    for index, node in nodes:
      for otherIndex, other in nodes:
        if index != otherIndex:
          node.nodePool.add(other.localMixPubInfo().expect("info"))
    check nodes.allIt(it.nodePool.len == 0)
    startAndDeferStop(nodes)

    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)

    let conn = nodes[0].toConnection(destNode.toMixDestination(), nrProto.codec).expect(
        "could not build connection"
      )
    expect LPStreamError:
      await conn.writeLp(@[1.byte, 2, 3])
    await conn.close()
    check not await nrProto.receivedMessages.get().withTimeout(300.milliseconds)

  asyncTest "rotating nodes publish a signed record per key, and messages keep flowing":
    let config = KeyRotationConfig
      .init(
        rotationInterval = 1.seconds,
        graceWindow = 3.seconds,
        replacedRecordLifetime = ZeroDuration,
        maxTransit = 100.milliseconds,
      )
      .expect("fast rotation config")
    let signedNodes = setupSignedNodes(10, config = Opt.some(config))
    let nodes = signedNodes.mapIt(it.node)
    let rings = signedNodes.mapIt(it.ring.get())
    signedNodes.exchangeRecords()
    check nodes.allIt(it.nodePool.len == 0) # no keys before start
    startAndDeferStop(nodes)
    check nodes.allIt(it.nodePool.countUsable() == 9)
    let first = rings.mapIt(it.currentPublicKey())

    let (destNode, nrProto) = await setupDestNode(NoReplyProtocol.new())
    defer:
      await stopDestNode(destNode)

    proc sendOne(data: seq[byte]) {.async.} =
      let conn = nodes[0]
        .toConnection(destNode.toMixDestination(), nrProto.codec)
        .expect("could not build connection")
      await conn.writeLp(data)
      await conn.close()
      let receivedMsg = await nrProto.receivedMessages.get().wait(2.seconds)
      check receivedMsg.data == data

    await sendOne(@[1.byte])

    # After every node rotated, each pool holds the new keys, which reached it
    # only as signed records.
    checkUntilTimeout:
      toSeq(0 ..< rings.len).allIt(rings[it].currentPublicKey() != first[it])
    for index, node in nodes:
      for otherIndex, ring in rings:
        if index != otherIndex:
          let info = node.nodePool.get(nodes[otherIndex].switch.peerInfo.peerId)
          check:
            info.isSome
            Opt.some(info.get().mixPubKey) != first[otherIndex]
    await sendOne(@[2.byte])
