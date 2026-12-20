//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import NIOCore
import NIOEmbedded
import XCTest

@testable import NIOSSH

/// Records reads and user events in arrival order.
private final class SequenceRecorder: ChannelInboundHandler {
    typealias InboundIn = SSHChannelData

    var sequence: [String] = []
    var bytes: [UInt8] = []

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let message = self.unwrapInboundIn(data)
        if case .byteBuffer(let buffer) = message.data {
            self.bytes.append(contentsOf: buffer.readableBytesView)
            self.sequence.append("data:\(buffer.readableBytes)")
        }
        context.fireChannelRead(data)
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let event = event as? ChannelEvent {
            self.sequence.append("event:\(event)")
        }
        context.fireUserInboundEventTriggered(event)
    }

    var strings: [String] {
        self.sequence
    }
}

private final class StringRecorder: ChannelInboundHandler {
    typealias InboundIn = SSHChannelData
    var strings: [String] = []
    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        if case .byteBuffer(let buffer) = self.unwrapInboundIn(data).data {
            self.strings.append(String(buffer: buffer))
        }
        context.fireChannelRead(data)
    }
}

/// Sits at the head of the parent pipeline. Once armed, the first write that carries a promise is still sent, but its
/// promise fails synchronously (as a write to a broken socket would).
private final class FailFirstPromisedWrite: ChannelOutboundHandler {
    typealias OutboundIn = Any
    var armed = false
    struct Injected: Error {}

    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        if self.armed, let promise = promise {
            self.armed = false
            context.write(data, promise: nil)
            promise.fail(Injected())
            return
        }
        context.write(data, promise: promise)
    }
}

private final class SwallowErrors: ChannelInboundHandler {
    typealias InboundIn = Any
    func errorCaught(context: ChannelHandlerContext, error: Error) {}
}

private final class DelayedSecondValidation: NIOSSHClientServerAuthenticationDelegate {
    var count = 0
    var held: EventLoopPromise<Void>?
    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        self.count += 1
        if self.count == 1 {
            validationCompletePromise.succeed(())
        } else {
            self.held = validationCompletePromise
        }
    }
}

final class RekeyEdgeCaseTests: XCTestCase {
    private var channel: BackToBackEmbeddedChannel!

    override func setUp() {
        self.channel = BackToBackEmbeddedChannel()
    }

    override func tearDown() {
        try? self.channel.finish()
        self.channel = nil
    }

    private func track(_ future: EventLoopFuture<Void>) -> NIOLoopBoundBox<Result<Void, Error>?> {
        let box = NIOLoopBoundBox<Result<Void, Error>?>(nil, eventLoop: future.eventLoop)
        future.whenComplete { box.value = $0 }
        return box
    }

    private func deliverQueued(from source: EmbeddedChannel, to destination: EmbeddedChannel) throws {
        self.channel.run()
        while let datum = try source.readOutbound(as: IOData.self) {
            try destination.writeInbound(datum)
        }
    }

    /// Leaves the client between its KEXINIT and NEWKEYS, server-initiated.
    private func serverStartsKeyExchange() throws {
        try XCTUnwrap(self.channel.serverSSHHandler)._rekey()
        try self.deliverQueued(from: self.channel.server, to: self.channel.client)
    }

    private func data(_ s: String) -> SSHChannelData {
        SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(string: s)))
    }

    // MARK: channel opened during a rekey

    func testChannelOpenedDuringKeyExchange() throws {
        try self.channel.configureWithHarness(TestHarness())
        try self.channel.activate()
        try self.channel.interactInMemory()
        _ = try self.channel.createNewChannel()
        try self.channel.interactInMemory()
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)

        try self.serverStartsKeyExchange()

        let errors = ErrorLoggingHandler()
        let created = self.channel.client.eventLoop.makePromise(of: Channel.self)
        var newChannel: Channel?
        self.channel.clientSSHHandler?.createChannel(created) { channel, _ in
            newChannel = channel
            return channel.eventLoop.makeCompletedFuture {
                try channel.pipeline.syncOperations.addHandler(errors)
            }
        }
        let child = try XCTUnwrap(newChannel)
        // Written before activation, must arrive after the open completes.
        let early = self.track(child.writeAndFlush(self.data("early")))
        self.channel.run()
        XCTAssertNil(early.value)

        try self.channel.interactInMemory()
        XCTAssertEqual(self.channel.activeServerChannels.count, 2)
        let createdBox = NIOLoopBoundBox<Bool?>(nil, eventLoop: child.eventLoop)
        created.futureResult.whenComplete { r in
            if case .success = r { createdBox.value = true } else { createdBox.value = false }
        }
        self.channel.run()
        XCTAssertEqual(createdBox.value, true)
        XCTAssertTrue(child.isActive)

        let recorder = StringRecorder()
        // Late-added recorder misses "early" if it already arrived; add before and check by another write.
        try XCTUnwrap(self.channel.activeServerChannels.dropFirst().first).pipeline.syncOperations.addHandler(recorder)
        let late = self.track(child.writeAndFlush(self.data("late")))
        try self.channel.interactInMemory()
        XCTAssertNoThrow(try XCTUnwrap(early.value).get())
        XCTAssertNoThrow(try XCTUnwrap(late.value).get())
        XCTAssertEqual(recorder.strings, ["late"])
        XCTAssertEqual(errors.errors.count, 0)
    }

    // MARK: EOF queued behind an exhausted window while a rekey runs

    private func assertEOFBehindWindowAcrossKeyExchange(serverStarts: Bool) throws {
        try self.channel.configureWithHarness(TestHarness())
        try self.channel.activate()
        try self.channel.interactInMemory()

        let client = try self.channel.createNewChannel()
        try client.setOption(ChannelOptions.allowRemoteHalfClosure, value: true).wait()
        try self.channel.interactInMemory()
        let server = try XCTUnwrap(self.channel.activeServerChannels.first)
        try server.setOption(ChannelOptions.allowRemoteHalfClosure, value: true).wait()
        try server.setOption(ChannelOptions.autoRead, value: false).wait()
        let recorder = SequenceRecorder()
        let serverErrors = ErrorLoggingHandler()
        let clientErrors = ErrorLoggingHandler()
        try server.pipeline.syncOperations.addHandlers([recorder, serverErrors])
        try client.pipeline.syncOperations.addHandler(clientErrors)

        let window = Constants.defaultMaximumChannelPacketSize * Constants.channelWindowSizePacketMultiple
        let total = window + 4096
        var payload = ByteBuffer()
        for i in 0..<total { payload.writeInteger(UInt8(truncatingIfNeeded: i &* 31 &+ 7)) }
        let expected = Array(payload.readableBytesView)

        let write = self.track(client.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(payload))))
        let eof = self.track(client.close(mode: .output))
        let secondEOF = self.track(client.close(mode: .output))
        try self.channel.interactInMemory()
        // The window is exhausted; 4096 bytes and EOF wait on the client child channel.
        XCTAssertNil(write.value)
        XCTAssertNil(eof.value)

        if serverStarts {
            try self.serverStartsKeyExchange()
        } else {
            try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
        }
        // The server reads everything, which produces window adjusts while one side is rekeying.
        server.read()
        try self.channel.interactInMemory()
        try server.setOption(ChannelOptions.autoRead, value: true).wait()
        server.read()
        try self.channel.interactInMemory()

        XCTAssertNoThrow(try XCTUnwrap(write.value).get())
        XCTAssertNoThrow(try XCTUnwrap(eof.value).get())
        // The duplicate EOF was queued behind the first one; it must fail, not reach the state machine.
        XCTAssertNotNil(secondEOF.value)
        if case .success = secondEOF.value { XCTFail("second EOF must fail") }
        XCTAssertEqual(recorder.bytes.count, total)
        XCTAssertTrue(recorder.bytes == expected, "payload corrupted or reordered")
        XCTAssertEqual(recorder.sequence.last, "event:inputClosed", "\(recorder.sequence.suffix(3))")
        XCTAssertEqual(recorder.sequence.filter { $0.hasPrefix("event:") }, ["event:inputClosed"])
        XCTAssertEqual(serverErrors.errors.count, 0)
        XCTAssertEqual(clientErrors.errors.count, 0)
        XCTAssertTrue(client.isActive)
        XCTAssertTrue(server.isActive)

        let closed = self.track(client.close())
        try self.channel.interactInMemory()
        XCTAssertNoThrow(try XCTUnwrap(closed.value).get())
    }

    func testEOFBehindWindowAcrossServerInitiatedKeyExchange() throws {
        try self.assertEOFBehindWindowAcrossKeyExchange(serverStarts: true)
    }

    func testEOFBehindWindowAcrossClientInitiatedKeyExchange() throws {
        try self.assertEOFBehindWindowAcrossKeyExchange(serverStarts: false)
    }

    // MARK: re-entrant write from a promise that fails during the drain

    func testWriteFromSynchronouslyFailedDrainWriteStaysBehindQueue() throws {
        try self.channel.configureWithHarness(TestHarness())
        let interceptor = FailFirstPromisedWrite()
        try self.channel.client.pipeline.syncOperations.addHandler(interceptor, position: .first)
        try self.channel.activate()
        try self.channel.interactInMemory()
        let client = try self.channel.createNewChannel()
        try self.channel.interactInMemory()
        let server = try XCTUnwrap(self.channel.activeServerChannels.first)
        let recorder = StringRecorder()
        try server.pipeline.syncOperations.addHandler(recorder)

        try self.serverStartsKeyExchange()

        let lateResult = NIOLoopBoundBox<Result<Void, Error>?>(nil, eventLoop: client.eventLoop)
        let lateData = self.data("late")
        client.writeAndFlush(self.data("A")).whenFailure { _ in
            client.writeAndFlush(lateData).whenComplete { lateResult.value = $0 }
        }
        let b = self.track(client.writeAndFlush(self.data("B")))
        let c = self.track(client.writeAndFlush(self.data("C")))
        self.channel.run()
        XCTAssertNil(b.value)
        interceptor.armed = true

        try self.channel.interactInMemory()
        XCTAssertFalse(interceptor.armed, "interceptor never fired")
        XCTAssertNoThrow(try XCTUnwrap(b.value).get())
        XCTAssertNoThrow(try XCTUnwrap(c.value).get())
        XCTAssertNoThrow(try XCTUnwrap(lateResult.value).get())
        XCTAssertEqual(recorder.strings, ["A", "B", "C", "late"])
    }

    // MARK: async host key validation during a rekey (future path), peer data arriving meanwhile

    func testEchoWhileHostKeyValidationOfRekeyIsPending() throws {
        let delegate = DelayedSecondValidation()
        var harness = TestHarness()
        harness.clientServerAuthDelegate = delegate
        try self.channel.configureWithHarness(harness)
        try self.channel.activate()
        try self.channel.interactInMemory()
        XCTAssertEqual(delegate.count, 1)

        let client = try self.channel.createNewChannel()
        let clientRecorder = StringRecorder()
        try client.pipeline.syncOperations.addHandler(clientRecorder)
        try self.channel.interactInMemory()
        let server = try XCTUnwrap(self.channel.activeServerChannels.first)
        let serverRecorder = StringRecorder()
        try server.pipeline.syncOperations.addHandler(serverRecorder)

        try XCTUnwrap(self.channel.serverSSHHandler)._rekey()
        try self.channel.interactInMemory()
        XCTAssertEqual(delegate.count, 2)
        let held = try XCTUnwrap(delegate.held)

        // The server has sent NEWKEYS and may send data. The client cannot answer yet.
        let s1 = self.track(server.writeAndFlush(self.data("s1")))
        let c1 = self.track(client.writeAndFlush(self.data("c1")))
        try self.channel.interactInMemory()
        let c2 = self.track(client.writeAndFlush(self.data("c2")))
        try self.channel.interactInMemory()
        XCTAssertNil(c1.value)
        XCTAssertNil(c2.value)
        XCTAssertEqual(serverRecorder.strings, [])

        held.succeed(())
        try self.channel.interactInMemory()
        XCTAssertNoThrow(try XCTUnwrap(s1.value).get())
        XCTAssertNoThrow(try XCTUnwrap(c1.value).get())
        XCTAssertNoThrow(try XCTUnwrap(c2.value).get())
        XCTAssertEqual(serverRecorder.strings, ["c1", "c2"])
        XCTAssertEqual(clientRecorder.strings, ["s1"])
    }

    // MARK: disconnect from the peer while writes are held

    func testPeerDisconnectDuringKeyExchangeFailsHeldWrites() throws {
        try self.channel.configureWithHarness(TestHarness())
        try self.channel.activate()
        try self.channel.interactInMemory()
        let client = try self.channel.createNewChannel()
        try self.channel.interactInMemory()

        try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
        let held = self.track(client.writeAndFlush(self.data("held")))
        self.channel.run()
        XCTAssertNil(held.value)

        try XCTUnwrap(self.channel.serverSSHHandler)._disconnect()
        try self.deliverQueued(from: self.channel.server, to: self.channel.client)
        self.channel.run()
        XCTAssertNotNil(held.value, "held write never completed after disconnect")
        if case .success = held.value { XCTFail("held write cannot succeed after disconnect") }
        while try self.channel.client.readOutbound(as: IOData.self) != nil {}
        while try self.channel.server.readOutbound(as: IOData.self) != nil {}
    }

    // MARK: passive close during a rekey: the reply CLOSE is held

    func testPeerCloseAnsweredDuringKeyExchange() throws {
        try self.channel.configureWithHarness(TestHarness())
        try self.channel.activate()
        try self.channel.interactInMemory()
        let client = try self.channel.createNewChannel()
        try self.channel.interactInMemory()
        let server = try XCTUnwrap(self.channel.activeServerChannels.first)

        // Server starts the exchange, then the client closes; the server must answer CLOSE only after NEWKEYS.
        try XCTUnwrap(self.channel.serverSSHHandler)._rekey()
        let closed = self.track(client.close())
        try self.deliverQueued(from: self.channel.client, to: self.channel.server)
        XCTAssertNil(closed.value)
        try self.channel.interactInMemory()
        XCTAssertNoThrow(try XCTUnwrap(closed.value).get())
        XCTAssertFalse(server.isActive)
        XCTAssertEqual(self.channel.activeServerChannels.count, 0)

        // And the connection still works.
        _ = try self.channel.createNewChannel()
        try self.channel.interactInMemory()
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
    }

    // MARK: channel id reuse: peer closes before seeing our KEXINIT, we reopen while our CLOSE is held

    func testChannelReopenedWhileCloseReplyIsHeld() throws {
        try self.channel.configureWithHarness(TestHarness())
        try self.channel.activate()
        try self.channel.interactInMemory()
        let client = try self.channel.createNewChannel()
        try self.channel.interactInMemory()
        let server = try XCTUnwrap(self.channel.activeServerChannels.first)

        try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
        // Server, not yet aware of the client's KEXINIT, closes.
        let serverClosed = self.track(server.close())
        try self.deliverQueued(from: self.channel.server, to: self.channel.client)
        self.channel.run()
        XCTAssertFalse(client.isActive, "client channel should be closed locally once it answered")

        let errors = ErrorLoggingHandler()
        var reopened: Channel?
        self.channel.clientSSHHandler?.createChannel { channel, _ in
            reopened = channel
            return channel.eventLoop.makeCompletedFuture {
                try channel.pipeline.syncOperations.addHandler(errors)
            }
        }
        let child = try XCTUnwrap(reopened)
        try self.channel.interactInMemory()
        XCTAssertNoThrow(try XCTUnwrap(serverClosed.value).get())
        XCTAssertTrue(child.isActive)
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
        let recorder = StringRecorder()
        try XCTUnwrap(self.channel.activeServerChannels.first).pipeline.syncOperations.addHandler(recorder)
        let w = self.track(child.writeAndFlush(self.data("x")))
        try self.channel.interactInMemory()
        XCTAssertNoThrow(try XCTUnwrap(w.value).get())
        XCTAssertEqual(recorder.strings, ["x"])
        XCTAssertEqual(errors.errors.count, 0)
    }

    // MARK: failure exits of a rekey with a write held

    func testHostKeyRejectedOnRekeyWithHeldWrite() throws {
        let delegate = DelayedSecondValidation()
        var harness = TestHarness()
        harness.clientServerAuthDelegate = delegate
        try self.channel.configureWithHarness(harness)
        let parentErrors = ErrorLoggingHandler()
        try self.channel.client.pipeline.syncOperations.addHandlers([parentErrors, SwallowErrors()])
        try self.channel.activate()
        try self.channel.interactInMemory()
        let client = try self.channel.createNewChannel()
        try self.channel.interactInMemory()

        try XCTUnwrap(self.channel.serverSSHHandler)._rekey()
        try self.channel.interactInMemory()
        let held = self.track(client.writeAndFlush(self.data("held")))
        self.channel.run()
        XCTAssertNil(held.value)

        struct Rejected: Error {}
        try XCTUnwrap(delegate.held).fail(Rejected())
        self.channel.run()
        // Without a pipeline that closes on errorCaught, the held write stays pending.
        XCTAssertNil(held.value, "the held write is still pending after the rekey failed")
        self.channel.client.close(promise: nil)
        self.channel.run()
        XCTAssertNotNil(held.value)
        if case .success = held.value { XCTFail("held write cannot succeed") }
        while try self.channel.client.readOutbound(as: IOData.self) != nil {}
        while try self.channel.server.readOutbound(as: IOData.self) != nil {}
    }

    func testInboundProtocolErrorDuringRekeyWithHeldWrite() throws {
        try self.channel.configureWithHarness(TestHarness())
        let parentErrors = ErrorLoggingHandler()
        try self.channel.client.pipeline.syncOperations.addHandlers([parentErrors, SwallowErrors()])
        try self.channel.activate()
        try self.channel.interactInMemory()
        let client = try self.channel.createNewChannel()
        try self.channel.interactInMemory()

        try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
        let held = self.track(client.writeAndFlush(self.data("held")))
        self.channel.run()
        XCTAssertNil(held.value)

        // Garbage instead of a packet: an absurd packet length.
        var garbage = ByteBuffer()
        garbage.writeRepeatingByte(0xFF, count: 64)
        XCTAssertNoThrow(try self.channel.client.writeInbound(garbage))
        self.channel.run()
        XCTAssertNil(held.value, "the held write is still pending after the inbound failure")
        self.channel.client.close(promise: nil)
        self.channel.run()
        XCTAssertNotNil(held.value)
        if case .success = held.value { XCTFail("held write cannot succeed") }
        while try self.channel.client.readOutbound(as: IOData.self) != nil {}
        while try self.channel.server.readOutbound(as: IOData.self) != nil {}
    }

    // MARK: many rekeys back-to-back with multiple channels opened/closed in between

    func testChurnOfChannelsAcrossRepeatedKeyExchanges() throws {
        try self.channel.configureWithHarness(TestHarness())
        try self.channel.activate()
        try self.channel.interactInMemory()

        for round in 0..<40 {
            let serverStarts = round % 2 == 0
            if serverStarts {
                try self.serverStartsKeyExchange()
            } else {
                try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
            }
            let errors = ErrorLoggingHandler()
            var opened: Channel?
            self.channel.clientSSHHandler?.createChannel { channel, _ in
                opened = channel
                return channel.eventLoop.makeCompletedFuture {
                    try channel.pipeline.syncOperations.addHandler(errors)
                }
            }
            let child = try XCTUnwrap(opened)
            let w = self.track(child.writeAndFlush(self.data("r\(round)")))
            let eof = self.track(child.close(mode: .output))
            let closed = self.track(child.close())
            try self.channel.interactInMemory()
            XCTAssertNotNil(w.value, "round \(round)")
            XCTAssertNotNil(eof.value, "round \(round)")
            XCTAssertNoThrow(try XCTUnwrap(closed.value).get(), "round \(round)")
            XCTAssertEqual(errors.errors.count, 0, "round \(round)")
            XCTAssertEqual(self.channel.activeServerChannels.count, 0, "round \(round)")
        }
    }
}
