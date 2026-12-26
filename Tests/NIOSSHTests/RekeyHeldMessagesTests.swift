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

/// Records everything a child channel receives, in order.
private final class TranscriptRecorder: ChannelInboundHandler {
    typealias InboundIn = SSHChannelData

    private(set) var transcript: [String] = []

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let read = self.unwrapInboundIn(data)
        if case .byteBuffer(let buffer) = read.data {
            self.transcript.append("\(read.type == .stdErr ? "stderr" : "data") \(String(buffer: buffer))")
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        switch event {
        case let event as SSHChannelRequestEvent.EnvironmentRequest:
            self.transcript.append("env \(event.name)")
        case let event as SSHChannelRequestEvent.ExitStatus:
            self.transcript.append("exit \(event.exitStatus)")
        case is ChannelSuccessEvent:
            self.transcript.append("success")
        case ChannelEvent.inputClosed:
            self.transcript.append("eof")
        default:
            break
        }
    }

    func channelInactive(context: ChannelHandlerContext) {
        self.transcript.append("inactive")
        context.fireChannelInactive()
    }
}

/// Writes as long as its channel is writable, as a relay of a large transfer does.
private final class WritableFiller: ChannelInboundHandler {
    typealias InboundIn = SSHChannelData

    static let chunk = 64 << 10
    private(set) var bytesWritten = 0
    private(set) var writabilityChanges: [Bool] = []
    var limit = Int.max

    func fill(_ channel: Channel) {
        while channel.isWritable, self.bytesWritten < self.limit {
            self.bytesWritten += Self.chunk
            let data = ByteBuffer(repeating: 1, count: Self.chunk)
            channel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(data)), promise: nil)
        }
    }

    func channelWritabilityChanged(context: ChannelHandlerContext) {
        self.writabilityChanges.append(context.channel.isWritable)
        self.fill(context.channel)
        context.fireChannelWritabilityChanged()
    }
}

/// Accepts the host key of the first key exchange and leaves later ones for the test to answer.
private final class HeldValidationDelegate: NIOSSHClientServerAuthenticationDelegate {
    private var accepted = false
    private(set) var held: EventLoopPromise<Void>?

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        if self.accepted {
            self.held = validationCompletePromise
        } else {
            self.accepted = true
            validationCompletePromise.succeed(())
        }
    }
}

/// Records the errors that reach the end of the connection's pipeline and keeps the connection open.
private final class ConnectionErrorRecorder: ChannelInboundHandler {
    typealias InboundIn = Any

    private(set) var errors: [NIOSSHError.ErrorType?] = []

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        self.errors.append((error as? NIOSSHError)?.type)
    }
}

/// Refuses every environment request.
private final class RequestRefuser: ChannelInboundHandler {
    typealias InboundIn = SSHChannelData

    private(set) var requests = 0

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is SSHChannelRequestEvent.EnvironmentRequest {
            self.requests += 1
            context.triggerUserOutboundEvent(ChannelFailureEvent(), promise: nil)
        }
    }
}

/// What `NIOSSHHandler` does with the connection protocol messages it may not send between its SSH_MSG_KEXINIT and its
/// SSH_MSG_NEWKEYS (RFC 4253 § 7.1).
final class RekeyHeldMessagesTests: XCTestCase {
    private var channel: BackToBackEmbeddedChannel!

    override func setUp() {
        self.channel = BackToBackEmbeddedChannel()
    }

    override func tearDown() {
        try? self.channel.finish()
        self.channel = nil
    }

    private func connect(_ harness: TestHarness = TestHarness()) throws {
        try self.channel.configureWithHarness(harness)
        try self.channel.activate()
        try self.channel.interactInMemory()
    }

    private func openChannel() throws -> (client: Channel, server: Channel) {
        let client = try self.channel.createNewChannel()
        try self.channel.interactInMemory()
        return (client, try XCTUnwrap(self.channel.activeServerChannels.last))
    }

    private func discardOutbound() throws {
        while try self.channel.client.readOutbound(as: IOData.self) != nil {}
        while try self.channel.server.readOutbound(as: IOData.self) != nil {}
    }

    private func data(_ string: String, _ type: SSHChannelData.DataType = .channel) -> SSHChannelData {
        SSHChannelData(type: type, data: .byteBuffer(ByteBuffer(string: string)))
    }

    private func results(of futures: [EventLoopFuture<Void>]) -> NIOLoopBoundBox<[Result<Void, Error>?]> {
        let box = NIOLoopBoundBox<[Result<Void, Error>?]>(
            Array(repeating: nil, count: futures.count),
            eventLoop: self.channel.client.eventLoop
        )
        for (index, future) in futures.enumerated() {
            future.whenComplete { box.value[index] = $0 }
        }
        return box
    }

    // MARK: Order

    func testEveryKindOfMessageIsHeldAndSentInOrder() throws {
        try self.connect()
        let (client, server) = try self.openChannel()
        let recorder = TranscriptRecorder()
        try server.pipeline.syncOperations.addHandler(recorder)
        try server.setOption(ChannelOptions.allowRemoteHalfClosure, value: true).wait()

        // The client's KEXINIT stays undelivered, so nothing but a held message can be waiting to be sent.
        try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
        let kexInit = try XCTUnwrap(try self.channel.client.readOutbound(as: IOData.self))

        let results = self.results(of: [
            client.triggerUserOutboundEvent(
                SSHChannelRequestEvent.EnvironmentRequest(wantReply: false, name: "A", value: "")
            ),
            client.writeAndFlush(self.data("1")),
            client.writeAndFlush(self.data("2", .stdErr)),
            client.triggerUserOutboundEvent(ChannelSuccessEvent()),
            client.writeAndFlush(self.data("3")),
            client.close(mode: .output),
            client.triggerUserOutboundEvent(SSHChannelRequestEvent.ExitStatus(exitStatus: 4)),
            client.close(),
        ])
        self.channel.run()
        XCTAssertEqual(results.value.filter { $0 != nil }.count, 0)
        XCTAssertNil(try self.channel.client.readOutbound(as: IOData.self), "sent before NEWKEYS")

        try self.channel.server.writeInbound(kexInit)
        try self.channel.interactInMemory()
        for (index, result) in results.value.enumerated() {
            XCTAssertNoThrow(try XCTUnwrap(result).get(), "operation \(index)")
        }
        XCTAssertEqual(
            recorder.transcript,
            ["env A", "data 1", "stderr 2", "success", "data 3", "eof", "exit 4", "inactive"]
        )
    }

    /// Each completed write writes the next one, so writes are made while held messages are released and flushed. There
    /// are two chains, so a callback can run while a write of the other chain still waits. Data arrives in the order in
    /// which it was written.
    func testWritesFromWriteCallbacksStayInOrderAcrossKeyExchanges() throws {
        try self.connect()
        let (client, server) = try self.openChannel()
        let recorder = TranscriptRecorder()
        try server.pipeline.syncOperations.addHandler(recorder)

        let failures = NIOLoopBoundBox(0, eventLoop: client.eventLoop)
        let written = NIOLoopBoundBox([Int](), eventLoop: client.eventLoop)
        @Sendable func write(_ number: Int, upTo end: Int) {
            guard number < end else { return }
            written.value.append(number)
            let data = SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(string: "\(number)")))
            client.writeAndFlush(data).whenComplete { result in
                if case .failure = result { failures.value += 1 }
                write(number + 2, upTo: end)
            }
        }

        for round in 0..<4 {
            if round % 2 == 0 {
                try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
            } else {
                try XCTUnwrap(self.channel.serverSSHHandler)._rekey()
                let kexInit = try XCTUnwrap(try self.channel.server.readOutbound(as: IOData.self))
                try self.channel.client.writeInbound(kexInit)
            }
            write(round * 10, upTo: (round + 1) * 10)
            write(round * 10 + 1, upTo: (round + 1) * 10)
            try self.channel.interactInMemory()
        }
        XCTAssertEqual(failures.value, 0)
        XCTAssertEqual(written.value.sorted(), Array(0..<40))
        XCTAssertEqual(recorder.transcript, written.value.map { "data \($0)" })
    }

    // MARK: Global requests

    /// A global request the peer sent before it saw our KEXINIT is answered after our NEWKEYS.
    func testReplyToGlobalRequestIsHeld() throws {
        try self.connect()
        let errors = ErrorLoggingHandler()
        try self.channel.client.pipeline.syncOperations.addHandler(errors)

        try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
        let server = try XCTUnwrap(self.channel.serverSSHHandler)
        let unknown = self.channel.server.eventLoop.makePromise(of: ByteBuffer?.self)
        server.sendGlobalRequestMessage(
            .init(wantReply: true, type: .unknown("keepalive@openssh.com", ByteBuffer())),
            promise: unknown
        )
        let forwarding = self.channel.server.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        server.sendTCPForwardingRequest(.listen(host: "", port: 0), promise: forwarding)

        let refusals = NIOLoopBoundBox(0, eventLoop: self.channel.server.eventLoop)
        for future in [unknown.futureResult.map { _ in () }, forwarding.futureResult.map { _ in () }] {
            future.whenFailure { error in
                if (error as? NIOSSHError)?.type == .globalRequestRefused { refusals.value += 1 }
            }
        }

        // The server's requests reach the client before the client's KEXINIT reaches the server.
        self.channel.run()
        while let datum = try self.channel.server.readOutbound(as: IOData.self) {
            try self.channel.client.writeInbound(datum)
        }
        XCTAssertEqual(refusals.value, 0)
        try self.channel.interactInMemory()
        XCTAssertEqual(refusals.value, 2)
        XCTAssertEqual(errors.errors.count, 0)

        // The connection still works.
        _ = try self.openChannel()
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
    }

    /// Our NEWKEYS may follow the peer's by any length of time, with nothing more to read after it. A global request
    /// made meanwhile must not wait for a read.
    func testGlobalRequestIsSentOnceADelayedKeyExchangeEnds() throws {
        let delegate = HeldValidationDelegate()
        var harness = TestHarness()
        harness.clientServerAuthDelegate = delegate
        try self.connect(harness)

        try XCTUnwrap(self.channel.serverSSHHandler)._rekey()
        try self.channel.interactInMemory()
        let held = try XCTUnwrap(delegate.held)

        let answer = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        let refused = NIOLoopBoundBox(false, eventLoop: self.channel.client.eventLoop)
        answer.futureResult.whenFailure { refused.value = ($0 as? NIOSSHError)?.type == .globalRequestRefused }
        self.channel.clientSSHHandler?.sendTCPForwardingRequest(.listen(host: "", port: 0), promise: answer)
        try self.channel.interactInMemory()
        XCTAssertFalse(refused.value)

        held.succeed(())
        try self.channel.interactInMemory()
        XCTAssertTrue(refused.value, "the request was not sent")
    }

    // MARK: Replies

    /// The peer may send any number of requests before its own KEXINIT, and each may ask for a reply. We hold 1024 of
    /// these replies. One more ends the connection's inbound processing.
    private func assertHeldRepliesAreLimited(_ sendRequest: (NIOSSHHandler, Channel) -> Void) throws {
        for count in [1024, 1025] {
            self.channel = BackToBackEmbeddedChannel()
            try self.connect()
            let errors = ConnectionErrorRecorder()
            try self.channel.client.pipeline.syncOperations.addHandler(errors)
            let (client, server) = try self.openChannel()
            let refuser = RequestRefuser()
            try client.pipeline.syncOperations.addHandler(refuser)

            try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
            let serverHandler = try XCTUnwrap(self.channel.serverSSHHandler)
            for _ in 0..<count {
                sendRequest(serverHandler, server)
            }
            self.channel.run()
            while let datum = try self.channel.server.readOutbound(as: IOData.self) {
                try self.channel.client.writeInbound(datum)
            }

            if count == 1024 {
                XCTAssertEqual(errors.errors, [])
                try self.channel.interactInMemory()
                // The connection still works, and the count starts again with the next key exchange.
                try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
                sendRequest(serverHandler, server)
                try self.channel.interactInMemory()
                XCTAssertEqual(errors.errors, [])
            } else {
                XCTAssertEqual(errors.errors, [.protocolViolation])
                let requests = refuser.requests
                server.triggerUserOutboundEvent(
                    SSHChannelRequestEvent.EnvironmentRequest(wantReply: true, name: "A", value: ""),
                    promise: nil
                )
                while let datum = try self.channel.server.readOutbound(as: IOData.self) {
                    try self.channel.client.writeInbound(datum)
                }
                XCTAssertEqual(refuser.requests, requests, "read on after the error")

                self.channel.client.close(promise: nil)
                self.channel.run()
                try self.discardOutbound()
            }
            try self.channel.finish()
        }
    }

    func testHeldRepliesToGlobalRequestsAreLimited() throws {
        try self.assertHeldRepliesAreLimited { handler, _ in
            handler.sendGlobalRequestMessage(
                .init(wantReply: true, type: .unknown("keepalive@openssh.com", ByteBuffer()))
            )
        }
    }

    func testHeldRepliesToForwardingRequestsAreLimited() throws {
        try self.assertHeldRepliesAreLimited { handler, _ in
            handler.sendTCPForwardingRequest(.listen(host: "", port: 0))
        }
    }

    func testHeldRepliesToChannelRequestsAreLimited() throws {
        try self.assertHeldRepliesAreLimited { _, channel in
            channel.triggerUserOutboundEvent(
                SSHChannelRequestEvent.EnvironmentRequest(wantReply: true, name: "A", value: ""),
                promise: nil
            )
        }
    }

    func testHeldRepliesToChannelOpensAreLimited() throws {
        try self.assertHeldRepliesAreLimited { handler, _ in
            handler.createChannel(nil, nil)
        }
    }

    // MARK: Writability

    /// A channel that writes while it is writable stops after about one window, and goes on after the exchange.
    func testWritingChannelStopsDuringKeyExchange() throws {
        try self.connect()
        let (client, server) = try self.openChannel()
        let recorder = ReadRecordingHandler()
        try server.pipeline.syncOperations.addHandler(recorder)
        let filler = WritableFiller()
        filler.limit = 32 << 20
        try client.pipeline.syncOperations.addHandler(filler)

        try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
        filler.fill(client)
        let window = Constants.defaultMaximumChannelPacketSize * Constants.channelWindowSizePacketMultiple
        XCTAssertLessThanOrEqual(filler.bytesWritten, window + WritableFiller.chunk)
        XCTAssertFalse(client.isWritable)

        try self.channel.interactInMemory()
        XCTAssertTrue(client.isWritable)
        XCTAssertEqual(filler.bytesWritten, filler.limit)
        XCTAssertEqual(recorder.reads.reduce(0) { $0 + $1.data.readableBytes }, filler.limit)
    }

    /// The window is the peer's choice and may be 4 GiB, and every channel has its own, so the connection limits what
    /// it holds as well.
    func testHeldBytesAreLimitedWhateverTheWindow() throws {
        var harness = TestHarness()
        harness.serverMaximumPacketSize = 16 << 20
        try self.connect(harness)
        let limit = Constants.defaultMaximumChannelPacketSize * Constants.channelWindowSizePacketMultiple

        var fillers: [(filler: WritableFiller, client: Channel)] = []
        for _ in 0..<3 {
            let (client, _) = try self.openChannel()
            let filler = WritableFiller()
            filler.limit = 3 * limit
            try client.pipeline.syncOperations.addHandler(filler)
            fillers.append((filler, client))
        }

        for round in 1...2 {
            try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
            let before = fillers.reduce(0) { $0 + $1.filler.bytesWritten }
            for (filler, client) in fillers {
                filler.limit = round * 3 * limit
                filler.fill(client)
            }
            let held = fillers.reduce(0) { $0 + $1.filler.bytesWritten } - before
            XCTAssertGreaterThan(held, limit)
            XCTAssertLessThanOrEqual(held, limit + WritableFiller.chunk)
            XCTAssertEqual(fillers.map(\.client.isWritable), [false, false, false])

            try self.channel.interactInMemory()
            XCTAssertEqual(fillers.map(\.client.isWritable), [true, true, true])
            for (filler, client) in fillers {
                filler.fill(client)
                XCTAssertEqual(filler.bytesWritten, filler.limit)
            }
            try self.channel.interactInMemory()
        }
        XCTAssertEqual(fillers.map(\.filler.writabilityChanges), Array(repeating: [false, true, false, true], count: 3))
    }

    // MARK: Ends of the connection

    /// Every write fails exactly once (a promise completed twice traps), and one made from a failed write's callback
    /// fails as well instead of waiting for a key exchange that cannot end.
    private func assertHeldWritesFail(when end: () throws -> Void) throws {
        try self.connect()
        let (client, _) = try self.openChannel()
        try XCTUnwrap(self.channel.clientSSHHandler)._rekey()

        let order = NIOLoopBoundBox([String](), eventLoop: client.eventLoop)
        for name in ["1", "2", "3"] {
            client.writeAndFlush(self.data(name)).whenFailure { _ in
                order.value.append(name)
                let retry = SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(string: name)))
                client.writeAndFlush(retry).whenFailure { _ in order.value.append("retry \(name)") }
            }
        }
        self.channel.run()
        XCTAssertEqual(order.value, [])

        try end()
        self.channel.run()
        XCTAssertEqual(order.value, ["1", "retry 1", "2", "retry 2", "3", "retry 3"])
        try self.discardOutbound()
    }

    func testHeldWritesFailWhenTheConnectionCloses() throws {
        try self.assertHeldWritesFail { self.channel.client.close(promise: nil) }
    }

    func testHeldWritesFailWhenThePeerDisconnects() throws {
        try self.assertHeldWritesFail {
            try XCTUnwrap(self.channel.serverSSHHandler)._disconnect()
            let disconnect = try XCTUnwrap(try self.channel.server.readOutbound(as: IOData.self))
            try self.channel.client.writeInbound(disconnect)
        }
    }
}
