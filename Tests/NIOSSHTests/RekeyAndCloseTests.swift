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

/// How child channel writes held during a key exchange combine with closing the channel, sending EOF and losing the
/// connection.
final class RekeyAndCloseTests: XCTestCase {
    private var channel: BackToBackEmbeddedChannel!

    override func setUp() {
        self.channel = BackToBackEmbeddedChannel()
    }

    override func tearDown() {
        try? self.channel.finish()
        self.channel = nil
    }

    private struct Ends {
        var client: Channel
        var server: Channel
        var clientErrors: ErrorLoggingHandler
        var serverErrors: ErrorLoggingHandler
        var serverReads: ReadRecordingHandler
        var serverEvents: UserEventExpecter
    }

    private func openChannel(allowRemoteHalfClosure: Bool = false) throws -> Ends {
        try self.channel.configureWithHarness(TestHarness())
        try self.channel.activate()
        try self.channel.interactInMemory()

        let clientErrors = ErrorLoggingHandler()
        var createdChannel: Channel?
        self.channel.clientSSHHandler?.createChannel { channel, _ in
            createdChannel = channel
            do {
                try channel.pipeline.syncOperations.addHandler(clientErrors)
            } catch {
                return channel.eventLoop.makeFailedFuture(error)
            }
            return channel.setOption(ChannelOptions.allowRemoteHalfClosure, value: allowRemoteHalfClosure)
        }
        try self.channel.interactInMemory()

        let server = try XCTUnwrap(self.channel.activeServerChannels.first)
        let serverErrors = ErrorLoggingHandler()
        let serverReads = ReadRecordingHandler()
        let serverEvents = UserEventExpecter()
        try server.pipeline.syncOperations.addHandlers([serverReads, serverEvents, serverErrors])
        try server.setOption(ChannelOptions.allowRemoteHalfClosure, value: allowRemoteHalfClosure).wait()

        return Ends(
            client: try XCTUnwrap(createdChannel),
            server: server,
            clientErrors: clientErrors,
            serverErrors: serverErrors,
            serverReads: serverReads,
            serverEvents: serverEvents
        )
    }

    /// Starts a key exchange and leaves the client between its KEXINIT and its NEWKEYS.
    private func startKeyExchange(serverStarts: Bool) throws {
        if serverStarts {
            try XCTUnwrap(self.channel.serverSSHHandler)._rekey()
            self.channel.run()
            let kexInit = try XCTUnwrap(try self.channel.server.readOutbound(as: IOData.self))
            try self.channel.client.writeInbound(kexInit)
        } else {
            try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
        }
    }

    private func track(_ future: EventLoopFuture<Void>) -> NIOLoopBoundBox<Result<Void, Error>?> {
        let box = NIOLoopBoundBox<Result<Void, Error>?>(nil, eventLoop: future.eventLoop)
        future.whenComplete { box.value = $0 }
        return box
    }

    private func readStrings(_ recorder: ReadRecordingHandler) -> [String] {
        recorder.reads.compactMap { read in
            guard case .byteBuffer(let buffer) = read.data else { return nil }
            return String(buffer: buffer)
        }
    }

    /// A write that was flushed while the connection was exchanging keys is held by the connection handler; a write
    /// that was not flushed is still queued on the child channel. Closing the channel must fail only the second one,
    /// and send the first one ahead of CHANNEL_CLOSE once the exchange is over.
    private func assertCloseDuringKeyExchange(serverStarts: Bool) throws {
        let ends = try self.openChannel()
        try self.startKeyExchange(serverStarts: serverStarts)

        let flushed = self.track(
            ends.client.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(string: "flushed"))))
        )
        let unflushed = self.track(
            ends.client.write(SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(string: "unflushed"))))
        )
        let closed = self.track(ends.client.close())
        self.channel.run()

        XCTAssertNil(flushed.value, "held until the key exchange is over")
        XCTAssertThrowsError(try XCTUnwrap(unflushed.value).get()) { error in
            XCTAssertEqual(error as? ChannelError, .ioOnClosedChannel)
        }
        XCTAssertNil(closed.value, "completes when the peer answers CHANNEL_CLOSE")

        try self.channel.interactInMemory()

        XCTAssertNoThrow(try XCTUnwrap(flushed.value).get())
        XCTAssertNoThrow(try XCTUnwrap(closed.value).get())
        XCTAssertEqual(self.readStrings(ends.serverReads), ["flushed"])
        XCTAssertFalse(ends.client.isActive)
        XCTAssertFalse(ends.server.isActive)
        XCTAssertEqual(self.channel.activeServerChannels.count, 0)
        XCTAssertEqual(ends.clientErrors.errors.count, 0)
        XCTAssertEqual(ends.serverErrors.errors.count, 0)
    }

    func testCloseDuringServerInitiatedKeyExchange() throws {
        try self.assertCloseDuringKeyExchange(serverStarts: true)
    }

    func testCloseDuringClientInitiatedKeyExchange() throws {
        try self.assertCloseDuringKeyExchange(serverStarts: false)
    }

    /// CHANNEL_EOF sent during a key exchange is held like data. The channel has already recorded that it sent EOF,
    /// so a second `close(mode: .output)` fails at once instead of reaching the state machine.
    func testOutputCloseDuringKeyExchange() throws {
        let ends = try self.openChannel(allowRemoteHalfClosure: true)
        try self.startKeyExchange(serverStarts: true)

        let data = self.track(
            ends.client.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(string: "data"))))
        )
        let eof = self.track(ends.client.close(mode: .output))
        let secondEOF = self.track(ends.client.close(mode: .output))
        self.channel.run()

        XCTAssertNil(data.value)
        XCTAssertNil(eof.value)
        XCTAssertThrowsError(try XCTUnwrap(secondEOF.value).get()) { error in
            XCTAssertEqual(error as? ChannelError, .outputClosed)
        }

        try self.channel.interactInMemory()

        XCTAssertNoThrow(try XCTUnwrap(data.value).get())
        XCTAssertNoThrow(try XCTUnwrap(eof.value).get())
        XCTAssertEqual(self.readStrings(ends.serverReads), ["data"])
        XCTAssertEqual(ends.serverEvents.userEvents.compactMap { $0 as? ChannelEvent }, [.inputClosed])
        XCTAssertTrue(ends.client.isActive)
        XCTAssertTrue(ends.server.isActive)
        XCTAssertEqual(ends.clientErrors.errors.count, 0)
        XCTAssertEqual(ends.serverErrors.errors.count, 0)
    }

    /// After the peer's EOF the local side may still send its own EOF, which leaves both directions closed but the
    /// channel open. A second `close(mode: .output)` then fails with `outputClosed` and leaves the channel alone.
    func testOutputCloseAfterPeerEOF() throws {
        let ends = try self.openChannel(allowRemoteHalfClosure: true)

        XCTAssertNoThrow(try ends.server.close(mode: .output).wait())
        try self.channel.interactInMemory()
        XCTAssertTrue(ends.client.isActive)

        let eof = self.track(ends.client.close(mode: .output))
        try self.channel.interactInMemory()
        XCTAssertNoThrow(try XCTUnwrap(eof.value).get())
        XCTAssertEqual(ends.serverEvents.userEvents.compactMap { $0 as? ChannelEvent }, [.outputClosed, .inputClosed])

        let secondEOF = self.track(ends.client.close(mode: .output))
        try self.channel.interactInMemory()
        XCTAssertThrowsError(try XCTUnwrap(secondEOF.value).get()) { error in
            XCTAssertEqual(error as? ChannelError, .outputClosed)
        }
        XCTAssertTrue(ends.client.isActive)
        XCTAssertTrue(ends.server.isActive)
        XCTAssertEqual(ends.clientErrors.errors.count, 0)
        XCTAssertEqual(ends.serverErrors.errors.count, 0)

        let closed = self.track(ends.client.close())
        try self.channel.interactInMemory()
        XCTAssertNoThrow(try XCTUnwrap(closed.value).get())
        XCTAssertFalse(ends.client.isActive)
        XCTAssertFalse(ends.server.isActive)
    }

    /// When the connection goes away during a key exchange, writes held for it fail, the child channel closes with
    /// `tcpShutdown`, and handlers after `NIOSSHHandler` see `channelInactive`.
    func testConnectionLossDuringKeyExchange() throws {
        let parentEvents = LifecycleEventRecorder()
        try self.channel.configureWithHarness(TestHarness())
        try self.channel.client.pipeline.syncOperations.addHandler(parentEvents)
        try self.channel.activate()
        try self.channel.interactInMemory()
        let client = try self.channel.createNewChannel()
        let clientErrors = ErrorLoggingHandler()
        try client.pipeline.syncOperations.addHandler(clientErrors)
        try self.channel.interactInMemory()

        try self.startKeyExchange(serverStarts: false)
        let held = self.track(
            client.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(string: "held"))))
        )
        self.channel.run()
        XCTAssertNil(held.value)

        self.channel.client.close(promise: nil)
        self.channel.run()

        XCTAssertThrowsError(try XCTUnwrap(held.value).get()) { error in
            XCTAssertEqual(error as? ChannelError, .ioOnClosedChannel)
        }
        XCTAssertFalse(client.isActive)
        XCTAssertEqual(clientErrors.errors.map { ($0 as? NIOSSHError)?.type }, [.tcpShutdown])
        XCTAssertEqual(parentEvents.events, ["active", "inactive", "unregistered"])

        // The client's KEXINIT was never delivered; discard it so the channels finish clean.
        while try self.channel.client.readOutbound(as: IOData.self) != nil {}
    }
}
