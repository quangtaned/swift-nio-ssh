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

/// Each side ends its own direction of a channel with one SSH_MSG_CHANNEL_EOF, whatever the other side has done, and
/// either side may send SSH_MSG_CHANNEL_CLOSE with or without an EOF before it (RFC 4254 § 5.3).
final class ChildChannelHalfCloseTests: XCTestCase {
    // MARK: State machine

    private enum Step: CaseIterable {
        case sendData, sendEOF, sendClose, receiveData, receiveEOF, receiveClose
    }

    /// What RFC 4254 § 5.3 allows, kept as four independent facts.
    private struct Model {
        var sentEOF = false
        var sentClose = false
        var receivedEOF = false
        var receivedClose = false

        /// Returns whether the step is allowed, and records it if it is.
        mutating func take(_ step: Step) -> Bool {
            // All that may follow the peer's CLOSE is our own.
            let mayStillSend = !self.sentEOF && !self.sentClose && !self.receivedClose
            // The peer may not have seen our CLOSE yet, so it does not limit what we accept.
            let mayStillReceive = !self.receivedEOF && !self.receivedClose

            switch step {
            case .sendData:
                return mayStillSend
            case .sendEOF:
                self.sentEOF = self.sentEOF || mayStillSend
                return mayStillSend
            case .sendClose:
                defer { self.sentClose = true }
                return !self.sentClose
            case .receiveData:
                return mayStillReceive
            case .receiveEOF:
                self.receivedEOF = self.receivedEOF || mayStillReceive
                return mayStillReceive
            case .receiveClose:
                defer { self.receivedClose = true }
                return !self.receivedClose
            }
        }
    }

    private func take(_ step: Step, on state: inout ChildChannelStateMachine) throws {
        switch step {
        case .sendData:
            try state.sendChannelData(.init(recipientChannel: 2, data: ByteBuffer()))
        case .sendEOF:
            try state.sendChannelEOF(.init(recipientChannel: 2))
        case .sendClose:
            try state.sendChannelClose(.init(recipientChannel: 2))
        case .receiveData:
            try state.receiveChannelData(.init(recipientChannel: 1, data: ByteBuffer()))
        case .receiveEOF:
            try state.receiveChannelEOF(.init(recipientChannel: 1))
        case .receiveClose:
            try state.receiveChannelClose(.init(recipientChannel: 1))
        }
    }

    /// Runs every sequence of five steps on an open channel. A refused step must leave the channel as it was, so the
    /// sequence goes on after it.
    func testEveryOrderOfDataEOFAndClose() throws {
        var open = ChildChannelStateMachine(localChannelID: 1)
        open.sendChannelOpen(
            .init(type: .session, senderChannel: 1, initialWindowSize: 1 << 20, maximumPacketSize: 1 << 15)
        )
        try open.receiveChannelOpenConfirmation(
            .init(recipientChannel: 1, senderChannel: 2, initialWindowSize: 1 << 20, maximumPacketSize: 1 << 15)
        )

        var sequences = 0
        func explore(_ state: ChildChannelStateMachine, _ model: Model, _ history: [Step]) {
            guard history.count < 5 else {
                sequences += 1
                return
            }
            for step in Step.allCases {
                var (state, model) = (state, model)
                let history = history + [step]
                let allowed = model.take(step)
                let accepted = (try? self.take(step, on: &state)) != nil
                XCTAssertEqual(accepted, allowed, "the last step of \(history)")
                XCTAssertEqual(state.sentClose, model.sentClose, "\(history)")
                XCTAssertEqual(state.isClosed, model.sentClose && model.receivedClose, "\(history)")
                // Don't explore on from a step that was judged wrongly: it would only repeat the failure.
                if accepted == allowed {
                    explore(state, model, history)
                }
            }
        }
        explore(open, Model(), [])
        XCTAssertEqual(sequences, 6 * 6 * 6 * 6 * 6)
    }

    // MARK: Channels

    private var channel: BackToBackEmbeddedChannel!

    override func setUp() {
        self.channel = BackToBackEmbeddedChannel()
    }

    override func tearDown() {
        try? self.channel.finish()
        self.channel = nil
    }

    private struct End {
        var channel: Channel
        var reads = ReadRecordingHandler()
        var events = UserEventExpecter()
        var errors = ErrorLoggingHandler()

        init(_ channel: Channel) throws {
            self.channel = channel
            try channel.pipeline.syncOperations.addHandlers([self.reads, self.events, self.errors])
            try channel.setOption(ChannelOptions.allowRemoteHalfClosure, value: true).wait()
        }

        var strings: [String] {
            self.reads.reads.compactMap { read in
                guard case .byteBuffer(let buffer) = read.data else { return nil }
                return String(buffer: buffer)
            }
        }

        var channelEvents: [ChannelEvent] {
            self.events.userEvents.compactMap { $0 as? ChannelEvent }
        }

        func write(_ string: String) -> EventLoopFuture<Void> {
            self.channel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(string: string))))
        }
    }

    private func openChannel() throws -> (client: End, server: End) {
        try self.channel.configureWithHarness(TestHarness())
        try self.channel.activate()
        try self.channel.interactInMemory()
        let client = try End(self.channel.createNewChannel())
        try self.channel.interactInMemory()
        return (client, try End(XCTUnwrap(self.channel.activeServerChannels.first)))
    }

    private func result(of future: EventLoopFuture<Void>) throws -> Result<Void, Error>? {
        let box = NIOLoopBoundBox<Result<Void, Error>?>(nil, eventLoop: future.eventLoop)
        future.whenComplete { box.value = $0 }
        try self.channel.interactInMemory()
        return box.value
    }

    private func assertRefused(_ future: EventLoopFuture<Void>, line: UInt = #line) throws {
        XCTAssertThrowsError(try XCTUnwrap(try self.result(of: future), line: line).get(), line: line) { error in
            XCTAssertEqual(error as? ChannelError, .outputClosed, line: line)
        }
    }

    private func assertSent(_ future: EventLoopFuture<Void>, line: UInt = #line) throws {
        XCTAssertNoThrow(try XCTUnwrap(try self.result(of: future), line: line).get(), line: line)
    }

    /// `first` ends its output, `second` answers with data and ends its own, and `closer` closes the channel.
    private func assertHalfCloseInTurn(first: End, second: End, closer: End) throws {
        try self.assertSent(first.write("request"))
        try self.assertSent(first.channel.close(mode: .output))
        try self.assertRefused(first.channel.close(mode: .output))
        try self.assertRefused(first.write("after EOF"))
        XCTAssertEqual(second.strings, ["request"])
        XCTAssertEqual(second.channelEvents, [.inputClosed])

        try self.assertSent(second.write("reply 1"))
        try self.assertSent(second.write("reply 2"))
        try self.assertSent(second.channel.close(mode: .output))
        try self.assertRefused(second.channel.close(mode: .output))
        try self.assertRefused(second.write("after EOF"))
        XCTAssertEqual(first.strings, ["reply 1", "reply 2"])
        XCTAssertEqual(first.channelEvents, [.outputClosed, .inputClosed])
        XCTAssertEqual(second.channelEvents, [.inputClosed, .outputClosed])

        // EOF both ways does not close the channel.
        XCTAssertTrue(first.channel.isActive)
        XCTAssertTrue(second.channel.isActive)

        try self.assertSent(closer.channel.close())
        for end in [first, second] {
            XCTAssertFalse(end.channel.isActive)
            XCTAssertEqual(end.errors.errors.count, 0)
        }
    }

    func testClientEndsOutputFirst() throws {
        let (client, server) = try self.openChannel()
        try self.assertHalfCloseInTurn(first: client, second: server, closer: client)
    }

    func testClientEndsOutputFirstAndServerCloses() throws {
        let (client, server) = try self.openChannel()
        try self.assertHalfCloseInTurn(first: client, second: server, closer: server)
    }

    func testServerEndsOutputFirst() throws {
        let (client, server) = try self.openChannel()
        try self.assertHalfCloseInTurn(first: server, second: client, closer: client)
    }

    func testServerEndsOutputFirstAndServerCloses() throws {
        let (client, server) = try self.openChannel()
        try self.assertHalfCloseInTurn(first: server, second: client, closer: server)
    }

    func testBothEndOutputAtOnce() throws {
        let (client, server) = try self.openChannel()
        let serverEOF = server.channel.close(mode: .output)
        try self.assertSent(client.channel.close(mode: .output))
        try self.assertSent(serverEOF)
        XCTAssertEqual(client.channelEvents, [.outputClosed, .inputClosed])
        XCTAssertEqual(server.channelEvents, [.outputClosed, .inputClosed])

        try self.assertSent(client.channel.close())
        XCTAssertFalse(server.channel.isActive)
        XCTAssertEqual(client.errors.errors.count, 0)
        XCTAssertEqual(server.errors.errors.count, 0)
    }

    func testCloseAfterOnlyThePeerEndedItsOutput() throws {
        let (client, server) = try self.openChannel()
        try self.assertSent(server.channel.close(mode: .output))
        try self.assertSent(client.channel.close())
        XCTAssertFalse(server.channel.isActive)
        XCTAssertEqual(client.errors.errors.count, 0)
        XCTAssertEqual(server.errors.errors.count, 0)
    }

    /// EOF "does not consume window space and can be sent even if no window space is available".
    func testEOFIsSentWithoutWindowSpace() throws {
        let (client, server) = try self.openChannel()
        // Unread data keeps the server from giving window back.
        try server.channel.setOption(ChannelOptions.autoRead, value: false).wait()
        let window = Constants.defaultMaximumChannelPacketSize * Constants.channelWindowSizePacketMultiple
        // One read is outstanding from the time autoRead was on; this byte takes it.
        try self.assertSent(client.write("x"))
        try self.assertSent(client.write(String(repeating: "y", count: window - 1)))
        XCTAssertFalse(client.channel.isWritable)

        try self.assertSent(client.channel.close(mode: .output))
        XCTAssertEqual(client.channelEvents, [.outputClosed])

        server.channel.read()
        try self.channel.interactInMemory()
        XCTAssertEqual(server.strings.reduce(0) { $0 + $1.utf8.count }, window)
        XCTAssertEqual(server.channelEvents, [.inputClosed])
        XCTAssertEqual(client.errors.errors.count, 0)
        XCTAssertEqual(server.errors.errors.count, 0)
    }
}
