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

/// Writes a known byte pattern on a child channel and checks that the peer echoes it back unchanged.
///
/// Every 8-byte little-endian word holds the channel's tag in its top byte and the word's offset in the stream in the
/// rest, so a lost, duplicated or reordered chunk shows up at the first word that is out of place.
private final class PatternEchoChecker: ChannelInboundHandler {
    typealias InboundIn = SSHChannelData
    typealias OutboundOut = SSHChannelData

    let tag: UInt64
    let totalBytes: Int
    private(set) var bytesWritten = 0
    private(set) var bytesReceived = 0
    private(set) var firstMismatchOffset: Int?
    private(set) var failedWrites = 0
    private var partialWord: ByteBuffer
    private var channel: Channel?

    init(tag: UInt8, totalBytes: Int) {
        precondition(totalBytes % 8 == 0)
        self.tag = UInt64(tag) << 56
        self.totalBytes = totalBytes
        self.partialWord = ByteBufferAllocator().buffer(capacity: 8)
    }

    var isComplete: Bool {
        self.bytesReceived == self.totalBytes
    }

    func handlerAdded(context: ChannelHandlerContext) {
        self.channel = context.channel
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        self.channel = nil
    }

    /// Writes and flushes up to `count` more bytes of the pattern.
    func write(upTo count: Int, chunkSize: Int = 32 * 1024) {
        guard let channel = self.channel else {
            return
        }
        let end = min(self.totalBytes, self.bytesWritten + count)
        while self.bytesWritten < end {
            let chunkEnd = min(end, self.bytesWritten + chunkSize)
            var buffer = channel.allocator.buffer(capacity: chunkEnd - self.bytesWritten)
            var offset = self.bytesWritten
            while offset < chunkEnd {
                buffer.writeInteger(self.tag | UInt64(offset), endianness: .little)
                offset += 8
            }
            self.bytesWritten = chunkEnd
            let checker = NIOLoopBound(self, eventLoop: channel.eventLoop)
            channel.write(SSHChannelData(type: .channel, data: .byteBuffer(buffer))).whenFailure { _ in
                checker.value.failedWrites += 1
            }
        }
        channel.flush()
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard case .byteBuffer(var buffer) = self.unwrapInboundIn(data).data else {
            return
        }
        self.partialWord.writeBuffer(&buffer)
        while let word = self.partialWord.readInteger(endianness: .little, as: UInt64.self) {
            if word != self.tag | UInt64(self.bytesReceived), self.firstMismatchOffset == nil {
                self.firstMismatchOffset = self.bytesReceived
            }
            self.bytesReceived += 8
        }
        self.partialWord.discardReadBytes()
    }
}

/// Writes back everything it reads.
private final class EchoHandler: ChannelInboundHandler {
    typealias InboundIn = SSHChannelData
    typealias OutboundOut = SSHChannelData

    private(set) var failedWrites = 0

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let echo = NIOLoopBound(self, eventLoop: context.eventLoop)
        context.write(data).whenFailure { _ in
            echo.value.failedWrites += 1
        }
    }

    func channelReadComplete(context: ChannelHandlerContext) {
        context.flush()
    }
}

/// Child channel traffic while key exchanges run over and over, as against a server with a small `RekeyLimit`.
final class RekeyTrafficTests: XCTestCase {
    private var channel: BackToBackEmbeddedChannel!

    override func setUp() {
        self.channel = BackToBackEmbeddedChannel()
    }

    override func tearDown() {
        try? self.channel.finish()
        self.channel = nil
    }

    private func connect() throws {
        try self.channel.configureWithHarness(TestHarness())
        try self.channel.activate()
        try self.channel.interactInMemory()
    }

    /// Writes everything currently queued on `source` into `destination`, once.
    private func deliverQueued(from source: EmbeddedChannel, to destination: EmbeddedChannel) throws {
        self.channel.run()
        while let datum = try source.readOutbound(as: IOData.self) {
            try destination.writeInbound(datum)
        }
    }

    /// Two channels each echo 32 MiB while a key exchange starts for about every 1 MiB sent in each direction. Every
    /// round leaves data in flight when the exchange starts and writes more while it runs, so both peers write channel
    /// data and window adjusts between their KEXINIT and NEWKEYS. Server and client take turns starting the exchange.
    func testEchoedDataSurvivesRepeatedKeyExchanges() throws {
        let bytesPerChannel = 32 << 20
        let bytesPerChannelPerRound = 512 << 10
        try self.connect()

        var checkers: [PatternEchoChecker] = []
        var echoes: [EchoHandler] = []
        for tag in 1...2 {
            let checker = PatternEchoChecker(tag: UInt8(tag), totalBytes: bytesPerChannel)
            let clientChannel = try self.channel.createNewChannel()
            try clientChannel.pipeline.syncOperations.addHandler(checker)
            try self.channel.interactInMemory()
            let echo = EchoHandler()
            try XCTUnwrap(self.channel.activeServerChannels.last).pipeline.syncOperations.addHandler(echo)
            checkers.append(checker)
            echoes.append(echo)
        }
        XCTAssertEqual(self.channel.activeServerChannels.count, 2)

        let expectedRounds = bytesPerChannel / bytesPerChannelPerRound
        var rounds = 0
        while !checkers.allSatisfy(\.isComplete), rounds < expectedRounds * 2 {
            let serverStarts = rounds % 2 == 0
            rounds += 1

            // Data the peer will read once its exchange has begun.
            for checker in checkers { checker.write(upTo: bytesPerChannelPerRound / 2) }

            if serverStarts {
                try XCTUnwrap(self.channel.serverSSHHandler)._rekey()
                // The server reads the client's data after its KEXINIT, so it echoes during the exchange.
                try self.deliverQueued(from: self.channel.client, to: self.channel.server)
                // The client reads the KEXINIT, answers it and is now exchanging keys as well.
                try self.deliverQueued(from: self.channel.server, to: self.channel.client)
                for checker in checkers { checker.write(upTo: bytesPerChannelPerRound / 2) }
            } else {
                try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
                // The client writes after its KEXINIT, and reads echoes (so sends window adjusts) before its NEWKEYS.
                for checker in checkers { checker.write(upTo: bytesPerChannelPerRound / 2) }
                try self.deliverQueued(from: self.channel.client, to: self.channel.server)
                try self.deliverQueued(from: self.channel.server, to: self.channel.client)
            }
            try self.channel.interactInMemory()
        }

        XCTAssertLessThanOrEqual(rounds, expectedRounds, "the transfer stalled")
        for checker in checkers {
            XCTAssertEqual(checker.bytesWritten, bytesPerChannel, "channel \(checker.tag >> 56)")
            XCTAssertEqual(checker.bytesReceived, bytesPerChannel, "channel \(checker.tag >> 56)")
            XCTAssertNil(checker.firstMismatchOffset, "channel \(checker.tag >> 56)")
            XCTAssertEqual(checker.failedWrites, 0, "channel \(checker.tag >> 56)")
        }
        XCTAssertEqual(echoes.map(\.failedWrites), [0, 0])
    }

    /// The client reads its whole receive window during a key exchange, so every window adjust it sends is written
    /// between a KEXINIT and its NEWKEYS. The server has no window left, so unless those adjusts reach it the channel
    /// stalls for good: no more data can arrive to trigger another adjust.
    private func assertWindowAdjustsDuringKeyExchangeReachThePeer(serverStarts: Bool) throws {
        try self.connect()

        let recorder = ReadRecordingHandler()
        var createdChannel: Channel?
        self.channel.clientSSHHandler?.createChannel { channel, _ in
            createdChannel = channel
            do {
                try channel.pipeline.syncOperations.addHandler(recorder)
            } catch {
                return channel.eventLoop.makeFailedFuture(error)
            }
            return channel.setOption(ChannelOptions.autoRead, value: false)
        }
        try self.channel.interactInMemory()
        let clientChannel = try XCTUnwrap(createdChannel)
        let serverChannel = try XCTUnwrap(self.channel.activeServerChannels.first)

        func bytesRead() -> Int {
            recorder.reads.reduce(0) { total, read in
                guard case .byteBuffer(let buffer) = read.data else { return total }
                return total + buffer.readableBytes
            }
        }

        // The server fills the client's whole window; the client holds it unread.
        let windowSize = Constants.defaultMaximumChannelPacketSize * Constants.channelWindowSizePacketMultiple
        serverChannel.writeAndFlush(
            SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(repeating: 1, count: windowSize))),
            promise: nil
        )
        try self.channel.interactInMemory()
        XCTAssertEqual(bytesRead(), 0)

        if serverStarts {
            // The client reads the server's KEXINIT, answers it and is exchanging keys when it reads.
            try XCTUnwrap(self.channel.serverSSHHandler)._rekey()
            try self.deliverQueued(from: self.channel.server, to: self.channel.client)
        } else {
            try XCTUnwrap(self.channel.clientSSHHandler)._rekey()
        }
        clientChannel.read()
        XCTAssertEqual(bytesRead(), windowSize)
        try self.channel.interactInMemory()

        // One more byte needs window that only those adjusts can have given.
        serverChannel.writeAndFlush(
            SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(repeating: 2, count: 1))),
            promise: nil
        )
        try clientChannel.setOption(ChannelOptions.autoRead, value: true).wait()
        clientChannel.read()
        try self.channel.interactInMemory()
        XCTAssertEqual(bytesRead(), windowSize + 1, "the window adjusts sent during the key exchange were lost")
    }

    func testWindowAdjustsDuringServerInitiatedKeyExchangeReachThePeer() throws {
        try self.assertWindowAdjustsDuringKeyExchangeReachThePeer(serverStarts: true)
    }

    func testWindowAdjustsDuringClientInitiatedKeyExchangeReachThePeer() throws {
        try self.assertWindowAdjustsDuringKeyExchangeReachThePeer(serverStarts: false)
    }
}
