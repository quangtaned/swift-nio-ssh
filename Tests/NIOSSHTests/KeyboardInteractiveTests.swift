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

import Crypto
import NIOCore
import NIOEmbedded
import XCTest

@testable import NIOSSH

private let secret = "tr0ub4dor"

/// Messages 50, 60 and 61 as RFC 4256 defines them.
final class KeyboardInteractiveMessagesTests: XCTestCase {
    private func payload(_ id: UInt8, _ write: (inout ByteBuffer) -> Void) -> ByteBuffer {
        var buffer = ByteBuffer()
        buffer.writeInteger(id)
        write(&buffer)
        return buffer
    }

    private func written(_ message: SSHMessage) -> ByteBuffer {
        var buffer = ByteBuffer()
        let count = buffer.writeSSHMessage(message)
        XCTAssertEqual(count, buffer.readableBytes)
        return buffer
    }

    /// Every message that is cut short has to be refused without consuming anything.
    private func assertRoundTrips(
        _ message: SSHMessage,
        as expected: ByteBuffer,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        XCTAssertEqual(self.written(message), expected, file: file, line: line)
        for length in 0..<expected.readableBytes {
            var part = try XCTUnwrap(expected.getSlice(at: 0, length: length))
            XCTAssertNil(try part.readSSHMessage(method: .keyboardInteractive), file: file, line: line)
            XCTAssertEqual(part.readableBytes, length, file: file, line: line)
        }
        var whole = expected
        XCTAssertEqual(try whole.readSSHMessage(method: .keyboardInteractive), message, file: file, line: line)
        XCTAssertEqual(whole.readableBytes, 0, file: file, line: line)
    }

    func testUserAuthRequest() throws {
        let expected = self.payload(50) {
            for field in ["user23", "ssh-connection", "keyboard-interactive", "", ""] {
                $0.writeSSHString(field.utf8)
            }
        }
        try self.assertRoundTrips(
            .userAuthRequest(.init(username: "user23", service: "ssh-connection", method: .keyboardInteractive)),
            as: expected
        )
    }

    func testUserAuthRequestWithLanguageAndSubmethods() throws {
        var buffer = self.payload(50) {
            for field in ["user23", "ssh-connection", "keyboard-interactive", "en-US", "pam,totp"] {
                $0.writeSSHString(field.utf8)
            }
        }
        XCTAssertEqual(
            try buffer.readSSHMessage(),
            .userAuthRequest(.init(username: "user23", service: "ssh-connection", method: .keyboardInteractive))
        )
        XCTAssertEqual(buffer.readableBytes, 0)
    }

    func testInfoRequest() throws {
        let request = NIOSSHKeyboardInteractiveRequest(
            name: "Password Expired",
            instruction: "Zażółć\r\nhasło",
            prompts: [.init(prompt: "New password: ", echo: false), .init(prompt: "", echo: true)]
        )
        let expected = self.payload(60) {
            $0.writeSSHString("Password Expired".utf8)
            $0.writeSSHString("Zażółć\r\nhasło".utf8)
            $0.writeSSHString("".utf8)
            $0.writeInteger(UInt32(2))
            $0.writeSSHString("New password: ".utf8)
            $0.writeInteger(UInt8(0))
            $0.writeSSHString("".utf8)
            $0.writeInteger(UInt8(1))
        }
        try self.assertRoundTrips(.userAuthInfoRequest(.init(request: request)), as: expected)
    }

    func testInfoRequestWithoutPrompts() throws {
        let expected = self.payload(60) { $0.writeRepeatingByte(0, count: 16) }
        try self.assertRoundTrips(.userAuthInfoRequest(.init(request: .init(prompts: []))), as: expected)
    }

    func testInfoResponse() throws {
        let expected = self.payload(61) {
            $0.writeInteger(UInt32(3))
            $0.writeSSHString("6d757575".utf8)
            $0.writeSSHString("".utf8)
            $0.writeSSHString("mật khẩu".utf8)
        }
        let response = NIOSSHKeyboardInteractiveResponse(answers: ["6d757575", "", "mật khẩu"])
        try self.assertRoundTrips(.userAuthInfoResponse(.init(response: response)), as: expected)
        try self.assertRoundTrips(
            .userAuthInfoResponse(.init(response: .init(answers: []))),
            as: self.payload(61) { $0.writeInteger(UInt32(0)) }
        )
    }

    func testCountsBeyondTheEndOfThePacketAreRefused() throws {
        // Both messages hold two empty strings, with a boolean each in the request.
        for count in [3, 1 << 16, UInt32(Int32.max), UInt32(Int32.max) + 1, .max] {
            var request = self.payload(60) {
                $0.writeRepeatingByte(0, count: 12)
                $0.writeInteger(count)
                $0.writeRepeatingByte(0, count: 10)
            }
            XCTAssertNil(try request.readSSHMessage(method: .keyboardInteractive), "\(count) prompts")

            var response = self.payload(61) {
                $0.writeInteger(count)
                $0.writeRepeatingByte(0, count: 8)
            }
            XCTAssertNil(try response.readSSHMessage(method: .keyboardInteractive), "\(count) answers")
        }
    }

    func testStringLengthsBeyondTheEndOfThePacketAreRefused() throws {
        for id: UInt8 in [60, 61] {
            var buffer = self.payload(id) {
                $0.writeRepeatingByte(0, count: id == 60 ? 12 : 0)
                $0.writeInteger(UInt32(1))
                $0.writeInteger(UInt32.max)
                $0.writeRepeatingByte(1, count: 32)
            }
            XCTAssertNil(try buffer.readSSHMessage(method: .keyboardInteractive))
        }
    }

    func testMessageNumbersDependOnTheMethod() throws {
        let key = NIOSSHPrivateKey(ed25519Key: .init()).publicKey
        var publicKeyOK = self.written(.userAuthPKOK(.init(key: key)))
        XCTAssertEqual(try publicKeyOK.readSSHMessage(), .userAuthPKOK(.init(key: key)))

        var response = self.written(.userAuthInfoResponse(.init(response: .init(answers: [secret]))))
        XCTAssertThrowsError(try response.readSSHMessage()) { error in
            guard case .some(.unknownType(61)) = error as? SSHMessage.ParsingError else {
                return XCTFail("Unexpected error: \(error)")
            }
        }
    }

    func testAnswersAreNotDescribed() {
        let response = NIOSSHKeyboardInteractiveResponse(answers: [secret])
        let message = SSHMessage.userAuthInfoResponse(.init(response: response))
        let values: [Any] = [response, message, [response], SSHMultiMessage(message), Optional(response) as Any]
        for value in values {
            var dumped = ""
            dump(value, to: &dumped)
            for text in ["\(value)", String(describing: value), String(reflecting: value), dumped] {
                XCTAssertFalse(text.contains(secret), text)
            }
        }
    }

    func testMethodNames() {
        let methods: NIOSSHAvailableUserAuthenticationMethods = [.password, .keyboardInteractive]
        XCTAssertEqual(methods.strings, ["password", "keyboard-interactive"])
        XCTAssertEqual(.init(.init(authentications: methods.strings, partialSuccess: false)), methods)
        XCTAssertEqual(NIOSSHAvailableUserAuthenticationMethods.all, [.publicKey, .password, .hostBased])
    }
}

/// Records the payloads it encrypts, and encrypts further ones for tests that play a hostile peer.
@available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
private class RecordingTransportProtection: TestTransportProtection {
    private(set) var sent: [ByteBuffer] = []

    override func encryptPacket(_ destination: inout ByteBuffer, sequenceNumber: UInt32) throws {
        var packet = destination
        let length = packet.readInteger(as: UInt32.self)!
        let paddingLength = packet.readInteger(as: UInt8.self)!
        self.sent.append(packet.readSlice(length: Int(length) - 1 - Int(paddingLength))!)
        try super.encryptPacket(&destination, sequenceNumber: sequenceNumber)
    }

    func packet(_ payload: ByteBuffer) throws -> ByteBuffer {
        let paddingLength = 32 - (payload.readableBytes + 5) % 16
        var packet = ByteBuffer()
        packet.writeInteger(UInt32(1 + payload.readableBytes + paddingLength))
        packet.writeInteger(UInt8(paddingLength))
        packet.writeImmutableBuffer(payload)
        packet.writeRepeatingByte(0, count: paddingLength)
        try super.encryptPacket(&packet, sequenceNumber: 0)
        return packet
    }
}

@available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
private final class ClientTransportProtection: RecordingTransportProtection {
    nonisolated(unsafe) static var last: ClientTransportProtection?

    required init(initialKeys: NIOSSHSessionKeys) {
        super.init(initialKeys: initialKeys)
        Self.last = self
    }
}

@available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
private final class ServerTransportProtection: RecordingTransportProtection {
    nonisolated(unsafe) static var last: ServerTransportProtection?

    required init(initialKeys: NIOSSHSessionKeys) {
        super.init(initialKeys: initialKeys)
        Self.last = self
    }
}

/// Offers what it is told to, and leaves the questions for the test to answer.
private final class ClientDelegate: NIOSSHClientUserAuthenticationDelegate {
    private var offers: [NIOSSHUserAuthenticationOffer.Offer]
    private(set) var log: [String] = []
    private(set) var requests: [NIOSSHKeyboardInteractiveRequest] = []
    private(set) var promises: [EventLoopPromise<NIOSSHKeyboardInteractiveResponse>] = []
    private(set) var withdrawn = 0
    var onRequest: (() -> Void)?

    init(_ offers: [NIOSSHUserAuthenticationOffer.Offer]) {
        self.offers = offers
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        self.log.append("next \(availableMethods.strings.joined(separator: ","))")
        guard !self.offers.isEmpty else {
            nextChallengePromise.succeed(nil)
            return
        }
        nextChallengePromise.succeed(.init(username: "user23", serviceName: "", offer: self.offers.removeFirst()))
    }

    func keyboardInteractiveRequestReceived(
        _ request: NIOSSHKeyboardInteractiveRequest,
        responsePromise: EventLoopPromise<NIOSSHKeyboardInteractiveResponse>
    ) {
        self.log.append("request \(request.name)")
        self.requests.append(request)
        self.promises.append(responsePromise)
        responsePromise.futureResult.assumeIsolated().whenFailure { error in
            if (error as? NIOSSHError)?.type == .keyboardInteractiveRequestWithdrawn {
                self.withdrawn += 1
            }
        }
        self.onRequest?()
    }

    func authenticationPartiallySucceeded(remainingMethods: NIOSSHAvailableUserAuthenticationMethods) {
        self.log.append("partial \(remainingMethods.strings.joined(separator: ","))")
    }

    func answer(_ answers: String...) {
        self.promises.last?.succeed(.init(answers: answers))
    }
}

/// Goes through a list of steps. When there are none left, the promise is left for the test to complete.
private final class ServerDelegate: NIOSSHServerUserAuthenticationDelegate {
    var supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods = [.password, .keyboardInteractive]
    var steps: [NIOSSHKeyboardInteractiveStep]
    var otherOutcome = NIOSSHUserAuthenticationOutcome.failure
    private(set) var log: [String] = []
    private(set) var heldSteps: [EventLoopPromise<NIOSSHKeyboardInteractiveStep>] = []

    init(_ steps: [NIOSSHKeyboardInteractiveStep]) {
        self.steps = steps
    }

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        self.log.append("other")
        responsePromise.succeed(self.otherOutcome)
    }

    func nextKeyboardInteractiveStep(
        username: String,
        response: NIOSSHKeyboardInteractiveResponse?,
        stepPromise: EventLoopPromise<NIOSSHKeyboardInteractiveStep>
    ) {
        self.log.append("\(username) \(response?.answers.joined(separator: ",") ?? "starts")")
        if self.steps.isEmpty {
            self.heldSteps.append(stepPromise)
        } else {
            stepPromise.succeed(self.steps.removeFirst())
        }
    }
}

/// Knows nothing of keyboard-interactive authentication.
private final class OldServerDelegate: NIOSSHServerUserAuthenticationDelegate {
    let supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods = .all

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        responsePromise.succeed(.failure)
    }
}

/// Knows nothing of keyboard-interactive authentication, but offers it.
private final class OldClientDelegate: NIOSSHClientUserAuthenticationDelegate {
    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        nextChallengePromise.succeed(.init(username: "user23", serviceName: "", offer: .keyboardInteractive))
    }
}

@available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
final class KeyboardInteractiveTests: XCTestCase {
    private var channel: BackToBackEmbeddedChannel!
    private var clientEvents: UserEventExpecter!
    private var clientErrors: ErrorLoggingHandler!
    private var serverErrors: ErrorLoggingHandler!

    private let code = NIOSSHKeyboardInteractiveStep.request(
        .init(name: "code", prompts: [.init(prompt: "Verification code: ", echo: false)])
    )

    override func setUp() {
        self.channel = BackToBackEmbeddedChannel()
        self.clientEvents = UserEventExpecter()
        self.clientErrors = ErrorLoggingHandler()
        self.serverErrors = ErrorLoggingHandler()
    }

    override func tearDown() {
        try? self.channel.finish()
        self.channel = nil
        ClientTransportProtection.last = nil
        ServerTransportProtection.last = nil
    }

    private func connect(
        _ client: NIOSSHClientUserAuthenticationDelegate,
        _ server: NIOSSHServerUserAuthenticationDelegate,
        banner: SSHServerConfiguration.UserAuthBanner? = nil
    ) throws {
        var harness = TestHarness()
        harness.clientAuthDelegate = client
        harness.serverAuthDelegate = server
        harness.serverAuthBanner = banner
        harness.clientTransportProtectionSchemes = [ClientTransportProtection.self]
        harness.serverTransportProtectionSchemes = [ServerTransportProtection.self]
        try self.channel.configureWithHarness(harness)
        try self.channel.client.pipeline.syncOperations.addHandlers([self.clientEvents, self.clientErrors])
        try self.channel.server.pipeline.syncOperations.addHandler(self.serverErrors)
        try self.channel.activate()
        self.interact()
    }

    /// The error handlers record the errors.
    private func interact() {
        try? self.channel.interactInMemory()
        try? self.channel.client.throwIfErrorCaught()
        try? self.channel.server.throwIfErrorCaught()
    }

    private func sendToClient(_ payload: ByteBuffer) throws {
        let packet = try XCTUnwrap(ServerTransportProtection.last).packet(payload)
        _ = try? self.channel.client.writeInbound(packet)
        self.interact()
    }

    private func sendToClient(_ message: SSHMessage) throws {
        var payload = ByteBuffer()
        payload.writeSSHMessage(message)
        try self.sendToClient(payload)
    }

    private func sendToServer(_ message: SSHMessage) throws {
        var payload = ByteBuffer()
        payload.writeSSHMessage(message)
        let packet = try XCTUnwrap(ClientTransportProtection.last).packet(payload)
        _ = try? self.channel.server.writeInbound(packet)
        self.interact()
    }

    /// The numbers of the user authentication messages sent.
    private func numbers(_ protection: RecordingTransportProtection?) -> [UInt8] {
        (protection?.sent ?? []).compactMap { $0.getInteger(at: $0.readerIndex) }.filter { (50..<80).contains($0) }
    }

    private var clientNumbers: [UInt8] { self.numbers(ClientTransportProtection.last) }
    private var serverNumbers: [UInt8] { self.numbers(ServerTransportProtection.last) }

    private var successes: Int { self.clientEvents.userEvents.filter { $0 is UserAuthSuccessEvent }.count }

    private func assertErrors(
        _ handler: ErrorLoggingHandler,
        _ expected: [NIOSSHError.ErrorType],
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertEqual(handler.errors.map { ($0 as? NIOSSHError)?.type }, expected, file: file, line: line)
        for error in handler.errors {
            XCTAssertFalse("\(error) \(String(reflecting: error))".contains(secret), file: file, line: line)
        }
    }

    private func request(_ method: SSHMessage.UserAuthRequestMessage.Method) -> SSHMessage {
        .userAuthRequest(.init(username: "user23", service: "ssh-connection", method: method))
    }

    private func answers(_ answers: String...) -> SSHMessage {
        .userAuthInfoResponse(.init(response: .init(answers: answers)))
    }

    // MARK: Both sides

    func testOneRound() throws {
        let client = ClientDelegate([.keyboardInteractive])
        let server = ServerDelegate([self.code, .finish(.success)])
        try self.connect(client, server)

        XCTAssertEqual(client.log, ["next password,publickey,hostbased", "request code"])
        XCTAssertEqual(client.requests.first?.prompts, [.init(prompt: "Verification code: ", echo: false)])
        XCTAssertEqual(server.log, ["user23 starts"])
        XCTAssertEqual(self.successes, 0)

        client.answer(secret)
        self.interact()
        XCTAssertEqual(server.log, ["user23 starts", "user23 \(secret)"])
        XCTAssertEqual(self.successes, 1)
        XCTAssertEqual(client.withdrawn, 0)
        XCTAssertEqual(self.clientNumbers, [50, 61])
        XCTAssertEqual(self.serverNumbers, [60, 52])

        // The connection is usable.
        _ = try self.channel.createNewChannel()
        self.interact()
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
        self.assertErrors(self.clientErrors, [])
        self.assertErrors(self.serverErrors, [])
    }

    /// The second example of RFC 4256 § 4.
    func testSeveralRounds() throws {
        let client = ClientDelegate([.keyboardInteractive])
        let server = ServerDelegate([
            .request(.init(name: "old", prompts: [.init(prompt: "Password: ", echo: false)])),
            .request(
                .init(
                    name: "new",
                    prompts: [.init(prompt: "New password: ", echo: false), .init(prompt: "Again: ", echo: false)]
                )
            ),
            .request(.init(name: "changed", instruction: "Password changed.", prompts: [])),
            .finish(.success),
        ])
        try self.connect(client, server)
        client.answer("a")
        self.interact()
        client.answer("", "b")
        self.interact()

        XCTAssertEqual(client.requests.map { $0.name }, ["old", "new", "changed"])
        XCTAssertEqual(client.requests.last?.instruction, "Password changed.")
        XCTAssertEqual(server.log, ["user23 starts", "user23 a", "user23 ,b", "user23 "])
        XCTAssertEqual(self.clientNumbers, [50, 61, 61, 61])
        XCTAssertEqual(self.successes, 1)

        // The library has answered the request without prompts.
        client.answer("ignored")
        self.interact()
        XCTAssertEqual(self.clientNumbers, [50, 61, 61, 61])
        self.assertErrors(self.clientErrors, [])
        self.assertErrors(self.serverErrors, [])
    }

    func testRefusalLeadsToTheNextOffer() throws {
        let client = ClientDelegate([.none, .keyboardInteractive, .password(.init(password: "p"))])
        let server = ServerDelegate([self.code, .finish(.failure)])
        try self.connect(client, server)
        client.answer("1")
        server.otherOutcome = .success
        self.interact()

        let listed = "next password,keyboard-interactive"
        XCTAssertEqual(client.log, ["next password,publickey,hostbased", listed, "request code", listed])
        XCTAssertEqual(server.log, ["other", "user23 starts", "user23 1", "other"])
        XCTAssertEqual(self.successes, 1)
        XCTAssertEqual(client.withdrawn, 0)
    }

    func testKeyAndThenCode() throws {
        let key = NIOSSHPrivateKey(ed25519Key: .init())
        let client = ClientDelegate([.privateKey(.init(privateKey: key)), .keyboardInteractive])
        let server = ServerDelegate([self.code, .finish(.success)])
        server.otherOutcome = .partialSuccess(remainingMethods: .keyboardInteractive)
        try self.connect(client, server)
        client.answer("1")
        self.interact()

        XCTAssertEqual(
            client.log,
            [
                "next password,publickey,hostbased", "partial keyboard-interactive", "next keyboard-interactive",
                "request code",
            ]
        )
        XCTAssertEqual(self.successes, 1)
    }

    func testCodeAndThenPassword() throws {
        let client = ClientDelegate([.keyboardInteractive, .password(.init(password: "p"))])
        let server = ServerDelegate([self.code, .finish(.partialSuccess(remainingMethods: .password))])
        server.otherOutcome = .success
        try self.connect(client, server)
        client.answer("1")
        self.interact()

        XCTAssertEqual(Array(client.log.suffix(2)), ["partial password", "next password"])
        XCTAssertEqual(self.successes, 1)
    }

    func testBanners() throws {
        let client = ClientDelegate([.keyboardInteractive])
        let server = ServerDelegate([self.code, .finish(.success)])
        try self.connect(client, server, banner: .init(message: "welcome", languageTag: ""))
        try self.sendToClient(.userAuthBanner(.init(message: "wait for the code", languageTag: "")))
        client.answer("1")
        self.interact()

        let banners = self.clientEvents.userEvents.compactMap { ($0 as? NIOUserAuthBannerEvent)?.message }
        XCTAssertEqual(banners, ["wait for the code", "welcome"])
        XCTAssertEqual(self.successes, 1)
        self.assertErrors(self.clientErrors, [])
    }

    func testDelegatesWithoutSupport() throws {
        let client = ClientDelegate([.keyboardInteractive])
        try self.connect(client, OldServerDelegate())
        XCTAssertEqual(client.log.last, "next password,publickey,hostbased")
        XCTAssertEqual(self.serverNumbers, [51])
        self.assertErrors(self.serverErrors, [])
    }

    func testClientDelegateWithoutSupport() throws {
        try self.connect(OldClientDelegate(), ServerDelegate([self.code]))
        XCTAssertEqual(self.clientNumbers, [50])
        self.assertErrors(self.clientErrors, [.invalidKeyboardInteractiveResponse])
    }

    // MARK: The client's answer comes too late, or not at all

    /// Lets the server end a request while the user is typing, and then answers it.
    private func assertLateAnswerIsDropped(
        errors: [NIOSSHError.ErrorType] = [],
        file: StaticString = #filePath,
        line: UInt = #line,
        _ interruption: () throws -> Void
    ) throws {
        let client = ClientDelegate([.keyboardInteractive])
        try self.connect(client, ServerDelegate([self.code]))
        XCTAssertEqual(client.requests.count, 1, file: file, line: line)

        try interruption()
        self.channel.run()
        XCTAssertEqual(client.withdrawn, 1, file: file, line: line)
        client.answer(secret)
        self.interact()

        XCTAssertEqual(self.clientNumbers, [50], file: file, line: line)
        self.assertErrors(self.clientErrors, errors, file: file, line: line)
    }

    func testAnswerAfterSuccess() throws {
        try self.assertLateAnswerIsDropped { try self.sendToClient(.userAuthSuccess) }
        XCTAssertEqual(self.successes, 1)
    }

    func testAnswerAfterFailure() throws {
        try self.assertLateAnswerIsDropped {
            try self.sendToClient(.userAuthFailure(.init(authentications: ["password"], partialSuccess: false)))
        }
    }

    func testAnswerAfterDisconnectMessage() throws {
        try self.assertLateAnswerIsDropped {
            try self.sendToClient(.disconnect(.init(reason: 2, description: "timeout", tag: "")))
        }
    }

    func testAnswerAfterSendingDisconnectMessage() throws {
        try self.assertLateAnswerIsDropped { try self.channel.clientSSHHandler?._disconnect() }
    }

    func testAnswerAfterEndOfConnection() throws {
        try self.assertLateAnswerIsDropped { self.channel.client.close(promise: nil) }
    }

    func testAnswerAfterSecondRequest() throws {
        try self.assertLateAnswerIsDropped(errors: [.protocolViolation]) {
            try self.sendToClient(.userAuthInfoRequest(.init(request: .init(name: "second", prompts: []))))
        }
    }

    func testAnswerAfterMalformedRequest() throws {
        try self.assertLateAnswerIsDropped(errors: [.invalidPacketFormat]) {
            var payload = ByteBuffer(integer: UInt8(60))
            payload.writeRepeatingByte(0, count: 12)
            payload.writeInteger(UInt32.max)
            try self.sendToClient(payload)
        }
    }

    func testLateAnswerIsNotSentForTheNextRequest() throws {
        let client = ClientDelegate([.keyboardInteractive, .keyboardInteractive])
        let server = ServerDelegate([self.code, self.code, .finish(.success)])
        try self.connect(client, server)
        try self.sendToClient(.userAuthFailure(.init(authentications: [], partialSuccess: false)))
        XCTAssertEqual(client.requests.count, 2)

        client.promises.first?.succeed(.init(answers: ["late"]))
        self.interact()
        XCTAssertEqual(self.clientNumbers, [50, 50])

        client.answer("2")
        self.interact()
        XCTAssertEqual(server.log, ["user23 starts", "user23 starts", "user23 2"])
        XCTAssertEqual(self.successes, 1)
        self.assertErrors(self.clientErrors, [])
    }

    func testWrongNumberOfAnswers() throws {
        let client = ClientDelegate([.keyboardInteractive])
        try self.connect(client, ServerDelegate([self.code]))
        client.answer(secret, secret)
        self.interact()
        XCTAssertEqual(self.clientNumbers, [50])
        self.assertErrors(self.clientErrors, [.invalidKeyboardInteractiveResponse])
    }

    func testCancelledAnswer() throws {
        enum Cancelled: Error { case byUser }
        let client = ClientDelegate([.keyboardInteractive])
        try self.connect(client, ServerDelegate([self.code]))
        client.promises.last?.fail(Cancelled.byUser)
        self.interact()
        XCTAssertEqual(self.clientNumbers, [50])
        XCTAssertEqual(self.clientErrors.errors.count, 1)
        XCTAssertTrue(self.clientErrors.errors.first is Cancelled)
    }

    func testClosingTheChannelWhenAsked() throws {
        let client = ClientDelegate([.keyboardInteractive])
        client.onRequest = { self.channel.client.close(promise: nil) }
        try self.connect(client, ServerDelegate([self.code]))
        XCTAssertEqual(client.requests.count, 1)
        XCTAssertEqual(client.withdrawn, 1)
        self.assertErrors(self.clientErrors, [])
    }

    // MARK: Hostile servers

    func testAsManyRequestsAsAllowed() throws {
        let text = NIOSSHKeyboardInteractiveStep.request(.init(instruction: "wait", prompts: []))
        let client = ClientDelegate([.keyboardInteractive])
        let limit = Constants.maximumKeyboardInteractiveRequests
        try self.connect(client, ServerDelegate(Array(repeating: text, count: limit) + [.finish(.success)]))
        XCTAssertEqual(client.requests.count, limit)
        XCTAssertEqual(self.successes, 1)
        self.assertErrors(self.clientErrors, [])
    }

    func testMoreRequestsThanAllowedInOneRead() throws {
        let client = ClientDelegate([.keyboardInteractive])
        try self.connect(client, ServerDelegate([]))
        let limit = Constants.maximumKeyboardInteractiveRequests

        var payload = ByteBuffer()
        payload.writeSSHMessage(.userAuthInfoRequest(.init(request: .init(instruction: "wait", prompts: []))))
        let protection = try XCTUnwrap(ServerTransportProtection.last)
        var packets = ByteBuffer()
        for _ in 0...limit {
            packets.writeImmutableBuffer(try protection.packet(payload))
        }
        _ = try? self.channel.client.writeInbound(packets)
        self.interact()

        XCTAssertEqual(client.requests.count, limit)
        XCTAssertEqual(self.clientNumbers.filter { $0 == 61 }.count, limit)
        self.assertErrors(self.clientErrors, [.protocolViolation])
        let error = try XCTUnwrap(self.clientErrors.errors.first)
        XCTAssertTrue("\(error)".contains("more than \(limit) requests"), "\(error)")
    }

    func testRequestDuringAnotherMethod() throws {
        for message in [
            SSHMessage.userAuthInfoRequest(.init(request: .init(prompts: []))),
            .userAuthInfoRequest(.init(request: .init(name: "x", prompts: [.init(prompt: "Code: ", echo: true)]))),
            self.answers(secret),
        ] {
            self.tearDown()
            self.setUp()
            let client = ClientDelegate([.password(.init(password: "p"))])
            let server = HeldPasswordDelegate()
            try self.connect(client, server)
            try self.sendToClient(message)
            XCTAssertEqual(client.requests.count, 0)
            XCTAssertEqual(self.clientErrors.errors.count, 1)
            XCTAssertEqual(self.clientNumbers, [50])
            server.promise?.succeed(.failure)
            self.interact()
        }
    }

    func testPasswordChangeRequest() throws {
        var request = ByteBuffer(integer: UInt8(60))
        request.writeSSHString("Your password has expired.".utf8)
        request.writeSSHString("en".utf8)
        let truncated = try XCTUnwrap(request.getSlice(at: 0, length: request.readableBytes - 1))
        let cases: [(payload: ByteBuffer, error: NIOSSHError.ErrorType)] = [
            (request, .passwordChangeRequired), (truncated, .invalidPacketFormat),
        ]
        for (payload, error) in cases {
            self.tearDown()
            self.setUp()
            let client = ClientDelegate([.password(.init(password: secret)), .password(.init(password: secret))])
            let server = HeldPasswordDelegate()
            try self.connect(client, server)
            try self.sendToClient(payload)
            self.assertErrors(self.clientErrors, [error])
            XCTAssertEqual(self.clientNumbers, [50])
            server.promise?.succeed(.failure)
            self.interact()
        }
    }

    func testRequestAfterARefusedPassword() throws {
        let client = ClientDelegate([.password(.init(password: "p")), .keyboardInteractive])
        try self.connect(client, ServerDelegate([self.code, .finish(.success)]))
        XCTAssertEqual(client.requests.count, 1)
        client.answer("1")
        self.interact()
        XCTAssertEqual(self.successes, 1)
        self.assertErrors(self.clientErrors, [])
    }

    func testRequestAfterSuccess() throws {
        let client = ClientDelegate([.keyboardInteractive])
        try self.connect(client, ServerDelegate([.finish(.success)]))
        try self.sendToClient(.userAuthInfoRequest(.init(request: .init(prompts: []))))
        XCTAssertEqual(client.requests.count, 0)
        XCTAssertEqual(self.clientErrors.errors.count, 1)
    }

    func testClientRefusesResponse() throws {
        let client = ClientDelegate([.keyboardInteractive])
        try self.connect(client, ServerDelegate([self.code]))
        try self.sendToClient(self.answers(secret))
        XCTAssertEqual(client.withdrawn, 1)
        self.assertErrors(self.clientErrors, [.protocolViolation])
    }

    // MARK: Hostile clients

    func testServerRefusesWrongNumberOfAnswers() throws {
        for message in [self.answers(), self.answers("1", "2")] {
            self.tearDown()
            self.setUp()
            let server = ServerDelegate([self.code, .finish(.success)])
            try self.connect(ClientDelegate([.keyboardInteractive]), server)
            try self.sendToServer(message)
            XCTAssertEqual(server.log, ["user23 starts"])
            XCTAssertEqual(self.serverNumbers, [60, 51])
            self.assertErrors(self.serverErrors, [])
        }
    }

    func testServerRefusesUnexpectedResponse() throws {
        let server = ServerDelegate([])
        try self.connect(ClientDelegate([.keyboardInteractive]), server)
        // The delegate hasn't asked anything yet.
        try self.sendToServer(self.answers(secret))
        self.assertErrors(self.serverErrors, [.protocolViolation])

        server.heldSteps.last?.succeed(.finish(.success))
        self.interact()
        XCTAssertEqual(self.serverNumbers, [])
    }

    func testServerRefusesRequest() throws {
        try self.connect(ClientDelegate([.keyboardInteractive]), ServerDelegate([self.code]))
        try self.sendToServer(.userAuthInfoRequest(.init(request: .init(prompts: []))))
        self.assertErrors(self.serverErrors, [.protocolViolation])
    }

    func testNewRequestAbortsTheAttemptOnTheServer() throws {
        let server = ServerDelegate([])
        try self.connect(ClientDelegate([.keyboardInteractive]), server)
        try self.sendToServer(self.request(.keyboardInteractive))
        XCTAssertEqual(server.heldSteps.count, 2)

        // The first attempt gets no response, whatever the delegate decides.
        server.heldSteps.first?.succeed(.finish(.success))
        self.interact()
        XCTAssertEqual(self.serverNumbers, [])

        server.heldSteps.last?.succeed(self.code)
        self.interact()
        XCTAssertEqual(self.serverNumbers, [60])

        // The same while the client is to answer.
        try self.sendToServer(self.request(.password("p")))
        XCTAssertEqual(self.serverNumbers, [60, 51])
        self.assertErrors(self.serverErrors, [])

        try self.sendToServer(self.answers(secret))
        XCTAssertEqual(self.serverErrors.errors.count, 1)
        XCTAssertEqual(server.log, ["user23 starts", "user23 starts", "other"])
    }

    func testTooManyAttemptsWhileTheDelegateIsAtWork() throws {
        let loop = EmbeddedEventLoop()
        let delegate = ServerDelegate([])
        var configuration = SSHServerConfiguration(
            hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
            userAuthDelegate: delegate
        )
        configuration.maxAuthAttempts = 1
        var server = UserAuthenticationStateMachine(role: .server(configuration), loop: loop, sessionID: ByteBuffer())
        _ = try server.receiveServiceRequest(.init(service: "ssh-userauth"))
        server.sendServiceAccept(.init(service: "ssh-userauth"))

        let request = SSHMessage.UserAuthRequestMessage(
            username: "user23",
            service: "ssh-connection",
            method: .keyboardInteractive
        )
        let first = try XCTUnwrap(server.receiveUserAuthRequest(request))
        let second = try XCTUnwrap(server.receiveUserAuthRequest(request))
        delegate.heldSteps.first?.succeed(.finish(.success))
        loop.run()

        guard case .abandoned = try first.wait() else { return XCTFail("The first attempt got a response") }
        guard case .disconnect = try second.wait() else { return XCTFail("The second attempt was not refused") }
        XCTAssertEqual(server.methodInProgress, .publicKey)
        XCTAssertEqual(delegate.heldSteps.count, 1)
    }

    func testStepAfterEndOfConnectionOnTheServer() throws {
        let server = ServerDelegate([])
        try self.connect(ClientDelegate([.keyboardInteractive]), server)
        self.channel.server.close(promise: nil)
        self.channel.run()
        server.heldSteps.last?.succeed(.finish(.success))
        self.interact()
        XCTAssertEqual(self.serverNumbers, [])
        self.assertErrors(self.serverErrors, [])
    }
}

/// Keeps the promise of a request for the test to complete.
private final class HeldPasswordDelegate: NIOSSHServerUserAuthenticationDelegate {
    let supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods = .password
    private(set) var promise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>?

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        self.promise = responsePromise
    }
}
