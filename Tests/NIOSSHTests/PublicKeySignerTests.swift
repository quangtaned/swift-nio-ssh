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
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import XCTest

@testable import NIOSSH

private typealias Offer = NIOSSHUserAuthenticationOffer.Offer

/// Keeps what it was asked to sign, for the test to complete.
private final class HeldSignatures: Sendable {
    typealias Request = (data: ByteBuffer, promise: EventLoopPromise<ByteBuffer>)
    private let held = NIOLockedValueBox<[Request]>([])

    var requests: [Request] { self.held.withLockedValue { $0 } }

    func offer(algorithm: String, publicKey: ByteBuffer) -> Offer {
        .publicKeySigner(
            .init(algorithm: algorithm, publicKey: publicKey) { data, promise in
                self.held.withLockedValue { $0.append((data, promise)) }
            }
        )
    }
}

private final class ClientDelegate: NIOSSHClientUserAuthenticationDelegate {
    private var offers: [Offer]
    private(set) var log: [String] = []

    init(_ offers: [Offer]) {
        self.offers = offers
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        self.log.append(availableMethods.strings.joined(separator: ","))
        let next = self.offers.isEmpty ? nil : self.offers.removeFirst()
        nextChallengePromise.succeed(next.map { .init(username: "user23", serviceName: "", offer: $0) })
    }
}

/// Accepts every key whose signature the library found right, and nothing else.
private final class ServerDelegate: NIOSSHServerUserAuthenticationDelegate {
    let supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods = [.publicKey, .password]
    private(set) var keys: [NIOSSHPublicKey] = []

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        if case .publicKey(let key) = request.request {
            self.keys.append(key.publicKey)
            responsePromise.succeed(.success)
        } else {
            responsePromise.succeed(.failure)
        }
    }
}

@available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
final class PublicKeySignerTests: XCTestCase {
    private var channel: BackToBackEmbeddedChannel!
    private var clientEvents: UserEventExpecter!
    private var clientErrors: ErrorLoggingHandler!

    override func setUp() {
        self.channel = BackToBackEmbeddedChannel()
        self.clientEvents = UserEventExpecter()
        self.clientErrors = ErrorLoggingHandler()
    }

    override func tearDown() {
        try? self.channel.finish()
        self.channel = nil
        ClientTransportProtection.last = nil
        ServerTransportProtection.last = nil
    }

    private func connect(_ client: ClientDelegate, _ server: ServerDelegate = ServerDelegate()) throws {
        var harness = TestHarness()
        harness.clientAuthDelegate = client
        harness.serverAuthDelegate = server
        harness.clientTransportProtectionSchemes = [ClientTransportProtection.self]
        harness.serverTransportProtectionSchemes = [ServerTransportProtection.self]
        try self.channel.configureWithHarness(harness)
        try self.channel.client.pipeline.syncOperations.addHandlers([self.clientEvents, self.clientErrors])
        try self.channel.activate()
        self.interact()
    }

    /// The error handler records the errors.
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

    /// The user authentication requests the client has sent.
    private var requests: [ByteBuffer] {
        (ClientTransportProtection.last?.sent ?? []).filter { $0.getInteger(at: $0.readerIndex) == UInt8(50) }
    }

    private var successes: Int { self.clientEvents.userEvents.filter { $0 is UserAuthSuccessEvent }.count }

    private func ed25519Blob(_ key: Curve25519.Signing.PrivateKey) -> ByteBuffer {
        var blob = ByteBuffer()
        blob.writeSSHString("ssh-ed25519".utf8)
        blob.writeSSHString(key.publicKey.rawRepresentation)
        return blob
    }

    private func signature(of data: ByteBuffer, with key: Curve25519.Signing.PrivateKey) throws -> ByteBuffer {
        var blob = ByteBuffer()
        blob.writeSSHString("ssh-ed25519".utf8)
        blob.writeSSHString(try key.signature(for: data.readableBytesView))
        return blob
    }

    /// RFC 4252 § 7 and RFC 8332 § 3: the algorithm has a name of its own, and the key keeps its type.
    func testBytesToSignAndToSend() throws {
        let loop = EmbeddedEventLoop()
        defer { XCTAssertNoThrow(try loop.syncShutdownGracefully()) }
        let sessionID = ByteBuffer(repeating: 7, count: 32)

        for (algorithm, type) in [
            ("rsa-sha2-256", "ssh-rsa"), ("rsa-sha2-512", "ssh-rsa"),
            ("rsa-sha2-512-cert-v01@openssh.com", "ssh-rsa-cert-v01@openssh.com"),
        ] {
            // Not a key: nothing may depend on what is in it. The part before the reader index doesn't belong to it.
            var key = ByteBuffer(string: "before")
            key.moveReaderIndex(forwardBy: 6)
            key.writeSSHString(type.utf8)
            key.writeBytes([0, 255, 1])
            let signature = ByteBuffer(bytes: [9, 0, 255])

            // Both begin with the message number and end with the key; one has the session before, the other the signature after.
            var request = ByteBuffer(integer: UInt8(50))
            for field in ["user23", "ssh-connection", "publickey"] {
                request.writeSSHString(field.utf8)
            }
            request.writeInteger(UInt8(1))
            request.writeSSHString(algorithm.utf8)
            request.writeSSHString(key.readableBytesView)
            var expectedData = ByteBuffer()
            expectedData.writeSSHString(sessionID.readableBytesView)
            expectedData.writeImmutableBuffer(request)
            request.writeSSHString(signature.readableBytesView)

            let held = HeldSignatures()
            let offer = NIOSSHUserAuthenticationOffer(
                username: "user23",
                serviceName: "",
                offer: held.offer(algorithm: algorithm, publicKey: key)
            )
            let future = SSHMessage.UserAuthRequestMessage.make(for: offer, sessionID: sessionID, on: loop)
            XCTAssertEqual(held.requests.map(\.data), [expectedData])
            held.requests.first?.promise.succeed(signature)
            loop.run()

            var written = ByteBuffer()
            let count = written.writeSSHMessage(.userAuthRequest(try future.wait()))
            XCTAssertEqual(written, request)
            XCTAssertEqual(count, request.readableBytes)
        }
    }

    func testDataIsTheSameAsForKeysOfTheLibrary() throws {
        let certificate = try InfiniteCertificateDelegate()
        let keys = [
            NIOSSHPrivateKey(ed25519Key: .init()).publicKey, NIOSSHPrivateKey(p521Key: .init()).publicKey,
            NIOSSHPublicKey(certificate.certifiedKey),
        ]
        for key in keys {
            var blob = ByteBuffer()
            blob.writeSSHHostKey(key)
            let session = ByteBuffer(repeating: 7, count: 32)
            let own = UserAuthSignablePayload(
                sessionIdentifier: session,
                userName: "user23",
                serviceName: "ssh-connection",
                publicKey: key
            )
            let opaque = UserAuthSignablePayload(
                sessionIdentifier: session,
                userName: "user23",
                serviceName: "ssh-connection",
                algorithm: key.keyPrefix,
                publicKey: blob
            )
            XCTAssertEqual(own.bytes, opaque.bytes)
        }
    }

    func testSignatureThatTakesTime() throws {
        let key = Curve25519.Signing.PrivateKey()
        let held = HeldSignatures()
        let client = ClientDelegate([held.offer(algorithm: "ssh-ed25519", publicKey: self.ed25519Blob(key))])
        let server = ServerDelegate()
        try self.connect(client, server)
        XCTAssertEqual(held.requests.count, 1)
        XCTAssertEqual(self.requests.count, 0)

        let request = try XCTUnwrap(held.requests.first)
        request.promise.succeed(try self.signature(of: request.data, with: key))
        self.interact()
        XCTAssertEqual(self.requests.count, 1)
        XCTAssertEqual(server.keys, [NIOSSHPrivateKey(ed25519Key: key).publicKey])
        XCTAssertEqual(self.successes, 1)
        XCTAssertEqual(self.clientErrors.errors.count, 0)
    }

    func testCertificate() throws {
        let certificate = try InfiniteCertificateDelegate()
        guard case .ecdsaP256(let key) = certificate.privateKey.backingKey else {
            return XCTFail("Not a P256 key")
        }
        var blob = ByteBuffer()
        blob.writeSSHHostKey(NIOSSHPublicKey(certificate.certifiedKey))
        let offer = Offer.publicKeySigner(
            .init(algorithm: "ecdsa-sha2-nistp256-cert-v01@openssh.com", publicKey: blob) { data, promise in
                promise.completeWith(
                    Result {
                        let signature = try key.signature(for: data.readableBytesView)
                        var blob = ByteBuffer()
                        blob.writeSSHSignature(NIOSSHSignature(backingSignature: .ecdsaP256(signature)))
                        return blob
                    }
                )
            }
        )
        try self.connect(ClientDelegate([offer]))
        // A server of this library refuses the algorithms of certificates, so the bytes are checked in its place.
        var request = try XCTUnwrap(self.requests.first)
        request.moveReaderIndex(forwardBy: 1)
        XCTAssertEqual(request.readSSHStringAsString(), "user23")
        XCTAssertEqual(request.readSSHStringAsString(), "ssh-connection")
        XCTAssertEqual(request.readSSHStringAsString(), "publickey")
        XCTAssertEqual(request.readSSHBoolean(), true)
        XCTAssertEqual(request.readSSHStringAsString(), "ecdsa-sha2-nistp256-cert-v01@openssh.com")
        XCTAssertEqual(request.readSSHString(), blob)
        var signature = try XCTUnwrap(request.readSSHString())
        XCTAssertNotNil(try signature.readSSHSignature())
        XCTAssertEqual(request.readableBytes, 0)
    }

    func testRefusedSignatureLeadsToTheNextOffer() throws {
        let key = Curve25519.Signing.PrivateKey()
        let held = HeldSignatures()
        let offer = held.offer(algorithm: "ssh-ed25519", publicKey: self.ed25519Blob(key))
        let client = ClientDelegate([offer, offer])
        try self.connect(client)
        // Right for other data.
        held.requests.first?.promise.succeed(try self.signature(of: ByteBuffer(string: "other"), with: key))
        self.interact()
        XCTAssertEqual(client.log, ["password,publickey,hostbased", "password,publickey"])
        XCTAssertEqual(held.requests.count, 2)

        let second = try XCTUnwrap(held.requests.last)
        second.promise.succeed(try self.signature(of: second.data, with: key))
        self.interact()
        XCTAssertEqual(self.successes, 1)
    }

    func testFailedSignature() throws {
        enum Refused: Error { case byAgent }
        let held = HeldSignatures()
        try self.connect(ClientDelegate([held.offer(algorithm: "rsa-sha2-512", publicKey: ByteBuffer())]))
        held.requests.first?.promise.fail(Refused.byAgent)
        self.interact()
        XCTAssertEqual(self.requests.count, 0)
        XCTAssertEqual(self.clientErrors.errors.count, 1)
        XCTAssertTrue(self.clientErrors.errors.first is Refused)
    }

    func testSignatureAfterTheEnd() throws {
        // The cookie, ten empty lists of names, a boolean and a reserved number.
        var keyExchange = ByteBuffer(integer: SSHMessage.KeyExchangeMessage.id)
        keyExchange.writeRepeatingByte(0, count: 16 + 10 * 4 + 1 + 4)
        var disconnect = ByteBuffer()
        disconnect.writeSSHMessage(.disconnect(.init(reason: 2, description: "timeout", tag: "")))

        let ends: [(name: String, end: () throws -> Void)] = [
            ("closed", { self.channel.client.close(promise: nil) }),
            ("disconnected", { try self.sendToClient(disconnect) }),
            ("violation", { try self.sendToClient(keyExchange) }),
        ]
        for (name, end) in ends {
            self.tearDown()
            self.setUp()
            let held = HeldSignatures()
            try self.connect(ClientDelegate([held.offer(algorithm: "rsa-sha2-512", publicKey: ByteBuffer())]))
            try end()
            self.interact()
            let errors = self.clientErrors.errors.count
            held.requests.first?.promise.succeed(ByteBuffer(string: "late"))
            self.interact()
            XCTAssertEqual(held.requests.count, 1, name)
            XCTAssertEqual(self.requests.count, 0, name)
            XCTAssertEqual(self.successes, 0, name)
            XCTAssertEqual(self.clientErrors.errors.count, errors, name)
        }
    }
}
