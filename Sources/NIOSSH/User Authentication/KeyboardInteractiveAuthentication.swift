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

/// The questions a server asks in one round of keyboard-interactive authentication (RFC 4256 § 3.2).
///
/// All text comes from the server. Filter control characters before displaying it.
public struct NIOSSHKeyboardInteractiveRequest: Hashable, Sendable {
    /// One question to the user.
    public struct Prompt: Hashable, Sendable {
        /// The text to display. The server supplies all of it, including any trailing colon.
        public var prompt: String

        /// Whether to display what the user types. If this is `false`, mask the input.
        public var echo: Bool

        public init(prompt: String, echo: Bool) {
            self.prompt = prompt
            self.echo = echo
        }
    }

    /// The name of this request, suitable as a title. May be empty.
    public var name: String

    /// A text to display above the prompts. May be empty and may contain line breaks.
    public var instruction: String

    /// The questions, in the order in which they have to be answered. May be empty.
    public var prompts: [Prompt]

    public init(name: String = "", instruction: String = "", prompts: [Prompt]) {
        self.name = name
        self.instruction = instruction
        self.prompts = prompts
    }
}

/// The answers to a ``NIOSSHKeyboardInteractiveRequest``.
///
/// Answers are secrets, so neither the descriptions nor the mirror of this type contain them.
public struct NIOSSHKeyboardInteractiveResponse: Hashable, Sendable {
    /// One answer for each prompt, in the order of the prompts. An answer may be empty.
    public var answers: [String]

    public init(answers: [String]) {
        self.answers = answers
    }
}

extension NIOSSHKeyboardInteractiveResponse: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "NIOSSHKeyboardInteractiveResponse(\(self.answers.count) answers)"
    }

    public var debugDescription: String {
        self.description
    }

    public var customMirror: Mirror {
        Mirror(self, children: [])
    }
}

/// What a server does next in a keyboard-interactive authentication attempt.
public enum NIOSSHKeyboardInteractiveStep: Sendable {
    /// Ask the client these questions.
    case request(NIOSSHKeyboardInteractiveRequest)

    /// End the attempt with this outcome.
    case finish(NIOSSHUserAuthenticationOutcome)
}

/// One keyboard-interactive authentication attempt, on either side of the connection.
///
/// The copies of the state machine share this object with the callbacks of the promises given to the delegate. That is
/// how such a callback learns that the attempt has ended. May only be used on the event loop.
final class KeyboardInteractiveExchange {
    enum Phase {
        /// The peer has to send the next message. `promptCount` is the number of questions a server has asked.
        case waitingForPeer(promptCount: Int)

        /// The delegate has to complete a promise, which the closure fails.
        case waitingForDelegate(failPromise: (Error) -> Void)

        case ended
    }

    let username: String

    private(set) var phase: Phase

    /// How many requests for information the client has received in this attempt.
    var requestCount = 0

    init(username: String) {
        self.username = username
        self.phase = .waitingForPeer(promptCount: 0)
    }

    var hasEnded: Bool {
        if case .ended = self.phase { return true }
        return false
    }

    /// The number of questions the peer has to answer, or `nil` if it isn't the peer's turn.
    var promptCountIfWaitingForPeer: Int? {
        if case .waitingForPeer(let promptCount) = self.phase { return promptCount }
        return nil
    }

    private var isWaitingForDelegate: Bool {
        if case .waitingForDelegate = self.phase { return true }
        return false
    }

    /// Creates a promise for the delegate.
    func makeDelegatePromise<Value>(of: Value.Type, on loop: EventLoop) -> EventLoopPromise<Value> {
        let promise = loop.makePromise(of: Value.self)
        self.phase = .waitingForDelegate { error in
            // The state machine is being modified here. Whoever observes the promise must be free to call into it.
            loop.execute { promise.fail(error) }
        }
        return promise
    }

    /// Turns what the delegate provides into a message and the next phase.
    ///
    /// The result is `nil` if the attempt ended before the delegate completed its promise. If `body` throws, the attempt
    /// goes on waiting, so that the peer may still end it.
    func whenDelegateCompletes<Value, Message>(
        _ future: EventLoopFuture<Value>,
        _ body: @escaping (Value) throws -> (Message, Phase)
    ) -> EventLoopFuture<Message?> {
        future.assumeIsolatedUnsafeUnchecked().flatMapThrowing { value -> Message? in
            guard self.isWaitingForDelegate else { return nil }
            let (message, phase) = try body(value)
            self.phase = phase
            return message
        }.flatMapErrorThrowing { error -> Message? in
            guard self.isWaitingForDelegate else { return nil }
            throw error
        }.nonisolated()
    }

    /// Ends the attempt. What the delegate provides from now on is dropped.
    ///
    /// Returns whether the delegate was to provide something.
    @discardableResult
    func end() -> Bool {
        defer { self.phase = .ended }
        guard case .waitingForDelegate(let failPromise) = self.phase else { return false }
        failPromise(NIOSSHError.keyboardInteractiveRequestWithdrawn)
        return true
    }
}
