//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2020 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import NIOCore

/// A ``NIOSSHServerUserAuthenticationDelegate`` is an object that can authorize users.
///
/// This protocol defines the interface that will be used by the user authentication state
/// machine to move forward with challenges. Implementers of this protocol are free to take
/// time to actually get responses: for example, in many cases it may be necessary to read files
/// from disk. This is enabled by allowing implementers to satisfy a promise, rather than
/// requiring that they synchronously provide a response.
///
/// Implementers should be aware that multiple authentication requests may be in flight at once:
/// they must be responded to in order. It is up to implementers to meet this requirement, it is
/// not enforced by the implementation.
public protocol NIOSSHServerUserAuthenticationDelegate {
    /// The authentication methods this delegate is willing to receive.
    var supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods { get }

    /// A user authentication request has been received.
    ///
    /// - parameters:
    ///     - request: The received user authentication request
    ///     - responsePromise: An `EventLoopPromise` that must be completed with the outcome of the user auth attempt.
    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    )

    /// A keyboard-interactive authentication attempt (RFC 4256) needs its next step.
    ///
    /// Called once when the client starts an attempt, and then for each answer of the client. Answers whose number
    /// differs from the number of prompts are refused without asking the delegate.
    ///
    /// If the client abandons the attempt, `stepPromise` is failed with
    /// ``NIOSSHError/ErrorType/keyboardInteractiveRequestWithdrawn`` and completing it has no effect.
    ///
    /// To refuse an answer, finish with a failure instead of asking again (RFC 4256 § 3.4). Only the attempts of a client
    /// count towards ``SSHServerConfiguration/maxAuthAttempts``, not its answers, so a delegate that asks again has to
    /// limit how often it does.
    ///
    /// Complete `stepPromise` with ``NIOSSHKeyboardInteractiveStep/finish(_:)`` also if something goes wrong. Failing the
    /// promise sends nothing, and the client goes on waiting.
    ///
    /// The default implementation refuses every attempt. Implement this method if ``supportedAuthenticationMethods``
    /// contains ``NIOSSHAvailableUserAuthenticationMethods/keyboardInteractive``.
    ///
    /// - parameters:
    ///     - username: The username for which the client would like to authenticate.
    ///     - response: The answers to the last request, or `nil` if a new attempt starts.
    ///     - stepPromise: An `EventLoopPromise` that must be completed with what to do next.
    func nextKeyboardInteractiveStep(
        username: String,
        response: NIOSSHKeyboardInteractiveResponse?,
        stepPromise: EventLoopPromise<NIOSSHKeyboardInteractiveStep>
    )
}

extension NIOSSHServerUserAuthenticationDelegate {
    public func nextKeyboardInteractiveStep(
        username: String,
        response: NIOSSHKeyboardInteractiveResponse?,
        stepPromise: EventLoopPromise<NIOSSHKeyboardInteractiveStep>
    ) {
        stepPromise.succeed(.finish(.failure))
    }
}
