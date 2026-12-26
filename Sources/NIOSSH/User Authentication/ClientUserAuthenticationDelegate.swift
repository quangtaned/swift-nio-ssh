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

/// A ``NIOSSHClientUserAuthenticationDelegate`` is an object that can provide a sequence of
/// SSH user authentication methods based on the the acceptable list from the server.
///
/// This protocol defines the interface that will be used by the user authentication state
/// machine to move forward with challenges. Implementers of this protocol are free to take
/// time to actually get responses: for example, for password authentication it is possible
/// that the application would like to provide a user-interactive password prompt. This is
/// enabled by allowing implementers to satisfy a promise, rather than requiring that they
/// synchronously provide a response.
public protocol NIOSSHClientUserAuthenticationDelegate {
    /// Called when ``NIOSSH`` would like to attempt to offer a new authentication method.
    ///
    /// The callback is provided the authentication methods that the server is willing to accept in
    /// `availableMethods`. The delegate needs to provide an authentication offer by completing
    /// `nextChallengePromise`. If no further authentication offers are available (perhaps because the server
    /// has rejected them all) then this promise should be failed, which will terminate connection establishment.
    ///
    /// - parameters:
    ///     - availableMethods: The authentication methods the server is willing to accept.
    ///     - nextChallengePromise: An `EventLoopPromise` to be fulfilled with the next authentication offer.
    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    )

    /// Called when the server asks questions as part of keyboard-interactive authentication (RFC 4256).
    ///
    /// This only happens after offering ``NIOSSHUserAuthenticationOffer/Offer-swift.enum/keyboardInteractive``. A server
    /// may ask several times during one attempt, but never before the previous questions have been answered.
    ///
    /// If `request` has no prompts, ``NIOSSH`` answers it by itself and `responsePromise` is already complete. The name
    /// and the instruction should be displayed nevertheless.
    ///
    /// If the answers aren't needed any more, because the server has decided without them or the connection has ended,
    /// ``NIOSSH`` fails `responsePromise` with ``NIOSSHError/ErrorType/keyboardInteractiveRequestWithdrawn``. Observe its
    /// `futureResult` to stop asking the user. Completing the promise afterwards has no effect.
    ///
    /// Failing `responsePromise` sends nothing to the server and fires the error through the channel pipeline. The same
    /// happens if the number of answers differs from the number of prompts.
    ///
    /// The default implementation fails `responsePromise`.
    ///
    /// - parameters:
    ///     - request: The questions of the server.
    ///     - responsePromise: An `EventLoopPromise` to be fulfilled with one answer for each prompt.
    func keyboardInteractiveRequestReceived(
        _ request: NIOSSHKeyboardInteractiveRequest,
        responsePromise: EventLoopPromise<NIOSSHKeyboardInteractiveResponse>
    )

    /// Called when the server has accepted the last offer, but requires further authentication.
    ///
    /// ``nextAuthenticationType(availableMethods:nextChallengePromise:)`` is called directly afterwards, with the same
    /// methods. The default implementation does nothing.
    ///
    /// - parameters:
    ///     - remainingMethods: The authentication methods that can continue the authentication.
    func authenticationPartiallySucceeded(remainingMethods: NIOSSHAvailableUserAuthenticationMethods)
}

extension NIOSSHClientUserAuthenticationDelegate {
    public func keyboardInteractiveRequestReceived(
        _ request: NIOSSHKeyboardInteractiveRequest,
        responsePromise: EventLoopPromise<NIOSSHKeyboardInteractiveResponse>
    ) {
        responsePromise.fail(
            NIOSSHError.invalidKeyboardInteractiveResponse(reason: "the delegate does not answer requests")
        )
    }

    public func authenticationPartiallySucceeded(remainingMethods: NIOSSHAvailableUserAuthenticationMethods) {}
}
