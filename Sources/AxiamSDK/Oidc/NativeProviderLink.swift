import Foundation

// CONTRACT.md §38 row 3 (contract 1.74, MUST for this SDK) — link a provider to the signed-in
// account with the ID token the provider's NATIVE SDK gave the app.
//
// The sibling of §37's `loginWithProviderIdToken` (NativeSignIn.swift), and easy to confuse with
// it, so the differences are the design:
//
//   - §37 SIGNS IN: an `/oauth2/token` grant, no session needed, returns a token set this client
//     does not adopt. §38 row 3 LINKS: an authenticated JSON POST to `/api/v1`, riding this
//     client's console sign-in (its cookie jar), returning the link. A session obtained through
//     §37 cannot link at all — the server refuses an OAuth2 client's token with `403` (§38.1
//     rule 9) — so an iOS app that wants "Link Sign in with Apple" signs its user in with
//     `login` (or another first-party sign-in) on this client first.
//   - The step-up: the user's current password goes with the token (§38.1 rule 2).
//   - The nonce pair is the same: `nativeNonce()`'s `hashed` to the provider's SDK (for Apple,
//     `ASAuthorizationAppleIDRequest.nonce`), its `raw` here. The server hashes what it is sent.
//
// What is shared with §37: the server verifies the ID token exactly as §37 does, its refusals are
// one generic `400` this SDK does not refine, and the token is single-use, so the call is never
// retried. Recover with a fresh token and a fresh nonce.
//
// This is the only way to link **Sign in with Apple**: its browser return is a cross-site form
// post, so `LinkableProvider.linkableInBrowser` is `false` for Apple.

extension AxiamClient {

    /// `POST /api/v1/users/me/federation-links/native` (CONTRACT.md §38 row 3) — link the
    /// provider identity in a native SDK's ID token to the **signed-in** account.
    ///
    /// ```swift
    /// // `apple`: the LinkableProvider from listMyProviderLinks() with linkableWithNativeToken
    /// let nonce = client.nativeNonce()
    /// // give nonce.hashed to the provider's SDK (Apple: request.nonce = nonce.hashed) …
    /// let result = try await client.linkProviderIdToken(
    ///     provider: apple.id, idToken: Sensitive(idToken), nonce: nonce.raw,
    ///     currentPassword: Sensitive(password))
    /// show(result.link.externalAccount)
    /// ```
    ///
    /// Requires a **console sign-in** on this client (``login(email:password:)`` and the other
    /// first-party sign-ins), not the token set of
    /// ``loginWithProviderIdToken(provider:idToken:nonce:scopes:resource:tenantID:configuration:)``:
    /// a token minted for an OAuth2 client is refused `403` (§38.1 rule 9), and this SDK does not
    /// fall back to any other credential. Refused client-side, with no request, when the client
    /// holds no session.
    ///
    /// - Parameters:
    ///   - provider: the provider's configuration UUID or its `provider_slug`, sent exactly as
    ///     given (as §37 sends it). The provider must list the app's client ID
    ///     (``LinkableProvider/linkableWithNativeToken``).
    ///   - idToken: the provider's ID token. Single-use across the deployment; never logged or
    ///     kept.
    ///   - nonce: the **raw** nonce — ``ProviderNonce/raw`` from ``nativeNonce()`` — whose SHA-256
    ///     hex the provider's SDK was given. Never the hash, never the token's `nonce` claim.
    ///   - currentPassword: the signed-in user's current password (§38.1 rule 2). An account with
    ///     no password of its own is refused `403`; it confirms with
    ///     ``linkProviderIdTokenWithProof(provider:idToken:nonce:proof:state:)``.
    /// - Returns: the ``ProviderLinkResult``; ``ProviderLinkResult/alreadyLinked`` `true` is a
    ///   success. Show ``LinkedProvider/externalAccount`` to the person (rule 13).
    /// - Throws: a validation ``NetworkError`` for an empty `provider`, `idToken` or `nonce` (no
    ///   request) and for the server's `400` — one generic answer for every refused ID token,
    ///   deliberately not refined; ``AxiamError/auth(_:)`` for `401` (wrong password);
    ///   ``AxiamError/authz(_:)`` for `403` (not a console sign-in, or no password of its own)
    ///   and `409` (``ManagementFailure/conflict``: the identity is linked to another account).
    ///   **Exactly one request, never retried** — the provider's token is spent once checked.
    public func linkProviderIdToken(
        provider: String,
        idToken: Sensitive<String>,
        nonce: Sensitive<String>,
        currentPassword: Sensitive<String>,
        factorProof: SecondFactorProof? = nil
    ) async throws -> ProviderLinkResult {
        try await linkNative(
            "linkProviderIdToken", provider: provider, idToken: idToken, nonce: nonce,
            proof: .password(currentPassword), state: nil,
            factorProof: factorProof)
    }

    /// `POST /api/v1/users/me/federation-links/native/start` (§38.1 rule 16, contract 1.75) — begin
    /// a native link.
    ///
    /// Give ``NativeProviderLinkStart/nonceSHA256`` to the provider's SDK, ask it for a new sign-in,
    /// and pass the ID token with `nonce` and `state` to
    /// ``linkProviderIdTokenWithProof(provider:idToken:nonce:proof:state:)``. Exactly one request.
    public func startNativeProviderLink(provider: String) async throws -> NativeProviderLinkStart {
        let wire = try await linkCall(
            "startNativeProviderLink", FederationLinkPath.nativeStart, ["provider": provider],
            as: StartNativeFederationLinkWire.self)
        return NativeProviderLinkStart(
            state: wire.state, nonce: Sensitive(wire.nonce), nonceSHA256: wire.nonce_sha256,
            expiresInSecs: wire.expires_in_secs)
    }

    /// ``linkProviderIdToken(provider:idToken:nonce:currentPassword:)`` with a `proof` of either
    /// kind and the `nonce` and `state` of ``startNativeProviderLink(provider:)`` (§38.1 rules 15
    /// and 16). `state` is left out when `nil`.
    public func linkProviderIdTokenWithProof(
        provider: String,
        idToken: Sensitive<String>,
        nonce: Sensitive<String>,
        proof: LinkProof,
        state: String? = nil,
        factorProof: SecondFactorProof? = nil
    ) async throws -> ProviderLinkResult {
        try await linkNative(
            "linkProviderIdTokenWithProof", provider: provider, idToken: idToken, nonce: nonce,
            proof: proof, state: state,
            factorProof: factorProof)
    }

    private func linkNative(
        _ operation: String,
        provider: String,
        idToken: Sensitive<String>,
        nonce: Sensitive<String>,
        proof: LinkProof,
        state: String?,
        factorProof: SecondFactorProof?
    ) async throws -> ProviderLinkResult {
        try ensureOpen()
        // As §37.2 rule 4: empty inputs are refused locally, and nothing else about them is
        // judged here. The messages name the argument only.
        if provider.isEmpty {
            throw ManagementChecks.refusal(operation, "provider must not be empty (CONTRACT.md §38)")
        }
        if idToken.wrapped.isEmpty {
            throw ManagementChecks.refusal(operation, "idToken must not be empty (CONTRACT.md §38)")
        }
        if nonce.wrapped.isEmpty {
            throw ManagementChecks.refusal(operation, "nonce must not be empty (CONTRACT.md §38)")
        }
        try requireLinkSession(operation)

        let body = try StepUpMembers.adding(
            factorProof: factorProof,
            to: try federationLinkEncode(NativeFederationLinkBody(
                provider: provider,
                id_token: idToken.wrapped,
                nonce: nonce.wrapped,
                current_password: proof.currentPassword?.wrapped,
                step_up_token: proof.stepUpToken?.wrapped,
                state: state)),
            operation: operation)
        let http = try await federationLinkSend(.post, FederationLinkPath.native, body: body)
        guard http.status == 200 else { throw federationLinkError(http, operation) }
        return try federationLinkDecode(FederationLinkResultWire.self, http, operation).value
    }
}
