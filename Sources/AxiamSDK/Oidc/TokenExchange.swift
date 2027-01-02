import Foundation

// CONTRACT.md §15 — RFC 8693 token exchange. A backend holding a user's access token trades it
// for a *narrower* one before calling the next service.
//
// The rule this file must not paper over: an exchange only ever narrows. The server enforces
// that; this SDK's job is to not hide the refusals, because every one of them is the server
// telling the caller their assumption about their own privileges was wrong.

extension AxiamClient {

    static let tokenExchangeGrantType = "urn:ietf:params:oauth:grant-type:token-exchange"

    /// The `actor_token_type` this SDK sends, and the `subject_token_type` a caller names for
    /// the same-domain exchange of §15.1. There is no default: the type is a required
    /// parameter of ``tokenExchange(subjectToken:subjectTokenType:actorToken:scopes:audience:resource:tenantID:configuration:clientIP:)``.
    public static let accessTokenType = "urn:ietf:params:oauth:token-type:access_token"

    /// A JWT from a trusted external issuer — the cross-domain exchange of §15.7.
    ///
    /// Pass it as `subjectTokenType` to exchange a partner IdP's token. AXIAM also accepts
    /// ``accessTokenType`` for an external issuer, and refuses refresh and ID token types
    /// **by name**.
    public static let jwtTokenType = "urn:ietf:params:oauth:token-type:jwt"

    /// `POST /oauth2/token` with the RFC 8693 grant (§15.1).
    ///
    /// - Parameters:
    ///   - subjectToken: the token being exchanged — positional and first, because four
    ///     optional strings in positional order is a bug waiting to be written.
    ///   - subjectTokenType: what kind of token `subjectToken` is. **Required** (§15.1), with
    ///     no default: a default would be this SDK choosing which kind of credential the
    ///     caller holds, which is what §15.7 forbids. Pass ``accessTokenType`` for the
    ///     same-domain exchange, or ``jwtTokenType`` for a trusted external issuer's JWT
    ///     (§15.7). This SDK never reads `subjectToken` to decide the value: which kind of
    ///     token the caller holds is only the caller's to know, AXIAM refuses refresh and ID
    ///     token types by name, and a refusal is never retried as a different type.
    ///   - actorToken: **its presence selects delegation; its absence selects impersonation.**
    ///     Two different operations with different risk, and §15.2 rule 1 forbids papering over
    ///     the difference: this SDK supplies no default actor token and never substitutes its
    ///     own session for one. Passing nothing here asks for impersonation, and the server
    ///     refuses unless this client holds that grant.
    ///
    ///     **The actor token must have been issued to this client** (§15.2 rule 9, contract
    ///     1.60): obtain it with the same client's ``loginClientCredentials(scope:tenantID:configuration:)``
    ///     grant and pass its ``OidcTokenSet/accessToken`` here — its `sub` is this client's
    ///     `client_id`. A token issued to another client, a console sign-in or a service
    ///     account is answered `400` `invalid_request` ("actor_token was not issued to the
    ///     exchanging client"), which surfaces unchanged: not retried, not rewritten into an
    ///     impersonation, and not repaired by substituting a token of this SDK's own.
    ///   - scopes: omit to inherit the subject's, bounded by this client's registration. The
    ///     response's ``ExchangedToken/scope`` is what was actually granted, which may be
    ///     narrower than what was asked for even on success (§15.2 rule 7) — read it.
    ///   - clientIP: the end user's address as your backend saw it: one IPv4 or IPv6 address,
    ///     without a port (§15.2 rule 11, contract 1.75). Sent as `axiam_client_ip`, exactly as
    ///     given; the SDK never takes it from a request header. The server records it, marked as
    ///     unverified, and decides nothing on it. A malformed one is `invalid_request`; AXIAM
    ///     before 1.8.0 ignores it.
    ///
    /// What this deliberately does **not** do:
    ///
    /// - **No retry, downgrade or rewrite on `unauthorized_client`** (§15.2 rule 2). It means
    ///   either "this client may not exchange at all" or "this client may not impersonate";
    ///   both are registration facts an operator must fix, and reworking the request into a
    ///   delegation would send one the caller did not write.
    /// - **No auto-narrowing on `invalid_scope`** (§15.2 rule 3). The server refuses rather than
    ///   silently narrowing precisely so the caller finds out here.
    /// - **No refresh token, ever** (§15.2 rule 4). `TokenExchangeResponse` has no such field,
    ///   ``ExchangedToken`` has nowhere to put one, and this result never enters the §9
    ///   single-flight refresh guard. Re-run the exchange to get a fresh token.
    /// - **No adoption** (§15.2 rule 5). The exchanged token is not this client's session — not
    ///   even behind an opt-in flag, which is a MUST NOT here where adoption elsewhere is a MAY.
    ///   It is a token to hand onward in one outbound call; adopting it would silently
    ///   re-privilege every subsequent call this client makes.
    ///
    /// A cross-tenant subject token answers `invalid_grant`, and this SDK does not try to
    /// distinguish "wrong tenant" from "bad token" (§15.3): the server collapses them because
    /// telling them apart is a tenant-enumeration signal.
    public func tokenExchange(
        subjectToken: Sensitive<String>,
        subjectTokenType: String,
        actorToken: Sensitive<String>? = nil,
        scopes: [String]? = nil,
        audience: String? = nil,
        resource: String? = nil,
        tenantID: String? = nil,
        configuration: OidcConfiguration? = nil,
        clientIP: String? = nil
    ) async throws -> ExchangedToken {
        try ensureOpen()
        // §15.1: the type is required, and Swift already refused a call that named none. A
        // BLANK string is what the signature cannot catch — the shape a config-driven caller
        // produces — and it must not become an empty field on the wire.
        guard !subjectTokenType.trimmingCharacters(in: .whitespaces).isEmpty else {
            throw AxiamError.auth(AuthError(
                "tokenExchange requires a non-empty subjectTokenType (§15.1): pass "
                    + "AxiamClient.accessTokenType for an AXIAM access token, or "
                    + "AxiamClient.jwtTokenType for a trusted external issuer's JWT"))
        }
        let document = try await oidcConfiguration(configuration)

        // §15.1: the exchanging client authenticates — unlike §14's device, this is a
        // confidential service.
        var form = [
            "grant_type": Self.tokenExchangeGrantType,
            "subject_token": subjectToken.wrapped,
            // Whatever the caller named, verbatim. The subject token is NEVER decoded to pick
            // this (§15.7): which kind of token the caller holds is the caller's to know, and
            // a guess here is the difference between a request that is refused and one that
            // is silently reinterpreted.
            "subject_token_type": subjectTokenType,
            "client_id": try requireOidcClientID(),
            "client_secret": try requireOidcClientSecret("tokenExchange").wrapped,
        ]
        if let actorToken {
            form["actor_token"] = actorToken.wrapped
            form["actor_token_type"] = Self.accessTokenType
        }
        if let scopes, !scopes.isEmpty { form["scope"] = scopes.joined(separator: " ") }
        if let audience { form["audience"] = audience }
        if let resource { form["resource"] = resource }
        if let clientIP { form["axiam_client_ip"] = clientIP }

        let endpoint = try preferredEndpoint(document, { $0.tokenEndpoint }, required: document.tokenEndpoint)
        let response = try await oidcFormPost(endpoint, member: "token_endpoint", form: form, tenantID: tenantID)
        guard (200..<300).contains(response.status) else {
            // Dispatches on the `error` field before the status mapping (§15.3), and surfaces it
            // verbatim: no retry, no rewriting, no guess about which of the six it "really" was.
            throw oidcMapGrantError(response)
        }
        let wire = try oidcDecode(TokenExchangeWire.self, response.body, "token exchange")
        return ExchangedToken(
            accessToken: Sensitive(wire.access_token),
            // §15.2 rule 6: surfaced, never dropped — a client that asked for one type and
            // received another has to be able to tell.
            issuedTokenType: wire.issued_token_type,
            tokenType: wire.token_type,
            expiresIn: wire.expires_in,
            scope: wire.scope)
    }
}
