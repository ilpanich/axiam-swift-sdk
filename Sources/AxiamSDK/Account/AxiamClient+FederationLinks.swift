import Foundation

// CONTRACT.md §38 (contract 1.74) — linking a sign-in provider to an account that already
// exists and whose owner is signed in. Row 1, the browser link (`listMyProviderLinks`,
// `startProviderLink`, `completeProviderLink`, `unlinkProvider`), lives here; row 3, the native
// ID-token link, is `linkProviderIdToken` in `Oidc/NativeProviderLink.swift` and shares this
// file's request path. Row 2, an administrator's invitation, is the generated
// `client.users.inviteProviderLink(userID:body:)` (§27).
//
// These sit on the client beside the §25 account operations, not in a §27 namespace: the
// registry excludes them (§27.0). What the file is built around — §38.1 rules 9 to 13:
//
//   - **A console sign-in and nothing else** (rule 9). Every call rides this client's own
//     session — the cookie jar a `login` (or another first-party sign-in) filled. A token
//     minted for an OAuth2 client is refused `403` by the server, and this SDK never answers a
//     `403` by trying another credential. An app that signed its user in with §37
//     (`loginWithProviderIdToken`) holds such a token — and this client does not adopt it — so it
//     cannot link through these calls: send the person to the AXIAM console, or sign them in
//     with `login` first.
//   - **One cookie jar from start to completion** (rule 10). `startProviderLink` answers with
//     the `__Host-axiam_fed_bind` cookie; it lands in this client's §4 jar exactly as §12.1
//     rule 12b's federated sign-in binding does, and `completeProviderLink` on the SAME client
//     presents it. A completion from another client (another jar) is refused `401`.
//   - **The SDK does not run the browser leg** (rule 11): no URL is opened, no redirect
//     followed, no PKCE or nonce made (the server holds them), and `redirectURI` is sent
//     verbatim, unvalidated.
//   - **One request, every time** (rule 12): no §16 retry and no §9 refresh-and-re-send — the
//     calls go through `executeRequest` directly, which does neither. Every request but the
//     list carries a secret, and a `401` here is a wrong password or a spent state, which a
//     refresh does not cure and a re-send would count twice against the lockout policy.
//   - **Contract 1.75** (rules 14 to 19): a change is confirmed with a `LinkProof`, a password or
//     the token of a step-up at a linked provider, and a refused first provider sign-in may carry
//     a link offer. The SDK chooses no proof and starts no step-up, sign-in or accept of its own.
//   - **Secrets** (§38.3): `currentPassword`, `invitationToken`, `code`, and the native link's
//     `idToken` and `nonce` are `Sensitive` arguments, exposed only into the request bytes. No
//     error is built from a request: errors come from the response alone.

extension AxiamClient {

    enum FederationLinkPath {
        static let list = "api/v1/users/me/federation-links"
        static let start = "api/v1/users/me/federation-links/start"
        static let complete = "api/v1/users/me/federation-links/complete"
        static let native = "api/v1/users/me/federation-links/native"
        static let stepUpStart = "api/v1/users/me/federation-links/step-up/start"
        static let stepUpComplete = "api/v1/users/me/federation-links/step-up/complete"
        static let nativeStart = "api/v1/users/me/federation-links/native/start"
        static let offerComplete = "api/v1/users/me/federation-links/offer/complete"
        static let offer = "api/v1/auth/federation/link-offer"
        static let offerDecline = "api/v1/auth/federation/link-offer/decline"
        static func link(_ linkID: String) -> String { "api/v1/users/me/federation-links/\(linkID)" }
    }

    // MARK: - §38 row 1: list_my_provider_links

    /// `GET /api/v1/users/me/federation-links` (CONTRACT.md §38) — the signed-in account's
    /// provider links, and the providers it could link.
    ///
    /// Each ``LinkableProvider`` says how it can be linked: ``LinkableProvider/linkableInBrowser``
    /// for ``startProviderLink(federationConfigID:redirectURI:currentPassword:invitationToken:)``,
    /// ``LinkableProvider/linkableWithNativeToken`` for
    /// ``linkProviderIdToken(provider:idToken:nonce:currentPassword:)``. **Sign in with Apple is
    /// never linkable in the browser** — link it from the app with the ID token Apple's SDK gives.
    ///
    /// Requires a console sign-in (§38.1 rule 9). Refused client-side, with no request, when this
    /// client holds no session.
    ///
    /// - Throws: ``AxiamError/auth(_:)`` (`401`), ``AxiamError/authz(_:)`` (`403`: not a console
    ///   sign-in), and the ordinary §2 taxonomy otherwise. A `401` refreshes once and reads once
    ///   more (§9).
    public func listMyProviderLinks() async throws -> MyProviderLinks {
        let operation = "listMyProviderLinks"
        try ensureOpen()
        try requireLinkSession(operation)
        let http = try await replayableSend(method: .get, path: FederationLinkPath.list, body: nil)
        guard http.status == 200 else { throw federationLinkError(http, operation) }
        let wire = try federationLinkDecode(MyFederationLinksWire.self, http, operation)
        return MyProviderLinks(
            links: wire.links.map(\.value), providers: wire.providers.map(\.value),
            stepUp: wire.step_up?.value.map(LinkStepUpKind.init(rawValue:)),
            firstPassword: wire.first_password?.value.map(FirstPasswordKind.init(rawValue:)),
            managed: wire.managed?.value ?? false)
    }

    // MARK: - §38 row 1: start_provider_link

    /// `POST /api/v1/users/me/federation-links/start` (CONTRACT.md §38) — begin linking a
    /// provider to the signed-in account in the browser.
    ///
    /// Send the browser to the returned ``ProviderLinkStart/authorizeURL`` — **this SDK does not
    /// open it**, follow a redirect, or make PKCE or a nonce (§38.1 rule 11) — then, at the
    /// `redirectURI` callback, pass the `state` and `code` the provider returned to
    /// ``completeProviderLink(state:code:)`` **on this same client**: the response sets a
    /// browser-binding cookie in this client's jar, and the completion is refused `401` without
    /// it (rule 10). On iOS, `ASWebAuthenticationSession` is the usual way to run the browser leg.
    ///
    /// - Parameters:
    ///   - federationConfigID: the provider's configuration id (``LinkableProvider/id``).
    ///   - redirectURI: the callback route, sent verbatim. It must be on the deployment's SPA
    ///     origin list; the server — not this SDK — checks it (`400` otherwise).
    ///   - currentPassword: the signed-in user's current password — the step-up every link
    ///     requires (§38.1 rule 2). An account with no password of its own is refused `403`; it
    ///     confirms with ``startProviderLinkWithProof(federationConfigID:redirectURI:proof:invitationToken:)``.
    ///   - invitationToken: the secret of an administrator's invitation
    ///     (`users.inviteProviderLink`) when the flow was opened from one; omitted from the body
    ///     when `nil`. Spent by a successful start.
    /// - Throws: a validation ``NetworkError`` (`400`: missing password, bad redirect URI,
    ///   provider disabled or not linkable in the browser, invitation unusable),
    ///   ``AxiamError/auth(_:)`` (`401`: wrong password), ``AxiamError/authz(_:)`` (`403`: not a
    ///   console sign-in, or no password of its own; `404` as
    ///   ``ManagementFailure/notFound``: unknown provider). Exactly one request, never retried.
    public func startProviderLink(
        federationConfigID: String,
        redirectURI: String,
        currentPassword: Sensitive<String>,
        invitationToken: Sensitive<String>? = nil,
        factorProof: SecondFactorProof? = nil
    ) async throws -> ProviderLinkStart {
        try await startLink(
            "startProviderLink", federationConfigID: federationConfigID, redirectURI: redirectURI,
            proof: .password(currentPassword), invitationToken: invitationToken,
            factorProof: factorProof)
    }

    /// ``startProviderLink(federationConfigID:redirectURI:currentPassword:invitationToken:)`` with
    /// a `proof` of either kind (§38.1 rule 15). `403` with ``AuthzError/errorCode``
    /// `step_up_required` when the account needs another one.
    public func startProviderLinkWithProof(
        federationConfigID: String,
        redirectURI: String,
        proof: LinkProof,
        invitationToken: Sensitive<String>? = nil,
        factorProof: SecondFactorProof? = nil
    ) async throws -> ProviderLinkStart {
        try await startLink(
            "startProviderLinkWithProof", federationConfigID: federationConfigID,
            redirectURI: redirectURI, proof: proof, invitationToken: invitationToken,
            factorProof: factorProof)
    }

    private func startLink(
        _ operation: String,
        federationConfigID: String,
        redirectURI: String,
        proof: LinkProof,
        invitationToken: Sensitive<String>?,
        factorProof: SecondFactorProof?
    ) async throws -> ProviderLinkStart {
        try ensureOpen()
        try requireLinkSession(operation)
        let body = try StepUpMembers.adding(
            factorProof: factorProof,
            to: try federationLinkEncode(StartFederationLinkBody(
                federation_config_id: federationConfigID,
                redirect_uri: redirectURI,
                current_password: proof.currentPassword?.wrapped,
                step_up_token: proof.stepUpToken?.wrapped,
                invitation_token: invitationToken?.wrapped)),
            operation: operation)
        let http = try await federationLinkSend(.post, FederationLinkPath.start, body: body)
        guard http.status == 200 else { throw federationLinkError(http, operation) }
        return try federationLinkDecode(StartFederationLinkWire.self, http, operation).value
    }

    // MARK: - §38 row 1: complete_provider_link

    /// `POST /api/v1/users/me/federation-links/complete` (CONTRACT.md §38) — finish a link
    /// ``startProviderLink(federationConfigID:redirectURI:currentPassword:invitationToken:)``
    /// began, with the `state` and `code` the provider returned to the `redirect_uri`.
    ///
    /// Call it on the **same client** that started the link: the start's binding cookie is in
    /// this client's jar and goes out with this request (§38.1 rule 10).
    ///
    /// - Returns: the ``ProviderLinkResult``. ``ProviderLinkResult/alreadyLinked`` `true` is a
    ///   success, not an error. Show ``LinkedProvider/externalAccount`` to the person (rule 13).
    /// - Throws: ``AxiamError/auth(_:)`` (`401`: unknown, spent, foreign or expired state, a
    ///   missing binding cookie, or a provider that did not authenticate the user again),
    ///   ``AxiamError/authz(_:)`` (`403`: not a console sign-in; `409` as
    ///   ``ManagementFailure/conflict``: the identity is linked to another account — never
    ///   turned into an unlink and re-link). Exactly one request, never retried.
    public func completeProviderLink(
        state: String,
        code: Sensitive<String>,
        callbackConfigID: String? = nil,
        iss: String? = nil
    ) async throws -> ProviderLinkResult {
        let operation = "completeProviderLink"
        try ensureOpen()
        try requireLinkSession(operation)
        let body = try federationLinkEncode(CompleteFederationLinkBody(
            state: state, code: code.wrapped, callback_config_id: callbackConfigID, iss: iss))
        let http = try await federationLinkSend(.post, FederationLinkPath.complete, body: body)
        guard http.status == 200 else { throw federationLinkError(http, operation) }
        return try federationLinkDecode(FederationLinkResultWire.self, http, operation).value
    }

    // MARK: - §38 row 1: unlink_provider

    /// `DELETE /api/v1/users/me/federation-links/{link_id}` (CONTRACT.md §38) — remove one of
    /// the signed-in account's links. The body `{"current_password": …}` travels on the
    /// `DELETE`, with `Content-Type: application/json`.
    ///
    /// - Parameters:
    ///   - linkID: the link's id (``LinkedProvider/id``), a UUID. Anything else is refused
    ///     locally, before any request — it is a path segment, and this SDK does not send a
    ///     password to a path it did not mean to.
    ///   - currentPassword: the step-up (§38.1 rule 2).
    /// - Throws: a validation ``NetworkError`` (`400`, or a non-UUID `linkID` with no request),
    ///   ``AxiamError/auth(_:)`` (`401`: wrong password), ``AxiamError/authz(_:)`` (`403`; `404`
    ///   as ``ManagementFailure/notFound``: not this account's link; `409` as
    ///   ``ManagementFailure/conflict``: it is the account's last way in — set a password, add a
    ///   passkey or link another provider first). Exactly one request, never retried. The
    ///   account holder is mailed on success.
    public func unlinkProvider(
        linkID: String, currentPassword: Sensitive<String>, factorProof: SecondFactorProof? = nil
    ) async throws {
        try await unlink(
            "unlinkProvider", linkID: linkID, proof: .password(currentPassword),
            factorProof: factorProof)
    }

    /// ``unlinkProvider(linkID:currentPassword:)`` with a `proof` of either kind (§38.1 rule 15).
    public func unlinkProviderWithProof(
        linkID: String, proof: LinkProof, factorProof: SecondFactorProof? = nil
    ) async throws {
        try await unlink(
            "unlinkProviderWithProof", linkID: linkID, proof: proof, factorProof: factorProof)
    }

    private func unlink(
        _ operation: String, linkID: String, proof: LinkProof, factorProof: SecondFactorProof?
    ) async throws {
        try ensureOpen()
        guard UUIDText.isHyphenated(linkID) else {
            throw ManagementChecks.refusal(
                operation, "linkID must be a link's UUID (CONTRACT.md §38); no request was sent")
        }
        try requireLinkSession(operation)
        let body = try StepUpMembers.adding(
            factorProof: factorProof,
            to: try federationLinkEncode(UnlinkFederationLinkBody(
                current_password: proof.currentPassword?.wrapped,
                step_up_token: proof.stepUpToken?.wrapped)),
            operation: operation)
        let http = try await federationLinkSend(
            .delete, FederationLinkPath.link(linkID.lowercased()), body: body)
        guard http.status == 204 || http.status == 200 else {
            throw federationLinkError(http, operation)
        }
    }

    // MARK: - Contract 1.75: step-up at a linked provider (§38.1 rule 14)

    /// `POST /api/v1/users/me/federation-links/step-up/start` — begin the sign-in at a linked
    /// provider that confirms a change, for an account without a password.
    ///
    /// `linkID` is a link whose ``LinkedProvider/canStepUp`` is `true`. As with
    /// ``startProviderLink(federationConfigID:redirectURI:currentPassword:invitationToken:)``, send
    /// the browser to the returned URL, and compare `state` at the callback before you call
    /// ``completeProviderLinkStepUp(state:code:)`` on this same client. The callback can carry
    /// `error` instead of `code`, an open set (`another_identity`, `sign_in_time_missing`,
    /// `sign_in_too_old`, `provider_error`, the provider's own codes). Exactly one request.
    public func startProviderLinkStepUp(
        linkID: String, redirectURI: String
    ) async throws -> ProviderLinkStart {
        try await linkCall(
            "startProviderLinkStepUp", FederationLinkPath.stepUpStart,
            ["link_id": linkID, "redirect_uri": redirectURI], as: StartFederationLinkWire.self
        ).value
    }

    /// `POST /api/v1/users/me/federation-links/step-up/complete` — the token for
    /// ``LinkProof/stepUpToken(_:)``.
    ///
    /// `403` with ``AuthzError/errorCode`` `step_up_unavailable` and a ``AuthzError/reasonCode``
    /// when the provider does not show a new sign-in. For `sign_in_too_old`, sign out at the
    /// provider and try again; for `sign_in_time_missing`, use another linked provider or a
    /// password. Exactly one request.
    public func completeProviderLinkStepUp(
        state: String, code: Sensitive<String>,
        callbackConfigID: String? = nil, iss: String? = nil
    ) async throws -> ProviderLinkStepUp {
        var body = ["state": state, "code": code.wrapped]
        body["callback_config_id"] = callbackConfigID
        body["iss"] = iss
        let wire = try await linkCall(
            "completeProviderLinkStepUp", FederationLinkPath.stepUpComplete, body,
            as: LinkStepUpWire.self)
        return ProviderLinkStepUp(
            stepUpToken: Sensitive(wire.step_up_token), expiresInSecs: wire.expires_in_secs)
    }

    // MARK: - Contract 1.75: link offers (§38.1 rule 17)

    /// `POST /api/v1/auth/federation/link-offer` — who the link offer of a refused provider sign-in
    /// (``AuthzError/linkOffer``) would link. Needs no session, but the client that made the
    /// sign-in: its cookie jar holds the binding.
    ///
    /// Show ``ProviderLinkOffer/externalAccount`` and ``ProviderLinkOffer/externalName`` before you
    /// ask for a password. `401` with ``AuthError/reasonCode`` `link_offer_invalid` when the offer
    /// is gone. Exactly one request.
    public func getProviderLinkOffer(_ offer: Sensitive<String>) async throws -> ProviderLinkOffer {
        let wire = try await linkCall(
            "getProviderLinkOffer", FederationLinkPath.offer, ["offer": offer.wrapped],
            needsSession: false, as: LinkOfferWire.self)
        return ProviderLinkOffer(
            providerName: wire.provider_name, providerKind: wire.provider_kind,
            federationConfigID: wire.federation_config_id, externalAccount: wire.external_account,
            externalName: wire.external_name, email: wire.email, orgSlug: wire.org_slug,
            tenantSlug: wire.tenant_slug, expiresInSecs: wire.expires_in_secs)
    }

    /// `POST /api/v1/auth/federation/link-offer/decline` — needs no session. Exactly one request.
    public func declineProviderLinkOffer(_ offer: Sensitive<String>) async throws {
        let operation = "declineProviderLinkOffer"
        try ensureOpen()
        let http = try await federationLinkSend(
            .post, FederationLinkPath.offerDecline,
            body: try federationLinkEncode(["offer": offer.wrapped]), needsSession: false)
        guard http.status == 204 || http.status == 200 else {
            throw federationLinkError(http, operation)
        }
    }

    /// `POST /api/v1/users/me/federation-links/offer/complete` — link the offered provider to the
    /// account now signed in to this client.
    ///
    /// After an ordinary ``login(email:password:)`` made since the offer, `proof` is not needed.
    /// `403` `step_up_required` asks for one: with ``AuthzError/reasonCode`` `current_password` the
    /// password, without it a step-up token. `401` without a ``AuthError/reasonCode`` is a wrong
    /// proof, and the offer can still be used; so it can after `409`
    /// `signed_in_to_another_account`. `401` `link_offer_invalid` ends it. Exactly one request.
    public func acceptProviderLinkOffer(
        _ offer: Sensitive<String>, proof: LinkProof? = nil,
        factorProof: SecondFactorProof? = nil
    ) async throws -> ProviderLinkResult {
        var body = ["offer": offer.wrapped]
        body["current_password"] = proof?.currentPassword?.wrapped
        body["step_up_token"] = proof?.stepUpToken?.wrapped
        return try await linkCall(
            "acceptProviderLinkOffer", FederationLinkPath.offerComplete, body,
            factorProof: factorProof, as: FederationLinkResultWire.self
        ).value
    }

    // MARK: - Shared mechanics (row 1 and row 3)

    /// One `POST` of string members that answers `200` with a `T`.
    func linkCall<T: Decodable>(
        _ operation: String, _ path: String, _ body: [String: String], needsSession: Bool = true,
        factorProof: SecondFactorProof? = nil, as type: T.Type
    ) async throws -> T {
        try ensureOpen()
        if needsSession { try requireLinkSession(operation) }
        let http = try await federationLinkSend(
            .post, path,
            body: try StepUpMembers.adding(
                factorProof: factorProof, to: try federationLinkEncode(body),
                operation: operation),
            needsSession: needsSession)
        guard http.status == 200 else { throw federationLinkError(http, operation) }
        return try federationLinkDecode(type, http, operation)
    }

    /// §38.1 rule 9's precondition, checked locally: these operations act on the signed-in
    /// account, so a client holding no session has nothing to send. No request is made.
    func requireLinkSession(_ operation: String) throws {
        guard hasActiveSession else {
            throw AxiamError.auth(AuthError(
                "\(operation) requires a console sign-in: call login() first. A token minted "
                    + "for an OAuth2 client — a native sign-in's included — is refused "
                    + "(CONTRACT.md §38.1 rule 9). No request was sent."))
        }
    }

    /// One request on this client's own path — §5 tenant headers, the §4 cookie jar in both
    /// directions, the §3 CSRF echo — and nothing else: no §16 retry, no §9 re-send (§38.1
    /// rule 12). The binding cookie a start sets is stored into the jar here.
    func federationLinkSend(
        _ method: HTTPRequestMethod,
        _ path: String,
        body: Data?,
        needsSession: Bool = true
    ) async throws -> HTTPResponseData {
        if needsSession { try ensureSignedIn() }
        return try await executeRequest(
            method: method, url: config.baseURL.appendingPathComponent(path), body: body)
    }

    /// §38.2: the §3 table, with `404` as the §27 not-found error and `409` as the §27
    /// conflict (both ``AxiamError/authz(_:)``), `400` a validation ``NetworkError`` and `429`
    /// a ``NetworkError`` carrying the status. Built from the response alone, so no argument —
    /// and no secret among them — can reach the error.
    func federationLinkError(_ http: HTTPResponseData, _ operation: String) -> AxiamError {
        let errBody = try? JSONDecoder().decode(ErrorBody.self, from: http.body)
        let detail = errBody?.message ?? errBody?.error ?? "HTTP \(http.status)"
        return ErrorMapper.withStepUp(ErrorMapper.withLinkDetails(ErrorMapper.mapManagement(
            status: http.status,
            message: "\(operation) failed: \(detail)",
            action: errBody?.action,
            resourceID: errBody?.resource_id), errBody), status: http.status, errBody)
    }

    func federationLinkEncode<T: Encodable>(_ value: T) throws -> Data {
        do {
            return try JSONEncoder().encode(value)
        } catch {
            throw AxiamError.network(NetworkError("Failed to encode request body"))
        }
    }

    func federationLinkDecode<T: Decodable>(
        _ type: T.Type,
        _ http: HTTPResponseData,
        _ operation: String
    ) throws -> T {
        do {
            return try JSONDecoder().decode(type, from: http.body)
        } catch {
            throw AxiamError.network(
                NetworkError("\(operation): failed to decode response body", cause: error))
        }
    }
}

// MARK: - Request bodies
//
// Synthesised `Encodable`: an optional member is OMITTED when `nil` (`encodeIfPresent`), which
// is what §38.5 test 1 asks of `invitation_token`. The secrets are plain `String`s here only for
// the length of one `encode`; these values are built and dropped inside the call.

struct StartFederationLinkBody: Encodable {
    let federation_config_id: String
    let redirect_uri: String
    let current_password: String?
    let step_up_token: String?
    let invitation_token: String?
}

struct CompleteFederationLinkBody: Encodable {
    let state: String
    let code: String
    let callback_config_id: String?
    let iss: String?
}

struct UnlinkFederationLinkBody: Encodable {
    let current_password: String?
    let step_up_token: String?
}

struct NativeFederationLinkBody: Encodable {
    let provider: String
    let id_token: String
    let nonce: String
    let current_password: String?
    let step_up_token: String?
    let state: String?
}
