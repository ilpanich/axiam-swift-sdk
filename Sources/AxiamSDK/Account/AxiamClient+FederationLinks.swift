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
//   - **Secrets** (§38.3): `currentPassword`, `invitationToken`, `code`, and the native link's
//     `idToken` and `nonce` are `Sensitive` arguments, exposed only into the request bytes. No
//     error is built from a request: errors come from the response alone.

extension AxiamClient {

    enum FederationLinkPath {
        static let list = "api/v1/users/me/federation-links"
        static let start = "api/v1/users/me/federation-links/start"
        static let complete = "api/v1/users/me/federation-links/complete"
        static let native = "api/v1/users/me/federation-links/native"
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
            links: wire.links.map(\.value), providers: wire.providers.map(\.value))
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
    ///     requires (§38.1 rule 2). An account with no password of its own is refused `403` and
    ///     must set one first.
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
        invitationToken: Sensitive<String>? = nil
    ) async throws -> ProviderLinkStart {
        let operation = "startProviderLink"
        try ensureOpen()
        try requireLinkSession(operation)
        let body = try federationLinkEncode(StartFederationLinkBody(
            federation_config_id: federationConfigID,
            redirect_uri: redirectURI,
            current_password: currentPassword.wrapped,
            invitation_token: invitationToken?.wrapped))
        let http = try await federationLinkSend(.post, FederationLinkPath.start, body: body)
        guard http.status == 200 else { throw federationLinkError(http, operation) }
        let wire = try federationLinkDecode(StartFederationLinkWire.self, http, operation)
        return ProviderLinkStart(
            authorizeURL: wire.authorize_url, state: wire.state,
            expiresInSecs: wire.expires_in_secs)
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
        code: Sensitive<String>
    ) async throws -> ProviderLinkResult {
        let operation = "completeProviderLink"
        try ensureOpen()
        try requireLinkSession(operation)
        let body = try federationLinkEncode(CompleteFederationLinkBody(
            state: state, code: code.wrapped))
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
    public func unlinkProvider(linkID: String, currentPassword: Sensitive<String>) async throws {
        let operation = "unlinkProvider"
        try ensureOpen()
        guard UUID(uuidString: linkID) != nil else {
            throw ManagementChecks.refusal(
                operation, "linkID must be a link's UUID (CONTRACT.md §38); no request was sent")
        }
        try requireLinkSession(operation)
        let body = try federationLinkEncode(UnlinkFederationLinkBody(
            current_password: currentPassword.wrapped))
        let http = try await federationLinkSend(
            .delete, FederationLinkPath.link(linkID.lowercased()), body: body)
        guard http.status == 204 || http.status == 200 else {
            throw federationLinkError(http, operation)
        }
    }

    // MARK: - Shared mechanics (row 1 and row 3)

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
        body: Data?
    ) async throws -> HTTPResponseData {
        try ensureSignedIn()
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
        return ErrorMapper.mapManagement(
            status: http.status,
            message: "\(operation) failed: \(detail)",
            action: errBody?.action,
            resourceID: errBody?.resource_id,
            reasonCode: errBody?.reason_code)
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
    let current_password: String
    let invitation_token: String?
}

struct CompleteFederationLinkBody: Encodable {
    let state: String
    let code: String
}

struct UnlinkFederationLinkBody: Encodable {
    let current_password: String
}

struct NativeFederationLinkBody: Encodable {
    let provider: String
    let id_token: String
    let nonce: String
    let current_password: String
}
