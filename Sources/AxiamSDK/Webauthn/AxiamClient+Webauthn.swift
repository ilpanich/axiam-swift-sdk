import Foundation

// CONTRACT.md §24 — the WebAuthn relying-party layer.
//
// The six wire operations plus §24.6a's JSON bridge. These are available on every build,
// including Linux: §24.6b's ceremony helper is what needs `AuthenticationServices`, and
// rule 1 forbids making it the only way to reach these.
extension AxiamClient {

    private enum WebauthnPath {
        static let registerStart = "api/v1/auth/webauthn/register/start"
        static let registerFinish = "api/v1/auth/webauthn/register/finish"
        static let stepUpStart = "api/v1/auth/webauthn/step-up/start"
        static let authenticateStart = "api/v1/auth/webauthn/authenticate/start"
        static let authenticateFinish = "api/v1/auth/webauthn/authenticate/finish"
        static let discoverableStart = "api/v1/auth/webauthn/authenticate/discoverable/start"
        static let discoverableFinish = "api/v1/auth/webauthn/authenticate/discoverable/finish"
        static let setupRegisterStart = "api/v1/auth/webauthn/setup/register/start"
        static let setupRegisterFinish = "api/v1/auth/webauthn/setup/register/finish"
    }

    /// `POST /api/v1/auth/webauthn/register/start` (CONTRACT.md §24.1) — begin enrolling a
    /// passkey for the signed-in user.
    ///
    /// Requires a session, and refuses **client-side with no wire call** when there is none
    /// — the shape §1.1 rule 3 requires of `getUserInfo`.
    ///
    /// The returned options are the server's, untouched (§24.0). A `503` here means the
    /// tenant's attestation policy needs FIDO metadata the server cannot reach: a
    /// configuration state, not a transient one, and §24.4 rule 2 deliberately does not
    /// retry it.
    ///
    /// Takes a console sign-in only: a token minted for an OAuth2 client is `403` (§34.11 (a)).
    public func webauthnRegisterStart() async throws -> WebauthnChallenge {
        try ensureOpen()
        try ensureSignedIn()
        try requireWebauthnSession("webauthnRegisterStart")
        let http = try await replayableSend(
            method: .post, path: WebauthnPath.registerStart, body: Data("{}".utf8))
        return try parseWebauthnStartResponse(http)
    }

    /// `POST /api/v1/auth/webauthn/register/finish` (CONTRACT.md §24.1) — hand the
    /// authenticator's answer back and store the credential.
    ///
    /// Takes a console sign-in only: a token minted for an OAuth2 client is `403` (§34.11 (a)).
    ///
    /// - Parameters:
    ///   - stateToken: the token from ``webauthnRegisterStart()``.
    ///   - credentialName: the label to store the credential under.
    ///   - response: the platform's own response JSON, **verbatim** (§24.6a rule 2). It
    ///     reaches the wire byte for byte, because re-encoding a signed buffer is three
    ///     chances to corrupt it in service of nothing.
    ///   - currentPassword: the signed-in user's current password (CONTRACT.md §5.2 rule 4,
    ///     contract 1.74). The server requires it to register **any** passkey or security key,
    ///     the first included, so a session alone cannot plant one; a directory account
    ///     sends its directory password. Sent as
    ///     `current_password` when given, omitted when `nil`; never cached or replayed. A
    ///     missing one the server needs is `400` (``AxiamError/network(_:)``), a wrong one `401`
    ///     (``AxiamError/auth(_:)``), counted against the lockout policy and never re-sent.
    @discardableResult
    public func webauthnRegisterFinish(
        stateToken: Sensitive<String>,
        credentialName: String,
        response: String,
        currentPassword: Sensitive<String>? = nil,
        stepUpToken: Sensitive<String>? = nil,
        factorProof: SecondFactorProof? = nil
    ) async throws -> WebauthnCredential {
        try ensureOpen()
        try ensureSignedIn()
        try requireWebauthnSession("webauthnRegisterFinish")

        var extraFields = ["credential_name": credentialName]
        if let currentPassword {
            extraFields["current_password"] = currentPassword.wrapped
        }
        let body = try StepUpMembers.adding(
            stepUpToken: stepUpToken, factorProof: factorProof,
            to: try Self.webauthnFinishBody(
                stateToken: stateToken,
                response: response,
                operation: "webauthnRegisterFinish",
                extraFields: extraFields
            ),
            operation: "webauthnRegisterFinish")
        let http = try await webauthnRawSend(path: WebauthnPath.registerFinish, body: body)
        guard http.status == 200 || http.status == 201 else {
            throw webauthnFinishErrorSurfacingPolicyMessage(http, operation: "webauthnRegisterFinish")
        }

        let wire = try webauthnDecode(WebauthnCredentialResponse.self, http)
        return WebauthnCredential(
            id: wire.id,
            credentialID: wire.credential_id,
            name: wire.name,
            credentialType: wire.credential_type,
            createdAt: wire.created_at,
            lastUsedAt: wire.last_used_at,
            algorithm: wire.algorithm
        )
    }

    /// `POST /api/v1/auth/webauthn/authenticate/start` (CONTRACT.md §24.1) — begin the
    /// **second-factor** ceremony.
    ///
    /// Continues a ``login(email:password:)`` that answered `.mfaRequired` with
    /// `"webauthn"` among its available methods. Pass `nil` to use the challenge token that
    /// login retained internally, exactly as ``verifyMfa(_:)`` does.
    ///
    /// A different flow from ``webauthnDiscoverableStart(workspace:)``, not the same one
    /// with a flag (§24.2) — which is why a challenge token is required here and rejected
    /// there.
    /// `POST /api/v1/auth/webauthn/step-up/start` (§24.1, contract 1.77): the challenge that a
    /// passkey or security key of the signed-in account answers to prove a second factor. The
    /// answer goes, with ``WebauthnChallenge/stateToken``, into
    /// ``SecondFactorProof/webauthn(stateToken:response:)`` of the next change. Opens no session
    /// and adopts nothing.
    public func webauthnStepUpStart() async throws -> WebauthnChallenge {
        try ensureOpen()
        try ensureSignedIn()
        try requireWebauthnSession("webauthnStepUpStart")
        let http = try await replayableSend(
            method: .post, path: WebauthnPath.stepUpStart, body: nil)
        return try parseWebauthnStartResponse(http)
    }

    public func webauthnAuthenticateStart(
        challengeToken: Sensitive<String>? = nil
    ) async throws -> WebauthnChallenge {
        try ensureOpen()
        guard let token = challengeToken ?? currentChallengeToken() else {
            throw AxiamError.auth(AuthError(
                "webauthnAuthenticateStart needs the challenge token from a login that "
                    + "answered mfaRequired (CONTRACT.md §24.2)."
            ))
        }
        let body = try Self.webauthnJSONObject(["challenge_token": token.expose()])
        return try await webauthnStart(path: WebauthnPath.authenticateStart, body: body)
    }

    /// `POST /api/v1/auth/webauthn/authenticate/finish` (CONTRACT.md §24.1).
    ///
    /// On success the client is signed in: the server sets the same cookie triple
    /// `POST /api/v1/auth/login` sets, and the §17 decision memo is cleared because the
    /// subject changed (§24.3).
    @discardableResult
    public func webauthnAuthenticateFinish(
        stateToken: Sensitive<String>,
        response: String
    ) async throws -> WebauthnLoginResult {
        try await webauthnFinish(
            path: WebauthnPath.authenticateFinish,
            stateToken: stateToken,
            response: response,
            operation: "webauthnAuthenticateFinish"
        )
    }

    /// `POST /api/v1/auth/webauthn/authenticate/discoverable/start` (CONTRACT.md §24.1) —
    /// begin the usernameless ceremony.
    ///
    /// A **primary factor**: nothing precedes it, `allowCredentials` comes back empty, and
    /// the assertion itself identifies the user. Pass `nil` for `workspace` to have it
    /// filled from this client's own configured identity.
    ///
    /// Unlike `authenticate/finish`, `discoverable/finish` fires the `login.post_auth`
    /// reactor hook (§22.5) — the former continues a login already gated at its password
    /// step, and this one has no such step.
    public func webauthnDiscoverableStart(
        workspace: WebauthnWorkspace? = nil
    ) async throws -> WebauthnChallenge {
        try ensureOpen()
        let body = try webauthnWorkspaceBody(workspace)
        return try await webauthnStart(path: WebauthnPath.discoverableStart, body: body)
    }

    /// `POST /api/v1/auth/webauthn/authenticate/discoverable/finish` (CONTRACT.md §24.1).
    /// Adopts credentials exactly as ``webauthnAuthenticateFinish(stateToken:response:)``
    /// does.
    @discardableResult
    public func webauthnDiscoverableFinish(
        stateToken: Sensitive<String>,
        response: String
    ) async throws -> WebauthnLoginResult {
        try await webauthnFinish(
            path: WebauthnPath.discoverableFinish,
            stateToken: stateToken,
            response: response,
            operation: "webauthnDiscoverableFinish"
        )
    }

    /// `POST /api/v1/auth/webauthn/setup/register/start` (CONTRACT.md §24.1, contract 1.45)
    /// — the WebAuthn twin of ``mfaSetupEnroll(setupToken:)``: begin enrolling a passkey or
    /// security key as the **first** factor a forced-enrolment login demanded.
    ///
    /// Reached the same way ``mfaSetupEnroll(setupToken:)`` is: `login` answered
    /// `.mfaSetupRequired` and handed back a `setupToken`. **Takes no session** — the setup
    /// token is the only credential, it travels in the body, and this call MUST NOT (and does
    /// not) require a session or attach one, even when this client happens to hold one
    /// (§24.1, §24.8). The server refuses an account that already has a factor with the same
    /// `400` `mfa_setup_enroll` gives — a setup token adds a first factor, never a second.
    public func webauthnSetupRegisterStart(
        setupToken: Sensitive<String>
    ) async throws -> WebauthnChallenge {
        try ensureOpen()
        let body = try Self.webauthnJSONObject(["setup_token": setupToken.expose()])
        let http = try await setupTokenRawSend(path: WebauthnPath.setupRegisterStart, body: body)
        return try parseWebauthnStartResponse(http)
    }

    /// `POST /api/v1/auth/webauthn/setup/register/finish` (CONTRACT.md §24.1, contract 1.45)
    /// — finish enrolling the factor ``webauthnSetupRegisterStart(setupToken:)`` began, and
    /// with it complete the login that was interrupted.
    ///
    /// **Adopts credentials exactly as ``mfaSetupConfirm(setupToken:totpCode:)`` does**
    /// (§25.2 rule 2): both are the completion of the same interrupted login, both answer
    /// `LoginSuccessResponse`, and a caller must end up authenticated the same way regardless
    /// of which factor the user chose. Like ``webauthnSetupRegisterStart(setupToken:)``, this
    /// call carries **no** session credential of its own, in either direction on the request.
    @discardableResult
    public func webauthnSetupRegisterFinish(
        setupToken: Sensitive<String>,
        stateToken: Sensitive<String>,
        credentialName: String,
        response: String
    ) async throws -> AxiamUser {
        try await webauthnSetupFinish(
            setupToken: setupToken, stateToken: stateToken, credentialName: credentialName,
            response: response)
    }

    private func webauthnSetupFinish(
        setupToken: Sensitive<String>,
        stateToken: Sensitive<String>,
        credentialName: String,
        response: String,
        ticket: SignInTicket? = nil
    ) async throws -> AxiamUser {
        try ensureOpen()
        clearDecisionMemo() // §25.2 rule 2 → §24.3 rule 4

        let body = try Self.webauthnFinishBody(
            stateToken: stateToken,
            response: response,
            operation: "webauthnSetupRegisterFinish",
            extraFields: [
                "setup_token": setupToken.expose(),
                "credential_name": credentialName,
            ]
        )
        let answer = try await setupTokenCompletionSend(
            path: WebauthnPath.setupRegisterFinish, body: body, ticket: ticket)
        let http = try completionResponse(answer)
        guard http.status == 200 else {
            throw webauthnFinishErrorSurfacingPolicyMessage(http, operation: "webauthnSetupRegisterFinish")
        }

        let success = try webauthnDecode(LoginSuccessResponse.self, http)
        let user = success.toUser()
        try adoptCompletion(answer, user: user)
        return user
    }

    // MARK: - Composed sign-ins
    //
    // Start, ceremony and finish as ONE sign-in: it takes its place in the order (§9 rule 8)
    // before its first request, so a logout, a close or a later sign-in during the ceremony ends
    // it. `ceremony` turns the start's options into the authenticator's response JSON.

    func webauthnLogin(
        challengeToken: Sensitive<String>?,
        ceremony: @Sendable (String) async throws -> String
    ) async throws -> WebauthnLoginResult {
        try ensureOpen()
        let ticket = startSignIn()
        let challenge = try await webauthnAuthenticateStart(challengeToken: challengeToken)
        try ensureSignInCurrent(ticket)
        let response = try await ceremony(challenge.requestJson)
        return try await webauthnFinish(
            path: WebauthnPath.authenticateFinish, stateToken: challenge.stateToken,
            response: response, operation: "webauthnAuthenticateFinish", ticket: ticket)
    }

    func webauthnDiscoverableLogin(
        workspace: WebauthnWorkspace?,
        ceremony: @Sendable (String) async throws -> String
    ) async throws -> WebauthnLoginResult {
        try ensureOpen()
        let ticket = startSignIn()
        let challenge = try await webauthnDiscoverableStart(workspace: workspace)
        try ensureSignInCurrent(ticket)
        let response = try await ceremony(challenge.requestJson)
        return try await webauthnFinish(
            path: WebauthnPath.discoverableFinish, stateToken: challenge.stateToken,
            response: response, operation: "webauthnDiscoverableFinish", ticket: ticket)
    }

    func webauthnSetupRegister(
        setupToken: Sensitive<String>,
        credentialName: String,
        ceremony: @Sendable (String) async throws -> String
    ) async throws -> AxiamUser {
        try ensureOpen()
        let ticket = startSignIn()
        let challenge = try await webauthnSetupRegisterStart(setupToken: setupToken)
        try ensureSignInCurrent(ticket)
        let response = try await ceremony(challenge.requestJson)
        return try await webauthnSetupFinish(
            setupToken: setupToken, stateToken: challenge.stateToken,
            credentialName: credentialName, response: response, ticket: ticket)
    }

    // MARK: - Shared mechanics

    /// Runs either session-bearing `*_start` call and returns the options untouched.
    private func webauthnStart(path: String, body: Data) async throws -> WebauthnChallenge {
        let http = try await webauthnRawSend(path: path, body: body)
        return try parseWebauthnStartResponse(http)
    }

    /// Parses a `*_start` response into a ``WebauthnChallenge``. Shared by every entry point
    /// that reaches this wire shape regardless of which transport carried the request — the
    /// four session-bearing starts through `webauthnRawSend`, and
    /// ``webauthnSetupRegisterStart(setupToken:)`` (contract 1.45) through
    /// ``AxiamClient/setupTokenRawSend(path:body:)``, which withholds this client's own
    /// session credential.
    private func parseWebauthnStartResponse(_ http: HTTPResponseData) throws -> WebauthnChallenge {
        guard http.status == 200 else { throw webauthnMapError(http, "webauthn start failed") }

        guard
            let root = try? JSONSerialization.jsonObject(with: http.body) as? [String: Any],
            let stateToken = root["state_token"] as? String
        else {
            throw AxiamError.network(NetworkError("webauthn start: malformed response body"))
        }

        // The options are re-serialized from the parsed object rather than sliced out of
        // the response bytes. That is a semantic round trip, not a reinterpretation: every
        // value in a WebAuthn options object is a string, number, bool, array or object,
        // and the platform parses it again on the other side. The direction that must be
        // byte-exact is the RESPONSE — a signed buffer — and that one never round-trips.
        let optionsObject = root["challenge"] ?? [String: Any]()
        let challengeData = (try? JSONSerialization.data(withJSONObject: optionsObject))
            ?? Data("{}".utf8)

        return WebauthnChallenge(challengeData: challengeData, stateToken: Sensitive(stateToken))
    }

    /// The shared tail of both authentication ceremonies.
    private func webauthnFinish(
        path: String,
        stateToken: Sensitive<String>,
        response: String,
        operation: String,
        ticket: SignInTicket? = nil
    ) async throws -> WebauthnLoginResult {
        try ensureOpen()
        // §17.1 rule 9 / §24.3 rule 4: memo entries are keyed by subject, and this call
        // changes the subject.
        clearDecisionMemo()

        let body = try Self.webauthnFinishBody(
            stateToken: stateToken,
            response: response,
            operation: operation
        )
        let answer = try await completionSend(path: path, body: body, ticket: ticket)
        let http = try completionResponse(answer)
        guard http.status == 200 else { throw webauthnMapError(http, "\(operation) failed") }

        let wire = try webauthnDecode(WebauthnLoginResponse.self, http)
        try adoptCompletion(answer, accessToken: wire.access_token)
        return WebauthnLoginResult(
            accessToken: Sensitive(wire.access_token),
            refreshToken: Sensitive(wire.refresh_token),
            sessionID: wire.session_id,
            expiresIn: wire.expires_in
        )
    }

    /// Builds a `*_finish` body **as bytes**, splicing the caller's response JSON in
    /// verbatim (§24.0, §24.6a rule 2).
    ///
    /// Decoding the string and re-encoding it would reorder keys unpredictably, round every
    /// number through a `Double`, and generally hand the server a byte sequence the
    /// authenticator never signed. The one thing this does check is that the string IS a
    /// JSON object — the SDK will not POST a body it already knows the server cannot
    /// verify.
    static func webauthnFinishBody(
        stateToken: Sensitive<String>,
        response: String,
        operation: String,
        extraFields: [String: String] = [:]
    ) throws -> Data {
        let trimmed = response.trimmingCharacters(in: .whitespacesAndNewlines)
        guard
            let parsed = try? JSONSerialization.jsonObject(
                with: Data(trimmed.utf8),
                options: [.fragmentsAllowed]
            )
        else {
            throw AxiamError.auth(AuthError(
                "\(operation): the authenticator response string is not valid JSON. Pass "
                    + "the platform's response JSON verbatim (CONTRACT.md §24.6a)."
            ))
        }
        guard parsed is [String: Any] else {
            throw AxiamError.auth(AuthError(
                "\(operation): the authenticator response must be a JSON object "
                    + "(CONTRACT.md §24.6a)."
            ))
        }

        var fields: [(String, String)] = [("state_token", stateToken.expose())]
        for key in extraFields.keys.sorted() {
            fields.append((key, extraFields[key]!))
        }

        var body = Data("{".utf8)
        for (key, value) in fields {
            body.append(try Self.jsonString(key))
            body.append(Data(":".utf8))
            body.append(try Self.jsonString(value))
            body.append(Data(",".utf8))
        }
        body.append(Data("\"response\":".utf8))
        body.append(Data(trimmed.utf8))
        body.append(Data("}".utf8))
        return body
    }

    /// Encodes one string as a JSON string literal, escaping included.
    private static func jsonString(_ value: String) throws -> Data {
        // Encoded through a single-element array and unwrapped, because
        // JSONSerialization refuses a bare string on older platforms.
        let wrapped = try JSONSerialization.data(withJSONObject: [value])
        return wrapped.dropFirst().dropLast()
    }

    private static func webauthnJSONObject(_ object: [String: String]) throws -> Data {
        do {
            return try JSONSerialization.data(withJSONObject: object)
        } catch {
            throw AxiamError.network(NetworkError("Failed to encode request body", cause: error))
        }
    }

    /// §24.1: `register/…` needs a session, and the refusal is raised client-side with
    /// **no wire call**.
    private func requireWebauthnSession(_ operation: String) throws {
        guard hasActiveSession else {
            throw AxiamError.auth(AuthError(
                "\(operation) requires an authenticated session: enrol a passkey while "
                    + "signed in (CONTRACT.md §24.1)."
            ))
        }
    }

    /// §24.4 rule 1: the `403` from `register/finish` — and, identically, from
    /// `setup/register/finish` (contract 1.45) — is the one whose *body* matters.
    ///
    /// The generic §2 mapping would raise an ``AuthzError`` reading "<operation> failed",
    /// which tells the person holding the key nothing they can act on. The tenant's
    /// attestation policy rejected *this* authenticator, and the server's message is the
    /// only place that says which one would be accepted.
    private func webauthnFinishErrorSurfacingPolicyMessage(
        _ http: HTTPResponseData,
        operation: String
    ) -> AxiamError {
        var context = "\(operation) failed"
        if http.status == 403,
           let root = try? JSONSerialization.jsonObject(with: http.body) as? [String: Any],
           let message = root["message"] as? String,
           !message.isEmpty {
            context += ": \(message)"
        }
        return webauthnMapError(http, context)
    }

    /// Fills the discoverable ceremony's workspace from this client's own configuration
    /// when the caller passed none.
    ///
    /// Only fields that actually have a value are emitted: the server takes either form at
    /// either level, and sending `null` for the ones it does not have is indistinguishable
    /// from asking it to resolve nothing.
    private func webauthnWorkspaceBody(_ workspace: WebauthnWorkspace?) throws -> Data {
        var body: [String: String] = [:]

        var orgID = workspace?.orgID
        var orgSlug = workspace?.orgSlug
        if orgID == nil && orgSlug == nil {
            orgID = configuredOrgID
            orgSlug = configuredOrgSlug
        }
        if let orgID {
            body["org_id"] = orgID
        } else if let orgSlug {
            body["org_slug"] = orgSlug
        } else {
            throw AxiamError.auth(AuthError(
                "webauthnDiscoverableStart needs an organization: construct the client "
                    + "with one, or pass it in the workspace argument (CONTRACT.md §24.1)."
            ))
        }

        if let tenantID = workspace?.tenantID {
            body["tenant_id"] = tenantID
        } else if let tenantSlug = workspace?.tenantSlug {
            body["tenant_slug"] = tenantSlug
        } else if let ownTenantID = configuredTenantID {
            body["tenant_id"] = ownTenantID
        } else if let ownTenantSlug = configuredTenantSlug {
            body["tenant_slug"] = ownTenantSlug
        } else {
            throw AxiamError.auth(AuthError(
                "webauthnDiscoverableStart needs a tenant: construct the client with one, "
                    + "or pass it in the workspace argument (CONTRACT.md §24.1)."
            ))
        }

        return try Self.webauthnJSONObject(body)
    }

    private func webauthnDecode<T: Decodable>(_ type: T.Type, _ http: HTTPResponseData) throws -> T {
        do {
            return try JSONDecoder().decode(type, from: http.body)
        } catch {
            throw AxiamError.network(NetworkError("Failed to decode response body", cause: error))
        }
    }
}

// MARK: - Wire types

struct WebauthnCredentialResponse: Decodable {
    let id: String
    let credential_id: String
    let name: String
    let credential_type: String
    let created_at: String
    let last_used_at: String?
    let algorithm: String?
}

struct WebauthnLoginResponse: Decodable {
    let access_token: String
    let refresh_token: String
    let session_id: String
    let expires_in: Int
}
