import Crypto
import Foundation

// CONTRACT.md §12 — the OIDC/SSO relying-party helpers.
//
// Thirteen operations — the original nine, plus the four login-provider operations that joined
// them at contract 1.37 — built on this SDK's existing machinery and forking none of it: the §6/§6.1
// transport, the §7 `Sensitive` wrapper, and the same JWKS verifier the §10 guard uses. §12
// adds no second HTTP path and no second key-fetching path.
//
// The section was deferred in this SDK through contract 1.10 and ported in 1.11 (§12.6). The
// reasoning that lifted the deferral is worth keeping in view while reading this file: the
// browser-redirect argument covered `oidcBegin` and `oidcExchange` and nothing else, and by
// contract 1.10 this SDK was already speaking OAuth2 at `/oauth2/token` for §20's ticket grant
// — with its own discovery document and none of the ID-token validation below.

extension AxiamClient {

    // MARK: - Constants

    static let oidcDiscoveryPath = ".well-known/openid-configuration"
    static let federationProvidersPath = "api/v1/auth/federation/providers"
    static let federationOAuth2StartPath = "api/v1/auth/federation/oauth2/start"
    static let federationOAuth2CallbackPath = "api/v1/auth/federation/oauth2/callback"
    static let federationHandoffPath = "api/v1/auth/federation/handoff"
    static let refreshGrantType = "refresh_token"
    static let clientCredentialsGrantType = "client_credentials"
    static let authorizationCodeGrantType = "authorization_code"

    // MARK: - §12.1 oidc_discover

    /// `GET /.well-known/openid-configuration` (§12.1).
    ///
    /// Cached per client for ``AxiamConfig/oidcDiscoveryTTL`` (five minutes minimum, §12.3
    /// rule 6). The cache is per **client instance**, which satisfies the origin-keying rule by
    /// construction: this client is bound to one base URL for its lifetime, so a document
    /// fetched from one origin can never be served for another.
    ///
    /// The document's `issuer` is authoritative for §12.4 rule 3 even when it differs from the
    /// base URL — behind a proxy it legitimately does, and §12.3 rule 6 forbids rejecting the
    /// document over that.
    public func oidcDiscover() async throws -> OidcConfiguration {
        try ensureOpen()
        if let cached = oidcConfigurationCache, cached.expiresAt > Date() {
            return cached.document
        }
        let url = config.baseURL.appendingPathComponent(Self.oidcDiscoveryPath)
        let response = try await umaSendAbsolute(
            method: .get, url: url, headers: [("Accept", "application/json")], body: nil)
        guard (200..<300).contains(response.status) else { throw oidcMapError(response) }
        let document = try oidcDecode(OidcConfiguration.self, response.body, "oidc discovery")
        try assertConfiguredIssuer(document.issuer)
        oidcConfigurationCache = (document, Date().addingTimeInterval(config.oidcDiscoveryTTL))
        return document
    }

    // MARK: - §12.1 oidc_begin

    /// Build the authorization-code + PKCE redirect (§12.1) — **pure local computation, no
    /// network I/O** beyond the discovery fetch this client would cache anyway.
    ///
    /// **The caller owns the returned `state`, `nonce` and `codeVerifier`** (§12.3 rule 1). This
    /// SDK stores none of them: not on the client, not in a global, not in an implicit cache.
    /// Persist them in your own session and pass the last two back into
    /// ``oidcExchange(code:redirectURI:codeVerifier:nonce:tenantID:configuration:)``.
    ///
    /// - Parameters:
    ///   - redirectURI: must be replayed byte-identically to `oidcExchange`; the server compares
    ///     them exactly.
    ///   - scope: defaults to `openid profile email`. The `openid` scope is what makes the
    ///     server issue an ID token, and §12.4 rule 6 relies on it.
    ///   - idpHint: contract 1.65, §12.1 — choose the sign-in provider up front. A provider's
    ///     UUID, its `provider_slug` or a branded kind name (`google`, `github`, `facebook`,
    ///     `apple`, `microsoft`). Emitted as the one query parameter `axiam_idp_hint`, exactly
    ///     once, and only when set. Validated for emptiness and length (256 bytes of UTF-8)
    ///     and for nothing else: it is not trimmed, case-folded, parsed as a UUID or looked up,
    ///     because the server resolves it and ignores one that names nothing. There is no
    ///     `kc_idp_hint` alias. If the discovery document's `authorization_endpoint` already
    ///     carries an `axiam_idp_hint` of its own, this argument replaces it rather than
    ///     adding a second, which the server would refuse.
    /// - Throws: a validation ``NetworkError`` (``NetworkError/isValidation``), with no URL
    ///   built, when `idpHint` is empty or longer than 256 bytes.
    public func oidcBegin(
        redirectURI: String,
        scope: String = "openid profile email",
        idpHint: String? = nil,
        configuration: OidcConfiguration
    ) throws -> AuthorizationRequest {
        try ensureOpen()
        let clientID = try requireOidcClientID()
        if let idpHint { try Self.checkIdpHint(idpHint, operation: "oidcBegin") }
        let state = OidcPkce.makeCorrelationValue()
        let nonce = OidcPkce.makeCorrelationValue()
        let verifier = OidcPkce.makeVerifier()

        try assertConfiguredIssuer(configuration.issuer)
        _ = try TransportURLPolicy.require(
            configuration.authorizationEndpoint, name: "authorization_endpoint")
        guard var components = URLComponents(string: configuration.authorizationEndpoint) else {
            throw AxiamError.network(NetworkError("invalid authorization_endpoint in the discovery document"))
        }
        // §12.1 `idp_hint` rule 3: the input is the single source of `axiam_idp_hint`. A copy
        // already on the endpoint is dropped, so the parameter is emitted once — the server
        // refuses a repeated one before reading either.
        var query: [URLQueryItem] = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: clientID),
            URLQueryItem(name: "redirect_uri", value: redirectURI),
            URLQueryItem(name: "scope", value: Self.requestedScope(scope)),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "nonce", value: nonce),
            URLQueryItem(name: "code_challenge", value: OidcPkce.challenge(for: verifier)),
            URLQueryItem(name: "code_challenge_method", value: OidcPkce.method),
        ]
        if let idpHint { query.append(URLQueryItem(name: Self.idpHintParameter, value: idpHint)) }
        components.appendQueryItems(query, replacing: idpHint == nil ? [] : [Self.idpHintParameter])
        guard let url = components.url else {
            throw AxiamError.network(NetworkError("could not build the authorization URL"))
        }
        return AuthorizationRequest(
            url: url.absoluteString, state: state, nonce: nonce, codeVerifier: Sensitive(verifier))
    }

    /// §12.1 rule 4: the requested scope contains `openid`, added when the caller omits it.
    private static func requestedScope(_ scope: String) -> String {
        if scope.split(separator: " ").contains("openid") { return scope }
        return scope.isEmpty ? "openid" : "openid " + scope
    }

    /// ``oidcBegin(redirectURI:scope:idpHint:configuration:)`` fetching the discovery document itself.
    ///
    /// Still performs no authorization-request I/O of its own — the one call it makes is the
    /// cached discovery fetch §12.1's "no network I/O" note explicitly permits.
    public func oidcBegin(
        redirectURI: String,
        scope: String = "openid profile email",
        idpHint: String? = nil
    ) async throws -> AuthorizationRequest {
        try oidcBegin(
            redirectURI: redirectURI, scope: scope, idpHint: idpHint,
            configuration: try await oidcDiscover())
    }

    // MARK: - §12.1 oidc_exchange

    /// `POST /oauth2/token` with `grant_type=authorization_code` (§12.1).
    ///
    /// **Stateless** (§12.3 rule 1): `codeVerifier` and `nonce` come from the caller, and
    /// nothing about this exchange is retained. The `redirectURI` must be the one
    /// ``oidcBegin(redirectURI:scope:idpHint:configuration:)`` was given, byte-identically.
    ///
    /// Every §12.4 rule is enforced on the returned `id_token` before this returns, and rule 7
    /// makes that all-or-nothing: on any validation failure the whole token set is discarded —
    /// the access and refresh tokens from the same response are never handed back. An answer
    /// without an `id_token` is refused the same way, with `oauthError` `id_token_missing`: a
    /// nonce is always expected here, and there would be nothing to check it against.
    public func oidcExchange(
        code: String,
        redirectURI: String,
        codeVerifier: Sensitive<String>,
        nonce: String,
        tenantID: String? = nil,
        configuration: OidcConfiguration? = nil
    ) async throws -> OidcTokenSet {
        try ensureOpen()
        let document = try await oidcConfiguration(configuration)
        var form = [
            "grant_type": Self.authorizationCodeGrantType,
            "code": code,
            "redirect_uri": redirectURI,
            "code_verifier": codeVerifier.wrapped,
            "client_id": try requireOidcClientID(),
        ]
        if let secret = config.oidcClientSecret { form["client_secret"] = secret.wrapped }

        let wire = try await oidcTokenGrant(form, document: document, tenantID: tenantID)
        // §12.4 rule 6: the nonce is mandatory here — this helper always requests `openid`, so
        // the server always issues one.
        // Without an ID token none of the §12.4 checks would run.
        guard wire.id_token?.isEmpty == false else {
            throw AxiamError.auth(AuthError(
                "id_token_missing: the code exchange returned no id_token",
                oauthError: "id_token_missing"))
        }
        return try await oidcTokenSet(wire, document: document, expectedNonce: nonce)
    }

    // MARK: - §12.1 oidc_refresh

    /// `POST /oauth2/token` with `grant_type=refresh_token` (§12.1).
    ///
    /// §12.4 rules 1–5 and 7 apply to any `id_token` in the response; rule 6 (nonce) is skipped,
    /// because OIDC Core §12.2 does not require a nonce in a refresh-issued ID token.
    ///
    /// **Single-flight (§9, §12.1).** A burst of concurrent calls presenting the same refresh
    /// token makes **one** wire call, and that one outcome — the token set or the one error — is
    /// delivered to every caller in the burst. The refresh token is single-use and rotating, so
    /// "one call per caller" would present it N times, and from contract 1.65 a replayed token
    /// ends the whole session on the server. The slot is vacated, identity-checked, only after
    /// the outcome has settled; a call that starts after that makes its own request (§9 rule 6).
    /// The guard is per client instance: refreshing the same token from two clients, or two
    /// processes sharing a token store, defeats it and is a defect.
    ///
    /// **`invalid_grant` means the session is over** (§9, contract 1.65). It surfaces as the
    /// ``AuthError`` it is, once; this SDK holds no token of its own to retry with and never
    /// presents the spent one again. Re-authorize.
    public func oidcRefresh(
        refreshToken: Sensitive<String>,
        tenantID: String? = nil,
        configuration: OidcConfiguration? = nil
    ) async throws -> OidcTokenSet {
        try ensureOpen()
        // §12.3 rule 4 / §9 rule 7: resolve and validate the tenant BEFORE keying, so only a
        // real UUID ever enters a key. An invalid or slug-only tenant is refused here, with no
        // discovery fetch and no wire call.
        // That one canonical value is also what goes on the wire: the wire path is handed it and
        // never re-resolves the tenant (§9 rule 7).
        let tenant = try requireOidcTenantUUID(tenantID).lowercased()
        let key = Self.oidcRefreshFlightKey(tenant: tenant, refreshToken: refreshToken.wrapped)
        if let flight = oidcRefreshFlights[key] {
            // A live or just-settled attempt (§9 rule 6b): join its single outcome.
            if let hook = _oidcRefreshTestHook { await hook(.waiterJoining) }
            return try await flight.task.value
        }
        let id = UUID()
        let task = Task<OidcTokenSet, Error> { [self] in
            try await self.oidcRefreshOnWire(
                refreshToken: refreshToken, tenantID: tenant, configuration: configuration)
        }
        oidcRefreshFlights[key] = (id, task)
        do {
            let result = try await task.value
            await oidcRefreshVacate(key, id)
            return result
        } catch {
            await oidcRefreshVacate(key, id)
            throw error  // §9.3: never retried here.
        }
    }

    /// Release the slot only while it still holds *this* attempt (§9 rule 6c).
    private func oidcRefreshVacate(_ key: String, _ id: UUID) async {
        if let hook = _oidcRefreshTestHook { await hook(.ownerPublished) }
        if oidcRefreshFlights[key]?.id == id { oidcRefreshFlights[key] = nil }
    }

    /// The flight key: a digest, so the map never holds the refresh token itself.
    ///
    /// `tenant` is the resolved, already validated tenant UUID (``requireOidcTenantUUID(_:)``);
    /// it enters the key as the lower-case hyphenated form (§9 rule 7), so the same tenant spelled
    /// `ABC…` or `abc…`, or reached through the client's default, is one key.
    static func oidcRefreshFlightKey(tenant: String, refreshToken: String) -> String {
        let tenant = UUID(uuidString: tenant)?.uuidString.lowercased() ?? tenant.lowercased()
        let digest = SHA256.hash(data: Data((tenant + "\n" + refreshToken).utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private func oidcRefreshOnWire(
        refreshToken: Sensitive<String>,
        tenantID: String?,
        configuration: OidcConfiguration?
    ) async throws -> OidcTokenSet {
        let document = try await oidcConfiguration(configuration)
        var form = [
            "grant_type": Self.refreshGrantType,
            "refresh_token": refreshToken.wrapped,
            "client_id": try requireOidcClientID(),
        ]
        if let secret = config.oidcClientSecret { form["client_secret"] = secret.wrapped }

        let wire = try await oidcTokenGrant(form, document: document, tenantID: tenantID)
        return try await oidcTokenSet(wire, document: document, expectedNonce: nil)
    }

    // MARK: - §12.1 login_client_credentials

    /// `POST /oauth2/token` with `grant_type=client_credentials` (§12.1) — service-account
    /// login, and the operation §12.6 itself named as the one an embedded consumer wants.
    ///
    /// Requests no `openid` scope, so the response carries no ID token.
    ///
    /// **The result is not adopted as this client's credential.** Adoption is a §12.1 MAY, and
    /// this SDK takes the same posture everywhere: a token is returned to the caller, never
    /// silently installed. §20's PAT works the same way and for the same reason.
    public func loginClientCredentials(
        scope: String? = nil,
        tenantID: String? = nil,
        configuration: OidcConfiguration? = nil
    ) async throws -> OidcTokenSet {
        try ensureOpen()
        let document = try await oidcConfiguration(configuration)
        var form = [
            "grant_type": Self.clientCredentialsGrantType,
            "client_id": try requireOidcClientID(),
            "client_secret": try requireOidcClientSecret("loginClientCredentials").wrapped,
        ]
        if let scope, !scope.isEmpty { form["scope"] = scope }

        let wire = try await oidcTokenGrant(form, document: document, tenantID: tenantID)
        return try await oidcTokenSet(wire, document: document, expectedNonce: nil)
    }

    // MARK: - §12.1 introspect

    /// `POST /oauth2/introspect` (RFC 7662, §12.1). Requires confidential-client credentials
    /// (§12.1 note 4) — a public client cannot call it.
    public func introspect(
        token: Sensitive<String>,
        tokenTypeHint: String? = nil,
        tenantID: String? = nil,
        configuration: OidcConfiguration? = nil
    ) async throws -> IntrospectionResult {
        try ensureOpen()
        let document = try await oidcConfiguration(configuration)
        guard let endpoint = try preferredEndpoint(document, { $0.introspectionEndpoint }, document.introspectionEndpoint) else {
            throw AxiamError.network(NetworkError(
                "the discovery document advertises no introspection_endpoint"))
        }
        var form = [
            "token": token.wrapped,
            "client_id": try requireOidcClientID(),
            "client_secret": try requireOidcClientSecret("introspect").wrapped,
        ]
        if let tokenTypeHint { form["token_type_hint"] = tokenTypeHint }

        let response = try await oidcFormPost(endpoint, member: "introspection_endpoint", form: form, tenantID: tenantID)
        guard (200..<300).contains(response.status) else { throw oidcMapGrantError(response) }
        let wire = try oidcDecode(IntrospectionWire.self, response.body, "introspection")
        // A `permissions` that cannot be read is an error, not an absent one.
        var permissions: [UmaRptPermission]?
        if let claim = wire.permissions, claim != .null {
            guard let entries = UmaRptPermission.list(from: claim) else {
                throw AxiamError.network(NetworkError("introspection: malformed `permissions`"))
            }
            permissions = entries
        }
        return IntrospectionResult(
            active: wire.active, scope: wire.scope, clientID: wire.client_id,
            username: wire.username, tokenType: wire.token_type, expiresAt: wire.exp,
            issuedAt: wire.iat, subject: wire.sub, audience: wire.aud, issuer: wire.iss,
            jwtID: wire.jti, cnf: wire.cnf, permissions: permissions)
    }

    // MARK: - §12.1 revoke

    /// `POST /oauth2/revoke` (RFC 7009, §12.1). Returns nothing, and a `200` is success —
    /// **including for a token this client never issued**. Idempotence is the point of RFC 7009,
    /// and §12.1 note 5 requires a test for exactly that case.
    ///
    /// A `5xx` is still a `NetworkError`: returning void does not make a server failure a
    /// success.
    ///
    /// A client configured without a secret (a public client) sends its `client_id` alone.
    public func revoke(
        token: Sensitive<String>,
        tokenTypeHint: String? = nil,
        tenantID: String? = nil,
        configuration: OidcConfiguration? = nil
    ) async throws {
        try ensureOpen()
        let document = try await oidcConfiguration(configuration)
        guard let endpoint = try preferredEndpoint(document, { $0.revocationEndpoint }, document.revocationEndpoint) else {
            throw AxiamError.network(NetworkError(
                "the discovery document advertises no revocation_endpoint"))
        }
        var form = [
            "token": token.wrapped,
            "client_id": try requireOidcClientID(),
        ]
        // §12.1 rule 4: a public client has none and sends `client_id` alone.
        if let secret = config.oidcClientSecret, !secret.wrapped.isEmpty {
            form["client_secret"] = secret.wrapped
        }
        if let tokenTypeHint { form["token_type_hint"] = tokenTypeHint }

        let response = try await oidcFormPost(endpoint, member: "revocation_endpoint", form: form, tenantID: tenantID)
        guard (200..<300).contains(response.status) else { throw oidcMapGrantError(response) }
    }

    // MARK: - §12.1 sso_start / sso_complete

    /// The JSON body both `ssoStart` and `ssoStartOauth2` send: the federation config and
    /// redirect URI, plus the §5.1 tenant and org forms this client was constructed with.
    private func ssoStartBody(federationConfigID: String, redirectURI: String) -> [String: String] {
        var body: [String: String] = [
            "federation_config_id": federationConfigID,
            "redirect_uri": redirectURI,
        ]
        if let tenantID = config.tenantID { body["tenant_id"] = tenantID }
        else if let slug = config.tenantSlug { body["tenant_slug"] = slug }
        if let orgID = config.orgID { body["org_id"] = orgID }
        else if let orgSlug = config.orgSlug { body["org_slug"] = orgSlug }
        return body
    }

    /// `POST /api/v1/auth/federation/oidc/start` (§12.1) — begin an upstream-IdP login.
    ///
    /// JSON, not form-encoded: this is an AXIAM REST endpoint rather than an OAuth2 one, and it
    /// carries org/tenant context in the body per §5.1 instead of a `tenant_id` query parameter.
    /// There is no nonce to store — the server keeps the federation nonce (§12.1 note 7).
    public func ssoStart(
        federationConfigID: String,
        redirectURI: String
    ) async throws -> SsoStartResult {
        try ensureOpen()
        // §5.1: one tenant form and one org form, whichever this client was constructed with.
        let body = ssoStartBody(federationConfigID: federationConfigID, redirectURI: redirectURI)

        let wire: SsoStartWire = try await oidcJSONPost(
            "api/v1/auth/federation/oidc/start", body: body, context: "sso start")
        return SsoStartResult(
            authorizeURL: wire.authorize_url, state: wire.state,
            expiresInSecs: wire.expires_in_secs)
    }

    /// `POST /api/v1/auth/federation/oidc/callback` (§12.1) — finish an upstream-IdP login.
    ///
    /// The session arrives as `Set-Cookie` and lands in this client's §4 cookie jar; the
    /// returned value carries **no token material** (§12.1 note 6). The server recovers the full
    /// context from the single-use `state`, so no tenant or org argument is needed here.
    ///
    /// Routed through `completeFederationSession` (§12.1's `sso_complete_oauth2` /
    /// `sso_complete_handoff` share it) rather than the generic `oidcJSONPost`: this is a
    /// SESSION-ESTABLISHING call whose `Set-Cookie` must land in this client's §4 jar and
    /// whose completion must reset the §5.2 acting-tenant gate and the §17 memo exactly as
    /// the other two do (`oidcJSONPost` stores the start's cookies — see it — but resets
    /// nothing, which is right for a start and wrong for a completion).
    public func ssoComplete(
        code: String, state: String, callbackConfigID: String? = nil, iss: String? = nil
    ) async throws -> SsoCompleteResult {
        try ensureOpen()
        var body = ["code": code, "state": state]
        // §12.1 rule 12e: passed through as given, omitted otherwise.
        body["callback_config_id"] = callbackConfigID
        body["iss"] = iss
        return try await completeFederationSession(
            path: "api/v1/auth/federation/oidc/callback",
            body: body,
            context: "sso complete")
    }

    // MARK: - §12.1 sso_providers / sso_start_oauth2 / sso_complete_oauth2 / sso_complete_handoff

    /// `GET /api/v1/auth/federation/providers` (§12.1) — which "Sign in with X" buttons to
    /// render for a workspace.
    ///
    /// The workspace travels as **query parameters**, not a body: this is the one §12
    /// operation that is a `GET`. Arguments override what this client was constructed with;
    /// anything neither given nor configured is simply omitted.
    ///
    /// **An empty array is a success, and the only success there is** (§12.1 note 9). An
    /// unknown organization, a known one with no providers, and a request naming no workspace
    /// at all all answer `200` with `providers: []`. This method therefore never synthesises a
    /// not-found error, never refuses client-side for missing context, and offers no way to
    /// tell the three apart — the endpoint is shaped so it cannot be used to enumerate org or
    /// tenant slugs, and an SDK that restored the distinction would restore the oracle. A
    /// caller learns it named the workspace wrongly at the start operations, where every
    /// failure is a uniform `401`.
    ///
    /// Dispatch on each provider's ``FederationProvider/protocol`` to pick the start operation
    /// (§12.1 note 10) — never on ``FederationProvider/providerKind``.
    public func ssoProviders(
        orgID: String? = nil,
        orgSlug: String? = nil,
        tenantID: String? = nil,
        tenantSlug: String? = nil
    ) async throws -> [FederationProvider] {
        try ensureOpen()
        // §5.1: one form per workspace level, UUID winning over slug, exactly as the body-
        // carrying start operations resolve it. Nothing is required — see note 9 above.
        var query: [URLQueryItem] = []
        if let value = orgID ?? config.orgID {
            query.append(URLQueryItem(name: "org_id", value: value))
        } else if let value = orgSlug ?? config.orgSlug {
            query.append(URLQueryItem(name: "org_slug", value: value))
        }
        if let value = tenantID ?? config.tenantID {
            query.append(URLQueryItem(name: "tenant_id", value: value))
        } else if let value = tenantSlug ?? config.tenantSlug {
            query.append(URLQueryItem(name: "tenant_slug", value: value))
        }

        let response = try await rawGetWithQuery(
            path: Self.federationProvidersPath, query: query, context: "sso providers")
        guard (200..<300).contains(response.status) else { throw oidcMapError(response) }
        let wire: PublicFederationProvidersWire = try oidcDecode(
            PublicFederationProvidersWire.self, response.body, "sso providers")
        return wire.providers.map {
            FederationProvider(
                id: $0.id,
                providerKind: $0.provider_kind,
                displayName: $0.display_name,
                protocol: $0.`protocol`,
                hasBundledMark: $0.has_bundled_mark,
                buttonIcon: $0.button_icon,
                inherited: $0.inherited)
        }
    }

    /// `POST /api/v1/auth/federation/oauth2/start` (§12.1) — begin a login through a
    /// **plain-OAuth2** upstream (GitHub, Facebook, any configured `generic_oauth2`).
    ///
    /// Call this, and not ``ssoStart(federationConfigID:redirectURI:)``, exactly when the
    /// provider's ``FederationProvider/protocol`` is
    /// ``FederationProvider/protocolOAuth2`` (§12.1 note 10). The server refuses a mismatch
    /// with `400` rather than accepting it silently.
    ///
    /// PKCE is mandatory on this path and is generated and stored **server-side** (§12.1
    /// note 11): no verifier and no challenge appears in this request or its response, and
    /// this SDK computes neither. The OAuth2 variant also carries reduced assurance — there is
    /// no ID token, so no signature, no `nonce` and no `aud`; the server authenticates by
    /// calling the provider's userinfo endpoint.
    ///
    /// A `400` can also mean the deployment does not accept `redirectURI`'s origin (§12.1
    /// rule 12a). §2 maps `400` to ``NetworkError`` — this taxonomy's configuration/programming
    /// error, as distinct from the ``AuthError`` a `401` gets — and it is never retried. Never
    /// build `redirectURI` from a value the identity provider supplied.
    public func ssoStartOauth2(
        federationConfigID: String,
        redirectURI: String
    ) async throws -> SsoStartResult {
        try ensureOpen()
        // §5.1, identical to `ssoStart` — and with no PKCE field anywhere, by note 11.
        let body = ssoStartBody(federationConfigID: federationConfigID, redirectURI: redirectURI)

        let wire: SsoStartWire = try await oidcJSONPost(
            Self.federationOAuth2StartPath, body: body, context: "sso start oauth2")
        return SsoStartResult(
            authorizeURL: wire.authorize_url, state: wire.state,
            expiresInSecs: wire.expires_in_secs)
    }

    /// `POST /api/v1/auth/federation/oauth2/callback` (§12.1) — finish a plain-OAuth2 login.
    ///
    /// The SPA calls this same-origin, so the session arrives directly as `Set-Cookie` and
    /// lands in this client's §4 cookie jar; the returned value carries **no token material**
    /// (§12.1 note 6). The server recovers the whole context from the single-use `state`, so
    /// no tenant or org argument is needed.
    public func ssoCompleteOauth2(
        code: String, state: String, callbackConfigID: String? = nil, iss: String? = nil
    ) async throws -> SsoCompleteResult {
        try ensureOpen()
        var body = ["code": code, "state": state]
        // §12.1 rule 12e: passed through as given, omitted otherwise.
        body["callback_config_id"] = callbackConfigID
        body["iss"] = iss
        return try await completeFederationSession(
            path: Self.federationOAuth2CallbackPath,
            body: body,
            context: "sso complete oauth2")
    }

    /// `POST /api/v1/auth/federation/handoff` (§12.1) — redeem a handoff code for a session.
    ///
    /// SAML and Apple's `response_mode=form_post` return cross-site, so the server cannot set
    /// `SameSite=Strict` cookies on that response. It redirects the browser to the SPA callback
    /// with the code in the ``FederationHandoff/queryParameter`` query parameter; *this*
    /// same-origin POST is the one that carries `Set-Cookie` (§12.1 note 12).
    ///
    /// The code is single-use and lives ``FederationHandoff/codeTTLSeconds`` seconds. Unknown,
    /// expired and already-redeemed all answer the same `401`, deliberately — so a `401` here
    /// is **terminal**: the code is gone either way and a failed redemption must never be
    /// retried. Redeem from the same origin the code was delivered to.
    public func ssoCompleteHandoff(code: String) async throws -> SsoCompleteResult {
        try ensureOpen()
        return try await completeFederationSession(
            path: Self.federationHandoffPath,
            body: ["code": code],
            context: "sso complete handoff")
    }

    /// The shared body of the two session-establishing federation POSTs.
    ///
    /// One wire call through the same §6 transport the rest of §12 uses, the §2 status mapping
    /// on anything but success, and — because these two responses are the ones that carry the
    /// session — the `Set-Cookie` lines stored into the §4 jar and any rotated CSRF token kept.
    private func completeFederationSession(
        path: String,
        body: [String: String],
        context: String
    ) async throws -> SsoCompleteResult {
        let payload = try JSONSerialization.data(withJSONObject: body)
        // §12.1 note 8: these endpoints are unauthenticated, so on a first call no `axiam_csrf`
        // cookie exists yet and no `X-CSRF-Token` header is sent. §3 step 3 governs, and
        // `completionSend` follows it — it never invents a value.
        let answer = try await completionSend(path: path, body: payload)
        let response = try completionResponse(answer)
        guard (200..<300).contains(response.status) else { throw oidcMapError(response) }
        let wire: SsoCompleteWire = try oidcDecode(SsoCompleteWire.self, response.body, context)

        // §17.1 rule 9 / §5.2 rule 1: this completes a NEW session — the subject may be a
        // different principal than whatever this client held before. `SsoCompleteWire` carries
        // no `LoginUserInfo` (§12.1 note 6), so the acting-tenant gate becomes "unknown". A
        // refused completion (the guard above) never reaches here.
        try adoptCompletion(answer)

        return SsoCompleteResult(
            userID: wire.user_id, sessionID: wire.session_id, expiresIn: wire.expires_in,
            redirectURI: wire.redirect_uri)
    }
}
