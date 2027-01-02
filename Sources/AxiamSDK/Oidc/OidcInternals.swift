import Foundation

// The §12 machinery: the token-endpoint plumbing every grant shares, and the §12.4 ID-token
// validation checklist all of them run their `id_token` through.

/// The seven §12.3 rule 3 reason codes. **A closed vocabulary** — no SDK may add an eighth, so
/// several distinct failures deliberately share one code and the sharing is normative rather
/// than incidental.
public enum OidcValidationCode: String, Sendable {
    /// Also covers a JOSE header that cannot be parsed at all: the algorithm cannot then be
    /// established, so there is nothing else to call it.
    case invalidAlg = "invalid_alg"
    /// Also covers "the header carries no `kid` at all", and a JWKS transport failure during the
    /// §12.4 rule 2 re-fetch.
    case unknownKid = "unknown_kid"
    /// The catch-all for any other verification failure, so nothing has to invent a code.
    case invalidSignature = "invalid_signature"
    case invalidIssuer = "invalid_issuer"
    case invalidAudience = "invalid_audience"
    /// **Every** rule-5 time failure: a past `exp`, an *absent* `exp`, an absent or future
    /// `iat`, and a future `nbf` all report this one code.
    case tokenExpired = "token_expired"
    case nonceMismatch = "nonce_mismatch"
}

extension AxiamClient {

    // MARK: - §12.1 `idp_hint` (contract 1.65)

    /// The one spelling of the provider-hint parameter. There is no `kc_idp_hint` alias (D-N3).
    static let idpHintParameter = "axiam_idp_hint"

    /// The longest `idp_hint`, in bytes of UTF-8 (§12.1 `idp_hint` rule 2).
    static let idpHintMaxBytes = 256

    /// §12.1 `idp_hint` rule 2: refuse an empty value or one over 256 UTF-8 bytes, before any
    /// URL is built or request sent — and nothing else. No trimming, case-folding, UUID parsing,
    /// lookup against `sso_providers` or kind-name check: the server resolves the hint and
    /// ignores one that names nothing, byte-identically to a request without one.
    static func checkIdpHint(_ hint: String, operation: String) throws {
        if hint.isEmpty {
            throw ManagementChecks.refusal(
                operation, "idpHint must not be empty (CONTRACT.md §12.1 idp_hint rule 2)")
        }
        if hint.utf8.count > idpHintMaxBytes {
            throw ManagementChecks.refusal(
                operation,
                "idpHint is longer than \(idpHintMaxBytes) bytes (CONTRACT.md §12.1 idp_hint rule 2)")
        }
    }

    // MARK: - Client configuration

    func requireOidcClientID() throws -> String {
        guard let clientID = config.oidcClientID, !clientID.isEmpty else {
            throw AxiamError.auth(AuthError(
                "this operation requires an OIDC client_id: construct the client with "
                + "oidcClientID (CONTRACT.md §12.1 — client_id is client configuration, not a "
                + "per-call argument)."))
        }
        return clientID
    }

    func requireOidcClientSecret(_ operation: String) throws -> Sensitive<String> {
        guard let secret = config.oidcClientSecret, !secret.wrapped.isEmpty else {
            throw AxiamError.auth(AuthError(
                "\(operation) requires confidential-client credentials: construct the client "
                + "with oidcClientSecret (CONTRACT.md §12.1 note 4)."))
        }
        return secret
    }

    /// The caller's pre-fetched document, or a (cached) discovery fetch.
    ///
    /// A plain `??` cannot express this: its right-hand side is an autoclosure, which cannot be
    /// `async`. Every operation below takes an optional document so a caller driving several
    /// calls in a row can fetch once.
    func oidcConfiguration(_ provided: OidcConfiguration?) async throws -> OidcConfiguration {
        if let provided { return provided }
        return try await oidcDiscover()
    }

    // MARK: - RFC 8705 §5 endpoint aliases (§21.3 rule 2)

    /// Whether this client presents a §6.1 mTLS client certificate, and so whether §21.3
    /// rule 2 applies to the calls it makes.
    ///
    /// The identity is configured once on ``AxiamConfig`` and presented on every request, so
    /// "is this call going over mutual TLS" has a whole-client answer here rather than a
    /// per-call one.
    var presentsClientCertificate: Bool { config.clientCertificate != nil }

    /// The endpoint a call should use, preferring its RFC 8705 §5 alias when this client
    /// presents a §6.1 certificate (§21.3 rule 2).
    ///
    /// Three things this deliberately does NOT do, each of them a documented way to get
    /// rule 2 wrong:
    ///
    /// - An absent `mtls_endpoint_aliases` is never an error. It means "no separate mTLS
    ///   host", not "mTLS unsupported" — a deployment running `client_auth = optional` on one
    ///   listener serves both populations at the conventional endpoints and correctly
    ///   publishes nothing.
    /// - `pick` can only reach ``MtlsEndpointAliases``, so `authorization_endpoint`,
    ///   `end_session_endpoint` and `jwks_uri` are unreachable rather than merely unused: they
    ///   are front-channel or public, and an mTLS host would raise a certificate-chooser
    ///   dialog in the user's browser.
    /// - `issuer` is untouched. It is an identifier, not an endpoint, and §12.4 rule 3 still
    ///   compares a token's `iss` against `document.issuer` by exact string — including for a
    ///   token minted at an alias endpoint.
    ///
    /// A `nil` result for a conditionally-advertised endpoint still means "this server does
    /// not support the feature" — the caller raises that, and never concatenates a URL onto
    /// the issuer.
    /// - Throws: ``AxiamError/auth(_:)`` when the document publishes an alias this client
    ///   cannot use — see ``assertUsableMtlsAlias(_:replaces:)``.
    func preferredEndpoint(
        _ document: OidcConfiguration,
        _ pick: (MtlsEndpointAliases) -> String?,
        _ topLevel: String?
    ) throws -> String? {
        try assertConfiguredIssuer(document.issuer)
        if presentsClientCertificate, let aliases = document.mtlsEndpointAliases,
           let alias = pick(aliases), !alias.isEmpty {
            try Self.assertUsableMtlsAlias(alias, replaces: topLevel)
            return alias
        }
        return topLevel
    }

    /// §12.3 rule 6 (contract 1.77): where the application configured the expected issuer, a
    /// document that names another one is refused before any of its endpoints is used. The
    /// base URL is never the comparand.
    nonisolated func assertConfiguredIssuer(_ issuer: String) throws {
        guard let expected = config.expectedIssuer else { return }
        guard issuer.utf8.elementsEqual(expected.utf8) else {
            throw AxiamError.network(NetworkError(
                "the discovery document names another issuer than the configured expectedIssuer; "
                    + "none of its endpoints was used (CONTRACT.md §12.3 rule 6)",
                statusCode: 400, isValidation: true))
        }
    }

    /// ``preferredEndpoint(_:_:_:)`` for an always-advertised endpoint.
    func preferredEndpoint(
        _ document: OidcConfiguration,
        _ pick: (MtlsEndpointAliases) -> String?,
        required topLevel: String
    ) throws -> String {
        try preferredEndpoint(document, pick, topLevel) ?? topLevel
    }

    /// Refuses an `mtls_endpoint_aliases` entry that cannot carry a client certificate
    /// (CONTRACT.md §21.3.1 vector C, contract 1.43).
    ///
    /// Falling back to the top-level endpoint looks like the safe answer and is the dangerous
    /// one: the caller asked to authenticate with a certificate, the operator published
    /// something unusable, and sending the certificate to the front-channel host
    /// authenticates nothing while appearing to work.
    ///
    /// Two defects, each a refusal on its own:
    ///
    /// - **Not an absolute URL.** A relative alias resolves against nothing the client holds,
    ///   and the one base that might seem obvious — the issuer's host — is precisely the host
    ///   the alias exists to name a different one from.
    /// - **A scheme weaker than the endpoint it replaces.** An alias substitutes for exactly
    ///   one top-level endpoint, so that is what it is compared against: `https` → `http` is a
    ///   downgrade, while `http` → `http` is a development deployment, which AXIAM's own
    ///   `build_mtls_aliases` supports.
    ///
    /// The refusal is an ``AuthError``, matching every other "the discovery document
    /// advertises something this client cannot use" in this SDK. It also matters
    /// operationally: §16.3 retries ``NetworkError`` and only ``NetworkError``, so the other
    /// choice would have attempted a permanent, deterministic misconfiguration three times
    /// and reported it as transient.
    ///
    /// - Throws: ``AxiamError/auth(_:)`` when `alias` is relative, or downgrades the scheme
    ///   of the endpoint it replaces.
    static func assertUsableMtlsAlias(_ alias: String, replaces topLevel: String?) throws {
        guard let parsed = URL(string: alias),
              let scheme = parsed.scheme?.lowercased(),
              let host = parsed.host, !host.isEmpty
        else {
            throw AxiamError.auth(AuthError(
                "mtls_endpoint_aliases publishes \"\(alias)\", which is not an absolute URL. "
                    + "Refusing rather than falling back to the top-level endpoint: this call "
                    + "presents a client certificate, and sending it to the front-channel host "
                    + "would authenticate nothing while appearing to work "
                    + "(CONTRACT.md §21.3.1 vector C)."
            ))
        }

        let replacedIsTLS: Bool = {
            guard let topLevel, !topLevel.isEmpty,
                  let replaced = URL(string: topLevel),
                  let replacedScheme = replaced.scheme?.lowercased()
            else { return false }
            return replacedScheme == "https"
        }()

        if replacedIsTLS, scheme != "https" {
            throw AxiamError.auth(AuthError(
                "mtls_endpoint_aliases publishes \"\(alias)\", whose scheme is \"\(scheme)\", in "
                    + "place of an https endpoint. That is a downgrade, and mutual TLS over "
                    + "cleartext is a contradiction; refusing rather than falling back to the "
                    + "top-level endpoint (CONTRACT.md §21.3.1 vector C)."
            ))
        }
    }

    // MARK: - The token endpoint

    /// One form-encoded POST to an absolute `/oauth2/*` endpoint, carrying the mandatory
    /// `?tenant_id=<uuid>` query parameter (§12.1 note 2).
    ///
    /// No cookie and no CSRF token ride along: these endpoints authenticate the **client**
    /// through the form body, and attaching this client's user session would put a second,
    /// unasked-for identity on the request.
    func oidcFormPost(
        _ endpoint: String,
        member: String,
        form: [String: String],
        tenantID: String?
    ) async throws -> HTTPResponseData {
        try ensureOpen()
        let url = try oidcTenantScopedURL(endpoint, member: member, tenantID: tenantID)
        return try await umaSendAbsolute(
            method: .post,
            url: url,
            headers: [
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Accept", "application/json"),
            ],
            body: Data(Self.oidcFormEncode(form).utf8))
    }

    /// A token-endpoint grant: POST the form, map an `OAuth2ErrorResponse` body, decode.
    func oidcTokenGrant(
        _ form: [String: String],
        document: OidcConfiguration,
        tenantID: String?
    ) async throws -> TokenResponseWire {
        let endpoint = try preferredEndpoint(document, { $0.tokenEndpoint }, required: document.tokenEndpoint)
        let response = try await oidcFormPost(
            endpoint, member: "token_endpoint", form: form, tenantID: tenantID)
        guard (200..<300).contains(response.status) else { throw oidcMapGrantError(response) }
        return try oidcDecode(TokenResponseWire.self, response.body, "token response")
    }

    /// The tenant UUID an `/oauth2/*` call needs (§12.3 rule 4): the explicit argument, else the
    /// client's own UUID form. Split out of ``oidcTenantScopedURL(_:tenantID:)`` so an operation
    /// can refuse a slug-only client **before** it spends a discovery fetch.
    func requireOidcTenantUUID(_ tenantID: String?) throws -> String {
        let candidate = tenantID ?? config.tenantID
        guard let candidate, UUID(uuidString: candidate) != nil else {
            throw AxiamError.auth(AuthError(
                "this operation requires a tenant_id UUID for the /oauth2 query parameter: pass "
                + "tenantID explicitly, or construct the client with a tenantID (UUID). A tenant "
                + "slug is not a substitute (CONTRACT.md §12.3 rule 4)."))
        }
        return candidate
    }

    /// The `/oauth2/*` URL plus `?tenant_id=<uuid>`.
    ///
    /// §12.3 rule 4: the parameter takes a **UUID**, and a tenant slug is never a substitute.
    /// A slug-only client that passes no explicit `tenantID` therefore fails **client-side,
    /// with no wire call** — the request could not have succeeded, and sending it would leak a
    /// slug into a field the server reads as a UUID.
    func oidcTenantScopedURL(_ endpoint: String, member: String, tenantID: String?) throws -> URL {
        let candidate = try requireOidcTenantUUID(tenantID)
        _ = try TransportURLPolicy.require(endpoint, name: member)
        guard var components = URLComponents(string: endpoint) else {
            throw AxiamError.network(NetworkError("invalid endpoint in the discovery document"))
        }
        components.appendQueryItems(
            [URLQueryItem(name: "tenant_id", value: candidate)], replacing: ["tenant_id"])
        guard let url = components.url else {
            throw AxiamError.network(NetworkError("invalid endpoint in the discovery document"))
        }
        return url
    }

    /// A JSON POST against a path on this client's own base URL — the two federation start
    /// operations (`ssoStart`, `ssoStartOauth2`), which are AXIAM REST endpoints rather than
    /// OAuth2 ones.
    ///
    /// **Through the §4 jar (§12.1 rule 12b, contract 1.66).** A federated start answers with
    /// the browser-binding cookie (`__Host-axiam_fed_bind`, or `axiam_fed_bind` without
    /// `Secure`), and the completion is refused with `401` unless it presents the same cookie.
    /// Until 1.66 this went through `umaSendAbsolute`, which neither stores nor presents a
    /// cookie, so the binding was dropped and the completion could never carry it. It now uses
    /// `federationSessionPost` (`rawSend`), the path the three completions already take: the
    /// `Set-Cookie` lands in this client's jar, and a binding the jar already holds is presented
    /// (the server reuses it, so one client can run several sign-ins at once).
    func oidcJSONPost<T: Decodable>(
        _ path: String,
        body: [String: String],
        context: String
    ) async throws -> T {
        let payload = try JSONSerialization.data(withJSONObject: body)
        let response = try await federationSessionPost(path: path, body: payload)
        guard (200..<300).contains(response.status) else { throw oidcMapError(response) }
        return try oidcDecode(T.self, response.body, context)
    }

    // MARK: - §12.4 ID-token validation

    /// Build the token set, validating any `id_token` first.
    ///
    /// §12.4 rule 7 is why validation happens before the set is assembled: on failure the whole
    /// response is discarded, so the access and refresh tokens never reach the caller.
    func oidcTokenSet(
        _ wire: TokenResponseWire,
        document: OidcConfiguration,
        expectedNonce: String?
    ) async throws -> OidcTokenSet {
        var claims: IdTokenClaims?
        if let idToken = wire.id_token, !idToken.isEmpty {
            claims = try await validateIdToken(idToken, document: document, expectedNonce: expectedNonce)
        }
        return OidcTokenSet(
            accessToken: Sensitive(wire.access_token),
            tokenType: wire.token_type,
            expiresIn: wire.expires_in,
            scope: wire.scope,
            refreshToken: wire.refresh_token.map(Sensitive.init),
            idToken: wire.id_token.map(Sensitive.init),
            idClaims: claims)
    }

    /// The §12.4 checklist, in order, against the same JWKS verifier the §10 guard uses.
    ///
    /// Rules 1 and 2 (algorithm pinned before key lookup, Ed25519 signature by `kid`, one
    /// re-fetch per cooldown window on an unknown `kid`, implemented in
    /// ``JwksVerifier/verifySignatureOnlyUnchecked(token:)``) are enforced inside that verifier —
    /// extended, never forked, exactly as §12.4 requires. Rules 3–6 are here.
    func validateIdToken(
        _ idToken: String,
        document: OidcConfiguration,
        expectedNonce: String?
    ) async throws -> IdTokenClaims {
        // Only the throw matters here: the claims are re-read below from the token itself.
        do {
            _ = try await jwks.verifySignatureOnlyUnchecked(token: idToken)
        } catch {
            // A missing or unknown `kid` is `unknown_kid` (§12.3 rule 3); every other verifier
            // failure shares `invalid_signature`.
            if let auth = error as? AuthError, auth.oauthError == OidcValidationCode.unknownKid.rawValue {
                throw oidcValidationError(.unknownKid, "id_token names no key in the JWKS")
            }
            throw oidcValidationError(.invalidSignature, "id_token signature verification failed")
        }

        let claims = try oidcIdTokenClaims(idToken)

        // Rule 3 — exact string comparison. No normalization, no trailing-slash tolerance.
        guard claims.issuer == document.issuer else {
            throw oidcValidationError(.invalidIssuer, "id_token `iss` does not match the discovery document's issuer")
        }

        // Rule 4 — `aud` contains our client_id; with more than one audience, `azp` must be it.
        let clientID = try requireOidcClientID()
        guard claims.audience.contains(clientID) else {
            throw oidcValidationError(.invalidAudience, "id_token `aud` does not contain this client_id")
        }
        if claims.audience.count > 1 {
            guard claims.authorizedParty == clientID else {
                throw oidcValidationError(
                    .invalidAudience,
                    "id_token carries multiple audiences without an `azp` naming this client_id")
            }
        }

        // Rule 5 — every time failure reports token_expired, including an absent exp or iat.
        let now = Date()
        let skew = config.oidcClockSkew
        guard claims.expiresAt > now.addingTimeInterval(-skew) else {
            throw oidcValidationError(.tokenExpired, "id_token has expired")
        }
        guard claims.issuedAt <= now.addingTimeInterval(skew) else {
            throw oidcValidationError(.tokenExpired, "id_token `iat` is in the future")
        }
        if let notBefore = claims.notBefore, notBefore > now.addingTimeInterval(skew) {
            throw oidcValidationError(.tokenExpired, "id_token is not yet valid")
        }

        // Rule 6 — mandatory for oidc_exchange, skipped for refresh/client-credentials.
        if let expectedNonce {
            guard let actual = claims.nonce else {
                throw oidcValidationError(.nonceMismatch, "id_token carries no `nonce`")
            }
            guard ConstantTime.equals(Array(actual.utf8), Array(expectedNonce.utf8)) else {
                throw oidcValidationError(.nonceMismatch, "id_token `nonce` does not match the one from oidcBegin")
            }
        }

        return IdTokenClaims(
            subject: claims.subject, issuer: claims.issuer, audience: claims.audience,
            expiresAt: claims.expiresAt, issuedAt: claims.issuedAt, nonce: claims.nonce,
            authorizedParty: claims.authorizedParty, email: claims.email,
            preferredUsername: claims.preferredUsername, tenantID: claims.tenantID,
            roles: claims.roles)
    }

    /// Decode the payload segment. Rule 5 treats `exp` and `iat` as **required**, so an absent
    /// one is a `token_expired` failure rather than a decode error with a different code.
    func oidcIdTokenClaims(_ idToken: String) throws -> IdTokenPayload {
        let segments = idToken.split(separator: ".", omittingEmptySubsequences: false)
        guard segments.count == 3, let payload = Base64URL.decode(String(segments[1])) else {
            throw oidcValidationError(.invalidAlg, "id_token is not a well-formed JWT")
        }
        // Every time claim is range-checked on the raw payload, before it becomes a `Date`.
        if let object = try? JSONDecoder().decode([String: ManagementJSON].self, from: payload),
           !NumericDate.claimsAreValid(object) {
            throw oidcValidationError(.tokenExpired, "id_token carries an exp, nbf or iat that is not a time")
        }
        guard let wire = try? JSONDecoder().decode(IdTokenPayloadWire.self, from: payload) else {
            throw oidcValidationError(.invalidSignature, "id_token claims are not decodable")
        }
        // OIDC Core requires `sub`; without one the token identifies nobody.
        guard let subject = wire.sub, !subject.isEmpty else {
            throw oidcValidationError(.invalidSignature, "id_token carries no `sub`")
        }
        guard let exp = wire.exp else {
            throw oidcValidationError(.tokenExpired, "id_token carries no `exp`")
        }
        guard let iat = wire.iat else {
            throw oidcValidationError(.tokenExpired, "id_token carries no `iat`")
        }
        return IdTokenPayload(
            subject: subject,
            issuer: wire.iss ?? "",
            audience: wire.aud?.values ?? [],
            expiresAt: Date(timeIntervalSince1970: exp),
            issuedAt: Date(timeIntervalSince1970: iat),
            notBefore: wire.nbf.map { Date(timeIntervalSince1970: $0) },
            nonce: wire.nonce,
            authorizedParty: wire.azp,
            email: wire.email,
            preferredUsername: wire.preferred_username,
            tenantID: wire.tenant_id,
            roles: wire.roles ?? [])
    }

    /// An `AuthError` carrying the §12.3 rule 3 reason code. The message never embeds the token.
    func oidcValidationError(_ code: OidcValidationCode, _ message: String) -> AxiamError {
        .auth(AuthError("\(code.rawValue): \(message)", oauthError: code.rawValue))
    }

    // MARK: - Errors and codecs

    /// Map a non-2xx from an `/oauth2/*` endpoint, dispatching on the `error` field first.
    ///
    /// §12.3 rule 3: a `400` from the token endpoint and a `401` from introspect/revoke carry an
    /// `OAuth2ErrorResponse` and MUST NOT surface as the generic `NetworkError` the §2 status
    /// rows would otherwise give. A body that is not one still gets the ordinary mapping, so a
    /// proxy's HTML `502` does not become an authentication error with an empty code.
    func oidcMapGrantError(_ response: HTTPResponseData) -> AxiamError {
        if let wire = try? JSONDecoder().decode(OidcOAuth2ErrorWire.self, from: response.body),
           !wire.error.isEmpty {
            return .auth(AuthError(
                "\(wire.error): \(wire.error_description ?? "")",
                oauthError: wire.error,
                oauthErrorDescription: wire.error_description,
                retryAfter: response.status == 429
                    ? Retry.retryAfter(response.firstHeader("retry-after")) : nil))
        }
        return oidcMapError(response)
    }

    func oidcMapError(_ response: HTTPResponseData) -> AxiamError {
        let errBody = try? JSONDecoder().decode(ErrorBody.self, from: response.body)
        return ErrorMapper.withLinkDetails(ErrorMapper.map(
            status: response.status,
            message: errBody?.message ?? errBody?.error ?? "HTTP \(response.status)",
            action: errBody?.action,
            resourceID: errBody?.resource_id), errBody)
    }

    func oidcDecode<T: Decodable>(_ type: T.Type, _ data: Data, _ context: String) throws -> T {
        do {
            return try JSONDecoder().decode(type, from: data)
        } catch {
            throw AxiamError.network(NetworkError("Failed to decode \(context)", cause: error))
        }
    }

    static func oidcFormEncode(_ form: [String: String]) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return form
            .sorted { $0.key < $1.key }
            .map { key, value in
                let k = key.addingPercentEncoding(withAllowedCharacters: allowed) ?? key
                let v = value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
                return "\(k)=\(v)"
            }
            .joined(separator: "&")
    }
}

/// The decoded ID-token payload, before §12.4's rules run against it.
struct IdTokenPayload: Sendable {
    let subject: String
    let issuer: String
    let audience: [String]
    let expiresAt: Date
    let issuedAt: Date
    let notBefore: Date?
    let nonce: String?
    let authorizedParty: String?
    let email: String?
    let preferredUsername: String?
    let tenantID: String?
    let roles: [String]
}

struct IdTokenPayloadWire: Decodable {
    let sub: String?
    let iss: String?
    let aud: JwtAudience?
    let exp: Double?
    let iat: Double?
    let nbf: Double?
    let nonce: String?
    let azp: String?
    let email: String?
    let preferred_username: String?
    let tenant_id: String?
    let roles: [String]?
}

struct OidcOAuth2ErrorWire: Decodable {
    let error: String
    let error_description: String?
}
