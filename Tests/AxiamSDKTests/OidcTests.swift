import XCTest
import Foundation
@testable import AxiamSDK

/// CONTRACT.md §12 — the OIDC/SSO relying-party helpers, ported to this SDK in contract 1.11
/// (§12.6).
///
/// The §12.4 block below is the one the contract names explicitly: *"every SDK MUST carry one
/// failing test per requirement"*. There are seven rules and there are seven failing tests, plus
/// the all-or-nothing assertion rule 7 adds on top of them — a validation failure must discard
/// the access and refresh tokens from the same response, not just the ID token.
final class OidcTests: XCTestCase {
    // The harness below is static, and deliberately so. Every router this file builds is a
    // `@Sendable` closure, which cannot capture an `XCTestCase` — `self` is not `Sendable`
    // and never will be. Hanging the fixtures off the type instead of the instance removes
    // the capture at the source, rather than smuggling `self` across with an unsafe
    // annotation. `TestSigner` is a `Sendable` value type, so one shared signer is safe;
    // each test still serves that signer's JWKS from its own server, so nothing is coupled
    // between tests beyond the key material itself.
    private static let signer = TestSigner()

    private static let tenantUUID = "22222222-2222-2222-2222-222222222222"
    private static let clientID = "invoices-client"
    private static let issuer = "https://iam.example.test"
    private static let nonce = "the-nonce-from-begin"

    // MARK: - Harness

    /// The discovery document, with every endpoint absolute and pointing back at the test server.
    private static func discoveryJSON(base: String) -> [String: Any] {
        [
            "issuer": Self.issuer,
            "authorization_endpoint": "\(base)/oauth2/authorize",
            "token_endpoint": "\(base)/oauth2/token",
            "jwks_uri": "\(base)/oauth2/jwks",
            "introspection_endpoint": "\(base)/oauth2/introspect",
            "revocation_endpoint": "\(base)/oauth2/revoke",
            "end_session_endpoint": "\(base)/oauth2/end_session",
            "device_authorization_endpoint": "\(base)/oauth2/device_authorization",
        ]
    }

    /// Claims for a valid ID token. Individual tests break exactly one field.
    private static func idClaims(
        issuer: String = OidcTests.issuer,
        audience: Any = OidcTests.clientID,
        exp: Double? = nil,
        iat: Double? = nil,
        nonce: String? = OidcTests.nonce,
        extra: [String: Any] = [:]
    ) -> [String: Any] {
        var claims: [String: Any] = [
            "sub": "user-42",
            "iss": issuer,
            "aud": audience,
            "tenant_id": Self.tenantUUID,
        ]
        claims["exp"] = exp ?? Date().addingTimeInterval(3600).timeIntervalSince1970
        claims["iat"] = iat ?? Date().addingTimeInterval(-10).timeIntervalSince1970
        if let nonce { claims["nonce"] = nonce }
        for (key, value) in extra { claims[key] = value }
        return claims
    }

    /// A router serving discovery, JWKS and the token endpoint, with `tokenBody` as the grant's
    /// answer. Records what reached the wire so the §12.1/§12.3 rules can be asserted on it.
    private func makeRouter(
        tokenStatus: Int = 200,
        tokenBody: @escaping @Sendable (String) -> [String: Any],
        extra: (@Sendable (TestRequest, TestServerState) -> TestResponse?)? = nil
    ) -> TestRouter {
        let signer = OidcTests.signer
        let discovery: @Sendable (String) -> [String: Any] = { OidcTests.discoveryJSON(base: $0) }
        return { request, state in
            if let extra, let response = extra(request, state) { return response }
            if request.uri.hasSuffix("/oauth2/jwks") {
                return .json(200, signer.jwksJSON())
            }
            if request.uri.contains("/.well-known/openid-configuration") {
                state.increment("discovery")
                let base = "http://\(request.header("Host") ?? "127.0.0.1")"
                return .json(200, discovery(base))
            }
            if request.uri.contains("/oauth2/token") {
                state.increment("token")
                let base = "http://\(request.header("Host") ?? "127.0.0.1")"
                return .json(tokenStatus, tokenBody(base))
            }
            return .json(404, [:])
        }
    }

    private func withOidcClient(
        clientSecret: String? = "client-secret",
        tenantID: String? = OidcTests.tenantUUID,
        router: @escaping TestRouter,
        body: (AxiamClient, TestHTTPServer) async throws -> Void
    ) async throws {
        try await withClient(
            makeConfig: { port in
                try AxiamConfig(
                    baseURL: URL(string: "http://127.0.0.1:\(port)")!,
                    tenantID: tenantID,
                    tenantSlug: tenantID == nil ? "acme" : nil,
                    requestTimeout: 10,
                    oidcClientID: OidcTests.clientID,
                    oidcClientSecret: clientSecret.map(Sensitive.init))
            },
            router: router,
            body: body)
    }

    /// A token response carrying a signed ID token built from `claims`.
    private static func tokenResponse(_ claims: [String: Any]) -> [String: Any] {
        [
            "access_token": "the-access-token",
            "token_type": "Bearer",
            "expires_in": 900,
            "scope": "openid profile",
            "refresh_token": "the-refresh-token",
            "id_token": signer.makeIDToken(claims: claims),
        ]
    }

    // MARK: - §12.1 oidc_discover

    func testDiscoveryIsCachedPerClient() async throws {
        try await withOidcClient(router: makeRouter(tokenBody: { _ in [:] })) { client, server in
            _ = try await client.oidcDiscover()
            _ = try await client.oidcDiscover()
            // An endpoint map is not a credential; re-fetching it per call is a self-inflicted
            // round trip (§12.3 rule 6).
            XCTAssertEqual(server.state.count("discovery"), 1)
        }
    }

    // MARK: - §12.1 oidc_begin

    func testBeginBuildsAPkceRedirectAndStoresNothing() async throws {
        try await withOidcClient(router: makeRouter(tokenBody: { _ in [:] })) { client, server in
            let first = try await client.oidcBegin(redirectURI: "https://app.test/cb")
            let second = try await client.oidcBegin(redirectURI: "https://app.test/cb")

            let components = URLComponents(string: first.url)!
            let items = Dictionary(
                uniqueKeysWithValues: components.queryItems!.map { ($0.name, $0.value ?? "") })
            XCTAssertEqual(items["response_type"], "code")
            XCTAssertEqual(items["client_id"], Self.clientID)
            XCTAssertEqual(items["code_challenge_method"], "S256")
            XCTAssertEqual(items["state"], first.state)
            XCTAssertEqual(items["nonce"], first.nonce)
            // The challenge is the hash, never the verifier itself — `plain` protects nothing.
            XCTAssertNotEqual(items["code_challenge"], first.codeVerifier.expose())
            XCTAssertEqual(items["code_challenge"], OidcPkce.challenge(for: first.codeVerifier.expose()))

            // §12.3 rule 1: nothing is retained, so two calls share nothing.
            XCTAssertNotEqual(first.state, second.state)
            XCTAssertNotEqual(first.nonce, second.nonce)
            XCTAssertNotEqual(first.codeVerifier.expose(), second.codeVerifier.expose())

            // No authorization-request I/O of its own: only the cached discovery fetch.
            XCTAssertEqual(server.state.count("token"), 0)
        }
    }

    // MARK: - §12.1 oidc_exchange (happy path + wire rules)

    func testExchangePostsFormEncodedWithTenantIdAsAQueryParameter() async throws {
        let router = makeRouter(tokenBody: { _ in OidcTests.tokenResponse(OidcTests.idClaims()) })
        try await withOidcClient(router: router) { client, server in
            let tokens = try await client.oidcExchange(
                code: "the-code", redirectURI: "https://app.test/cb",
                codeVerifier: Sensitive("verifier"), nonce: Self.nonce)

            XCTAssertEqual(tokens.accessToken.expose(), "the-access-token")
            XCTAssertEqual(tokens.idClaims?.subject, "user-42")

            let request = try XCTUnwrap(server.state.requests(pathContaining: "/oauth2/token").last)
            // §12.1 note 1: form-encoded, not JSON.
            XCTAssertEqual(request.header("Content-Type"), "application/x-www-form-urlencoded")
            // §12.1 note 2: tenant_id is a QUERY parameter, never a body field.
            XCTAssertTrue(request.uri.contains("tenant_id=\(Self.tenantUUID)"))
            let body = String(decoding: request.body, as: UTF8.self)
            XCTAssertFalse(body.contains("tenant_id"))
            // §12.1 note 3: client_secret_post, never HTTP Basic.
            XCTAssertNil(request.header("Authorization"))
            XCTAssertTrue(body.contains("client_secret=client-secret"))
        }
    }

    func testASlugOnlyClientCannotReachTheTokenEndpointAndSendsNothing() async throws {
        let router = makeRouter(tokenBody: { _ in OidcTests.tokenResponse(OidcTests.idClaims()) })
        try await withOidcClient(tenantID: nil, router: router) { client, server in
            do {
                _ = try await client.oidcExchange(
                    code: "c", redirectURI: "https://app.test/cb",
                    codeVerifier: Sensitive("v"), nonce: Self.nonce)
                XCTFail("expected a client-side refusal")
            } catch {
                // §12.3 rule 4: raised client-side, with NO wire call — a slug must never reach
                // the tenant_id query parameter.
                XCTAssertEqual(server.state.count("token"), 0)
            }
        }
    }

    // MARK: - §12.4 — one failing test per rule

    /// Rule 1: `alg` is pinned to EdDSA before any key lookup. `none` is rejected outright.
    func testRule1AlgNoneIsRejected() async throws {
        let router = makeRouter(tokenBody: { _ in
            let claims = OidcTests.idClaims()
            var body = OidcTests.tokenResponse(claims)
            body["id_token"] = OidcTests.signer.makeAlgNoneJWT(claims: claims)
            return body
        })
        try await assertExchangeRejects(router: router)
    }

    /// Rule 2: an unknown `kid` is rejected after the single re-fetch.
    func testRule2UnknownKidIsRejected() async throws {
        let router = makeRouter(tokenBody: { _ in
            let claims = OidcTests.idClaims()
            var body = OidcTests.tokenResponse(claims)
            body["id_token"] = OidcTests.signer.makeIDToken(
                claims: claims, kidOverride: "a-kid-nobody-published")
            return body
        })
        try await assertExchangeRejects(router: router, expecting: "unknown_kid")
    }

    /// Rule 3: `iss` must equal the discovery issuer by exact string comparison — no
    /// trailing-slash tolerance, which is why this test appends exactly one.
    func testRule3IssuerMismatchIsRejected() async throws {
        let router = makeRouter(tokenBody: { _ in
            OidcTests.tokenResponse(OidcTests.idClaims(issuer: OidcTests.issuer + "/"))
        })
        try await assertExchangeRejects(router: router, expecting: "invalid_issuer")
    }

    /// Rule 4: `aud` must contain this client's `client_id`.
    func testRule4AudienceMismatchIsRejected() async throws {
        let router = makeRouter(tokenBody: { _ in
            OidcTests.tokenResponse(OidcTests.idClaims(audience: "some-other-client"))
        })
        try await assertExchangeRejects(router: router, expecting: "invalid_audience")
    }

    /// Rule 4, second half: multiple audiences require an `azp` naming this client.
    func testRule4MultipleAudiencesWithoutAzpIsRejected() async throws {
        let router = makeRouter(tokenBody: { _ in
            OidcTests.tokenResponse(OidcTests.idClaims(audience: [OidcTests.clientID, "another-client"]))
        })
        try await assertExchangeRejects(router: router, expecting: "invalid_audience")
    }

    /// Rule 5: an expired token. Every rule-5 failure reports the one code `token_expired`.
    func testRule5ExpiredTokenIsRejected() async throws {
        let router = makeRouter(tokenBody: { _ in
            OidcTests.tokenResponse(OidcTests.idClaims(exp: Date().addingTimeInterval(-3600).timeIntervalSince1970))
        })
        try await assertExchangeRejects(router: router, expecting: "token_expired")
    }

    /// Rule 5, and the clarification that makes it awkward: an **absent** `exp` is also
    /// `token_expired`, not a decode error with some other code.
    func testRule5AbsentExpIsAlsoTokenExpired() async throws {
        let router = makeRouter(tokenBody: { _ in
            var claims = OidcTests.idClaims()
            claims.removeValue(forKey: "exp")
            return OidcTests.tokenResponse(claims)
        })
        try await assertExchangeRejects(router: router, expecting: "token_expired")
    }

    /// Rule 6: the nonce must match the one `oidcBegin` produced.
    func testRule6NonceMismatchIsRejected() async throws {
        let router = makeRouter(tokenBody: { _ in
            OidcTests.tokenResponse(OidcTests.idClaims(nonce: "a-different-nonce"))
        })
        try await assertExchangeRejects(router: router, expecting: "nonce_mismatch")
    }

    /// Rule 6: an absent nonce is a mismatch, not a skip. `oidc_exchange` always requests
    /// `openid`, so the server always issues one.
    func testRule6AbsentNonceIsRejected() async throws {
        let router = makeRouter(tokenBody: { _ in
            OidcTests.tokenResponse(OidcTests.idClaims(nonce: nil))
        })
        try await assertExchangeRejects(router: router, expecting: "nonce_mismatch")
    }

    /// Rule 7: all-or-nothing. The access and refresh tokens from the same response must not
    /// reach the caller — there is no partial success and no "skip validation" option.
    func testRule7AValidationFailureDiscardsTheWholeTokenSet() async throws {
        let router = makeRouter(tokenBody: { _ in
            OidcTests.tokenResponse(OidcTests.idClaims(nonce: "wrong"))
        })
        try await withOidcClient(router: router) { client, _ in
            do {
                let tokens = try await client.oidcExchange(
                    code: "c", redirectURI: "https://app.test/cb",
                    codeVerifier: Sensitive("v"), nonce: Self.nonce)
                XCTFail("expected rejection, got a token set with \(tokens.accessToken)")
            } catch {
                // The only observable outcome is the throw: there is no path on which the
                // access_token from that response is returned, adopted, or stored.
                XCTAssertTrue(error is AxiamError)
            }
        }
    }

    /// Rule 6 does **not** apply to a refresh-issued ID token (OIDC Core §12.2), so a token set
    /// with no nonce is accepted there while the same one is rejected by `oidcExchange` above.
    func testRefreshSkipsTheNonceRule() async throws {
        let router = makeRouter(tokenBody: { _ in
            OidcTests.tokenResponse(OidcTests.idClaims(nonce: nil))
        })
        try await withOidcClient(router: router) { client, _ in
            let tokens = try await client.oidcRefresh(refreshToken: Sensitive("the-refresh-token"))
            XCTAssertEqual(tokens.idClaims?.subject, "user-42")
        }
    }

    /// §12.1, contract 1.60: a refresh may narrow `scope` — the server intersects the grant's
    /// scopes with the client's registration at every refresh. The token set's scope is the
    /// refresh RESPONSE's, never the original grant's; with `openid` gone there is no ID token.
    func testRefreshTakesTheScopeOfTheResponseNotOfTheOriginalGrant() async throws {
        let router = makeRouter(tokenBody: { _ in
            [
                "access_token": "the-access-token",
                "token_type": "Bearer",
                "expires_in": 900,
                "scope": "profile",
                "refresh_token": "the-next-refresh-token",
            ]
        })
        try await withOidcClient(router: router) { client, _ in
            let tokens = try await client.oidcRefresh(refreshToken: Sensitive("the-refresh-token"))
            XCTAssertEqual(tokens.scope, "profile", "the narrowed scope, as the server answered it")
            XCTAssertNil(tokens.idToken)
            XCTAssertNil(tokens.idClaims)
        }
    }

    /// §21.5 / §12.1, contract 1.60: the four revocation and introspection discovery members
    /// decode when present and are optional — a document from a server before 1.0.0, which
    /// omits all four, still decodes.
    func testTheFourRevocationAndIntrospectionDiscoveryMembersAreOptional() throws {
        var document = Self.discoveryJSON(base: "https://iam.example.test")
        let bare = try JSONDecoder().decode(
            OidcConfiguration.self, from: JSONSerialization.data(withJSONObject: document))
        XCTAssertNil(bare.revocationEndpointAuthMethodsSupported)
        XCTAssertNil(bare.introspectionEndpointAuthMethodsSupported)
        XCTAssertNil(bare.revocationEndpointAuthSigningAlgValuesSupported)
        XCTAssertNil(bare.introspectionEndpointAuthSigningAlgValuesSupported)

        document["revocation_endpoint_auth_methods_supported"] =
            ["client_secret_post", "private_key_jwt", "none"]
        document["introspection_endpoint_auth_methods_supported"] =
            ["client_secret_post", "private_key_jwt"]
        document["revocation_endpoint_auth_signing_alg_values_supported"] = ["PS256", "ES256", "EdDSA"]
        document["introspection_endpoint_auth_signing_alg_values_supported"] = ["PS256", "ES256", "EdDSA"]
        let full = try JSONDecoder().decode(
            OidcConfiguration.self, from: JSONSerialization.data(withJSONObject: document))
        XCTAssertEqual(
            full.revocationEndpointAuthMethodsSupported, ["client_secret_post", "private_key_jwt", "none"])
        XCTAssertEqual(
            full.introspectionEndpointAuthMethodsSupported, ["client_secret_post", "private_key_jwt"])
        XCTAssertEqual(full.revocationEndpointAuthSigningAlgValuesSupported, ["PS256", "ES256", "EdDSA"])
        XCTAssertEqual(full.introspectionEndpointAuthSigningAlgValuesSupported, ["PS256", "ES256", "EdDSA"])
    }

    // MARK: - §12.1 introspect / revoke

    func testRevokeTreatsAnUnknownTokenAsSuccess() async throws {
        // RFC 7009 idempotence, which §12.1 note 5 requires a test for: the server answers 200
        // for a token it never issued, and that is success.
        let router = makeRouter(tokenBody: { _ in [:] }, extra: { request, state in
            if request.uri.contains("/oauth2/revoke") {
                state.increment("revoke")
                return TestResponse(status: 200, headers: [], body: Data())
            }
            return nil
        })
        try await withOidcClient(router: router) { client, server in
            try await client.revoke(token: Sensitive("a-token-nobody-issued"))
            XCTAssertEqual(server.state.count("revoke"), 1)
        }
    }

    /// §12.1 rule 4 (1.75): a public client may revoke, sending `client_id` alone.
    func testAPublicClientRevokesWithItsClientIdAlone() async throws {
        let router = makeRouter(tokenBody: { _ in [:] }, extra: { request, state in
            if request.uri.contains("/oauth2/revoke") {
                state.increment("revoke")
                return TestResponse(status: 200, headers: [], body: Data())
            }
            return nil
        })
        try await withOidcClient(clientSecret: nil, router: router) { client, server in
            try await client.revoke(token: Sensitive("t"), tokenTypeHint: "refresh_token")
            XCTAssertEqual(server.state.count("revoke"), 1)
            let sent = try XCTUnwrap(server.state.requests(pathContaining: "/oauth2/revoke").last)
            let body = String(decoding: sent.body, as: UTF8.self)
            XCTAssertTrue(body.contains("client_id=\(OidcTests.clientID)"), body)
            XCTAssertFalse(body.contains("client_secret"), body)
            XCTAssertNil(sent.header("Authorization"))
        }
    }

    func testRevokeDoesNotTreatAServerErrorAsSuccess() async throws {
        // Returning void does not make a 5xx a success (§12.1 note 5, corrected in contract 1.5).
        let router = makeRouter(tokenBody: { _ in [:] }, extra: { request, _ in
            request.uri.contains("/oauth2/revoke") ? .json(500, ["error": "server_error"]) : nil
        })
        try await withOidcClient(router: router) { client, _ in
            do {
                try await client.revoke(token: Sensitive("t"))
                XCTFail("expected a 500 to surface")
            } catch {
                XCTAssertTrue(error is AxiamError)
            }
        }
    }

    func testIntrospectRequiresAClientSecret() async throws {
        // §12.1 note 4: a public client cannot call it, and finding out client-side beats a 401.
        let router = makeRouter(tokenBody: { _ in [:] })
        try await withOidcClient(clientSecret: nil, router: router) { client, server in
            do {
                _ = try await client.introspect(token: Sensitive("t"))
                XCTFail("expected a client-side refusal")
            } catch {
                XCTAssertEqual(server.state.requests(pathContaining: "/oauth2/introspect").count, 0)
            }
        }
    }

    /// OIDC Core §3.1.3.3: a code exchange without an ID token would skip signature, audience and
    /// nonce checks, so it is refused and nothing of the response is returned.
    func testExchangeWithoutAnIdTokenIsRefused() async throws {
        for idToken in [nil, ""] as [String?] {
            let router = makeRouter(tokenBody: { _ in
                var body = OidcTests.tokenResponse(OidcTests.idClaims())
                body["id_token"] = idToken
                return body
            })
            try await assertExchangeRejects(router: router, expecting: "id_token_missing")
        }
    }

    // MARK: - §12.3 rule 3 — the OAuth2 error taxonomy

    func testATokenEndpoint400SurfacesAsAnOAuthProtocolError() async throws {
        let router = makeRouter(tokenStatus: 400, tokenBody: { _ in
            ["error": "invalid_grant", "error_description": "authorization code expired"]
        })
        try await withOidcClient(router: router) { client, _ in
            do {
                _ = try await client.oidcExchange(
                    code: "c", redirectURI: "https://app.test/cb",
                    codeVerifier: Sensitive("v"), nonce: Self.nonce)
                XCTFail("expected the 400 to surface")
            } catch let error as AxiamError {
                guard case let .auth(authError) = error else {
                    return XCTFail("a token-endpoint 400 must not surface as the generic §2 400 row")
                }
                XCTAssertEqual(authError.oauthError, "invalid_grant")
                XCTAssertEqual(authError.oauthErrorDescription, "authorization code expired")
            }
        }
    }

    // MARK: - Helpers

    /// Runs an exchange that must fail validation, optionally asserting the §12.3 rule 3 code.
    private func assertExchangeRejects(
        router: @escaping TestRouter,
        expecting code: String? = nil,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async throws {
        try await withOidcClient(router: router) { client, _ in
            do {
                _ = try await client.oidcExchange(
                    code: "c", redirectURI: "https://app.test/cb",
                    codeVerifier: Sensitive("v"), nonce: Self.nonce)
                XCTFail("expected the id_token to be rejected", file: file, line: line)
            } catch let error as AxiamError {
                guard case let .auth(authError) = error else {
                    return XCTFail("expected an AuthError", file: file, line: line)
                }
                if let code {
                    XCTAssertEqual(authError.oauthError, code, file: file, line: line)
                }
            }
        }
    }

    // MARK: - §12.6 client-credentials grant

    /// The §12.6 embedded-consumer path: a token with no `openid` scope, so no ID token comes
    /// back and none is demanded. The rest of the OIDC suite drives the authorization-code
    /// flow, which meant this whole method was never executed.
    func testClientCredentialsReturnsATokenSetWithNoIdToken() async throws {
        let router = makeRouter(tokenBody: { _ in
            ["access_token": "cc-access", "token_type": "Bearer", "expires_in": 900,
             "scope": "invoices:read"]
        })
        try await withOidcClient(router: router) { client, _ in
            let set = try await client.loginClientCredentials(scope: "invoices:read")
            XCTAssertEqual(set.accessToken.wrapped, "cc-access")
            XCTAssertNil(set.idClaims, "a client-credentials grant carries no ID token")
        }
    }

    func testClientCredentialsWithoutAClientSecretIsRefusedBeforeTheWire() async throws {
        let router = makeRouter(tokenBody: { _ in [:] })
        try await withOidcClient(clientSecret: nil, router: router) { client, server in
            do {
                _ = try await client.loginClientCredentials()
                XCTFail("a public client cannot use the client-credentials grant")
            } catch {
                // The check is that nothing reached the token endpoint: a missing secret must
                // fail locally rather than by sending an unauthenticated grant request.
                XCTAssertEqual(server.state.count("token"), 0)
            }
        }
    }

    // MARK: - §12.1 introspect

    func testIntrospectReturnsTheParsedResult() async throws {
        let router = makeRouter(
            tokenBody: { _ in [:] },
            extra: { request, state in
                guard request.uri.contains("/oauth2/introspect") else { return nil }
                state.increment("introspect")
                return .json(200, [
                    "active": true, "scope": "invoices:read", "client_id": "invoices-client",
                    "username": "alice", "token_type": "Bearer", "sub": "user-42",
                ])
            })
        try await withOidcClient(router: router) { client, _ in
            let result = try await client.introspect(
                token: Sensitive("some-token"), tokenTypeHint: "access_token")
            XCTAssertTrue(result.active)
            XCTAssertEqual(result.subject, "user-42")
            XCTAssertEqual(result.clientID, "invoices-client")
        }
    }

    /// RFC 7662 says an inactive token is a 200 with `active: false`, not an error. Worth
    /// pinning: treating it as a failure would make "this token is not valid" indistinguishable
    /// from "introspection is broken", and callers would fail open on the wrong one.
    func testIntrospectReportsAnInactiveTokenAsASuccessfulAnswer() async throws {
        let router = makeRouter(
            tokenBody: { _ in [:] },
            extra: { request, _ in
                guard request.uri.contains("/oauth2/introspect") else { return nil }
                return .json(200, ["active": false])
            })
        try await withOidcClient(router: router) { client, _ in
            let result = try await client.introspect(token: Sensitive("revoked"))
            XCTAssertFalse(result.active)
            XCTAssertNil(result.subject)
        }
    }

    // MARK: - §12.1 sso_start

    func testSsoStartSendsTenantContextAndReturnsTheAuthorizeURL() async throws {
        let router = makeRouter(
            tokenBody: { _ in [:] },
            extra: { request, state in
                guard request.uri.contains("/auth/federation/oidc/start") else { return nil }
                state.increment("sso_start")
                return .json(200, [
                    "authorize_url": "https://idp.example.test/authorize?state=abc",
                    "state": "abc",
                    "expires_in_secs": 300,
                ])
            })
        try await withOidcClient(router: router) { client, server in
            let result = try await client.ssoStart(
                federationConfigID: "fed-1", redirectURI: "https://app.test/cb")
            XCTAssertEqual(result.state, "abc")
            XCTAssertEqual(result.expiresInSecs, 300)
            XCTAssertTrue(result.authorizeURL.hasPrefix("https://idp.example.test/"))
            // §5.1: the tenant travels in the JSON body here, not as a query parameter.
            let sent = server.state.requests(pathContaining: "/oidc/start").first
            let body = String(data: sent?.body ?? Data(), encoding: .utf8) ?? ""
            XCTAssertTrue(body.contains(Self.tenantUUID), "sso_start must carry tenant context")
        }
    }

    // MARK: - discovery documents that omit an endpoint

    /// A router whose discovery document contains ONLY the keys in `keep`.
    ///
    /// Every optional endpoint in the document is a branch: the SDK has to
    /// refuse the operation rather than construct a URL from nil. These were
    /// the last uncovered lines in Oidc.swift, Logout.swift and
    /// DeviceGrant.swift, and they are the ones a server misconfiguration
    /// actually hits.
    private func routerWithPartialDiscovery(keep: [String]) -> TestRouter {
        let signer = OidcTests.signer
        let full: @Sendable (String) -> [String: Any] = { OidcTests.discoveryJSON(base: $0) }
        return { request, state in
            if request.uri.hasSuffix("/oauth2/jwks") { return .json(200, signer.jwksJSON()) }
            if request.uri.contains("/.well-known/openid-configuration") {
                state.increment("discovery")
                let base = "http://\(request.header("Host") ?? "127.0.0.1")"
                let complete = full(base)
                var trimmed: [String: Any] = ["issuer": complete["issuer"] ?? ""]
                for key in keep { trimmed[key] = complete[key] }
                return .json(200, trimmed)
            }
            return .json(404, [:])
        }
    }

    func testIntrospectRefusesWhenDiscoveryAdvertisesNoIntrospectionEndpoint() async throws {
        try await withOidcClient(
            router: routerWithPartialDiscovery(keep: ["token_endpoint"])
        ) { client, _ in
            do {
                _ = try await client.introspect(token: Sensitive("t"))
                XCTFail("introspection without an endpoint must not be attempted")
            } catch let error as AxiamError {
                guard case .network = error else { return XCTFail("expected a NetworkError") }
            }
        }
    }

    func testRevokeRefusesWhenDiscoveryAdvertisesNoRevocationEndpoint() async throws {
        try await withOidcClient(
            router: routerWithPartialDiscovery(keep: ["token_endpoint"])
        ) { client, _ in
            do {
                try await client.revoke(token: Sensitive("t"))
                XCTFail("revocation without an endpoint must not be attempted")
            } catch let error as AxiamError {
                guard case .network = error else { return XCTFail("expected a NetworkError") }
            }
        }
    }

    func testEndSessionRefusesWhenDiscoveryAdvertisesNoEndSessionEndpoint() async throws {
        try await withOidcClient(
            router: routerWithPartialDiscovery(keep: ["token_endpoint"])
        ) { client, _ in
            do {
                _ = try await client.logoutURL(idToken: Sensitive("t"))
                XCTFail("a logout URL cannot be built without an end_session_endpoint")
            } catch let error as AxiamError {
                guard case .network = error else { return XCTFail("expected a NetworkError") }
            }
        }
    }

    func testDeviceAuthorizationRefusesWhenDiscoveryAdvertisesNoDeviceEndpoint() async throws {
        try await withOidcClient(
            router: routerWithPartialDiscovery(keep: ["token_endpoint"])
        ) { client, _ in
            do {
                _ = try await client.deviceAuthorize()
                XCTFail("the device grant cannot start without its endpoint")
            } catch let error as AxiamError {
                guard case .network = error else { return XCTFail("expected a NetworkError") }
            }
        }
    }

    // MARK: - Contract 1.42 — the two RFC 8414 discovery members (§21.5)

    func testDiscoveryParsesTheContract142Members() async throws {
        let discovery: @Sendable (String) -> [String: Any] = { base in
            var document = OidcTests.discoveryJSON(base: base)
            document["code_challenge_methods_supported"] = ["S256"]
            document["token_endpoint_auth_signing_alg_values_supported"] =
                ["PS256", "ES256", "EdDSA"]
            return document
        }
        let router: TestRouter = { request, _ in
            if request.uri.contains("/.well-known/openid-configuration") {
                return .json(200, discovery("http://\(request.header("Host") ?? "127.0.0.1")"))
            }
            return .json(404, [:])
        }
        try await withOidcClient(router: router) { client, _ in
            let document = try await client.oidcDiscover()
            XCTAssertEqual(document.codeChallengeMethodsSupported, ["S256"])
            XCTAssertEqual(
                document.tokenEndpointAuthSigningAlgValuesSupported,
                ["PS256", "ES256", "EdDSA"])
        }
    }

    /// Both members are modelled optional although `openapi.json` marks them required, and
    /// this is the test that pins why: RFC 8414 defines no default for either, so their
    /// **absence** does not mean `S256` — it means the OP did not say. Every AXIAM deployment
    /// before contract 1.42 published neither, and so does any number of other OPs this same
    /// code may be pointed at. Modelling them required would reject a document the SDK
    /// accepts today.
    func testADocumentWithoutTheContract142MembersStillParses() async throws {
        try await withOidcClient(router: makeRouter(tokenBody: { _ in [:] })) { client, _ in
            let document = try await client.oidcDiscover()
            XCTAssertNil(document.codeChallengeMethodsSupported)
            XCTAssertNil(document.tokenEndpointAuthSigningAlgValuesSupported)
        }
    }

    // MARK: - Contract 1.42 — the tenant inside an advertised endpoint URL

    /// The discovery document publishes `?tenant_id=<uuid>` on every endpoint that
    /// authenticates a client whenever the discovery request named a tenant, or the deployment
    /// sets `oauth2_default_tenant_id`. An SDK that *appended* its own would put the parameter
    /// on the wire twice; this one replaces, and keeps every other parameter the endpoint
    /// carried (RFC 6749 §3.2 — the endpoint's own query component is the server's, not the
    /// client's to discard).
    func testTheTenantQueryIsReplacedNotAppendedAndOtherParametersSurvive() async throws {
        let signer = OidcTests.signer
        let published = "99999999-9999-4999-8999-999999999999"
        let discovery: @Sendable (String) -> [String: Any] = { base in
            var document = OidcTests.discoveryJSON(base: base)
            document["token_endpoint"] = "\(base)/oauth2/token?tenant_id=\(published)&audience=legacy"
            return document
        }
        let router: TestRouter = { request, state in
            if request.uri.hasSuffix("/oauth2/jwks") { return .json(200, signer.jwksJSON()) }
            let base = "http://\(request.header("Host") ?? "127.0.0.1")"
            if request.uri.contains("/.well-known/openid-configuration") {
                return .json(200, discovery(base))
            }
            if request.uri.contains("/oauth2/token") {
                state.increment("token")
                return .json(200, OidcTests.tokenResponse(OidcTests.idClaims()))
            }
            return .json(404, [:])
        }
        try await withOidcClient(router: router) { client, server in
            _ = try await client.oidcExchange(
                code: "c", redirectURI: "https://app.test/cb",
                codeVerifier: Sensitive("v"), nonce: Self.nonce)

            let sent = try XCTUnwrap(server.state.requests(pathContaining: "/oauth2/token").last)
            let items = try XCTUnwrap(
                URLComponents(string: "http://host\(sent.uri)")?.queryItems)
            XCTAssertEqual(items.filter { $0.name == "tenant_id" }.count, 1, sent.uri)
            // The resolved tenant wins: it is the one this client authenticated against, and a
            // silent mismatch between the two is worse than a deterministic answer.
            XCTAssertEqual(items.first { $0.name == "tenant_id" }?.value, Self.tenantUUID)
            XCTAssertEqual(items.first { $0.name == "audience" }?.value, "legacy")
        }
    }

    // MARK: - Contract 1.42 — the ID token no longer carries tenant_id/org_id/email

    /// OIDC Core §5.4: as of contract 1.42 AXIAM emits none of `tenant_id`, `org_id` or
    /// `email` in an ID token. The claims stay modelled and stay parsed — another OP may still
    /// send them, and this SDK must keep validating a token that does — but against AXIAM they
    /// now read **absent**, not empty-string-as-present, and the rest of the claim set is
    /// unaffected. An application needing the tenant reads it from the access token.
    func testAnIdTokenWithoutTenantOrEmailValidatesAndReportsThemAbsent() async throws {
        let router = makeRouter(tokenBody: { _ in
            var claims = OidcTests.idClaims()
            claims.removeValue(forKey: "tenant_id")
            claims["preferred_username"] = "ada"
            claims["roles"] = ["reader"]
            return OidcTests.tokenResponse(claims)
        })
        try await withOidcClient(router: router) { client, _ in
            let tokens = try await client.oidcExchange(
                code: "c", redirectURI: "https://app.test/cb",
                codeVerifier: Sensitive("v"), nonce: Self.nonce)

            let claims = try XCTUnwrap(tokens.idClaims)
            XCTAssertNil(claims.tenantID)
            XCTAssertNil(claims.email)
            XCTAssertEqual(claims.subject, "user-42")
            XCTAssertEqual(claims.issuer, OidcTests.issuer)
            XCTAssertEqual(claims.audience, [OidcTests.clientID])
            XCTAssertEqual(claims.nonce, Self.nonce)
            XCTAssertEqual(claims.preferredUsername, "ada")
            XCTAssertEqual(claims.roles, ["reader"])
        }
    }
}
