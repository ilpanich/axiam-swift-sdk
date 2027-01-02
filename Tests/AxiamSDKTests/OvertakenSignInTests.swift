import XCTest
@testable import AxiamSDK

/// CONTRACT.md §9 rules 8, 9 and 10: the order of sign-ins, and which session a logout ends.
final class OvertakenSignInTests: XCTestCase {

    private typealias SignIn = @Sendable (AxiamClient) async throws -> Void

    private static let user = String(
        data: TestResponse.jsonBody(TestKit.loginSuccessBody()), encoding: .utf8)!
    private static let webauthn =
        #"{"access_token":"x","refresh_token":"y","session_id":"s","expires_in":900}"#
    private static let sso = #"{"user_id":"u","session_id":"s","expires_in":900}"#
    private static let challenge =
        #"{"mfa_required":true,"challenge_token":"c","available_methods":["totp"]}"#

    private static func ke2(_ mode: String) -> String {
        #"{"opaque_session":"h","ke2":"6b6532","mode":"\#(mode)","ksf":"argon2id","memory_kib":19456,"#
            + #""iterations":2,"parallelism":1}"#
    }

    /// Every kind of sign-in that gives this client a server session: the path of its last request,
    /// that request's answer, and the call.
    private static let signIns: [(label: String, path: String, body: String, call: SignIn)] = [
        ("password", "/auth/login", user, { _ = try await $0.login(email: "b@b.c", password: testPassword) }),
        ("mfa", "/mfa/verify", user, { try await $0.verifyMfa("1") }),
        ("opaque", "/opaque/login/finish", user, {
            _ = try await $0.loginOpaque(usernameOrEmail: "b", password: testPassword)
        }),
        ("mfa setup", "/mfa/setup/confirm", user, {
            _ = try await $0.mfaSetupConfirm(setupToken: Sensitive("s"), totpCode: "1")
        }),
        ("webauthn", "/authenticate/finish", webauthn, {
            _ = try await $0.webauthnAuthenticateFinish(stateToken: Sensitive("s"), response: "{}")
        }),
        ("passkey", "/discoverable/finish", webauthn, {
            _ = try await $0.webauthnDiscoverableFinish(stateToken: Sensitive("s"), response: "{}")
        }),
        ("webauthn setup", "/setup/register/finish", user, {
            _ = try await $0.webauthnSetupRegisterFinish(
                setupToken: Sensitive("s"), stateToken: Sensitive("t"), credentialName: "k", response: "{}")
        }),
        ("sso", "/federation/oidc/callback", sso, { _ = try await $0.ssoComplete(code: "c", state: "s") }),
        ("sso oauth2", "/federation/oauth2/callback", sso, {
            _ = try await $0.ssoCompleteOauth2(code: "c", state: "s")
        }),
        ("sso handoff", "/federation/handoff", sso, { _ = try await $0.ssoCompleteHandoff(code: "c") }),
    ]

    private func makeClient(_ transport: GateTransport) throws -> AxiamClient {
        AxiamClient(
            config: try AxiamConfig(
                baseURL: URL(string: "http://127.0.0.1")!,
                tenantID: "11111111-1111-4111-8111-111111111111", orgSlug: "globex",
                oidcClientID: "rp", oidcClientSecret: Sensitive("s")),
            transport: transport)
    }

    private func login(_ client: AxiamClient, _ who: String = "a") async throws {
        _ = try await client.login(email: "\(who)@b.c", password: testPassword)
    }

    // MARK: - Required test 24

    /// A's refresh is on the wire when B signs in: the logout that follows ends B's session, once,
    /// whether A's refresh is answered before or after it.
    func testALogoutEndsTheSessionThatIsCurrentWhenItIsCalled() async throws {
        OpaqueLibrary.setForTests(FakeOpaqueNative())
        defer { OpaqueLibrary.resetForTests() }
        for signIn in Self.signIns {
            for answeredFirst in [true, false] {
                let label = "\(signIn.label), refresh answered first: \(answeredFirst)"
                let transport = GateTransport()
                let client = try makeClient(transport)
                try await login(client)
                if signIn.label == "mfa" {
                    transport.answerOnce("/auth/login", .body(202, Self.challenge, []))
                    try await login(client, "b")
                }
                let gate = transport.hold("/auth/refresh")
                let refresh = Task { try await client.refresh() }
                await gate.arrived.wait()
                transport.answer("/opaque/login/start", .body(200, Self.ke2("required"), []))
                transport.answer(signIn.path, .signIn(signIn.body))
                try await signIn.call(client)
                let access = await client._cookieValue("axiam_access")
                let csrf = await client._csrfToken()

                if answeredFirst {
                    gate.release.signal()
                    _ = await refresh.result
                }
                try await client.logout()
                gate.release.signal()
                _ = await refresh.result

                XCTAssertEqual(transport.count("/auth/logout"), 1, label)
                XCTAssertEqual(transport.count("/auth/refresh"), 1, label)
                let cookie = transport.header("Cookie", last: "/auth/logout") ?? ""
                XCTAssertTrue(cookie.contains("axiam_access=\(access ?? "?")"), label)
                XCTAssertNotNil(csrf, label)
                XCTAssertNotEqual(csrf, "csrf-1", label)
                XCTAssertEqual(transport.header("X-CSRF-Token", last: "/auth/logout"), csrf, label)
                let left = await client._cookieCount()
                XCTAssertEqual(left, 0, label)
            }
        }
    }

    /// §9 rule 9: after its own running refresh has failed, the logout is sent with the access
    /// token held. Its cookie decides whether it is held, not its `exp` and the local clock.
    func testAfterAFailedRunningRefreshATokenWithALiveCookieIsStillTried() async throws {
        let claims = Data(#"{"exp":1000000000}"#.utf8).base64EncodedString()
            .replacingOccurrences(of: "=", with: "")
        let transport = GateTransport()
        transport.answerOnce("/auth/login", .body(200, Self.user, [
            ("Set-Cookie", "axiam_access=h.\(claims).s; Path=/"),
            ("Set-Cookie", "axiam_refresh=r-1; Path=/api/v1/auth/refresh"), ("X-CSRF-Token", "csrf-1"),
        ]))
        let client = try makeClient(transport)
        try await login(client)
        transport.answer("/auth/refresh", .status(500))
        let gate = transport.hold("/auth/refresh")
        let refresh = Task { try await client.refresh() }
        await gate.arrived.wait()
        let logout = Task { try await client.logout() }
        while await client._cookieCount() != 0 { await Task.yield() }
        gate.release.signal()
        let outcome = await logout.result
        _ = await refresh.result
        XCTAssertNoThrow(try outcome.get())
        XCTAssertEqual(transport.authPaths, ["login", "refresh", "logout"])
    }

    // MARK: - Required test 25

    private enum Overtaking: String, CaseIterable, Sendable { case logout, close, login }
    private enum Flow: String, CaseIterable, Sendable { case opaque, fallback, device }
    private enum Ceremony: String, CaseIterable, Sendable { case secondFactor, passkey, setup }

    /// The start, ceremony and finish of a WebAuthn sign-in are one sign-in, which something may
    /// overtake while the person is at the authenticator. Separate, as ``start(_:_:)``.
    private static func start(
        _ ceremony: Ceremony, _ client: AxiamClient, prompt: @escaping @Sendable () async -> Void
    ) -> Task<Void, Error> {
        Task {
            let answer: @Sendable (String) async -> String = { _ in
                await prompt()
                return "{}"
            }
            switch ceremony {
            case .secondFactor:
                _ = try await client.webauthnLogin(challengeToken: Sensitive("c"), ceremony: answer)
            case .passkey:
                _ = try await client.webauthnDiscoverableLogin(workspace: nil, ceremony: answer)
            case .setup:
                _ = try await client.webauthnSetupRegister(
                    setupToken: Sensitive("s"), credentialName: "k", ceremony: answer)
            }
        }
    }

    func testAWebauthnSignInOvertakenDuringItsCeremonySendsNoFinish() async throws {
        let options = #"{"challenge":{"challenge":"AA"},"state_token":"t"}"#
        for ceremony in Ceremony.allCases {
            for overtaking in [Overtaking?.none] + Overtaking.allCases.map(Optional.some) {
                let label = "\(ceremony.rawValue), \(overtaking?.rawValue ?? "not overtaken")"
                let transport = GateTransport()
                let client = try makeClient(transport)
                transport.answer("/start", .body(200, options, []))
                transport.answer("/finish", .signIn(ceremony == .setup ? Self.user : Self.webauthn))
                let prompted = ProbeLatch()
                let answered = ProbeLatch()
                let pending = Self.start(ceremony, client) {
                    prompted.signal()
                    await answered.wait()
                }
                await prompted.wait()
                switch overtaking {
                case .logout: _ = try? await client.logout()
                case .close: try await client.close()
                case .login: try await login(client, "c")
                case nil: break
                }
                let sent = transport.total
                answered.signal()
                let outcome = await pending.result
                let active = await client._hasSession()
                if overtaking == nil {
                    XCTAssertNoThrow(try outcome.get(), label)
                    XCTAssertTrue(active, label)
                } else {
                    XCTAssertThrowsError(try outcome.get(), label)
                    XCTAssertEqual(transport.total, sent, "\(label): nothing more is sent")
                    XCTAssertEqual(active, overtaking == .login, label)
                }
            }
        }
    }

    /// Separate, because Swift 6.2 cannot check the `Task` inside the loop that starts it.
    private static func start(_ flow: Flow, _ client: AxiamClient) -> Task<Void, Error> {
        Task {
            switch flow {
            case .opaque, .fallback:
                _ = try await client.loginOpaque(usernameOrEmail: "b", password: testPassword)
            case .device:
                _ = try await client.deviceLogin(onAuthorization: { _ in })
            }
        }
    }

    func testASignInOvertakenBetweenTwoOfItsRequestsSendsNothingMore() async throws {
        defer { OpaqueLibrary.resetForTests() }
        for flow in Flow.allCases {
            for signedIn in [true, false] {
                for overtaking in Overtaking.allCases {
                    let label = "\(flow.rawValue), \(overtaking.rawValue), signed in before: \(signedIn)"
                    let library = FakeOpaqueNative()
                    if flow == .fallback { library.fail("login_finish") }
                    OpaqueLibrary.setForTests(library)
                    let transport = GateTransport()
                    let client = try makeClient(transport)
                    if signedIn { try await login(client) }
                    transport.answer(
                        "/opaque/login/start",
                        .body(200, Self.ke2(flow == .fallback ? "optional" : "required"), []))
                    transport.answer("/.well-known/openid-configuration", .body(200, discoveryJSON, []))
                    transport.answer("/opaque/login/finish", .signIn(Self.user))
                    let gate = transport.hold(
                        flow == .device ? "/.well-known/openid-configuration" : "/opaque/login/start")
                    let pending = Self.start(flow, client)
                    await gate.arrived.wait()
                    switch overtaking {
                    case .logout: _ = try? await client.logout()
                    case .close: try await client.close()
                    case .login: try await login(client, "c")
                    }
                    let sent = transport.total
                    let access = await client._cookieValue("axiam_access")
                    gate.release.signal()

                    let outcome = await pending.result
                    XCTAssertThrowsError(try outcome.get(), label)
                    XCTAssertEqual(transport.total, sent, "\(label): nothing more is sent")
                    let after = await client._cookieValue("axiam_access")
                    XCTAssertEqual(after, access, label)
                    let active = await client._hasSession()
                    XCTAssertEqual(active, overtaking == .login, label)
                }
            }
        }
    }
}

/// A discovery document whose endpoints are all at the test server.
let discoveryJSON = #"""
    {"issuer":"http://127.0.0.1","authorization_endpoint":"http://127.0.0.1/a",
    "token_endpoint":"http://127.0.0.1/oauth2/token","userinfo_endpoint":"http://127.0.0.1/u",
    "jwks_uri":"http://127.0.0.1/j","revocation_endpoint":"http://127.0.0.1/oauth2/revoke",
    "introspection_endpoint":"http://127.0.0.1/oauth2/introspect",
    "device_authorization_endpoint":"http://127.0.0.1/oauth2/device_authorization",
    "backchannel_authentication_endpoint":"http://127.0.0.1/oauth2/bc-authorize",
    "pushed_authorization_request_endpoint":"http://127.0.0.1/oauth2/par",
    "end_session_endpoint":"http://127.0.0.1/oauth2/end_session",
    "response_types_supported":["code"],"subject_types_supported":["public"],
    "id_token_signing_alg_values_supported":["EdDSA"],"scopes_supported":["openid"],
    "token_endpoint_auth_methods_supported":["none"],"claims_supported":["sub"],
    "grant_types_supported":["authorization_code"]}
    """#
