import XCTest
import Foundation
import NIOCore
import NIOPosix
import NIOHTTP1
@testable import AxiamSDK

/// CONTRACT.md 1.75 §9 rules 8 and 9, §17.1 rule 9 and §18.1 rule 3: the session matrix, one test
/// per row. One client, users A then B. The test holds and releases the server's answers.
final class SessionMatrixTests: XCTestCase {

    private func makeClient(
        _ transport: GateTransport, memo: TimeInterval? = nil, certificate: Bool = false
    ) throws -> AxiamClient {
        let config = try AxiamConfig(
            baseURL: URL(string: "http://127.0.0.1")!,
            tenantSlug: "acme", orgSlug: "globex",
            decisionMemoTtl: memo)
        return AxiamClient(config: config, transport: transport)
    }

    private func login(_ client: AxiamClient, _ who: String = "a") async throws {
        _ = try await client.login(email: "\(who)@b.c", password: testPassword)
    }

    private func assertAuthError(
        _ label: String, file: StaticString = #filePath, line: UInt = #line,
        _ operation: () async throws -> Void
    ) async {
        do {
            try await operation()
            XCTFail("\(label): expected AuthError", file: file, line: line)
        } catch AxiamError.auth {
        } catch {
            XCTFail("\(label): \(error)", file: file, line: line)
        }
    }

    /// The client holds exactly login number `n`: its cookies and CSRF token.
    private func assertHolds(
        _ client: AxiamClient, _ n: Int, _ label: String = "",
        file: StaticString = #filePath, line: UInt = #line
    ) async {
        let access = await client._cookieValue("axiam_access")
        XCTAssertEqual(access.map(GateTransport.number), "a-\(n)", label, file: file, line: line)
        let refresh = await client._cookieValue("axiam_refresh")
        XCTAssertEqual(refresh, "r-\(n)", label, file: file, line: line)
        let csrf = await client._csrfToken()
        XCTAssertEqual(csrf, "csrf-\(n)", label, file: file, line: line)
    }

    private func assertSignedOut(
        _ client: AxiamClient, _ transport: GateTransport, _ label: String,
        file: StaticString = #filePath, line: UInt = #line
    ) async {
        let cookies = await client._cookieCount()
        XCTAssertEqual(cookies, 0, label, file: file, line: line)
        let csrf = await client._csrfToken()
        XCTAssertNil(csrf, label, file: file, line: line)
        let before = transport.total
        await assertAuthError(label, file: file, line: line) {
            _ = try await client.checkAccess("read", resource: "r")
        }
        XCTAssertEqual(transport.total, before, "\(label): no wire call", file: file, line: line)
    }

    // MARK: - Row 1

    func testRow01ARefreshHeldAcrossALoginChangesNothing() async throws {
        for failure in [false, true] {
            let transport = GateTransport()
            let client = try makeClient(transport)
            try await login(client)
            let gate = transport.hold("/auth/refresh")
            if failure { transport.answer("/auth/refresh", .dropped) }
            let joined = ProbeLatch()
            await client._setRefreshTestHook { if $0 == .waiterJoining { joined.signal() } }
            let first = Task { try await client.refresh() }
            await gate.arrived.wait()
            let second = Task { try await client.refresh() }
            await joined.wait()
            try await login(client, "b")
            gate.release.signal()

            await assertAuthError("owner \(failure)") { try await first.value }
            await assertAuthError("waiter \(failure)") { try await second.value }
            await assertHolds(client, 2, "failure \(failure)")
            let active = await client._hasSession()
            XCTAssertTrue(active)
        }
    }

    // MARK: - Row 2

    func testRow02ARefreshCreatedButNotSentDoesNotSpendTheNewSessionsCookie() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport)
        try await login(client)
        await client._setRefreshStartHook { [client] in
            _ = try? await client.login(email: "b@b.c", password: testPassword)
        }
        await assertAuthError("refresh") { try await client.refresh() }
        XCTAssertEqual(transport.count("/auth/refresh"), 0)
        await assertHolds(client, 2)
    }

    // MARK: - Row 3

    func testRow03ARefreshOvertakenByLogoutOrCloseRestoresAndSendsNothing() async throws {
        for close in [false, true] {
            // In flight.
            let transport = GateTransport()
            let client = try makeClient(transport)
            try await login(client)
            let gate = transport.hold("/auth/refresh")
            let pending = Task { try await client.refresh() }
            await gate.arrived.wait()
            // A logout waits for the refresh (rule 9), so it is released before the logout ends.
            let logout = Task { if !close { try await client.logout() } }
            if close { try await client.close() }
            while await client._cookieCount() != 0 { await Task.yield() }
            gate.release.signal()
            try await logout.value
            await assertAuthError("in flight, close \(close)") { try await pending.value }
            let cookies = await client._cookieCount()
            XCTAssertEqual(cookies, 0)
            let csrf = await client._csrfToken()
            XCTAssertNil(csrf)

            // Created, not yet sent.
            let second = GateTransport()
            let other = try makeClient(second)
            try await login(other)
            // The hook runs inside the refresh, which the logout waits for: start it, do not await.
            let started = ProbeBox<Task<Void, Error>?>(nil)
            await other._setRefreshStartHook { [other] in
                if close { try? await other.close(); return }
                started.value = Task { try await other.logout() }
                while await other._cookieCount() != 0 { await Task.yield() }
            }
            do {
                try await other.refresh()
                XCTFail("created, close \(close): expected an error")
            } catch AxiamError.auth {
            } catch {
                XCTFail("created, close \(close): \(error)")
            }
            try await started.value?.value
            XCTAssertEqual(second.count("/auth/refresh"), 0, "close \(close)")
        }
    }

    // MARK: - Rows 4 and 5

    func testRow04ALate401AfterALoginIsNeitherRefreshedNorReplayed() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport)
        try await login(client)
        let gate = transport.hold("/authz/check")
        transport.answer("/authz/check", .status(401))
        let pending = Task { _ = try await client.checkAccess("read", resource: "r") }
        await gate.arrived.wait()
        try await login(client, "b")
        gate.release.signal()
        await assertAuthError("late 401") { try await pending.value }
        XCTAssertEqual(transport.count("/authz/check"), 1)
        XCTAssertEqual(transport.count("/auth/refresh"), 0)
        await assertHolds(client, 2)
    }

    func testRow05ALoginBetweenTheRefreshAndTheReplayStopsTheReplay() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport)
        try await login(client)
        transport.answer("/authz/check", .status(401))
        await client._setRefreshTestHook { [client] phase in
            if phase == .ownerPublished { _ = try? await client.login(email: "b@b.c", password: testPassword) }
        }
        await assertAuthError("replay") { _ = try await client.checkAccess("read", resource: "r") }
        XCTAssertEqual(transport.count("/authz/check"), 1)
        XCTAssertEqual(transport.count("/auth/refresh"), 1)
        await assertHolds(client, 2)
    }

    // MARK: - Row 6

    func testRow06ALogoutAnsweredAfterALoginDoesNotTouchTheNewSession() async throws {
        let cookies = [
            ("Set-Cookie", "axiam_access=; Path=/; Max-Age=0"),
            ("Set-Cookie", "axiam_refresh=; Path=/api/v1/auth/refresh; Max-Age=0"),
        ]
        let stale = [("Set-Cookie", "axiam_access=stale; Path=/"), ("X-CSRF-Token", "csrf-stale")]
        let answers: [(String, GateTransport.Answer)] = [
            ("204", .reply(204, [])), ("204 clearing", .reply(204, cookies)),
            ("204 setting", .reply(204, stale)), ("500", .reply(500, stale)), ("timeout", .dropped),
        ]
        for (label, answer) in answers {
            let transport = GateTransport()
            let client = try makeClient(transport)
            try await login(client)
            let gate = transport.hold("/auth/logout")
            transport.answer("/auth/logout", answer)
            let pending = Task { try await client.logout() }
            await gate.arrived.wait()
            try await login(client, "b")
            gate.release.signal()
            _ = try? await pending.value

            await assertHolds(client, 2, label)
            _ = try await client.checkAccess("read", resource: "r")
            XCTAssertTrue(transport.header("Cookie", last: "/authz/check")?.contains("-2") == true, label)
            // The logout itself carried A's credentials.
            XCTAssertEqual(transport.header("X-CSRF-Token", last: "/auth/logout"), "csrf-1", label)
            XCTAssertTrue(transport.header("Cookie", last: "/auth/logout")?.contains("-1") == true, label)
        }
    }

    // MARK: - Row 7

    func testRow07LogoutClearsWhateverTheAnswerEvenWithAnExpiredAccessCookie() async throws {
        for (label, answer) in [
            ("204", GateTransport.Answer.reply(204, [])), ("500", .reply(500, [])), ("timeout", .dropped),
        ] {
            let transport = GateTransport()
            let client = try makeClient(transport)
            try await login(client)
            await client._expireAccessCookie()
            transport.answer("/auth/logout", answer)
            _ = try? await client.logout()
            await assertSignedOut(client, transport, label)
        }
    }

    // MARK: - Row 8

    func testRow08ALoginOvertakenByLogoutOrCloseSignsNothingIn() async throws {
        for variant in ["logout", "close", "signed out, logout again"] {
            let transport = GateTransport()
            let client = try makeClient(transport)
            if variant == "signed out, logout again" {
                try await login(client)
                try await client.logout()
            }
            let gate = transport.hold("/auth/login")
            let pending = Task { _ = try await client.login(email: "b@b.c", password: testPassword) }
            await gate.arrived.wait()
            if variant == "close" { try await client.close() } else { _ = try? await client.logout() }
            gate.release.signal()

            do {
                try await pending.value
                XCTFail("\(variant): expected an error")
            } catch {}
            let cookies = await client._cookieCount()
            XCTAssertEqual(cookies, 0, variant)
            let csrf = await client._csrfToken()
            XCTAssertNil(csrf, variant)
            let active = await client._hasSession()
            XCTAssertFalse(active, variant)
        }
    }

    // MARK: - Row 9

    func testRow09AnUndecodableOrChallengedLoginLeavesTheSessionWhole() async throws {
        let setB = [
            ("Set-Cookie", "axiam_access=b; Path=/"), ("Set-Cookie", "axiam_refresh=rb; Path=/api/v1/auth/refresh"),
            ("X-CSRF-Token", "csrf-b"),
        ]
        let challenge = #"{"mfa_required":true,"challenge_token":"c","available_methods":["totp"]}"#
        for (label, answer) in [
            ("undecodable", GateTransport.Answer.body(200, "{}", setB)),
            ("challenge", .body(202, challenge, setB)),
            ("setup required", .body(403, #"{"mfa_setup_required":true,"setup_token":"s"}"#, setB)),
        ] {
            let transport = GateTransport()
            let client = try makeClient(transport)
            try await login(client)
            transport.answer("/auth/login", answer)
            _ = try? await client.login(email: "b@b.c", password: testPassword)
            await assertHolds(client, 1, label)
        }
    }

    // MARK: - Row 10

    func testRow10ALateAnswerOfTheOldSessionStoresNothing() async throws {
        let stale = [("Set-Cookie", "axiam_access=stale; Path=/"), ("X-CSRF-Token", "csrf-stale")]
        let calls: [(String, String, @Sendable (AxiamClient) async throws -> Void)] = [
            ("management", "/roles", { _ = try await $0.roles.list() }),
            ("account", "/mfa/enroll", { _ = try await $0.mfaEnroll() }),
            ("webauthn", "/register/start", { _ = try await $0.webauthnRegisterStart() }),
            ("link", "/federation-links", { _ = try await $0.listMyProviderLinks() }),
            ("setup", "/setup/register/start", {
                _ = try await $0.webauthnSetupRegisterStart(setupToken: Sensitive("s"))
            }),
            ("check", "/authz/check", { _ = try await $0.checkAccess("read", resource: "r") }),
        ]
        for (label, path, call) in calls {
            let transport = GateTransport()
            let client = try makeClient(transport)
            try await login(client)
            let gate = transport.hold(path)
            transport.answer(path, .reply(200, stale))
            let pending = Task { try await call(client) }
            await gate.arrived.wait()
            try await login(client, "b")
            gate.release.signal()
            _ = try? await pending.value
            await assertHolds(client, 2, label)
        }
    }

    // MARK: - Row 11

    func testRow11TheMemoNeverGivesTheNewSessionTheOldDecision() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport, memo: 5)
        try await login(client)
        let gate = transport.hold("/auth/login")
        let pending = Task { _ = try await client.login(email: "b@b.c", password: testPassword) }
        await gate.arrived.wait()
        _ = try await client.checkAccess("read", resource: "r")  // A's, while B's login is on the wire
        gate.release.signal()
        try await pending.value
        _ = try await client.checkAccess("read", resource: "r")
        XCTAssertEqual(transport.count("/authz/check"), 2, "B's check reaches the server")
    }

    func testRow11ASuccessfulRefreshClearsTheMemo() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport, memo: 5)
        try await login(client)
        _ = try await client.checkAccess("read", resource: "r")
        try await client.refresh()
        _ = try await client.checkAccess("read", resource: "r")
        XCTAssertEqual(transport.count("/authz/check"), 2)
    }

    // MARK: - Row 12

    private func managementClient(_ transport: GateTransport) async throws -> AxiamClient {
        let config = try AxiamConfig(
            baseURL: URL(string: "http://127.0.0.1")!,
            tenantID: "11111111-1111-4111-8111-111111111111",
            orgID: "11111111-1111-4111-8111-111111111111")
        let client = AxiamClient(config: config, transport: transport)
        try await login(client)
        return client
    }

    private func page(_ items: [String]) -> GateTransport.Answer {
        .body(200, #"{"items":[\#(items.joined(separator: ","))],"total":2}"#, [])
    }

    private var role: String {
        #"{"created_at":"2026-08-26T00:00:00Z","updated_at":"2026-08-26T00:00:00Z","tenant_id":"t","id":"role-1","name":"n","description":"","is_global":false}"#
    }

    func testRow12AListAllStopsWhenTheSessionChanges() async throws {
        for change in ["login", "tenant", "logout"] {
            let transport = GateTransport()
            let client = try await managementClient(transport)
            transport.answer("/roles", page([role]))
            var iterator = client.roles.listAll().makeAsyncIterator()
            _ = try await iterator.next()
            switch change {
            case "login": try await login(client, "b")
            case "tenant": await client._setActingTenant(UUID())
            default: try await client.logout()
            }
            do {
                _ = try await iterator.next()
                XCTFail("\(change): expected AuthError")
            } catch AxiamError.auth {
            } catch AxiamError.authz where change == "tenant" {
                XCTFail("\(change): the request was sent")
            } catch {
                XCTFail("\(change): \(error)")
            }
            XCTAssertEqual(transport.count("/roles"), 1, change)
        }
    }

    func testRow12APlanAndAnApplyStopWhenTheSessionChanges() async throws {
        let manifest = Manifest(entities: [
            .init(kind: .permission, key: "p", name: "p", action: "read"),
            .init(kind: .role, key: "r", name: "n"),
        ])
        for operation in ["plan", "apply"] {
            let transport = GateTransport()
            let client = try await managementClient(transport)
            transport.answer("/permissions", page([]))
            transport.answer("/roles", page([]))
            let gate = transport.hold("/permissions")
            let pending = Task { () -> Void in
                if operation == "plan" {
                    _ = try await client.manifest.plan(manifest)
                } else {
                    _ = try await client.manifest.apply(manifest)
                }
            }
            await gate.arrived.wait()
            let before = transport.total
            try await login(client, "b")
            gate.release.signal()
            await assertAuthError(operation) { try await pending.value }
            XCTAssertEqual(transport.total, before + 1, "\(operation): only B's login")
        }
    }

    func testRow12AnApplyStopsBeforeItsNextWrite() async throws {
        let manifest = Manifest(entities: [
            .init(kind: .role, key: "r", name: "n1"), .init(kind: .role, key: "s", name: "n2"),
        ])
        let transport = GateTransport()
        let client = try await managementClient(transport)
        transport.answer("/roles", page([]))
        let gate = transport.hold("/roles", method: "POST")
        let pending = Task { try await client.manifest.apply(manifest) }
        await gate.arrived.wait()
        await client._setActingTenant(UUID())
        gate.release.signal()
        let report = try? await pending.value
        XCTAssertNotEqual(report?.isComplete, true)
        XCTAssertEqual(transport.count("/roles", method: "POST"), 1)
    }

    // MARK: - Row 13

    func testRow13AnExpiredAccessCookieIsRefreshedAfterEverySignIn() async throws {
        let user = String(
            data: TestResponse.jsonBody(TestKit.loginSuccessBody()), encoding: .utf8)!
        let webauthn = #"{"access_token":"x","refresh_token":"y","session_id":"s","expires_in":900}"#
        let sso = #"{"user_id":"u","session_id":"s","expires_in":900}"#
        let signIns: [(String, String, String, @Sendable (AxiamClient) async throws -> Void)] = [
            ("password", "/auth/login", user, {
                _ = try await $0.login(email: "a@b.c", password: testPassword)
            }),
            ("mfa setup", "/mfa/setup/confirm", user, {
                _ = try await $0.mfaSetupConfirm(setupToken: Sensitive("s"), totpCode: "1")
            }),
            ("webauthn", "/discoverable/finish", webauthn, {
                _ = try await $0.webauthnDiscoverableFinish(stateToken: Sensitive("s"), response: "{}")
            }),
            ("webauthn setup", "/setup/register/finish", user, {
                _ = try await $0.webauthnSetupRegisterFinish(
                    setupToken: Sensitive("s"), stateToken: Sensitive("t"), credentialName: "k",
                    response: "{}")
            }),
            ("sso", "/federation/oidc/callback", sso, {
                _ = try await $0.ssoComplete(code: "c", state: "s")
            }),
            ("sso oauth2", "/federation/oauth2/callback", sso, {
                _ = try await $0.ssoCompleteOauth2(code: "c", state: "s")
            }),
            ("handoff", "/federation/handoff", sso, {
                _ = try await $0.ssoCompleteHandoff(code: "c")
            }),
        ]
        for (label, path, body, signIn) in signIns {
            let transport = GateTransport()
            let client = try makeClient(transport)  // slug only
            transport.answer(path, .signIn(body))
            try await signIn(client)
            await client._expireAccessCookie()
            try await client.refresh()
            let sent = transport.body(last: "/auth/refresh")
            // The login result's tenant where it names one, the access token's claim otherwise.
            let tenant = body == user ? "tenant-uuid-1" : GateTransport.tenantClaim
            XCTAssertEqual(sent?["tenant_id"] as? String, tenant, label)
            XCTAssertEqual(sent?["org_id"] as? String, GateTransport.orgClaim, label)
        }
    }

    // MARK: - A sign-in carries nothing of the session before it (§9 rule 10)

    func testASignInSendsNothingOfThePreviousSession() async throws {
        let library = FakeOpaqueNative()
        OpaqueLibrary.setForTests(library)
        defer { OpaqueLibrary.resetForTests() }
        let user = String(
            data: TestResponse.jsonBody(TestKit.loginSuccessBody()), encoding: .utf8)!
        let webauthn = #"{"access_token":"x","refresh_token":"y","session_id":"s","expires_in":900}"#
        let sso = #"{"user_id":"u","session_id":"s","expires_in":900}"#
        let ke2 = #"{"opaque_session":"h","ke2":"6b6532","mode":"required","ksf":"argon2id","memory_kib":19456,"#
            + #""iterations":2,"parallelism":1}"#
        let signIns: [(String, [String], String, @Sendable (AxiamClient) async throws -> Void)] = [
            ("password", ["/auth/login"], user, { _ = try await $0.login(email: "b@b.c", password: testPassword) }),
            ("mfa", ["/mfa/verify"], user, { try await $0.verifyMfa("1") }),
            ("opaque", ["/opaque/login/start", "/opaque/login/finish"], user, {
                _ = try await $0.loginOpaque(usernameOrEmail: "b", password: testPassword)
            }),
            ("mfa setup", ["/mfa/setup/confirm"], user, {
                _ = try await $0.mfaSetupConfirm(setupToken: Sensitive("s"), totpCode: "1")
            }),
            ("webauthn", ["/authenticate/finish"], webauthn, {
                _ = try await $0.webauthnAuthenticateFinish(stateToken: Sensitive("s"), response: "{}")
            }),
            ("passkey", ["/discoverable/finish"], webauthn, {
                _ = try await $0.webauthnDiscoverableFinish(stateToken: Sensitive("s"), response: "{}")
            }),
            ("webauthn setup", ["/setup/register/finish"], user, {
                _ = try await $0.webauthnSetupRegisterFinish(
                    setupToken: Sensitive("s"), stateToken: Sensitive("t"), credentialName: "k",
                    response: "{}")
            }),
            ("sso", ["/federation/oidc/callback"], sso, { _ = try await $0.ssoComplete(code: "c", state: "s") }),
            ("sso oauth2", ["/federation/oauth2/callback"], sso, {
                _ = try await $0.ssoCompleteOauth2(code: "c", state: "s")
            }),
            ("sso handoff", ["/federation/handoff"], sso, { _ = try await $0.ssoCompleteHandoff(code: "c") }),
        ]
        for (label, paths, body, signIn) in signIns {
            let transport = GateTransport()
            let client = try makeClient(transport)
            // The start of a provider sign-in sets the binding cookie, which is no session cookie.
            transport.answer("/federation/oidc/start", .body(
                200, #"{"authorize_url":"https://idp.example/","state":"s","expires_in_secs":600}"#,
                [("Set-Cookie", "axiam_fed_bind=bound; HttpOnly; SameSite=Strict; Path=/")]))
            _ = try await client.ssoStart(
                federationConfigID: "55555555-5555-4555-8555-555555555555",
                redirectURI: "https://app.example/cb")
            transport.answerOnce("/auth/login", .body(
                200, user,
                [("Set-Cookie", "axiam_access=old; Path=/"), ("Set-Cookie", "axiam_refresh=old; Path=/"),
                 ("Set-Cookie", "axiam_csrf=old; Path=/"), ("Set-Cookie", "lb=node-1; Path=/"),
                 ("X-CSRF-Token", "old")]))
            try await login(client)
            if label == "mfa" {
                transport.answerOnce("/auth/login", .body(
                    202, #"{"mfa_required":true,"challenge_token":"c","available_methods":["totp"]}"#, []))
                try await login(client, "b")
            }
            transport.answer("/opaque/login/start", .body(200, ke2, []))
            transport.answer(paths.last!, .signIn(body))
            try await signIn(client)

            for path in paths {
                XCTAssertEqual(transport.count(path), label == "password" ? 2 : 1, "\(label) \(path)")
                XCTAssertNil(transport.header("X-CSRF-Token", last: path), "\(label) \(path)")
                XCTAssertNil(transport.header("Authorization", last: path), "\(label) \(path)")
                let cookie = transport.header("Cookie", last: path) ?? ""
                XCTAssertFalse(cookie.contains("=old"), "\(label) \(path)")
                if label.hasPrefix("sso") {
                    XCTAssertEqual(Set(cookie.components(separatedBy: "; ")), ["axiam_fed_bind=bound", "lb=node-1"], label)
                }
            }
        }
    }

    /// §9 tests 21 and 23 for the one bearer credential this SDK adopts, the device token.
    func testADeviceTokenAdoptedAfterALoginRidesAloneAndNeverAfterItsEnd() async throws {
        guard let identity = OpenSSLPKI.generateSelfSigned() else {
            throw XCTSkip("openssl is required to generate the §6.1 test client identity")
        }
        for end in ["logout", "close", "login"] {
            let transport = GateTransport()
            transport.answer("/auth/device", .body(
                200, #"{"access_token":"device","token_type":"Bearer","expires_in":900}"#, []))
            let config = try AxiamConfig(
                baseURL: URL(string: "http://127.0.0.1")!, tenantSlug: "acme",
                clientCertificate: .pem(certificate: identity.certificatePEM, privateKey: identity.keyPEM))
            let client = AxiamClient(config: config, transport: transport)
            try await login(client)
            try await client.authenticateDevice()
            _ = try await client.checkAccess("read", resource: "r")
            XCTAssertEqual(transport.header("Authorization", last: "/authz/check"), "Bearer device", end)
            XCTAssertEqual(transport.header("Cookie", last: "/authz/check") ?? "", "", end)
            XCTAssertNil(transport.header("X-CSRF-Token", last: "/authz/check"), end)

            let before = transport.count("/authz/check")
            switch end {
            case "logout": try await client.logout()
            case "close": try await client.close()
            default: try await login(client, "b")
            }
            XCTAssertEqual(transport.count("/auth/logout"), 0, end)
            if end == "login" {
                XCTAssertNil(transport.header("Authorization", last: "/auth/login"))
                _ = try await client.checkAccess("read", resource: "r")
                XCTAssertNil(transport.header("Authorization", last: "/authz/check"))
            } else {
                // After a logout the certificate still authenticates the client; the token is gone.
                _ = try? await client.checkAccess("read", resource: "r")
                XCTAssertEqual(transport.count("/authz/check"), end == "close" ? before : before + 1, end)
                if end == "logout" { XCTAssertNil(transport.header("Authorization", last: "/authz/check")) }
            }
        }
    }

    /// A device sign-in has no refresh token, so there is nothing to send.
    func testRow13ADeviceSessionSendsNoRefresh() async throws {
        guard let identity = OpenSSLPKI.generateSelfSigned() else {
            throw XCTSkip("openssl is required to generate the §6.1 test client identity")
        }
        let transport = GateTransport()
        transport.answer("/auth/device", .body(200, #"{"access_token":"d","token_type":"Bearer","expires_in":900}"#, []))
        let config = try AxiamConfig(
            baseURL: URL(string: "http://127.0.0.1")!, tenantSlug: "acme",
            clientCertificate: .pem(certificate: identity.certificatePEM, privateKey: identity.keyPEM))
        let client = AxiamClient(config: config, transport: transport)
        try await client.authenticateDevice()
        await assertAuthError("refresh") { try await client.refresh() }
        XCTAssertEqual(transport.count("/auth/refresh"), 0)
    }

    // MARK: - Row 14

    func testRow14ABodyThatStallsIsCutOffOnLoginRefreshAndLogout() async throws {
        for path in ["/auth/login", "/auth/refresh", "/auth/logout"] {
            let server = StallingServer(stall: path)
            let port = try server.start()
            let config = try AxiamConfig(
                baseURL: URL(string: "http://127.0.0.1:\(port)")!, tenantSlug: "acme",
                requestTimeout: 5) // covers the preparing sign-in too
            let client = try AxiamClient(config: config)
            if path != "/auth/login" { try await login(client) }
            let settled = ProbeCounter()
            let operation: @Sendable () async -> Void = {
                do {
                    switch path {
                    case "/auth/login": _ = try await client.login(email: "a@b.c", password: testPassword)
                    case "/auth/refresh": try await client.refresh()
                    default: try await client.logout()
                    }
                } catch {}
                settled.increment()
            }
            let first = Task { await operation() }
            let second = path == "/auth/refresh" ? Task { await operation() } : nil
            let done = await settled.wait(atLeast: path == "/auth/refresh" ? 2 : 1, seconds: 20)
            XCTAssertTrue(done, "\(path): released by the deadline")
            if path == "/auth/logout" {
                let cookies = await client._cookieCount()
                XCTAssertEqual(cookies, 0, "logout still clears")
            }
            first.cancel()
            second?.cancel()
            server.stop()
            await first.value
            await second?.value
            try await client.close()
        }
    }

    // MARK: - Row 15

    func testRow15ACancelledSignInOrLogoutLeavesOneSessionOrNone() async throws {
        // A login cancelled while the server holds it.
        let transport = GateTransport()
        let client = try makeClient(transport)
        try await login(client)
        let gate = transport.hold("/auth/login")
        let pending = Task { _ = try await client.login(email: "b@b.c", password: testPassword) }
        await gate.arrived.wait()
        pending.cancel()
        gate.release.signal()
        _ = try? await pending.value
        let number = await client._cookieValue("axiam_access").map(GateTransport.number)
        XCTAssertNotNil(number)
        await assertHolds(client, number == "a-2" ? 2 : 1)

        // A logout cancelled while the server holds it.
        let logoutGate = transport.hold("/auth/logout")
        let logout = Task { try await client.logout() }
        await logoutGate.arrived.wait()
        await assertSignedOut(client, transport, "while the logout is on the wire")
        logout.cancel()
        logoutGate.release.signal()
        _ = try? await logout.value
        await assertSignedOut(client, transport, "cancelled logout")
    }

    func testRow15ACancelledRefreshCallerDoesNotStopTheSharedRefresh() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport)
        try await login(client)
        let gate = transport.hold("/auth/refresh")
        let joined = ProbeLatch()
        await client._setRefreshTestHook { if $0 == .waiterJoining { joined.signal() } }
        let first = Task { try await client.refresh() }
        await gate.arrived.wait()
        let second = Task { try await client.refresh() }
        await joined.wait()
        first.cancel()
        gate.release.signal()
        try await second.value
        XCTAssertEqual(transport.count("/auth/refresh"), 1)
        let csrf = await client._csrfToken()
        XCTAssertEqual(csrf, "csrf-1r")
    }

    // MARK: - Row 16

    func testRow16AfterARefusedRefreshALaterCallNeitherLoopsNorReusesIt() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport)
        try await login(client)
        transport.answer("/authz/check", .status(401))
        transport.answer("/auth/refresh", .status(401))
        await assertAuthError("first") { _ = try await client.checkAccess("read", resource: "r") }
        await assertAuthError("second") { _ = try await client.checkAccess("read", resource: "r") }
        XCTAssertEqual(transport.count("/auth/refresh"), 1)
        XCTAssertEqual(transport.count("/authz/check"), 2)
        await assertAuthError("explicit") { try await client.refresh() }
        XCTAssertEqual(transport.count("/auth/refresh"), 2, "its own request, not the settled result")
    }

    func testRow16AfterRow1TheNewSessionMakesItsOwnRefresh() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport)
        try await login(client)
        let gate = transport.hold("/auth/refresh")
        let stale = Task { try await client.refresh() }
        await gate.arrived.wait()
        try await login(client, "b")
        try await client.refresh()
        gate.release.signal()
        await assertAuthError("stale") { try await stale.value }
        XCTAssertEqual(transport.count("/auth/refresh"), 2)
        let csrf = await client._csrfToken()
        XCTAssertEqual(csrf, "csrf-2r")
    }

    // MARK: - Row 17

    private func assertNothingHeld(_ client: AxiamClient, _ label: String) async {
        let cookies = await client._cookieCount()
        XCTAssertEqual(cookies, 0, label)
        let csrf = await client._csrfToken()
        XCTAssertNil(csrf, label)
        let active = await client._hasSession()
        XCTAssertFalse(active, label)
    }

    func testRow17ALogoutWithAnExpiredAccessCookieEndsTheSessionAtTheServer() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport)
        try await login(client)
        await client._expireAccessCookie()
        try await client.logout()
        XCTAssertEqual(transport.authPaths, ["login", "refresh", "logout"])
        XCTAssertEqual(transport.header("Cookie", last: "/auth/refresh"), "axiam_refresh=r-1")
        XCTAssertEqual(transport.body(last: "/auth/refresh")?["tenant_id"] as? String, "tenant-uuid-1")
        XCTAssertEqual(transport.header("X-CSRF-Token", last: "/auth/logout"), "csrf-1r")
        XCTAssertTrue(transport.header("Cookie", last: "/auth/logout")?.contains("axiam_access=") == true)
        await assertNothingHeld(client, "expired")
    }

    func testRow17ALogoutAnswered401RefreshesOnceAndLogsOutOnce() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport)
        try await login(client)
        transport.answerOnce("/auth/logout", .status(401))
        try await client.logout()
        XCTAssertEqual(transport.authPaths, ["login", "logout", "refresh", "logout"])
        XCTAssertEqual(transport.header("X-CSRF-Token", last: "/auth/logout"), "csrf-1r")
        await assertNothingHeld(client, "401")

        // Still 401 after the refresh: reported, and nothing loops.
        let second = GateTransport()
        let other = try makeClient(second)
        try await login(other)
        second.answer("/auth/logout", .status(401))
        await assertAuthError("still refused") { try await other.logout() }
        XCTAssertEqual(second.authPaths, ["login", "logout", "refresh", "logout"])
        await assertNothingHeld(other, "still 401")
    }

    /// A refused refresh does not prove that the session is over (contract 1.75).
    func testRow17ARefusedRefreshIsReportedAndNoLogoutIsSent() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport)
        try await login(client)
        await client._expireAccessCookie()
        transport.answer("/auth/refresh", .status(401))
        await assertAuthError("refused") { try await client.logout() }
        XCTAssertEqual(transport.authPaths, ["login", "refresh"])
        await assertNothingHeld(client, "refused")

        // The same after a logout answered 401.
        let second = GateTransport()
        let other = try makeClient(second)
        try await login(other)
        second.answer("/auth/logout", .status(401))
        second.answer("/auth/refresh", .status(401))
        await assertAuthError("both refused") { try await other.logout() }
        XCTAssertEqual(second.authPaths, ["login", "logout", "refresh"])
        await assertNothingHeld(other, "both refused")
    }

    func testRow17OnlyA204IsASuccess() async throws {
        for status in [200, 202, 302] {
            let transport = GateTransport()
            let client = try makeClient(transport)
            try await login(client)
            transport.answer("/auth/logout", .status(status))
            do {
                try await client.logout()
                XCTFail("\(status) is not a success")
            } catch AxiamError.network {}
            XCTAssertEqual(transport.authPaths, ["login", "logout"], "\(status)")
            await assertNothingHeld(client, "\(status)")
        }
    }

    func testRow17AFailedRefreshIsReportedAndStillClears() async throws {
        for (label, answer) in [("500", GateTransport.Answer.status(500)), ("network", .dropped)] {
            let transport = GateTransport()
            let client = try makeClient(transport)
            try await login(client)
            await client._expireAccessCookie()
            transport.answer("/auth/refresh", answer)
            do {
                try await client.logout()
                XCTFail("\(label): the server session may still be alive")
            } catch {}
            XCTAssertEqual(transport.authPaths, ["login", "refresh"], label)
            await assertNothingHeld(client, label)
        }
    }

    func testRow17ALogoutDuringARefreshUsesItsResult() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport)
        try await login(client)
        await client._expireAccessCookie()
        let gate = transport.hold("/auth/refresh")
        let refresh = Task { try await client.refresh() }
        await gate.arrived.wait()
        let logout = Task { try await client.logout() }
        while await client._cookieCount() != 0 { await Task.yield() }
        gate.release.signal()
        try await logout.value
        await assertAuthError("the refresh caller") { try await refresh.value }
        XCTAssertEqual(transport.authPaths, ["login", "refresh", "logout"])
        XCTAssertEqual(transport.header("X-CSRF-Token", last: "/auth/logout"), "csrf-1r")
        await assertNothingHeld(client, "in flight")
    }

    // MARK: - Row 18

    private enum Change: String, CaseIterable, Sendable {
        case login, logout, close

        func apply(to client: AxiamClient) async {
            switch self {
            case .login: _ = try? await client.login(email: "b@b.c", password: testPassword)
            case .logout: try? await client.logout()
            case .close: try? await client.close()
            }
        }
    }

    func testRow18AWaitingRetryIsAbandonedWhenTheSessionChanges() async throws {
        let calls: [(String, String, @Sendable (AxiamClient) async throws -> Void)] = [
            ("check", "/authz/check", { _ = try await $0.checkAccess("read", resource: "r") }),
            ("management", "/roles", { _ = try await $0.roles.list() }),
        ]
        let failures: [(String, GateTransport.Answer)] = [
            ("429", .status(429)), ("503", .status(503)), ("network", .dropped),
        ]
        for (name, path, call) in calls {
            for (failure, answer) in failures {
                for change in Change.allCases {
                    let label = "\(name) \(failure) \(change)"
                    let transport = GateTransport()
                    let client = try makeClient(transport)
                    try await login(client)
                    transport.answer(path, answer)
                    await client._setRetryTestSeams(
                        jitter: { 0 }, sleep: { [client] _ in await change.apply(to: client) })
                    await assertAuthError(label) { try await call(client) }
                    XCTAssertEqual(transport.count(path), 1, label)
                }
            }
        }
    }

    /// A call on the bare path carries no session, so only `close` ends its retries.
    func testRow18ACloseAbandonsTheRetryOfACallWithItsOwnToken() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport)
        transport.answer("/register/c1", .status(503))
        await client._setRetryTestSeams(
            jitter: { 0 }, sleep: { [client] _ in try await client.close() })
        await assertAuthError("registration") {
            _ = try await client.readClientRegistration(
                registrationClientURI: "http://127.0.0.1/oauth2/register/c1",
                registrationAccessToken: Sensitive("rat"))
        }
        XCTAssertEqual(transport.count("/register/c1"), 1)
    }

    private func pollingClient(_ transport: GateTransport) throws -> (AxiamClient, OidcConfiguration) {
        let config = try AxiamConfig(
            baseURL: URL(string: "http://127.0.0.1")!,
            tenantID: "11111111-1111-4111-8111-111111111111", oidcClientID: "rp",
            oidcClientSecret: Sensitive("s"))
        let configuration = try JSONDecoder().decode(OidcConfiguration.self, from: TestResponse.jsonBody([
            "issuer": "http://127.0.0.1", "authorization_endpoint": "http://127.0.0.1/a",
            "token_endpoint": "http://127.0.0.1/oauth2/token", "userinfo_endpoint": "http://127.0.0.1/u",
            "jwks_uri": "http://127.0.0.1/j", "revocation_endpoint": "http://127.0.0.1/r",
            "device_authorization_endpoint": "http://127.0.0.1/oauth2/device_authorization",
            "introspection_endpoint": "http://127.0.0.1/i", "response_types_supported": ["code"],
            "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["EdDSA"],
            "scopes_supported": ["openid"], "token_endpoint_auth_methods_supported": ["none"],
            "claims_supported": ["sub"], "grant_types_supported": ["authorization_code"],
        ]))
        transport.answer("/oauth2/token", .body(400, #"{"error":"authorization_pending"}"#, []))
        return (AxiamClient(config: config, transport: transport), configuration)
    }

    /// `close` ends a polling loop with an error, before another request. The other session
    /// changes are in `PollSessionTests`.
    func testRow18ACloseEndsAPollingLoop() async throws {
        let device = GateTransport()
        let (client, configuration) = try pollingClient(device)
        device.answer("/oauth2/device_authorization", .body(200,
            #"{"device_code":"d","user_code":"u","verification_uri":"https://v","expires_in":600,"interval":1}"#, []))
        let waits = ProbeCounter()
        await client._setRetryTestSeams(jitter: { 0 }, sleep: { [client] _ in
            waits.increment()
            if waits.value == 2 { try await client.close() }
            // Ends the test, not the loop under test, should it keep waiting.
            if waits.value > 5 { throw CancellationError() }
        })
        await assertAuthError("device grant") {
            _ = try await client.deviceLogin(configuration: configuration, onAuthorization: { _ in })
        }
        XCTAssertEqual(device.count("/oauth2/token"), 1)
        XCTAssertEqual(waits.value, 2)

        let ciba = GateTransport()
        let (other, document) = try pollingClient(ciba)
        let clock = ClosingClock(client: other)
        await assertAuthError("CIBA") {
            _ = try await other.cibaAwait(
                CibaInitiateResponse(
                    authReqID: Sensitive("a"), expiresIn: 600, interval: 1, receivedAt: clock.now()),
                configuration: document, clock: clock)
        }
        XCTAssertEqual(ciba.count("/oauth2/token"), 1)
    }

    // MARK: - The acting tenant

    func testTheActingTenantDoesNotOutliveItsSession() async throws {
        for between in ["login", "logout"] {
            let transport = GateTransport()
            let client = try makeClient(transport)
            try await login(client)
            transport.answer("/authz/check", .body(200, #"{"allowed":true}"#, []))
            // The default test user is not organization-level: act through a device-like seam.
            let other = UUID()
            await client._setActingTenant(other)
            if between == "logout" { try await client.logout() }
            try await login(client, "b")
            _ = try await client.checkAccess("read", resource: "r")
            XCTAssertNil(transport.header("X-Axiam-Tenant", last: "/authz/check"), between)
        }
    }
}

// MARK: - Doubles

/// Closes its client on the second wait.
private final class ClosingClock: CibaClock, @unchecked Sendable {
    private let client: AxiamClient
    private let waits = ProbeCounter()

    init(client: AxiamClient) { self.client = client }

    func now() -> Date { Date() }

    func sleep(seconds: Int) async throws {
        waits.increment()
        if waits.value == 2 { try await client.close() }
        if waits.value > 5 { throw CancellationError() }
    }
}

/// Logins answer with numbered cookies and CSRF tokens; any call can be held or re-answered.
final class GateTransport: HTTPTransport, @unchecked Sendable {
    static let tenantClaim = "22222222-2222-4222-8222-222222222222"
    static let orgClaim = "33333333-3333-4333-8333-333333333333"

    enum Answer: Sendable {
        case reply(Int, [(String, String)])
        case body(Int, String, [(String, String)])
        /// `200` with this body and the next numbered session's cookies.
        case signIn(String)
        case status(Int)
        case dropped
    }

    struct Gate: Sendable {
        let arrived = ProbeLatch()
        let release = ProbeLatch()
    }

    private struct Sent { let method: String; let path: String; let headers: [(String, String)]; let body: Data? }

    private let lock = NSLock()
    private var sent: [Sent] = []
    private var holds: [(suffix: String, method: String?, gate: Gate)] = []
    private var answers: [String: Answer] = [:]
    private var onceAnswers: [String: [Answer]] = [:]
    private var sessions = 0

    /// `a-2` from an access cookie value.
    static func number(_ cookie: String) -> String {
        String(cookie.split(separator: ".").last ?? "")
    }

    private static func access(_ suffix: String) -> String {
        let claims = #"{"tenant_id":"\#(tenantClaim)","org_id":"\#(orgClaim)"}"#
        let encoded = Data(claims.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "h.\(encoded).\(suffix)"
    }

    /// Hold the next request whose path ends with `suffix`, once.
    func hold(_ suffix: String, method: String? = nil) -> Gate {
        let gate = Gate()
        lock.locked { holds.append((suffix, method, gate)) }
        return gate
    }

    func answer(_ suffix: String, _ answer: Answer) {
        lock.locked { answers[suffix] = answer }
    }

    /// Answer the next request whose path ends with `suffix` this way, once.
    func answerOnce(_ suffix: String, _ answer: Answer) {
        lock.locked { onceAnswers[suffix, default: []].append(answer) }
    }

    /// The last component of every auth request, in order.
    var authPaths: [String] {
        lock.locked {
            sent.filter { $0.path.contains("/auth/") }.map { String($0.path.split(separator: "/").last ?? "") }
        }
    }

    var total: Int { lock.locked { sent.count } }

    func count(_ suffix: String, method: String? = nil) -> Int {
        lock.locked {
            sent.filter { $0.path.hasSuffix(suffix) && (method == nil || $0.method == method) }.count
        }
    }

    func header(_ name: String, last suffix: String) -> String? {
        lock.locked {
            sent.last { $0.path.hasSuffix(suffix) }?.headers
                .first { $0.0.lowercased() == name.lowercased() }?.1
        }
    }

    func body(last suffix: String) -> [String: Any]? {
        guard let body = lock.locked({ sent.last { $0.path.hasSuffix(suffix) }?.body }) else { return nil }
        return (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
    }

    private func sessionHeaders(_ n: String) -> [(String, String)] {
        return [
            ("Set-Cookie", "axiam_access=\(Self.access("a-\(n)")); Path=/"),
            ("Set-Cookie", "axiam_refresh=r-\(n); Path=/api/v1/auth/refresh"),
            ("X-CSRF-Token", "csrf-\(n)"),
        ]
    }

    func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval) async throws -> HTTPResponseData {
        let path = spec.url.path
        let cookie = spec.headers.first { $0.0 == "Cookie" }?.1 ?? ""
        let (gate, answer) = lock.locked { () -> (Gate?, Answer?) in
            sent.append(Sent(method: spec.method.rawValue, path: path, headers: spec.headers, body: spec.body))
            var gate: Gate?
            if let index = holds.firstIndex(where: {
                path.hasSuffix($0.suffix) && ($0.method == nil || $0.method == spec.method.rawValue)
            }) {
                gate = holds.remove(at: index).gate
            }
            // The answer is chosen when the request arrives, so a later one does not inherit a
            // change made for the held one.
            var answer = answers.first { path.hasSuffix($0.key) }?.value
            if let key = onceAnswers.keys.first(where: { path.hasSuffix($0) }),
               onceAnswers[key]?.isEmpty == false {
                answer = onceAnswers[key]?.removeFirst()
            }
            return (gate, answer)
        }
        // A login's number is taken on arrival, a refresh's from the cookie it spends.
        var fallback: (Int, [(String, String)], String)
        if path.hasSuffix("/auth/login") {
            let n = lock.locked { () -> Int in sessions += 1; return sessions }
            let body = String(data: TestResponse.jsonBody(TestKit.loginSuccessBody()), encoding: .utf8)!
            fallback = (200, sessionHeaders("\(n)"), body)
        } else if path.hasSuffix("/auth/refresh") {
            let spent = cookie.components(separatedBy: "; ")
                .first { $0.hasPrefix("axiam_refresh=r-") }
                .map { String($0.dropFirst("axiam_refresh=r-".count)) } ?? "?"
            var headers = sessionHeaders(spent)
            headers[2] = ("X-CSRF-Token", "csrf-\(spent)r")
            fallback = (200, headers, #"{"expires_in":900}"#)
        } else if path.hasSuffix("/auth/logout") {
            fallback = (204, [], "")
        } else {
            fallback = (200, [], #"{"allowed":true,"results":[]}"#)
        }
        if let gate {
            gate.arrived.signal()
            await gate.release.wait()
        }
        switch answer {
        case nil:
            return HTTPResponseData(status: fallback.0, headers: fallback.1, body: Data(fallback.2.utf8))
        case .reply(let status, let headers):
            return HTTPResponseData(status: status, headers: headers, body: Data("{}".utf8))
        case .body(let status, let body, let headers):
            return HTTPResponseData(status: status, headers: headers, body: Data(body.utf8))
        case .signIn(let body):
            let n = lock.locked { () -> Int in sessions += 1; return sessions }
            return HTTPResponseData(status: 200, headers: sessionHeaders("\(n)"), body: Data(body.utf8))
        case .status(let status):
            return HTTPResponseData(status: status, headers: [], body: Data("{}".utf8))
        case .dropped:
            throw AxiamError.network(NetworkError("connection reset by peer"))
        }
    }

    func shutdown() async throws {}
}

/// Answers every request; on `stall` it sends the response head and part of the body, then nothing.
final class StallingServer: @unchecked Sendable {
    private let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
    private var channel: Channel?
    private let stall: String

    init(stall: String) { self.stall = stall }

    func start() throws -> Int {
        let stall = self.stall
        let bootstrap = ServerBootstrap(group: group)
            .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelInitializer { channel in
                channel.pipeline.configureHTTPServerPipeline().flatMap {
                    channel.pipeline.addHandler(StallingHandler(stall: stall))
                }
            }
        let bound = try bootstrap.bind(host: "127.0.0.1", port: 0).wait()
        channel = bound
        return bound.localAddress?.port ?? 0
    }

    func stop() {
        try? channel?.close().wait()
        try? group.syncShutdownGracefully()
    }
}

private final class StallingHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = HTTPServerRequestPart
    typealias OutboundOut = HTTPServerResponsePart

    private let stall: String
    private var uri = ""

    init(stall: String) { self.stall = stall }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        switch unwrapInboundIn(data) {
        case .head(let head): uri = head.uri
        case .body: break
        case .end:
            let stalled = uri.hasSuffix(stall)
            let body = TestResponse.jsonBody(TestKit.loginSuccessBody())
            var headers = HTTPHeaders()
            headers.add(name: "Content-Length", value: String(body.count))
            headers.add(name: "Connection", value: "close")
            headers.add(name: "Set-Cookie", value: "axiam_access=a; Path=/")
            headers.add(name: "Set-Cookie", value: "axiam_refresh=r; Path=/api/v1/auth/refresh")
            context.write(wrapOutboundOut(.head(HTTPResponseHead(
                version: .http1_1, status: .ok, headers: headers))), promise: nil)
            var buffer = context.channel.allocator.buffer(capacity: body.count)
            buffer.writeBytes(stalled ? body.prefix(5) : body[...])
            context.write(wrapOutboundOut(.body(.byteBuffer(buffer))), promise: nil)
            if stalled {
                context.flush()
                return
            }
            let channel = context.channel
            context.writeAndFlush(wrapOutboundOut(.end(nil))).whenComplete { _ in
                channel.close(promise: nil)
            }
        }
    }
}
