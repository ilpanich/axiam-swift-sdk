import XCTest
import Foundation
@testable import AxiamSDK

/// Findings of the second security review: the revocation feed's flight, the logout token,
/// time and number limits, redaction, cookie lifetimes and the manifest.
final class ReviewFindingsTests: XCTestCase {
    let signer = TestSigner()

    private static let base = URL(string: "https://iam.example.com")!

    // MARK: - RevocationFeed

    func testConcurrentFirstChecksShareOneFeedFetch() async {
        let transport = GateTransport()
        let entry = RevocationFeed.entry(for: "s-1")
        transport.answer("/revocations", .body(200, #"{"alg":"SHA-256","revoked":["\#(entry)"]}"#, []))
        let gate = transport.hold("/revocations")
        let feed = RevocationFeed(transport: transport, baseURL: Self.base)
        let first = Task { await feed.isRevoked("s-1") }
        await gate.arrived.wait()
        let second = Task { await feed.isRevoked("s-1") }
        // Give the second caller the chance to reach the feed before the answer.
        for _ in 0..<50 { await Task.yield() }
        try? await Task.sleep(nanoseconds: 100_000_000)
        gate.release.signal()
        let answers = [await first.value, await second.value]
        XCTAssertEqual(transport.count("/revocations"), 1)
        XCTAssertEqual(answers, [true, true])
    }

    func testAClockSteppedBackDoesNotStopTheFeedFromRefetching() async {
        let transport = GateTransport()
        transport.answer("/revocations", .body(200, #"{"alg":"SHA-256","revoked":[]}"#, []))
        let feed = RevocationFeed(transport: transport, baseURL: Self.base)
        let clock = ProbeBox(Date(timeIntervalSince1970: 1_000_000))
        await feed.setClock { clock.value }
        _ = await feed.isRevoked("s")
        clock.value = Date(timeIntervalSince1970: 1_000)
        _ = await feed.isRevoked("s")
        // §10.4 rule 2 (contract 1.77): that poll runs in the background.
        for _ in 0..<500 where transport.count("/revocations") < 2 {
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(transport.count("/revocations"), 2)
    }

    // MARK: - Logout tokens (§12.7.3)

    private func logoutError(_ changes: [String: Any]) async throws -> String? {
        var claims: [String: Any] = [
            "iss": "https://iam.example.com", "aud": "rp", "jti": "j", "sid": "s",
            "iat": Date().timeIntervalSince1970, "exp": Date().addingTimeInterval(120).timeIntervalSince1970,
            "events": [AxiamClient.backchannelLogoutEvent: [String: String]()],
        ]
        for (key, value) in changes { claims[key] = value }
        let transport = GateTransport()
        let jwks = String(data: TestResponse.jsonBody(signer.jwksJSON()), encoding: .utf8)!
        transport.answer("/oauth2/jwks", .body(200, jwks, []))
        let config = try AxiamConfig(baseURL: Self.base, tenantSlug: "acme", oidcClientID: "rp")
        let client = AxiamClient(config: config, transport: transport)
        let configuration = try JSONDecoder().decode(OidcConfiguration.self, from: TestResponse.jsonBody([
            "issuer": "https://iam.example.com", "authorization_endpoint": "https://iam.example.com/a",
            "token_endpoint": "https://iam.example.com/t", "userinfo_endpoint": "https://iam.example.com/u",
            "jwks_uri": "https://iam.example.com/oauth2/jwks", "revocation_endpoint": "https://iam.example.com/r",
            "introspection_endpoint": "https://iam.example.com/i", "response_types_supported": ["code"],
            "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["EdDSA"],
            "scopes_supported": ["openid"], "token_endpoint_auth_methods_supported": ["none"],
            "claims_supported": ["sub"], "grant_types_supported": ["authorization_code"],
        ]))
        do {
            _ = try await client.verifyLogoutToken(
                signer.makeLogoutToken(claims: claims), configuration: configuration)
            return nil
        } catch {
            return String(describing: error)
        }
    }

    func testALogoutTokenWithANullNonceIsRefused() async throws {
        let good = try await logoutError([:])
        XCTAssertNil(good)
        let refused = try await logoutError(["nonce": NSNull()])
        XCTAssertNotNil(refused)
    }

    func testAnOldLogoutTokenIsRefusedWhateverItsExp() async throws {
        let now = Date().timeIntervalSince1970
        let refused = try await logoutError(["iat": now - 3600, "exp": now + 3600])
        XCTAssertNotNil(refused)
        let recent = try await logoutError(["iat": now - 200, "exp": now + 3600])
        XCTAssertNil(recent)
    }

    // MARK: - Clocks and numbers

    func testTheMemoUsesAMonotonicClock() {
        var memo = DecisionMemo(requestedTTL: 5)
        memo.put("k", AccessResult(allowed: true, reason: nil, reasonCode: nil))
        XCTAssertNotNil(memo.get("k"))
        // The default clock is not the wall clock, which can be stepped back.
        XCTAssertLessThan(memo.now(), 1_000_000_000)
    }

    func testAHugeOrTinyRequestTimeoutDoesNotTrapOrExpireAtOnce() async throws {
        for timeout in [1e300, 0.9] { // under a second, with room for a loaded machine
            let server = TestHTTPServer { _, _ in .json(200, ["allowed": true]) }
            let port = try server.start()
            let config = try AxiamConfig(
                baseURL: URL(string: "http://127.0.0.1:\(port)")!, tenantSlug: "acme",
                requestTimeout: timeout)
            let client = try AxiamClient(config: config)
            do {
                _ = try await client.checkAccess("read", resource: "r")
            } catch {
                XCTFail("\(timeout): \(error)")
            }
            try await client.close()
            server.stop()
        }
    }

    func testHugeAndNegativeServerIntervalsAreClamped() {
        XCTAssertEqual(SaneInterval.seconds(Int.max, otherwise: 5), 3600)
        XCTAssertEqual(SaneInterval.seconds(-3, otherwise: 5), 5)
        XCTAssertEqual(SaneInterval.seconds(0, otherwise: 5), 5)
        XCTAssertEqual(SaneInterval.seconds(7, otherwise: 5), 7)
    }

    func testAHugeSleepDoesNotTrap() async {
        let sleeper = Task { try await SystemCibaClock().sleep(seconds: .max) }
        sleeper.cancel()
        _ = try? await sleeper.value
    }

    // MARK: - Redaction

    func testEndpointGuardAndDpopValuesDoNotPrintSecrets() throws {
        let password = SecretKit.random()
        let key = SecretKit.random()
        let token = SecretKit.random()
        let endpoint = try amqpsEndpoint(
            "amqps://user:\(password)@broker/v", clientCertificatePEM: "cert", clientKeyPEM: key)
        XCTAssertEqual(endpoint.url, "amqps://user:\(password)@broker/v", "the value is unchanged")
        let context = AxiamRequestContext(
            headers: ["Authorization": "Bearer \(token)"], cookies: ["axiam_access": token], method: "GET")
        let request = DpopVerifier.Request(httpMethod: "GET", httpURI: "https://a/b", accessToken: token)
        for rendering in SecretKit.renderings(endpoint) {
            XCTAssertFalse(SecretKit.leaks(rendering, password))
            XCTAssertFalse(SecretKit.leaks(rendering, key))
        }
        for rendering in SecretKit.renderings(context) + SecretKit.renderings(request) {
            XCTAssertFalse(SecretKit.leaks(rendering, token))
        }
        XCTAssertThrowsError(try amqpsEndpoint("amqps://user:\(password)@broker:bad")) { error in
            for rendering in SecretKit.renderings(error) {
                XCTAssertFalse(SecretKit.leaks(rendering, password))
            }
        }
    }

    // MARK: - Cookie lifetimes

    func testTheCookieJarHonoursMaxAgeAndExpires() {
        let url = URL(string: "https://iam.example.com/x")!
        for attribute in ["Max-Age=0", "Max-Age=-1", "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
                          "Expires=Thu, 01-Jan-1970 00:00:00 GMT"] {
            var jar = CookieJar()
            jar.store(setCookieLines: ["a=1; Path=/"], requestURL: url)
            jar.store(setCookieLines: ["a=2; Path=/; \(attribute)"], requestURL: url)
            XCTAssertNil(jar.cookieHeader(for: url), attribute)
            XCTAssertEqual(jar.count, 0, attribute)
        }
        var jar = CookieJar()
        jar.store(setCookieLines: [
            "a=1; Path=/; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "b=2; Path=/; Expires=Fri, 01 Jan 2100 00:00:00 GMT",
            "c=3; Path=/; Max-Age=nonsense",
        ], requestURL: url)
        XCTAssertEqual(jar.cookieHeader(for: url), "a=1; b=2; c=3")
    }

    // MARK: - Manifest

    func testDuplicateResourcesAndPermissionsAreRefused() {
        let cases: [[ManifestEntity]] = [
            [
                .init(kind: .permission, key: "a", name: "x", action: "read"),
                .init(kind: .permission, key: "b", name: "y", action: "read"),
            ],
            [
                .init(kind: .resource, key: "a", name: "docs", resourceType: "folder"),
                .init(kind: .resource, key: "b", name: "docs", resourceType: "folder"),
            ],
        ]
        for entities in cases {
            XCTAssertThrowsError(try ManifestApi.validate(Manifest(entities: entities)))
        }
        // The same name under two parents names two resources.
        XCTAssertNoThrow(try ManifestApi.validate(Manifest(entities: [
            .init(kind: .resource, key: "p", name: "p", resourceType: "folder"),
            .init(kind: .resource, key: "q", name: "q", resourceType: "folder"),
            .init(kind: .resource, key: "a", name: "docs", resourceType: "folder", dependsOn: "p"),
            .init(kind: .resource, key: "b", name: "docs", resourceType: "folder", dependsOn: "q"),
        ])))
    }

    private static let stamp = #""created_at":"2026-08-26T00:00:00Z","updated_at":"2026-08-26T00:00:00Z","tenant_id":"t""#

    private static func role(_ n: Int) -> String {
        #"{\#(stamp),"id":"role-\#(n)","name":"n\#(n)","description":"","is_global":false}"#
    }

    func testPlanReadsEveryPage() async throws {
        let (client, transport) = try await ManagementFixture.signedIn([
            (200, #"{"items":[\#(Self.role(1))],"total":2}"#),
            (200, #"{"items":[\#(Self.role(2))],"total":2}"#),
            (200, #"{"items":[],"total":2}"#),
        ])
        let plan = try await client.manifest.plan(Manifest(entities: [
            .init(kind: .role, key: "r", name: "n2"),
        ]))
        XCTAssertEqual(plan.changes.map(\.action), [.unchanged])
        XCTAssertGreaterThan(transport.count, 1)
    }

    func testARebindCancelledBetweenItsTwoCallsStillRestores() async throws {
        let transport = CancellingRebindTransport(stamp: Self.stamp)
        let config = try AxiamConfig(
            baseURL: Self.base, tenantID: ManagementFixture.tenantID, orgID: ManagementFixture.orgID)
        let client = AxiamClient(config: config, transport: transport)
        _ = try await client.login(email: "a@b.c", password: testPassword)
        let manifest = Manifest(entities: [
            .init(kind: .role, key: "editor", name: "editor"),
            .init(kind: .group, key: "writers", name: "writers",
                  roleBindings: [RoleBindingSpec(role: "editor", inherit: false)]),
        ])
        let report = try await Task { try await client.manifest.apply(manifest) }.value
        XCTAssertEqual(report.failedBinding?.restored, true)
        XCTAssertEqual(transport.assigns, [true], "the previous binding, inheritable, was assigned again")
    }

    func testARebindCancelledWhileTheUnassignIsInFlightStillRestores() async throws {
        let transport = CancellingRebindTransport(stamp: Self.stamp, duringUnassign: true)
        let config = try AxiamConfig(
            baseURL: Self.base, tenantID: ManagementFixture.tenantID, orgID: ManagementFixture.orgID)
        let client = AxiamClient(config: config, transport: transport)
        _ = try await client.login(email: "a@b.c", password: testPassword)
        let manifest = Manifest(entities: [
            .init(kind: .role, key: "editor", name: "editor"),
            .init(kind: .group, key: "writers", name: "writers",
                  roleBindings: [RoleBindingSpec(role: "editor", inherit: false)]),
        ])
        let apply = Task { try await client.manifest.apply(manifest) }
        await transport.arrived.wait()
        apply.cancel()
        transport.answer.signal()
        let report = try await apply.value
        XCTAssertNotNil(report.failedBinding, "the cancelled step is still reported as failed")
        XCTAssertEqual(transport.assigns, [true], "the previous binding, inheritable, was assigned again")
    }

    // MARK: - Guards

    func testTheApplicationsOwnSessionFailureIsNotTheCallersAuthError() async throws {
        let signer = self.signer
        let jwks = String(data: TestResponse.jsonBody(signer.jwksJSON()), encoding: .utf8)!
        let token = signer.makeJWT(claims: [
            "sub": "u", "tenant_id": "tenant-uuid-1", "exp": Date().addingTimeInterval(120).timeIntervalSince1970,
        ])
        for status in [401, 200] {
            let transport = GateTransport()
            transport.answer("/oauth2/jwks", .body(200, jwks, []))
            transport.answer("/authz/check", status == 401 ? .status(401) : .body(200, #"{"allowed":true}"#, []))
            let config = try AxiamConfig(
                baseURL: Self.base, tenantID: "tenant-uuid-1", acceptAnyTenantAudience: true)
            let client = AxiamClient(config: config, transport: transport)
            let guardHandler = try client.makeGuards().requireAccess("read", resource: "r")
            let context = AxiamRequestContext(headers: ["Authorization": "Bearer \(token)"], method: "GET")
            do {
                _ = try await guardHandler(context)
                XCTAssertEqual(status, 200)
            } catch AxiamError.network {
                XCTAssertEqual(status, 401)
            } catch {
                XCTFail("\(status): \(error)")
            }
        }
    }

    // MARK: - OIDC

    func testOidcBeginAlwaysRequestsOpenid() async throws {
        let config = try AxiamConfig(baseURL: Self.base, tenantSlug: "acme", oidcClientID: "rp")
        let client = AxiamClient(config: config, transport: GateTransport())
        let configuration = try JSONDecoder().decode(OidcConfiguration.self, from: TestResponse.jsonBody([
            "issuer": "https://iam.example.com", "authorization_endpoint": "https://iam.example.com/a",
            "token_endpoint": "https://iam.example.com/t", "userinfo_endpoint": "https://iam.example.com/u",
            "jwks_uri": "https://iam.example.com/oauth2/jwks", "revocation_endpoint": "https://iam.example.com/r",
            "introspection_endpoint": "https://iam.example.com/i", "response_types_supported": ["code"],
            "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["EdDSA"],
            "scopes_supported": ["openid"], "token_endpoint_auth_methods_supported": ["none"],
            "claims_supported": ["sub"], "grant_types_supported": ["authorization_code"],
        ]))
        for (given, sent) in [("profile", "openid profile"), ("openid email", "openid email"), ("", "openid")] {
            let request = try await client.oidcBegin(
                redirectURI: "https://app.test/cb", scope: given, configuration: configuration)
            let scope = URLComponents(string: request.url)?.queryItems?.first { $0.name == "scope" }?.value
            XCTAssertEqual(scope, sent, given)
        }
    }
}

/// A group holds `editor` inheritably; the rebind is cancelled during its first assign, or
/// during its unassign, whose answer is then lost after the server has carried it out.
private final class CancellingRebindTransport: HTTPTransport, @unchecked Sendable {
    private let lock = NSLock()
    private let stamp: String
    private var recorded: [Bool] = []
    private var attempts = 0
    private let duringUnassign: Bool
    /// The unassign is here; it is answered (with a lost connection) once `answer` is signalled.
    let arrived = ProbeLatch()
    let answer = ProbeLatch()

    init(stamp: String, duringUnassign: Bool = false) {
        self.stamp = stamp
        self.duringUnassign = duringUnassign
    }

    /// `inherit` of every assign the server accepted.
    var assigns: [Bool] { lock.locked { recorded } }

    func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval) async throws -> HTTPResponseData {
        let path = spec.url.path
        func ok(_ text: String, _ status: Int = 200) -> HTTPResponseData {
            HTTPResponseData(status: status, headers: [], body: Data(text.utf8))
        }
        if path.hasSuffix("/auth/login") {
            return HTTPResponseData(
                status: 200, headers: [TestKit.sessionCookie],
                body: TestResponse.jsonBody(TestKit.loginSuccessBody()))
        }
        if spec.method == .get {
            let offset = URLComponents(url: spec.url, resolvingAgainstBaseURL: false)?
                .queryItems?.first { $0.name == "offset" }?.value ?? "0"
            let role = #"{\#(stamp),"id":"bbbbbbbb-0000-4000-8000-000000000001","name":"editor","description":"","is_global":false}"#
            if path.hasSuffix("/groups/cccccccc-0000-4000-8000-000000000001/roles") { return ok(#"[{"role":\#(role),"inherit":true}]"#) }
            let item = path.hasSuffix("/roles")
                ? role : #"{\#(stamp),"id":"cccccccc-0000-4000-8000-000000000001","name":"writers","description":"","metadata":{}}"#
            return ok(#"{"items":[\#(offset == "0" ? item : "")],"total":1}"#)
        }
        if spec.method == .delete {
            guard duringUnassign else { return ok("", 204) }
            arrived.signal()
            await answer.wait()
            throw AxiamError.network(NetworkError("connection lost"))
        }
        // As the production transport does once the task is cancelled.
        let attempt = lock.locked { () -> Int in attempts += 1; return attempts }
        if attempt == 1, !duringUnassign { withUnsafeCurrentTask { $0?.cancel() } }
        if Task.isCancelled { throw AxiamError.network(NetworkError("cancelled")) }
        let object = spec.body.flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any]
        lock.locked { recorded.append(object?["inherit"] as? Bool ?? true) }
        return ok("", 204)
    }

    func shutdown() async throws {}
}
