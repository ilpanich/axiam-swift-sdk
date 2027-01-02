import Crypto
import Foundation
import XCTest
@testable import AxiamSDK

/// CONTRACT.md 1.76 (§34.20): the parts of it the generator does not prove.
final class Contract176Tests: XCTestCase {
    // MARK: - Path parameters

    func testAKindThatWouldNameAnotherRouteIsRefusedBeforeTheWire() async throws {
        let (client, transport) = try await ManagementFixture.signedIn()
        for kind in ["", ".", ".."] {
            do {
                _ = try await client.emailTemplates.getTenant(kind: kind)
                XCTFail("\"\(kind)\" was sent")
            } catch AxiamError.network(let error) {
                XCTAssertTrue(error.isValidation, "\"\(kind)\"")
            }
        }
        XCTAssertEqual(transport.count, 0)
    }

    /// §27.1 rule 2: the three identifiers that are text reach the wire, each as one segment.
    func testTextIdentifiersReachTheWireAsOneSegment() async throws {
        let (client, transport) = try await ManagementFixture.signedIn([(204, ""), (204, ""), (204, "")])
        let user = UUID().uuidString.lowercased()
        let token = UUID().uuidString + "+/="
        var paths: [String] = []
        func sent() throws {
            let url = try XCTUnwrap(transport.last).url
            paths.append(try XCTUnwrap(
                URLComponents(url: url, resolvingAgainstBaseURL: false)).percentEncodedPath)
        }

        try await client.users.deleteMFAMethod(userID: user, methodID: "totp")
        try sent()
        _ = try? await client.privacy.withdrawScopeConsent(clientID: "https://client.example.test/app")
        try sent()
        _ = try? await client.privacy.downloadExport(token: token)
        try sent()

        XCTAssertEqual(paths[0], "/api/v1/users/\(user)/mfa-methods/totp")
        XCTAssertEqual(
            paths[1], "/api/v1/account/consents/oidc-scopes/https%3A%2F%2Fclient.example.test%2Fapp")
        XCTAssertEqual(paths[2].split(separator: "/").count, 5)
        XCTAssertEqual(
            paths[2].split(separator: "/").last?.removingPercentEncoding, token)
    }

    /// §27.4 rule 3: a missing organization or tenant id is a network error, with no wire call.
    func testAMissingOrganizationOrTenantIDIsANetworkError() async throws {
        let (client, transport) = try await ManagementFixture.unscoped()
        func expect(_ missing: String, _ call: () async throws -> Void) async {
            do {
                try await call()
                XCTFail("a call without \(missing) was sent")
            } catch AxiamError.network(let error) {
                XCTAssertTrue(error.isValidation, missing)
                XCTAssertTrue("\(error)".contains(missing), missing)
            } catch {
                XCTFail("\(missing): \(error)")
            }
        }
        await expect("orgID") { _ = try await client.caCertificates.list() }
        await expect("tenantID") { _ = try await client.emailTemplates.getTenant(kind: "activation") }
        XCTAssertEqual(transport.count, 0)
    }

    func testATemplateKindStaysOnePathSegment() async throws {
        let (client, transport) = try await ManagementFixture.signedIn([(404, "{}")])
        _ = try? await client.emailTemplates.getTenant(kind: "a/../b?c#d")
        let url = try XCTUnwrap(transport.last).url
        XCTAssertEqual(
            URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath,
            "/api/v1/tenants/\(ManagementFixture.tenantID)/email-templates/a%2F..%2Fb%3Fc%23d")
        XCTAssertNil(url.query)
    }

    func testAPlusInAQueryValueIsNotSentAsASpace() async throws {
        let (client, transport) = try await ManagementFixture.signedIn([(404, "{}")])
        _ = try? await client.privacy.getOIDCConsentClient(clientID: "a+b c")
        let url = try XCTUnwrap(transport.last).url
        XCTAssertEqual(
            URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedQuery,
            "client_id=a%2Bb%20c")
    }

    // MARK: - Optional members

    private static let report = #"""
    {"id":"r","user_id":"u","tenant_id":"t","change_id":"c","changed_at":"2026-01-01T00:00:00Z",
     "reported_at":"2026-01-01T00:00:00Z","status":"open","lock_incomplete":false,
     "old_email":"old@example.test","new_email":"new@example.test",
     "current_email":"now@example.test","previous_address_restored":true
    """#

    func testAnAbsentAddressHistoryReadsAsEmptyAndNoAddressIsPrinted() throws {
        let without = try ManagementCodec.decode(AccountLockReport.self, from: Data((Self.report + "}").utf8))
        XCTAssertEqual(without.addressHistory.count, 0)

        let history = #","address_history":[{"changed_at":"2026-01-01T00:00:00Z","old_email":"first@example.test","new_email":"second@example.test"}]}"#
        let with = try ManagementCodec.decode(AccountLockReport.self, from: Data((Self.report + history).utf8))
        var dumped = ""
        dump(with, to: &dumped)
        dump(with.addressHistory, to: &dumped)
        let printed = "\(with) \(String(reflecting: with)) \(with.addressHistory) \(dumped)"
        XCTAssertFalse(printed.contains("@"), "an address was printed")
    }

    func testTheDirectoryGracePeriodIsSentOnlyWhenStated() throws {
        let zero = try ManagementCodec.encode(UpdateDirectoryConfig(linkDeletionGraceDays: 0))
        XCTAssertEqual(String(decoding: zero, as: UTF8.self), #"{"link_deletion_grace_days":0}"#)
        let unset = try ManagementCodec.encode(UpdateDirectoryConfig())
        XCTAssertFalse(String(decoding: unset, as: UTF8.self).contains("link_deletion_grace_days"))
    }

    func testAReadModifyWriteKeepsTheDirectoryGracePeriod() throws {
        let read = #"""
        {"id":"i","tenant_id":"t","kind":"ldap","enabled":true,"url":"ldaps://d.example.test","start_tls":false,
         "trust_anchors_pem":[],"bind_dn":"cn=a","base_dn":"dc=b","user_filter":"(uid={username})",
         "user_attribute_map":{"username":"uid","email":"mail","display_name":"cn","external_id":"entryUUID"},
         "group_member_attribute":"member","group_mappings":[],"group_nesting_depth":5,
         "sync_interval_secs":3600,"jit_provisioning":true,"link_deletion_grace_days":0,
         "created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","bind_secret_set":true}
        """#
        let config = try ManagementCodec.decode(DirectoryConfig.self, from: Data(read.utf8))
        XCTAssertEqual(SetDirectoryConfig(copying: config).linkDeletionGraceDays, 0)
    }

    func testADiscoveryDocumentWithoutTheFourSigningAlgorithmListsDecodes() throws {
        let document: [String: Any] = [
            "issuer": "https://iam.example.com", "authorization_endpoint": "https://iam.example.com/a",
            "token_endpoint": "https://iam.example.com/t", "userinfo_endpoint": "https://iam.example.com/u",
            "jwks_uri": "https://iam.example.com/oauth2/jwks", "revocation_endpoint": "https://iam.example.com/r",
            "introspection_endpoint": "https://iam.example.com/i", "response_types_supported": ["code"],
            "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["EdDSA"],
            "scopes_supported": ["openid"], "token_endpoint_auth_methods_supported": ["private_key_jwt"],
            "claims_supported": ["sub"], "grant_types_supported": ["authorization_code"],
        ]
        let decoded = try JSONDecoder().decode(OidcConfiguration.self, from: TestResponse.jsonBody(document))
        XCTAssertNil(decoded.tokenEndpointAuthSigningAlgValuesSupported)
        XCTAssertNil(decoded.revocationEndpointAuthSigningAlgValuesSupported)
        XCTAssertNil(decoded.introspectionEndpointAuthSigningAlgValuesSupported)
        XCTAssertNil(decoded.backchannelAuthenticationRequestSigningAlgValuesSupported)
    }

    // MARK: - Two keys (§12.4 rule 2)

    /// The shared verifier: the §10 guard, the ID token and the logout token all use it.
    func testEitherOfTwoListedKeysVerifiesAndAnUnlistedKeyIsRefused() async throws {
        let first = TestSigner(kid: "first"), second = TestSigner(kid: "second")
        let keys = [first, second].flatMap { $0.jwksJSON()["keys"] as! [[String: Any]] }
        let transport = RoutedTransport()
        transport.route("GET", "/oauth2/jwks", [.json(200, object: ["keys": keys])])
        let verifier = JwksVerifier(
            transport: transport, baseURL: URL(string: "https://axiam.test")!, tenantHeaderValue: "t")
        func verifies(_ signer: TestSigner) async -> Bool {
            (try? await verifier.verifySignatureOnlyUnchecked(token: signer.makeJWT(claims: ["sub": "u"]))) != nil
        }

        let bySecond = await verifies(second), byFirst = await verifies(first)
        XCTAssertTrue(bySecond)
        XCTAssertTrue(byFirst)
        XCTAssertEqual(transport.requests.count, 1)
        let unlisted = await verifies(TestSigner(kid: "third"))
        let again = await verifies(TestSigner(kid: "fourth"))
        XCTAssertFalse(unlisted)
        XCTAssertFalse(again)
        XCTAssertLessThanOrEqual(transport.requests.count, 2)
    }

    // MARK: - A rotated secret ends the account's tokens (§27.18 (b))

    func testRotatingTheOwnSecretDropsTheDeviceTokenAndAnothersDoesNot() async throws {
        guard let identity = OpenSSLPKI.generateSelfSigned() else {
            throw XCTSkip("openssl is required to generate the §6.1 test client identity")
        }
        let own = "44444444-4444-4444-8444-444444444444"
        for (rotated, kept) in [(own, false), ("55555555-5555-4555-8555-555555555555", true)] {
            let transport = DroppingTransport(subject: own)
            let client = AxiamClient(
                config: try AxiamConfig(
                    baseURL: URL(string: "https://iam.example.com")!,
                    tenantID: ManagementFixture.tenantID,
                    clientCertificate: .pem(certificate: identity.certificatePEM, privateKey: identity.keyPEM),
                    retryEnabled: false),
                transport: transport)
            _ = try await client.authenticateDevice()

            _ = try await client.serviceAccounts.rotateSecret(saID: rotated)

            let held = await client.managementHasSession()
            XCTAssertEqual(held, kept, rotated)
            let sent = transport.count
            _ = try? await client.serviceAccounts.rotateSecret(saID: rotated)
            XCTAssertEqual(transport.count - sent, kept ? 1 : 0, "the dropped token was sent again")
        }
    }

    /// Answers the device login with a token for `subject`, and every other call with a rotation.
    private final class DroppingTransport: HTTPTransport, @unchecked Sendable {
        private let lock = NSLock()
        private let token: String
        private var sent = 0

        init(subject: String) {
            token = TestSigner().makeJWT(claims: ["sub": subject])
        }

        var count: Int { lock.locked { sent } }

        func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval) async throws -> HTTPResponseData {
            lock.locked { sent += 1 }
            let body = spec.url.path.hasSuffix("/auth/device")
                ? #"{"access_token":"\#(token)","token_type":"Bearer","expires_in":900}"#
                : #"{"client_secret":"\#(SecretKit.random())"}"#
            return HTTPResponseData(
                status: 200, headers: [("Content-Type", "application/json")], body: Data(body.utf8))
        }

        func shutdown() async throws {}
    }

    // MARK: - A cancelled rebind (§27.6.1)

    private static let held = Manifest(entities: [
        .init(kind: .role, key: "editor", name: "editor"),
        .init(kind: .group, key: "writers", name: "writers",
              roleBindings: [RoleBindingSpec(role: "editor", inherit: false)]),
        .init(kind: .serviceAccount, key: "robot", name: "robot",
              roleBindings: [RoleBindingSpec(role: "editor", inherit: false)]),
    ])

    private func rebind(
        _ transport: HoldingTransport, cancelWhenHeld: Bool = true
    ) async throws -> ApplyReport {
        let config = try AxiamConfig(
            baseURL: URL(string: "https://iam.example.com")!, tenantID: ManagementFixture.tenantID,
            orgID: ManagementFixture.orgID, requestTimeout: 7, retryEnabled: false)
        let client = AxiamClient(config: config, transport: transport)
        _ = try await client.login(email: "a@b.c", password: testPassword)
        let manifest = Self.held
        let apply = Task { try await client.manifest.apply(manifest) }
        if cancelWhenHeld {
            await transport.arrived.wait()
            apply.cancel()
            transport.release()
        }
        return try await apply.value
    }

    /// §27.6.1: an aborted request is not undone, so the unassign's answer is waited for.
    func testNothingIsSentUntilAHeldUnassignIsAnswered() async throws {
        let transport = HoldingTransport(kind: "groups", hold: .delete)
        let config = try AxiamConfig(
            baseURL: URL(string: "https://iam.example.com")!, tenantID: ManagementFixture.tenantID,
            orgID: ManagementFixture.orgID, retryEnabled: false)
        let client = AxiamClient(config: config, transport: transport)
        _ = try await client.login(email: "a@b.c", password: testPassword)
        let manifest = Self.held
        let apply = Task { try await client.manifest.apply(manifest) }
        await transport.arrived.wait()
        let sent = transport.requests

        apply.cancel()
        try await Task.sleep(nanoseconds: 300_000_000)

        XCTAssertEqual(transport.requests, sent)
        transport.release()
        let report = try await apply.value
        XCTAssertEqual(report.failedBinding?.restored, true)
        XCTAssertEqual(transport.assigns.map(\.inherit), [true])
    }

    /// The restore's `409` after an unanswered unassign says the binding was there then only.
    func testARestoreRefusedAsAlreadyBoundAfterAnUnknownOutcomeIsNotASuccess() async throws {
        let transport = HoldingTransport(kind: "groups", unassignStatus: 503, assignStatus: 409)
        let report = try await rebind(transport)
        XCTAssertEqual(report.failedBinding?.restored, false)
        XCTAssertNotNil(report.restoreError)
    }

    func testCancellingWhileEitherCallIsHeldRestoresForEverySubjectKind() async throws {
        for kind in ["groups", "service-accounts"] {
            for method in [HTTPRequestMethod.delete, .post] {
                let transport = HoldingTransport(kind: kind, hold: method)
                let report = try await rebind(transport)
                XCTAssertEqual(report.failedBinding?.restored, true, "\(kind) \(method)")
                XCTAssertEqual(transport.assigns.last?.inherit, true, "\(kind) \(method)")
                XCTAssertEqual(transport.assigns.last?.timeout, 7, "the restore is bounded")
            }
        }
    }

    func testADefiniteRefusalOfTheUnassignIsNotRestoredForACancelledCaller() async throws {
        for status in [400, 403, 409, 429] {
            let transport = HoldingTransport(kind: "groups", unassignStatus: status)
            let report = try await rebind(transport)
            XCTAssertNotNil(report.failedBinding, "\(status)")
            XCTAssertEqual(transport.assigns.count, 0, "\(status)")
        }
    }

    func testAnUnknownOutcomeOfTheUnassignIsRestoredForACancelledCaller() async throws {
        for status in [408, 503] {
            let transport = HoldingTransport(kind: "groups", unassignStatus: status)
            let report = try await rebind(transport)
            XCTAssertEqual(report.failedBinding?.restored, true, "\(status)")
            XCTAssertEqual(transport.assigns.count, 1, "\(status)")
        }
    }

    /// Closing ends the pair: what is left of it is refused, and the report is the record of it.
    func testClosingDuringAHeldUnassignSendsNothingMore() async throws {
        let transport = HoldingTransport(kind: "groups", hold: .delete)
        let config = try AxiamConfig(
            baseURL: URL(string: "https://iam.example.com")!, tenantID: ManagementFixture.tenantID,
            orgID: ManagementFixture.orgID, retryEnabled: false)
        let client = AxiamClient(config: config, transport: transport)
        _ = try await client.login(email: "a@b.c", password: testPassword)
        let manifest = Self.held
        let apply = Task { try await client.manifest.apply(manifest) }
        await transport.arrived.wait()
        try? await client.close()
        apply.cancel()
        transport.release()

        let report = try await apply.value

        XCTAssertEqual(report.failedBinding?.restored, false)
        XCTAssertEqual(transport.assigns.count, 0)
    }

    func testARestoreAnsweredAlreadyExistsIsNotAFailure() async throws {
        let transport = HoldingTransport(kind: "groups", hold: .delete, assignStatus: 409)
        let report = try await rebind(transport)
        XCTAssertEqual(report.failedBinding?.restored, true)
        XCTAssertNil(report.restoreError)
    }

    func testAFailedRestoreAfterACancelledUnassignIsReported() async throws {
        let transport = HoldingTransport(kind: "groups", hold: .delete, assignStatus: 403)
        let report = try await rebind(transport)
        XCTAssertEqual(report.failedBinding?.restored, false)
        XCTAssertNotNil(report.restoreError)
    }

    func testACancellationBeforeTheUnassignSendsNothingOfTheRebind() async throws {
        let transport = HoldingTransport(kind: "groups", cancelOnRoleRead: true)
        let report = try await rebind(transport, cancelWhenHeld: false)
        XCTAssertNotNil(report.failure ?? report.bindingFailure)
        XCTAssertEqual(transport.unassigns, 0)
        XCTAssertEqual(transport.assigns.count, 0)
    }
}

/// `writers` (a group) or `robot` (a service account) holds `editor` inheritably and the manifest
/// states it non-inheritably, so the apply rebinds it. One call can be held, as the production
/// transport holds a request: an unassign until ``release()``, any other until it is aborted.
private final class HoldingTransport: HTTPTransport, @unchecked Sendable {
    let arrived = ProbeLatch()

    private let lock = NSLock()
    private let kind: String
    private var hold: HTTPRequestMethod?
    private let unassignStatus: Int?
    private let assignStatus: Int
    private let cancelOnRoleRead: Bool
    private var removed = 0
    private var released = false
    private var seen = 0
    private var recorded: [(inherit: Bool, timeout: TimeInterval)] = []

    /// `unassignStatus` answers the unassign with that status once ``release()`` is called.
    init(
        kind: String, hold: HTTPRequestMethod? = nil, unassignStatus: Int? = nil,
        assignStatus: Int = 204, cancelOnRoleRead: Bool = false
    ) {
        self.kind = kind
        // The status is answered after the caller was cancelled.
        self.hold = unassignStatus == nil ? hold : .delete
        self.unassignStatus = unassignStatus
        self.assignStatus = assignStatus
        self.cancelOnRoleRead = cancelOnRoleRead
    }

    var unassigns: Int { lock.locked { removed } }
    var requests: Int { lock.locked { seen } }
    func release() { lock.locked { released = true } }
    /// Every assign that was answered.
    var assigns: [(inherit: Bool, timeout: TimeInterval)] { lock.locked { recorded } }

    func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval) async throws -> HTTPResponseData {
        lock.locked { seen += 1 }
        let path = spec.url.path
        func answer(_ text: String, _ status: Int = 200) -> HTTPResponseData {
            HTTPResponseData(status: status, headers: [], body: Data(text.utf8))
        }
        if path.hasSuffix("/auth/login") {
            return HTTPResponseData(
                status: 200, headers: [TestKit.sessionCookie],
                body: TestResponse.jsonBody(TestKit.loginSuccessBody()))
        }
        let stamp = #""created_at":"2026-08-26T00:00:00Z","updated_at":"2026-08-26T00:00:00Z","tenant_id":"t""#
        let role = #"{\#(stamp),"id":"bbbbbbbb-0000-4000-8000-000000000001","name":"editor","description":"","is_global":false}"#
        if spec.method == .get {
            if path.hasSuffix("/cccccccc-0000-4000-8000-000000000001/roles") || path.hasSuffix("/ffffffff-0000-4000-8000-000000000001/roles") {
                if cancelOnRoleRead { withUnsafeCurrentTask { $0?.cancel() } }
                // Only the kind under test holds the role inheritably.
                let mine = path.contains("/\(kind)/")
                return answer(#"[{"role":\#(role),"inherit":\#(mine)}]"#)
            }
            let offset = URLComponents(url: spec.url, resolvingAgainstBaseURL: false)?
                .queryItems?.first { $0.name == "offset" }?.value ?? "0"
            let item: String
            if path.hasSuffix("/roles") {
                item = role
            } else if path.hasSuffix("/groups") {
                item = #"{\#(stamp),"id":"cccccccc-0000-4000-8000-000000000001","name":"writers","description":"","metadata":{}}"#
            } else {
                item = #"{\#(stamp),"id":"ffffffff-0000-4000-8000-000000000001","name":"robot","client_id":"sa_1","status":"Active"}"#
            }
            return answer(#"{"items":[\#(offset == "0" ? item : "")],"total":1}"#)
        }
        let held = lock.locked { () -> Bool in
            if hold == spec.method {
                hold = nil
                return true
            }
            return false
        }
        if held {
            arrived.signal()
            while spec.method != .delete || !lock.locked({ released }) {
                try await Task.sleep(nanoseconds: 10_000_000)
            }
        }
        if spec.method == .delete {
            lock.locked { removed += 1 }
            if let unassignStatus {
                return answer("{}", unassignStatus)
            }
            return answer("", 204)
        }
        // As the production transport does once the task is cancelled.
        if Task.isCancelled { throw CancellationError() }
        let object = spec.body.flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any]
        lock.locked { recorded.append((object?["inherit"] as? Bool ?? true, timeout)) }
        return answer("{}", assignStatus)
    }

    func shutdown() async throws {}
}
