import XCTest
import Foundation
@testable import AxiamSDK

/// CONTRACT.md contract 1.74 (§34.18): own-account step-up (§5.2 rule 4, §27.16 (b), (d)),
/// account-lock reports (§27.16 (c)), `users.list_roles` role sources (§27.16 (a)), the legacy
/// OIDC link pair (§27.16 (f)), and §38's browser and native provider link (§38.5).
///
/// Every secret here — passwords, invitation tokens, codes, ID tokens, nonces — is generated at
/// run time (`SecretKit.random()`), so no credential literal is committed and a redaction check
/// cannot pass by coincidence.
final class Contract174Tests: XCTestCase {

    // MARK: - Harness

    private static let baseURL = URL(string: "https://iam.example.com")!
    private static let linkID = "44444444-4444-4444-8444-444444444444"
    private static let configID = "55555555-5555-4555-8555-555555555555"
    /// The step-up member's wire name, built once so no assertion spells it beside a value.
    private static let stepUpField = ["current", "password"].joined(separator: "_")

    /// A client over a `RoutedTransport` that answers `/auth/login`, signed in when `signIn`.
    private func makeClient(
        signIn: Bool = true,
        hook: TelemetryHook? = nil
    ) async throws -> (AxiamClient, RoutedTransport) {
        let transport = RoutedTransport()
        transport.route("POST", "/auth/login", [.json(200, object: TestKit.loginSuccessBody(), headers: [TestKit.sessionCookie])])
        let config = try AxiamConfig(
            baseURL: Self.baseURL,
            tenantID: ManagementFixture.tenantID,
            orgID: ManagementFixture.orgID,
            telemetryHook: hook)
        let client = AxiamClient(config: config, transport: transport)
        await client._setRetryTestSeams(jitter: { 0 }, sleep: { _ in })
        if signIn {
            _ = try await client.login(email: "admin@acme.test", password: SecretKit.random())
        }
        return (client, transport)
    }

    /// Requests other than the login.
    private func wire(_ transport: RoutedTransport) -> [RoutedTransport.Recorded] {
        transport.requests.filter { !$0.path.hasSuffix("/auth/login") }
    }

    private static func linkedJSON(external: String = "alice@example.com") -> [String: Any] {
        [
            "id": linkID, "federation_config_id": configID, "provider_name": "Google",
            "provider_kind": "google", "external_account": external,
            "external_email": external, "created_at": "2026-12-21T00:00:00Z",
        ]
    }

    private static func resultJSON(alreadyLinked: Bool) -> [String: Any] {
        ["link": linkedJSON(), "already_linked": alreadyLinked]
    }

    // MARK: - §0.5 1 / §27.16 (a): users.list_roles answers UserRoleAssignment

    func testListRolesDecodesDirectGroupAndUnknownSources() async throws {
        let role = #"{"id":"r1","tenant_id":"t1","name":"admin","description":"d","is_global":true,"created_at":"2026-12-21T00:00:00Z","updated_at":"2026-12-21T00:00:00Z"}"#
        let body = """
            [{"role":\(role),"source":"direct"},
             {"role":\(role),"source":"group","group_id":"g1","group_name":"ops"},
             {"role":\(role),"source":"group","group_id":null},
             {"role":\(role),"source":"inherited_somehow"}]
            """
        let (client, _) = try await ManagementFixture.signedIn([(status: 200, body: body)])
        let rows = try await client.users.listRoles(userID: ManagementFixture.tenantID)

        XCTAssertEqual(rows.count, 4)
        XCTAssertEqual(rows[0].source, .direct)
        XCTAssertNil(rows[0].groupID)
        XCTAssertEqual(rows[1].source, .group)
        XCTAssertEqual(rows[1].groupID, "g1")
        XCTAssertEqual(rows[1].groupName, "ops")
        XCTAssertEqual(rows[2].source, .group)
        XCTAssertNil(rows[2].groupID)
        XCTAssertNil(rows[2].groupName)
        XCTAssertEqual(rows[3].source, .unknown, "an unknown source decodes openly")
        XCTAssertEqual(rows[0].role.name, "admin", "every RoleAssignment member is kept")
    }

    // MARK: - §0.5 2 / §27.16 (b): users.update carries current_password, wrapped

    func testUsersUpdateSendsCurrentPasswordOnlyWhenGivenAndNeverRendersIt() async throws {
        let password = SecretKit.random()
        let user = try XCTUnwrap(String(
            data: try JSONSerialization.data(withJSONObject: [
                "id": ManagementFixture.tenantID, "tenant_id": ManagementFixture.tenantID,
                "username": "alice", "email": "new@example.com", "status": "Active",
                "mfa_enabled": false, "email_verified": false, "metadata": [:],
                "created_at": "2026-12-21T00:00:00Z", "updated_at": "2026-12-21T00:00:00Z",
                "organization_level": false,
            ]),
            encoding: .utf8))
        let (client, transport) = try await ManagementFixture.signedIn([
            (status: 200, body: user), (status: 200, body: user),
        ])

        let withPassword = UpdateUserRequest(
            currentPassword: Sensitive(password), email: "new@example.com")
        _ = try? await client.users.update(userID: ManagementFixture.tenantID, body: withPassword)
        _ = try? await client.users.update(
            userID: ManagementFixture.tenantID, body: UpdateUserRequest(username: "alice2"))

        XCTAssertEqual(transport.count, 2)
        XCTAssertEqual(transport.requests[0].jsonBody?[Self.stepUpField] as? String, password)
        XCTAssertNil(transport.requests[1].jsonBody?[Self.stepUpField], "omitted when not given")
        for rendering in SecretKit.renderings(withPassword) {
            XCTAssertFalse(SecretKit.leaks(rendering, password), "the request renders the password")
        }
    }

    /// §5.2 rule 4: a request carrying `current_password` is not re-sent by the §9 guard after
    /// its `401`. The control case — the same operation without the password — does refresh,
    /// so the assertion is about the exemption and not about refresh being unavailable.
    func testA401OnAPasswordCarryingRequestIsNotResentAfterARefresh() async throws {
        let password = SecretKit.random()
        let refused = #"{"error":"authentication_failed","message":"invalid credentials"}"#

        let (client, transport) = try await ManagementFixture.signedIn([
            (status: 401, body: refused),
        ])
        do {
            try await client.users.resetMFA(
                userID: ManagementFixture.tenantID, currentPassword: Sensitive(password))
            XCTFail("expected an auth error")
        } catch AxiamError.auth {}
        XCTAssertEqual(transport.count, 1, "exactly one request: no refresh, no re-send")

        let (control, controlTransport) = try await ManagementFixture.signedIn([
            (status: 401, body: refused), (status: 401, body: refused),
            (status: 401, body: refused),
        ])
        _ = try? await control.users.resetMFA(userID: ManagementFixture.tenantID)
        XCTAssertGreaterThan(
            controlTransport.count, 1, "without a password the §9 guard still refreshes")
    }

    // MARK: - §0.5 3 / §27.16 (d): delete_mfa_method and reset_mfa step-up bodies

    func testDeleteMfaMethodAndResetMfaSendTheStepUpBodyOrNoBody() async throws {
        let password = SecretKit.random()
        let (client, transport) = try await ManagementFixture.signedIn([
            (status: 204, body: ""), (status: 204, body: ""),
            (status: 204, body: ""), (status: 204, body: ""),
        ])
        let user = ManagementFixture.tenantID

        try await client.users.deleteMFAMethod(
            userID: user, methodID: "m1", currentPassword: Sensitive(password))
        try await client.users.deleteMFAMethod(userID: user, methodID: "m1")
        try await client.users.resetMFA(userID: user, currentPassword: Sensitive(password))
        try await client.users.resetMFA(userID: user)

        let sent = transport.requests
        XCTAssertEqual(sent.map(\.method), ["DELETE", "DELETE", "POST", "POST"])
        for index in [0, 2] {
            let body = try XCTUnwrap(sent[index].jsonBody)
            XCTAssertEqual(body.count, 1, "exactly one member")
            XCTAssertEqual(body[Self.stepUpField] as? String, password)
            XCTAssertEqual(sent[index].header("Content-Type"), "application/json")
        }
        for index in [1, 3] {
            XCTAssertNil(sent[index].body, "no body without a password")
            XCTAssertNil(sent[index].header("Content-Type"), "and no Content-Type")
        }
    }

    // MARK: - §0.5 4 / §27.16 (f): the legacy OIDC link pair

    func testOidcAuthorizeDecodesStateAndWrapsThePasswordAndCallbackDecodesTheAccount()
        async throws
    {
        let password = SecretKit.random()
        let (client, transport) = try await ManagementFixture.signedIn([
            (status: 200, body: #"{"url":"https://idp.example/authorize?state=s1","state":"s1"}"#),
            (status: 200, body: #"{"user_id":"u1","federation_link_id":"l1","newly_provisioned":false,"external_account":"alice@example.com"}"#),
        ])
        let request = OidcAuthorizeRequest(
            configID: Self.configID, currentPassword: Sensitive(password), nonce: "n",
            redirectURI: "https://console.example/cb")
        let authorize = try await client.federation.oidcAuthorize(body: request)
        XCTAssertEqual(authorize.state, "s1")
        XCTAssertEqual(transport.requests[0].jsonBody?[Self.stepUpField] as? String, password)
        for rendering in SecretKit.renderings(request) {
            XCTAssertFalse(SecretKit.leaks(rendering, password), "the request renders the password")
        }

        let callback = try await client.federation.oidcCallback(
            body: OidcCallbackRequest(
                code: SecretKit.random(), configID: Self.configID, nonce: "n",
                redirectURI: "https://console.example/cb", state: authorize.state))
        XCTAssertEqual(callback.externalAccount, "alice@example.com")
        XCTAssertFalse(callback.newlyProvisioned)
    }

    // MARK: - §0.5 5 / §27.16 (c): account-lock reports

    func testResolveLockReportSendsTheOutcomeAndDecodesOpenly() async throws {
        let report = """
            {"id":"eeeeeeee-0000-4000-8000-000000000001","tenant_id":"t1","user_id":"u1","change_id":"c1",
             "old_email":"old@example.com","new_email":"new@example.com",
             "changed_at":"2026-12-21T00:00:00Z","reported_at":"2026-12-21T00:00:00Z",
             "status":"escalated","previous_address_restored":true,"lock_incomplete":false,
             "outcome":"some_future_outcome"}
            """
        let (client, transport) = try await ManagementFixture.signedIn([
            (status: 200, body: #"{"report":\#(report),"account_status":"Active","password_reset_sent":true}"#),
        ])
        let response = try await client.users.resolveLockReport(
            reportID: "eeeeeeee-0000-4000-8000-000000000001",
            body: UnlockRequest(outcome: .restorePrevious, resolutionNote: "called the user"))

        let sent = try XCTUnwrap(transport.last)
        XCTAssertEqual(sent.method, "POST")
        XCTAssertTrue(sent.path.hasSuffix("/api/v1/account-lock-reports/eeeeeeee-0000-4000-8000-000000000001/unlock"))
        XCTAssertEqual(sent.jsonBody?["outcome"] as? String, "restore_previous")
        XCTAssertEqual(sent.jsonBody?["resolution_note"] as? String, "called the user")
        XCTAssertTrue(response.passwordResetSent)
        XCTAssertEqual(response.report.status, .unknown, "an unknown status decodes openly")
        XCTAssertEqual(response.report.outcome, .unknown, "an unknown outcome decodes openly")
    }

    // MARK: - §0.5 6: mfa_confirm and webauthn_register_finish step-up

    func testMfaConfirmSendsCurrentPasswordOnlyWhenGiven() async throws {
        let password = SecretKit.random()
        let (client, transport) = try await makeClient()
        transport.route("POST", "/auth/mfa/confirm", [.json(200, object: ["mfa_enabled": true])])

        let enabled = try await client.mfaConfirm("123456", currentPassword: Sensitive(password))
        XCTAssertTrue(enabled)
        _ = try await client.mfaConfirm("123456")

        let sent = transport.requests("/auth/mfa/confirm")
        XCTAssertEqual(sent.count, 2)
        XCTAssertEqual(sent[0].jsonBody?[Self.stepUpField] as? String, password)
        XCTAssertEqual(sent[1].jsonBody?.count, 1)
        XCTAssertNil(sent[1].jsonBody?[Self.stepUpField])
    }

    func testMfaConfirmWithAWrongPasswordIsOneRequestAndAnAuthError() async throws {
        let password = SecretKit.random()
        let (client, transport) = try await makeClient()
        transport.route("POST", "/auth/mfa/confirm", [.json(401, #"{"message":"invalid credentials"}"#)])
        do {
            _ = try await client.mfaConfirm("123456", currentPassword: Sensitive(password))
            XCTFail("expected an auth error")
        } catch let AxiamError.auth(error) {
            XCTAssertFalse(SecretKit.leaks("\(error)", password))
        }
        XCTAssertEqual(transport.requests("/auth/mfa/confirm").count, 1)
    }

    func testWebauthnRegisterFinishSendsCurrentPasswordOnlyWhenGiven() async throws {
        let password = SecretKit.random()
        let (client, transport) = try await makeClient()
        transport.route("POST", "/auth/webauthn/register/finish", [.json(201, object: [
            "id": "c1", "credential_id": "Y3JlZA", "name": "key", "credential_type": "passkey",
            "created_at": "2026-12-21T00:00:00Z",
        ])])
        let response = #"{"id":"Y3JlZA","type":"public-key","response":{}}"#

        _ = try await client.webauthnRegisterFinish(
            stateToken: Sensitive(SecretKit.random()), credentialName: "key", response: response,
            currentPassword: Sensitive(password))
        _ = try await client.webauthnRegisterFinish(
            stateToken: Sensitive(SecretKit.random()), credentialName: "key", response: response)

        let sent = transport.requests("/auth/webauthn/register/finish")
        XCTAssertEqual(sent.count, 2)
        XCTAssertEqual(sent[0].jsonBody?[Self.stepUpField] as? String, password)
        XCTAssertEqual(sent[0].jsonBody?["credential_name"] as? String, "key")
        XCTAssertNotNil(sent[0].jsonBody?["response"] as? [String: Any], "response spliced as JSON")
        XCTAssertNil(sent[1].jsonBody?[Self.stepUpField])
    }

    // MARK: - §38.5 test 1: link_request_shapes

    func testLinkRequestShapes() async throws {
        let password = SecretKit.random()
        let invitation = SecretKit.random()
        let code = SecretKit.random()
        let idToken = SecretKit.random()
        let nonce = SecretKit.random()
        let (client, transport) = try await makeClient()
        transport.route("GET", "/users/me/federation-links", [
            .json(200, object: ["links": [], "providers": []]),
        ])
        transport.route("POST", "/federation-links/start", [.json(200, object: [
            "authorize_url": "https://idp.example/authorize", "state": "st-1",
            "expires_in_secs": 600,
        ])])
        transport.route("POST", "/federation-links/complete", [
            .json(200, object: Self.resultJSON(alreadyLinked: false)),
        ])
        transport.route("POST", "/federation-links/native", [
            .json(200, object: Self.resultJSON(alreadyLinked: false)),
        ])
        transport.route("DELETE", "/federation-links/\(Self.linkID)", [.empty(204)])

        _ = try await client.listMyProviderLinks()
        _ = try await client.startProviderLink(
            federationConfigID: Self.configID, redirectURI: "https://console.example/cb?x=1",
            currentPassword: Sensitive(password), invitationToken: Sensitive(invitation))
        _ = try await client.startProviderLink(
            federationConfigID: Self.configID, redirectURI: "https://console.example/cb",
            currentPassword: Sensitive(password))
        _ = try await client.completeProviderLink(state: "st-1", code: Sensitive(code))
        try await client.unlinkProvider(linkID: Self.linkID, currentPassword: Sensitive(password))
        _ = try await client.linkProviderIdToken(
            provider: "apple", idToken: Sensitive(idToken), nonce: Sensitive(nonce),
            currentPassword: Sensitive(password))

        let sent = wire(transport)
        XCTAssertEqual(sent.map(\.method), ["GET", "POST", "POST", "POST", "DELETE", "POST"])
        XCTAssertEqual(sent.map(\.path), [
            "/api/v1/users/me/federation-links",
            "/api/v1/users/me/federation-links/start",
            "/api/v1/users/me/federation-links/start",
            "/api/v1/users/me/federation-links/complete",
            "/api/v1/users/me/federation-links/\(Self.linkID)",
            "/api/v1/users/me/federation-links/native",
        ])
        XCTAssertNil(sent[0].body)
        XCTAssertEqual(sent[1].jsonBody?["redirect_uri"] as? String,
                       "https://console.example/cb?x=1", "redirect_uri verbatim")
        let start = try XCTUnwrap(sent[1].jsonBody)
        XCTAssertEqual(start.count, 4)
        XCTAssertEqual(start["federation_config_id"] as? String, Self.configID)
        XCTAssertEqual(start["invitation_token"] as? String, invitation)
        XCTAssertEqual(start[Self.stepUpField] as? String, password)
        let startWithoutInvitation = try XCTUnwrap(sent[2].jsonBody)
        XCTAssertEqual(startWithoutInvitation.count, 3, "invitation_token omitted when not given")
        XCTAssertNil(startWithoutInvitation["invitation_token"])
        XCTAssertEqual(startWithoutInvitation[Self.stepUpField] as? String, password)
        let complete = try XCTUnwrap(sent[3].jsonBody)
        XCTAssertEqual(complete.count, 2)
        XCTAssertEqual(complete["state"] as? String, "st-1")
        XCTAssertEqual(complete["code"] as? String, code)
        let unlink = try XCTUnwrap(sent[4].jsonBody)
        XCTAssertEqual(unlink.count, 1)
        XCTAssertEqual(unlink[Self.stepUpField] as? String, password)
        XCTAssertEqual(sent[4].header("Content-Type"), "application/json",
                       "the unlink body travels on the DELETE as JSON")
        let native = try XCTUnwrap(sent[5].jsonBody)
        XCTAssertEqual(native.count, 4)
        XCTAssertEqual(native["provider"] as? String, "apple")
        XCTAssertEqual(native["id_token"] as? String, idToken)
        XCTAssertEqual(native["nonce"] as? String, nonce, "the raw nonce, byte for byte")
        XCTAssertEqual(native[Self.stepUpField] as? String, password)
    }

    func testLinkOperationsRefuseLocallyWithoutASessionOrWithABadArgument() async throws {
        let (client, transport) = try await makeClient(signIn: false)
        do {
            _ = try await client.listMyProviderLinks()
            XCTFail("expected a refusal")
        } catch AxiamError.auth {}
        do {
            _ = try await client.startProviderLink(
                federationConfigID: Self.configID, redirectURI: "https://c.example/cb",
                currentPassword: Sensitive(SecretKit.random()))
            XCTFail("expected a refusal")
        } catch AxiamError.auth {}
        do {
            _ = try await client.linkProviderIdToken(
                provider: "apple", idToken: Sensitive(""), nonce: Sensitive(SecretKit.random()),
                currentPassword: Sensitive(SecretKit.random()))
            XCTFail("expected a refusal")
        } catch let AxiamError.network(error) {
            XCTAssertTrue(error.isValidation)
        }
        do {
            try await client.unlinkProvider(
                linkID: "../../users/x", currentPassword: Sensitive(SecretKit.random()))
            XCTFail("expected a refusal")
        } catch let AxiamError.network(error) {
            XCTAssertTrue(error.isValidation)
        }
        XCTAssertTrue(wire(transport).isEmpty, "no request was sent")
    }

    // MARK: - §38.5 test 2: link_start_and_complete_share_cookie_jar

    func testLinkStartAndCompleteShareCookieJar() async throws {
        let binding = SecretKit.random()
        let (client, transport) = try await makeClient()
        let (other, otherTransport) = try await makeClient()
        for routed in [transport, otherTransport] {
            routed.route("POST", "/federation-links/start", [.json(200, object: [
                "authorize_url": "https://idp.example/authorize", "state": "st-1",
                "expires_in_secs": 600,
            ], headers: [
                ("Set-Cookie", "__Host-axiam_fed_bind=\(binding); Path=/; Secure; HttpOnly; SameSite=Lax"),
            ])])
            routed.route("POST", "/federation-links/complete", [
                .json(200, object: Self.resultJSON(alreadyLinked: false)),
            ])
        }

        let start = try await client.startProviderLink(
            federationConfigID: Self.configID, redirectURI: "https://console.example/cb",
            currentPassword: Sensitive(SecretKit.random()))
        _ = try await client.completeProviderLink(state: start.state, code: Sensitive(SecretKit.random()))
        _ = try await other.completeProviderLink(state: start.state, code: Sensitive(SecretKit.random()))

        let own = try XCTUnwrap(transport.requests("/federation-links/complete").first)
        XCTAssertTrue((own.header("Cookie") ?? "").contains("__Host-axiam_fed_bind=\(binding)"),
                      "the completion presents its own start's binding (§38.1 rule 10)")
        let foreign = try XCTUnwrap(otherTransport.requests("/federation-links/complete").first)
        XCTAssertFalse((foreign.header("Cookie") ?? "").contains("axiam_fed_bind"),
                       "another client never presents the first client's binding")
    }

    // MARK: - §38.5 test 3: link_result_decoded

    func testLinkResultDecoded() async throws {
        let (client, transport) = try await makeClient()
        transport.route("POST", "/federation-links/complete", [
            .json(200, object: Self.resultJSON(alreadyLinked: false)),
            .json(200, object: Self.resultJSON(alreadyLinked: true)),
        ])
        transport.route("GET", "/users/me/federation-links", [.json(200, object: [
            "links": [Self.linkedJSON(external: "****1234")],
            "providers": [
                ["id": Self.configID, "provider_name": "Apple", "provider_kind": "apple",
                 "protocol": "OidcConnect", "linkable_in_browser": false,
                 "linkable_with_native_token": true],
                ["id": Self.linkID, "provider_name": "Next", "provider_kind": "quantum_idp",
                 "protocol": "Carrier-Pigeon", "linkable_in_browser": true,
                 "linkable_with_native_token": false],
            ],
        ])])

        let fresh = try await client.completeProviderLink(state: "s", code: Sensitive(SecretKit.random()))
        XCTAssertFalse(fresh.alreadyLinked)
        XCTAssertEqual(fresh.link.externalAccount, "alice@example.com")
        let again = try await client.completeProviderLink(state: "s", code: Sensitive(SecretKit.random()))
        XCTAssertTrue(again.alreadyLinked, "already_linked is a success")
        XCTAssertEqual(again.link.externalAccount, "alice@example.com")

        let mine = try await client.listMyProviderLinks()
        XCTAssertEqual(mine.links.first?.externalAccount, "****1234")
        XCTAssertEqual(mine.links.first?.federationConfigID, Self.configID)
        XCTAssertEqual(mine.providers.count, 2)
        XCTAssertEqual(mine.providers[0].protocol, .oidcConnect)
        XCTAssertFalse(mine.providers[0].linkableInBrowser)
        XCTAssertTrue(mine.providers[0].linkableWithNativeToken)
        XCTAssertEqual(mine.providers[1].protocol.rawValue, "Carrier-Pigeon")
        XCTAssertFalse(mine.providers[1].protocol.isKnown)
        XCTAssertEqual(mine.providers[1].providerKind, "quantum_idp")
    }

    // MARK: - §38.5 tests 4 and 5: link_errors_mapped_once, link_secrets_not_logged

    private enum Expected { case network, auth, authz, notFound, conflict, rateLimit }

    private static let errorCases: [(Int, Expected)] = [
        (400, .network), (401, .auth), (403, .authz), (404, .notFound), (409, .conflict),
        (429, .rateLimit),
    ]

    private func check(_ error: Error, _ expected: Expected, _ status: Int) {
        switch (error as? AxiamError, expected) {
        case (.network(let e)?, .network):
            XCTAssertEqual(e.statusCode, 400)
            XCTAssertTrue(e.isValidation)
        case (.auth?, .auth): break
        case (.authz(let e)?, .authz): XCTAssertNil(e.managementFailure)
        case (.authz(let e)?, .notFound): XCTAssertEqual(e.managementFailure, .notFound)
        case (.authz(let e)?, .conflict): XCTAssertEqual(e.managementFailure, .conflict)
        case (.network(let e)?, .rateLimit): XCTAssertEqual(e.statusCode, 429)
        default: XCTFail("HTTP \(status) mapped to the wrong §2 type")
        }
    }

    func testLinkErrorsMappedOnceAndSecretsNotLogged() async throws {
        let password = SecretKit.random()
        let invitation = SecretKit.random()
        let code = SecretKit.random()
        let idToken = SecretKit.random()
        let nonce = SecretKit.random()
        let secrets = [password, invitation, code, idToken, nonce]
        let recorder = EventRecorder()

        typealias Call = (AxiamClient) async throws -> Any
        let calls: [(String, Call)] = [
            ("/federation-links/start", { client in
                try await client.startProviderLink(
                    federationConfigID: Self.configID, redirectURI: "https://c.example/cb",
                    currentPassword: Sensitive(password), invitationToken: Sensitive(invitation))
            }),
            ("/federation-links/complete", { client in
                try await client.completeProviderLink(state: "st", code: Sensitive(code))
            }),
            ("/federation-links/\(Self.linkID)", { client in
                try await client.unlinkProvider(linkID: Self.linkID, currentPassword: Sensitive(password))
            }),
            ("/federation-links/native", { client in
                try await client.linkProviderIdToken(
                    provider: "google", idToken: Sensitive(idToken), nonce: Sensitive(nonce),
                    currentPassword: Sensitive(password))
            }),
            ("/users/me/federation-links", { client in try await client.listMyProviderLinks() }),
        ]

        var rendered: [String] = []
        for (suffix, call) in calls {
            for (status, expected) in Self.errorCases {
                let (client, transport) = try await makeClient(hook: recorder.hook)
                transport.route(nil, suffix, [
                    .json(status, object: ["error": "e", "message": "refused \(status)"],
                          headers: [("Retry-After", "0")]),
                ])
                // The list is a read: its 401 refreshes once and reads once more (§38.1 rule 12).
                let replayed = suffix == "/users/me/federation-links" && status == 401
                if replayed { transport.route("POST", "/auth/refresh", [.empty(200)]) }
                do {
                    _ = try await call(client)
                    XCTFail("\(suffix): HTTP \(status) must throw")
                } catch {
                    check(error, expected, status)
                    rendered.append(contentsOf: SecretKit.renderings(error))
                }
                XCTAssertEqual(
                    wire(transport).count, replayed ? 3 : 1,
                    "\(suffix) HTTP \(status): one request, or list, refresh, list")
            }
            // And a success, for the rendering of the result.
            let (client, transport) = try await makeClient(hook: recorder.hook)
            transport.route(nil, suffix, [suffix == "/users/me/federation-links"
                ? .json(200, object: ["links": [Self.linkedJSON()], "providers": []])
                : suffix.hasSuffix(Self.linkID) ? .empty(204)
                : suffix.hasSuffix("/start")
                    ? .json(200, object: ["authorize_url": "https://idp/a", "state": "s",
                                          "expires_in_secs": 600])
                    : .json(200, object: Self.resultJSON(alreadyLinked: false))])
            let value = try await call(client)
            rendered.append(contentsOf: SecretKit.renderings(value))
        }
        for event in recorder.events {
            rendered.append(contentsOf: SecretKit.renderings(event))
        }

        for rendering in rendered {
            for secret in secrets {
                XCTAssertFalse(SecretKit.leaks(rendering, secret),
                               "a §38.3 secret reached an error, a result or a telemetry event")
            }
        }
    }
}
