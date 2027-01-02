import XCTest
@testable import AxiamSDK

/// CONTRACT.md §18.1 rule 4: after `close()` every public call throws the error that says the
/// client is closed, and sends nothing.
final class ClosedClientTests: XCTestCase {

    private typealias Call = @Sendable (AxiamClient) async throws -> Void

    private static let id = "55555555-5555-4555-8555-555555555555"
    private static let secret = Sensitive("s")
    private static let uri = "https://app.example/cb"

    /// `AxiamClient`'s own operations by name; the same name twice is an overload.
    private static func operations(_ document: OidcConfiguration) -> [(name: String, call: Call)] {
        let initiated = CibaInitiateResponse(
            authReqID: secret, expiresIn: 600, interval: 1, receivedAt: Date())
        let authorization = AuthorizationRequest(
            url: "https://op.example/a", state: "s", nonce: "n", codeVerifier: secret)
        let registration = "http://127.0.0.1/oauth2/register/c"
        let uma = UmaClientCredentials(clientID: "c", clientSecret: secret)
        return [
            ("login", { _ = try await $0.login(email: "a@b.c", password: testPassword) }),
            ("verifyMfa", { try await $0.verifyMfa("1") }),
            ("refresh", { try await $0.refresh() }),
            ("logout", { try await $0.logout() }),
            ("authenticateDevice", { _ = try await $0.authenticateDevice() }),
            ("actingTenant", { try await $0.actingTenant(UUID()) }),
            ("checkAccess", { _ = try await $0.checkAccess("read", resource: "r") }),
            ("can", { _ = try await $0.can("read", resource: "r") }),
            ("batchCheck", { _ = try await $0.batchCheck([AccessCheck(action: "read", resource: "r")]) }),
            ("batchCheck", { _ = try await $0.batchCheck([]) }),
            ("makeAuthenticator", { _ = try $0.makeAuthenticator() }),
            ("makeGuards", { _ = try $0.makeGuards() }),
            ("loginOpaque", { _ = try await $0.loginOpaque(usernameOrEmail: "a", password: testPassword) }),
            ("opaqueEnrollment", { _ = try await $0.opaqueEnrollment(password: testPassword) }),
            ("opaqueEnrollmentForSelf", { _ = try await $0.opaqueEnrollmentForSelf(password: testPassword) }),
            // UMA
            ("umaDiscover", { _ = try await $0.umaDiscover() }),
            ("umaRegisterResource", { _ = try await $0.umaRegisterResource(pat: secret, name: "n") }),
            ("umaReadResource", { _ = try await $0.umaReadResource(pat: secret, id: id) }),
            ("umaReadResource", { _ = try await $0.umaReadResource(pat: secret, id: "no id") }),
            ("umaUpdateResource", { _ = try await $0.umaUpdateResource(pat: secret, id: id, name: "n") }),
            ("umaDeleteResource", { try await $0.umaDeleteResource(pat: secret, id: id) }),
            ("umaListResources", { _ = try await $0.umaListResources(pat: secret) }),
            ("umaRequestTicket", {
                _ = try await $0.umaRequestTicket(
                    pat: secret, permissions: [UmaRequestedPermission(resourceID: id, resourceScopes: ["v"])])
            }),
            ("umaExchangeTicket", {
                _ = try await $0.umaExchangeTicket(ticket: secret, claimToken: secret, credentials: uma)
            }),
            // OIDC
            ("oidcDiscover", { _ = try await $0.oidcDiscover() }),
            ("oidcBegin", { _ = try await $0.oidcBegin(redirectURI: uri, configuration: document) }),
            ("oidcBegin", { _ = try await $0.oidcBegin(redirectURI: uri) }),
            ("oidcExchange", {
                _ = try await $0.oidcExchange(
                    code: "c", redirectURI: uri, codeVerifier: secret, nonce: "n", configuration: document)
            }),
            ("oidcPar", {
                _ = try await $0.oidcPar(request: authorization, redirectURI: uri, configuration: document)
            }),
            ("oidcRefresh", { _ = try await $0.oidcRefresh(refreshToken: secret, configuration: document) }),
            ("loginClientCredentials", { _ = try await $0.loginClientCredentials(configuration: document) }),
            ("introspect", { _ = try await $0.introspect(token: secret, configuration: document) }),
            ("introspect", { _ = try await $0.introspect(token: secret) }),
            ("revoke", { try await $0.revoke(token: secret, configuration: document) }),
            ("revoke", { try await $0.revoke(token: secret) }),
            ("logoutURL", { _ = try await $0.logoutURL(idToken: secret, configuration: document) }),
            ("logoutURL", { _ = try await $0.logoutURL(idToken: secret) }),
            ("verifyLogoutToken", { _ = try await $0.verifyLogoutToken("a.b.c", configuration: document) }),
            ("verifyLogoutToken", { _ = try await $0.verifyLogoutToken("a.b.c") }),
            ("tokenExchange", {
                _ = try await $0.tokenExchange(
                    subjectToken: secret, subjectTokenType: AxiamClient.accessTokenType, configuration: document)
            }),
            ("tokenExchange", { _ = try await $0.tokenExchange(subjectToken: secret, subjectTokenType: "") }),
            ("loginWithProviderIdToken", {
                _ = try await $0.loginWithProviderIdToken(
                    provider: "google", idToken: secret, nonce: secret, configuration: document)
            }),
            ("loginWithProviderIdToken", {
                _ = try await $0.loginWithProviderIdToken(provider: "", idToken: secret, nonce: secret)
            }),
            // Device and CIBA
            ("deviceAuthorize", { _ = try await $0.deviceAuthorize(configuration: document) }),
            ("devicePoll", { _ = try await $0.devicePoll(deviceCode: secret, configuration: document) }),
            ("deviceLogin", {
                _ = try await $0.deviceLogin(configuration: document, onAuthorization: { _ in })
            }),
            ("deviceLogin", { _ = try await $0.deviceLogin(onAuthorization: { _ in }) }),
            ("cibaInitiate", {
                _ = try await $0.cibaInitiate(
                    CibaInitiateRequest(scope: "openid", hint: .loginHint("a")), configuration: document)
            }),
            ("cibaPoll", { _ = try await $0.cibaPoll(authReqID: secret, configuration: document) }),
            ("cibaAwait", {
                _ = try await $0.cibaAwait(
                    initiated, configuration: document)
            }),
            ("cibaHandlePing", {
                _ = try $0.cibaHandlePing(
                    headers: [("Authorization", "Bearer t")], body: Data(#"{"auth_req_id":"a"}"#.utf8),
                    expectedToken: Sensitive("t"))
            }),
            // Dynamic registration
            ("readClientRegistration", {
                _ = try await $0.readClientRegistration(
                    registrationClientURI: registration, registrationAccessToken: secret)
            }),
            ("readClientRegistration", {
                _ = try await $0.readClientRegistration(
                    registrationClientURI: "https://elsewhere.example/c", registrationAccessToken: secret)
            }),
            ("updateClientRegistration", {
                _ = try await $0.updateClientRegistration(
                    registrationClientURI: registration, registrationAccessToken: secret,
                    metadata: ClientRegistration(clientID: "c"))
            }),
            ("deleteClientRegistration", {
                try await $0.deleteClientRegistration(
                    registrationClientURI: registration, registrationAccessToken: secret)
            }),
            // Federated sign-in
            ("ssoStart", { _ = try await $0.ssoStart(federationConfigID: id, redirectURI: uri) }),
            ("ssoComplete", { _ = try await $0.ssoComplete(code: "c", state: "s") }),
            ("ssoProviders", { _ = try await $0.ssoProviders() }),
            ("ssoStartOauth2", { _ = try await $0.ssoStartOauth2(federationConfigID: id, redirectURI: uri) }),
            ("ssoCompleteOauth2", { _ = try await $0.ssoCompleteOauth2(code: "c", state: "s") }),
            ("ssoCompleteHandoff", { _ = try await $0.ssoCompleteHandoff(code: "c") }),
            // Provider links
            ("listMyProviderLinks", { _ = try await $0.listMyProviderLinks() }),
            ("startProviderLink", {
                _ = try await $0.startProviderLink(
                    federationConfigID: id, redirectURI: uri, currentPassword: secret)
            }),
            ("startProviderLinkWithProof", {
                _ = try await $0.startProviderLinkWithProof(
                    federationConfigID: id, redirectURI: uri, proof: .password(secret))
            }),
            ("completeProviderLink", { _ = try await $0.completeProviderLink(state: "s", code: secret) }),
            ("unlinkProvider", { try await $0.unlinkProvider(linkID: id, currentPassword: secret) }),
            ("unlinkProviderWithProof", {
                try await $0.unlinkProviderWithProof(linkID: "no id", proof: .password(secret))
            }),
            ("startProviderLinkStepUp", {
                _ = try await $0.startProviderLinkStepUp(linkID: id, redirectURI: uri)
            }),
            ("completeProviderLinkStepUp", {
                _ = try await $0.completeProviderLinkStepUp(state: "s", code: secret)
            }),
            ("getProviderLinkOffer", { _ = try await $0.getProviderLinkOffer(secret) }),
            ("declineProviderLinkOffer", { try await $0.declineProviderLinkOffer(secret) }),
            ("acceptProviderLinkOffer", { _ = try await $0.acceptProviderLinkOffer(secret) }),
            ("linkProviderIdToken", {
                _ = try await $0.linkProviderIdToken(
                    provider: "google", idToken: secret, nonce: secret, currentPassword: secret)
            }),
            ("linkProviderIdTokenWithProof", {
                _ = try await $0.linkProviderIdTokenWithProof(
                    provider: "", idToken: secret, nonce: secret, proof: .password(secret))
            }),
            ("startNativeProviderLink", { _ = try await $0.startNativeProviderLink(provider: "google") }),
            // Account
            ("mfaEnroll", { _ = try await $0.mfaEnroll() }),
            ("mfaConfirm", { _ = try await $0.mfaConfirm("1") }),
            ("mfaSetupEnroll", { _ = try await $0.mfaSetupEnroll(setupToken: secret) }),
            ("mfaSetupConfirm", { _ = try await $0.mfaSetupConfirm(setupToken: secret, totpCode: "1") }),
            ("verifyEmail", { try await $0.verifyEmail(token: secret, tenantID: id) }),
            ("resendVerification", { try await $0.resendVerification(email: "a@b.c", tenantID: id) }),
            ("resendOwnVerification", { try await $0.resendOwnVerification() }),
            ("requestPasswordReset", {
                try await $0.requestPasswordReset(PasswordResetRequest(email: "a@b.c"))
            }),
            ("passwordResetContext", { _ = try await $0.passwordResetContext(token: secret) }),
            ("confirmPasswordReset", {
                try await $0.confirmPasswordReset(
                    PasswordResetConfirmation(token: secret, newPassword: secret, tenantID: id))
            }),
            // WebAuthn
            ("webauthnRegisterStart", { _ = try await $0.webauthnRegisterStart() }),
            ("webauthnRegisterFinish", {
                _ = try await $0.webauthnRegisterFinish(
                    stateToken: secret, credentialName: "k", response: "not JSON")
            }),
            ("webauthnStepUpStart", { _ = try await $0.webauthnStepUpStart() }),
            ("webauthnAuthenticateStart", { _ = try await $0.webauthnAuthenticateStart() }),
            ("webauthnAuthenticateFinish", {
                _ = try await $0.webauthnAuthenticateFinish(stateToken: secret, response: "not JSON")
            }),
            ("webauthnDiscoverableStart", { _ = try await $0.webauthnDiscoverableStart() }),
            ("webauthnDiscoverableFinish", {
                _ = try await $0.webauthnDiscoverableFinish(stateToken: secret, response: "{}")
            }),
            ("webauthnSetupRegisterStart", { _ = try await $0.webauthnSetupRegisterStart(setupToken: secret) }),
            ("webauthnSetupRegisterFinish", {
                _ = try await $0.webauthnSetupRegisterFinish(
                    setupToken: secret, stateToken: secret, credentialName: "k", response: "{}")
            }),
        ]
    }

    /// The management surface: one plain operation, every shape with a local check of its own
    /// before the request, the auto-pager and the manifest.
    private static let management: [(name: String, call: Call)] = [
        ("roles.list", { _ = try await $0.roles.list() }),
        ("roles.get, no id", { _ = try await $0.roles.get(roleID: "no id") }),
        ("roles.listAll", { _ = try await $0.roles.listAll().collect() }),
        ("roles.assignToUser", {
            try await $0.roles.assignToUser(
                roleID: id, body: AssignRoleToUserRequest(tenantScope: [], userID: id))
        }),
        ("roles.assignToGroup", {
            try await $0.roles.assignToGroup(
                roleID: id, body: AssignRoleToGroupRequest(groupID: id, tenantScope: []))
        }),
        ("roles.assignToServiceAccount", {
            try await $0.roles.assignToServiceAccount(
                roleID: id, body: AssignRoleToServiceAccountRequest(serviceAccountID: id, tenantScope: []))
        }),
        ("saml.parseSpMetadata", { _ = try await $0.saml.parseSpMetadata(body: ParseSamlSpMetadata()) }),
        ("users.resetMFA", {
            try await $0.users.resetMFA(
                userID: id, factorProof: .webauthn(stateToken: secret, response: "not JSON"))
        }),
        ("users.deleteMFAMethod", {
            try await $0.users.deleteMFAMethod(
                userID: id, methodID: "m", factorProof: .webauthn(stateToken: secret, response: "not JSON"))
        }),
        ("manifest.plan", { _ = try await $0.manifest.plan(invalidManifest) }),
        ("manifest.plan, empty", { _ = try await $0.manifest.plan(Manifest(entities: [])) }),
        ("manifest.apply", { _ = try await $0.manifest.apply(invalidManifest) }),
        ("manifest.apply, empty", { _ = try await $0.manifest.apply(Manifest(entities: [])) }),
    ]

    /// Two entities of one kind with one key.
    private static let invalidManifest = Manifest(entities: [
        .init(kind: .role, key: "r", name: "a"), .init(kind: .role, key: "r", name: "b"),
    ])

    private func client(_ transport: GateTransport) throws -> AxiamClient {
        let identity = OpenSSLPKI.generateSelfSigned()
        return AxiamClient(
            config: try AxiamConfig(
                baseURL: URL(string: "http://127.0.0.1")!, tenantID: Self.id, orgID: Self.id,
                clientCertificate: identity.map {
                    .pem(certificate: $0.certificatePEM, privateKey: $0.keyPEM)
                },
                oidcClientID: "rp", oidcClientSecret: Sensitive("s")),
            transport: transport)
    }

    private func document() throws -> OidcConfiguration {
        try JSONDecoder().decode(OidcConfiguration.self, from: Data(discoveryJSON.utf8))
    }

    private func assertClosed(
        _ label: String, _ transport: GateTransport, file: StaticString = #filePath, line: UInt = #line,
        _ call: () async throws -> Void
    ) async {
        let before = transport.total
        do {
            try await call()
            XCTFail("\(label): no error on a closed client", file: file, line: line)
        } catch AxiamError.network(let error) where error.message.contains("client is closed") {
        } catch {
            XCTFail("\(label): \(error)", file: file, line: line)
        }
        XCTAssertEqual(transport.total, before, "\(label): nothing is sent", file: file, line: line)
    }

    func testEveryPublicCallOnAClosedClientSaysSoAndSendsNothing() async throws {
        OpaqueLibrary.setForTests(FakeOpaqueNative())
        defer { OpaqueLibrary.resetForTests() }
        let document = try document()
        for signedIn in [true, false] {
            let transport = GateTransport()
            let client = try client(transport)
            if signedIn { _ = try await client.login(email: "a@b.c", password: testPassword) }
            try await client.close()
            for (name, call) in Self.operations(document) + Self.management {
                await assertClosed("\(name), signed in before: \(signedIn)", transport) {
                    try await call(client)
                }
            }
        }
    }

    func testTheSsfReceiverOfAClosedClientSaysSoAndAsksForNoToken() async throws {
        let transport = GateTransport()
        let client = try client(transport)
        let asked = ProbeCounter()
        let receiver = try SsfReceiver(
            client: client,
            configuration: SsfReceiverConfiguration(
                issuer: "http://127.0.0.1", audience: "a", keySource: .jwksURI("http://127.0.0.1/j"),
                accessTokenProvider: {
                    asked.increment()
                    return Sensitive("t")
                }))
        try await client.close()
        await assertClosed("poll", transport) { _ = try await receiver.poll(streamID: Self.id) }
        await assertClosed("verifySet", transport) { _ = try await receiver.verifySet("a.b.c") }
        XCTAssertEqual(asked.value, 0, "no token is asked for")
    }

    /// The table above names every public operation declared on the client, so that a new one
    /// cannot be forgotten. Those exempted neither fail nor do I/O.
    func testTheTableCoversEveryPublicOperationOfTheClient() throws {
        let exempt: Set = ["close", "shutdown", "clearActingTenant", "opaqueAvailable", "nativeNonce"]
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/AxiamSDK")
        let files = try XCTUnwrap(FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil))
        var declared: Set<String> = []
        for case let file as URL in files where file.pathExtension == "swift" {
            guard !file.path.contains("/Generated/"), file.lastPathComponent != "WebauthnCeremony.swift"
            else { continue }
            var inside = false
            for line in try String(contentsOf: file, encoding: .utf8).components(separatedBy: "\n") {
                if line.hasPrefix("extension AxiamClient") || line.hasPrefix("public actor AxiamClient") {
                    inside = true
                } else if line.hasPrefix("}") {
                    inside = false
                }
                for prefix in ["    public func ", "    public nonisolated func "]
                where inside && line.hasPrefix(prefix) {
                    declared.insert(String(line.dropFirst(prefix.count).prefix { $0 != "(" && $0 != "<" }))
                }
            }
        }
        XCTAssertGreaterThan(declared.count, 60)
        let covered = Set(Self.operations(try document()).map(\.name))
        XCTAssertEqual(declared.subtracting(exempt).subtracting(covered), [])
        XCTAssertEqual(covered.subtracting(declared), [])
    }

    // MARK: - Closed while a call of several requests runs

    private enum Flow: String, CaseIterable, Sendable { case introspect, exchange, uma, keys, logoutToken }

    private static func start(
        _ flow: Flow, _ client: AxiamClient, _ document: OidcConfiguration
    ) -> Task<Void, Error> {
        Task {
            switch flow {
            case .introspect: _ = try await client.introspect(token: secret)
            case .exchange:
                _ = try await client.tokenExchange(
                    subjectToken: secret, subjectTokenType: AxiamClient.accessTokenType)
            case .uma:
                _ = try await client.umaExchangeTicket(
                    ticket: secret, claimToken: secret,
                    credentials: UmaClientCredentials(clientID: "c", clientSecret: secret))
            case .keys:
                _ = try await client.oidcExchange(
                    code: "c", redirectURI: uri, codeVerifier: secret, nonce: "n", configuration: document)
            case .logoutToken: _ = try await client.verifyLogoutToken(jwt)
            }
        }
    }

    private static let jwt = ["{\"alg\":\"EdDSA\",\"kid\":\"k\",\"typ\":\"logout+jwt\"}", "{\"iss\":\"x\"}", "s"]
        .map {
            Data($0.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        }.joined(separator: ".")

    func testACallInProgressSendsNothingAfterTheClose() async throws {
        let document = try document()
        for flow in Flow.allCases {
            let transport = GateTransport()
            let client = try client(transport)
            transport.answer("/.well-known/openid-configuration", .body(200, discoveryJSON, []))
            transport.answer("/.well-known/uma2-configuration", .body(
                200, #"{"issuer":"http://127.0.0.1","token_endpoint":"http://127.0.0.1/oauth2/token","#
                    + #""permission_endpoint":"http://127.0.0.1/uma2/perm","#
                    + #""resource_registration_endpoint":"http://127.0.0.1/uma2/rreg/resource_set"}"#, []))
            transport.answer("/oauth2/token", .body(
                200, #"{"access_token":"x","token_type":"Bearer","expires_in":900,"id_token":"\#(Self.jwt)"}"#, []))
            let path: String
            switch flow {
            case .uma: path = "/.well-known/uma2-configuration"
            case .keys: path = "/oauth2/token"
            default: path = "/.well-known/openid-configuration"
            }
            let gate = transport.hold(path)
            let pending = Self.start(flow, client, document)
            await gate.arrived.wait()
            try await client.close()
            gate.release.signal()
            let outcome = await pending.result
            XCTAssertThrowsError(try outcome.get(), flow.rawValue)
            XCTAssertEqual(transport.total, 1, "\(flow.rawValue): nothing after the close")
        }
    }
}
