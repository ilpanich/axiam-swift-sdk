import XCTest
@testable import AxiamSDK

/// Findings of the re-check review (CONTRACT.md 1.75): sign-ins without a session cookie,
/// account operations after a `401`, a tenant switched away and back, and the device logout.
final class RecheckTests: XCTestCase {

    private func makeClient(_ transport: GateTransport) throws -> AxiamClient {
        AxiamClient(
            config: try AxiamConfig(
                baseURL: URL(string: "http://127.0.0.1")!,
                tenantID: "11111111-1111-4111-8111-111111111111",
                orgID: "11111111-1111-4111-8111-111111111111", oidcClientID: "rp"),
            transport: transport)
    }

    private static let challenge =
        #"{"mfa_required":true,"challenge_token":"c","available_methods":["totp"]}"#
    private static let loginBody = String(
        decoding: TestResponse.jsonBody(TestKit.loginSuccessBody()), as: UTF8.self)

    // MARK: - A 200 sign-in without a live access cookie

    private typealias SignIn = @Sendable (AxiamClient) async throws -> Void

    private static let signIns: [(label: String, path: String, body: String, call: SignIn)] = [
        ("password", "/auth/login", loginBody, {
            _ = try await $0.login(email: "b@b.c", password: testPassword)
        }),
        ("mfa", "/auth/mfa/verify", loginBody, { try await $0.verifyMfa("123456") }),
        ("mfa setup", "/auth/mfa/setup/confirm", loginBody, {
            _ = try await $0.mfaSetupConfirm(setupToken: Sensitive("s"), totpCode: "123456")
        }),
        ("webauthn", "/authenticate/finish",
         #"{"access_token":"a.b.c","refresh_token":"r","session_id":"s","expires_in":900}"#, {
            _ = try await $0.webauthnAuthenticateFinish(
                stateToken: Sensitive("s"), response: #"{"id":"x"}"#)
        }),
        ("sso", "/federation/oidc/callback",
         #"{"user_id":"u","session_id":"s","expires_in":900}"#, {
            _ = try await $0.ssoComplete(code: "c", state: "s")
        }),
    ]

    func testASignInWithoutALiveAccessCookieFailsAndKeepsThePreviousSession() async throws {
        let headerSets: [(String, [(String, String)])] = [
            ("no cookie", []),
            ("expired", [("Set-Cookie", "axiam_access=x; Path=/; Max-Age=0")]),
            ("refresh only", [("Set-Cookie", "axiam_refresh=r-9; Path=/api/v1/auth/refresh")]),
        ]
        for signIn in Self.signIns {
            for (name, headers) in headerSets {
                let label = "\(signIn.label), \(name)"
                let transport = GateTransport()
                let client = try makeClient(transport)
                _ = try await client.login(email: "a@b.c", password: testPassword)
                // A challenge changes nothing and gives `verifyMfa` its token.
                transport.answerOnce("/auth/login", .body(202, Self.challenge, []))
                _ = try await client.login(email: "b@b.c", password: testPassword)
                transport.answer(signIn.path, .body(200, signIn.body, headers))

                do {
                    try await signIn.call(client)
                    XCTFail("\(label): expected AuthError")
                } catch AxiamError.auth {
                } catch {
                    XCTFail("\(label): \(error)")
                }
                let refresh = await client._cookieValue("axiam_refresh")
                XCTAssertEqual(refresh, "r-1", label)
                let csrf = await client._csrfToken()
                XCTAssertEqual(csrf, "csrf-1", label)
                _ = try await client.checkAccess("read", resource: "r")
                XCTAssertTrue(
                    transport.header("Cookie", last: "/authz/check")?.contains("-1") == true, label)
            }
        }
    }

    // MARK: - Account operations and a 401

    private typealias Operation = @Sendable (AxiamClient) async throws -> Void

    func testAccountReadsAndStartsRefreshAndReplayOnce() async throws {
        let operations: [(String, GateTransport.Answer, Operation)] = [
            ("/mfa/enroll", .body(200, #"{"secret_base32":"s","totp_uri":"otpauth://x"}"#, []), {
                _ = try await $0.mfaEnroll()
            }),
            ("/users/me/resend-verification", .status(204), { try await $0.resendOwnVerification() }),
            ("/webauthn/register/start", .body(200, #"{"state_token":"s","challenge":{}}"#, []), {
                _ = try await $0.webauthnRegisterStart()
            }),
            ("/users/me/federation-links", .body(200, #"{"links":[],"providers":[]}"#, []), {
                _ = try await $0.listMyProviderLinks()
            }),
        ]
        for (path, ok, operation) in operations {
            let transport = GateTransport()
            let client = try makeClient(transport)
            _ = try await client.login(email: "a@b.c", password: testPassword)
            transport.answer(path, ok)
            transport.answerOnce(path, .status(401))
            do { try await operation(client) } catch { XCTFail("\(path): \(error)") }
            XCTAssertEqual(transport.count(path), 2, path)
            XCTAssertEqual(transport.count("/auth/refresh"), 1, path)

            // Once only: a second 401 is the answer.
            transport.answer(path, .status(401))
            do { try await operation(client); XCTFail("\(path): expected an error") } catch {}
            XCTAssertEqual(transport.count(path), 4, path)
            XCTAssertEqual(transport.count("/auth/refresh"), 2, path)
        }
    }

    /// A password or a single-use proof is sent once, and its `401` starts no refresh.
    func testAProofIsNeverSentAgain() async throws {
        let operations: [(String, Operation)] = [
            ("/mfa/confirm", { _ = try await $0.mfaConfirm("123456") }),
            ("/webauthn/register/finish", {
                _ = try await $0.webauthnRegisterFinish(
                    stateToken: Sensitive("s"), credentialName: "k", response: #"{"id":"x"}"#)
            }),
            ("/federation-links/complete", {
                _ = try await $0.completeProviderLink(state: "s", code: Sensitive("c"))
            }),
        ]
        for (path, operation) in operations {
            let transport = GateTransport()
            let client = try makeClient(transport)
            _ = try await client.login(email: "a@b.c", password: testPassword)
            transport.answer(path, .status(401))
            do { try await operation(client); XCTFail("\(path): expected an error") } catch {}
            XCTAssertEqual(transport.count(path), 1, path)
            XCTAssertEqual(transport.count("/auth/refresh"), 0, path)
        }
    }

    // MARK: - A tenant switched away and back

    func testAPollIsAbandonedByATenantSwitchedAwayAndBack() async throws {
        let transport = GateTransport()
        let client = try makeClient(transport)
        let (first, second) = (UUID(), UUID())
        try await client.actingTenant(first)
        let configuration = try PollSessionTests.configuration()
        transport.answer("/oauth2/token", .body(400, #"{"error":"authorization_pending"}"#, []))
        transport.answer("/oauth2/device_authorization", .body(200,
            #"{"device_code":"d","user_code":"u","verification_uri":"https://v","expires_in":600,"interval":1}"#, []))
        let waits = ProbeCounter()
        await client._setRetryTestSeams(jitter: { 0 }, sleep: { [client] _ in
            waits.increment()
            if waits.value == 2 {
                try await client.actingTenant(second)
                try await client.actingTenant(first)
            }
            // Ends the test, not the loop under test, should it keep waiting.
            if waits.value > 5 { throw CancellationError() }
        })
        do {
            _ = try await client.deviceLogin(configuration: configuration, onAuthorization: { _ in })
            XCTFail("expected AuthError")
        } catch AxiamError.auth {
        } catch {
            XCTFail("\(error)")
        }
        XCTAssertEqual(transport.count("/oauth2/token"), 1)
    }

    // MARK: - Logout of a credential that names no session

    func testLogoutOfADeviceTokenSendsNothingAndSucceeds() async throws {
        guard let identity = OpenSSLPKI.generateSelfSigned() else {
            throw XCTSkip("openssl is required to generate the §6.1 test client identity")
        }
        let transport = GateTransport()
        let client = AxiamClient(
            config: try AxiamConfig(
                baseURL: URL(string: "https://iam.example.com")!, tenantID: "tenant-uuid-1",
                clientCertificate: .pem(
                    certificate: identity.certificatePEM, privateKey: identity.keyPEM),
                retryEnabled: false),
            transport: transport)
        transport.answer("/auth/device", .body(200,
            #"{"access_token":"device-tok","token_type":"Bearer","expires_in":900}"#, []))
        // What the server answers a token that names no session.
        transport.answer("/auth/logout", .status(401))
        _ = try await client.authenticateDevice()
        try await client.logout()
        try await client.logout()
        XCTAssertEqual(transport.count("/auth/logout"), 0)
        _ = try await client.checkAccess("read", resource: "r")
        XCTAssertNil(transport.header("Authorization", last: "/authz/check"), "the token is gone")
    }
}
