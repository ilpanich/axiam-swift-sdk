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
            _ = try await $0.login(email: "b@b.c", password: "pw")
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
                _ = try await client.login(email: "a@b.c", password: "pw")
                // A challenge changes nothing and gives `verifyMfa` its token.
                transport.answerOnce("/auth/login", .body(202, Self.challenge, []))
                _ = try await client.login(email: "b@b.c", password: "pw")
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
}
