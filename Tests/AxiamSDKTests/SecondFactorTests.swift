import Foundation
import XCTest

@testable import AxiamSDK

/// CONTRACT.md §5.2 rule 4, §24.1 and §38.1 rule 20 (contract 1.77): `factor_proof`,
/// `step_up_token` and `webauthnStepUpStart`.
final class SecondFactorTests: XCTestCase {
    private static let id = "9f3c2b1a-0d4e-4f5a-8b6c-7d8e9f0a1b2c"

    private static let forms: [(proof: SecondFactorProof, members: [String])] = [
        (.totp(code: Sensitive("000111")), ["totp_code"]),
        (.webauthn(stateToken: Sensitive("st"), response: #"{"id":"cred"}"#), ["response", "state_token"]),
    ]

    /// Every operation that takes a proof, with the path it is sent to.
    private static let operations: [(path: String, call: @Sendable (AxiamClient, SecondFactorProof?) async throws -> Void)] = [
        ("/auth/mfa/confirm", { client, proof in
            _ = try await client.mfaConfirm(
                "123456", currentPassword: Sensitive("p"), factorProof: proof)
        }),
        ("/webauthn/register/finish", { client, proof in
            _ = try await client.webauthnRegisterFinish(
                stateToken: Sensitive("r"), credentialName: "k", response: "{}",
                currentPassword: Sensitive("p"), factorProof: proof)
        }),
        ("/mfa-methods/totp", { client, proof in
            try await client.users.deleteMFAMethod(
                userID: id, methodID: "totp", currentPassword: Sensitive("p"), factorProof: proof)
        }),
        ("/reset-mfa", { client, proof in
            try await client.users.resetMFA(
                userID: id, currentPassword: Sensitive("p"), factorProof: proof)
        }),
        ("/federation-links/start", { client, proof in
            _ = try await client.startProviderLink(
                federationConfigID: id, redirectURI: "https://app.example.test/cb",
                currentPassword: Sensitive("p"), factorProof: proof)
        }),
        ("/federation-links/\(id)", { client, proof in
            try await client.unlinkProvider(
                linkID: id, currentPassword: Sensitive("p"), factorProof: proof)
        }),
        ("/federation-links/native", { client, proof in
            _ = try await client.linkProviderIdToken(
                provider: "google", idToken: Sensitive("i"), nonce: Sensitive("n"),
                currentPassword: Sensitive("p"), factorProof: proof)
        }),
        ("/federation-links/offer/complete", { client, proof in
            _ = try await client.acceptProviderLinkOffer(
                Sensitive("o"), proof: .password(Sensitive("p")), factorProof: proof)
        }),
    ]

    private func signedIn() async throws -> (AxiamClient, GateTransport) {
        let transport = GateTransport()
        let login = #"""
            {"user": {"id": "u1", "username": "a", "email": "a@b.c", "tenant_id": "t1"},
            "session_id": "s1", "expires_in": 900}
            """#
        transport.answer(
            "/auth/login", .body(200, login, [("Set-Cookie", "axiam_access=a; Path=/")]))
        let client = AxiamClient(
            config: try AxiamConfig(
                baseURL: URL(string: "https://iam.example.test")!, tenantSlug: "acme",
                orgSlug: "acme"),
            transport: transport)
        _ = try await client.login(email: "a@b.c", password: "p")
        return (client, transport)
    }

    func testEachOperationSendsEachFormAndNothingWhenNoneIsGiven() async throws {
        for operation in Self.operations {
            for form in Self.forms {
                let (client, transport) = try await signedIn()
                transport.answer(operation.path, .status(401))
                try? await operation.call(client, form.proof)
                let sent = transport.body(last: operation.path)?["factor_proof"] as? [String: Any]
                XCTAssertEqual(sent?.keys.sorted(), form.members, operation.path)
                // A proof is spent once: the request is not sent again.
                XCTAssertEqual(transport.count(operation.path), 1, operation.path)
                XCTAssertEqual(transport.count("/auth/refresh"), 0, operation.path)
            }
            let (client, transport) = try await signedIn()
            transport.answer(operation.path, .status(401))
            try? await operation.call(client, nil)
            let body = try XCTUnwrap(transport.body(last: operation.path), operation.path)
            XCTAssertNil(body["factor_proof"], operation.path)
            XCTAssertNil(body["step_up_token"], operation.path)
        }
    }

    func testAStepUpTokenTakesThePlaceOfThePassword() async throws {
        let (client, transport) = try await signedIn()
        transport.answer("/reset-mfa", .status(401))
        try? await client.users.resetMFA(userID: Self.id, stepUpToken: Sensitive("su"))
        let body = try XCTUnwrap(transport.body(last: "/reset-mfa"))
        XCTAssertEqual(body as? [String: String], ["step_up_token": "su"])
        XCTAssertEqual(transport.count("/auth/refresh"), 0)
    }

    func testWebauthnStepUpStartSendsNoBodyAndAdoptsNothing() async throws {
        let (client, transport) = try await signedIn()
        transport.answer(
            "/webauthn/step-up/start",
            .body(200, #"{"challenge": {"publicKey": {}}, "state_token": "st"}"#, []))
        let challenge = try await client.webauthnStepUpStart()
        XCTAssertEqual(challenge.stateToken.expose(), "st")
        XCTAssertNil(transport.body(last: "/webauthn/step-up/start"))
        XCTAssertEqual(transport.count("/webauthn/step-up/start"), 1)
    }

    /// §12.1 rule 12e: passed through as given, omitted otherwise.
    func testTheCompletionsPassCallbackConfigAndIssuerThrough() async throws {
        let completions: [(path: String, call: @Sendable (AxiamClient, String?, String?) async throws -> Void)] = [
            ("/oidc/callback", { client, config, iss in
                _ = try await client.ssoComplete(
                    code: "c", state: "s", callbackConfigID: config, iss: iss)
            }),
            ("/oauth2/callback", { client, config, iss in
                _ = try await client.ssoCompleteOauth2(
                    code: "c", state: "s", callbackConfigID: config, iss: iss)
            }),
            ("/federation-links/complete", { client, config, iss in
                _ = try await client.completeProviderLink(
                    state: "s", code: Sensitive("c"), callbackConfigID: config, iss: iss)
            }),
            ("/federation-links/step-up/complete", { client, config, iss in
                _ = try await client.completeProviderLinkStepUp(
                    state: "s", code: Sensitive("c"), callbackConfigID: config, iss: iss)
            }),
        ]
        for completion in completions {
            let (client, transport) = try await signedIn()
            transport.answer(completion.path, .status(401))
            try? await completion.call(client, "cfg", "https://idp.example.test")
            var body = try XCTUnwrap(transport.body(last: completion.path), completion.path)
            XCTAssertEqual(body["callback_config_id"] as? String, "cfg", completion.path)
            XCTAssertEqual(body["iss"] as? String, "https://idp.example.test", completion.path)
            try? await completion.call(client, nil, nil)
            body = try XCTUnwrap(transport.body(last: completion.path), completion.path)
            XCTAssertNil(body["callback_config_id"], completion.path)
            XCTAssertNil(body["iss"], completion.path)
        }
    }
}
