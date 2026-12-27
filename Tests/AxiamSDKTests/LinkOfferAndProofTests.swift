import XCTest
import Foundation
@testable import AxiamSDK

/// CONTRACT.md §38 rules 14 to 19 (contract 1.75): step-up at a linked provider, native attempts
/// that start at the server, and the link offers of a refused provider sign-in.
///
/// Every secret is generated at run time and no assertion prints one.
final class LinkOfferAndProofTests: XCTestCase {

    private static let linkID = "44444444-4444-4444-8444-444444444444"
    private static let configID = "55555555-5555-4555-8555-555555555555"
    private static let callback = "https://console.example/cb?x=1#frag"
    private static let links = "/api/v1/users/me/federation-links"
    private static let offers = "/api/v1/auth/federation/link-offer"

    private struct Secrets {
        let password = SecretKit.random()
        let stepUp = SecretKit.random()
        let invitation = SecretKit.random()
        let code = SecretKit.random()
        let idToken = SecretKit.random()
        let nonce = SecretKit.random()
        let offer = SecretKit.random()

        var all: [String] { [password, stepUp, invitation, code, idToken, nonce, offer] }
        var byPassword: LinkProof { .password(Sensitive(password)) }
        var byStepUp: LinkProof { .stepUpToken(Sensitive(stepUp)) }
    }

    private struct Operation {
        let name: String
        let method: String
        let path: String
        let ok: RoutedTransport.Reply
        let body: [String: String]
        let call: (AxiamClient) async throws -> Any
    }

    private static var started: [String: Any] {
        ["authorize_url": "https://idp.example/a", "state": "s1", "expires_in_secs": 600]
    }
    private static var link: [String: Any] {
        [
            "id": linkID, "federation_config_id": configID, "provider_name": "GitHub",
            "provider_kind": "github", "external_account": "ada@example.com",
            "created_at": "2026-12-21T10:00:00Z",
        ]
    }
    private static var linked: [String: Any] { ["link": link, "already_linked": false] }
    private static var offer: [String: Any] {
        [
            "provider_name": "GitHub", "provider_kind": "github", "federation_config_id": configID,
            "external_account": "ada@example.com", "email": "ada@example.com", "org_slug": "acme",
            "expires_in_secs": 899,
        ]
    }

    /// Every new operation, its answer and the body it must send.
    private func operations(_ s: Secrets) -> [Operation] {
        let start = Self.links + "/start"
        let native = Self.links + "/native"
        let accept = Self.links + "/offer/complete"
        let unlink = Self.links + "/" + Self.linkID
        let startMembers = ["federation_config_id": Self.configID, "redirect_uri": Self.callback]
        let nativeMembers = ["provider": "corp-google", "id_token": s.idToken, "nonce": s.nonce]
        return [
            Operation(
                name: "step-up start", method: "POST", path: Self.links + "/step-up/start",
                ok: .json(200, object: Self.started),
                body: ["link_id": Self.linkID, "redirect_uri": Self.callback]
            ) { try await $0.startProviderLinkStepUp(linkID: Self.linkID, redirectURI: Self.callback) },
            Operation(
                name: "step-up complete", method: "POST", path: Self.links + "/step-up/complete",
                ok: .json(200, object: ["step_up_token": s.stepUp, "expires_in_secs": 300]),
                body: ["state": "s1", "code": s.code]
            ) { try await $0.completeProviderLinkStepUp(state: "s1", code: Sensitive(s.code)) },
            Operation(
                name: "start with a token", method: "POST", path: start,
                ok: .json(200, object: Self.started),
                body: startMembers.merging(["step_up_token": s.stepUp]) { $1 }
            ) {
                try await $0.startProviderLinkWithProof(
                    federationConfigID: Self.configID, redirectURI: Self.callback, proof: s.byStepUp)
            },
            Operation(
                name: "start with a password", method: "POST", path: start,
                ok: .json(200, object: Self.started),
                body: startMembers.merging(
                    ["current_password": s.password, "invitation_token": s.invitation]) { $1 }
            ) {
                try await $0.startProviderLinkWithProof(
                    federationConfigID: Self.configID, redirectURI: Self.callback, proof: s.byPassword,
                    invitationToken: Sensitive(s.invitation))
            },
            Operation(
                name: "unlink with a token", method: "DELETE", path: unlink, ok: .empty(204),
                body: ["step_up_token": s.stepUp]
            ) { try await $0.unlinkProviderWithProof(linkID: Self.linkID, proof: s.byStepUp) },
            Operation(
                name: "unlink with a password", method: "DELETE", path: unlink, ok: .empty(204),
                body: ["current_password": s.password]
            ) { try await $0.unlinkProviderWithProof(linkID: Self.linkID, proof: s.byPassword) },
            Operation(
                name: "native start", method: "POST", path: native + "/start",
                ok: .json(200, object: [
                    "state": "n1", "nonce": s.nonce, "nonce_sha256": String(repeating: "ab", count: 32),
                    "expires_in_secs": 600,
                ]),
                body: ["provider": "corp-google"]
            ) { try await $0.startNativeProviderLink(provider: "corp-google") },
            Operation(
                name: "native with a state", method: "POST", path: native,
                ok: .json(200, object: Self.linked),
                body: nativeMembers.merging(["step_up_token": s.stepUp, "state": "n1"]) { $1 }
            ) {
                try await $0.linkProviderIdTokenWithProof(
                    provider: "corp-google", idToken: Sensitive(s.idToken), nonce: Sensitive(s.nonce),
                    proof: s.byStepUp, state: "n1")
            },
            Operation(
                name: "native without a state", method: "POST", path: native,
                ok: .json(200, object: Self.linked),
                body: nativeMembers.merging(["current_password": s.password]) { $1 }
            ) {
                try await $0.linkProviderIdTokenWithProof(
                    provider: "corp-google", idToken: Sensitive(s.idToken), nonce: Sensitive(s.nonce),
                    proof: s.byPassword)
            },
            Operation(
                name: "offer", method: "POST", path: Self.offers, ok: .json(200, object: Self.offer),
                body: ["offer": s.offer]
            ) { try await $0.getProviderLinkOffer(Sensitive(s.offer)) },
            Operation(
                name: "offer decline", method: "POST", path: Self.offers + "/decline", ok: .empty(204),
                body: ["offer": s.offer]
            ) { try await $0.declineProviderLinkOffer(Sensitive(s.offer)) },
            Operation(
                name: "offer accept", method: "POST", path: accept, ok: .json(200, object: Self.linked),
                body: ["offer": s.offer]
            ) { try await $0.acceptProviderLinkOffer(Sensitive(s.offer)) },
            Operation(
                name: "offer accept with a password", method: "POST", path: accept,
                ok: .json(200, object: Self.linked),
                body: ["offer": s.offer, "current_password": s.password]
            ) { try await $0.acceptProviderLinkOffer(Sensitive(s.offer), proof: s.byPassword) },
            Operation(
                name: "offer accept with a token", method: "POST", path: accept,
                ok: .json(200, object: Self.linked),
                body: ["offer": s.offer, "step_up_token": s.stepUp]
            ) { try await $0.acceptProviderLinkOffer(Sensitive(s.offer), proof: s.byStepUp) },
        ]
    }

    private func makeClient(
        signIn: Bool = true, hook: TelemetryHook? = nil
    ) async throws -> (AxiamClient, RoutedTransport) {
        let transport = RoutedTransport()
        transport.route("POST", "/auth/login", [
            .json(200, object: TestKit.loginSuccessBody(), headers: [TestKit.sessionCookie]),
        ])
        let client = AxiamClient(
            config: try AxiamConfig(
                baseURL: URL(string: "https://iam.example.com")!, tenantID: ManagementFixture.tenantID,
                orgID: ManagementFixture.orgID, telemetryHook: hook),
            transport: transport)
        await client._setRetryTestSeams(jitter: { 0 }, sleep: { _ in })
        if signIn { try await self.signIn(client) }
        return (client, transport)
    }

    private func signIn(_ client: AxiamClient) async throws {
        _ = try await client.login(email: "admin@acme.test", password: SecretKit.random())
    }

    private func wire(_ transport: RoutedTransport) -> [RoutedTransport.Recorded] {
        transport.requests.filter { !$0.path.hasSuffix("/auth/login") }
    }

    private func failure(_ call: () async throws -> Any) async -> AxiamError? {
        do {
            _ = try await call()
            return nil
        } catch {
            return error as? AxiamError
        }
    }

    // MARK: - Requests and answers

    func testEachOperationSendsExactlyItsMembersAndOneProofAtMost() async throws {
        for operation in operations(Secrets()) {
            let (client, transport) = try await makeClient()
            transport.route(operation.method, operation.path, [operation.ok])
            _ = try await operation.call(client)
            let sent = wire(transport)
            XCTAssertEqual(sent.map(\.path), [operation.path], operation.name)
            XCTAssertEqual(sent.map(\.method), [operation.method], operation.name)
            XCTAssertEqual(sent.first?.header("Content-Type"), "application/json", operation.name)
            let body = try XCTUnwrap(sent.first?.jsonBody as? [String: String], operation.name)
            XCTAssertEqual(body.keys.sorted(), operation.body.keys.sorted(), operation.name)
            XCTAssertTrue(body == operation.body, "\(operation.name): a member has another value")
        }
    }

    func testStepUpAndNativeStartDecode() async throws {
        let s = Secrets()
        let (client, transport) = try await makeClient()
        for operation in operations(s) { transport.route(operation.method, operation.path, [operation.ok]) }
        let start = try await client.startProviderLinkStepUp(linkID: Self.linkID, redirectURI: Self.callback)
        XCTAssertEqual(start, ProviderLinkStart(authorizeURL: "https://idp.example/a", state: "s1", expiresInSecs: 600))
        let proof = try await client.completeProviderLinkStepUp(state: "s1", code: Sensitive(s.code))
        XCTAssertTrue(proof.stepUpToken.expose() == s.stepUp)
        XCTAssertEqual(proof.expiresInSecs, 300)
        let native = try await client.startNativeProviderLink(provider: "google")
        XCTAssertTrue(native.nonce.expose() == s.nonce)
        XCTAssertEqual(native.state, "n1")
        XCTAssertEqual(native.nonceSHA256, String(repeating: "ab", count: 32))
        XCTAssertEqual(native.expiresInSecs, 600)
    }

    func testAnOfferDecodesWithAndWithoutItsOptionalMembers() async throws {
        let (client, transport) = try await makeClient(signIn: false)
        let full = Self.offer.merging(["external_name": "octo-ada", "tenant_slug": "main"]) { $1 }
        transport.route("POST", Self.offers, [.json(200, object: Self.offer), .json(200, object: full)])
        for (name, tenant) in [(nil, nil), ("octo-ada", "main")] as [(String?, String?)] {
            let offer = try await client.getProviderLinkOffer(Sensitive(SecretKit.random()))
            XCTAssertEqual(offer, ProviderLinkOffer(
                providerName: "GitHub", providerKind: "github", federationConfigID: Self.configID,
                externalAccount: "ada@example.com", externalName: name, email: "ada@example.com",
                orgSlug: "acme", tenantSlug: tenant, expiresInSecs: 899))
        }
    }

    func testTheListSaysHowChangesAreConfirmed() async throws {
        let (client, transport) = try await makeClient()
        func answer(_ canStepUp: Bool?, _ members: [String: Any]) -> RoutedTransport.Reply {
            var link = Self.link
            link["can_step_up"] = canStepUp
            return .json(200, object: ["links": [link], "providers": []].merging(members) { $1 })
        }
        transport.route("GET", Self.links, [
            answer(false, ["step_up": "unavailable", "first_password": "verify_email_first"]),
            answer(true, ["step_up": "carrier_pigeon", "first_password": "by_post"]),
            answer(nil, [:]),
        ])
        let known = try await client.listMyProviderLinks()
        XCTAssertEqual(known.stepUp, .unavailable)
        XCTAssertEqual(known.firstPassword, .verifyEmailFirst)
        XCTAssertEqual(known.links.first?.canStepUp, false)
        let unknown = try await client.listMyProviderLinks()
        XCTAssertEqual(unknown.stepUp?.rawValue, "carrier_pigeon")
        XCTAssertEqual(unknown.firstPassword?.rawValue, "by_post")
        XCTAssertEqual(unknown.links.first?.canStepUp, true)
        let old = try await client.listMyProviderLinks()
        XCTAssertNil(old.stepUp)
        XCTAssertNil(old.firstPassword)
        XCTAssertNil(try XCTUnwrap(old.links.first).canStepUp)
    }

    func testManagedIsReadAndFalseWhenTheServerDoesNotSendIt() async throws {
        let (client, transport) = try await makeClient()
        let answers: [(String, Bool)] = [
            (#","managed":true"#, true), (#","managed":false"#, false), (#","managed":null"#, false), ("", false),
        ]
        transport.route("GET", Self.links, answers.map {
            RoutedTransport.Reply.json(200, #"{"links":[],"providers":[],"step_up":"password"\#($0.0)}"#)
        })
        for (member, expected) in answers {
            let managed = try await client.listMyProviderLinks().managed
            XCTAssertEqual(managed, expected, member)
        }
    }

    /// The new optional members never fail the list.
    func testNewMembersOfAnotherTypeReadAsUnknown() async throws {
        let (client, transport) = try await makeClient()
        let link = Self.link.merging(["can_step_up": "yes"]) { $1 }
        transport.route("GET", Self.links, [.json(200, object: [
            "links": [link], "providers": [], "step_up": 7, "first_password": ["x"], "managed": "true",
        ])])
        let mine = try await client.listMyProviderLinks()
        XCTAssertEqual(mine.links.map(\.id), [Self.linkID])
        XCTAssertNil(mine.links.first?.canStepUp)
        XCTAssertNil(mine.stepUp)
        XCTAssertNil(mine.firstPassword)
        XCTAssertFalse(mine.managed)
    }

    /// The SDK refuses nothing because of `managed`: an administrator's invitation still works.
    func testAStartWithAnInvitationIsSentForAManagedAccount() async throws {
        let s = Secrets()
        let (client, transport) = try await makeClient()
        transport.route("GET", Self.links, [
            .json(200, object: ["links": [], "providers": [], "step_up": "password", "managed": true]),
        ])
        transport.route("POST", Self.links + "/start", [.json(200, object: Self.started)])
        let managed = try await client.listMyProviderLinks().managed
        XCTAssertTrue(managed)
        _ = try await client.startProviderLink(
            federationConfigID: Self.configID, redirectURI: Self.callback,
            currentPassword: Sensitive(s.password), invitationToken: Sensitive(s.invitation))
        XCTAssertEqual(wire(transport).map(\.path), [Self.links, Self.links + "/start"])
        let body = wire(transport).last?.jsonBody as? [String: String]
        XCTAssertTrue(body?["invitation_token"] == s.invitation)
    }

    // MARK: - Refusals

    private enum Kind { case network, auth, authz, notFound, conflict }

    private static let refusals: [(Int, Kind, String, String?)] = [
        (400, .network, "validation_error", nil),
        (401, .auth, "authentication_failed", nil),
        (401, .auth, "authentication_failed", "link_offer_invalid"),
        (403, .authz, "step_up_required", nil),
        (403, .authz, "step_up_required", "current_password"),
        (403, .authz, "step_up_unavailable", "provider_cannot_prove_sign_in"),
        (403, .authz, "step_up_unavailable", "sign_in_time_missing"),
        (403, .authz, "step_up_unavailable", "sign_in_too_old"),
        (403, .authz, "step_up_unavailable", "managed_by_provider"),
        (404, .notFound, "not_found", nil),
        (409, .conflict, "conflict", "signed_in_to_another_account"),
        (409, .conflict, "conflict", nil),
        (429, .network, "rate_limit_exceeded", nil),
        (503, .network, "unavailable", nil),
        (307, .network, "moved", nil),
    ]

    func testEveryRefusalIsOneRequestAndItsCodesAreExposed() async throws {
        for operation in operations(Secrets()) {
            for (status, kind, code, reason) in Self.refusals {
                let label = "\(operation.name) \(status) \(reason ?? "-")"
                let (client, transport) = try await makeClient()
                var body: [String: Any] = ["error": code, "message": "the server's words"]
                body["reason_code"] = reason
                transport.route(operation.method, operation.path, [
                    .json(status, object: body, headers: [("Location", "/elsewhere"), ("Retry-After", "0")]),
                ])
                let error = await failure { try await operation.call(client) }
                XCTAssertEqual(wire(transport).count, 1, label)
                switch (error, kind) {
                case (.network?, .network): break
                case (.auth(let e)?, .auth): XCTAssertEqual(e.reasonCode, reason, label)
                case (.authz(let e)?, .authz), (.authz(let e)?, .notFound), (.authz(let e)?, .conflict):
                    XCTAssertEqual(
                        e.managementFailure,
                        kind == .notFound ? .notFound : kind == .conflict ? .conflict : nil, label)
                    XCTAssertEqual(e.errorCode, code, label)
                    XCTAssertEqual(e.reasonCode, reason, label)
                    XCTAssertEqual(e.serverMessage, "the server's words", label)
                    XCTAssertNil(e.linkOffer, label)
                default: XCTFail("\(label): mapped to the wrong type")
                }
            }
            let (client, transport) = try await makeClient()
            transport.route(operation.method, operation.path, [nil])
            guard case .network? = await failure({ try await operation.call(client) }) else {
                XCTFail("\(operation.name): a dropped connection is a NetworkError")
                continue
            }
            XCTAssertEqual(wire(transport).count, 1, operation.name)
        }
    }

    func testABodyWithOtherTypesLeavesTheMembersUnset() async throws {
        for body in ["", "<html>", "[]", #"{"error":7,"reason_code":null,"message":{},"link_offer":5}"#] {
            let (client, transport) = try await makeClient()
            transport.route("POST", Self.links + "/start", [.json(403, body)])
            guard case .authz(let error)? = await failure({
                try await client.startProviderLinkWithProof(
                    federationConfigID: Self.configID, redirectURI: Self.callback, proof: Secrets().byPassword)
            }) else {
                XCTFail(body)
                continue
            }
            XCTAssertNil(error.errorCode)
            XCTAssertNil(error.reasonCode)
            XCTAssertNil(error.serverMessage)
            XCTAssertNil(error.linkOffer)
        }
        // One member of another type does not hide the others.
        let (client, transport) = try await makeClient()
        transport.route("POST", Self.links + "/start", [.json(403, #"{"error":"forbidden","action":7}"#)])
        guard case .authz(let error)? = await failure({
            try await client.startProviderLinkWithProof(
                federationConfigID: Self.configID, redirectURI: Self.callback, proof: Secrets().byPassword)
        }) else { return XCTFail("expected AuthzError") }
        XCTAssertEqual(error.errorCode, "forbidden")
    }

    func testABadArgumentIsRefusedLocally() async throws {
        let s = Secrets()
        let (client, transport) = try await makeClient()
        let calls: [() async throws -> Any] = [
            { try await client.unlinkProviderWithProof(linkID: "../../users/x", proof: s.byPassword) },
            {
                try await client.linkProviderIdTokenWithProof(
                    provider: "", idToken: Sensitive(s.idToken), nonce: Sensitive(s.nonce), proof: s.byStepUp)
            },
        ]
        for call in calls {
            guard case .network(let error)? = await failure(call) else {
                XCTFail("expected a refusal")
                continue
            }
            XCTAssertTrue(error.isValidation)
        }
        XCTAssertTrue(wire(transport).isEmpty)
    }

    func testOnlyTheTwoPublicOfferOperationsWorkWithoutASession() async throws {
        for signedOut in [false, true] {
            for operation in operations(Secrets()) {
                let (client, transport) = try await makeClient(signIn: signedOut)
                transport.route("POST", "/auth/logout", [.empty(204)])
                transport.route(operation.method, operation.path, [operation.ok])
                if signedOut { try await client.logout() }
                let before = wire(transport).count
                let error = await failure { try await operation.call(client) }
                if operation.path.hasPrefix(Self.offers) {
                    XCTAssertNil(error, operation.name)
                    XCTAssertEqual(wire(transport).count, before + 1, operation.name)
                } else {
                    guard case .auth? = error else {
                        XCTFail("\(operation.name): expected AuthError")
                        continue
                    }
                    XCTAssertEqual(wire(transport).count, before, operation.name)
                }
            }
        }
    }

    // MARK: - The browser binding

    func testTheBindingCookieReachesTheStepUpCompletionAndEveryOfferOperation() async throws {
        let s = Secrets()
        for name in ["__Host-axiam_fed_bind", "axiam_fed_bind"] {
            let binding = "\(name)=\(SecretKit.random())"
            let cookie = ("Set-Cookie", "\(binding); Path=/; Secure; HttpOnly; SameSite=Strict")
            let (client, transport) = try await makeClient()
            for operation in operations(s) { transport.route(operation.method, operation.path, [operation.ok]) }
            transport.route("POST", "/step-up/start", [.json(200, object: Self.started, headers: [cookie])])
            _ = try await client.startProviderLinkStepUp(linkID: Self.linkID, redirectURI: Self.callback)
            _ = try await client.completeProviderLinkStepUp(state: "s1", code: Sensitive(s.code))
            let completed = try XCTUnwrap(transport.requests("/step-up/complete").first?.header("Cookie"))
            XCTAssertTrue(completed.contains(binding))

            let (other, wire) = try await makeClient(signIn: false)
            for operation in operations(s) { wire.route(operation.method, operation.path, [operation.ok]) }
            wire.route("POST", "/federation/oidc/start", [.json(200, object: Self.started, headers: [cookie])])
            wire.route("POST", "/federation/oidc/callback", [
                .json(409, object: ["error": "conflict", "message": "exists", "link_offer": s.offer]),
            ])
            _ = try await other.ssoStart(federationConfigID: Self.configID, redirectURI: Self.callback)
            guard case .authz(let refused)? = await failure({ try await other.ssoComplete(code: "c", state: "s1") })
            else { return XCTFail("expected AuthzError") }
            let token = try XCTUnwrap(refused.linkOffer)
            XCTAssertTrue(token.expose() == s.offer)
            _ = try await other.getProviderLinkOffer(token)
            try await signIn(other)
            _ = try await other.acceptProviderLinkOffer(token)
            try await other.declineProviderLinkOffer(token)
            for path in [Self.offers, Self.links + "/offer/complete", Self.offers + "/decline"] {
                let sent = wire.requests.first { $0.path == path }?.header("Cookie") ?? ""
                XCTAssertTrue(sent.contains(binding), "\(name) \(path)")
            }
            let accepted = wire.requests("/offer/complete").first?.header("Cookie") ?? ""
            XCTAssertTrue(accepted.contains("axiam_access="))
        }
    }

    func testARefusedProviderSignInCarriesItsOfferIfThereIsOne() async throws {
        let s = Secrets()
        let signIns: [(String, (AxiamClient) async throws -> Any)] = [
            ("/federation/oidc/callback", { try await $0.ssoComplete(code: "c", state: "s") }),
            ("/federation/oauth2/callback", { try await $0.ssoCompleteOauth2(code: "c", state: "s") }),
            ("/federation/handoff", { try await $0.ssoCompleteHandoff(code: "c") }),
        ]
        for (path, call) in signIns {
            for offer in [s.offer, nil] {
                let (client, transport) = try await makeClient(signIn: false)
                var body: [String: Any] = ["error": "conflict", "message": "exists"]
                body["link_offer"] = offer
                transport.route("POST", path, [.json(409, object: body)])
                let error = await failure { try await call(client) }
                guard case .authz(let refused)? = error else {
                    XCTFail(path)
                    continue
                }
                XCTAssertTrue(refused.linkOffer?.expose() == offer, path)
                XCTAssertEqual(refused.errorCode, "conflict", path)
                XCTAssertEqual(refused.serverMessage, "exists", path)
                for rendering in SecretKit.renderings(error as Any) {
                    XCTAssertFalse(SecretKit.leaks(rendering, s.offer), "an offer reached an error's text")
                }
            }
        }
    }

    // MARK: - Secrets

    func testNoSecretReachesAnErrorAResultOrATelemetryEvent() async throws {
        let s = Secrets()
        let recorder = EventRecorder()
        var rendered = SecretKit.renderings(s.byPassword) + SecretKit.renderings(s.byStepUp)
        for operation in operations(s) {
            let (client, transport) = try await makeClient(hook: recorder.hook)
            transport.route(operation.method, operation.path, [operation.ok])
            rendered += SecretKit.renderings(try await operation.call(client))
            for (status, _, code, _) in Self.refusals {
                transport.route(operation.method, operation.path, [.json(status, object: ["error": code])])
                let error = await failure { try await operation.call(client) }
                rendered += SecretKit.renderings(error as Any)
            }
            // A success that cannot be read, cut off and of the wrong shape.
            let broken = [
                #"{"step_up_token":"\#(s.stepUp)","nonce":"\#(s.nonce)","expires_in_secs":"soon"}"#,
                #"{"step_up_token":"\#(s.stepUp)" "\#(s.nonce)"#, #"["\#(s.stepUp)"]"#,
            ]
            for body in broken where operation.ok.status == 200 {
                transport.route(operation.method, operation.path, [.json(200, body)])
                guard let error = await failure({ try await operation.call(client) }) else {
                    XCTFail(operation.name)
                    continue
                }
                rendered += SecretKit.renderings(error)
            }
        }
        for event in recorder.events { rendered += SecretKit.renderings(event) }
        for rendering in rendered {
            for secret in s.all {
                XCTAssertFalse(SecretKit.leaks(rendering, secret), "a secret reached a rendering")
            }
        }
    }
}
