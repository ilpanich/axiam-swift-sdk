import Crypto
import Foundation
import NIOSSL
import XCTest

@testable import AxiamSDK

/// The shared vectors of contract 1.77 (`conformance-vectors.json`, §34.21), every case of every
/// group that binds this SDK, through its public entry points.
enum ConformanceVectors {
    private static let data: Data = {
        guard let url = Bundle.module.url(forResource: "conformance-vectors", withExtension: "json"),
              let data = try? Data(contentsOf: url)
        else { fatalError("conformance-vectors.json is missing from the test bundle") }
        return data
    }()

    static var groups: [String: Any] {
        let root = try! JSONSerialization.jsonObject(with: data) as! [String: Any]
        return root["groups"] as! [String: Any]
    }

    static func group(_ name: String) -> [String: Any] { groups[name] as! [String: Any] }

    static func cases(_ name: String) -> [[String: Any]] {
        group(name)["cases"] as! [[String: Any]]
    }

    /// A `body_parts` body: the parts one after the other, each `repeat` times.
    static func body(_ item: [String: Any]) -> Data {
        var body = Data()
        for part in item["body_parts"] as! [[String: Any]] {
            let bytes = Data(base64Encoded: part["b64"] as! String)!
            for _ in 0..<(part["repeat"] as? Int ?? 1) { body.append(bytes) }
        }
        return body
    }

    static func hex(_ text: String) -> Data {
        var out = Data()
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            out.append(UInt8(text[index..<next], radix: 16)!)
            index = next
        }
        return out
    }
}

final class ConformanceVectorsTests: XCTestCase {
    private func refuses(_ item: [String: Any], _ yes: String = "refuse", _ no: String) -> Bool? {
        switch item["expect"] as? String {
        case yes: return true
        case no: return false
        default:
            XCTFail("unknown expect in \(item["name"] ?? "?")")
            return nil
        }
    }

    // MARK: - §22.2, §22.3

    func testReactorEvents() throws {
        let group = ConformanceVectors.group("reactor_events")
        let key = Sensitive(ConformanceVectors.hex(group["subkey_hex"] as! String))
        let now = Date(timeIntervalSince1970: (group["now"] as! NSNumber).doubleValue)
        var seen: [String: Date] = [:]
        for item in ConformanceVectors.cases("reactor_events") {
            guard let refused = refuses(item, "refuse", "handle") else { continue }
            let result = try ReactorProtocol.verifyEvent(
                signingKey: key, body: ConformanceVectors.body(item),
                expectedTenantID: group["tenant_id"] as! String, now: now, seenNonces: &seen)
            let name = item["name"] as! String
            switch result {
            case .success(let event):
                XCTAssertFalse(refused, "\(name) was handled")
                XCTAssertNotNil(
                    try? JSONSerialization.jsonObject(with: Data(event.payloadJSON.utf8))
                        as? [String: Any],
                    name)
            case .failure(let why):
                XCTAssertTrue(refused, "\(name) was refused: \(why)")
            }
        }
    }

    // MARK: - §10.4 rule 3

    func testRevocationFeed() async {
        let group = ConformanceVectors.group("revocation_feed")
        let held = group["held_sid"] as! String
        let first = #"{"alg":"SHA-256","ttl":900,"revoked":["\#(RevocationFeed.entry(for: held))"]}"#
        for item in ConformanceVectors.cases("revocation_feed") {
            let name = item["name"] as! String
            guard ["replaced", "kept"].contains(item["set"] as? String ?? "") else {
                XCTFail("unknown expectation in \(name)")
                continue
            }
            let transport = GateTransport()
            transport.answer("/revocations", .body(200, first, []))
            let feed = RevocationFeed(
                transport: transport, baseURL: URL(string: "https://iam.example.test")!)
            await feed.refresh()
            transport.answer(
                "/revocations",
                .body((item["status"] as! NSNumber).intValue, item["body"] as! String, []))
            await feed.refresh()
            for sid in item["revoked"] as! [String] {
                let revoked = await feed.isRevoked(sid)
                XCTAssertTrue(revoked, "\(name): \(sid) was admitted")
            }
            for sid in item["admitted"] as! [String] {
                let revoked = await feed.isRevoked(sid)
                XCTAssertFalse(revoked, "\(name): \(sid) was rejected")
            }
        }
    }

    // MARK: - §12.4 rule 1: every verifier this SDK ships

    func testJws() async throws {
        let group = ConformanceVectors.group("jws")
        let now = Date(timeIntervalSince1970: (group["now"] as! NSNumber).doubleValue)
        let issuer = group["issuer"] as! String
        let audience = group["audience"] as! [String: String]
        for item in ConformanceVectors.cases("jws") {
            guard let refused = refuses(item, "refuse", "accept") else { continue }
            let name = item["name"] as! String
            let token = item["token"] as! String
            let jwks = String(
                decoding: TestResponse.jsonBody(item["jwks"] as! [String: Any]), as: UTF8.self)
            let transport = GateTransport()
            transport.answer("/oauth2/jwks", .body(200, jwks, []))
            let config = try AxiamConfig(
                baseURL: URL(string: issuer)!, tenantID: group["tenant_id"] as? String,
                expectedIssuer: issuer, expectedAudience: audience["access_token"],
                oidcClientID: audience["id_token"])
            let client = AxiamClient(config: config, transport: transport)
            var refusal: String?
            do {
                switch item["kind"] as! String {
                case "access_token":
                    var authenticator = try client.makeAuthenticator()
                    authenticator.clock = { now }
                    _ = try await authenticator.authenticate(
                        AxiamRequestContext(
                            headers: ["Authorization": "Bearer \(token)"], method: "GET"))
                case "id_token", "logout_token":
                    // The public ways in (`oidcExchange`, `verifyLogoutToken`) judge `exp` by
                    // the real clock, which the vectors' tokens are past; the signature rule is
                    // in the one verifier both use.
                    _ = try await client.jwks.verifySignatureOnlyUnchecked(token: token)
                case "set":
                    let receiver = try SsfReceiver(
                        client: client,
                        configuration: SsfReceiverConfiguration(
                            issuer: issuer, audience: audience["set"]!,
                            keySource: .jwksURI(issuer + "/oauth2/jwks")),
                        now: { now })
                    _ = try await receiver.verifySet(token)
                default:
                    XCTFail("unknown kind in \(name)")
                }
            } catch {
                refusal = String(describing: error)
            }
            XCTAssertEqual(refusal != nil, refused, "\(name): \(refusal ?? "accepted")")
        }
    }

    // MARK: - §21.7.2

    func testDpopAlgorithms() {
        let group = ConformanceVectors.group("dpop_algorithms")
        let store = InMemoryDpopJtiStore()
        // The store forgets by the real clock, and the proofs carry a fixed time.
        let now = Date(timeIntervalSince1970: (group["now"] as! NSNumber).doubleValue)
        for item in ConformanceVectors.cases("dpop_algorithms") {
            guard let refused = refuses(item, "refuse", "accept") else { continue }
            let name = item["name"] as! String
            do {
                let jkt = try DpopVerifier.verifyProof(
                    item["proof"] as! String,
                    request: DpopVerifier.Request(
                        httpMethod: group["method"] as! String, httpURI: group["url"] as! String,
                        accessToken: group["access_token"] as! String, now: now),
                    jtiStore: store)
                XCTAssertFalse(refused, "\(name) was accepted")
                XCTAssertEqual(jkt, item["jkt"] as? String, name)
            } catch {
                XCTAssertTrue(refused, "\(name): \(error)")
            }
        }
    }

    // MARK: - §6 https only

    /// Every option that takes an address: the base URL (which the JWKS, token, revocation feed
    /// and SSF poll addresses are made from), the SSF receiver's `jwksURI` and `discoveryURL`.
    /// This SDK has no gRPC target.
    func testUrlPolicy() throws {
        let client = AxiamClient(
            config: try AxiamConfig(
                baseURL: URL(string: "https://iam.example.test")!, tenantSlug: "acme"),
            transport: GateTransport())
        for item in ConformanceVectors.cases("url_policy") {
            guard let refused = refuses(item, "refuse", "accept") else { continue }
            let raw = item["url"] as! String
            let baseURL: Bool = {
                guard let url = URL(string: raw) else { return false }
                return (try? AxiamConfig(baseURL: url, tenantSlug: "acme")) != nil
            }()
            XCTAssertEqual(baseURL, !refused, "baseURL \(raw)")
            for source in [SsfKeySource.jwksURI(raw), .discoveryURL(raw)] {
                let built = (try? SsfReceiver(
                    client: client,
                    configuration: SsfReceiverConfiguration(
                        issuer: "https://iam.example.test", audience: "a",
                        keySource: source))) != nil
                XCTAssertEqual(built, !refused, "SSF \(source)")
            }
        }
    }

    // MARK: - §27.4 rule 2

    func testManagementIds() async throws {
        let good = "9f3c2b1a-0d4e-4f5a-8b6c-7d8e9f0a1b2c"
        for item in ConformanceVectors.cases("management_ids") {
            guard let refused = refuses(item, "refuse", "accept") else { continue }
            let value = item["value"] as! String
            let (client, transport) = try await ManagementFixture.signedIn([(404, "{}")])
            let before = transport.requests.count
            do {
                _ = try await client.users.get(userID: value)
                XCTFail("the stub answers 404")
            } catch {}
            XCTAssertEqual(
                transport.requests.count - before, refused ? 0 : 1, String(reflecting: value))
        }
        // A federation link id is a path parameter too.
        let (client, _) = try await ManagementFixture.signedIn()
        for value in ["", "..", "admin", good + "\n"] {
            do {
                try await client.unlinkProvider(linkID: value, currentPassword: Sensitive("p"))
                XCTFail("\(String(reflecting: value)) was accepted")
            } catch {}
        }
        // The three text parameters reach the wire, the URL as one segment.
        let (text, transport) = try await ManagementFixture.signedIn([(204, ""), (204, "")])
        try? await text.users.deleteMFAMethod(userID: good, methodID: "totp")
        XCTAssertTrue(transport.last?.url.path.hasSuffix("/mfa-methods/totp") ?? false)
        try? await text.privacy.withdrawScopeConsent(clientID: "https://app.example.test/c")
        XCTAssertTrue(
            transport.last?.url.absoluteString.hasSuffix("https%3A%2F%2Fapp.example.test%2Fc") ?? false,
            transport.last?.url.absoluteString ?? "")
    }

    /// A discovery document: each endpoint is judged by itself, and a configured issuer pins it.
    // MARK: - §2, §5.2 rule 4: SecondFactorRequired

    private static let loginBody = #"""
        {"user": {"id": "u1", "username": "a", "email": "a@b.c", "tenant_id": "t1"},
        "session_id": "s1", "expires_in": 900}
        """#

    private func signedIn() async throws -> (AxiamClient, GateTransport) {
        let transport = GateTransport()
        transport.answer(
            "/auth/login",
            .body(200, Self.loginBody, [("Set-Cookie", "axiam_access=a; Path=/")]))
        let client = AxiamClient(
            config: try AxiamConfig(
                baseURL: URL(string: "https://iam.example.test")!, tenantSlug: "acme",
                orgSlug: "acme"),
            transport: transport)
        _ = try await client.login(email: "a@b.c", password: "p")
        return (client, transport)
    }

    func testSecondFactor() async throws {
        for item in ConformanceVectors.cases("second_factor") {
            let name = item["name"] as! String
            let expected = item["expect"] as! String
            guard ["SecondFactorRequired", "AuthzError", "AuthError"].contains(expected) else {
                XCTFail("unknown expectation in \(name)")
                continue
            }
            let (client, transport) = try await signedIn()
            transport.answer(
                "/auth/mfa/confirm",
                .body(
                    item["status"] as! Int,
                    String(decoding: try JSONSerialization.data(withJSONObject: item["body"]!, options: [.fragmentsAllowed]), as: UTF8.self),
                    []))
            do {
                try await client.mfaConfirm("123456", currentPassword: Sensitive("p"))
                XCTFail("\(name) was accepted")
            } catch AxiamError.authz(let error) {
                XCTAssertEqual(
                    error.secondFactorRequired ? "SecondFactorRequired" : "AuthzError", expected,
                    name)
            } catch AxiamError.auth {
                XCTAssertEqual("AuthError", expected, name)
            }
            XCTAssertEqual(transport.count("/auth/mfa/confirm"), 1, name)
            XCTAssertEqual(transport.count("/auth/refresh"), 0, name)
        }
    }

    // MARK: - §12.1: introspection members

    func testIntrospection() async throws {
        let document = try JSONDecoder().decode(
            OidcConfiguration.self,
            from: Data(
                #"""
                {"issuer": "https://iam.example.test",
                "authorization_endpoint": "https://iam.example.test/oauth2/authorize",
                "token_endpoint": "https://iam.example.test/oauth2/token",
                "jwks_uri": "https://iam.example.test/oauth2/jwks",
                "introspection_endpoint": "https://iam.example.test/oauth2/introspect",
                "response_types_supported": ["code"], "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["EdDSA"]}
                """#.utf8))
        for item in ConformanceVectors.cases("introspection") {
            let name = item["name"] as! String
            let transport = GateTransport()
            let body = try JSONSerialization.data(withJSONObject: item["body"]!)
            transport.answer(
                "/oauth2/introspect", .body(200, String(decoding: body, as: UTF8.self), []))
            let client = AxiamClient(
                config: try AxiamConfig(
                    baseURL: URL(string: "https://iam.example.test")!, tenantID: "11111111-1111-4111-8111-111111111111",
                    tenantSlug: "acme", oidcClientID: "c",
                    oidcClientSecret: Sensitive("s")),
                transport: transport)
            let result = try await client.introspect(token: Sensitive("t"), configuration: document)

            let present = item["present"] as! [String: Any]
            let absent = item["absent"] as! [String]
            XCTAssertTrue(
                Set(present.keys).union(absent).isSubset(of: ["cnf", "aud", "permissions"]), name)
            XCTAssertEqual(result.audience, present["aud"] as? String, name)
            let cnf = present["cnf"] as? [String: String]
            XCTAssertEqual(result.cnf == nil, present["cnf"] == nil, name)
            XCTAssertEqual(result.cnf?.x5tS256, cnf?["x5t#S256"], name)
            XCTAssertEqual(result.cnf?.jkt, cnf?["jkt"], name)
            let permissions = present["permissions"] as? [[String: Any]]
            XCTAssertEqual(
                result.permissions?.map { $0.resourceID },
                permissions?.map { $0["resource_id"] as! String }, name)
            XCTAssertEqual(
                result.permissions?.map { $0.exp }, permissions?.map { $0["exp"] as! Int }, name)
        }
    }

    // MARK: - §11.2 rule 15

    func testAuthzLimits() async throws {
        func answer(_ count: Int) -> String {
            let one = #"{"allowed":true}"#
            return #"{"results":[\#(Array(repeating: one, count: count).joined(separator: ","))]}"#
        }
        for item in ConformanceVectors.cases("authz_limits") {
            guard let refused = refuses(item, "refuse", "accept") else { continue }
            let value = item["value"] as! String
            XCTAssertEqual(value.utf8.count, item["utf8_bytes"] as! Int)
            for (action, scope) in [(value, nil), ("read", value)] as [(String, String?)] {
                let (client, transport) = try await signedIn()
                transport.answer("/authz/check", .body(200, #"{"allowed":true}"#, []))
                transport.answer("/authz/check/batch", .body(200, answer(1), []))
                for batch in [false, true] {
                    do {
                        if batch {
                            _ = try await client.batchCheck(
                                [AccessCheck(action: action, resource: "r", scope: scope)])
                        } else {
                            _ = try await client.checkAccess(action, resource: "r", scope: scope)
                        }
                        XCTAssertFalse(refused, item["name"] as! String)
                    } catch AxiamError.network(let error) {
                        XCTAssertTrue(refused && error.isValidation, item["name"] as! String)
                    }
                }
                XCTAssertEqual(
                    transport.count("/authz/check") + transport.count("/authz/check/batch"),
                    refused ? 0 : 2, item["name"] as! String)
            }
        }
        for item in ConformanceVectors.group("authz_limits")["batches"] as! [[String: Any]] {
            let checks = (0..<(item["items"] as! Int)).map {
                AccessCheck(action: "a\($0)", resource: "r")
            }
            let parts = item["split_into"] as! [Int]
            let (client, transport) = try await signedIn()
            for part in parts {
                transport.answerOnce("/authz/check/batch", .body(200, answer(part), []))
            }
            let results = try await client.batchCheck(checks)
            XCTAssertEqual(results.count, checks.count)
            XCTAssertEqual(transport.count("/authz/check/batch"), parts.count)
            XCTAssertEqual(
                (transport.body(last: "/authz/check/batch")?["checks"] as? [Any])?.count,
                parts.last)
        }
    }

    /// A caller never gets a shorter list: one failed or short request fails the call.
    func testAFailedOrShortBatchFailsTheWholeCall() async throws {
        let one = #"{"results":[{"allowed":true}]}"#
        for second in [GateTransport.Answer.status(400), .body(200, #"{"results":[]}"#, [])] {
            let (client, transport) = try await signedIn()
            let first = #"{"results":[\#(Array(repeating: #"{"allowed":true}"#, count: 100).joined(separator: ","))]}"#
            transport.answerOnce("/authz/check/batch", .body(200, first, []))
            transport.answerOnce("/authz/check/batch", second)
            do {
                _ = try await client.batchCheck(
                    (0..<101).map { AccessCheck(action: "a\($0)", resource: "r") })
                XCTFail("a partial result was returned")
            } catch is AxiamError {}
        }
        let (client, transport) = try await signedIn()
        transport.answer("/authz/check/batch", .body(200, one, []))
        do {
            _ = try await client.batchCheck(
                [AccessCheck(action: "a", resource: "r"), AccessCheck(action: "b", resource: "r")])
            XCTFail("one result answered two checks")
        } catch AxiamError.network {}
    }

    // MARK: - §11.2 rule 16

    /// A request reaches a guard as `String`s, so bytes that are not UTF-8 arrive decoded with
    /// replacement characters. This SDK takes no resource id from a request: the two resource
    /// rows are run as the id a route was set up with, which the server refuses.
    func testGuardInput() async throws {
        let jwks = #"""
            {"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"ed",
            "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}
            """#
        for item in ConformanceVectors.cases("guard_input") {
            let name = item["name"] as! String
            let place = item["where"] as! String
            let value = String(
                decoding: Data(base64Encoded: item["value_b64"] as! String)!, as: UTF8.self)
            let transport = GateTransport()
            transport.answer("/oauth2/jwks", .body(200, jwks, []))
            transport.answer("/authz/check", .body(400, #"{"error":"invalid_request"}"#, []))
            let client = AxiamClient(
                config: try AxiamConfig(
                    baseURL: URL(string: "https://iam.example.test")!,
                    tenantID: "11111111-1111-4111-8111-111111111111",
                    expectedAudience: "https://api.example.test"),
                transport: transport)
            let guards = try client.makeGuards()
            let handler: AxiamGuardHandler
            let context: AxiamRequestContext
            switch place {
            case "bearer_token":
                handler = guards.requireAuth()
                context = AxiamRequestContext(
                    headers: ["Authorization": "Bearer " + value], method: "GET")
            case "session_cookie":
                handler = guards.requireAuth()
                context = AxiamRequestContext(cookies: ["axiam_access": value], method: "GET")
            case "resource_id":
                // Reaching the check needs an admitted caller and a session of the application's
                // own: what this SDK can refuse is the check itself.
                do {
                    _ = try await client.checkAccess("read", resource: value)
                    XCTFail("\(name) was accepted")
                } catch is AxiamError {}
                continue
            default:
                XCTFail("unknown place in \(name)")
                continue
            }
            XCTAssertEqual(item["status"] as? Int, 401, name)
            XCTAssertEqual(item["error"] as? String, "authentication_failed", name)
            do {
                _ = try await handler(context)
                XCTFail("\(name) was admitted")
            } catch is AuthError {
            } catch {
                XCTFail("\(name) ended in \(error)")
            }
        }
    }

    // MARK: - Every group

    func testEveryGroupIsRunOrSaidNotToBind() {
        let run: Set = [
            "jws", "dpop_algorithms", "url_policy", "authz_limits", "reactor_events",
            "management_ids", "second_factor", "introspection", "revocation_feed", "guard_input",
        ]
        let notBinding = [
            "manifest_grants": "the manifest declares no grants (§27.6.1 item 5)",
            "possession": "no gRPC transport and no possession helper (§10.3 rule 5)",
            "mailed_links": "no helper that parses a mailed link (§25.4 rule 4)",
        ]
        XCTAssertEqual(
            Set(ConformanceVectors.groups.keys), run.union(notBinding.keys),
            "a group of conformance-vectors.json is neither run nor said not to bind")
    }

    func testADiscoveryDocumentIsHeldToHttpsAndToAConfiguredIssuer() async throws {
        func client(expectedIssuer: String?) throws -> (AxiamClient, GateTransport) {
            let transport = GateTransport()
            transport.answer("/openid-configuration", .body(200, String(
                decoding: TestResponse.jsonBody([
                    "issuer": "https://other.example.test",
                    "authorization_endpoint": "http://iam.example.test/authorize",
                    "token_endpoint": "http://iam.example.test/token",
                    "userinfo_endpoint": "https://iam.example.test/userinfo",
                    "jwks_uri": "https://iam.example.test/jwks",
                    "revocation_endpoint": "https://iam.example.test/revoke",
                    "introspection_endpoint": "https://iam.example.test/introspect",
                    "end_session_endpoint": "http://iam.example.test/logout",
                    "response_types_supported": ["code"], "subject_types_supported": ["public"],
                    "id_token_signing_alg_values_supported": ["EdDSA"],
                    "scopes_supported": ["openid"],
                    "token_endpoint_auth_methods_supported": ["none"],
                    "claims_supported": ["sub"],
                    "grant_types_supported": ["authorization_code"],
                ]), as: UTF8.self), []))
            let config = try AxiamConfig(
                baseURL: URL(string: "https://iam.example.test")!,
                tenantID: "11111111-1111-1111-1111-111111111111",
                expectedIssuer: expectedIssuer, oidcClientID: "portal")
            return (AxiamClient(config: config, transport: transport), transport)
        }

        // No issuer configured: the document is used, and its plaintext members are not.
        let (open, sent) = try client(expectedIssuer: nil)
        let document = try await open.oidcDiscover()
        do {
            _ = try await open.oidcBegin(
                redirectURI: "https://app.example.test", configuration: document)
            XCTFail("a plaintext authorization_endpoint was used")
        } catch is AxiamError {}
        do {
            _ = try await open.logoutURL(idToken: Sensitive("t"), configuration: document)
            XCTFail("a plaintext end_session_endpoint was used")
        } catch is AxiamError {}
        do {
            _ = try await open.oidcRefresh(refreshToken: Sensitive("r"), configuration: document)
            XCTFail("a plaintext token_endpoint was used")
        } catch let error as AxiamError {
            guard case .network(let network) = error else { return XCTFail("\(error)") }
            XCTAssertTrue(network.message.contains("token_endpoint"), network.message)
        }
        XCTAssertEqual(sent.count("/token"), 0)

        // Another issuer than the configured one: refused before any endpoint is used.
        let (pinned, _) = try client(expectedIssuer: "https://iam.example.test")
        do {
            _ = try await pinned.oidcDiscover()
            XCTFail("a document of another issuer was accepted")
        } catch let error as AxiamError {
            guard case .network(let network) = error else { return XCTFail("\(error)") }
            XCTAssertTrue(network.message.contains("expectedIssuer"), network.message)
        }
        do {
            _ = try await pinned.oidcBegin(
                redirectURI: "https://app.example.test", configuration: document)
            XCTFail("a document of another issuer was used")
        } catch is AxiamError {}
    }

    func testACustomCAIsAddedToTheSystemRoots() throws {
        let pki = try XCTUnwrap(ECTestPKI.generate(.p384))
        let tls = try AxiamConfig(
            baseURL: URL(string: "https://iam.example.test")!, tenantSlug: "acme",
            customCA: pki.caPEM
        ).makeTLSConfiguration()
        XCTAssertEqual(tls.trustRoots, .default)
        XCTAssertEqual(tls.additionalTrustRoots.count, 1)
    }
}
