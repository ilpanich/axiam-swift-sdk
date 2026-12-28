import XCTest
@testable import AxiamSDK

/// CONTRACT.md 1.75 §10.1 "Rule 6 at start-up", rule 14 and §11.2 rules 12 and 13 (H-059).
final class GuardAudienceAndRptTests: XCTestCase {
    private static let tenant = "tenant-uuid-1"
    private static let resourceID = "7f3c1a2e-9b4d-4c8a-a1e5-0d6f2b9c4e13"
    private static let otherID = "2b9c4e13-0d6f-4c8a-a1e5-7f3c1a2e9b4d"
    private let signer = TestSigner()

    private func claims(_ extra: [String: Any] = [:]) -> [String: Any] {
        var claims: [String: Any] = [
            "sub": "user-42", "tenant_id": Self.tenant, "aud": "axiam:user",
            "exp": Date().timeIntervalSince1970 + 3600,
        ]
        claims.merge(extra) { $1 }
        return claims
    }

    private func entry(
        _ scopes: Any = ["read"], resource: Any = GuardAudienceAndRptTests.resourceID,
        exp: Any = Int(Date().timeIntervalSince1970) + 300
    ) -> [String: Any] {
        ["resource_id": resource, "resource_scopes": scopes, "exp": exp]
    }

    private func context(_ claims: [String: Any], typ: String? = "at+jwt") -> AxiamRequestContext {
        AxiamRequestContext(headers: ["Authorization": "Bearer \(signer.makeJWT(claims: claims, typ: typ))"])
    }

    private func guarded(
        audience: String? = "axiam:user", audiences: [String]? = nil, optOut: Bool = false,
        permissionTokens: Bool = false, allowed: Bool = true,
        _ body: (AxiamClient, TestHTTPServer) async throws -> Void
    ) async throws {
        let jwks = try JSONSerialization.data(withJSONObject: signer.jwksJSON())
        let router: TestRouter = { request, _ in
            if request.uri.hasSuffix("/oauth2/jwks") {
                return .json(200, try! JSONSerialization.jsonObject(with: jwks) as! [String: Any])
            }
            return .json(200, ["allowed": allowed])
        }
        try await withClient(
            makeConfig: {
                try TestKit.makeConfig(
                    port: $0, tenantSlug: nil, tenantID: Self.tenant, expectedAudience: audience,
                    expectedAudiences: audiences, acceptAnyTenantAudience: optOut,
                    acceptPermissionTokens: permissionTokens)
            },
            router: router
        ) { client, server in try await body(client, server) }
    }

    private func assertUnauthenticated(
        _ guardHandler: AxiamGuardHandler, _ claims: [String: Any], _ label: String,
        typ: String? = "at+jwt"
    ) async {
        do {
            _ = try await guardHandler(context(claims, typ: typ))
            XCTFail("admitted: \(label)")
        } catch is AuthError {
        } catch {
            XCTFail("\(label): \(error)")
        }
    }

    private func assertDenied(_ guardHandler: AxiamGuardHandler, _ claims: [String: Any], _ label: String) async {
        do {
            _ = try await guardHandler(context(claims))
            XCTFail("allowed: \(label)")
        } catch is AuthzError {
        } catch {
            XCTFail("\(label): \(error)")
        }
    }

    // MARK: - The audience decision

    func testAGuardRefusesToStartWithoutExactlyOneAudienceDecision() async throws {
        let cases: [(audience: String?, audiences: [String]?, optOut: Bool)] = [
            (nil, nil, false), ("", nil, false), ("  ", nil, false), (nil, [], false), (nil, [""], false),
            (nil, ["axiam:user", " "], false), ("axiam:user", nil, true), (nil, ["a", "b"], true),
            ("axiam:user", ["axiam:m2m"], false),
        ]
        for config in cases {
            try await guarded(audience: config.audience, audiences: config.audiences, optOut: config.optOut) { client, server in
                for build in [{ _ = try client.makeAuthenticator() }, { _ = try client.makeGuards() }] {
                    XCTAssertThrowsError(try build(), "\(config)") { error in
                        guard let network = error as? NetworkError, network.isValidation else {
                            return XCTFail("not a configuration error: \(error)")
                        }
                        if config.audiences == nil || config.audience == nil {
                            XCTAssertTrue(network.message.contains("expectedAudience"), network.message)
                            XCTAssertTrue(network.message.contains("acceptAnyTenantAudience"), network.message)
                        }
                    }
                }
                XCTAssertTrue(server.state.requests.isEmpty)
            }
        }
    }

    func testEitherOfTwoAudiencesIsAdmittedAndAThirdIsNot() async throws {
        try await guarded(audience: nil, audiences: ["axiam:user", "axiam:m2m"]) { client, _ in
            let auth = try client.makeGuards().requireAuth()
            _ = try await auth(context(claims()))
            _ = try await auth(context(claims(["aud": ["x", "axiam:m2m"]])))
            await assertUnauthenticated(auth, claims(["aud": "other"]), "third audience")
        }
    }

    func testBothFormsNamingOneSetAreAccepted() async throws {
        try await guarded(audience: "axiam:user", audiences: ["axiam:user"]) { client, _ in
            _ = try await client.makeGuards().requireAuth()(context(claims()))
        }
    }

    func testTheOptOutRelaxesTheAudienceAndNothingElse() async throws {
        try await guarded(audience: nil, optOut: true) { client, _ in
            let auth = try client.makeGuards().requireAuth()
            _ = try await auth(context(claims(["aud": "anything"])))
            await assertUnauthenticated(auth, claims(["tenant_id": "other"]), "another tenant")
            await assertUnauthenticated(auth, claims(["exp": 1]), "expired")
            await assertUnauthenticated(auth, claims(), "typ JWT", typ: "JWT")
            await assertUnauthenticated(auth, claims(["permissions": [entry()]]), "RPT")
        }
    }

    /// §28.5: a metadata URL names one resource, so several audiences are refused.
    func testAMetadataURLWithSeveralAudiencesIsRefused() throws {
        XCTAssertThrowsError(try AxiamConfig(
            baseURL: URL(string: "https://iam.example.com")!, tenantID: Self.tenant,
            expectedAudiences: ["https://mcp.example.com/mcp", "axiam:user"],
            resourceMetadataUrl: "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"))
    }

    func testRequireAccessWithAnEmptySubjectMakesNoCheck() async throws {
        try await guarded { client, server in
            let access = try client.makeGuards().requireAccess("read", resource: Self.resourceID)
            await assertUnauthenticated(access, claims(["sub": ""]), "empty subject")
            XCTAssertTrue(server.state.requests.allSatisfy { $0.uri.hasSuffix("/oauth2/jwks") })
        }
    }

    // MARK: - Rule 14

    func testAPermissionTokenIsRefusedByDefaultWhateverTheClaimHolds() async throws {
        let values: [Any] = [[entry()], [Any](), NSNull(), "read", [["resource_id": 1]]]
        for optOut in [false, true] {
            try await guarded(audience: optOut ? nil : "axiam:user", optOut: optOut) { client, _ in
                let auth = try client.makeGuards().requireAuth()
                for value in values {
                    await assertUnauthenticated(auth, claims(["permissions": value]), "\(value)")
                }
            }
        }
    }

    func testTheOptInAdmitsOnlyAWellFormedClaim() async throws {
        try await guarded(permissionTokens: true) { client, _ in
            let auth = try client.makeGuards().requireAuth()

            let admitted = try await auth(context(claims(["permissions": [entry(exp: Date().timeIntervalSince1970 + 90.5)]])))
            XCTAssertEqual(admitted.permissions?.map(\.resourceID), [Self.resourceID])
            let empty = try await auth(context(claims(["permissions": [Any]()])))
            XCTAssertEqual(empty.permissions, [])
            let expired = try await auth(context(claims(["permissions": [entry(exp: 1)]])))
            XCTAssertEqual(expired.permissions, [], "an expired entry counts as absent")
            let ordinary = try await auth(context(claims()))
            XCTAssertNil(ordinary.permissions)

            let malformed: [Any] = [
                NSNull(), "read", [["resource_id": 1]], [entry(resource: "not-a-uuid")], [entry("read")],
                [entry([1])], [entry(exp: "1")], [entry(exp: -1)], [entry(exp: 1e300)],
                [entry(exp: 253_402_300_800)], [entry(), [String: Any]()],
            ]
            for value in malformed {
                await assertUnauthenticated(auth, claims(["permissions": value]), "\(value)")
            }
            await assertUnauthenticated(
                auth, claims(["permissions": [entry()], "aud": "other"]), "another audience")
        }
    }

    // MARK: - §11.2 rules 12 and 13

    func testRequireAccessStaysInsideThePermissionsAndTheServerStillDecides() async throws {
        for allowed in [true, false] {
            try await guarded(permissionTokens: true, allowed: allowed) { client, server in
                let access = try client.makeGuards().requireAccess("read", resource: Self.resourceID.uppercased())
                let rpt = claims(["permissions": [entry()]])
                if allowed {
                    _ = try await access(context(rpt))
                } else {
                    await assertDenied(access, rpt, "server says no")
                }
                let checks = server.state.requests.filter { $0.uri.hasSuffix("/authz/check") }
                XCTAssertEqual(checks.count, 1)
                XCTAssertTrue(checks.allSatisfy { String(decoding: $0.body, as: UTF8.self).contains(#""subject_id":"user-42""#) })
            }
        }
    }

    func testRequireAccessOutsideThePermissionsIsDeniedWithoutACheck() async throws {
        try await guarded(permissionTokens: true) { client, server in
            let guards = try client.makeGuards()
            let read = guards.requireAccess("read", resource: Self.resourceID)
            await assertDenied(read, claims(["permissions": [entry(["write"])]]), "other action")
            await assertDenied(read, claims(["permissions": [entry(resource: Self.otherID)]]), "other resource")
            await assertDenied(read, claims(["permissions": [entry(exp: 1)]]), "expired entry")
            await assertDenied(read, claims(["permissions": [Any]()]), "no permissions")
            XCTAssertTrue(server.state.requests.filter { $0.uri.hasSuffix("/authz/check") }.isEmpty)
        }
    }

    func testRoleAndScopeHelpersRefuseAPermissionToken() async throws {
        try await guarded(permissionTokens: true) { client, _ in
            let guards = try client.makeGuards()
            let rpt = claims(["permissions": [entry()], "roles": ["admin"], "scope": "admin"])
            await assertDenied(guards.requireRole("admin"), rpt, "role")
            await assertDenied(guards.requireScope("admin"), rpt, "scope")
        }
    }
}
