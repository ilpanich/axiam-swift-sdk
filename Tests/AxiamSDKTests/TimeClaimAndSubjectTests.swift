import XCTest
@testable import AxiamSDK

/// CONTRACT.md 1.75 §10.1 "Time claims" and the required non-empty subject, on the access, ID and
/// logout token paths. (The SET and DPoP paths are covered beside their own tests, the permission
/// entry's `exp` in ``GuardAudienceAndRptTests``.)
final class TimeClaimAndSubjectTests: XCTestCase {
    private static let tenant = "tenant-uuid-1"
    private static let issuer = "https://op.example"
    private let signer = TestSigner()

    /// Every value that is not a time: wrong types, out of range, and integers a conversion or a
    /// multiplication by 1000 would wrap.
    private static var notTimes: [Any] { [
        "1", NSNull(), true, -1, -1.5, 253_402_300_800, 9_007_199_254_740_992, Int.max, 1e300,
    ] }

    private func withOidcClient(
        _ body: (AxiamClient, OidcConfiguration) async throws -> Void
    ) async throws {
        let jwks = try JSONSerialization.data(withJSONObject: signer.jwksJSON())
        let document = try JSONDecoder().decode(OidcConfiguration.self, from: Data("""
            {"issuer":"\(Self.issuer)","authorization_endpoint":"\(Self.issuer)/a",
             "token_endpoint":"\(Self.issuer)/t","jwks_uri":"\(Self.issuer)/j"}
            """.utf8))
        try await withClient(
            makeConfig: {
                try AxiamConfig(
                    baseURL: URL(string: "http://127.0.0.1:\($0)")!, tenantID: Self.tenant,
                    expectedAudience: "axiam:user", oidcClientID: "rp")
            },
            router: { _, _ in TestResponse(status: 200, body: jwks) }
        ) { client, _ in try await body(client, document) }
    }

    private func rawToken(_ claims: [String: Any], _ name: String, literal: String) -> String {
        var marked = claims
        marked[name] = "@"
        let json = String(decoding: try! JSONSerialization.data(withJSONObject: marked), as: UTF8.self)
        return signer.makeJWT(payload: Data(json.replacingOccurrences(of: "\"@\"", with: literal).utf8))
    }

    func testAccessTokenTimeClaimsAreRangeChecked() async throws {
        let now = Date().timeIntervalSince1970
        let claims: [String: Any] = [
            "sub": "u", "tenant_id": Self.tenant, "aud": "axiam:user", "exp": now + 600,
        ]
        try await withOidcClient { client, _ in
            let auth = try client.makeAuthenticator()
            func admits(_ token: String) async -> Bool {
                let context = AxiamRequestContext(headers: ["Authorization": "Bearer \(token)"])
                return (try? await auth.authenticate(context)) != nil
            }
            for name in ["exp", "nbf", "iat"] {
                for value in Self.notTimes {
                    let token = signer.makeJWT(claims: claims.merging([name: value]) { $1 })
                    let admitted = await admits(token)
                    XCTAssertFalse(admitted, "\(name) \(value)")
                }
                let overflow = await admits(rawToken(claims, name, literal: "1e400"))
                XCTAssertFalse(overflow, "\(name) 1e400")
            }
            let fractions = claims.merging(["exp": now + 600.5, "nbf": now - 10.5, "iat": now - 10.5]) { $1 }
            let admitted = await admits(signer.makeJWT(claims: fractions))
            XCTAssertTrue(admitted)
        }
    }

    func testIDTokenTimeClaimsAndSubject() async throws {
        let now = Date().timeIntervalSince1970
        let claims: [String: Any] = [
            "iss": Self.issuer, "aud": "rp", "sub": "u", "iat": now - 1.5, "exp": now + 600.5,
        ]
        try await withOidcClient { client, document in
            func accepts(_ claims: [String: Any]) async -> Bool {
                (try? await client.validateIdToken(
                    signer.makeIDToken(claims: claims), document: document, expectedNonce: nil)) != nil
            }
            let good = await accepts(claims)
            XCTAssertTrue(good, "fractions are times")
            for name in ["exp", "nbf", "iat"] {
                for value in Self.notTimes {
                    let accepted = await accepts(claims.merging([name: value]) { $1 })
                    XCTAssertFalse(accepted, "\(name) \(value)")
                }
            }
            for subject: Any? in [nil, "", 7, NSNull()] {
                var bad = claims
                bad["sub"] = subject
                let accepted = await accepts(bad)
                XCTAssertFalse(accepted, "sub \(String(describing: subject))")
            }
        }
    }

    func testLogoutTokenTimeClaimsAndSubject() async throws {
        let now = Date().timeIntervalSince1970
        let claims: [String: Any] = [
            "iss": Self.issuer, "aud": "rp", "sub": "u", "sid": "s", "iat": now - 1.5, "exp": now + 100.5,
            "events": ["http://schemas.openid.net/event/backchannel-logout": [String: String]()],
        ]
        try await withOidcClient { client, document in
            func accepts(_ claims: [String: Any]) async -> Bool {
                (try? await client.verifyLogoutToken(
                    signer.makeLogoutToken(claims: claims), configuration: document)) != nil
            }
            let good = await accepts(claims)
            XCTAssertTrue(good)
            for name in ["exp", "nbf", "iat"] {
                for value in Self.notTimes {
                    let accepted = await accepts(claims.merging([name: value]) { $1 })
                    XCTAssertFalse(accepted, "\(name) \(value)")
                }
            }
            let future = await accepts(claims.merging(["nbf": now + 3600]) { $1 })
            XCTAssertFalse(future, "a nbf an hour ahead")
            let past = await accepts(claims.merging(["nbf": now - 10]) { $1 })
            XCTAssertTrue(past)
            for name in ["sub", "sid"] {
                for value: Any in ["", 7, NSNull()] {
                    let accepted = await accepts(claims.merging([name: value]) { $1 })
                    XCTAssertFalse(accepted, "\(name) \(value)")
                }
                var without = claims
                without[name] = nil
                let accepted = await accepts(without)
                XCTAssertTrue(accepted, "the other one still names the session or user")
            }
        }
    }
}
