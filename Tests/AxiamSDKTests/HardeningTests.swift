import Foundation
import XCTest

@testable import AxiamSDK

/// TA-54: the hardening entries of the supplementary audit that concern this SDK.
final class HardeningTests: XCTestCase {
    /// `é` composed and decomposed: equal to Swift's `==`, different bytes.
    private let composed = "caf\u{E9}"
    private let decomposed = "cafe\u{301}"

    func testNamesAreComparedByteForByte() throws {
        XCTAssertEqual(composed, decomposed)
        XCTAssertThrowsError(
            try AxiamRequestAuthenticator.assertTenant(
                tokenTenant: composed, configured: [decomposed]))
        XCTAssertThrowsError(
            try AxiamRequestAuthenticator.assertIssuer(composed, expected: decomposed))
        XCTAssertThrowsError(
            try AxiamRequestAuthenticator.assertAudience(
                .single(composed), expected: [decomposed]))
        XCTAssertFalse([composed].sharesBytes(with: [decomposed]))
    }

    func testOnlyAWellKnownMetadataPathIsExempted() {
        let wellKnown = "/.well-known/oauth-protected-resource"
        let cases: [(url: String, exempt: String?)] = [
            ("https://api.example.test" + wellKnown, wellKnown),
            ("https://api.example.test" + wellKnown + "/mcp", wellKnown + "/mcp"),
            ("https://api.example.test/admin", nil),
            ("https://api.example.test", nil),
            ("https://api.example.test" + wellKnown + "-extra", nil),
        ]
        for item in cases {
            let challenges = McpChallenges(resourceMetadataUrl: item.url)
            XCTAssertEqual(challenges.metadataPath, item.exempt, item.url)
            XCTAssertTrue(challenges.noCredential.contains(item.url), "still announced")
        }
    }

    func testAnExpiredJtiIsForgottenAndALiveOneIsNot() {
        let store = InMemoryDpopJtiStore()
        XCTAssertTrue(store.claim("live", expiresAt: Date().addingTimeInterval(600)))
        for index in 0..<2000 {
            XCTAssertTrue(store.claim("old-\(index)", expiresAt: Date().addingTimeInterval(-1)))
        }
        XCTAssertFalse(store.claim("live", expiresAt: Date().addingTimeInterval(600)))
    }

    /// A key is unique within its kind only: a role and a group may both be "admins".
    func testAManifestKeyUsedByTwoKindsResolvesPerKind() async throws {
        let tenant = ManagementFixture.tenantID
        let roleID = "11111111-2222-4333-8444-000000000001"
        let groupID = "11111111-2222-4333-8444-000000000002"
        let stamps = #""created_at": "2026-08-26T00:00:00Z", "updated_at": "2026-08-26T00:00:00Z""#
        let (client, transport) = try await ManagementFixture.signedIn([
            (200, #"{"items": [], "total": 0}"#),
            (200, #"{"items": [], "total": 0}"#),
            (201, """
                {\(stamps), "description": "", "id": "\(roleID)", "is_global": false, \
                "name": "admins", "tenant_id": "\(tenant)"}
                """),
            (201, """
                {\(stamps), "description": "", "id": "\(groupID)", "metadata": {}, \
                "name": "admins", "tenant_id": "\(tenant)"}
                """),
            (204, ""),
        ])
        let report = try await client.manifest.apply(Manifest(entities: [
            ManifestEntity(
                kind: .group, key: "admins", name: "admins",
                roleBindings: [RoleBindingSpec(role: "admins")]),
            ManifestEntity(kind: .role, key: "admins", name: "admins"),
        ]))
        XCTAssertTrue(report.isComplete, report.describe.joined(separator: "\n"))
        let bound = try XCTUnwrap(transport.last)
        XCTAssertTrue(bound.url.path.contains(roleID), bound.url.path)
        XCTAssertEqual(bound.jsonBody?["group_id"] as? String, groupID)
    }
}
