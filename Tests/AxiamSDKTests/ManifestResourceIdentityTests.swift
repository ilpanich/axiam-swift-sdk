import XCTest
@testable import AxiamSDK

/// CONTRACT.md §27.6 rule 2: a resource's natural key is its name within its parent.
final class ManifestResourceIdentityTests: XCTestCase {

    private static func row(_ id: String, _ name: String, parent: String? = nil) -> String {
        let parentField = parent.map { #", "parent_id": "\#($0)""# } ?? ""
        return #"{"created_at": "2026-08-26T00:00:00Z", "updated_at": "2026-08-26T00:00:00Z", "#
            + #""tenant_id": "t", "metadata": {}, "resource_type": "folder", "#
            + #""id": "\#(id)", "name": "\#(name)"\#(parentField)}"#
    }

    private static func page(_ rows: [String]) -> (status: Int, body: String) {
        (200, #"{"items": [\#(rows.joined(separator: ","))], "total": \#(rows.count)}"#)
    }

    private func plan(_ rows: [String], _ entities: [ManifestEntity]) async throws -> ManagementPlan {
        let (client, _) = try await ManagementFixture.signedIn([Self.page(rows)])
        return try await client.manifest.plan(Manifest(entities: entities))
    }

    private static func resource(_ key: String, _ name: String, in parent: String? = nil) -> ManifestEntity {
        ManifestEntity(kind: .resource, key: key, name: name, resourceType: "folder", dependsOn: parent)
    }

    func testSameNamedResourcesAreToldApartByParent() async throws {
        let plan = try await plan(
            [Self.row("a", "alpha"), Self.row("b", "beta"),
             Self.row("a-docs", "docs", parent: "a"), Self.row("b-docs", "docs", parent: "b")],
            [Self.resource("a", "alpha"), Self.resource("b", "beta"),
             Self.resource("ad", "docs", in: "a"), Self.resource("bd", "docs", in: "b")])
        let ids = Dictionary(uniqueKeysWithValues: plan.changes.map { ($0.entity.key, $0.id) })
        XCTAssertEqual(ids["ad"], "a-docs")
        XCTAssertEqual(ids["bd"], "b-docs")
    }

    func testANamesakeUnderAnotherParentIsNotAMatch() async throws {
        let plan = try await plan(
            [Self.row("a", "alpha"), Self.row("b", "beta"), Self.row("b-docs", "docs", parent: "b")],
            [Self.resource("a", "alpha"), Self.resource("ad", "docs", in: "a"), Self.resource("top", "docs")])
        let actions = Dictionary(uniqueKeysWithValues: plan.changes.map { ($0.entity.key, $0.action) })
        XCTAssertEqual(actions["ad"], .create)
        XCTAssertEqual(actions["top"], .create)
    }

    func testAChildOfAParentStillToBeCreatedIsACreate() async throws {
        let plan = try await plan(
            [Self.row("root-docs", "docs")],
            [Self.resource("new", "new"), Self.resource("child", "docs", in: "new")])
        XCTAssertEqual(plan.changes.map(\.action), [.create, .create])
    }

    func testTwoResourcesOfOneNameUnderOneParentAreRefused() async throws {
        do {
            _ = try await plan(
                [Self.row("x", "docs"), Self.row("y", "docs")], [Self.resource("d", "docs")])
            XCTFail("plan picked one of two resources")
        } catch let error as ManifestError {
            XCTAssertTrue("\(error)".contains("docs"), "\(error)")
        }
    }
}
