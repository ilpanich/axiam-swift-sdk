import XCTest
@testable import AxiamSDK

/// CONTRACT.md 1.75 §27.6.1 and §27.9 "one role on several scopes" (RS-1), for both subject
/// kinds a manifest binds.
final class ManifestScopeTests: XCTestCase {
    private typealias Reply = (status: Int, body: String)

    private static let stamp = #""created_at": "2026-08-26T00:00:00Z", "updated_at": "2026-08-26T00:00:00Z", "tenant_id": "\#(ManagementFixture.tenantID)""#

    /// One assignment the subject holds, as `list_roles` answers it.
    private struct Held {
        var resource: String?
        var inherit = true
        var tenantScope: [String]?
        var role = "bbbbbbbb-0000-4000-8000-000000000001"

        var json: String {
            var fields = #""role": {\#(ManifestScopeTests.stamp), "description": "", "id": "\#(role)", "is_global": false, "name": "\#(role)"}, "inherit": \#(inherit)"#
            if let resource { fields += #", "resource_id": "\#(resource)""# }
            if let tenantScope {
                fields += #", "tenant_scope": [\#(tenantScope.map { "\"\($0)\"" }.joined(separator: ","))]"#
            }
            return "{\(fields)}"
        }
    }

    private static func page(_ items: [String]) -> Reply {
        (200, #"{"items": [\#(items.joined(separator: ","))], "total": \#(items.count)}"#)
    }

    /// The reads of one `plan`: resources A and B, the role, the subject, what it holds.
    private static func reads(_ kind: ManifestKind, held: [Held]) -> [Reply] {
        let resources = ["aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002"].map {
            #"{\#(stamp), "id": "\#($0)", "name": "\#($0)", "resource_type": "folder", "metadata": {}}"#
        }
        let role = #"{\#(stamp), "id": "bbbbbbbb-0000-4000-8000-000000000001", "name": "editor", "description": "", "is_global": false}"#
        let subject = kind == .group
            ? #"{\#(stamp), "id": "dddddddd-0000-4000-8000-000000000001", "name": "writers", "description": "", "metadata": {}}"#
            : #"{\#(stamp), "id": "dddddddd-0000-4000-8000-000000000001", "name": "writers", "description": "", "client_id": "c", "status": "Active"}"#
        return [
            page(resources), page([role]), page([subject]),
            (200, "[\(held.map(\.json).joined(separator: ","))]"),
        ]
    }

    private func manifest(_ kind: ManifestKind, _ bindings: [RoleBindingSpec]) -> Manifest {
        Manifest(entities: [
            .init(kind: .resource, key: "a", name: "aaaaaaaa-0000-4000-8000-000000000001", resourceType: "folder"),
            .init(kind: .resource, key: "b", name: "aaaaaaaa-0000-4000-8000-000000000002", resourceType: "folder"),
            .init(kind: .role, key: "editor", name: "editor"),
            .init(kind: kind, key: "writers", name: "writers", roleBindings: bindings),
        ])
    }

    private static func at(_ resource: String?, inherit: Bool = true) -> RoleBindingSpec {
        RoleBindingSpec(role: "editor", resource: resource, inherit: inherit)
    }

    private static let kinds: [ManifestKind] = [.group, .serviceAccount]
    private static let ok: Reply = (204, "")

    private func apply(
        _ kind: ManifestKind, _ bindings: [RoleBindingSpec], held: [Held], writes: [Reply]
    ) async throws -> (ApplyReport, [RoutedRequest]) {
        let (client, transport) = try await ManagementFixture.signedIn(Self.reads(kind, held: held) + writes)
        let before = transport.count
        let report = try await client.manifest.apply(manifest(kind, bindings))
        return (report, Array(transport.requests.dropFirst(before)).filter { $0.method != "GET" })
    }

    private typealias RoutedRequest = ManagementStubTransport.Recorded

    func testThreeScopesOnANewSubjectAreThreeAssignsAndConverge() async throws {
        let bindings = [Self.at("a"), Self.at("b"), Self.at(nil)]
        for kind in Self.kinds {
            let (report, writes) = try await apply(kind, bindings, held: [], writes: [Self.ok, Self.ok, Self.ok])
            XCTAssertTrue(report.isComplete, report.describe.joined(separator: "\n"))
            XCTAssertEqual(writes.map { $0.jsonBody?["resource_id"] as? String }, ["aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002", nil])
            XCTAssertNil(writes.first?.jsonBody?["tenant_scope"])

            let held = [Held(resource: "aaaaaaaa-0000-4000-8000-000000000002"), Held(), Held(resource: "aaaaaaaa-0000-4000-8000-000000000001")]
            let (client, _) = try await ManagementFixture.signedIn(Self.reads(kind, held: held))
            let plan = try await client.manifest.plan(manifest(kind, bindings))
            XCTAssertEqual(plan.bindingChanges.map(\.action), [.unchanged, .unchanged, .unchanged])
        }
    }

    func testMovingAssignsFirstAndARefusedCallLeavesTheOldAssignment() async throws {
        for kind in Self.kinds {
            let held = [Held(resource: "aaaaaaaa-0000-4000-8000-000000000001")]
            let (report, writes) = try await apply(kind, [Self.at("b")], held: held, writes: [Self.ok, Self.ok])
            XCTAssertTrue(report.isComplete, report.describe.joined(separator: "\n"))
            XCTAssertEqual(writes.map(\.method), ["POST", "DELETE"])
            XCTAssertEqual(writes.first?.jsonBody?["resource_id"] as? String, "aaaaaaaa-0000-4000-8000-000000000002")
            XCTAssertTrue(writes.last?.query.contains("resource_id=aaaaaaaa-0000-4000-8000-000000000001") == true)

            let (refused, refusedWrites) = try await apply(
                kind, [Self.at("b")], held: held, writes: [(409, #"{"error":"already_exists"}"#)])
            XCTAssertEqual(refusedWrites.map(\.method), ["POST"], "no unassign after a refused assign")
            XCTAssertEqual(refused.failedBinding?.change.action, .bind)
            XCTAssertTrue(refused.bindingFailure.contains("AXIAM 1.8.0 or later"), refused.bindingFailure)

            let (kept, keptWrites) = try await apply(
                kind, [Self.at("b")], held: held, writes: [Self.ok, (403, #"{"error":"forbidden"}"#)])
            XCTAssertEqual(keptWrites.map(\.method), ["POST", "DELETE"], "no compensating unassign")
            XCTAssertEqual(kept.failedBinding?.change.action, .remove)
            XCTAssertTrue(kept.describe.contains { $0.contains("the assignment remains") })
        }
    }

    func testTheListIsCompleteAndOtherRolesAreLeftAlone() async throws {
        for kind in Self.kinds {
            let held = [
                Held(resource: "aaaaaaaa-0000-4000-8000-000000000002"), Held(resource: "aaaaaaaa-0000-4000-8000-000000000009"), Held(resource: "aaaaaaaa-0000-4000-8000-000000000001"), Held(),
                Held(resource: "aaaaaaaa-0000-4000-8000-000000000001", role: "bbbbbbbb-0000-4000-8000-000000000002"),
            ]
            let (report, writes) = try await apply(kind, [Self.at("b")], held: held, writes: [Self.ok, Self.ok, Self.ok])
            XCTAssertTrue(report.isComplete, report.describe.joined(separator: "\n"))
            XCTAssertEqual(writes.map(\.method), ["DELETE", "DELETE", "DELETE"])
            XCTAssertEqual(
                writes.map { $0.query }, ["", "resource_id=aaaaaaaa-0000-4000-8000-000000000001", "resource_id=aaaaaaaa-0000-4000-8000-000000000009"],
                "tenant-wide first, then by resource id")
            XCTAssertEqual(
                report.appliedBindings.map(\.change.binding.resource), [nil, "a", "aaaaaaaa-0000-4000-8000-000000000009"],
                "an undeclared resource is named by its id")
            XCTAssertTrue(writes.allSatisfy { $0.path.contains("bbbbbbbb-0000-4000-8000-000000000001") })

            // A subject whose roles are omitted is not read and not touched.
            let (client, _) = try await ManagementFixture.signedIn(Array(Self.reads(kind, held: held).prefix(3)))
            let plan = try await client.manifest.plan(manifest(kind, []))
            XCTAssertTrue(plan.bindingChanges.isEmpty)
        }
    }

    func testAChangedInheritIsOneUpdateBesideAnUnchangedScope() async throws {
        for kind in Self.kinds {
            let held = [Held(resource: "aaaaaaaa-0000-4000-8000-000000000001"), Held(resource: "aaaaaaaa-0000-4000-8000-000000000002")]
            let (client, _) = try await ManagementFixture.signedIn(Self.reads(kind, held: held))
            let plan = try await client.manifest.plan(manifest(kind, [Self.at("a", inherit: false), Self.at("b")]))
            XCTAssertEqual(plan.bindingChanges.map(\.action), [.unchanged, .rebind])
        }
    }

    func testANewScopeCarriesTheOneTenantScopeHeldOrThePlanFails() async throws {
        for kind in Self.kinds {
            let same = [Held(resource: "aaaaaaaa-0000-4000-8000-000000000001", tenantScope: ["t1", "t2"]), Held(tenantScope: ["t2", "t1"])]
            let adding = [Self.at("a"), Self.at(nil), Self.at("b")]
            let (report, writes) = try await apply(kind, adding, held: same, writes: [Self.ok])
            XCTAssertTrue(report.isComplete, report.describe.joined(separator: "\n"))
            XCTAssertEqual(writes.first?.jsonBody?["tenant_scope"] as? [String], ["t1", "t2"])

            for different in [
                [Held(resource: "aaaaaaaa-0000-4000-8000-000000000001", tenantScope: ["t1"]), Held(tenantScope: ["t2"])],
                [Held(resource: "aaaaaaaa-0000-4000-8000-000000000001", tenantScope: ["t1"]), Held()],
            ] {
                let (client, transport) = try await ManagementFixture.signedIn(Self.reads(kind, held: different))
                let before = transport.count
                do {
                    _ = try await client.manifest.plan(manifest(kind, adding))
                    XCTFail("expected a ManifestError")
                } catch let error as ManifestError {
                    XCTAssertTrue(error.message.contains("writers"), error.message)
                    XCTAssertTrue(error.message.contains("editor"), error.message)
                }
                XCTAssertTrue(transport.requests.dropFirst(before).allSatisfy { $0.method == "GET" })

                // Only removing needs no choice.
                let (other, _) = try await ManagementFixture.signedIn(Self.reads(kind, held: different))
                let plan = try await other.manifest.plan(manifest(kind, [Self.at("a")]))
                XCTAssertEqual(plan.bindingChanges.map(\.action), [.unchanged, .remove])
            }
        }
    }

    func testAnEmptyTenantScopeTheServerHoldsIsNeverCarriedAsAbsent() async throws {
        for kind in Self.kinds {
            let held = [Held(resource: "aaaaaaaa-0000-4000-8000-000000000001", tenantScope: [])]
            // A new assignment would carry it, and a changed `inherit` would re-make it.
            for wanted in [Self.at("b"), Self.at("a", inherit: false)] {
                let (client, transport) = try await ManagementFixture.signedIn(Self.reads(kind, held: held))
                let before = transport.count
                do {
                    _ = try await client.manifest.apply(manifest(kind, [wanted]))
                    XCTFail("expected a ManifestError")
                } catch let error as ManifestError {
                    XCTAssertTrue(error.message.contains("tenant_scope"), error.message)
                }
                XCTAssertTrue(transport.requests.dropFirst(before).allSatisfy { $0.method == "GET" })
            }
        }
    }

    func testABindingOnAResourceStillToBeCreatedNeverMatchesTheTenantWideOne() async throws {
        for kind in Self.kinds {
            let (client, _) = try await ManagementFixture.signedIn(Self.reads(kind, held: [Held()]))
            let changed = Manifest(entities: manifest(kind, [Self.at("new")]).entities
                + [.init(kind: .resource, key: "new", name: "aaaaaaaa-0000-4000-8000-000000000003", resourceType: "folder")])
            let plan = try await client.manifest.plan(changed)
            XCTAssertEqual(plan.bindingChanges.map(\.action), [.bind, .remove])
        }
    }

    func testTwoSpecsWithOneNaturalNameAreRefusedBeforeAnyRequest() async throws {
        let (client, transport) = try await ManagementFixture.signedIn([])
        let before = transport.count
        for kind in [ManifestKind.role, .group, .serviceAccount] {
            let manifest = Manifest(entities: [
                .init(kind: kind, key: "first", name: "same"),
                .init(kind: kind, key: "second", name: "same"),
            ])
            do {
                _ = try await client.manifest.plan(manifest)
                XCTFail("expected a ManifestError")
            } catch let error as ManifestError {
                for part in ["same", "first", "second"] {
                    XCTAssertTrue(error.message.contains(part), error.message)
                }
            }
        }
        XCTAssertEqual(transport.count, before)
    }

    // MARK: - S2-R6: a 404 on an unassign

    private static let gone: Reply = (404, #"{"error":"not_found","message":"Entity not found: role_assignment with id bbbbbbbb-0000-4000-8000-000000000001"}"#)

    func testA404OnARemoveCountsAsDoneAndTheRunGoesOn() async throws {
        for kind in Self.kinds {
            let held = [Held(resource: "aaaaaaaa-0000-4000-8000-000000000001"), Held(), Held(resource: "aaaaaaaa-0000-4000-8000-000000000002")]
            let (report, writes) = try await apply(kind, [Self.at("b")], held: held, writes: [Self.gone, Self.gone])
            XCTAssertTrue(report.isComplete, report.describe.joined(separator: "\n"))
            XCTAssertEqual(writes.map(\.method), ["DELETE", "DELETE"])
        }
    }

    func testA404OnAnUpdateGoesOnToTheAssign() async throws {
        for kind in Self.kinds {
            let held = [Held(resource: "aaaaaaaa-0000-4000-8000-000000000001")]
            let (report, writes) = try await apply(kind, [Self.at("a", inherit: false)], held: held, writes: [Self.gone, Self.ok])
            XCTAssertTrue(report.isComplete, report.describe.joined(separator: "\n"))
            XCTAssertEqual(writes.map(\.method), ["DELETE", "POST"])
        }
    }

    func testAnUpdateWhoseAssignFailsAfterA404RestoresNothing() async throws {
        for kind in Self.kinds {
            let held = [Held(resource: "aaaaaaaa-0000-4000-8000-000000000001")]
            let (report, writes) = try await apply(
                kind, [Self.at("a", inherit: false)], held: held,
                writes: [Self.gone, (403, #"{"error":"forbidden"}"#), Self.ok])
            XCTAssertEqual(writes.map(\.method), ["DELETE", "POST"])
            XCTAssertEqual(report.failedBinding?.change.action, .rebind)
            XCTAssertNil(report.failedBinding?.restored)
            let failure = try XCTUnwrap(report.bindingFailure)
            XCTAssertTrue(failure.hasSuffix(
                "; the previous assignment was already gone; the subject holds no such binding"), failure)
        }
    }

    func testA404ThatIsNotTheServersOwnFailsTheStep() async throws {
        let bodies = [
            "", "<html>default backend - 404</html>", #"{"error":"no_route"}"#, #"["not_found"]"#,
            #"{"message":"not_found"}"#,
        ]
        for kind in Self.kinds {
            for body in bodies {
                let (removal, removed) = try await apply(
                    kind, [Self.at("a")], held: [Held(resource: "aaaaaaaa-0000-4000-8000-000000000001"), Held()], writes: [(404, body), Self.ok])
                XCTAssertEqual(removal.failedBinding?.change.action, .remove, body)
                XCTAssertEqual(removed.map(\.method), ["DELETE"], body)

                let (update, updated) = try await apply(
                    kind, [Self.at("a", inherit: false)], held: [Held(resource: "aaaaaaaa-0000-4000-8000-000000000001")],
                    writes: [(404, body), Self.ok])
                XCTAssertEqual(update.failedBinding?.change.action, .rebind, body)
                XCTAssertEqual(updated.map(\.method), ["DELETE"], body)
            }
        }
    }

    func testAnyOtherErrorOnAnUnassignIsStillReported() async throws {
        for kind in Self.kinds {
            let held = [Held(resource: "aaaaaaaa-0000-4000-8000-000000000001"), Held()]
            let (report, _) = try await apply(
                kind, [Self.at("a")], held: held, writes: [(403, #"{"error":"forbidden"}"#)])
            XCTAssertEqual(report.failedBinding?.change.action, .remove)
        }
    }

    func testADirectUnassignStillReportsThe404() async throws {
        let (client, _) = try await ManagementFixture.signedIn([Self.gone, Self.gone])
        for call in [
            { try await client.roles.unassignFromGroup(roleID: "bbbbbbbb-0000-4000-8000-000000000001", groupID: "dddddddd-0000-4000-8000-000000000001", resourceID: "aaaaaaaa-0000-4000-8000-000000000001") },
            { try await client.roles.unassignFromServiceAccount(roleID: "bbbbbbbb-0000-4000-8000-000000000001", serviceAccountID: "dddddddd-0000-4000-8000-000000000001", resourceID: "aaaaaaaa-0000-4000-8000-000000000001") },
        ] as [@Sendable () async throws -> Void] {
            do {
                try await call()
                XCTFail("expected a 404")
            } catch AxiamError.authz(let error) {
                XCTAssertEqual(error.managementFailure, .notFound)
            }
        }
    }
}
