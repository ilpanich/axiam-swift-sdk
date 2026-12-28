import XCTest
@testable import AxiamSDK

/// CONTRACT.md §27.4 rule 4 against a server that clamps every page to 200 rows, as AXIAM does.
final class PagingCapTests: XCTestCase {

    /// 900 roles, alternating between `ada-` and `bob-`.
    private static let names = (0..<900).map { ($0 % 2 == 0 ? "ada-" : "bob-") + String($0) }

    private final class CappingTransport: HTTPTransport, @unchecked Sendable {
        private let names: [String]
        private let lock = NSLock()
        private var asked: [Int] = []
        /// The offset of every page request, in order.
        var offsets: [Int] { lock.locked { asked } }

        init(_ names: [String] = PagingCapTests.names) { self.names = names }

        func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval) async throws -> HTTPResponseData {
            if spec.url.path.hasSuffix("/auth/login") {
                return HTTPResponseData(
                    status: 200, headers: [TestKit.sessionCookie],
                    body: TestResponse.jsonBody(TestKit.loginSuccessBody()))
            }
            let query = URLComponents(url: spec.url, resolvingAgainstBaseURL: false)?.queryItems ?? []
            func value(_ name: String) -> String? { query.first { $0.name == name }?.value }
            let offset = Int(value("offset") ?? "") ?? 0
            let limit = min(Int(value("limit") ?? "") ?? 50, 200)
            lock.locked { asked.append(offset) }
            let term = value("search")
            let matched = names.filter { term == nil || $0.contains(term!) }
            let items = matched.dropFirst(offset).prefix(limit).map {
                #"{"id":"\#($0)","name":"\#($0)","description":"","is_global":false,"tenant_id":"t","#
                    + #""created_at":"2026-08-26T00:00:00Z","updated_at":"2026-08-26T00:00:00Z"}"#
            }
            return HTTPResponseData(
                status: 200, headers: [],
                body: Data(#"{"items":[\#(items.joined(separator: ","))],"total":\#(matched.count)}"#.utf8))
        }

        func shutdown() async throws {}
    }

    /// As `GET /api/v1/organizations` does: the offset is ignored and the same row comes back.
    /// It stops answering after five requests, so that a walk with no end fails and does not hang.
    private final class OffsetIgnoringTransport: HTTPTransport, @unchecked Sendable {
        private let lock = NSLock()
        private var served = 0
        var requests: Int { lock.locked { served } }

        func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval) async throws -> HTTPResponseData {
            if spec.url.path.hasSuffix("/auth/login") {
                return HTTPResponseData(
                    status: 200, headers: [TestKit.sessionCookie],
                    body: TestResponse.jsonBody(TestKit.loginSuccessBody()))
            }
            let count = lock.locked { () -> Int in served += 1; return served }
            let row = #"{"id":"org-1","name":"acme","slug":"acme","metadata":{},"#
                + #""created_at":"2026-08-26T00:00:00Z","updated_at":"2026-08-26T00:00:00Z"}"#
            let body = count > 5 ? #"{"items":[],"total":1}"# : #"{"items":[\#(row)],"total":1}"#
            return HTTPResponseData(status: 200, headers: [], body: Data(body.utf8))
        }

        func shutdown() async throws {}
    }

    func testAWalkEndsOnceTheTotalHasArrivedThoughTheServerIgnoresTheOffset() async throws {
        let config = try AxiamConfig(
            baseURL: URL(string: "https://iam.example.com")!,
            tenantID: ManagementFixture.tenantID, orgID: ManagementFixture.orgID)
        let transport = OffsetIgnoringTransport()
        let client = AxiamClient(config: config, transport: transport)
        _ = try await client.login(email: "a@b.c", password: testPassword)

        let organizations = try await client.organizations.listAll().collect()

        XCTAssertEqual(organizations.map(\.id), ["org-1"])
        XCTAssertEqual(transport.requests, 1)
    }

    private func signedIn(_ transport: CappingTransport = CappingTransport()) async throws -> AxiamClient {
        let config = try AxiamConfig(
            baseURL: URL(string: "https://iam.example.com")!,
            tenantID: ManagementFixture.tenantID, orgID: ManagementFixture.orgID)
        let client = AxiamClient(config: config, transport: transport)
        _ = try await client.login(email: "a@b.c", password: testPassword)
        return client
    }

    func testAutoPagingWithALimitAboveTheCapReturnsEveryRowOnce() async throws {
        let client = try await signedIn()
        let names = try await client.roles.listAll(page: PageRequest(limit: 500)).collect().map(\.name)
        XCTAssertEqual(names, Self.names)
    }

    /// §27.9: `limit` 500 against the cap of 200, 450 rows: three requests, none by the limit asked for.
    func testAWalkAdvancesByTheRowsReceivedAndStopsAtTheTotal() async throws {
        let transport = CappingTransport(Array(Self.names.prefix(450)))
        let client = try await signedIn(transport)
        let names = try await client.roles.listAll(page: PageRequest(limit: 500)).collect().map(\.name)
        XCTAssertEqual(transport.offsets, [0, 200, 400])
        XCTAssertEqual(names, Array(Self.names.prefix(450)))
    }

    func testASearchedAutoPagingWalkReturnsEveryMatchOnce() async throws {
        let client = try await signedIn()
        let page = PageRequest(limit: 500, search: "ada")
        let names = try await client.roles.listAll(page: page).collect().map(\.name)
        XCTAssertEqual(names, Self.names.filter { $0.contains("ada") })
    }

    func testAManualWalkOverNextRequestReturnsEveryRowOnce() async throws {
        let client = try await signedIn()
        for term in [nil, "bob"] as [String?] {
            var request = PageRequest(limit: 500, search: term)
            var names: [String] = []
            while true {
                let batch = try await client.roles.list(page: request)
                if batch.isEmpty { break }
                names += batch.items.map(\.name)
                request = batch.nextRequest
            }
            XCTAssertEqual(names, Self.names.filter { term == nil || $0.contains(term!) })
        }
    }

    func testThePlanSeesARowPastTheCap() async throws {
        let client = try await signedIn()
        let plan = try await client.manifest.plan(Manifest(entities: [
            .init(kind: .role, key: "r", name: "bob-899"),
        ]))
        XCTAssertEqual(plan.changes.map(\.action), [.unchanged])
    }
}
