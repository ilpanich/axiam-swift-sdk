import Foundation
import XCTest
@testable import AxiamSDK

/// §19: every `requestStart` has its `requestEnd`, the replay after a `401` included.
final class ManagementReplayTelemetryTests: XCTestCase {
    func testAReplayThatThrowsStillEndsItsAttempt() async throws {
        let recorder = EventRecorder()
        let transport = ReplayFailingTransport()
        let config = try AxiamConfig(
            baseURL: try XCTUnwrap(URL(string: "https://iam.example.com")),
            tenantID: ManagementFixture.tenantID, orgID: ManagementFixture.orgID,
            telemetryHook: recorder.hook)
        let client = AxiamClient(config: config, transport: transport)
        _ = try await client.login(email: "admin@acme.test", password: UUID().uuidString)
        let before = recorder.kinds.count

        do {
            _ = try await client.roles.get(roleID: UUID().uuidString)
            XCTFail("the replay fails")
        } catch AxiamError.network {}

        let kinds = recorder.kinds.dropFirst(before)
        XCTAssertEqual(kinds.filter { $0 == "start" }.count, 2)
        XCTAssertEqual(kinds.filter { $0 == "end" }.count, 2)
    }
}

/// Answers the first management call `401`, the refresh with a session, and drops the replay.
private final class ReplayFailingTransport: HTTPTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0

    func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval) async throws -> HTTPResponseData {
        let path = spec.url.path
        if path.hasSuffix("/auth/login") || path.hasSuffix("/auth/refresh") {
            return HTTPResponseData(
                status: 200,
                headers: [("Content-Type", "application/json"), ("X-CSRF-Token", "csrf-1"), TestKit.sessionCookie],
                body: TestResponse.jsonBody(TestKit.loginSuccessBody()))
        }
        let call = lock.withLock { calls += 1; return calls }
        if call == 1 { return HTTPResponseData(status: 401, headers: [], body: Data()) }
        throw AxiamError.network(NetworkError("dropped"))
    }

    func shutdown() async throws {}
}
