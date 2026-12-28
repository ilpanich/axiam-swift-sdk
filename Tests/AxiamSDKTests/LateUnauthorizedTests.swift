import XCTest
@testable import AxiamSDK

/// CONTRACT.md §9 rule 6(d), required test: a `401` that arrives after another refresh has
/// replaced the access token is answered with a replay, not with a second refresh.
final class LateUnauthorizedTests: XCTestCase {

    private func run(
        _ suffix: String, ok: GateTransport.Answer,
        _ call: @escaping @Sendable (AxiamClient) async throws -> Void
    ) async throws {
        let transport = GateTransport()
        let config = try AxiamConfig(
            baseURL: URL(string: "http://127.0.0.1")!,
            tenantID: "11111111-1111-4111-8111-111111111111",
            orgID: "11111111-1111-4111-8111-111111111111")
        let client = AxiamClient(config: config, transport: transport)
        _ = try await client.login(email: "a@b.c", password: testPassword)
        transport.answer(suffix, ok)

        transport.answerOnce(suffix, .status(401))
        let gate = transport.hold(suffix)
        let held = Task { try await call(client) }
        await gate.arrived.wait()
        try await client.refresh()
        gate.release.signal()
        try await held.value
        XCTAssertEqual(transport.count("/auth/refresh"), 1, "no second refresh")
        XCTAssertEqual(transport.count(suffix), 2, "replayed once")

        // A 401 that refuses the current token, and an explicit refresh, each make one.
        transport.answerOnce(suffix, .status(401))
        try await call(client)
        XCTAssertEqual(transport.count("/auth/refresh"), 2)
        try await client.refresh()
        XCTAssertEqual(transport.count("/auth/refresh"), 3)
    }

    func testALate401OnAnAuthorizationCheckIsReplayedWithoutASecondRefresh() async throws {
        try await run("/authz/check", ok: .body(200, #"{"allowed":true}"#, [])) {
            _ = try await $0.checkAccess("read", resource: "r")
        }
    }

    func testALate401OnAManagementCallIsReplayedWithoutASecondRefresh() async throws {
        try await run("/api/v1/roles", ok: .body(200, #"{"items":[],"total":0}"#, [])) {
            _ = try await $0.roles.list()
        }
    }
}
