import XCTest
@testable import AxiamSDK

/// CONTRACT.md §9 rule 9: a logout waits for a refresh in flight, also while the access token is
/// still valid, and ends the session with what that refresh returned.
final class LogoutDuringRefreshTests: XCTestCase {

    /// Logs in, holds a refresh, starts a logout and releases the refresh once the logout has
    /// cleared the client. Returns what had been sent before the release.
    private func logoutDuringRefresh(
        _ transport: GateTransport, answer: GateTransport.Answer? = nil
    ) async throws -> (before: [String], outcome: Result<Void, Error>) {
        let config = try AxiamConfig(
            baseURL: URL(string: "http://127.0.0.1")!, tenantSlug: "acme", orgSlug: "globex")
        let client = AxiamClient(config: config, transport: transport)
        _ = try await client.login(email: "a@b.c", password: "pw")
        if let answer { transport.answer("/auth/refresh", answer) }
        let gate = transport.hold("/auth/refresh")
        let refresh = Task { try await client.refresh() }
        await gate.arrived.wait()
        let logout = Task { try await client.logout() }
        while await client._cookieCount() != 0 { await Task.yield() }
        let before = transport.authPaths
        gate.release.signal()
        let outcome = await logout.result
        _ = await refresh.result
        return (before, outcome)
    }

    func testALogoutWithAValidAccessTokenWaitsForTheRunningRefresh() async throws {
        let transport = GateTransport()
        let run = try await logoutDuringRefresh(transport)
        XCTAssertEqual(run.before, ["login", "refresh"], "nothing is sent while the refresh runs")
        try run.outcome.get()
        XCTAssertEqual(transport.authPaths, ["login", "refresh", "logout"])
        XCTAssertEqual(transport.header("X-CSRF-Token", last: "/auth/logout"), "csrf-1r")
    }

    /// A refresh that fails, or is refused, leaves the access token held: the logout is still sent.
    func testAfterAFailedRunningRefreshTheLogoutIsStillSentOnce() async throws {
        for (label, answer) in [("500", GateTransport.Answer.status(500)), ("network", .dropped),
                                ("401", .status(401))] {
            let transport = GateTransport()
            let run = try await logoutDuringRefresh(transport, answer: answer)
            XCTAssertNoThrow(try run.outcome.get(), label)
            XCTAssertEqual(transport.authPaths, ["login", "refresh", "logout"], label)
            XCTAssertEqual(transport.header("X-CSRF-Token", last: "/auth/logout"), "csrf-1", label)
        }
    }
}
