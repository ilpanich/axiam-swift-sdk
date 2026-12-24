import XCTest
@testable import AxiamSDK

/// CONTRACT.md 1.75 §9 rules 8 and 9: a request belongs to the session it was sent under, and a
/// logout clears the client's own credentials whatever the server answers.
final class SessionBoundaryTests: XCTestCase {

    private func makeClient(_ transport: SessionTransport) throws -> AxiamClient {
        AxiamClient(config: try TestKit.makeConfig(port: 0), transport: transport)
    }

    private func assertAuthError(
        _ label: String, _ operation: () async throws -> Void
    ) async {
        do {
            try await operation()
            XCTFail("\(label): expected AuthError")
        } catch AxiamError.auth {
        } catch {
            XCTFail("\(label): \(error)")
        }
    }

    // MARK: - §9 rule 8: a late 401 is not replayed under another session

    func testALate401AfterAnotherLoginIsNeitherRefreshedNorReplayed() async throws {
        let calls: [(String, @Sendable (AxiamClient) async throws -> Void)] = [
            ("checkAccess", { _ = try await $0.checkAccess("read", resource: "r") }),
            ("batchCheck", { _ = try await $0.batchCheck([AccessCheck(action: "read", resource: "r")]) }),
            ("management", { _ = try await $0.roles.create(body: CreateRoleRequest(description: "", isGlobal: false, name: "n")) }),
        ]
        for (label, call) in calls {
            let transport = SessionTransport(holdFirst: true, heldStatus: 401)
            let client = try makeClient(transport)
            _ = try await client.login(email: "a@b.c", password: "pw")
            let pending = Task { try await call(client) }
            await transport.held.wait()
            _ = try await client.login(email: "b@b.c", password: "pw")
            transport.release.signal()

            await assertAuthError(label) { try await pending.value }
            XCTAssertEqual(transport.others, 1, "\(label): exactly one POST arrives")
            XCTAssertEqual(transport.refreshes, 0, label)
            let cookie = await client._cookieValue("axiam_access")
            XCTAssertEqual(cookie, "login-2", "\(label): B's session is untouched")
            let csrf = await client._csrfToken()
            XCTAssertEqual(csrf, "csrf-login-2", label)
            try await client.close()
        }
    }

    /// Neither does a §16 retry after a 503.
    func testARetryAfterAnotherLoginIsNotSent() async throws {
        let transport = SessionTransport(holdFirst: true, heldStatus: 503)
        let client = try makeClient(transport)
        await client._setRetryTestSeams(jitter: { 0 }, sleep: { _ in })
        _ = try await client.login(email: "a@b.c", password: "pw")
        let pending = Task { _ = try await client.checkAccess("read", resource: "r") }
        await transport.held.wait()
        _ = try await client.login(email: "b@b.c", password: "pw")
        transport.release.signal()

        await assertAuthError("retry") { try await pending.value }
        XCTAssertEqual(transport.others, 1)
    }

    // MARK: - §9 rule 9: logout clears, whatever the answer

    func testLogoutClearsTheCredentialsAndLaterCallsMakeNoRequest() async throws {
        for answer in [SessionTransport.Logout.noContent, .serverError, .timeout] {
            let transport = SessionTransport(logout: answer)
            let client = try makeClient(transport)
            _ = try await client.login(email: "a@b.c", password: "pw")
            do {
                try await client.logout()
                XCTAssertEqual(answer, .noContent, "a failed logout surfaces its error")
            } catch {
                XCTAssertNotEqual(answer, .noContent, "\(error)")
            }

            let cookies = await client._cookieCount()
            XCTAssertEqual(cookies, 0, "\(answer)")
            let csrf = await client._csrfToken()
            XCTAssertNil(csrf, "\(answer)")
            let before = transport.total
            await assertAuthError("checkAccess") { _ = try await client.checkAccess("read", resource: "r") }
            await assertAuthError("batchCheck") {
                _ = try await client.batchCheck([AccessCheck(action: "read", resource: "r")])
            }
            await assertAuthError("refresh") { try await client.refresh() }
            await assertAuthError("mfaEnroll") { _ = try await client.mfaEnroll() }
            await assertAuthError("webauthnRegisterStart") { _ = try await client.webauthnRegisterStart() }
            await assertAuthError("listMyProviderLinks") { _ = try await client.listMyProviderLinks() }
            await assertAuthError("resendOwnVerification") { try await client.resendOwnVerification() }
            await assertAuthError("management") { _ = try await client.roles.list() }
            XCTAssertEqual(transport.total, before, "\(answer): no wire call")

            // A new login works as before.
            _ = try await client.login(email: "a@b.c", password: "pw")
            _ = try await client.checkAccess("read", resource: "r")
        }
    }

    /// The access cookie lives only as long as the token: once it is gone from the jar the
    /// refresh cookie still renews the session.
    func testAnExpiredAccessCookieIsStillRefreshed() async throws {
        let transport = SessionTransport(accessMaxAge: 0, rejectFirst: true)
        let client = try makeClient(transport)
        _ = try await client.login(email: "a@b.c", password: "pw")
        _ = try await client.checkAccess("read", resource: "r")
        XCTAssertEqual(transport.refreshes, 1)
        XCTAssertEqual(transport.others, 2)
    }
}

/// Logins answer with numbered cookies and CSRF tokens; every other call can be held.
private final class SessionTransport: HTTPTransport, @unchecked Sendable {
    enum Logout: Sendable { case noContent, serverError, timeout }

    let held = ProbeLatch()
    let release = ProbeLatch()
    private let lock = NSLock()
    private var logins = 0
    private var counts = (total: 0, refreshes: 0, others: 0)
    private let holdFirst: Bool
    private let heldStatus: Int
    private let logout: Logout
    private let accessMaxAge: Int?
    private let rejectFirst: Bool

    init(
        holdFirst: Bool = false, heldStatus: Int = 401, logout: Logout = .noContent,
        accessMaxAge: Int? = nil, rejectFirst: Bool = false
    ) {
        self.holdFirst = holdFirst
        self.heldStatus = heldStatus
        self.logout = logout
        self.accessMaxAge = accessMaxAge
        self.rejectFirst = rejectFirst
    }

    var total: Int { lock.locked { counts.total } }
    var refreshes: Int { lock.locked { counts.refreshes } }
    var others: Int { lock.locked { counts.others } }

    func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval) async throws -> HTTPResponseData {
        lock.locked { counts.total += 1 }
        let path = spec.url.path
        if path.hasSuffix("/auth/login") {
            let n = lock.locked { () -> Int in logins += 1; return logins }
            let age = accessMaxAge.map { "; Max-Age=\($0)" } ?? ""
            let body = (try? JSONSerialization.data(withJSONObject: TestKit.loginSuccessBody())) ?? Data()
            return HTTPResponseData(
                status: 200,
                headers: [
                    ("Set-Cookie", "axiam_access=login-\(n); Path=/\(age)"),
                    ("Set-Cookie", "axiam_refresh=r-\(n); Path=/api/v1/auth/refresh"),
                    ("X-CSRF-Token", "csrf-login-\(n)"),
                ],
                body: body)
        }
        if path.hasSuffix("/auth/logout") {
            switch logout {
            case .noContent: return HTTPResponseData(status: 204, headers: [], body: Data())
            case .serverError: return HTTPResponseData(status: 500, headers: [], body: Data())
            case .timeout: throw AxiamError.network(NetworkError("timed out"))
            }
        }
        if path.hasSuffix("/auth/refresh") {
            lock.locked { counts.refreshes += 1 }
            return HTTPResponseData(status: 200, headers: [], body: Data("{}".utf8))
        }
        let n = lock.locked { () -> Int in counts.others += 1; return counts.others }
        if holdFirst, n == 1 {
            held.signal()
            await release.wait()
            return HTTPResponseData(
                status: heldStatus, headers: [("X-CSRF-Token", "csrf-stale")], body: Data())
        }
        if rejectFirst, n == 1 { return HTTPResponseData(status: 401, headers: [], body: Data()) }
        return HTTPResponseData(status: 200, headers: [], body: Data(#"{"allowed": true, "results": []}"#.utf8))
    }

    func shutdown() async throws {}
}
