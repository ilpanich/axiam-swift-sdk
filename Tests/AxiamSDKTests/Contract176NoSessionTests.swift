import XCTest
import Foundation
@testable import AxiamSDK

/// CONTRACT.md §27.4 rule 1: `platform.health`, `platform.ready` and `privacy.cancelDelete` need no
/// session; every other operation still does.
final class Contract176NoSessionTests: XCTestCase {

    private final class Recording: HTTPTransport, @unchecked Sendable {
        private let lock = NSLock()
        private var seen: [HTTPRequestSpec] = []
        let status: Int

        var headers: [(String, String)] = []
        var statusFor: @Sendable (String) -> Int? = { _ in nil }

        init(status: Int) { self.status = status }

        var requests: [HTTPRequestSpec] { lock.locked { seen } }

        func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval) async throws -> HTTPResponseData {
            lock.locked { seen.append(spec) }
            let path = spec.url.path
            let cookie = path.hasSuffix("/auth/login") ? [TestKit.sessionCookie] : []
            return HTTPResponseData(
                status: statusFor(path) ?? status, headers: headers + cookie,
                body: path.hasSuffix("/auth/login")
                    ? (try? JSONSerialization.data(withJSONObject: TestKit.loginSuccessBody())) ?? Data()
                    : Data("{}".utf8))
        }

        func shutdown() async throws {}
    }

    private static let open: [(path: String, call: @Sendable (AxiamClient) async throws -> Void)] = [
        ("/health", { _ = try await $0.platform.health() }),
        ("/ready", { _ = try await $0.platform.ready() }),
        ("/api/v1/auth/account/delete/cancel", { try await $0.privacy.cancelDelete(token: UUID().uuidString) }),
    ]

    private func client(_ transport: Recording) throws -> AxiamClient {
        AxiamClient(config: try TestKit.makeConfig(port: 0), transport: transport)
    }

    /// The empty object is no health report; what matters is that the request went out.
    func testSentByAClientThatNeverSignedInWithoutACredential() async throws {
        for operation in Self.open {
            let transport = Recording(status: 200)
            let client = try client(transport)
            do {
                try await operation.call(client)
            } catch AxiamError.auth {
                XCTFail("\(operation.path) was refused")
            } catch {}

            XCTAssertEqual(transport.requests.map(\.url.path), [operation.path])
            let names = transport.requests.flatMap { $0.headers.map { $0.0.lowercased() } }
            XCTAssertFalse(names.contains("authorization"))
            XCTAssertFalse(names.contains("cookie"))
        }
    }

    func testA401WithoutASessionStartsNoRefresh() async throws {
        for operation in Self.open {
            let transport = Recording(status: 401)
            let client = try client(transport)
            do {
                try await operation.call(client)
                XCTFail("expected a 401")
            } catch {}

            XCTAssertEqual(transport.requests.map(\.url.path), [operation.path])
        }
    }

    func testAnotherOperationWithoutASessionIsRefusedBeforeTheWire() async throws {
        let transport = Recording(status: 200)
        let client = try client(transport)
        do {
            try await client.privacy.requestExport()
            XCTFail("expected a refusal")
        } catch AxiamError.auth {}

        XCTAssertTrue(transport.requests.isEmpty)
    }

    func testTheAnswerToAnAnonymousCallIsNotAdopted() async throws {
        let transport = Recording(status: 200)
        transport.headers = [
            ("Set-Cookie", "axiam_access=planted; Path=/"),
            ("Set-Cookie", "axiam_refresh=planted; Path=/api/v1/auth/refresh"),
            ("X-CSRF-Token", "planted"),
        ]
        let client = try client(transport)

        _ = try? await client.platform.health()
        _ = try? await client.platform.health()

        let cookies = await client._cookieCount()
        let csrf = await client._csrfToken()
        XCTAssertEqual(cookies, 0)
        XCTAssertNil(csrf)
        let names = transport.requests.flatMap { $0.headers.map { $0.0.lowercased() } }
        XCTAssertFalse(names.contains("cookie"))
        XCTAssertFalse(names.contains("x-csrf-token"))
    }

    /// The session ends during the §16 backoff: the next attempt is refused, not sent bare.
    func testARetryAfterTheSessionEndedIsNotSentWithoutACredential() async throws {
        let transport = Recording(status: 200)
        transport.statusFor = { path in
            if path.hasSuffix("/account/consents") { return 503 }
            return path.hasSuffix("/auth/refresh") ? 401 : nil
        }
        let client = try client(transport)
        _ = try await client.login(email: "a@b.c", password: testPassword)
        await client._setRetryTestSeams(
            jitter: { 0 }, sleep: { _ in _ = try? await client.refresh() })

        do {
            _ = try await client.privacy.listConsents()
            XCTFail("expected a refusal")
        } catch AxiamError.auth {}

        XCTAssertEqual(transport.requests.filter { $0.url.path.hasSuffix("/account/consents") }.count, 1)
    }

    func testAClosedClientStillRefuses() async throws {
        for operation in Self.open {
            let transport = Recording(status: 200)
            let client = try client(transport)
            try await client.shutdown()
            do {
                try await operation.call(client)
                XCTFail("expected a refusal")
            } catch {}

            XCTAssertTrue(transport.requests.isEmpty)
        }
    }
}
