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

        init(status: Int) { self.status = status }

        var requests: [HTTPRequestSpec] { lock.locked { seen } }

        func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval) async throws -> HTTPResponseData {
            lock.locked { seen.append(spec) }
            return HTTPResponseData(status: status, headers: [], body: Data("{}".utf8))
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
