import Foundation
import XCTest
@testable import AxiamSDK

/// CONTRACT §12.1 rule 3, "Reads" (contract 1.76): the SDK follows no redirect.
final class ReadRedirectTests: XCTestCase {
    func testARedirectedReadReachesNothingElse() async throws {
        for host in ["127.0.0.1", "localhost"] {  // another port; another host
            let target = TestHTTPServer { _, _ in TestResponse(status: 200) }
            let targetPort = try target.start()
            defer { target.stop() }
            let marker = UUID().uuidString
            let location = "http://\(host):\(targetPort)/\(marker)"
            let server = TestHTTPServer { request, _ in
                if request.uri.contains("/auth/login") {
                    return TestResponse(
                        status: 200, headers: [TestKit.sessionCookie],
                        body: TestResponse.jsonBody(TestKit.loginSuccessBody()))
                }
                return TestResponse(status: 302, headers: [("Location", location)])
            }
            let port = try server.start()
            defer { server.stop() }
            let client = try AxiamClient(config: AxiamConfig(
                baseURL: try XCTUnwrap(URL(string: "http://127.0.0.1:\(port)")),
                tenantID: ManagementFixture.tenantID, orgID: ManagementFixture.orgID,
                requestTimeout: 5, retryEnabled: false))
            _ = try await client.login(email: "admin@acme.test", password: UUID().uuidString)
            let before = server.state.requests.count

            func refused(_ what: String, _ read: () async throws -> Void) async {
                do {
                    try await read()
                    XCTFail("\(what): a redirect is not an answer")
                } catch AxiamError.network(let error) {
                    var shown = String(reflecting: error)
                    dump(error, to: &shown)
                    XCTAssertFalse(shown.contains(marker), what)
                } catch {
                    XCTFail("\(what): \(error)")
                }
            }
            await refused("management") { _ = try await client.roles.get(roleID: UUID().uuidString) }
            await refused("discovery") { _ = try await client.oidcDiscover() }
            let header = Data("{\"alg\":\"EdDSA\",\"kid\":\"k\"}".utf8).base64EncodedString()
                .replacingOccurrences(of: "=", with: "")
            await refused("jwks") {
                _ = try await client.jwks.verifySignatureOnlyUnchecked(token: "\(header).e30.c2ln")
            }

            XCTAssertEqual(server.state.requests.count - before, 3, host)
            XCTAssertEqual(target.state.requests.count, 0, host)
            for request in server.state.requests where request.uri.contains(".well-known") {
                XCTAssertNil(request.header("Authorization"))
            }
            try await client.shutdown()
        }
    }
}
