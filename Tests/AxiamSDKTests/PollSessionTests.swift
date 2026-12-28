import XCTest
@testable import AxiamSDK

/// CONTRACT.md §9 rule 10: a device or CIBA poll belongs to the session in effect when it started.
final class PollSessionTests: XCTestCase {

    private enum Change: String, CaseIterable, Sendable {
        case login, logout, tenantSwitch, close

        func apply(to client: AxiamClient) async {
            switch self {
            case .login: _ = try? await client.login(email: "b@b.c", password: testPassword)
            case .logout: try? await client.logout()
            case .tenantSwitch: try? await client.actingTenant(UUID())
            case .close: try? await client.close()
            }
        }
    }

    private enum Flow: String, CaseIterable, Sendable { case device, ciba }

    private static let tokens = #"{"access_token":"x","token_type":"Bearer","expires_in":900}"#

    static func configuration() throws -> OidcConfiguration {
        try JSONDecoder().decode(OidcConfiguration.self, from: TestResponse.jsonBody([
            "issuer": "http://127.0.0.1", "authorization_endpoint": "http://127.0.0.1/a",
            "token_endpoint": "http://127.0.0.1/oauth2/token", "userinfo_endpoint": "http://127.0.0.1/u",
            "jwks_uri": "http://127.0.0.1/j", "revocation_endpoint": "http://127.0.0.1/r",
            "device_authorization_endpoint": "http://127.0.0.1/oauth2/device_authorization",
            "introspection_endpoint": "http://127.0.0.1/i", "response_types_supported": ["code"],
            "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["EdDSA"],
            "scopes_supported": ["openid"], "token_endpoint_auth_methods_supported": ["none"],
            "claims_supported": ["sub"], "grant_types_supported": ["authorization_code"],
        ]))
    }

    private func setUp(_ transport: GateTransport) throws -> (AxiamClient, OidcConfiguration) {
        let config = try AxiamConfig(
            baseURL: URL(string: "http://127.0.0.1")!,
            tenantID: "11111111-1111-4111-8111-111111111111", oidcClientID: "rp",
            oidcClientSecret: Sensitive("s"))
        let configuration = try Self.configuration()
        transport.answer("/oauth2/token", .body(400, #"{"error":"authorization_pending"}"#, []))
        transport.answer("/oauth2/device_authorization", .body(200,
            #"{"device_code":"d","user_code":"u","verification_uri":"https://v","expires_in":600,"interval":1}"#, []))
        return (AxiamClient(config: config, transport: transport), configuration)
    }

    private static func poll(
        _ flow: Flow, _ client: AxiamClient, _ configuration: OidcConfiguration,
        onWait: @escaping @Sendable () async -> Void
    ) async -> Error? {
        let waits = ProbeCounter()
        // Ends the test, not the loop under test, should it keep waiting.
        let sleep: @Sendable () async throws -> Void = {
            waits.increment()
            if waits.value > 5 { throw CancellationError() }
            await onWait()
        }
        await client._setRetryTestSeams(jitter: { 0 }, sleep: { _ in try await sleep() })
        do {
            switch flow {
            case .device:
                _ = try await client.deviceLogin(configuration: configuration, onAuthorization: { _ in })
            case .ciba:
                _ = try await client.cibaAwait(
                    CibaInitiateResponse(
                        authReqID: Sensitive("a"), expiresIn: 600, interval: 1, receivedAt: Date()),
                    configuration: configuration, clock: ActingClock(sleep))
            }
            return nil
        } catch {
            return error
        }
    }

    /// Separate, because Swift 6.2 cannot check the `Task` inside the loop that starts it.
    private static func start(
        _ flow: Flow, _ client: AxiamClient, _ configuration: OidcConfiguration
    ) -> Task<Error?, Never> {
        Task { await poll(flow, client, configuration) {} }
    }

    private func assertAbandoned(_ error: Error?, _ label: String, line: UInt = #line) {
        guard case AxiamError.auth(let auth)? = error, auth.oauthError == nil else {
            return XCTFail("\(label): \(String(describing: error))", line: line)
        }
    }

    func testASessionChangeBetweenTwoPollsAbandonsTheLoop() async throws {
        for flow in Flow.allCases {
            for change in Change.allCases {
                let label = "\(flow.rawValue)/\(change.rawValue)"
                let transport = GateTransport()
                let (client, configuration) = try setUp(transport)
                let waits = ProbeCounter()
                let error = await Self.poll(flow, client, configuration) {
                    waits.increment()
                    if waits.value == 2 { await change.apply(to: client) }
                }
                assertAbandoned(error, label)
                XCTAssertEqual(transport.count("/oauth2/token"), 1, label)
            }
        }
    }

    func testAnAnswerThatArrivesAfterASessionChangeIsNotReturned() async throws {
        for flow in Flow.allCases {
            for change in [Change.login, .logout, .tenantSwitch] {
                let label = "\(flow.rawValue)/\(change.rawValue)"
                let transport = GateTransport()
                let (client, configuration) = try setUp(transport)
                transport.answer("/oauth2/token", .body(200, Self.tokens, []))
                let gate = transport.hold("/oauth2/token")
                let run = Self.start(flow, client, configuration)
                await gate.arrived.wait()
                await change.apply(to: client)
                gate.release.signal()
                let error = await run.value
                assertAbandoned(error, label)
                XCTAssertEqual(transport.count("/oauth2/token"), 1, label)
            }
        }
    }

    func testASessionChangeDuringARetryWaitInsideAPollSendsNothingMore() async throws {
        for flow in Flow.allCases {
            let transport = GateTransport()
            let (client, configuration) = try setUp(transport)
            transport.answer("/oauth2/token", .status(503))
            let waits = ProbeCounter()
            // The first wait is the loop's own; the second is the retry inside the first poll.
            let error = await Self.poll(flow, client, configuration) {
                waits.increment()
                if waits.value == 2 { await Change.login.apply(to: client) }
            }
            assertAbandoned(error, flow.rawValue)
            XCTAssertEqual(transport.count("/oauth2/token"), 1, flow.rawValue)
        }
    }
}

private final class ActingClock: CibaClock, @unchecked Sendable {
    private let wait: @Sendable () async throws -> Void

    init(_ wait: @escaping @Sendable () async throws -> Void) { self.wait = wait }

    func now() -> Date { Date() }

    func sleep(seconds: Int) async throws { try await wait() }
}
