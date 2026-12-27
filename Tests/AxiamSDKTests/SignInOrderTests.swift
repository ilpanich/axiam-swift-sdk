import XCTest
@testable import AxiamSDK

/// CONTRACT.md §9: sign-ins are ordered by their start.
final class SignInOrderTests: XCTestCase {

    private struct Run {
        let client: AxiamClient
        let first: Result<LoginResult, Error>
        let second: Result<LoginResult, Error>
    }

    /// Two logins, both held; `secondFirst` picks which answer is released first.
    private func twoLogins(secondFirst: Bool, secondAnswer: GateTransport.Answer? = nil) async throws -> Run {
        let transport = GateTransport()
        let config = try AxiamConfig(
            baseURL: URL(string: "http://127.0.0.1")!, tenantSlug: "acme", orgSlug: "globex")
        let client = AxiamClient(config: config, transport: transport)
        let gateA = transport.hold("/auth/login")
        let a = Task { try await client.login(email: "a@b.c", password: testPassword) }
        await gateA.arrived.wait()
        if let secondAnswer { transport.answer("/auth/login", secondAnswer) }
        let gateB = transport.hold("/auth/login")
        let b = Task { try await client.login(email: "b@b.c", password: testPassword) }
        await gateB.arrived.wait()
        if secondFirst {
            gateB.release.signal()
            let second = await b.result
            gateA.release.signal()
            return Run(client: client, first: await a.result, second: second)
        }
        gateA.release.signal()
        let first = await a.result
        gateB.release.signal()
        return Run(client: client, first: first, second: await b.result)
    }

    func testTheLaterStartedSignInWinsThoughTheEarlierCompletedFirst() async throws {
        let run = try await twoLogins(secondFirst: false)
        XCTAssertNoThrow(try run.first.get())
        XCTAssertNoThrow(try run.second.get())
        let refresh = await run.client._cookieValue("axiam_refresh")
        XCTAssertEqual(refresh, "r-2")
    }

    func testASignInCompletingAfterALaterStartedOneIsRefused() async throws {
        let run = try await twoLogins(secondFirst: true)
        XCTAssertNoThrow(try run.second.get())
        XCTAssertThrowsError(try run.first.get()) { error in
            guard case AxiamError.auth = error else { return XCTFail("\(error)") }
        }
        let refresh = await run.client._cookieValue("axiam_refresh")
        XCTAssertEqual(refresh, "r-2")
    }

    /// §9 test 20: a challenge or a required MFA setup answered late is not stored or returned.
    func testALateChallengeOrSetupOfAnOvertakenSignInIsRefused() async throws {
        let late: [(String, GateTransport.Answer)] = [
            ("challenge", .body(
                202, #"{"mfa_required":true,"challenge_token":"c","available_methods":["totp"]}"#, [])),
            ("setup", .body(403, #"{"mfa_setup_required":true,"setup_token":"s"}"#, [])),
        ]
        for (label, answer) in late {
            for overtakenBy in ["login", "logout", "close"] {
                let name = "\(label) after \(overtakenBy)"
                let transport = GateTransport()
                let config = try AxiamConfig(
                    baseURL: URL(string: "http://127.0.0.1")!, tenantSlug: "acme", orgSlug: "globex")
                let client = AxiamClient(config: config, transport: transport)
                if overtakenBy == "logout" { _ = try await client.login(email: "z@b.c", password: testPassword) }
                transport.answerOnce("/auth/login", answer)
                let gate = transport.hold("/auth/login")
                let pending = Task { try await client.login(email: "a@b.c", password: testPassword) }
                await gate.arrived.wait()
                switch overtakenBy {
                case "login": _ = try await client.login(email: "b@b.c", password: testPassword)
                case "logout": try await client.logout()
                default: try await client.close()
                }
                gate.release.signal()
                switch await pending.result {
                case .success: XCTFail("\(name): returned an outcome")
                case .failure(AxiamError.auth): break
                case .failure(let error): XCTFail("\(name): \(error)")
                }
                let stored = await client.currentChallengeToken()
                XCTAssertNil(stored, name)
            }
        }
    }

    func testALaterStartedSignInThatFailsDoesNotBlockAnEarlierOne() async throws {
        let run = try await twoLogins(secondFirst: true, secondAnswer: .status(401))
        XCTAssertThrowsError(try run.second.get())
        XCTAssertNoThrow(try run.first.get())
        let refresh = await run.client._cookieValue("axiam_refresh")
        XCTAssertEqual(refresh, "r-1")
    }
}
