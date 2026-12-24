import XCTest
@testable import AxiamSDK

/// CONTRACT.md 1.75 §10.1 rule 1 and §12.4 rule 1: the JWK decides the signature algorithm, from
/// the compile-time list `EdDSA` (CA-07).
final class JwkAlgorithmTests: XCTestCase {
    private let signer = TestSigner()

    private var signingKey: [String: Any] {
        (signer.jwksJSON()["keys"] as! [[String: Any]])[0]
    }

    private func verifier(_ keys: [[String: Any]]) -> (JwksVerifier, RoutedTransport) {
        let transport = RoutedTransport()
        transport.route("GET", "/oauth2/jwks", [.json(200, object: ["keys": keys])])
        let verifier = JwksVerifier(
            transport: transport, baseURL: URL(string: "https://axiam.test")!, tenantHeaderValue: "t")
        return (verifier, transport)
    }

    private func verifies(_ keys: [[String: Any]], alg: String = "EdDSA") async -> Bool {
        let (verifier, _) = verifier(keys)
        let token = signer.makeJWT(claims: ["sub": "u"], alg: alg)
        return (try? await verifier.verifySignatureOnlyUnchecked(token: token)) != nil
    }

    func testAKeyWhoseAlgIsNotEdDSAIsUnusable() async throws {
        for alg in ["ES256", "ML-DSA-65", "eddsa", "", NSNull(), 7, ["EdDSA"]] as [Any] {
            var key = signingKey
            key["alg"] = alg
            let admitted = await verifies([key])
            XCTAssertFalse(admitted, "alg \(alg)")
        }
    }

    func testAKeyWithNoAlgIsAnEd25519Key() async throws {
        var key = signingKey
        key["alg"] = nil
        let admitted = await verifies([key])
        XCTAssertTrue(admitted)
    }

    func testAnEntryTheSdkCannotReadDoesNotStopTheSetFromLoading() async throws {
        let odd: [[String: Any]] = [
            ["kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "pub": "AAAA"],
            ["kid": "no-kty"],
            ["kty": "OKP", "kid": 7],
            ["kty": "OKP", "kid": "x", "x": NSNull(), "use": 1],
        ]
        let admitted = await verifies(odd + [signingKey])
        XCTAssertTrue(admitted)
    }

    func testAnotherHeaderAlgorithmIsRefusedBeforeAnyFetch() async throws {
        let (verifier, transport) = verifier([signingKey])
        let token = signer.makeJWT(claims: ["sub": "u"], alg: "ML-DSA-65")
        do {
            _ = try await verifier.verifySignatureOnlyUnchecked(token: token)
            XCTFail("admitted")
        } catch is AuthError {}
        XCTAssertTrue(transport.requests("/oauth2/jwks").isEmpty)
    }
}
