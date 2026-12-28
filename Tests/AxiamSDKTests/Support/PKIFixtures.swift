import Foundation
import Crypto

enum TestBase64URL {
    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

/// Builds signed EdDSA JWTs and matching JWKS documents entirely in-process with swift-crypto,
/// so JWKS/guard tests need no external PKI.
struct TestSigner: Sendable {
    /// The Ed25519 seed, held as raw bytes rather than as a
    /// `Curve25519.Signing.PrivateKey`.
    ///
    /// swift-crypto's key types are not `Sendable`, and a signer is captured by
    /// the `@Sendable` router closures that nearly every JWKS/guard test builds.
    /// Storing the seed — a `Data` value — makes `TestSigner` genuinely
    /// `Sendable` rather than `@unchecked`, at the cost of rebuilding the key
    /// object per signature, which is immaterial at test scale.
    private let seed: Data
    let kid: String

    private var privateKey: Curve25519.Signing.PrivateKey {
        // Round-tripping a seed this type produced itself cannot fail.
        try! Curve25519.Signing.PrivateKey(rawRepresentation: seed)
    }

    init(kid: String = "test-key-1") {
        self.seed = Curve25519.Signing.PrivateKey().rawRepresentation
        self.kid = kid
    }

    /// The org JWKS document this signer's public key belongs to.
    func jwksJSON() -> [String: Any] {
        let x = TestBase64URL.encode(privateKey.publicKey.rawRepresentation)
        return [
            "keys": [
                [
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": x,
                    "kid": kid,
                    "use": "sig",
                    "alg": "EdDSA",
                ]
            ]
        ]
    }

    /// Encode + sign a compact JWT. `alg` overridable to test algorithm rejection;
    /// `kidOverride` names a DIFFERENT key id while still signing with this signer's
    /// real key, so a key-selection failure can be told apart from a signature failure.
    func makeJWT(
        claims: [String: Any],
        alg: String = "EdDSA",
        includeKid: Bool = true,
        kidOverride: String? = nil,
        typ: String? = "at+jwt"
    ) -> String {
        var header: [String: Any] = ["alg": alg]
        if let typ { header["typ"] = typ }
        if includeKid { header["kid"] = kidOverride ?? kid }
        let headerData = try! JSONSerialization.data(withJSONObject: header)
        let claimsData = try! JSONSerialization.data(withJSONObject: claims)
        let signingInput = TestBase64URL.encode(headerData) + "." + TestBase64URL.encode(claimsData)
        let signature = try! privateKey.signature(for: Data(signingInput.utf8))
        return signingInput + "." + TestBase64URL.encode(signature)
    }

    /// An OIDC ID token as the server mints it: header `typ: JWT` (never `at+jwt`), so a test that
    /// passes through the shared verifier also proves §10.1 rules 10 and 11 stay off this path.
    /// A signed token over `payload` exactly as given, for JSON no encoder will write (`1e400`).
    func makeJWT(payload: Data) -> String {
        let header = try! JSONSerialization.data(withJSONObject: ["alg": "EdDSA", "typ": "at+jwt", "kid": kid])
        let input = TestBase64URL.encode(header) + "." + TestBase64URL.encode(payload)
        let signature = try! privateKey.signature(for: Data(input.utf8))
        return input + "." + TestBase64URL.encode(signature)
    }

    func makeIDToken(claims: [String: Any], kidOverride: String? = nil) -> String {
        makeJWT(claims: claims, kidOverride: kidOverride, typ: "JWT")
    }

    /// A back-channel logout token as the server signs it from contract 1.69: the header is
    /// **exactly** `{"alg":"EdDSA","typ":"logout+jwt","kid":"<kid>"}` and nothing else.
    /// `includeKid: false` is the pre-1.69 shape.
    func makeLogoutToken(claims: [String: Any], includeKid: Bool = true, kidOverride: String? = nil) -> String {
        makeJWT(claims: claims, includeKid: includeKid, kidOverride: kidOverride, typ: "logout+jwt")
    }

    /// One JWKS document holding the public keys of every signer, in the order given — a key
    /// rotation, where a verifier that takes the first or only key picks the wrong one.
    static func jwksJSON(of signers: [TestSigner]) -> [String: Any] {
        let keys = signers.flatMap { ($0.jwksJSON()["keys"] as? [[String: Any]]) ?? [] }
        return ["keys": keys]
    }

    /// An `alg: none` token with an empty signature segment — the classic unsigned-JWT forgery.
    func makeAlgNoneJWT(claims: [String: Any]) -> String {
        let header: [String: Any] = ["alg": "none", "typ": "JWT", "kid": kid]
        let headerData = try! JSONSerialization.data(withJSONObject: header)
        let claimsData = try! JSONSerialization.data(withJSONObject: claims)
        return TestBase64URL.encode(headerData) + "." + TestBase64URL.encode(claimsData) + "."
    }

    /// An HS256 token that *claims this signer's EdDSA `kid`* — the algorithm-confusion attack:
    /// if a verifier resolved the key before pinning `alg`, it would hand an Ed25519 public key
    /// to an HMAC verifier as the shared secret.
    func makeHS256JWTWithEdDSAKid(claims: [String: Any], secret: Data = Data(repeating: 7, count: 32)) -> String {
        let header: [String: Any] = ["alg": "HS256", "typ": "JWT", "kid": kid]
        let headerData = try! JSONSerialization.data(withJSONObject: header)
        let claimsData = try! JSONSerialization.data(withJSONObject: claims)
        let signingInput = TestBase64URL.encode(headerData) + "." + TestBase64URL.encode(claimsData)
        let mac = HMAC<SHA256>.authenticationCode(for: Data(signingInput.utf8), using: SymmetricKey(data: secret))
        return signingInput + "." + TestBase64URL.encode(Data(mac))
    }
}

/// Generates a throwaway self-signed certificate + private key (PEM) via the `openssl` CLI at
/// test time. Returns `nil` when openssl is unavailable, so the mTLS test can `XCTSkip` rather
/// than fail. No private key is ever committed to the repo.
enum OpenSSLPKI {
    struct Identity {
        let certificatePEM: Data
        let keyPEM: Data
    }

    static func generateSelfSigned() -> Identity? {
        guard let openssl = findOpenSSL() else { return nil }
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("axiam-pki-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let keyURL = dir.appendingPathComponent("key.pem")
        let certURL = dir.appendingPathComponent("cert.pem")

        let args = [
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", keyURL.path, "-out", certURL.path,
            "-days", "1", "-subj", "/CN=axiam-test-client",
        ]
        guard runProcess(openssl, args) else { return nil }
        guard
            let keyPEM = try? Data(contentsOf: keyURL),
            let certPEM = try? Data(contentsOf: certURL)
        else { return nil }
        return Identity(certificatePEM: certPEM, keyPEM: keyPEM)
    }

    private static func findOpenSSL() -> String? {
        for path in ["/usr/bin/openssl", "/usr/local/bin/openssl", "/opt/homebrew/bin/openssl", "/bin/openssl"] {
            if FileManager.default.isExecutableFile(atPath: path) { return path }
        }
        return nil
    }

    private static func runProcess(_ launchPath: String, _ arguments: [String]) -> Bool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: launchPath)
        process.arguments = arguments
        process.standardOutput = Pipe()
        process.standardError = Pipe()
        do {
            try process.run()
            process.waitUntilExit()
            return process.terminationStatus == 0
        } catch {
            return false
        }
    }
}
