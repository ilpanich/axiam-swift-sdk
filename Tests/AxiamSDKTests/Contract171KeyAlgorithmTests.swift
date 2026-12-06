import XCTest
import Foundation
import NIOCore
import NIOPosix
import NIOSSL
@testable import AxiamSDK

/// Contract 1.71 (CONTRACT.md §34.15): `KeyAlgorithm` gains `EcdsaP384` and `EcdsaP521`.
///
/// - (a)–(c): the generated enum carries both values, `key_algorithm` decodes as an **open**
///   enumeration on every certificate read (§27.13 rule 2, extended from `CertificateType`), a
///   request builder sends the new values, and an unknown value read back is never re-sent
///   (§34.4 R-22).
/// - (d)/(e): a PEM PKCS#8 P-384 and P-521 client identity loads into the §6.1 TLS
///   configuration, and is presented in a real TLS 1.3 handshake against a local server whose
///   own certificate is a P-384 / P-521 leaf under a P-384 / P-521 CA trusted through
///   `customCA`. The PKI is generated with `openssl` at run time — this repository commits no
///   private key, test or otherwise (the `no committed private keys` CI gate).
final class Contract171KeyAlgorithmTests: XCTestCase {

    // MARK: - Fixtures

    private static func json(_ object: [String: Any]) -> String {
        String(decoding: try! JSONSerialization.data(withJSONObject: object), as: UTF8.self)
    }

    private static func certificateObject(keyAlgorithm: String) -> [String: Any] {
        [
            "cert_type": "Device",
            "created_at": "2026-12-01T00:00:00Z",
            "fingerprint": "aa:bb",
            "id": UUID().uuidString.lowercased(),
            "issuer_ca_id": UUID().uuidString.lowercased(),
            "key_algorithm": keyAlgorithm,
            "metadata": [String: Any](),
            "not_after": "2027-12-01T00:00:00Z",
            "not_before": "2026-12-01T00:00:00Z",
            "public_cert_pem": "pem",
            "status": "Active",
            "subject": "CN=sensor-1",
            "tenant_id": ManagementFixture.tenantID,
        ]
    }

    private static func caCertificateObject(keyAlgorithm: String) -> [String: Any] {
        [
            "chain_pem": "pem",
            "created_at": "2026-12-01T00:00:00Z",
            "fingerprint": "aa:bb",
            "id": UUID().uuidString.lowercased(),
            "key_algorithm": keyAlgorithm,
            "key_custody": "local",
            "key_locator": "local",
            "mtls_trust_anchor": true,
            "not_after": "2027-12-01T00:00:00Z",
            "not_before": "2026-12-01T00:00:00Z",
            "organization_id": ManagementFixture.orgID,
            "public_cert_pem": "pem",
            "status": "Active",
            "subject": "CN=ACME Root CA",
            "tenant_id": ManagementFixture.tenantID,
        ]
    }

    /// A value no copy of the spec lists — what a later server could send.
    private static let stranger = "MlDsa65"

    // MARK: - (a) the generated type

    func testKeyAlgorithmCarriesBothNewValues() {
        XCTAssertEqual(KeyAlgorithm.ecdsaP384.rawValue, "EcdsaP384")
        XCTAssertEqual(KeyAlgorithm.ecdsaP521.rawValue, "EcdsaP521")
        XCTAssertEqual(
            KeyAlgorithm.allCases,
            [.rsa4096, .ed25519, .ecdsaP384, .ecdsaP521, .unknown])
    }

    // MARK: - (b) open decoding, (f) a Certificate and a list

    func testACertificateDecodesP384P521AndAnUnknownValue() throws {
        func decode(_ value: String) throws -> Certificate {
            try JSONDecoder().decode(
                Certificate.self,
                from: Data(Self.json(Self.certificateObject(keyAlgorithm: value)).utf8))
        }
        XCTAssertEqual(try decode("EcdsaP384").keyAlgorithm, .ecdsaP384)
        XCTAssertEqual(try decode("EcdsaP521").keyAlgorithm, .ecdsaP521)
        // An unrecognised value does not fail the response; it is never read as a known case.
        let unknown = try decode(Self.stranger)
        XCTAssertEqual(unknown.keyAlgorithm, .unknown)
        XCTAssertEqual(unknown.certType, .device, "the rest of the record is intact")
    }

    func testACertificateListWithMixedAlgorithmsDecodesEveryItem() async throws {
        let (client, _) = try await ManagementFixture.signedIn([
            (status: 200, body: Self.json([
                "items": [
                    Self.certificateObject(keyAlgorithm: "EcdsaP384"),
                    Self.certificateObject(keyAlgorithm: "EcdsaP521"),
                    Self.certificateObject(keyAlgorithm: Self.stranger),
                    Self.certificateObject(keyAlgorithm: "Ed25519"),
                ],
                "total": 4, "offset": 0, "limit": 50,
            ])),
            (status: 200, body: Self.json([
                "items": [
                    Self.caCertificateObject(keyAlgorithm: "EcdsaP521"),
                    Self.caCertificateObject(keyAlgorithm: Self.stranger),
                ],
                "total": 2, "offset": 0, "limit": 50,
            ])),
        ])

        let page = try await client.certificates.list()
        XCTAssertEqual(page.items.map(\.keyAlgorithm), [.ecdsaP384, .ecdsaP521, .unknown, .ed25519])

        let cas = try await client.caCertificates.list()
        XCTAssertEqual(cas.items.map(\.keyAlgorithm), [.ecdsaP521, .unknown])
    }

    // MARK: - (c) request builders send the new values; an unknown one is never re-sent

    func testGenerateSendsTheNewValuesAsGiven() async throws {
        var generated = Self.certificateObject(keyAlgorithm: "EcdsaP521")
        generated["private_key_pem"] = "k"
        var generatedCA = Self.caCertificateObject(keyAlgorithm: "EcdsaP384")
        generatedCA["private_key_pem"] = "k"
        let (client, transport) = try await ManagementFixture.signedIn([
            (status: 200, body: Self.json(generated)),
            (status: 200, body: Self.json(generatedCA)),
        ])

        let leaf = try await client.certificates.generate(body: CreateCertificateRequest(
            certType: .device,
            issuerCAID: UUID().uuidString.lowercased(),
            keyAlgorithm: .ecdsaP521,
            subject: "CN=sensor-1",
            validityDays: 30))
        XCTAssertEqual(transport.last?.jsonBody?["key_algorithm"] as? String, "EcdsaP521")
        XCTAssertEqual(leaf.keyAlgorithm, .ecdsaP521)

        let ca = try await client.caCertificates.generate(body: CreateCaCertificateRequest(
            keyAlgorithm: .ecdsaP384,
            subject: "ACME Root CA",
            validityDays: 365))
        XCTAssertEqual(transport.last?.jsonBody?["key_algorithm"] as? String, "EcdsaP384")
        XCTAssertEqual(ca.keyAlgorithm, .ecdsaP384)
    }

    func testAnUnknownAlgorithmReadBackIsNeverResent() async throws {
        let (client, transport) = try await ManagementFixture.signedIn([
            (status: 200, body: Self.json(Self.certificateObject(keyAlgorithm: Self.stranger))),
        ])
        let read = try await client.certificates.get(id: UUID().uuidString.lowercased())
        XCTAssertEqual(read.keyAlgorithm, .unknown)
        let before = transport.count

        // Copying the value a newer server sent into a request fails locally, before any request:
        // `.unknown` has no spelling but the empty string, and the SDK never guesses one.
        do {
            _ = try await client.certificates.generate(body: CreateCertificateRequest(
                certType: .device,
                issuerCAID: UUID().uuidString.lowercased(),
                keyAlgorithm: read.keyAlgorithm,
                subject: "CN=sensor-2",
                validityDays: 30))
            XCTFail("an unknown key algorithm was sent")
        } catch {
            // Refused as a validation failure; the exact wrapping is §34.2 P12.2's, tested in
            // the generated suite.
        }
        XCTAssertEqual(transport.count, before, "no request reached the wire")
    }

    // MARK: - (d) a P-384 / P-521 client identity loads

    func testAP384AndAP521PKCS8ClientIdentityLoadIntoTheTLSConfiguration() throws {
        for curve in ECCurve.ecdsa {
            guard let pki = ECTestPKI.generate(curve) else {
                throw XCTSkip("openssl is required to generate the §6.1 test PKI")
            }
            XCTAssertTrue(
                String(decoding: pki.clientKeyPEM, as: UTF8.self).contains("BEGIN " + "PRIVATE KEY"),
                "the fixture is PKCS#8")
            let config = try AxiamConfig(
                baseURL: URL(string: "https://localhost:8443")!,
                tenantID: ManagementFixture.tenantID,
                customCA: pki.caPEM,
                clientCertificate: .pem(certificate: pki.clientCertPEM, privateKey: pki.clientKeyPEM))
            let tls = try config.makeTLSConfiguration()
            XCTAssertEqual(tls.certificateChain.count, 1, "\(curve)")
            XCTAssertNotNil(tls.privateKey, "\(curve)")
            XCTAssertEqual(tls.certificateVerification, .fullVerification, "\(curve)")
            // (e): the ClientHello offers P-521 as well as P-384, so a P-521 server can sign.
            let offered = try XCTUnwrap(tls.verifySignatureAlgorithms)
            XCTAssertTrue(offered.contains(.ecdsaSecp384R1Sha384))
            XCTAssertTrue(offered.contains(.ecdsaSecp521R1Sha512))
            XCTAssertTrue(offered.contains(.ed25519))
            // Building a context is where BoringSSL checks the key against the certificate.
            XCTAssertNoThrow(try NIOSSLContext(configuration: tls), "\(curve)")
        }
    }

    // MARK: - (d) + (e) the identity is presented, and the server's EC chain is verified

    func testP384ClientIdentityIsPresentedToAP384Server() async throws {
        try await assertMutualHandshake(.p384)
    }

    func testP521ClientIdentityIsPresentedToAP521Server() async throws {
        try await assertMutualHandshake(.p521)
    }

    /// An AXIAM server whose TLS certificate is Ed25519 under an Ed25519 CA (the server's own
    /// default PKI) is verified too. BoringSSL leaves `ed25519` out of its default verification
    /// list, so before this the handshake failed on the ClientHello. The client key stays P-384.
    func testAnEd25519ServerChainIsVerified() async throws {
        try await assertMutualHandshake(.ed25519, client: .p384)
    }

    /// One real TLS handshake: a local NIOSSL server presenting a `curve` leaf under a `curve` CA
    /// and requiring a client certificate (a `client` key, default `curve`) under the same CA; the client is exactly the
    /// `TLSConfiguration` the SDK builds from `AxiamConfig` (`customCA` + `clientCertificate`).
    ///
    /// The test server lists `ecdsa_secp521r1_sha512` among the signatures it verifies, as
    /// AXIAM's listeners do since contract 1.71 (BoringSSL leaves P-521 out of its default
    /// verification list). The CLIENT side is left exactly as the SDK configures it.
    private func assertMutualHandshake(_ curve: ECCurve, client clientKey: ECCurve? = nil) async throws {
        guard let pki = ECTestPKI.generate(curve, client: clientKey) else {
            throw XCTSkip("openssl is required to generate the §6.1 test PKI")
        }
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)

        let ca = try NIOSSLCertificate.fromPEMBytes(Array(pki.caPEM))
        var serverTLS = TLSConfiguration.makeServerConfiguration(
            certificateChain: try NIOSSLCertificate.fromPEMBytes(Array(pki.serverCertPEM)).map { .certificate($0) },
            privateKey: .privateKey(try NIOSSLPrivateKey(bytes: Array(pki.serverKeyPEM), format: .pem)))
        serverTLS.minimumTLSVersion = .tlsv13
        serverTLS.trustRoots = .certificates(ca)
        serverTLS.certificateVerification = .noHostnameVerification
        serverTLS.verifySignatureAlgorithms = [
            .ecdsaSecp256R1Sha256, .ecdsaSecp384R1Sha384, .ecdsaSecp521R1Sha512,
            .rsaPssRsaeSha256, .rsaPssRsaeSha384, .rsaPssRsaeSha512, .ed25519,
        ]
        let serverContext = try NIOSSLContext(configuration: serverTLS)

        let presented = group.next().makePromise(of: [UInt8].self)
        let server = try await ServerBootstrap(group: group)
            .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    try channel.pipeline.syncOperations.addHandler(NIOSSLServerHandler(context: serverContext))
                    try channel.pipeline.syncOperations.addHandler(HandshakeProbe(peerCertificate: presented, speaksFirst: false))
                }
            }
            .bind(host: "127.0.0.1", port: 0)
            .get()
        let port = try XCTUnwrap(server.localAddress?.port)

        let config = try AxiamConfig(
            baseURL: URL(string: "https://localhost:\(port)")!,
            tenantID: ManagementFixture.tenantID,
            customCA: pki.caPEM,
            clientCertificate: .pem(certificate: pki.clientCertPEM, privateKey: pki.clientKeyPEM))
        let clientContext = try NIOSSLContext(configuration: try config.makeTLSConfiguration())

        let handshake = group.next().makePromise(of: [UInt8].self)
        let client = try await ClientBootstrap(group: group)
            .channelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    try channel.pipeline.syncOperations.addHandler(
                        try NIOSSLClientHandler(context: clientContext, serverHostname: "localhost"))
                    try channel.pipeline.syncOperations.addHandler(HandshakeProbe(peerCertificate: handshake, speaksFirst: true))
                }
            }
            .connect(host: "127.0.0.1", port: port)
            .get()

        do {
            // (e) the client verified the server's `curve` chain through `customCA`.
            let serverLeaf = try await handshake.futureResult.get()
            let expectedServer = try NIOSSLCertificate.fromPEMBytes(Array(pki.serverCertPEM))[0].toDERBytes()
            XCTAssertEqual(serverLeaf, expectedServer, "\(curve): the server's leaf")

            // (d) the server saw the client's `curve` certificate.
            let clientLeaf = try await presented.futureResult.get()
            let expectedClient = try NIOSSLCertificate.fromPEMBytes(Array(pki.clientCertPEM))[0].toDERBytes()
            XCTAssertEqual(clientLeaf, expectedClient, "\(curve): the presented client certificate")
        } catch {
            XCTFail("\(curve): mutual TLS handshake failed: \(error)")
        }

        try? await client.close()
        try? await server.close()
        try await group.shutdownGracefully()
    }
}

/// Completes `peerCertificate` with the DER of the peer's leaf once application data has crossed
/// the TLS connection — which it can only do after the handshake, client authentication
/// included, has succeeded — or fails it with the first error or an early close.
///
/// The client side (`speaksFirst`) writes one byte when the channel becomes active (NIOSSL holds
/// it until the handshake is done); the server answers the first byte it reads with one of its
/// own. Using data rather than the TLS user event keeps the test on the modules the test target
/// already depends on.
private final class HandshakeProbe: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    private let peerCertificate: EventLoopPromise<[UInt8]>
    private let speaksFirst: Bool
    private var settled = false

    init(peerCertificate: EventLoopPromise<[UInt8]>, speaksFirst: Bool) {
        self.peerCertificate = peerCertificate
        self.speaksFirst = speaksFirst
    }

    func channelActive(context: ChannelHandlerContext) {
        if speaksFirst {
            context.writeAndFlush(wrapOutboundOut(context.channel.allocator.buffer(string: "?")), promise: nil)
        }
        context.fireChannelActive()
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard !settled else { return }
        settled = true
        if !speaksFirst {
            context.writeAndFlush(wrapOutboundOut(context.channel.allocator.buffer(string: "!")), promise: nil)
        }
        let promise = peerCertificate
        context.channel.nioSSL_peerCertificate().whenComplete { result in
            switch result {
            case .success(let certificate?):
                promise.completeWith(Result { try certificate.toDERBytes() })
            case .success(nil):
                promise.fail(NIOSSLError.noCertificateToValidate)
            case .failure(let error):
                promise.fail(error)
            }
        }
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) {
        if !settled {
            settled = true
            peerCertificate.fail(error)
        }
        context.close(promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        if !settled {
            settled = true
            peerCertificate.fail(ChannelError.alreadyClosed)
        }
        context.fireChannelInactive()
    }
}

/// A test key type: the two curves contract 1.71 adds, and Ed25519 (the server's own default
/// PKI, whose TLS certificates an SDK must also verify).
enum ECCurve: String, CustomStringConvertible {
    case p384 = "P-384"
    case p521 = "P-521"
    case ed25519 = "Ed25519"

    /// The two ECDSA curves of §34.15.
    static let ecdsa: [ECCurve] = [.p384, .p521]

    var description: String { rawValue }

    /// The digest AXIAM signs with for a CA of this kind (§34.15); Ed25519 takes none.
    var digestArguments: [String] {
        switch self {
        case .p384: return ["-sha384"]
        case .p521: return ["-sha512"]
        case .ed25519: return []
        }
    }

    var genpkeyArguments: [String] {
        switch self {
        case .p384, .p521: return ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:\(rawValue)"]
        case .ed25519: return ["-algorithm", "ED25519"]
        }
    }
}

/// A throwaway PKI generated with the `openssl` CLI at test time: a `curve` CA, a server leaf for
/// `localhost` / `127.0.0.1` and a client leaf, both signed by it, every key PEM PKCS#8. The
/// server and client keys default to the CA's type; `server:` / `client:` choose otherwise.
/// Returns `nil` when openssl is unavailable. No private key is ever committed to the repo.
enum ECTestPKI {
    struct Material {
        let caPEM: Data
        let serverCertPEM: Data
        let serverKeyPEM: Data
        let clientCertPEM: Data
        let clientKeyPEM: Data
    }

    static func generate(_ curve: ECCurve, server: ECCurve? = nil, client: ECCurve? = nil) -> Material? {
        guard let openssl = ["/usr/bin/openssl", "/usr/local/bin/openssl", "/opt/homebrew/bin/openssl", "/bin/openssl"]
            .first(where: { FileManager.default.isExecutableFile(atPath: $0) })
        else { return nil }
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("axiam-ec-pki-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        func path(_ name: String) -> String { dir.appendingPathComponent(name).path }
        func run(_ args: [String]) -> Bool {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: openssl)
            process.arguments = args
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
        func genkey(_ name: String, _ kind: ECCurve) -> Bool {
            run(["genpkey"] + kind.genpkeyArguments + ["-out", path(name)])
        }

        guard genkey("ca.key", curve), run([
            "req", "-x509", "-new", "-key", path("ca.key")] + curve.digestArguments + ["-days", "1",
            "-subj", "/CN=axiam-test-ca-\(curve.rawValue)", "-out", path("ca.pem"),
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ]) else { return nil }

        func leaf(_ name: String, _ kind: ECCurve, _ extensions: String) -> Bool {
            guard genkey("\(name).key", kind) else { return false }
            guard (try? extensions.write(toFile: path("\(name).ext"), atomically: true, encoding: .utf8)) != nil
            else { return false }
            return run(["req", "-new", "-key", path("\(name).key"), "-subj", "/CN=axiam-test-\(name)", "-out", path("\(name).csr")])
                && run([
                    "x509", "-req", "-in", path("\(name).csr"), "-CA", path("ca.pem"), "-CAkey", path("ca.key"),
                    "-set_serial", String(Int.random(in: 1...Int(Int32.max))), "-days", "1",
                ] + curve.digestArguments + ["-extfile", path("\(name).ext"), "-out", path("\(name).pem")])
        }
        guard
            leaf("server", server ?? curve, """
                basicConstraints=critical,CA:FALSE
                keyUsage=critical,digitalSignature
                extendedKeyUsage=serverAuth
                subjectAltName=DNS:localhost,IP:127.0.0.1

                """),
            leaf("client", client ?? curve, """
                basicConstraints=critical,CA:FALSE
                keyUsage=critical,digitalSignature
                extendedKeyUsage=clientAuth

                """)
        else { return nil }

        func read(_ name: String) -> Data? { FileManager.default.contents(atPath: path(name)) }
        guard
            let ca = read("ca.pem"),
            let serverCert = read("server.pem"), let serverKey = read("server.key"),
            let clientCert = read("client.pem"), let clientKey = read("client.key")
        else { return nil }
        return Material(
            caPEM: ca, serverCertPEM: serverCert, serverKeyPEM: serverKey,
            clientCertPEM: clientCert, clientKeyPEM: clientKey)
    }
}
