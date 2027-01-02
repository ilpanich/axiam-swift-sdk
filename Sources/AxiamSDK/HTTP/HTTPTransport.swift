import Foundation
import NIOCore
import NIOHTTP1
import NIOSSL
import AsyncHTTPClient

enum HTTPRequestMethod: String, Sendable {
    case get = "GET"
    case post = "POST"
    case put = "PUT"
    case patch = "PATCH"
    case delete = "DELETE"

    /// State-changing methods must carry the CSRF token (§3) when one is known.
    var isStateChanging: Bool {
        switch self {
        case .get: return false
        default: return true
        }
    }
}

struct HTTPRequestSpec: Sendable {
    var method: HTTPRequestMethod
    var url: URL
    var headers: [(String, String)]
    var body: Data?
}

struct HTTPResponseData: Sendable {
    var status: Int
    /// All header pairs, preserving duplicates such as multiple `Set-Cookie` lines.
    var headers: [(String, String)]
    var body: Data

    func firstHeader(_ name: String) -> String? {
        headers.first(where: { $0.0.lowercased() == name.lowercased() })?.1
    }

    func allHeaders(_ name: String) -> [String] {
        headers.filter { $0.0.lowercased() == name.lowercased() }.map { $0.1 }
    }
}

/// Abstraction over the HTTP layer so the client's session/CSRF/refresh logic can be exercised
/// against a real server (integration tests) or a counting mock (single-flight unit test).
protocol HTTPTransport: Sendable {
    func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval) async throws -> HTTPResponseData
    /// As ``execute(_:timeout:)`` with a cap on the response body, for callers that know how
    /// large a legitimate answer is (the JWKS fetch). The default ignores the cap; the production
    /// transport enforces it.
    func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval, maxBodyBytes: Int) async throws -> HTTPResponseData
    func shutdown() async throws
    /// Whether this transport offers `X25519MLKEM768` in its TLS 1.3 handshakes (CONTRACT.md
    /// §6.2 rule 4). Only a transport the SDK built itself can answer `true`.
    var offersPostQuantumKex: Bool { get }
}

extension HTTPTransport {
    /// A transport the SDK did not build (a test double, or anything else injected) is not one
    /// whose TLS offer the SDK can vouch for: an answer it cannot establish is `false` (§6.2 rule 4).
    var offersPostQuantumKex: Bool { false }

    func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval, maxBodyBytes: Int) async throws -> HTTPResponseData {
        try await execute(spec, timeout: timeout)
    }
}

/// Production transport built on `AsyncHTTPClient`.
///
/// Chosen over `URLSession` because client-certificate mTLS (§6.1) requires NIOSSL, which
/// works on Linux CI; `URLSession` client certs depend on Apple's Security.framework.
final class AsyncHTTPClientTransport: HTTPTransport {
    private let client: HTTPClient
    /// The configuration `client` was built with, kept only to answer ``offersPostQuantumKex``.
    private let tls: TLSConfiguration

    init(tls: TLSConfiguration) {
        self.tls = tls
        var configuration = HTTPClient.Configuration()
        configuration.tlsConfiguration = tls
        // Follow no redirects automatically — auth flows are sensitive to them.
        configuration.redirectConfiguration = .disallow
        self.client = HTTPClient(eventLoopGroupProvider: .singleton, configuration: configuration)
    }

    func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval) async throws -> HTTPResponseData {
        try await execute(spec, timeout: timeout, maxBodyBytes: 32 * 1024 * 1024)
    }

    func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval, maxBodyBytes: Int) async throws -> HTTPResponseData {
        // One deadline for the whole exchange: `AsyncHTTPClient`'s own covers the response head
        // only, so a server that stalls the body would otherwise hold the caller, and whatever
        // waits on it, for ever. The loser of the race is cancelled, which aborts the request.
        // The last gate (§6): whatever built the address, plaintext to a routable host is not sent.
        guard TransportURLPolicy.allows(spec.url) else { throw TransportURLPolicy.refusal("the request URL") }
        let limit = SaneInterval.timeout(timeout)
        let path = Self.loggable(spec.url.path)
        return try await withThrowingTaskGroup(of: HTTPResponseData.self) { group in
            group.addTask { [self] in
                try await self.exchange(spec, timeout: limit, maxBodyBytes: maxBodyBytes)
            }
            group.addTask {
                try await Task.sleep(nanoseconds: SaneInterval.nanoseconds(limit))
                throw AxiamError.network(NetworkError(
                    "No complete response from \(path) within the request timeout"))
            }
            defer { group.cancelAll() }
            guard let first = try await group.next() else {
                throw AxiamError.network(NetworkError("no response from transport"))
            }
            return first
        }
    }

    private func exchange(
        _ spec: HTTPRequestSpec, timeout: TimeInterval, maxBodyBytes: Int
    ) async throws -> HTTPResponseData {
        var request = HTTPClientRequest(url: spec.url.absoluteString)
        request.method = Self.niaMethod(spec.method)
        for (name, value) in spec.headers {
            request.headers.add(name: name, value: value)
        }
        if let body = spec.body {
            request.body = .bytes([UInt8](body))
        }

        let response: HTTPClientResponse
        do {
            response = try await client.execute(request, timeout: .nanoseconds(Int64(SaneInterval.nanoseconds(timeout))))
        } catch {
            // Connection refused / timeout / TLS / DNS all surface here → NetworkError (§2).
            throw AxiamError.network(NetworkError("Transport failure calling \(Self.loggable(spec.url.path))", cause: error))
        }

        var buffer: ByteBuffer
        do {
            buffer = try await response.body.collect(upTo: maxBodyBytes)
        } catch let error as NIOTooManyBytesError {
            let limit = maxBodyBytes == Self.rawBodyCap ? "1 GiB" : "\(maxBodyBytes) bytes"
            throw AxiamError.network(NetworkError("The response body exceeds the \(limit) limit", cause: error))
        } catch {
            throw AxiamError.network(NetworkError("Failed to read response body", cause: error))
        }

        var headerPairs: [(String, String)] = []
        for header in response.headers {
            headerPairs.append((header.name, header.value))
        }

        // Avoid NIOFoundationCompat's `Data(buffer:)` — read raw bytes into Data directly.
        let bytes = buffer.readBytes(length: buffer.readableBytes) ?? []
        return HTTPResponseData(
            status: Int(response.status.code),
            headers: headerPairs,
            body: Data(bytes)
        )
    }

    /// The cap on a raw body (§27.8): an export is held in memory, and NIO's `ByteBuffer` traps
    /// above 4 GiB.
    static let rawBodyCap = 1 << 30

    /// A path as an error may quote it: the download token of an export is a secret while the link
    /// is unspent (§27.8, "Raw bodies").
    static func loggable(_ path: String) -> String {
        path.replacingOccurrences(
            of: "/account/export/.*", with: "/account/export/{token}", options: .regularExpression)
    }

    func shutdown() async throws {
        try await client.shutdown()
    }

    /// Derived from the configuration this transport's `HTTPClient` was built with, and from the
    /// TLS library linked into this build (see ``PostQuantumKex/offers(_:)``).
    var offersPostQuantumKex: Bool { PostQuantumKex.offers(tls) }

    /// Map the SDK's method enum to NIO's `HTTPMethod` explicitly (NIO's `HTTPMethod` is not a
    /// reliable `RawRepresentable` across versions).
    private static func niaMethod(_ method: HTTPRequestMethod) -> HTTPMethod {
        switch method {
        case .get: return .GET
        case .post: return .POST
        case .put: return .PUT
        case .patch: return .PATCH
        case .delete: return .DELETE
        }
    }
}
