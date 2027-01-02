import Foundation

/// The one way to the network for a client and everything it builds (the JWKS verifier, the
/// revocation feed): from `close()` on nothing is sent, also by a call that was already running
/// (CONTRACT.md §18.1 rules 3 and 4).
final class ClosableTransport: HTTPTransport, @unchecked Sendable {
    private let base: HTTPTransport
    private let lock = NSLock()
    private var closed = false

    init(_ base: HTTPTransport) { self.base = base }

    var isClosed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return closed
    }

    /// Closes the gate. `false` when it was closed already.
    func close() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        defer { closed = true }
        return !closed
    }

    func ensureOpen() throws {
        guard !isClosed else {
            throw AxiamError.network(NetworkError("client is closed (CONTRACT.md §18.1 rule 4)"))
        }
    }

    var offersPostQuantumKex: Bool { base.offersPostQuantumKex }

    func execute(_ spec: HTTPRequestSpec, timeout: TimeInterval) async throws -> HTTPResponseData {
        try ensureOpen()
        return try await base.execute(spec, timeout: timeout)
    }

    func execute(
        _ spec: HTTPRequestSpec, timeout: TimeInterval, maxBodyBytes: Int
    ) async throws -> HTTPResponseData {
        try ensureOpen()
        return try await base.execute(spec, timeout: timeout, maxBodyBytes: maxBodyBytes)
    }

    func shutdown() async throws { try await base.shutdown() }
}
