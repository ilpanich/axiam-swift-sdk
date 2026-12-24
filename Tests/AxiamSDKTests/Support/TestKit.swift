import XCTest
import Foundation
@testable import AxiamSDK

/// Shared helpers for building a client wired to a `TestHTTPServer`.
enum TestKit {
    static func makeConfig(
        port: Int,
        tenantSlug: String? = "acme",
        tenantID: String? = nil,
        orgSlug: String? = "globex",
        expectedIssuer: String? = nil,
        expectedAudience: String? = nil,
        expectedAudiences: [String]? = nil,
        // §10.1: a guard states its audience or opts out. A test that names none is about
        // another rule, so it takes the opt-out unless it says otherwise.
        acceptAnyTenantAudience: Bool? = nil,
        acceptPermissionTokens: Bool = false,
        resourceMetadataUrl: String? = nil,
        revocationFeedEnabled: Bool = false,
        revocationPollInterval: TimeInterval? = nil
    ) throws -> AxiamConfig {
        try AxiamConfig(
            baseURL: URL(string: "http://127.0.0.1:\(port)")!,
            tenantID: tenantID,
            tenantSlug: tenantSlug,
            orgSlug: orgSlug,
            requestTimeout: 10,
            expectedIssuer: expectedIssuer,
            expectedAudience: expectedAudience,
            expectedAudiences: expectedAudiences,
            acceptAnyTenantAudience: acceptAnyTenantAudience
                ?? (expectedAudience == nil && expectedAudiences == nil && resourceMetadataUrl == nil),
            acceptPermissionTokens: acceptPermissionTokens,
            resourceMetadataUrl: resourceMetadataUrl,
            revocationFeedEnabled: revocationFeedEnabled,
            revocationPollInterval: revocationPollInterval
        )
    }

    /// The access cookie every AXIAM sign-in answer sets; without one the SDK refuses it.
    static let sessionCookie = ("Set-Cookie", "axiam_access=test-access; Path=/; HttpOnly")

    static func loginSuccessBody() -> [String: Any] {
        [
            "session_id": "sess-123",
            "expires_in": 900,
            "user": [
                "id": "user-uuid-1",
                "username": "alice",
                "email": "alice@example.com",
                "tenant_id": "tenant-uuid-1",
                "tenant_slug": "acme",
                "org_slug": "globex",
            ],
        ]
    }
}

extension XCTestCase {
    /// Run a test body against a fresh `TestHTTPServer` + `AxiamClient`, guaranteeing the client
    /// is shut down (AsyncHTTPClient's `HTTPClient` traps on deinit if not shut down) and the
    /// server is stopped, on both success and failure.
    func withClient(
        makeConfig: @escaping (Int) throws -> AxiamConfig = { try TestKit.makeConfig(port: $0) },
        router: @escaping TestRouter,
        body: (AxiamClient, TestHTTPServer) async throws -> Void
    ) async throws {
        let server = TestHTTPServer(router: router)
        let port = try server.start()
        let client = try AxiamClient(config: makeConfig(port))
        do {
            try await body(client, server)
        } catch {
            try? await client.shutdown()
            server.stop()
            throw error
        }
        try? await client.shutdown()
        server.stop()
    }
}

extension NSLock {
    /// Run `body` while holding the lock, and return its result.
    ///
    /// Swift 6 makes `NSLock.lock()`/`unlock()` unavailable from asynchronous contexts: a lock
    /// held across a suspension point can starve or deadlock the cooperative thread pool. A
    /// *synchronous* closure cannot contain a suspension point, so a critical section written
    /// this way is safe by construction rather than by inspection — which is the property the
    /// async test doubles in this suite already maintained by hand, unlocking before every
    /// `await`. This states it in the type system instead.
    ///
    /// Deliberately not named `withLock`: Foundation ships one, and shadowing it would hide
    /// which implementation a call site gets.
    @inline(__always)
    func locked<T>(_ body: () throws -> T) rethrows -> T {
        lock()
        defer { unlock() }
        return try body()
    }
}
