import Foundation
import NIOCore
import NIOPosix
import XCTest
@testable import AxiamSDK

/// CONTRACT §27.8 "Raw bodies" (contract 1.76): the two exports return their content.
final class ExportBytesTests: XCTestCase {
    private let export = Data("{\"name\":\"Zoë\"}\n{\"n\":2}\n".utf8)

    private func call(_ client: AxiamClient, personal: Bool) async throws -> Data {
        if personal {
            return try await client.privacy.downloadExport(token: UUID().uuidString)
        }
        return try await client.tenants.exportAudit(tenantID: ManagementFixture.tenantID)
    }

    /// A client signed in against ``RawServer``, which answers every later request as scripted.
    private func withServer(
        _ answer: RawServer.Answer, _ test: (AxiamClient, RawServer) async throws -> Void
    ) async throws {
        let server = RawServer(answer)
        let port = try server.start()
        defer { server.stop() }
        let client = try AxiamClient(config: AxiamConfig(
            baseURL: try XCTUnwrap(URL(string: "http://127.0.0.1:\(port)")),
            tenantID: ManagementFixture.tenantID, orgID: ManagementFixture.orgID, requestTimeout: 5))
        do {
            _ = try await client.login(email: "admin@acme.test", password: UUID().uuidString)
            try await test(client, server)
        } catch {
            try await client.shutdown()
            throw error
        }
        try await client.shutdown()
    }

    func testTheBodyArrivesByteForByte() async throws {
        for personal in [true, false] {
            try await withServer(.init(status: 200, body: export)) { client, _ in
                let received = try await call(client, personal: personal)
                XCTAssertEqual(received, export)
            }
        }
    }

    func testAnEmptyBodyIsAnEmptyValue() async throws {
        for personal in [true, false] {
            try await withServer(.init(status: 200, body: Data())) { client, _ in
                let received = try await call(client, personal: personal)
                XCTAssertEqual(received, Data())
            }
        }
    }

    func testATruncatedBodyIsANetworkError() async throws {
        for personal in [true, false] {
            try await withServer(.init(status: 200, body: export, missing: 50)) { client, _ in
                do {
                    _ = try await call(client, personal: personal)
                    XCTFail("a truncated body is not a value")
                } catch AxiamError.network(let error) {
                    XCTAssertFalse(String(reflecting: error).contains("Zo"))
                }
            }
        }
    }

    func testA404MapsAsUsual() async throws {
        for personal in [true, false] {
            try await withServer(.init(status: 404, body: Data("{\"error\":\"not_found\"}".utf8))) { client, _ in
                do {
                    _ = try await call(client, personal: personal)
                    XCTFail("a 404 is an error")
                } catch AxiamError.authz(let error) {
                    XCTAssertEqual(error.managementFailure, .notFound)
                }
            }
        }
    }

    /// The link is spent once the server has answered: a retry would hide the cause behind a 404.
    func testTheDownloadIsSentOnce() async throws {
        let answers: [RawServer.Answer] = [
            .init(status: 503, body: Data()),
            .init(status: 200, body: export, missing: 50),
            .init(status: 200, body: Data(), silent: true),
        ]
        for answer in answers {
            try await withServer(answer) { client, server in
                _ = try? await client.roles.get(roleID: UUID().uuidString)  // leaves a used connection
                let before = server.count
                do {
                    _ = try await call(client, personal: true)
                    XCTFail("not a value")
                } catch AxiamError.network {}
                XCTAssertEqual(server.count - before, 1, "status \(answer.status)")
            }
        }
    }

    /// An unspent token is a secret: no failure of a call that puts it in the URL quotes it.
    func testNoFailureQuotesTheTokenInTheURL() async throws {
        let failures: [(String, RawServer.Answer)] = [
            ("refused", .init(status: 200, body: export)),
            ("closed", .init(status: 200, body: Data(), silent: true)),
            ("truncated", .init(status: 200, body: export, missing: 50)),
            ("timeout", .init(status: 200, body: Data(), stall: true)),
        ]
        for ((how, answer), call) in failures.flatMap({ f in ["reset-context", "cancel-delete", "download"].map { (f, $0) } }) {
            try await withServer(answer) { client, server in
                if how == "refused" { server.stopListening() }
                let token = UUID().uuidString
                do {
                    switch call {
                    case "reset-context": _ = try await client.passwordResetContext(token: Sensitive(token))
                    case "cancel-delete": try await client.privacy.cancelDelete(token: token)
                    default: _ = try await client.privacy.downloadExport(token: token)
                    }
                    XCTFail("\(call) \(how): not a value")
                } catch {
                    var shown = "\(error) \(String(reflecting: error)) \(error.localizedDescription)"
                    dump(error, to: &shown)
                    XCTAssertFalse(shown.contains(token), "\(call) \(how)")
                    XCTAssertFalse(shown.contains("token="), "\(call) \(how)")
                }
            }
        }
    }

    /// The cancel link is spent by the request too: one send.
    func testCancelDeleteIsSentOnce() async throws {
        let answers: [RawServer.Answer] = [.init(status: 503, body: Data()), .init(status: 200, body: Data(), silent: true)]
        for answer in answers {
            try await withServer(answer) { client, server in
                _ = try? await client.roles.get(roleID: UUID().uuidString)  // leaves a used connection
                let before = server.count
                do {
                    try await client.privacy.cancelDelete(token: UUID().uuidString)
                    XCTFail("not done")
                } catch AxiamError.network {}
                XCTAssertEqual(server.count - before, 1, "status \(answer.status)")
            }
        }
    }

    /// Above 1 GiB the call fails with a clear error instead of trapping in the byte buffer.
    func testAnExportAboveTheCapIsRefused() async throws {
        try await withServer(.init(status: 200, body: export, missing: 5 << 30)) { client, _ in
            do {
                _ = try await call(client, personal: false)
                XCTFail("not a value")
            } catch AxiamError.network(let error) {
                XCTAssertTrue(String(describing: error).contains("1 GiB"), String(describing: error))
            }
        }
    }

    /// The export is not cut at the cap other responses have.
    func testALargeTrailIsReturnedWhole() async throws {
        let large = Data(repeating: UInt8(ascii: "a"), count: 33 * 1024 * 1024)
        try await withServer(.init(status: 200, body: large)) { client, _ in
            let received = try await call(client, personal: false)
            XCTAssertEqual(received.count, large.count)
        }
    }
}

/// Answers the sign-in with a session and every other request with `answer`, byte for byte.
private final class RawServer: @unchecked Sendable {
    struct Answer: Sendable {
        var status: Int
        var body: Data
        /// Bytes announced by `Content-Length` and never sent.
        var missing = 0
        /// Close without answering.
        var silent = false
        /// Never answer.
        var stall = false
    }

    private let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
    private var channel: Channel?
    private let answer: Answer
    private let lock = NSLock()
    private var seen = 0
    private var children: [Channel] = []

    init(_ answer: Answer) { self.answer = answer }

    var count: Int { lock.withLock { seen } }

    func start() throws -> Int {
        let bootstrap = ServerBootstrap(group: group)
            .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelInitializer { channel in
                self.lock.withLock { self.children.append(channel) }
                return channel.pipeline.addHandler(Handler(server: self))
            }
        let bound = try bootstrap.bind(host: "127.0.0.1", port: 0).wait()
        channel = bound
        return bound.localAddress?.port ?? 0
    }

    /// Refuse new connections and drop the ones there are.
    func stopListening() {
        try? channel?.close().wait()
        lock.withLock { children }.forEach { try? $0.close().wait() }
    }

    func stop() {
        try? channel?.close().wait()
        try? group.syncShutdownGracefully()
    }

    private func reply(to head: String) -> (bytes: [UInt8], close: Bool) {
        if head.contains("/auth/login") {
            let body = TestResponse.jsonBody(TestKit.loginSuccessBody())
            let headers = "HTTP/1.1 200 OK\r\nContent-Length: \(body.count)\r\n"
                + "Set-Cookie: axiam_access=a; Path=/\r\n\r\n"
            return ([UInt8](headers.utf8) + [UInt8](body), false)
        }
        lock.withLock { seen += 1 }
        if head.contains("/roles/") {
            return ([UInt8]("HTTP/1.1 404 X\r\nContent-Length: 0\r\n\r\n".utf8), false)
        }
        if answer.silent { return ([], true) }
        if answer.stall { return ([], false) }
        let headers = "HTTP/1.1 \(answer.status) X\r\nContent-Length: \(answer.body.count + answer.missing)\r\n"
            + "Connection: close\r\n\r\n"
        return ([UInt8](headers.utf8) + [UInt8](answer.body), true)
    }

    private final class Handler: ChannelInboundHandler, @unchecked Sendable {
        typealias InboundIn = ByteBuffer
        typealias OutboundOut = ByteBuffer

        private let server: RawServer
        private var pending = ""

        init(server: RawServer) { self.server = server }

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            var buffer = unwrapInboundIn(data)
            pending += buffer.readString(length: buffer.readableBytes) ?? ""
            // A whole request: its head and as many body bytes as it announces.
            while let end = pending.range(of: "\r\n\r\n") {
                let head = String(pending[..<end.lowerBound])
                let length = head.lowercased().components(separatedBy: "content-length: ").dropFirst().first
                    .flatMap { Int($0.prefix { $0.isNumber }) } ?? 0
                guard pending[end.upperBound...].utf8.count >= length else { return }
                pending = String(decoding: pending[end.upperBound...].utf8.dropFirst(length), as: UTF8.self)
                let reply = server.reply(to: head)
                let channel = context.channel
                var out = channel.allocator.buffer(capacity: reply.bytes.count)
                out.writeBytes(reply.bytes)
                context.writeAndFlush(wrapOutboundOut(out)).whenComplete { _ in
                    if reply.close { channel.close(promise: nil) }
                }
            }
        }
    }
}
