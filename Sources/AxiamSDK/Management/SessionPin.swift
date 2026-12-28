import Foundation

/// Holds an operation of several requests (`listAll`, a manifest plan or apply) to the session
/// and acting tenant its first request was sent under, so a login, logout or tenant switch in
/// between stops it before the next request (CONTRACT.md §9 rule 9).
final class SessionPin: @unchecked Sendable {
    private let lock = NSLock()
    private var marks: [ObjectIdentifier: SessionMark] = [:]

    /// The pin of the operation the current task is part of, if any.
    @TaskLocal static var current: SessionPin?

    /// The mark `client` was first seen under, which is `now` on the first call.
    func mark(for client: AxiamClient, now: SessionMark) -> SessionMark {
        lock.lock()
        defer { lock.unlock() }
        if let mark = marks[ObjectIdentifier(client)] { return mark }
        marks[ObjectIdentifier(client)] = now
        return now
    }
}
