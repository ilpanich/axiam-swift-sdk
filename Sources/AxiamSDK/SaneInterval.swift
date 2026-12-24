import Foundation

/// Bounds for durations that come from a caller or a server, so none of them traps in an integer
/// conversion, expires at once by rounding, or turns a polling loop into a busy loop.
enum SaneInterval {
    /// The longest wait a server can ask a polling loop for.
    static let maxPollSeconds = 3600

    /// A server's polling interval: `otherwise` when it is not positive.
    static func seconds(_ value: Int, otherwise: Int) -> Int {
        value > 0 ? min(value, maxPollSeconds) : otherwise
    }

    /// A request timeout: between a millisecond and a day.
    static func timeout(_ value: TimeInterval) -> TimeInterval {
        value.isNaN ? 86_400 : min(max(value, 0.001), 86_400)
    }

    /// `seconds` for `Task.sleep`, at most a year.
    static func nanoseconds(_ seconds: TimeInterval) -> UInt64 {
        seconds > 0 ? UInt64(min(seconds, 31_536_000) * 1_000_000_000) : 0
    }
}
