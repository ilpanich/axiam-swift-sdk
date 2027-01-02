import Crypto
import Foundation

// The §22.2 wire format, in both directions.
//
// THE ONE THING THIS FILE IS CAREFUL ABOUT. Both canonical forms are built by
// hand rather than encoded from a model. The signed bytes are the message in its
// DECLARED FIELD ORDER with `hmac_signature` present and set to **null** — not
// omitted, unlike §8's own two message types — and `JSONEncoder` will order keys
// its own way and will drop or reorder the null. Every MAC here depends on
// getting that exactly right, and §22.13's committed vectors are what says it is.

/// The §22.2 primitives, exposed because §22.13 tests them directly.
public enum ReactorProtocol {
    /// §8 v2 / §22.2: a body carrying less than this is refused before anything
    /// else about it is considered — including its signature.
    public static let keyVersion = 2
    /// ±freshness window, applied in BOTH directions. A future timestamp is not
    /// "extra fresh"; it is the shape of a captured message held for later.
    public static let freshnessSkewSeconds: Int = 300

    // MARK: - Escaping

    /// serde_json's string escaping: the two mandatory escapes, the five short
    /// forms, `\u00XX` for the remaining control characters — and NOTHING else.
    /// Forward slashes stay literal and UTF-8 passes through unescaped, which is
    /// where a naive port usually diverges.
    static func quoted(_ value: String) -> String {
        var out = "\""
        for scalar in value.unicodeScalars {
            switch scalar {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\u{08}": out += "\\b"
            case "\u{0C}": out += "\\f"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if scalar.value < 0x20 {
                    out += String(format: "\\u%04x", Int(scalar.value))
                } else {
                    out.unicodeScalars.append(scalar)
                }
            }
        }
        return out + "\""
    }

    static func hmacHex(key: Sensitive<Data>, over bytes: String) -> String {
        var mac = HMAC<SHA256>(key: SymmetricKey(data: key.wrapped))
        mac.update(data: Data(bytes.utf8))
        return Array(mac.finalize()).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - §22.4 the reply

    /// The exact bytes a reply is signed over, before the MAC replaces the `null`
    /// placeholder. Exposed because §22.13's sign-direction vectors compare
    /// against `canonical_signed_json` byte-for-byte.
    ///
    /// Field order: correlation_id, tenant_id, event, decision, reason (OMITTED
    /// when absent), patch (OMITTED when absent), require_mfa (OMITTED when
    /// false), key_version, nonce, issued_at, hmac_signature (null while
    /// signing).
    ///
    /// The three conditional omissions are load-bearing. A reply that serializes
    /// `"require_mfa": false` rather than omitting it produces different
    /// canonical bytes and therefore a different MAC.
    public static func canonicalReply(
        correlationID: String,
        tenantID: String,
        event: ReactorEventName,
        decision: ReactorDecision,
        nonce: String,
        issuedAt: String
    ) -> String {
        var out = "{"
        out += "\"correlation_id\":\(quoted(correlationID)),"
        out += "\"tenant_id\":\(quoted(tenantID)),"
        out += "\"event\":\(quoted(event.rawValue)),"

        switch decision {
        case .allow, .allowWithStepUp:
            out += "\"decision\":\"allow\""
        case .deny(let reason):
            out += "\"decision\":\"deny\""
            // An empty reason is OMITTED, not sent as "": the server substitutes
            // "denied by reactor", and the omission changes the canonical bytes.
            if !reason.isEmpty { out += ",\"reason\":\(quoted(reason))" }
        case .mutate(let patch):
            out += "\"decision\":\"mutate\""
            if !patch.isEmpty {
                // Sorted, which is what the server's BTreeMap emits. A dictionary
                // left in its own order would produce a MAC that verifies only by
                // luck — and Swift's dictionary order is not even stable between
                // runs, so it would verify only sometimes.
                let entries = patch.keys.sorted().map { "\(quoted($0)):\(quoted(patch[$0]!))" }
                out += ",\"patch\":{\(entries.joined(separator: ","))}"
            }
        }

        if case .allowWithStepUp = decision { out += ",\"require_mfa\":true" }
        out += ",\"key_version\":\(keyVersion),"
        out += "\"nonce\":\(quoted(nonce)),"
        out += "\"issued_at\":\(quoted(issuedAt)),"
        out += "\"hmac_signature\":null}"
        return out
    }

    /// HMAC accepts a key of zero bytes, so an empty key is refused (§8 item 1).
    static func requireSigningKey(_ signingKey: Sensitive<Data>) throws {
        guard !signingKey.wrapped.isEmpty else {
            throw NetworkError(
                "signingKey is empty: a reactor needs the tenant's AMQP signing key (CONTRACT.md §8).",
                statusCode: 400, isValidation: true)
        }
    }

    /// The reply as it goes on the wire: the canonical bytes with the `null`
    /// placeholder replaced by the MAC computed over them.
    ///
    /// - Throws: ``ReactorReplyError`` for the two answers this SDK refuses to
    ///   serialize — `require_mfa` on any event other than `login.post_auth`
    ///   (§22.4 row 7), and a `mutate` carrying an empty patch. Both are refusals
    ///   rather than corrections: the result is NO REPLY, and the registration's
    ///   failure policy decides. ``NetworkError`` with ``NetworkError/isValidation`` set for an
    ///   empty `signingKey`.
    public static func buildReply(
        signingKey: Sensitive<Data>,
        correlationID: String,
        tenantID: String,
        event: ReactorEventName,
        decision: ReactorDecision,
        nonce: String,
        issuedAt: String
    ) throws -> String {
        try requireSigningKey(signingKey)
        if case .allowWithStepUp = decision, event != .loginPostAuth {
            throw ReactorReplyError.requireMFAOnWrongEvent(event)
        }
        if case .mutate(let patch) = decision, patch.isEmpty {
            throw ReactorReplyError.emptyMutation
        }

        let canonical = canonicalReply(
            correlationID: correlationID, tenantID: tenantID, event: event,
            decision: decision, nonce: nonce, issuedAt: issuedAt)
        let signature = hmacHex(key: signingKey, over: canonical)
        let placeholder = "\"hmac_signature\":null"
        guard let range = canonical.range(of: placeholder, options: .backwards) else {
            return canonical
        }
        return canonical.replacingCharacters(
            in: range, with: "\"hmac_signature\":\"\(signature)\"")
    }

    // MARK: - §22.3 verification

    // MARK: - §22.3 limits and framing

    /// §22.3 (contract 1.77): the largest body that is looked at.
    static let maxBodyBytes = 1_048_576
    /// §22.3 (contract 1.77): the event object is level 1.
    static let maxDepth = 128

    /// Whether `body` nests deeper than ``maxDepth``. A loop, not a recursion, and it runs
    /// before anything is parsed or hashed.
    private static func nestsTooDeeply(_ body: [UInt8]) -> Bool {
        var depth = 0
        var inString = false
        var escaped = false
        for byte in body {
            if inString {
                if escaped {
                    escaped = false
                } else if byte == UInt8(ascii: "\\") {
                    escaped = true
                } else if byte == UInt8(ascii: "\"") {
                    inString = false
                }
                continue
            }
            switch byte {
            case UInt8(ascii: "\""): inString = true
            case UInt8(ascii: "{"), UInt8(ascii: "["):
                depth += 1
                if depth > maxDepth { return true }
            case UInt8(ascii: "}"), UInt8(ascii: "]"): depth -= 1
            default: break
            }
        }
        return false
    }

    /// §22.2 (contract 1.77): whether the MAC at the end of the RECEIVED bytes is the MAC of
    /// those bytes with its value, quotes included, replaced by `null`.
    private static func hasValidSignature(_ body: [UInt8], key: Sensitive<Data>) -> Bool {
        let member = Array(",\"hmac_signature\":".utf8)
        let tail = 64 + 3  // quote, 64 hex digits, quote, brace
        guard body.count >= member.count + tail else { return false }
        let value = body.count - tail
        guard body[(value - member.count)..<value].elementsEqual(member),
              body[value] == UInt8(ascii: "\""),
              body[body.count - 2] == UInt8(ascii: "\""),
              body[body.count - 1] == UInt8(ascii: "}")
        else { return false }
        let presented = Array(body[(value + 1)..<(body.count - 2)])
        var signed = Data(body[..<value])
        signed.append(contentsOf: Array("null}".utf8))
        var mac = HMAC<SHA256>(key: SymmetricKey(data: key.wrapped))
        mac.update(data: signed)
        let expected = Array(mac.finalize()).map { String(format: "%02x", $0) }.joined()
        // Constant-time. Never `==` on the hex strings.
        return ConstantTime.equals(presented, Array(expected.utf8))
    }

    /// The top-level members of a JSON object that has already parsed: where each value
    /// stands in `body`. `nil` when a name occurs twice, which a decoder would silently
    /// resolve to one of the two.
    private static func topLevelMembers(_ body: [UInt8]) -> [[UInt8]: Range<Int>]? {
        var at = 0
        func skipSpace() {
            while at < body.count, [0x20, 0x09, 0x0A, 0x0D].contains(body[at]) { at += 1 }
        }
        func skipString() {
            at += 1
            while at < body.count, body[at] != UInt8(ascii: "\"") {
                at += body[at] == UInt8(ascii: "\\") ? 2 : 1
            }
            at += 1
        }
        var members: [[UInt8]: Range<Int>] = [:]
        skipSpace()
        guard at < body.count, body[at] == UInt8(ascii: "{") else { return nil }
        at += 1
        while true {
            skipSpace()
            guard at < body.count else { return nil }
            if body[at] == UInt8(ascii: "}") { return members }
            let nameStart = at
            skipString()
            guard at <= body.count,
                  let name = try? JSONSerialization.jsonObject(
                    with: Data(body[nameStart..<at]), options: [.fragmentsAllowed]) as? String
            else { return nil }
            skipSpace()
            at += 1  // ':'
            skipSpace()
            let valueStart = at
            var depth = 0
            while at < body.count {
                let byte = body[at]
                if byte == UInt8(ascii: "\"") {
                    skipString()
                    continue
                }
                if byte == UInt8(ascii: "{") || byte == UInt8(ascii: "[") {
                    depth += 1
                } else if byte == UInt8(ascii: "}") || byte == UInt8(ascii: "]") {
                    if depth == 0 { break }
                    depth -= 1
                } else if byte == UInt8(ascii: ","), depth == 0 {
                    break
                }
                at += 1
            }
            guard at < body.count,
                  members.updateValue(valueStart..<at, forKey: Array(name.utf8)) == nil
            else { return nil }
            if body[at] == UInt8(ascii: ",") { at += 1 }
        }
    }

    // MARK: - §22.3 verification

    /// Verify one delivery body against §22.3, in order: its size (1 MiB) and depth (128
    /// levels); the MAC over the RECEIVED bytes, which must end with
    /// `,"hmac_signature":"<64 lowercase hex>"}` (§22.2); one decoding into an object with no
    /// member name twice and an object `payload`; `key_version`; the tenant; freshness in both
    /// directions; the nonce. Nothing is decoded before the MAC has passed.
    ///
    /// - Parameter seenNonces: a set carried across deliveries. Pass `nil` to
    ///   skip replay dedup — a real reactor keeps one for its whole lifetime, and
    ///   building a fresh one per delivery defeats the check entirely, which is
    ///   why ``reactorServe(config:transport:handler:)`` owns one.
    /// - Throws: ``NetworkError`` with ``NetworkError/isValidation`` set for an empty
    ///   `signingKey`. A delivery that does not verify is a `.failure`, not a throw.
    public static func verifyEvent(
        signingKey: Sensitive<Data>,
        body: Data,
        expectedTenantID: String,
        now: Date,
        seenNonces: inout [String: Date]
    ) throws -> Result<ReactorEvent, ReactorRefusal> {
        try requireSigningKey(signingKey)
        guard body.count <= maxBodyBytes else { return .failure(.malformed) }
        let bytes = [UInt8](body)
        guard !nestsTooDeeply(bytes) else { return .failure(.malformed) }
        guard hasValidSignature(bytes, key: signingKey) else { return .failure(.badSignature) }

        guard String(bytes: bytes, encoding: .utf8) != nil,
              let root = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let members = topLevelMembers(bytes),
              root["payload"] is [String: Any],
              let payloadRange = members[Array("payload".utf8)],
              let payloadJSON = String(bytes: bytes[payloadRange], encoding: .utf8)
        else { return .failure(.malformed) }

        guard let version = root["key_version"] as? Int, version >= keyVersion else {
            return .failure(.keyVersionTooOld)
        }
        guard let tenantID = root["tenant_id"] as? String,
              let eventName = root["event"] as? String,
              let correlationID = root["correlation_id"] as? String,
              let nonce = root["nonce"] as? String,
              let issuedAtText = root["issued_at"] as? String,
              let timeoutMilliseconds = root["timeout_ms"] as? Int
        else { return .failure(.malformed) }
        guard tenantID.utf8.elementsEqual(expectedTenantID.utf8) else {
            return .failure(.tenantMismatch)
        }

        // Freshness, in BOTH directions.
        guard let issuedAt = ReactorTime.parse(issuedAtText) else { return .failure(.malformed) }
        let drift = now.timeIntervalSince1970 - issuedAt.timeIntervalSince1970
        guard abs(drift) <= Double(freshnessSkewSeconds) else { return .failure(.stale) }

        // The nonce, against the seen-set.
        // `>=`: at its expiry instant the delivery can still pass the freshness check above.
        seenNonces = seenNonces.filter { $0.value >= now }
        if seenNonces[nonce] != nil { return .failure(.replay) }
        seenNonces[nonce] = now.addingTimeInterval(Double(freshnessSkewSeconds) * 2)

        guard let event = ReactorEventName(rawValue: eventName) else {
            // Also how §22.7's exclusion refuses: those operations are in no
            // registry, so a delivery naming one never reaches a handler.
            return .failure(.unknownEvent)
        }

        return .success(ReactorEvent(
            tenantID: tenantID,
            event: event,
            correlationID: correlationID,
            payloadJSON: payloadJSON,
            timeoutMilliseconds: timeoutMilliseconds,
            nonce: nonce))
    }
}

/// RFC 3339 in UTC, both ways.
///
/// Hand-rolled rather than `ISO8601DateFormatter` because the server emits
/// exactly `%Y-%m-%dT%H:%M:%SZ` and a formatter that accepted fractional seconds
/// or an offset would parse a timestamp whose bytes are not the ones inside the
/// MAC.
enum ReactorTime {
    private static let calendar: Calendar = {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        return calendar
    }()

    static func parse(_ text: String) -> Date? {
        guard text.count == 20, text.hasSuffix("Z") else { return nil }
        let body = text.dropLast()
        let halves = body.split(separator: "T")
        guard halves.count == 2 else { return nil }
        let date = halves[0].split(separator: "-")
        let time = halves[1].split(separator: ":")
        guard date.count == 3, time.count == 3 else { return nil }
        guard let year = Int(date[0]), let month = Int(date[1]), let day = Int(date[2]),
              let hour = Int(time[0]), let minute = Int(time[1]), let second = Int(time[2])
        else { return nil }
        var components = DateComponents()
        components.year = year
        components.month = month
        components.day = day
        components.hour = hour
        components.minute = minute
        components.second = second
        components.timeZone = TimeZone(secondsFromGMT: 0)
        return calendar.date(from: components)
    }

    static func format(_ date: Date) -> String {
        let c = calendar.dateComponents(
            [.year, .month, .day, .hour, .minute, .second], from: date)
        return String(
            format: "%04d-%02d-%02dT%02d:%02d:%02dZ",
            c.year ?? 0, c.month ?? 0, c.day ?? 0, c.hour ?? 0, c.minute ?? 0, c.second ?? 0)
    }
}
