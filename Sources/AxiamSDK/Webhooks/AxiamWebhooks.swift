import Foundation
import Crypto

/// Which signature of `X-Axiam-Signature` was verified (§13.3 rules 9 and 10, contract 1.75).
public enum AxiamWebhookSignatureVersion: String, Sendable, Equatable {
    /// `HMAC-SHA256` over `t` and the body. Covers neither the delivery id nor the event type.
    case v1
    /// `HMAC-SHA-512` over `t`, the delivery id, the event type and the body.
    case v2
}

/// A webhook delivery whose signature has been verified (§13 of CONTRACT.md).
///
/// Only signed data is returned (§13.3 rule 10): an unsigned header value is never in here.
public struct AxiamWebhookEvent: Sendable, Equatable {
    /// After ``AxiamWebhookSignatureVersion/v2``, the signed `X-Axiam-Event` value. After `v1`,
    /// the string member `event` of the (signed) JSON body, or `nil`. AXIAM's user events have no
    /// such member, so expect `nil` after `v1`; do not read the unsigned header in its place.
    public let eventType: String?
    /// The signed `X-Axiam-Delivery` value, after ``AxiamWebhookSignatureVersion/v2`` only;
    /// `nil` after `v1`.
    ///
    /// This is the **at-least-once dedup key**: AXIAM retries a failed delivery under the same
    /// delivery id, so a receiver that must not act twice keeps a seen-set itself.
    public let deliveryID: String?
    /// The signed unix-seconds timestamp taken from the `t=` field of `X-Axiam-Signature`.
    public let timestamp: Int64
    /// The exact raw body bytes that were verified.
    public let body: Data
    /// Which signature was verified.
    public let signatureVersion: AxiamWebhookSignatureVersion

    public init(
        eventType: String?, deliveryID: String?, timestamp: Int64, body: Data,
        signatureVersion: AxiamWebhookSignatureVersion = .v1
    ) {
        self.eventType = eventType
        self.deliveryID = deliveryID
        self.timestamp = timestamp
        self.body = body
        self.signatureVersion = signatureVersion
    }

    /// The raw body decoded as UTF-8, when it is valid UTF-8.
    public var bodyString: String? { String(data: body, encoding: .utf8) }
}

/// Why a webhook signature verification failed (§13.3 rule 6).
///
/// Every case is deliberately coarse: no case, and no `description`, carries the expected
/// signature, the computed MAC, or the secret. Verification is fail-closed — there is no
/// "could not check, assume fine" outcome.
public enum AxiamWebhookError: Error, Sendable, Equatable, CustomStringConvertible {
    /// The `X-Axiam-Signature` header could not be parsed: empty, no `t=` field, more than one
    /// `t=` field, or no `v1=` / `v2=` field that decodes to its length.
    case malformedSignatureHeader
    /// The header parsed but carried no signature that could be checked: neither `v1=` nor
    /// `v2=`, or `requireV2` was set and `v2` could not be checked (no `v2=`, or the delivery id
    /// or event type was not supplied). "Nothing to verify" is a failure (§13.3 rules 3 and 9).
    case missingSignature
    /// The `t=` field is not a decimal integer.
    case invalidTimestamp
    /// A separately supplied `X-Axiam-Timestamp` disagrees with the signed `t=` field. Only the
    /// latter is covered by the MAC (§13.3 rule 2).
    case timestampHeaderMismatch
    /// `abs(now - t)` exceeds the tolerance — the delivery is stale **or** future-dated
    /// (§13.3 rule 5).
    case timestampOutsideTolerance
    /// No signature of the checked version matched the recomputed HMAC, or, for `v2`, the
    /// delivery id or event type is not visible ASCII of the allowed length.
    case signatureMismatch
    /// A negative tolerance was passed.
    case invalidTolerance

    public var description: String {
        switch self {
        case .malformedSignatureHeader: return "AxiamWebhookError: malformed X-Axiam-Signature header"
        case .missingSignature: return "AxiamWebhookError: X-Axiam-Signature carries no signature that can be checked"
        case .invalidTimestamp: return "AxiamWebhookError: X-Axiam-Signature t= is not an integer"
        case .timestampHeaderMismatch: return "AxiamWebhookError: X-Axiam-Timestamp disagrees with the signed t="
        case .timestampOutsideTolerance: return "AxiamWebhookError: webhook timestamp is outside the freshness window"
        case .signatureMismatch: return "AxiamWebhookError: webhook signature does not match"
        case .invalidTolerance: return "AxiamWebhookError: tolerance must be finite and not negative"
        }
    }
}

/// Verifier for AXIAM's signed-timestamp webhook deliveries (§13 of CONTRACT.md, T-145).
///
/// AXIAM signs every delivery `POST` with:
///
/// | Header | Value |
/// |---|---|
/// | `X-Axiam-Timestamp` | unix seconds, decimal ASCII |
/// | `X-Axiam-Signature` | `t=<unix_seconds>,v1=<hex>[,v1=<hex>],v2=<hex>[,v2=<hex>]` |
/// | `X-Axiam-Event` | event type |
/// | `X-Axiam-Delivery` | delivery UUID (at-least-once dedup key) |
///
/// where `v1 = HMAC-SHA256(secret, "<t>.<raw_body>")` and `v2 = HMAC-SHA-512(secret,
/// "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n<X-Axiam-Event>\n<raw_body>")`. `v2` covers the
/// delivery id and the event type; `v1` covers neither. After a secret change the server signs
/// with the new and the previous secret, so a version may occur twice. A server older than
/// AXIAM 1.8.0 sends `v1` only.
///
/// When the header has a `v2` and both the delivery id and the event type are supplied, only
/// `v2` is checked: a mismatch fails even where a `v1` matches. Set `requireV2` once your server
/// is AXIAM 1.8.0 or later; without it, somebody who captured a delivery can strip the new signature and
/// replay the body for up to five minutes under another delivery id.
///
/// ## The body must be the raw bytes off the wire
///
/// Pass the **untouched** request-body bytes. Decoding the JSON and re-serializing it changes key
/// order and whitespace, which changes the MAC input and makes every signature fail (or, worse,
/// tempts an integrator into skipping verification). In a server framework this means reading the
/// body as `Data`/`ByteBuffer` **before** any JSON decoding — e.g. Vapor's
/// `request.body.data`, not `request.content.decode(...)`.
///
/// ## Deduplication
///
/// The SDK ships no store. Key on the webhook plus ``AxiamWebhookEvent/deliveryID``, only from a
/// result verified with `v2`; keep it at least as long as the webhook retries and never less
/// than 24 hours. Claim it in one atomic step before the work, with a lease shorter than the retry
/// time that remains, mark it done after the work succeeded and release it after a failure. Answer a
/// key that is done with `2xx` and one in progress with `503`. Never key on the signature, `t` or
/// the body. With a `v1` result there is no safe key. `seen` below is your store.
///
/// ```swift
/// let event = try AxiamWebhooks.verify(
///     secret: Sensitive(webhookSecret),      // §7: the plaintext webhook secret
///     headers: requestHeaders,               // case-insensitive lookup
///     body: rawBodyData,                     // raw bytes, never re-serialized JSON
///     requireV2: true                        // AXIAM 1.8.0 or later
/// )
/// // nil unless verified with v2
/// guard let key = event.deliveryID.map({ "\(webhookName):\($0)" }) else { return try await handle(event) }
/// switch try await seen.claim(key, lease: .minutes(1)) {
/// case .done: return
/// case .inProgress: throw StillInProgress()       // answer 503: AXIAM sends it again
/// case .claimed: break
/// }
/// do { try await handle(event) } catch { await seen.release(key); throw error }
/// try await seen.markDone(key, keepFor: .hours(24))   // only after the work succeeded
/// ```
public enum AxiamWebhooks {
    /// The delivery header carrying `t=<unix_seconds>,v1=<hex>,v2=<hex>`.
    public static let signatureHeaderName = "X-Axiam-Signature"
    /// The delivery header carrying the (redundant) unix-seconds timestamp.
    public static let timestampHeaderName = "X-Axiam-Timestamp"
    /// The delivery header carrying the event type.
    public static let eventHeaderName = "X-Axiam-Event"
    /// The delivery header carrying the delivery UUID (dedup key).
    public static let deliveryHeaderName = "X-Axiam-Delivery"

    /// The §13 default freshness window: 300 seconds, applied on **both** sides of `now`.
    public static let defaultTolerance: TimeInterval = 300

    // MARK: - Verification

    /// Verify a webhook delivery.
    ///
    /// - Parameters:
    ///   - secret: the webhook's plaintext secret, wrapped per §7. Its raw UTF-8 bytes are the
    ///     HMAC key. An empty secret is refused with ``AxiamWebhookError/signatureMismatch``.
    ///   - signatureHeader: the raw `X-Axiam-Signature` value.
    ///   - body: the **raw request body bytes**, exactly as received. See the type's discussion.
    ///   - timestampHeader: the optional `X-Axiam-Timestamp` value. When supplied it MUST equal
    ///     the signed `t=` field; only `t=` is covered by the MAC.
    ///   - eventType: the `X-Axiam-Event` value exactly as received; an input of `v2`.
    ///   - deliveryID: the `X-Axiam-Delivery` value exactly as received; an input of `v2`.
    ///   - tolerance: the two-sided freshness window. Defaults to ``defaultTolerance`` (300 s).
    ///   - now: injection seam for tests. Defaults to the current time.
    ///   - requireV2: refuse a delivery that cannot be checked with `v2` (§13.3 rule 9).
    ///     Off by default; recommended once the server is AXIAM 1.8.0 or later.
    /// - Returns: the verified ``AxiamWebhookEvent``.
    /// - Throws: ``AxiamWebhookError`` — fail-closed, and never carrying the expected signature.
    @discardableResult
    public static func verify(
        secret: Sensitive<String>,
        signatureHeader: String,
        body: Data,
        timestampHeader: String? = nil,
        eventType: String? = nil,
        deliveryID: String? = nil,
        tolerance: TimeInterval = defaultTolerance,
        now: Date = Date(),
        requireV2: Bool = false
    ) throws -> AxiamWebhookEvent {
        guard tolerance.isFinite, tolerance >= 0 else { throw AxiamWebhookError.invalidTolerance }
        // A MAC under the empty key can be computed by anybody: with no secret, nothing matches.
        guard !secret.wrapped.isEmpty else { throw AxiamWebhookError.signatureMismatch }

        // 1. Parse the header into its `t` field and its signature candidates.
        let parsed = try parseSignatureHeader(signatureHeader)

        // 2. `t` is digits only. The MAC covers the field's *text*, so the recomputation below
        //    uses the raw field rather than a re-rendered integer.
        guard parsed.timestampField.utf8.allSatisfy({ (0x30...0x39).contains($0) }),
              let timestamp = Int64(parsed.timestampField) else {
            throw AxiamWebhookError.invalidTimestamp
        }

        // §13.3 rule 2: the redundant header, when supplied, must agree with the signed field.
        if let timestampHeader {
            let trimmed = timestampHeader.trimmingCharacters(in: .whitespaces)
            guard trimmed == parsed.timestampField else {
                throw AxiamWebhookError.timestampHeaderMismatch
            }
        }

        // 3. Two-sided freshness: a future-dated `t` is rejected just like a stale one.
        let skew = abs(now.timeIntervalSince1970 - Double(timestamp))
        guard skew <= tolerance else { throw AxiamWebhookError.timestampOutsideTolerance }

        let key = SymmetricKey(data: Data(secret.wrapped.utf8))

        // 4. `v2` decides when it can be checked (§13.3 rule 9).
        if parsed.hasV2, let deliveryID, let eventType {
            guard isSignedValue(deliveryID, atMost: 128), isSignedValue(eventType, atMost: 255) else {
                throw AxiamWebhookError.signatureMismatch
            }
            var mac = HMAC<SHA512>(key: key)
            mac.update(data: Data(
                "axiam-webhook-v2\n\(parsed.timestampField)\n\(deliveryID)\n\(eventType)\n".utf8))
            mac.update(data: body)
            guard matches(parsed.v2Signatures, Array(mac.finalize())) else {
                throw AxiamWebhookError.signatureMismatch
            }
            return AxiamWebhookEvent(
                eventType: eventType, deliveryID: deliveryID, timestamp: timestamp, body: body,
                signatureVersion: .v2)
        }

        // 5. Otherwise `v1`, unless the receiver requires `v2`. Nothing from an unsigned header
        //    is returned.
        guard !requireV2, parsed.hasV1 else { throw AxiamWebhookError.missingSignature }
        var mac = HMAC<SHA256>(key: key)
        mac.update(data: Data((parsed.timestampField + ".").utf8))
        mac.update(data: body)
        guard matches(parsed.signatures, Array(mac.finalize())) else {
            throw AxiamWebhookError.signatureMismatch
        }
        return AxiamWebhookEvent(
            eventType: bodyEvent(body), deliveryID: nil, timestamp: timestamp, body: body)
    }

    /// Convenience overload taking an unwrapped secret; wraps it in ``Sensitive`` (§7).
    @discardableResult
    public static func verify(
        secret: String,
        signatureHeader: String,
        body: Data,
        timestampHeader: String? = nil,
        eventType: String? = nil,
        deliveryID: String? = nil,
        tolerance: TimeInterval = defaultTolerance,
        now: Date = Date(),
        requireV2: Bool = false
    ) throws -> AxiamWebhookEvent {
        try verify(
            secret: Sensitive(secret),
            signatureHeader: signatureHeader,
            body: body,
            timestampHeader: timestampHeader,
            eventType: eventType,
            deliveryID: deliveryID,
            tolerance: tolerance,
            now: now,
            requireV2: requireV2
        )
    }

    /// Convenience overload that pulls all four `X-Axiam-*` headers out of a header dictionary
    /// (case-insensitive lookup, as HTTP header names are case-insensitive). The delivery id and
    /// event type are read here, so `v2` is checked whenever the delivery carries it.
    ///
    /// - Throws: ``AxiamWebhookError/malformedSignatureHeader`` when `X-Axiam-Signature` is absent.
    @discardableResult
    public static func verify(
        secret: Sensitive<String>,
        headers: [String: String],
        body: Data,
        tolerance: TimeInterval = defaultTolerance,
        now: Date = Date(),
        requireV2: Bool = false
    ) throws -> AxiamWebhookEvent {
        guard let signature = header(signatureHeaderName, in: headers) else {
            throw AxiamWebhookError.malformedSignatureHeader
        }
        return try verify(
            secret: secret,
            signatureHeader: signature,
            body: body,
            timestampHeader: header(timestampHeaderName, in: headers),
            eventType: header(eventHeaderName, in: headers),
            deliveryID: header(deliveryHeaderName, in: headers),
            tolerance: tolerance,
            now: now,
            requireV2: requireV2
        )
    }

    // MARK: - Internals

    /// A parsed `X-Axiam-Signature`: its single `t` field (as written) and its hex-decoded
    /// candidates of each version.
    struct ParsedSignatureHeader {
        let timestampField: String
        let signatures: [[UInt8]]
        let v2Signatures: [[UInt8]]
        /// Whether the header names the version at all, even with a value that cannot match.
        let hasV1: Bool
        let hasV2: Bool
    }

    /// Parse `t=<unix>,v1=<hex>[,v1=<hex>…][,v2=<hex>…]`.
    ///
    /// An element without `=` is a key with an empty value, and only spaces and tabs are removed.
    /// Unknown keys are ignored for forward compatibility, but the header MUST carry exactly one
    /// `t` and at least one `v1` or `v2` that decodes to its length; anything else fails closed
    /// (§13.3 rules 3 and 4). A candidate that does not decode matches nothing and does not stop
    /// the others.
    static func parseSignatureHeader(_ header: String) throws -> ParsedSignatureHeader {
        var timestampFields: [String] = []
        var v1Fields: [String] = []
        var v2Fields: [String] = []

        // Over the bytes: a `Character` would join a separator with a combining mark after it.
        for element in Array(header.utf8).split(separator: UInt8(ascii: ",")) {
            let separator = element.firstIndex(of: UInt8(ascii: "=")) ?? element.endIndex
            let key = trimmed(element[..<separator])
            let value = trimmed(element[separator...].dropFirst())
            switch key {
            case "t": timestampFields.append(value)
            case "v1": v1Fields.append(value)
            case "v2": v2Fields.append(value)
            default: continue // forward compatibility: ignore unknown keys/schemes
            }
        }

        guard timestampFields.count == 1, !timestampFields[0].isEmpty else {
            throw AxiamWebhookError.malformedSignatureHeader
        }
        guard !v1Fields.isEmpty || !v2Fields.isEmpty else {
            throw AxiamWebhookError.missingSignature
        }

        let v1 = v1Fields.compactMap { hexDecode($0) }.filter { $0.count == 32 }
        let v2 = v2Fields.compactMap { hexDecode($0) }.filter { $0.count == 64 }
        guard !v1.isEmpty || !v2.isEmpty else { throw AxiamWebhookError.malformedSignatureHeader }

        return ParsedSignatureHeader(
            timestampField: timestampFields[0], signatures: v1, v2Signatures: v2,
            hasV1: !v1Fields.isEmpty, hasV2: !v2Fields.isEmpty)
    }

    /// Without the spaces and tabs around it.
    private static func trimmed(_ bytes: ArraySlice<UInt8>) -> String {
        func isBlank(_ byte: UInt8) -> Bool { byte == 0x20 || byte == 0x09 }
        let start = bytes.firstIndex { !isBlank($0) } ?? bytes.endIndex
        let end = bytes.lastIndex { !isBlank($0) }.map { $0 + 1 } ?? start
        return String(decoding: bytes[start..<end], as: UTF8.self)
    }

    /// Constant-time compare over the DECODED bytes, against every candidate, with no early exit
    /// on the first match or mismatch.
    private static func matches(_ candidates: [[UInt8]], _ expected: [UInt8]) -> Bool {
        var matches = 0
        for candidate in candidates {
            matches |= ConstantTime.equals(candidate, expected) ? 1 : 0
        }
        return matches == 1
    }

    /// Visible ASCII (0x21-0x7E), 1 to `maximum` bytes: no value can shift a line of the `v2`
    /// input.
    private static func isSignedValue(_ value: String, atMost maximum: Int) -> Bool {
        (1...maximum).contains(value.utf8.count)
            && value.utf8.allSatisfy { (0x21...0x7E).contains($0) }
    }

    /// The string member `event` of the (already verified) JSON body.
    private static func bodyEvent(_ body: Data) -> String? {
        ((try? JSONSerialization.jsonObject(with: body)) as? [String: Any])?["event"] as? String
    }

    /// Decode an even-length hex string (either case) to bytes; `nil` when it is not valid hex.
    static func hexDecode(_ string: String) -> [UInt8]? {
        let characters = Array(string.utf8)
        guard !characters.isEmpty, characters.count % 2 == 0 else { return nil }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(characters.count / 2)
        var index = 0
        while index < characters.count {
            guard let high = nibble(characters[index]), let low = nibble(characters[index + 1]) else {
                return nil
            }
            bytes.append(high << 4 | low)
            index += 2
        }
        return bytes
    }

    private static func nibble(_ ascii: UInt8) -> UInt8? {
        switch ascii {
        case 0x30...0x39: return ascii - 0x30          // 0-9
        case 0x61...0x66: return ascii - 0x61 + 10     // a-f
        case 0x41...0x46: return ascii - 0x41 + 10     // A-F
        default: return nil
        }
    }

    private static func header(_ name: String, in headers: [String: String]) -> String? {
        let lowered = name.lowercased()
        return headers.first(where: { $0.key.lowercased() == lowered })?.value
    }
}
