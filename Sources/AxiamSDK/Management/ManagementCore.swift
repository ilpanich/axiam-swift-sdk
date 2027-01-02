import Foundation

// CONTRACT.md §27 — the hand-written half of the management API.
//
// §27.8 divides this section in two. The 206 operations (29 namespaces) and their model types are
// GENERATED from `management-registry.json` (see `Scripts/gen_management.py`, and the
// files under `Generated/`). Everything in this file is the part that is written once:
// paging, per-call scope, the error sub-types, and the JSON value the spec's free-form
// objects need.

// MARK: - Paging (§27.4 rule 4)

/// One page's worth of `?offset=`/`?limit=`.
///
/// Default-constructed means the first page at the server's default size, which is what a
/// caller who does not care about paging gets by passing nothing.
public struct PageRequest: Sendable, Equatable {
    /// How many items to skip. Clamped at 0.
    public let offset: Int
    /// How many to ask for. Clamped to at least 1.
    public let limit: Int
    /// A free-text filter applied by the SERVER, before `offset`/`limit`, or `nil` for none.
    ///
    /// Matched case-insensitively against the identifying fields of whatever is being
    /// listed — a name or username, plus the record id, so a UUID out of a log line can be
    /// pasted in as-is. Which fields exactly is the server's business; `Page.total` then
    /// counts MATCHES rather than rows, which is what lets a pager built on it show a page
    /// count belonging to the result set it is paging.
    ///
    /// It lives here, beside `offset` and `limit`, rather than as an extra argument on each
    /// of the twenty generated `list` methods (§27.4 rule 4). That is what makes `next()`
    /// carry it, and so what makes a manual walk filter the WHOLE walk: one that sent the
    /// term on its first request and dropped it on the second would return the matches
    /// followed by the unfiltered tail, which reads as a server bug from the caller's side.
    ///
    /// Stored as the caller gave it; `queryPairs` is where it is normalised.
    public let search: String?

    public init(offset: Int = 0, limit: Int = 50, search: String? = nil) {
        self.offset = max(offset, 0)
        self.limit = max(limit, 1)
        self.search = search
    }

    /// The request after this one — same size and same term, advanced by exactly `limit`.
    ///
    /// **Right only for a `limit` of at most 200.** The AXIAM server clamps every page to 200
    /// rows, and a request alone cannot know how many came back, so with a larger limit this
    /// skips rows. To walk a list use ``Page/nextRequest``, which advances by the rows received.
    public func next() -> PageRequest {
        PageRequest(offset: offset + limit, limit: limit, search: search)
    }

    /// This request with `search` replaced — a COPY, leaving this one as it was.
    public func matching(_ term: String?) -> PageRequest {
        PageRequest(offset: offset, limit: limit, search: term)
    }

    /// The term as it goes on the wire, or `nil` when there is nothing to send.
    ///
    /// Trims, then treats a blank result as absent — the same normalisation the server
    /// applies, and §27.4 rule 4 makes absent and blank the SAME request: a search box that
    /// fires on every keystroke sends one the moment it is cleared, and "rows containing the
    /// empty string" is a different question from "all rows".
    ///
    /// The server's LENGTH cap is deliberately not re-implemented: a client-side truncation
    /// the server would not have made is a silently different query, and the caller has no
    /// way to see it happen.
    static func normalize(_ term: String?) -> String? {
        guard let trimmed = term?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else { return nil }
        return trimmed
    }

    /// This request as `(name, value)` query pairs, for the URL builder.
    ///
    /// Pairs rather than `URLQueryItem`: these cross an actor boundary on every call, and a
    /// tuple of `String`s is `Sendable` on every platform without depending on which
    /// Foundation build annotated `URLQueryItem`. CI compiles one leg in Swift 6 language
    /// mode, where getting that wrong is an error rather than a warning.
    var queryPairs: [(String, String)] {
        var pairs = [("offset", String(offset)), ("limit", String(limit))]
        if let term = PageRequest.normalize(search) {
            pairs.append(("search", term))
        }
        return pairs
    }
}

/// One page of a paginated response.
///
/// `total` is the SERVER's count across every page. It is NOT `items.count`, and deriving
/// one from the other is how a management tool silently processes the first fifty of four
/// hundred rows — so they are separate properties and neither is computed from the other.
///
/// A bare JSON array response is NOT a page and is never modelled as one; those operations
/// return a plain `Array`.
public struct Page<Item: Sendable>: Sendable {
    /// The items on THIS page.
    public let items: [Item]
    /// The server's total across all pages. Deliberately not `items.count`.
    public let total: Int
    /// The request that produced this page.
    public let request: PageRequest

    public init(items: [Item], total: Int, request: PageRequest) {
        self.items = items
        self.total = total
        self.request = request
    }

    /// True when this page carried nothing — rule 4's stop condition.
    public var isEmpty: Bool { items.isEmpty }

    /// How many items are on THIS page.
    public var count: Int { items.count }

    /// The request that would fetch the page after this one.
    ///
    /// It starts at this page's offset plus the number of rows received, so a server that
    /// returns fewer rows than `limit` asked for (AXIAM returns at most 200) skips none. It
    /// keeps the `limit` and the `search` term (§27.4 rule 4). Stop on an empty page, or once
    /// this page's offset plus its rows reaches `total`: a route that ignores `offset` (the
    /// organization list does) never answers an empty page.
    public var nextRequest: PageRequest {
        PageRequest(offset: request.offset + items.count, limit: request.limit, search: request.search)
    }
}

extension Page: Sequence {
    public func makeIterator() -> Array<Item>.Iterator { items.makeIterator() }
}

// MARK: - Auto-paging (§27.4 rule 4)

/// Every item of a paginated list, page after page — §27.4 rule 4's auto-paging form.
///
/// An `AsyncSequence`: `for try await role in client.roles.listAll() { … }`. Each generated
/// `list…(page:)` operation has an `…All(page:)` twin returning one of these. Building it
/// performs no I/O; iterating fetches one page at a time, starting at the given request and
/// following ``Page/nextRequest`` — the same `limit` and the same `search` on **every**
/// request, advanced by the number of rows received — until a page comes back **empty**, or the
/// offset plus the rows received reaches the page's `total` (a short page alone does not end it). An error on any page is thrown from the iteration; the items
/// already yielded stay yielded.
public struct ManagementPager<Item: Sendable>: AsyncSequence, Sendable {
    public typealias Element = Item

    private let start: PageRequest
    private let fetch: @Sendable (PageRequest) async throws -> Page<Item>

    init(start: PageRequest, fetch: @escaping @Sendable (PageRequest) async throws -> Page<Item>) {
        self.start = start
        self.fetch = fetch
    }

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(request: start, fetch: fetch)
    }

    /// Walks every page and returns every item, in order.
    public func collect() async throws -> [Item] {
        var all: [Item] = []
        for try await item in self {
            all.append(item)
        }
        return all
    }

    /// The iterator: one page buffered at a time.
    public struct AsyncIterator: AsyncIteratorProtocol {
        private var request: PageRequest?
        private let fetch: @Sendable (PageRequest) async throws -> Page<Item>
        private var buffer: [Item] = []
        private var index = 0
        private let pin = SessionPin()

        init(request: PageRequest, fetch: @escaping @Sendable (PageRequest) async throws -> Page<Item>) {
            self.request = request
            self.fetch = fetch
        }

        public mutating func next() async throws -> Item? {
            while index >= buffer.count {
                guard let current = request else { return nil }
                let fetch = self.fetch
                // Every page of one walk, under one session and acting tenant.
                let page = try await SessionPin.$current.withValue(SessionPin.current ?? pin) {
                    try await fetch(current)
                }
                if page.isEmpty {
                    request = nil
                    buffer = []
                    index = 0
                    return nil
                }
                buffer = page.items
                index = 0
                // Also over once `total` has arrived: a route that ignores `offset` (the
                // organization list does) never answers an empty page.
                let reached = page.total > 0 && current.offset + page.count >= page.total
                request = reached ? nil : page.nextRequest
            }
            let item = buffer[index]
            index += 1
            return item
        }
    }
}

// MARK: - Per-call scope (§27.4 rule 3)

/// Overrides for the `{org_id}` / `{tenant_id}` a route substitutes.
///
/// Applied with a handle's `inOrg(_:)` / `forTenant(_:)`, which return a NEW handle rather
/// than mutating the one you called them on. An administrator holding a handle to their own
/// tenant should not find it repointed at someone else's because an unrelated code path
/// re-scoped a shared object — and on a management surface that failure mode WRITES to the
/// wrong tenant.
public struct CallScope: Sendable, Equatable {
    /// Overrides `{org_id}`.
    public let orgID: String?
    /// Overrides `{tenant_id}`.
    public let tenantID: String?

    public init(orgID: String? = nil, tenantID: String? = nil) {
        self.orgID = orgID
        self.tenantID = tenantID
    }

    func withOrg(_ id: String) -> CallScope { CallScope(orgID: id, tenantID: tenantID) }
    func withTenant(_ id: String) -> CallScope { CallScope(orgID: orgID, tenantID: id) }
}

// MARK: - The §27.4 rule 7 classification

/// Why a management call failed, beyond the §2 taxonomy's three cases.
///
/// §27.4 rule 7 describes `NotFoundError` and `ConflictError` as SUB-TYPES of `AuthzError`,
/// and `ValidationError` as a sub-type of `NetworkError`. Swift's error taxonomy here is an
/// enum with exactly three cases over three *structs*, and a struct cannot be subclassed —
/// so this SDK renders the sub-type as a discriminator ON the existing struct, exactly as it
/// already renders `OAuthProtocolError` as an `AuthError` carrying `oauthError`.
///
/// The property rule 7 actually asks for is preserved either way: a
/// `catch AxiamError.authz` written before §27 existed still catches a 404 and a 409, and a
/// `catch AxiamError.network` still catches a 422.
public enum ManagementFailure: String, Sendable, Equatable {
    /// `404`. Under `AuthzError`, which is the surprising part and the deliberate part:
    /// AXIAM answers `404` for an object in another tenant PRECISELY SO a probing caller
    /// cannot tell "does not exist" from "exists, not yours". Classifying it as an
    /// authorization outcome keeps the SDK from re-drawing a line the server deliberately
    /// refused to draw.
    case notFound
    /// `409`. Also under `AuthzError` — §2 already mapped `409` there as a resource-level
    /// refusal, and rule 7 KEEPS that mapping rather than moving it.
    case conflict
}

// MARK: - The JSON value the spec's free-form objects need

/// A JSON value, for the schema properties the spec leaves free-form (`metadata`, and the
/// payload of a discriminated union).
///
/// The alternative was inventing a Swift type per free-form field, which would silently drop
/// every key this SDK did not know to declare — and the server round-trips those. This
/// round-trips them too.
///
/// `int` is a separate case from `number` on purpose: routing every JSON number through
/// `Double` would re-encode `1` as `1` only by luck of `JSONEncoder`'s formatting, and
/// `9007199254740993` not at all.
public enum ManagementJSON: Codable, Sendable, Equatable {
    case null
    case bool(Bool)
    case int(Int)
    case number(Double)
    case string(String)
    case array([ManagementJSON])
    case object([String: ManagementJSON])

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let value = try? container.decode(Bool.self) {
            self = .bool(value)
        } else if let value = try? container.decode(Int.self) {
            self = .int(value)
        } else if let value = try? container.decode(Double.self) {
            self = .number(value)
        } else if let value = try? container.decode(String.self) {
            self = .string(value)
        } else if let value = try? container.decode([ManagementJSON].self) {
            self = .array(value)
        } else if let value = try? container.decode([String: ManagementJSON].self) {
            self = .object(value)
        } else {
            throw DecodingError.dataCorruptedError(
                in: container, debugDescription: "not a JSON value")
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null: try container.encodeNil()
        case .bool(let value): try container.encode(value)
        case .int(let value): try container.encode(value)
        case .number(let value): try container.encode(value)
        case .string(let value): try container.encode(value)
        case .array(let value): try container.encode(value)
        case .object(let value): try container.encode(value)
        }
    }

    /// This value's members, when it is an object; `nil` otherwise.
    public var objectValue: [String: ManagementJSON]? {
        if case .object(let members) = self { return members }
        return nil
    }

    /// One member of this object, when it is one.
    public subscript(key: String) -> ManagementJSON? { objectValue?[key] }

    /// This value as a `String`, when it is one.
    public var stringValue: String? {
        if case .string(let value) = self { return value }
        return nil
    }

    /// An empty JSON object — what a `metadata` nobody set looks like.
    public static var emptyObject: ManagementJSON { .object([:]) }
}

// MARK: - Encoding and decoding

/// The one JSON codec the §27 surface uses.
///
/// Its whole job is to keep a `DecodingError` or an `EncodingError` from escaping as itself:
/// §2 fixes the error taxonomy at three cases, and a caller catching `AxiamError` must not
/// have a `Foundation` error type reach them from underneath it.
enum ManagementCodec {
    static func encode<T: Encodable>(_ value: T) throws -> Data {
        do {
            return try JSONEncoder().encode(value)
        } catch let refusal as AxiamError {
            // A model's own `encode(to:)` refused the value locally (e.g. an open union's
            // unknown `type`, CONTRACT.md §31.2). That refusal is already in the §2
            // taxonomy; wrapping it would turn a validation failure into a transport one.
            throw refusal
        } catch {
            throw AxiamError.network(
                NetworkError("Failed to encode a management request body", cause: error))
        }
    }

    static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        do {
            return try JSONDecoder().decode(type, from: data)
        } catch {
            throw AxiamError.network(
                NetworkError("Failed to decode a management response body", cause: error))
        }
    }

    /// The optional step-up body of `users.delete_mfa_method` and `users.reset_mfa`
    /// (CONTRACT.md §27.16 (d), §5.2 rule 4): exactly `{"current_password": "…"}` when a
    /// password is given, and `nil` — no body, so no `Content-Type` — when it is not.
    ///
    /// The password is exposed only here, into the request bytes; nothing keeps it.
    static func stepUpBody(
        _ currentPassword: Sensitive<String>?,
        stepUpToken: Sensitive<String>?,
        factorProof: SecondFactorProof?
    ) throws -> Data? {
        guard currentPassword != nil || stepUpToken != nil || factorProof != nil else { return nil }
        return try StepUpMembers.adding(
            stepUpToken: stepUpToken, factorProof: factorProof,
            to: try encode(StepUpBody(current_password: currentPassword?.wrapped)),
            operation: "step-up")
    }

    private struct StepUpBody: Encodable {
        let current_password: String?
    }

    /// A `{"items": [...], "total": n}` envelope (§27.4 rule 4).
    static func decodePage<T: Decodable & Sendable>(
        _ type: T.Type,
        from data: Data,
        request: PageRequest
    ) throws -> Page<T> {
        let envelope = try decode(PageEnvelope<T>.self, from: data)
        // `total` comes from the SERVER. Falling back to the page length when the field is
        // missing would manufacture a plausible wrong answer; 0 is the honest one, and the
        // page's own `count` is right there for anyone who wanted the other number.
        return Page(items: envelope.items, total: envelope.total ?? 0, request: request)
    }

    private struct PageEnvelope<T: Decodable>: Decodable {
        let items: [T]
        let total: Int?
    }
}
