import Foundation
import Crypto

/// The signature algorithms this SDK accepts from AXIAM (CONTRACT.md §12.4 rule 1). The list is
/// fixed at compile time: nothing on the wire and no configuration extends it.
enum JwsAlgorithm: String, Sendable {
    case edDSA = "EdDSA"
    case es384 = "ES384"
}

/// A single JSON Web Key. AXIAM signs with `EdDSA` (`kty=OKP`, `crv=Ed25519`) by default and
/// with `ES384` (`kty=EC`, `crv=P-384`) where an operator or a client asks for it.
struct Jwk: Decodable, Sendable {
    let kty: String
    let crv: String?
    let x: String?
    let y: String?
    let kid: String?
    let use: String?
    /// The key's `alg`: `nil` only when the member is absent. A member that is present and is not
    /// a string (`null` included) is kept as `""`, so it is never read as absent.
    let alg: String?

    /// The one algorithm this key may verify (CONTRACT.md §12.4 rule 1): the one its key type
    /// implies, unless an `alg` member names anything else. `nil` for a key that is not usable.
    var algorithm: JwsAlgorithm? {
        let implied: JwsAlgorithm
        switch (kty, crv) {
        case ("OKP", "Ed25519"): implied = .edDSA
        case ("EC", "P-384"): implied = .es384
        default: return nil
        }
        return (alg ?? implied.rawValue) == implied.rawValue ? implied : nil
    }

    /// Whether `signature` over `signingInput` verifies under this key, with this key's own
    /// algorithm. An `ES384` signature is the 96 bytes `r || s`, never DER.
    func verifies(_ signature: Data, over signingInput: Data) -> Bool {
        switch algorithm {
        case .edDSA:
            guard let raw = x.flatMap(Base64URL.decode),
                  let key = try? Curve25519.Signing.PublicKey(rawRepresentation: raw)
            else { return false }
            return key.isValidSignature(signature, for: signingInput)
        case .es384:
            // The key initializer refuses a point that is not on the curve.
            guard let x = x.flatMap(Base64URL.decode), x.count == 48,
                  let y = y.flatMap(Base64URL.decode), y.count == 48,
                  let key = try? P384.Signing.PublicKey(rawRepresentation: x + y),
                  signature.count == 96,
                  let parsed = try? P384.Signing.ECDSASignature(rawRepresentation: signature)
            else { return false }
            return key.isValidSignature(parsed, for: signingInput)
        case nil:
            return false
        }
    }

    private enum CodingKeys: String, CodingKey {
        case kty, crv, x, y, kid, use, alg
    }

    init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        kty = try container.decode(String.self, forKey: .kty)
        crv = try container.decodeIfPresent(String.self, forKey: .crv)
        x = try container.decodeIfPresent(String.self, forKey: .x)
        y = try container.decodeIfPresent(String.self, forKey: .y)
        kid = try container.decodeIfPresent(String.self, forKey: .kid)
        use = try container.decodeIfPresent(String.self, forKey: .use)
        alg = container.contains(.alg) ? (try? container.decode(String.self, forKey: .alg)) ?? "" : nil
    }
}

/// A JWKS, decoded entry by entry: an entry this SDK cannot read is skipped and the rest of the
/// set still loads.
struct JwksDocument: Decodable, Sendable {
    let keys: [Jwk]

    private enum CodingKeys: String, CodingKey {
        case keys
    }

    private struct Entry: Decodable {
        let key: Jwk?

        init(from decoder: any Decoder) {
            key = try? Jwk(from: decoder)
        }
    }

    init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        keys = try container.decode([Entry].self, forKey: .keys).compactMap(\.key)
    }
}

/// The header of a JWS/JWT (`alg`, `kid`, `typ`).
///
/// `typ` is decoded so the access-token path can apply CONTRACT.md §10.1 rule 10. A `typ`
/// that is present but not a string fails the header decode, which is a refusal.
struct JwtHeader: Decodable, Sendable {
    let alg: String
    let kid: String?
    let typ: String?
}

/// A JWT `aud` claim, which RFC 7519 allows to be either a single string or an array of them.
///
/// Decoding is strict: anything that is neither shape fails the whole claim decode, so a
/// wrong-typed `aud` fails closed rather than silently reading as "no audience" (§10.1).
enum JwtAudience: Decodable, Sendable, Equatable {
    case single(String)
    case multiple([String])

    /// The audience values, normalised to a list.
    var values: [String] {
        switch self {
        case let .single(value): return [value]
        case let .multiple(values): return values
        }
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let one = try? container.decode(String.self) {
            self = .single(one)
            return
        }
        self = .multiple(try container.decode([String].self))
    }
}

/// The subset of JWT claims the guard consumes.
///
/// Every claim the §10.1 minimum local-verification set names is modelled here — an SDK cannot
/// check what it never decodes, which is how `nbf`/`iss`/`aud` went unenforced. The *checking*
/// lives in ``AxiamRequestAuthenticator``; this type only decodes, and decodes strictly: a claim
/// of the wrong JSON type (`"exp": "soon"`, `"aud": 7`) throws out of the decode rather than
/// arriving as `nil`.
///
/// `roles`, `scope` and `purpose` are deliberately **not** modelled here. A synthesized
/// `Decodable` cannot tell an absent key from an explicit `null`, and §10.1 rule 11 and §11.2
/// rule 11 turn on exactly that (and on a `roles` that is present but not an array of strings,
/// which must be a 403 and not a decode failure). They are read from the verified payload
/// itself: see ``VerifiedToken``.
struct JwtClaims: Decodable, Sendable {
    let sub: String?
    let tenant_id: String?
    let preferred_username: String?
    let email: String?
    let exp: Double?
    let nbf: Double?
    let iss: String?
    let aud: JwtAudience?
    /// RFC 7800 / RFC 8705 §3.1 confirmation claim — present **only** on a
    /// sender-constrained token (CONTRACT.md §10.1 rule 9, contract 1.15).
    ///
    /// Its presence changes what the token *is*. Without it the token is a bearer
    /// credential: whoever holds it may use it. With it, the token names a key, and
    /// accepting it without proving the caller holds that key converts it straight back
    /// into a bearer token.
    let cnf: CnfClaim?
    /// OIDC Core `sid` — the session this token was minted for (CONTRACT.md §10.4,
    /// contract 1.44).
    ///
    /// Optional and frequently absent: a client-credentials token, an RPT and a token
    /// exchange have no session behind them. That distinction is load-bearing — the
    /// revocation feed never matches a token without one, and there is no `jti` fallback,
    /// because hashing `jti` instead would match nothing while looking like it worked.
    let sid: String?
}

/// RFC 7800 confirmation claim.
///
/// Deliberately a struct with one optional field rather than an enum: RFC 7800 permits
/// confirmation methods this SDK does not implement, and such a token must still *decode*.
/// What it must not do is validate — see ``certificateThumbprint``.
public struct CnfClaim: Decodable, Sendable, Equatable {
    /// RFC 8705 §3.1 `x5t#S256` — base64url (unpadded) SHA-256 of the DER client
    /// certificate the token was issued to. `nil` when the confirmation names some other
    /// method.
    public let x5tS256: String?

    /// RFC 9449 §6.1 `jkt` — the RFC 7638 SHA-256 thumbprint of the DPoP public key the
    /// token was bound to (contract 1.16). `nil` when the confirmation names some other
    /// method.
    ///
    /// Both fields non-`nil` is a **conjunction**, not a choice — see
    /// ``AxiamRequestAuthenticator/verifyTokenBinding(_:proofs:)``.
    public let jkt: String?

    private enum CodingKeys: String, CodingKey {
        // The wire key is not a legal Swift identifier, so the mapping is explicit — and
        // it is load-bearing: a claim under any other key is not what a conforming
        // resource server reads.
        case x5tS256 = "x5t#S256"
        case jkt
    }

    /// Whether this confirmation names no method this SDK can verify.
    ///
    /// The distinction this preserves: such a token is an *unverifiable constraint*,
    /// never an absent one. Reading it as "unconstrained" is the exact downgrade §10.1
    /// rule 9 exists to prevent. It is also true of an **empty** `cnf`, which is how
    /// proto3 delivers an empty `CnfClaim` over gRPC (§10.3 rule 3).
    public var namesNothingCheckable: Bool {
        (x5tS256?.isEmpty ?? true) && (jkt?.isEmpty ?? true)
    }

    /// The certificate thumbprint this token is bound to, or `nil` when the confirmation
    /// names some other (unimplemented) method.
    ///
    /// A caller that gets `nil` from a claim that *exists* is looking at a constraint it
    /// cannot check and MUST reject the token. It must never read that as
    /// "unconstrained".
    public var certificateThumbprint: String? { x5tS256 }
}

/// The verified result of parsing a token: its claims (signature already checked).
struct VerifiedToken: Sendable {
    let claims: JwtClaims
    /// The JOSE header `typ`, verbatim (`nil` when absent) — for §10.1 rule 10.
    let typ: String?
    /// The verified payload itself. The §10.1 / §11.2 rules that turn on a member's presence or
    /// JSON type read it here, where `null` is not the same as absent.
    let payload: [String: ManagementJSON]

    /// Whether the payload carries a `purpose` member **at all**, `null` included (rule 11).
    var carriesPurpose: Bool { payload["purpose"] != nil }
    /// The `permissions` member, which marks a UMA permission token whatever it holds (rule 14).
    var permissions: ManagementJSON? { payload["permissions"] }
    /// The `roles` claim (§11.2 rule 11): `nil` when the member is absent, is `null`, or is not
    /// a JSON array of strings; an empty array stays `[]`. The two are told apart by
    /// ``rolesClaimPresent``.
    var roles: [String]? { payload["roles"]?.stringArray }
    /// Whether the token carries a well-formed `roles` array (empty or not).
    var rolesClaimPresent: Bool { roles != nil }
    /// The `scope` claim split on single spaces (RFC 6749 §3.3; §11.2 rule 11(d)). `nil` when the
    /// member is absent or not a string.
    var scopes: [String]? {
        payload["scope"]?.stringValue?.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
    }

    init(claims: JwtClaims, typ: String?, payload: Data) throws {
        self.claims = claims
        self.typ = typ
        // A payload that is not a JSON object cannot be read for these members: refuse it rather
        // than read "no purpose, no roles" out of it.
        guard let object = try? JSONDecoder().decode([String: ManagementJSON].self, from: payload) else {
            throw AuthError("Malformed JWT claims.")
        }
        self.payload = object
    }
}

/// Fetches AXIAM's org-wide JWKS (`GET {baseURL}/oauth2/jwks`), caches it for 300s, and
/// verifies EdDSA/Ed25519 JWT signatures with swift-crypto (§ JWKS in the SDK brief).
///
/// - Only `alg == "EdDSA"` tokens are accepted; any other algorithm is rejected *before* key
///   lookup (defends against alg-confusion). `alg: none` and HS-family confusion therefore never
///   reach the JWKS (CONTRACT.md §10.1 rule 1).
/// - The verifier checks the **signature only**. Every claim check — `exp`, `nbf`, `tenant_id`,
///   `iss`, `aud` — belongs to ``AxiamRequestAuthenticator``, which is the guard entry point.
/// - The network fetch is single-flighted so a burst of first-time verifications triggers one
///   HTTP request.
/// - A token whose `kid` is not in the cached set triggers **one** re-fetch per cooldown window
///   (CONTRACT.md §12.4 rule 2), so a key rotation is picked up without waiting out the cache
///   TTL, while a stream of forged `kid`s cannot drive unbounded fetching: inside the window an
///   unknown `kid` is answered from the cached set with no network call and refused.
actor JwksVerifier {
    private let transport: HTTPTransport
    private let jwksURL: URL
    private let tenantHeaderValue: String
    private let cacheTTL: TimeInterval
    /// The longest a fetched JWKS may be served without a refresh (CONTRACT.md §12.4 rule 2,
    /// contract 1.69): a larger requested TTL is clamped down to this, a smaller one is honoured.
    static let maxCacheTTL: TimeInterval = 300
    private let requestTimeout: TimeInterval
    private let unknownKidCooldown: TimeInterval
    /// How long past `cacheTTL` the held keys may still be served while every refresh fails.
    static let maxStale: TimeInterval = 300
    private let now: @Sendable () -> Date

    /// When the last unknown-`kid` re-fetch was started; `nil` until one has been.
    private var lastUnknownKidRefetch: Date?
    /// The last failed (or empty) fetch, which rate-limits the next one by the same cooldown.
    private var lastFetchFailure: (at: Date, error: Error)?
    private var cachedKeys: [Jwk] = []
    private var cachedAt: Date?
    private var inFlight: Task<[Jwk], Error>?

    /// Test seam: number of completed network fetches. Lets a test assert single-flight.
    private(set) var fetchCount: Int = 0

    init(
        transport: HTTPTransport,
        baseURL: URL,
        tenantHeaderValue: String,
        cacheTTL: TimeInterval = 300,
        requestTimeout: TimeInterval = 30,
        unknownKidCooldown: TimeInterval = 60,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.transport = transport
        self.jwksURL = baseURL.appendingPathComponent("oauth2/jwks")
        self.tenantHeaderValue = tenantHeaderValue
        // §12.4 rule 2: the TTL is at most 300 s. The stale bound below is measured from it, so an
        // unclamped value would stretch both the refresh interval and the stale window. This
        // initializer is internal and `AxiamConfig` exposes no JWKS TTL, so the value is never a
        // caller-supplied setting and no §19 `config_clamped` event is due.
        self.cacheTTL = min(cacheTTL, Self.maxCacheTTL)
        self.requestTimeout = requestTimeout
        self.unknownKidCooldown = unknownKidCooldown
        self.now = now
    }

    func currentFetchCount() -> Int { fetchCount }

    /// **Signature-only primitive — not a guard** (CONTRACT.md §10.1).
    ///
    /// Verifies a compact JWS/JWT signature against the (cached) JWKS, with `alg` held to
    /// `EdDSA` or `ES384` *before* key lookup and equal to the key's own algorithm, and returns the decoded claims **without checking any of them**: not
    /// `exp`, not `nbf`, not `tenant_id`, not `iss`, not `aud`. The JWKS trust anchor is
    /// organization-wide, so a valid signature is entirely compatible with a permanent,
    /// cross-tenant, foreign-audience token.
    ///
    /// ``AxiamRequestAuthenticator/authenticate(_:)`` is the guard; it routes through this and
    /// then applies the full §10.1 set. This entry point exists only for integrators deliberately
    /// implementing their own policy — hence the name.
    ///
    /// - Throws: ``AuthError`` for any structural, algorithm, key-lookup, or signature failure,
    ///   and for claims that are not decodable (e.g. a non-numeric `exp`).
    func verifySignatureOnlyUnchecked(token: String) async throws -> VerifiedToken {
        let segments = token.split(separator: ".", omittingEmptySubsequences: false)
        guard segments.count == 3 else {
            throw AuthError("Malformed JWT: expected 3 segments.")
        }
        guard let headerData = Base64URL.decode(String(segments[0])) else {
            throw AuthError("Malformed JWT: invalid base64url encoding.")
        }

        let header: JwtHeader
        do {
            header = try JSONDecoder().decode(JwtHeader.self, from: headerData)
        } catch {
            throw AuthError("Malformed JWT header.")
        }

        // §10.1 rule 1: reject any algorithm outside the list BEFORE looking up a key (alg-confusion
        // defence). This runs before the payload/signature are even decoded, so `alg: none` — a
        // token whose signature segment is empty by construction — is refused on its algorithm,
        // not incidentally on its encoding.
        guard let named = JwsAlgorithm(rawValue: header.alg) else {
            throw AuthError(
                "Unsupported JWT algorithm '\(header.alg)': only EdDSA and ES384 are accepted.")
        }

        guard
            let payloadData = Base64URL.decode(String(segments[1])),
            let signature = Base64URL.decode(String(segments[2])),
            !signature.isEmpty
        else {
            throw AuthError("Malformed JWT: invalid base64url encoding.")
        }

        // §12.4 rule 2: a token with no `kid` is refused outright (no single-key fallback, no
        // re-fetch: there is nothing to look for); an unknown `kid` earns at most one re-fetch per
        // cooldown window and is then refused. Both are `unknown_kid`.
        guard let kid = header.kid else {
            throw AuthError(
                "JWT header carries no 'kid'; a key id is required to select a JWKS key.",
                oauthError: "unknown_kid")
        }
        let (cached, freshlyFetched) = try await keysForVerification()
        var selected = selectKey(from: cached, kid: kid, algorithm: named)
        if selected == nil, !freshlyFetched {
            selected = selectKey(
                from: try await refetchForUnknownKid(), kid: kid, algorithm: named)
        }
        guard let jwk = selected else {
            throw AuthError("No usable key in the JWKS for the token's 'kid'.", oauthError: "unknown_kid")
        }
        // §12.4 rule 1 d: the key decides the algorithm, and the header must agree with it.
        guard jwk.algorithm == named else {
            throw AuthError("The JWT header's algorithm is not the algorithm of its key.")
        }

        // The signature covers the ASCII bytes of "base64url(header).base64url(payload)".
        let signingInput = Data((String(segments[0]) + "." + String(segments[1])).utf8)
        guard jwk.verifies(signature, over: signingInput) else {
            throw AuthError("JWT signature verification failed.")
        }

        let claims: JwtClaims
        do {
            claims = try JSONDecoder().decode(JwtClaims.self, from: payloadData)
        } catch {
            throw AuthError("Malformed JWT claims.")
        }
        return try VerifiedToken(claims: claims, typ: header.typ, payload: payloadData)
    }

    /// Resolve the JWKS key a token's header names.
    ///
    /// §13.4 observation 7: this used to fall back to "the sole EdDSA key, when
    /// unambiguous" whenever the header carried no `kid`. Kotlin, PHP and Java
    /// all reject that outright, and the fallback is fragile in exactly the
    /// situation key ids exist for — during a rotation the JWKS holds two keys,
    /// so a token that verified yesterday starts failing for a reason that has
    /// nothing to do with the token.
    ///
    /// The fallback was also reached when a `kid` **was** present but matched
    /// nothing, which is worse than the case the observation names: a token
    /// naming a key the server does not have would be verified against whatever
    /// single key happened to be published. The `kid` is now required, and a
    /// `kid` that names no published key is a hard failure rather than an
    /// invitation to guess.
    private func selectKey(from keys: [Jwk], kid: String, algorithm: JwsAlgorithm) -> Jwk? {
        let usable = keys.filter { $0.kid == kid && $0.algorithm != nil }
        return usable.first { $0.algorithm == algorithm } ?? usable.first
    }

    /// Seconds since `instant`, or `nil` when the clock reads earlier than it (it was stepped
    /// back). A negative age is never trusted: held keys are not served on it and a window that
    /// "started in the future" is over (CONTRACT.md §12.4 rule 2, settled readings 7 and 9).
    private func age(since instant: Date) -> TimeInterval? {
        let elapsed = now().timeIntervalSince(instant)
        return elapsed >= 0 ? elapsed : nil
    }

    /// Whether a cooldown window that began at `start` is still open.
    private func windowOpen(since start: Date) -> Bool {
        guard let elapsed = age(since: start) else { return false }
        return elapsed < unknownKidCooldown
    }

    private var failureWindowOpen: Bool {
        guard let failure = lastFetchFailure else { return false }
        return windowOpen(since: failure.at)
    }

    /// Test seam: waits for the fetch in flight, if any, so a test can count fetches after it.
    func awaitInFlight() async {
        if let flight = inFlight { _ = try? await flight.value }
    }

    /// The keys to verify against, and whether this call had to fetch them (a cold or unusable
    /// cache), in which case an unknown `kid` has nothing newer to be re-fetched for.
    private func keysForVerification() async throws -> ([Jwk], Bool) {
        if let cachedAt, let elapsed = age(since: cachedAt), elapsed < cacheTTL, !cachedKeys.isEmpty {
            return (cachedKeys, false)
        }
        // Past the TTL. Keys already held keep verifying while they are at most
        // `cacheTTL + maxStale` old, and verification never waits for the refresh: it is started
        // here if none is running and its window is closed, and the held keys answer now. Unbounded,
        // a key removed upstream (a rotated-out compromised key) would verify for as long as the
        // refreshes keep failing, hence the bound.
        let stale = heldKeysWithinStaleBound()
        if !stale.isEmpty {
            if inFlight == nil, !failureWindowOpen { _ = startFlight() }
            return (stale, false)
        }
        // Cold, past the bound, or the clock stepped back: nothing usable is held, so wait.
        do {
            return (try await loadKeys(), true)
        } catch {
            let stillWithinBound = heldKeysWithinStaleBound()
            if !stillWithinBound.isEmpty { return (stillWithinBound, false) }
            throw error
        }
    }

    /// The held keys, or none when they are older than `cacheTTL + maxStale` or the clock reads
    /// earlier than the last successful fetch.
    private func heldKeysWithinStaleBound() -> [Jwk] {
        guard let cachedAt, let elapsed = age(since: cachedAt), elapsed < cacheTTL + Self.maxStale else {
            return []
        }
        return cachedKeys
    }

    /// §12.4 rule 2: the single re-fetch an unknown `kid` is allowed per cooldown window.
    ///
    /// Returns the set the caller should select from. When the window is still open there is no
    /// new network call: the caller waits for a fetch already in flight, if there is one, and
    /// otherwise uses the current cache, so it always re-selects from the freshest set held.
    /// The window opens *before* the fetch, so a failing fetch is also rate-limited and concurrent
    /// unknown `kid`s see it already open. A failed refresh refuses the token (the caller finds no
    /// key) and leaves the held set, and the stale bound, exactly where they were.
    private func refetchForUnknownKid() async throws -> [Jwk] {
        let current = now()
        if let last = lastUnknownKidRefetch, windowOpen(since: last) {
            if let inFlight { return (try? await inFlight.value) ?? heldKeysWithinStaleBound() }
            return heldKeysWithinStaleBound()
        }
        // A recorded fetch failure already throttles the network: answer from the cache and do not
        // open a re-fetch window for a fetch that was never made.
        if failureWindowOpen {
            return heldKeysWithinStaleBound()
        }
        lastUnknownKidRefetch = current
        do {
            return try await loadKeys()
        } catch {
            let held = heldKeysWithinStaleBound()
            if held.isEmpty { throw error }
            return held
        }
    }

    /// Fetch the JWKS (single-flighted) and wait for the outcome.
    ///
    /// A failed fetch, or one that returns no keys, is rate-limited by the same cooldown: until it
    /// elapses the recorded failure is re-thrown with no network call, so an unavailable JWKS
    /// endpoint costs one fetch per window rather than one per presented token.
    private func loadKeys() async throws -> [Jwk] {
        if let inFlight {
            return try await inFlight.value
        }
        if let failure = lastFetchFailure, windowOpen(since: failure.at) {
            throw failure.error
        }
        return try await startFlight().value
    }

    /// Starts the single fetch (or returns the one running). The flight runs in its own task, so a
    /// caller's cancellation neither stops it nor is recorded as a failed refresh, and it records
    /// its own outcome: no caller has to be awaiting for the cache to be filled or the failure noted.
    private func startFlight() -> Task<[Jwk], Error> {
        if let inFlight { return inFlight }
        let task = Task<[Jwk], Error> { [self] in try await self.runFlight() }
        inFlight = task
        return task
    }

    private func runFlight() async throws -> [Jwk] {
        defer { inFlight = nil }
        do {
            let keys = try await fetchKeysWithDeadline()
            if keys.isEmpty { throw AuthError("Failed to use JWKS: the document holds no keys.") }
            lastFetchFailure = nil
            cachedKeys = keys
            cachedAt = now()
            return keys
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            lastFetchFailure = (at: now(), error: error)
            throw error
        }
    }

    /// The fetch with a TOTAL deadline of `requestTimeout`: the request and the reading of its
    /// body race a timer, and the loser is cancelled (AsyncHTTPClient aborts a streaming body on
    /// cancellation). The client's own timeout covers the response head only, so a server that
    /// drips the body would otherwise hold the single flight, and with it the cache, forever.
    private func fetchKeysWithDeadline() async throws -> [Jwk] {
        let limit = SaneInterval.timeout(requestTimeout)
        let nanoseconds = SaneInterval.nanoseconds(limit)
        return try await withThrowingTaskGroup(of: [Jwk]?.self) { group in
            group.addTask { [self] in try await self.fetchKeys() }
            group.addTask {
                try await Task.sleep(nanoseconds: nanoseconds)
                return nil
            }
            defer { group.cancelAll() }
            guard let first = try await group.next() else {
                throw AuthError("Failed to fetch JWKS.")
            }
            if let keys = first { return keys }
            throw AuthError("Failed to fetch JWKS: no complete response within \(limit) s.")
        }
    }

    /// The largest JWKS body read (a real set is a few hundred bytes).
    static let maxBodyBytes = 1024 * 1024

    private func fetchKeys() async throws -> [Jwk] {
        let spec = HTTPRequestSpec(
            method: .get,
            url: jwksURL,
            headers: [("Accept", "application/json"), ("X-Tenant-ID", tenantHeaderValue)],
            body: nil
        )
        let response = try await transport.execute(
            spec, timeout: requestTimeout, maxBodyBytes: Self.maxBodyBytes)
        fetchCount += 1
        guard response.body.count <= Self.maxBodyBytes else {
            throw AuthError("Failed to fetch JWKS: the response body is too large.")
        }
        // §12.4 rule 2: only a `200` is a successful fetch (a `304` needs a conditional request,
        // which this SDK never sends), so 203, 206 and the rest of 2xx are failed refreshes.
        // §12.1 rule 3, "Reads" (contract 1.76): a redirect is a NetworkError, without the Location.
        if (300..<400).contains(response.status) {
            throw AxiamError.network(NetworkError(
                "Failed to fetch JWKS: HTTP \(response.status), a redirect", statusCode: response.status))
        }
        guard response.status == 200 else {
            throw AuthError("Failed to fetch JWKS: HTTP \(response.status).")
        }
        do {
            let doc = try JSONDecoder().decode(JwksDocument.self, from: response.body)
            return doc.keys
        } catch {
            throw AuthError("Failed to decode JWKS document.")
        }
    }
}
