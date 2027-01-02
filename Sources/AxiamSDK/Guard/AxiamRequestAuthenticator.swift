import Foundation
import Crypto

/// A minimal, framework-agnostic view of an inbound request: its method, headers and cookies.
///
/// Header lookup is case-insensitive. Adapters for concrete frameworks (Vapor, etc.) build one
/// of these from their own request type — see the README for a Vapor `AsyncMiddleware` example.
///
/// **Always pass `method`.** CONTRACT.md §3a applies the double-submit CSRF check to a request
/// whose credential came from the `axiam_access` cookie and whose method is anything other than
/// `GET`, `HEAD` or `OPTIONS`. A context built without a method is treated as state-changing
/// (fail closed): its cookie-sourced credential is admitted only with a matching `X-CSRF-Token`.
/// An `Authorization: Bearer` credential is exempt and never needs the method.
public struct AxiamRequestContext: Sendable {
    public let headers: [String: String]
    public let cookies: [String: String]
    /// The request's HTTP method, in any case, or `nil` when the adapter did not supply one
    /// (treated as state-changing for a cookie-sourced credential — §3a).
    public let method: String?

    public init(headers: [String: String] = [:], cookies: [String: String] = [:], method: String? = nil) {
        self.headers = headers
        self.cookies = cookies
        self.method = method
    }

    public func header(_ name: String) -> String? {
        let lower = name.lowercased()
        return headers.first(where: { $0.key.lowercased() == lower })?.value
    }
}

/// Framework-agnostic resource-server guard (§10 of CONTRACT.md).
///
/// Extracts the session from an inbound request (either `Authorization: Bearer <jwt>` or the
/// `axiam_access` cookie) and applies the **§10.1 minimum local-verification set** in full before
/// returning the authenticated ``AxiamUser``:
///
/// 1. signature against the org JWKS, `alg` pinned to EdDSA *before* key lookup;
/// 2. `exp` — **required**; absent or non-numeric rejects;
/// 3. `nbf` — honoured when present; a future `nbf` rejects;
/// 4. `tenant_id` — **required** and asserted against the configured tenant;
/// 5. `iss` — checked when ``AxiamConfig/expectedIssuer`` is configured;
/// 6. `aud` — must contain an expected audience, unless the application opted out with
///    ``AxiamConfig/acceptAnyTenantAudience``;
/// 7. a single named, bounded leeway (``clockSkewTolerance``) on rules 2 and 3;
/// 14. a UMA permission token is refused unless ``AxiamConfig/acceptPermissionTokens`` is set.
///
/// Every rule fails **closed**: a required claim that is absent, unparseable, or of the wrong
/// JSON type rejects the token. "The claim was missing so there was nothing to check" is never a
/// success path here. On any failure it throws ``AuthError`` (which a framework adapter surfaces
/// as HTTP 401).
public struct AxiamRequestAuthenticator: Sendable {
    let jwks: JwksVerifier
    /// The CONTRACT.md §10.4 revocation feed, or `nil` when the caller did not opt in
    /// (contract 1.44). `nil` — the default — is the feature off: nothing is fetched, and
    /// this guard behaves byte-for-byte as it did before contract 1.44.
    let revocationFeed: RevocationFeed?
    /// A testing seam only, for `exp` and `nbf`; not reachable from configuration.
    var clock: @Sendable () -> Date = { Date() }
    /// The configured tenant id a verified session must belong to (§5, §10.1 rule 4), as the one
    /// comparand; empty when none is configured.
    ///
    /// The tenant **slug** is never a comparand: `tenant_id` carries the tenant UUID. A resource
    /// server that guards requests with this type must configure ``AxiamConfig/tenantID``; a
    /// slug-only configuration cannot bind a session and rejects every token.
    let configuredTenants: [String]

    /// The `iss` an inbound token must carry, or `nil` to skip the check (§10.1 rule 5).
    let expectedIssuer: String?

    /// The audiences one of which an inbound token's `aud` must contain (§10.1 rule 6). Empty
    /// only under ``AxiamConfig/acceptAnyTenantAudience``.
    let expectedAudiences: Set<String>

    /// Whether a UMA permission token is admitted (§10.1 rule 14).
    let acceptPermissionTokens: Bool

    /// CONTRACT.md §28.5's precomputed challenge values, or `nil` when
    /// ``AxiamConfig/resourceMetadataUrl`` is unset — which is what keeps this guard byte-for-byte
    /// identical to one built before §28 existed (§28.5 rule 1).
    let mcpChallenges: McpChallenges?

    /// §10.1 rule 7 — the ONE named leeway applied to the `exp` and `nbf` comparisons.
    ///
    /// A constant, not an inline literal, and deliberately not settable: the contract forbids an
    /// operator raising the tolerance to an unbounded value.
    public static let clockSkewTolerance: TimeInterval = 60

    init(
        jwks: JwksVerifier,
        tenantID: String,
        expectedIssuer: String? = nil,
        expectedAudiences: Set<String>,
        acceptPermissionTokens: Bool = false,
        revocationFeed: RevocationFeed? = nil,
        resourceMetadataUrl: String? = nil
    ) {
        self.jwks = jwks
        self.revocationFeed = revocationFeed
        self.configuredTenants = tenantID.isEmpty ? [] : [tenantID]
        self.expectedIssuer = expectedIssuer
        self.expectedAudiences = expectedAudiences
        self.acceptPermissionTokens = acceptPermissionTokens
        // Not `throws`: `resourceMetadataUrl`, when non-`nil`, has already passed §28.4/§28.5's
        // validation in `AxiamConfig.init` — the only place this SDK constructs one from.
        self.mcpChallenges = resourceMetadataUrl.map { McpChallenges(resourceMetadataUrl: $0) }
    }

    /// The configured tenant id.
    var tenantID: String { configuredTenants.first ?? "" }

    /// Names of the access-token cookie and bearer scheme.
    static let accessCookieName = "axiam_access"

    /// ``authenticate(_:presentedProofs:)`` with a single certificate thumbprint,
    /// CONTRACT.md §10.1 **rule 9** (RFC 8705 §3 / RFC 7800, contract 1.15).
    ///
    /// This is the guard entry point for a resource server that accepts only
    /// **certificate-bound** access tokens (no DPoP). `presentedThumbprint` is the RFC
    /// 8705 §3.1 `x5t#S256` of the client certificate on the current connection, or
    /// `nil` when there is none; ``AxiamRequestAuthenticator/certificateThumbprintS256(der:)``
    /// computes it from DER bytes.
    ///
    /// A convenience over the general form because most callers with certificate
    /// evidence have exactly one thumbprint, not a full ``PresentedProofs``.
    ///
    /// **An unbound token is still accepted** here, with or without a certificate. Rule 9
    /// constrains tokens that claim a constraint; it does not make certificates mandatory.
    ///
    /// **The thumbprint must come from the transport** — the TLS peer certificate, or a
    /// value a *trusted* terminating proxy forwarded over a channel your application
    /// controls. Never from a caller-settable request header: a forgeable input makes the
    /// whole mechanism decorative.
    ///
    /// - Throws: ``AuthError`` on everything ``authenticate(_:presentedProofs:)`` throws.
    public func authenticateSenderConstrained(
        _ context: AxiamRequestContext,
        presentedThumbprint: String?
    ) async throws -> AxiamUser {
        let proofs = presentedThumbprint.map(PresentedProofs.certificate) ?? .none
        return try await authenticate(context, presentedProofs: proofs)
    }

    /// CONTRACT.md §10.1 **rule 9** — enforce a token's sender constraint against the
    /// certificate the caller presented on **this** connection.
    ///
    /// | token's `cnf`          | `presentedThumbprint` | result |
    /// |------------------------|-----------------------|--------|
    /// | absent                 | anything              | returns |
    /// | `x5t#S256`             | equal                 | returns |
    /// | `x5t#S256`             | different, or `nil`   | throws  |
    /// | present, no `x5t#S256` | anything              | throws  |
    ///
    /// The first row is why adopting this rule breaks nothing: an **unbound** token is
    /// still accepted whether or not a certificate is present.
    ///
    /// The last row is the one that is easy to get wrong. A `cnf` naming a confirmation
    /// method this SDK cannot check — a DPoP `jkt`, say — is an *unverifiable constraint*,
    /// never *no constraint*. Read the other way, a sender-constrained token silently
    /// degrades to a bearer token the day a newer AXIAM issues a confirmation this SDK
    /// predates.
    ///
    /// - Throws: ``AuthError`` on any of the three rejecting rows.
    static func verifyCertificateBinding(
        _ claims: JwtClaims,
        presentedThumbprint: String?
    ) throws {
        guard let cnf = claims.cnf else {
            // An ordinary bearer token.
            return
        }
        guard let expected = cnf.certificateThumbprint, !expected.isEmpty else {
            // Includes the DPoP case: this entry point has no proof to check, so a
            // jkt-bound token is refused rather than silently downgraded.
            throw AuthError(
                "AXIAM token carries a cnf confirmation naming a method this entry point cannot "
                    + "verify (CONTRACT.md §10.1 rule 9 — an unverifiable constraint is not an "
                    + "absent one; use verifyTokenBinding for DPoP).")
        }
        // A token naming BOTH methods is a conjunction (contract 1.16): this function can
        // establish one half and must not answer for the whole. Refusing here is what
        // stops "check whichever we can".
        if let jkt = cnf.jkt, !jkt.isEmpty {
            throw AuthError(
                "AXIAM token names both a certificate and a DPoP key; both must hold "
                    + "(CONTRACT.md §10.1 rule 9) — use verifyTokenBinding.")
        }
        guard let presented = presentedThumbprint, !presented.isEmpty else {
            throw AuthError("AXIAM token is certificate-bound but no client certificate was presented.")
        }
        guard constantTimeEqual(expected, presented) else {
            throw AuthError("AXIAM token is bound to a different client certificate than the one presented.")
        }
    }

    /// CONTRACT.md §10.1 **rule 9** in full — enforce a token's sender constraint against
    /// **every** proof the caller presented (contract 1.16).
    ///
    /// This is the complete rule, and the one to use unless your transport genuinely
    /// cannot produce a DPoP thumbprint.
    ///
    /// | token's `cnf`            | certificate     | DPoP        | result  |
    /// |--------------------------|-----------------|-------------|---------|
    /// | absent                   | anything        | anything    | returns |
    /// | `x5t#S256`               | equal           | ignored     | returns |
    /// | `x5t#S256`               | different       | ignored     | throws  |
    /// | `x5t#S256`               | `nil`           | ignored     | throws  |
    /// | `jkt`                    | ignored         | equal       | returns |
    /// | `jkt`                    | ignored         | different   | throws  |
    /// | `jkt`                    | ignored         | `nil`       | throws  |
    /// | both                     | equal           | equal       | returns |
    /// | both                     | wrong/missing   | —           | throws  |
    /// | present, names neither   | anything        | anything    | throws  |
    ///
    /// Two rows carry the weight. **Both named is a conjunction**: an operator who turned
    /// on two constraints asked for two, and satisfying the more convenient one is not
    /// compliance. **Names neither is a refusal**: a confirmation this SDK cannot
    /// interpret is an unverifiable constraint, and reading it as "unconstrained" is the
    /// exact downgrade rule 9 exists to prevent — including an *empty* `cnf`, which is how
    /// proto3 delivers an empty `CnfClaim` over gRPC (§10.3 rule 3).
    ///
    /// - Parameters:
    ///   - claims: The verified claims of the token being guarded.
    ///   - proofs: What the caller proved on this connection and request.
    /// - Throws: ``AuthError`` on any rejecting row.
    /// Internal, not `public`, for the same reason ``verifyCertificateBinding(_:presentedThumbprint:)``
    /// is: `JwtClaims` is an internal type, and Swift will not let a public
    /// signature name one. The public surface reaches rule 9 through the
    /// authenticator's own entry points.
    static func verifyTokenBinding(
        _ claims: JwtClaims,
        proofs: PresentedProofs
    ) throws {
        // The fast path, and the common one. First on purpose: an unbound token is
        // accepted with no proofs at all, which is what keeps existing deployments working
        // when a guard adopts this rule.
        guard let cnf = claims.cnf else {
            return
        }
        guard !cnf.namesNothingCheckable else {
            throw AuthError(
                "AXIAM token carries a cnf confirmation naming no method this SDK can verify "
                    + "(CONTRACT.md §10.1 rule 9 — an unverifiable constraint is not an absent one).")
        }

        // Each arm that applies must pass. Two independent checks rather than a switch on
        // the pair, precisely so "both named" needs no case of its own — it is simply
        // where both run.
        if let expected = cnf.x5tS256, !expected.isEmpty {
            guard let presented = proofs.certificateThumbprint, !presented.isEmpty else {
                throw AuthError(
                    "AXIAM token is certificate-bound but no client certificate was presented.")
            }
            guard constantTimeEqual(expected, presented) else {
                throw AuthError(
                    "AXIAM token is bound to a different client certificate than the one presented.")
            }
        }

        if let expected = cnf.jkt, !expected.isEmpty {
            guard let presented = proofs.dpopThumbprint, !presented.isEmpty else {
                throw AuthError(
                    "AXIAM token is DPoP-bound but no verified DPoP proof was presented.")
            }
            guard constantTimeEqual(expected, presented) else {
                throw AuthError(
                    "AXIAM token is bound to a different DPoP key than the one presented.")
            }
        }
    }

    /// Constant-time string comparison for rule 9.
    ///
    /// The thumbprint is usually public — it derives from a certificate sent in the clear
    /// during the handshake — so this is defence in depth. It matters most for a
    /// self-signed client, where the registered thumbprint is the whole credential.
    private static func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let lhs = Array(a.utf8)
        let rhs = Array(b.utf8)
        // Length inequality short-circuits, leaking only the length; both operands are
        // fixed-length base64url SHA-256 digests whenever either is well-formed.
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<lhs.count {
            diff |= lhs[i] ^ rhs[i]
        }
        return diff == 0
    }

    /// Compute the RFC 8705 §3.1 `x5t#S256` thumbprint of a DER client certificate:
    /// base64url-encoded SHA-256, **without** padding.
    ///
    /// Unpadded is not a style choice — RFC 7515 §2 defines base64url in JOSE as omitting
    /// `=`, and a padded value will not compare equal to what AXIAM put in the token. A
    /// well-formed value is exactly 43 characters.
    public static func certificateThumbprintS256(der: Data) -> String {
        let digest = SHA256.hash(data: der)
        return Data(digest).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Authenticate an inbound request, returning the verified identity.
    ///
    /// Applies the full §10.1 minimum local-verification set, **including rule 9**
    /// (contract 1.51): a token carrying `cnf` is not a bearer token and MUST NOT be
    /// accepted as one. `presentedProofs` is what the caller proved on **this**
    /// connection — a certificate the transport verified, a DPoP proof the caller
    /// itself verified, or both.
    ///
    /// **`presentedProofs` defaults to `.none`,** which is the correct value for the
    /// overwhelming majority of callers: this SDK ships no HTTP server of its own, so a
    /// caller with nothing to prove passes nothing. Rule 9's own first row is "absent
    /// `cnf` → returns", so an **unbound** token — every token before §6.1 existed, and
    /// every one a non-mTLS deployment will ever mint — verifies exactly as before. A
    /// **bound** token — notably a §6.1 device login's token — is now refused at this
    /// default entry point unless the caller threads through the evidence it holds.
    ///
    /// Before contract 1.51 this method applied rules 1-8 only and never rule 9, so a
    /// certificate-bound token lifted off a device and replayed as a bearer credential
    /// was accepted here — the defect §10.1 rule 9 exists to close. Every route guard in
    /// this SDK (``AxiamGuards``, the §11 helpers, the §28 MCP guard) reaches this
    /// method, so the fix is here rather than duplicated at each call site.
    ///
    /// A raw signature-only primitive (``JwksVerifier/verifySignatureOnlyUnchecked(token:)``)
    /// is deliberately *not* a substitute for this method.
    public func authenticate(
        _ context: AxiamRequestContext,
        presentedProofs: PresentedProofs = .none
    ) async throws -> AxiamUser {
        guard let token = Self.extractToken(from: context) else {
            // §28.4 vector 1: no credential is not a bad credential (RFC 6750 §3 — the automatic
            // challenge names no `error` code for a request that carried none at all).
            throw AuthError(
                "No AXIAM session: missing Authorization bearer token or axiam_access cookie.",
                challenge: mcpChallenges?.noCredential)
        }
        // CONTRACT.md §3a (N12, N21): a credential that came from the `axiam_access` cookie on a
        // state-changing request needs the double-submit check, before the token is verified and
        // before any §11 helper can run an authorization call. A Bearer credential is exempt.
        if Self.credentialIsCookieSourced(context), !Self.csrfDoubleSubmitHolds(context) {
            throw AuthzError(
                "CSRF check failed: a cookie-sourced credential on a state-changing request "
                    + "requires an X-CSRF-Token header equal to the axiam_csrf cookie "
                    + "(CONTRACT.md §3a).")
        }
        do {
            return try await authenticateVerifiedToken(token, context: context, presentedProofs: presentedProofs)
        } catch let error as AuthError {
            // §28.4 vector 2: a credential was presented and rejected. Expired, not yet valid,
            // wrong tenant, wrong audience, bad signature, an unsatisfiable `cnf`, a revoked
            // `sid` — every rejection below is `invalid_token`, indistinguishably; every
            // distinction a 401 draws for an unauthenticated stranger is an oracle (§28.4, §28.8).
            throw AuthError(
                error.message, oauthError: error.oauthError, oauthErrorDescription: error.oauthErrorDescription,
                challenge: mcpChallenges?.invalidToken)
        }
    }

    /// Every §10.1 rule below rule 1's token extraction, given an already-extracted token.
    /// Factored out of ``authenticate(_:)`` so that exactly one place attaches the §28.4
    /// `invalid_token` challenge to whichever of these rules rejects, rather than repeating it at
    /// each throw site.
    private func authenticateVerifiedToken(
        _ token: String,
        context: AxiamRequestContext,
        presentedProofs: PresentedProofs
    ) async throws -> AxiamUser {
        // §10.1 rule 1. The primitive checks the signature only — every claim rule below is this
        // guard's job. A non-numeric `exp`/`nbf` or a wrong-typed `aud` already fails there, in
        // the strict claim decode.
        let verified: VerifiedToken
        do {
            verified = try await jwks.verifySignatureOnlyUnchecked(token: token)
        } catch let error as AuthError where error.oauthError == OidcValidationCode.unknownKid.rawValue {
            // `unknown_kid` is the ID-token and logout-token vocabulary (§12.3 rule 3). The guard's
            // refusals stay indistinguishable (§28.4), so the code is not carried onto them.
            throw AuthError(error.message)
        }
        let claims = verified.claims
        let now = clock().timeIntervalSince1970

        // §10.1 rules 10 and 11 (contract 1.68; N14): the token must be an ACCESS token.
        // AXIAM signs the MFA challenge, the MFA setup token and the WebAuthn state with the
        // access-token key; they carry sub/tenant_id/iss/exp and no `aud`, so every other rule
        // admits them. Each rule alone refuses all of them — none may be skipped because another
        // is present. Rule 12 (a `kid` is required, no single-key fallback) is enforced in
        // `JwksVerifier.selectKey`. These live here, on the access-token path only: the ID token,
        // the logout token and the SSF SET reach the verifier through other entry points.
        try Self.assertAccessTokenType(verified.typ)
        // Presence is read from the verified payload (`carriesPurpose`), not from a decoded
        // optional: `"purpose": null` is a `purpose` and is refused like any other value.
        if verified.carriesPurpose {
            throw AuthError("Token carries a purpose claim; it is not an access token (CONTRACT.md §10.1 rule 11).")
        }

        // "Time claims": judged on the raw payload, before any comparison.
        guard NumericDate.claimsAreValid(verified.payload) else {
            throw AuthError("AXIAM token carries an exp, nbf or iat that is not a time (CONTRACT.md §10.1).")
        }

        // §10.1 rule 2 (SEC-080): `exp` is REQUIRED. A token with no `exp` is a permanent
        // credential and must fail closed rather than be read as "no expiry constraint". The JWKS
        // trust anchor is organization-wide, so the guard must not lean on the AXIAM server's own
        // invariant that it always mints `exp`.
        guard let exp = claims.exp else {
            throw AuthError("AXIAM token has no exp claim; refusing to accept an unbounded session.")
        }
        if exp + Self.clockSkewTolerance < now {
            throw AuthError("AXIAM session token is expired.")
        }

        // §10.1 rule 3: `nbf` is optional, but binding when present.
        if let nbf = claims.nbf, nbf - Self.clockSkewTolerance > now {
            throw AuthError("AXIAM session token is not yet valid (nbf is in the future).")
        }

        guard let subject = claims.sub, !subject.isEmpty else {
            throw AuthError("AXIAM token has no subject (sub) claim.")
        }

        // §10.1 rule 4 (SEC-072): bind the session to the *configured* tenant on EVERY verified
        // token. The JWKS is organization-wide, so a valid signature alone does not imply the
        // token was issued for this client's tenant. This runs unconditionally — it is not
        // contingent on the request carrying an X-Tenant-ID header.
        try Self.assertTenant(tokenTenant: claims.tenant_id, configured: configuredTenants)

        // §10.1 rules 5 and 6: conditional on this SDK having been configured with an expected
        // value. Unset means "not checked"; set means a mismatch — or an absent claim — rejects.
        try Self.assertIssuer(claims.iss, expected: expectedIssuer)
        try Self.assertAudience(claims.aud, expected: expectedAudiences)

        // Defense in depth: if the request also carries an explicit X-Tenant-ID and the token
        // names a different tenant, reject (catches a proxy/router routing the request as one
        // tenant while presenting another tenant's token).
        if let requestTenant = context.header("X-Tenant-ID"),
           let tokenTenant = claims.tenant_id,
           !requestTenant.isEmpty,
           !requestTenant.isSameBytes(as: tokenTenant) {
            throw AuthError("Token tenant does not match request X-Tenant-ID.")
        }

        // §10.1 rule 14: a `permissions` member marks an RPT, whatever it holds. It is refused
        // unless the application opted in, and then only a well-formed claim is read.
        var permissions: [UmaRptPermission]?
        if let claim = verified.permissions {
            guard acceptPermissionTokens, let entries = UmaRptPermission.list(from: claim) else {
                throw AuthError("Token is a UMA permission token, not a sign-in (CONTRACT.md §10.1 rule 14).")
            }
            // An entry whose own `exp` has passed counts as absent.
            permissions = entries.filter { Double($0.exp) + Self.clockSkewTolerance >= now }
        }

        // §10.1 rule 9 (contract 1.51): a token carrying `cnf` is not a bearer token and
        // MUST NOT be accepted as one without evidence the caller holds the named key.
        // `presentedProofs` defaults to `.none` at every public entry point that does not
        // thread through real transport evidence, which is the SAFE reading: rule 9's own
        // first row is "absent cnf -> returns", so an unbound token is unaffected, and a
        // bound token presented with no (or the wrong) evidence is refused here rather than
        // silently accepted as bearer. Placed after the claim checks above (an expired-but-
        // bound token reports "expired", not "unverifiable constraint") and before §10.4's
        // revocation check, which is a narrower rejection layered on an otherwise-valid token.
        try Self.verifyTokenBinding(claims, proofs: presentedProofs)

        // CONTRACT.md §10.4 (contract 1.44) — LAST, and only after every §10.1 rule above has
        // already decided to accept. The feed "only ever rejects" (rule 4), so running it here
        // rather than earlier is what makes that true: a token that fails a §10.1 rule is
        // rejected whatever the feed says, and the feed is not consulted — nor fetched — for it
        // at all.
        //
        // This sits in `authenticate` and NOT in `verifySignatureOnlyUnchecked`, so the §12.4
        // ID-token path cannot reach it: an ID token carries no AXIAM session to revoke.
        if let revocationFeed {
            // Rule 6: a token with no `sid` — client credentials, an RPT, a token exchange —
            // is never matched. Hashing `jti` instead would match nothing while looking like
            // it worked.
            if await revocationFeed.isRevoked(claims.sid) {
                throw AuthError(
                    "AXIAM session has been revoked (CONTRACT.md §10.4). The session behind this "
                        + "token no longer exists; the token itself is still validly signed and "
                        + "unexpired, which is exactly the window the revocation feed narrows.")
            }
        }

        return AxiamUser(
            userID: subject,
            tenantID: claims.tenant_id ?? tenantID,
            roles: verified.roles ?? [],
            username: claims.preferred_username,
            email: claims.email,
            // §11.2 rule 11(b): absent (or malformed) `roles` stays distinguishable from `[]`.
            rolesClaimPresent: verified.rolesClaimPresent,
            scopes: verified.scopes,
            permissions: permissions
        )
    }

    /// §10.1 rule 10: a header `typ`, when present, must name an access token —
    /// `at+jwt`, case-insensitively, with an optional `application/` prefix (RFC 7515 §4.1.9,
    /// RFC 9068 §2.1). Absent is accepted (rule 11/12 and the rest still apply); `JWT`,
    /// `axiam-mfa-challenge+jwt`, `logout+jwt` and everything else is refused.
    static func assertAccessTokenType(_ typ: String?) throws {
        guard let typ else { return }
        var normalised = typ.lowercased()
        if normalised.hasPrefix("application/") { normalised.removeFirst("application/".count) }
        guard normalised == "at+jwt" else {
            throw AuthError("Token header typ '\(typ)' is not an access token (CONTRACT.md §10.1 rule 10).")
        }
    }

    /// Cross-tenant carry-forward control (SEC-072).
    ///
    /// The JWKS endpoint is organization-wide, so a signature-valid token may have been issued
    /// for a *different* tenant of the same organization. Every verified session is therefore
    /// asserted against the configured tenant; a token with no (or an empty) `tenant_id` claim
    /// fails closed rather than being carried forward with the configured value substituted in.
    ///
    /// - Throws: ``AuthError`` when the claim is absent/empty, no tenant is configured, or the
    ///   claim names a tenant this client is not configured for. The message never echoes the
    ///   token or the claim value.
    static func assertTenant(tokenTenant: String?, configured: [String]) throws {
        guard let tokenTenant, !tokenTenant.isEmpty else {
            throw AuthError("AXIAM token has no tenant_id claim; refusing to bind it to the configured tenant.")
        }
        guard configured.contains(where: { !$0.isEmpty }) else {
            throw AuthError("AxiamRequestAuthenticator has no configured tenant to bind the session to.")
        }
        guard configured.contains(where: { $0.isSameBytes(as: tokenTenant) }) else {
            throw AuthError("Token tenant_id does not match the configured tenant.")
        }
    }

    /// §10.1 rule 5. `expected == nil` means the SDK was not configured with an issuer, so there
    /// is nothing to check. Once configured, an absent `iss` fails closed like a mismatched one.
    static func assertIssuer(_ tokenIssuer: String?, expected: String?) throws {
        guard let expected else { return }
        guard let tokenIssuer, !tokenIssuer.isEmpty else {
            throw AuthError("AXIAM token has no iss claim but an expected issuer is configured.")
        }
        guard tokenIssuer.isSameBytes(as: expected) else {
            throw AuthError("Token iss does not match the configured expected issuer.")
        }
    }

    /// §10.1 rule 6. The token's `aud` (string or array form) must contain one of `expected`,
    /// compared exactly; an absent `aud` fails closed. An empty set is the opt-out: any audience.
    static func assertAudience(_ tokenAudience: JwtAudience?, expected: Set<String>) throws {
        guard !expected.isEmpty else { return }
        guard let tokenAudience else {
            throw AuthError("AXIAM token has no aud claim but an expected audience is configured.")
        }
        guard expected.sharesBytes(with: tokenAudience.values) else {
            throw AuthError("Token aud does not contain a configured expected audience.")
        }
    }

    /// CONTRACT.md §28.3 rule 2 — true when this request is the unauthenticated `GET`/`HEAD` of
    /// the protected-resource metadata document, the one path that MUST answer with no credential
    /// even where this guard is applied globally.
    ///
    /// `false` unconditionally when ``AxiamConfig/resourceMetadataUrl`` is not configured (§28.5
    /// rule 1): there is no path to exempt from a guard that has nothing to publish.
    ///
    /// A framework adapter applying this guard as global middleware — the README's Vapor
    /// `AsyncMiddleware` example — calls this **first**, before extracting a credential, and skips
    /// straight to the next responder when it returns `true`. A document that 401s cannot start
    /// the handshake it exists to start.
    ///
    /// - Parameters:
    ///   - method: the request's HTTP method, in any case.
    ///   - path: the request's path component alone — no query string. Vapor's
    ///     `request.url.path` is exactly this; a framework whose request URL includes the query
    ///     (Express's `originalUrl`) must strip it before calling this.
    public func isProtectedResourceMetadataRequest(method: String, path: String) -> Bool {
        guard let mcpChallenges else { return false }
        let verb = method.uppercased()
        guard verb == "GET" || verb == "HEAD" else { return false }
        return path == mcpChallenges.metadataPath
    }

    static let csrfCookieName = "axiam_csrf"
    static let csrfHeaderName = "X-CSRF-Token"

    /// `true` when ``extractToken(from:)`` would take the credential from the `axiam_access`
    /// cookie rather than from a well-formed `Authorization: Bearer` header (§3a rule 1).
    static func credentialIsCookieSourced(_ context: AxiamRequestContext) -> Bool {
        if bearerToken(from: context) != nil { return false }
        if let cookie = context.cookies[accessCookieName], !cookie.isEmpty { return true }
        return false
    }

    /// `true` when the §3a double-submit check passes or does not apply: the method is safe
    /// (exactly `GET`, `HEAD`, `OPTIONS`; case-sensitive), or `X-CSRF-Token` is present, non-empty and equal —
    /// constant-time — to the `axiam_csrf` cookie. A missing method is state-changing.
    static func csrfDoubleSubmitHolds(_ context: AxiamRequestContext) -> Bool {
        // Exact and case-sensitive: `get` is not `GET`, and `uppercased()` would fold other
        // spellings (a dotless `ı` in `OPTıONS`) onto a safe method.
        if let method = context.method, ["GET", "HEAD", "OPTIONS"].contains(method) {
            return true
        }
        guard let header = context.header(csrfHeaderName), !header.isEmpty,
            let cookie = context.cookies[csrfCookieName], !cookie.isEmpty
        else { return false }
        return ConstantTime.equals(Array(header.utf8), Array(cookie.utf8))
    }

    private static func bearerToken(from context: AxiamRequestContext) -> String? {
        if let auth = context.header("Authorization") {
            let parts = auth.split(separator: " ", maxSplits: 1)
            if parts.count == 2, parts[0].lowercased() == "bearer" {
                let token = parts[1].trimmingCharacters(in: .whitespaces)
                if !token.isEmpty { return token }
            }
        }
        return nil
    }

    static func extractToken(from context: AxiamRequestContext) -> String? {
        if let token = bearerToken(from: context) { return token }
        if let cookie = context.cookies[accessCookieName], !cookie.isEmpty {
            return cookie
        }
        return nil
    }
}
