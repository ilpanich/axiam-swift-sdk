import Foundation
import NIOSSL

/// A client-identity certificate for mutual TLS (§6.1 of CONTRACT.md).
///
/// The mandatory baseline is a PEM certificate chain plus a PEM private key (PKCS#8 or
/// PKCS#1). The private key is held behind ``Sensitive`` so it never appears in any
/// debug/log output (§7). A non-PEM value fails at construction time (§6.1 rule 1).
public enum ClientCertificate: Sendable {
    /// PEM certificate chain + PEM private key.
    case pem(certificate: Data, privateKey: Sensitive<Data>)

    /// Convenience initializer taking raw PEM bytes; wraps the key in ``Sensitive``.
    public static func pem(certificate: Data, privateKey: Data) -> ClientCertificate {
        .pem(certificate: certificate, privateKey: Sensitive(privateKey))
    }
}

/// Immutable configuration for an ``AxiamClient``.
///
/// Enforces the §5 tenant rule (a tenant identifier is mandatory) and the §6 "PEM only" TLS
/// rule at construction time. There is deliberately **no** insecure/skip-verify surface (§6).
public struct AxiamConfig: Sendable {
    public let baseURL: URL
    public let tenantID: String?
    public let tenantSlug: String?
    public let orgID: String?
    public let orgSlug: String?
    public let customCA: Data?
    public let clientCertificate: ClientCertificate?
    public let requestTimeout: TimeInterval

    /// The tenant an **organization-level** principal acts on, sent as `X-Axiam-Tenant`
    /// (CONTRACT.md §5.2 rule 1, contract 1.51).
    ///
    /// `nil` by default, which is what keeps a client built before contract 1.51 sending
    /// byte-for-byte the same headers it always did: the header is sent only when this
    /// (or ``AxiamClient/actingTenant(_:)``) has set a value. A `UUID`, never a `String`
    /// — the server parses the header as a UUID and silently ignores a value that does
    /// not parse, so typing this as `UUID` is what makes "refuse a non-UUID client-side,
    /// before any wire call" (§5.2 rule 1) a property of the type rather than a runtime
    /// check this SDK has to remember to perform.
    ///
    /// Meaningful only for an organization-level principal — see
    /// ``AxiamUser/organizationLevel``. Set here, before any login exists to gate
    /// against, this value is sent as asked and the server's `403` is the answer for a
    /// principal it does not fit (§5.2 rule 1: "gate it on what the SDK knows"). It is
    /// REST-only: this SDK ships no gRPC transport, so §5.2 rule 1 has nothing else to
    /// reach.
    public let actingTenant: UUID?

    /// The `iss` the §10 guard requires an inbound access token to carry (CONTRACT.md §10.1
    /// rule 5).
    ///
    /// Optional and `nil` by default: leaving it unset means the issuer is not checked. When set,
    /// ``AxiamRequestAuthenticator`` rejects a token whose `iss` is absent or different.
    public let expectedIssuer: String?

    /// An audience the §10 guard requires an inbound access token's `aud` to contain
    /// (CONTRACT.md §10.1 rule 6).
    ///
    /// A §10 guard refuses to start without this (or ``expectedAudiences``) unless
    /// ``acceptAnyTenantAudience`` is set; a client that builds no guard needs neither. A resource
    /// server for people sets `axiam:user`, one for machines `axiam:m2m`.
    public let expectedAudience: String?

    /// Several accepted audiences: a token passes when its `aud` contains at least one of them.
    /// ``expectedAudience`` is the one-element form; setting both is allowed only when they name
    /// the same set. A blank value, an empty list and a list with a blank member all count as not
    /// configured.
    public let expectedAudiences: [String]?

    /// Makes a §10 guard admit **any audience of this tenant**: a token issued for any other
    /// service of the tenant, machines included, opens it. Every other rule, the tenant and the
    /// permission-token refusal among them, still applies. `false` by default, and refused beside
    /// an expected audience or ``resourceMetadataUrl``.
    public let acceptAnyTenantAudience: Bool

    /// Lets a §10 guard admit a UMA permission token (an RPT), for a service that is itself a UMA
    /// resource server. `false` by default, which answers `401`. The identity then carries
    /// ``AxiamUser/permissions``; a handler behind the bare guard must read it, because reaching
    /// the handler proves only that the token is genuine. It does not replace the audience rule:
    /// an RPT carries `aud: axiam:user`.
    public let acceptPermissionTokens: Bool

    /// CONTRACT.md §28.5: the URL of this resource server's own RFC 9728 protected-resource
    /// metadata document — normally the `metadataUrl` a prior call to
    /// ``AxiamClient/protectedResourceMetadata(resource:authorizationServers:scopesSupported:bearerMethodsSupported:resourceDocumentation:)``
    /// returned. Setting it is what turns §28 on (§28.5 rule 1). **`nil` by default**, which keeps
    /// every guard byte-for-byte identical to a client built before §28 existed: no
    /// `WWW-Authenticate` header on any response, no status changed, no body changed.
    ///
    /// **Requires exactly one expected audience on this same config** (§28.5 rules 2 and 3) — a resource
    /// server that publishes "tokens for me carry this `aud`" and does not check `aud` has
    /// published a claim it does not honour, and a token minted for a *different* resource server
    /// opens it. This is §28's only audience option: it reuses ``expectedAudience`` rather than
    /// adding a second one, per §28.5 rule 2's explicit prohibition on that.
    public let resourceMetadataUrl: String?

    /// Whether the §16 bounded read-only retry policy is active. **`true` by default.**
    ///
    /// There is deliberately no property for the attempt cap, the base delay or the delay cap:
    /// §16.1 permits *lowering* the budget or disabling it, never raising it, and a caller who can
    /// raise them turns one client into the herd a backoff exists to prevent. Set `false` for
    /// exactly one attempt — the right choice for a caller who owns their own retry layer and
    /// knows their own deadline.
    public let retryEnabled: Bool

    /// The §17 decision-memo TTL. **`nil` by default, which means disabled** — not "cache for zero
    /// seconds".
    ///
    /// A value above 5 s is **clamped** to 5 s rather than rejected (§17.1 rule 2), and the clamp
    /// is announced through the §19 ``TelemetryEvent/configClamped(setting:requested:effective:contractReference:)``
    /// event rather than applied in silence.
    ///
    /// > Important: **Read-your-own-writes is not guaranteed.** The staleness bound is the TTL in
    /// > both directions: a grant revoked on the server can still read as allowed for up to the
    /// > TTL, and a grant just *added* can still read as denied for up to the TTL. An admin UI that
    /// > grants a role and immediately re-checks is the case that breaks, and it breaks silently.
    /// > Switch this on having read that, not because it looks like an easy win.
    public let decisionMemoTtl: TimeInterval?

    /// An optional §19 telemetry sink.
    ///
    /// Invoked on the calling task from inside the client actor, so it must not block: §19.2 rule
    /// 4 makes buffering the caller's job so they can pick the policy. With none installed the
    /// cost is one optional check per request.
    public let telemetryHook: TelemetryHook?

    /// The relying party's OAuth2 `client_id` (§12.1).
    ///
    /// Client **configuration**, not a per-call argument: §12.3 keeps it here so the nine
    /// operations cannot disagree about which client they are. Required before `oidcBegin`,
    /// `oidcExchange`, `oidcRefresh`, `loginClientCredentials`, `introspect`, `revoke`,
    /// `deviceAuthorize`/`devicePoll`, `tokenExchange` and `logoutURL` can be used.
    public let oidcClientID: String?

    /// The confidential client's secret (§12.1 note 3: `client_secret_post`).
    ///
    /// Omit for a public client — the authorization-code + PKCE flow does not need one.
    /// `introspect` and `revoke` do (§12.1 note 4), and say so when it is absent.
    public let oidcClientSecret: Sensitive<String>?

    /// Discovery-document cache TTL (§12.3 rule 6). Values below the five-minute floor are
    /// raised to it; a shorter one would be a self-inflicted round trip on a per-origin
    /// protocol artifact that is not a credential.
    public let oidcDiscoveryTTL: TimeInterval

    /// Clock skew allowed on the §12.4 rule 5 time checks, in seconds.
    ///
    /// Clamped **down** to 60 s — the rule permits at most that in either direction and requires
    /// a larger configured value to be clamped rather than rejected. A negative value clamps to
    /// zero, and a NaN is read as the default.
    public let oidcClockSkew: TimeInterval

    /// Whether to poll the CONTRACT.md §10.4 session-revocation feed (contract 1.44).
    ///
    /// **Off by default**, and that default is the whole point: a client built before
    /// contract 1.44 fetches nothing and behaves byte-for-byte as it did. Turning it on lets
    /// a guard reject a revoked session within one poll interval rather than one token
    /// lifetime, for one cacheable fetch per interval — and it can only ever turn an accept
    /// into a reject. A deployment that does not publish the feed is unaffected: an
    /// unreachable or unusable document behaves exactly as no feed at all.
    public let revocationFeedEnabled: Bool

    /// Told about trouble the SDK works around by itself, such as a revocation feed that keeps
    /// failing (§10.4 rule 2). One line of text that holds no token. Writes to standard error
    /// by default.
    public let warningHook: @Sendable (String) -> Void

    /// How long a fetched revocation set is served before a refetch is attempted.
    ///
    /// `nil` means ``RevocationFeed/defaultPollInterval`` (30 s). Clamped **up** to
    /// ``RevocationFeed/minPollInterval`` (15 s) rather than refused: a caller who asks for
    /// something faster gets the fastest thing on offer. Ignored when
    /// ``revocationFeedEnabled`` is `false`.
    public let revocationPollInterval: TimeInterval?

    /// Designated initializer.
    ///
    /// - Throws: ``AuthError`` if neither `tenantID` nor `tenantSlug` is supplied (§5), or if
    ///   both `orgID` and `orgSlug` are supplied (they are mutually exclusive);
    ///   ``NetworkError`` if `baseURL` is not `https` and its host is not loopback (§6), or if
    ///   `resourceMetadataUrl` is set without exactly one expected audience, beside
    ///   `acceptAnyTenantAudience`, or is outside CONTRACT.md §28.4's syntax (§28.5 rule 2).
    public init(
        baseURL: URL,
        tenantID: String? = nil,
        tenantSlug: String? = nil,
        orgID: String? = nil,
        orgSlug: String? = nil,
        customCA: Data? = nil,
        clientCertificate: ClientCertificate? = nil,
        actingTenant: UUID? = nil,
        requestTimeout: TimeInterval = 30,
        expectedIssuer: String? = nil,
        expectedAudience: String? = nil,
        expectedAudiences: [String]? = nil,
        acceptAnyTenantAudience: Bool = false,
        acceptPermissionTokens: Bool = false,
        resourceMetadataUrl: String? = nil,
        retryEnabled: Bool = true,
        decisionMemoTtl: TimeInterval? = nil,
        telemetryHook: TelemetryHook? = nil,
        oidcClientID: String? = nil,
        oidcClientSecret: Sensitive<String>? = nil,
        oidcDiscoveryTTL: TimeInterval = 300,
        oidcClockSkew: TimeInterval = 60,
        revocationFeedEnabled: Bool = false,
        revocationPollInterval: TimeInterval? = nil,
        warningHook: (@Sendable (String) -> Void)? = nil
    ) throws {
        // §5: a tenant identifier is non-optional and cannot be deferred.
        let hasTenant = (tenantID?.isBlank == false) || (tenantSlug?.isBlank == false)
        guard hasTenant else {
            throw AuthError(
                "AxiamConfig requires either tenantID or tenantSlug (§5: no default tenant). "
                + "To sign in an organization-level principal, name the organization's reserved "
                + #"tenant, whose slug is "organization" (§5.2.1)."#
            )
        }
        // §5.2.1 rule 2: an SDK MUST NOT send an empty-string slug. The check
        // above is an *aggregate* — a blank `tenantSlug` beside a real
        // `tenantID` satisfies it, and the blank one is then stored and
        // serialized into every login body.
        //
        // Nothing can carry a blank slug, so the server resolves nothing — and
        // on /auth/opaque/login/start it fails on the workspace *before* the
        // tenant's OPAQUE mode is read, so the 404 that means "OPAQUE is not
        // offered here" never arrives, this SDK has no fallback to take, and
        // sign-in fails even against a tenant with OPAQUE disabled.
        //
        // `nil` stays fine: that is what "not named" looks like, and the server
        // reads an unnamed tenant as the organization's own scope.
        if tenantSlug?.isBlank == true {
            throw AuthError("AxiamConfig: tenantSlug must not be blank — leave it nil or name a tenant (§5, §5.2.1).")
        }
        if tenantID?.isBlank == true {
            throw AuthError("AxiamConfig: tenantID must not be blank — leave it nil or name a tenant (§5, §5.2.1).")
        }
        if orgSlug?.isBlank == true {
            throw AuthError("AxiamConfig: orgSlug must not be blank — leave it nil or name the organization (§5.1, §5.2.1).")
        }
        if orgID?.isBlank == true {
            throw AuthError("AxiamConfig: orgID must not be blank — leave it nil or name the organization (§5.1, §5.2.1).")
        }
        // org identifiers are optional but mutually exclusive.
        if (orgID?.isEmpty == false) && (orgSlug?.isEmpty == false) {
            throw AuthError("AxiamConfig accepts at most one of orgID or orgSlug, not both.")
        }
        // §6: a plaintext base URL is refused up front (SEC-073).
        try Self.validateSecureBaseURL(baseURL)

        // §10.1 "A tolerance that is not finite": none of these has a value NaN or an infinity
        // could mean. (`oidcClockSkew` and `decisionMemoTtl` are clamped to their documented
        // maxima below.)
        for (name, value) in [
            ("requestTimeout", requestTimeout), ("oidcDiscoveryTTL", oidcDiscoveryTTL),
            ("revocationPollInterval", revocationPollInterval ?? 0),
        ] where !value.isFinite {
            throw NetworkError("AxiamConfig: \(name) must be finite.", statusCode: 400, isValidation: true)
        }

        // CONTRACT.md §28.5 rule 2: refused at construction, before either option can reach a
        // guard. Both checks run only when `resourceMetadataUrl` is actually set — §28 stays
        // opt-in, and a deployment that never sets it never reaches this branch.
        if let resourceMetadataUrl {
            let audiences = Self.audienceSet(expectedAudiences) ?? Self.audienceSet(expectedAudience.map { [$0] })
            guard audiences?.count == 1, !acceptAnyTenantAudience else {
                throw McpResourceServer.refuse(
                    "AxiamConfig", "resourceMetadataUrl",
                    "requires exactly one expectedAudience on the same config, and no acceptAnyTenantAudience "
                        + "(CONTRACT.md §28.5 rules 2 and 3): "
                        + "announcing a resource identifier obliges this server to check that an inbound "
                        + "token's aud is that identifier, and a resource server that announces itself "
                        + "without checking is opened by a token minted for somebody else"
                )
            }
            // §28.4's own validation of `resource_metadata`: absolute URI (query/fragment
            // permitted), https except on a loopback host, and no character the challenge cannot
            // carry unescaped. Refusing here — at construction — is what makes an invalid value a
            // startup failure rather than a surprise on the first 401.
            _ = try McpResourceServer.requireAbsoluteUri(
                "AxiamConfig", "resourceMetadataUrl", resourceMetadataUrl, .locator)
            guard McpResourceServer.isAll(resourceMetadataUrl, McpResourceServer.isNqchar) else {
                throw McpResourceServer.refuse(
                    "AxiamConfig", "resourceMetadataUrl",
                    "must carry no '\"', no '\\', no space and no control character (CONTRACT.md §28.4) — "
                        + "a correctly encoded URL cannot, so one that does has not been encoded"
                )
            }
        }

        self.baseURL = baseURL
        self.tenantID = tenantID
        self.tenantSlug = tenantSlug
        self.orgID = orgID
        self.orgSlug = orgSlug
        self.customCA = customCA
        self.clientCertificate = clientCertificate
        self.actingTenant = actingTenant
        self.requestTimeout = requestTimeout
        self.expectedIssuer = expectedIssuer
        self.expectedAudience = expectedAudience
        self.expectedAudiences = expectedAudiences
        self.acceptAnyTenantAudience = acceptAnyTenantAudience
        self.acceptPermissionTokens = acceptPermissionTokens
        self.resourceMetadataUrl = resourceMetadataUrl
        self.retryEnabled = retryEnabled
        // Stored UNCLAMPED. The clamp happens when the memo is built, so the §19 `configClamped`
        // event can report what the caller actually asked for rather than the value it was
        // quietly turned into.
        self.decisionMemoTtl = decisionMemoTtl
        self.telemetryHook = telemetryHook
        self.oidcClientID = oidcClientID
        self.oidcClientSecret = oidcClientSecret
        // Both clamps are applied here rather than at use: unlike the §17 memo TTL, neither is
        // reported through a §19 event, so there is nothing to preserve the original value for.
        self.oidcDiscoveryTTL = max(oidcDiscoveryTTL, 300)
        // NaN passes through `min`/`max` and would make every time comparison false.
        self.oidcClockSkew = oidcClockSkew.isNaN ? 60 : min(max(oidcClockSkew, 0), 60)
        self.revocationFeedEnabled = revocationFeedEnabled
        self.warningHook = warningHook ?? {
            FileHandle.standardError.write(Data("axiam: \($0)\n".utf8))
        }
        self.revocationPollInterval = revocationPollInterval
    }

    // MARK: - §10.1 the guard's audience

    /// A configured audience list, or `nil` when it counts as not configured.
    private static func audienceSet(_ values: [String]?) -> Set<String>? {
        guard let values, !values.isEmpty, !values.contains(where: \.isBlank) else { return nil }
        return Set(values)
    }

    /// The audiences a §10 guard checks, empty only under ``acceptAnyTenantAudience``.
    ///
    /// - Throws: ``NetworkError`` (a client-side validation error, as §28.5's) unless exactly one
    ///   of an expected audience and the opt-out is configured.
    func guardAudiences() throws -> Set<String> {
        func refuse(_ detail: String) -> NetworkError {
            NetworkError(
                "A guard cannot start: \(detail) (CONTRACT.md §10.1).",
                statusCode: 400, isValidation: true)
        }
        let single = Self.audienceSet(expectedAudience.map { [$0] })
        let several = Self.audienceSet(expectedAudiences)
        if let single, let several, single != several {
            throw refuse("expectedAudience and expectedAudiences name different audiences")
        }
        let audiences = several ?? single ?? []
        guard audiences.isEmpty == acceptAnyTenantAudience else {
            throw refuse(
                "set exactly one of expectedAudience (\"axiam:user\" for a resource server that serves "
                    + "people, \"axiam:m2m\" for machines) and acceptAnyTenantAudience, which admits a "
                    + "token issued for any service of the tenant")
        }
        return audiences
    }

    // MARK: - §6 transport-scheme guard

    /// `true` when `host` is a loopback literal — the sole exception to the `https`-only rule.
    ///
    /// `URL.host` reports an IPv6 literal without its brackets, but the bracketed form is
    /// accepted too in case a raw authority string is passed in.
    static func isLoopbackHost(_ host: String) -> Bool {
        switch host.lowercased() {
        case "localhost", "127.0.0.1", "::1", "[::1]":
            return true
        default:
            return false
        }
    }

    /// Reject a plaintext (non-TLS) base URL at construction time (§6, SEC-073).
    ///
    /// Every AXIAM transport must run over TLS: the client forwards the tenant identifier, the
    /// CSRF token and the session cookies on every request, and `login` carries the user's
    /// password — none of which may traverse a cleartext link. TLS is already strict *when*
    /// `https` is used (see ``makeTLSConfiguration()``), so the remaining hole is a misconfigured
    /// `http://` base that silently downgrades the whole session; it is refused rather than
    /// accepted.
    ///
    /// The single, deliberate exception is a loopback host (`localhost`, `127.0.0.1`, `::1`) so
    /// local development and integration tests against a non-TLS dev server still work. There is
    /// no flag that disables the check for a routable host.
    ///
    /// - Throws: ``NetworkError`` naming both schemes; the message contains no secret.
    static func validateSecureBaseURL(_ url: URL) throws {
        let scheme = url.scheme?.lowercased() ?? ""
        if scheme == "https" { return }
        if let host = url.host, isLoopbackHost(host) { return }
        throw NetworkError(
            "AxiamConfig baseURL must use the encrypted `https://` scheme "
                + "(got `\(scheme.isEmpty ? "<none>" : scheme)://`); plaintext transport is refused "
                + "because it would expose credentials, session cookies, CSRF and tenant headers. "
                + "The only exception is a loopback host (localhost/127.0.0.1/::1) for local "
                + "development (§6)."
        )
    }

    /// The value injected as the `X-Tenant-ID` header on every request (§5). Prefers the UUID
    /// form when both are present.
    var tenantHeaderValue: String {
        if let tenantID, !tenantID.isEmpty { return tenantID }
        return tenantSlug ?? ""
    }

    /// Build the NIOSSL `TLSConfiguration` for this config (§6 + §6.1).
    ///
    /// Strict server verification (`.fullVerification`) is **always** on. A `customCA` adds a
    /// trust root for development self-signed servers; a `clientCertificate` installs the mTLS
    /// client identity. There is no code path that weakens verification, and none that lowers
    /// the TLS 1.3 minimum protocol version (§6.3).
    ///
    /// - Throws: ``NetworkError`` if any PEM material fails to parse (§6/§6.1: PEM-only, clear
    ///   error at construction time).
    func makeTLSConfiguration() throws -> TLSConfiguration {
        var tls = TLSConfiguration.makeClientConfiguration()
        // Strict verification is mandatory and immutable (§6). Set explicitly for clarity.
        tls.certificateVerification = .fullVerification
        // CONTRACT.md §6.3, contract 1.73: TLS 1.3 is the floor, on this client's configuration
        // only (never a process-wide default) and with no way to lower it. A peer that speaks
        // only TLS 1.2 or older fails the handshake, surfaced as `AxiamError.network`. This one
        // configuration backs every connection the SDK opens: REST, the JWKS and discovery
        // fetches (same transport) and the §6.1 mTLS path (the client identity is added below).
        tls.minimumTLSVersion = .tlsv13
        // CONTRACT.md §34.15 (e), contract 1.71: an AXIAM listener may present a P-521 leaf,
        // or an Ed25519 one (the server's own default PKI). BoringSSL's default verification
        // list leaves out both `ecdsa_secp521r1_sha512` and `ed25519`, so such a server's
        // handshake would fail on its ClientHello. This is BoringSSL's default list, in its
        // order, with P-521 added after P-384 and Ed25519 appended — this connection's offer
        // only, never a process-wide setting, and no algorithm is removed.
        tls.verifySignatureAlgorithms = Self.verifySignatureAlgorithms
        // CONTRACT.md §6.2, contract 1.70: offer the hybrid post-quantum group first, X25519 and
        // the NIST curves after it. Set on this connection's configuration only — swift-nio-ssl
        // applies it to the SSL_CTX built from it, never process-wide — and spelled out rather
        // than left to swift-nio-ssl's default, so the offer does not move when that default does.
        tls.curves = Self.keyExchangeGroups

        if let customCA {
            do {
                let caCerts = try NIOSSLCertificate.fromPEMBytes(Array(customCA))
                guard !caCerts.isEmpty else {
                    throw NetworkError("customCA did not contain any PEM certificate.")
                }
                tls.trustRoots = .certificates(caCerts)
            } catch let error as NetworkError {
                throw error
            } catch {
                throw NetworkError("customCA is not valid PEM (§6: PEM-only).", cause: error)
            }
        }

        if let clientCertificate {
            try Self.applyClientCertificate(clientCertificate, to: &tls)
        }

        return tls
    }

    /// The signature algorithms this SDK accepts from a server in the TLS handshake: BoringSSL's
    /// default verification list, in its order, plus `ecdsa_secp521r1_sha512` (§34.15 (e)) and,
    /// appended, `ed25519` (AXIAM server certificates may be Ed25519).
    static let verifySignatureAlgorithms: [SignatureAlgorithm] = [
        .ecdsaSecp256R1Sha256,
        .rsaPssRsaeSha256,
        .rsaPkcs1Sha256,
        .ecdsaSecp384R1Sha384,
        .rsaPssRsaeSha384,
        .rsaPkcs1Sha384,
        .ecdsaSecp521R1Sha512,
        .rsaPssRsaeSha512,
        .rsaPkcs1Sha512,
        .rsaPkcs1Sha1,
        .ed25519,
    ]

    /// The key-exchange groups this SDK offers, in preference order (CONTRACT.md §6.2 rule 1).
    ///
    /// `X25519MLKEM768` first, so a server that selects by the client's order — AXIAM's rustls
    /// listeners do — negotiates it; X25519 next, as the classical fallback; then P-256 (for
    /// FIPS-mode and hardware peers) and P-384. BoringSSL sends key shares for the first group
    /// and for the first classical one, so a classical-only server answers without a
    /// `HelloRetryRequest`. Nothing here *requires* the hybrid group (rule 2). These are also
    /// swift-nio-ssl's own default groups, so replacing its list drops none (rule 7).
    /// `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` are absent: its BoringSSL has neither.
    static let keyExchangeGroups: [NIOTLSCurve] = [
        .x25519_MLKEM768,
        .x25519,
        .secp256r1,
        .secp384r1,
    ]

    /// Isolated so the client-cert path stays separate from server-verification code (§6.1 rule 2).
    static func applyClientCertificate(_ cert: ClientCertificate, to tls: inout TLSConfiguration) throws {
        switch cert {
        case let .pem(certificate, privateKey):
            do {
                let chain = try NIOSSLCertificate.fromPEMBytes(Array(certificate))
                    .map { NIOSSLCertificateSource.certificate($0) }
                guard !chain.isEmpty else {
                    throw NetworkError("clientCertificate chain contained no PEM certificate.")
                }
                let key = try NIOSSLPrivateKey(bytes: Array(privateKey.wrapped), format: .pem)
                tls.certificateChain = chain
                tls.privateKey = .privateKey(key)
            } catch let error as NetworkError {
                throw error
            } catch {
                throw NetworkError("clientCertificate is not valid PEM (§6.1: PEM cert + PEM key).", cause: error)
            }
        }
    }
}

/// A string of only whitespace is not an identifier (§5.2.1 rule 2).
///
/// Kept `internal` and separate from `isEmpty` on purpose: the two read alike
/// and mean different things here, and it is `isEmpty` — used in an aggregate
/// check — that let a blank slug through beside a valid id.
extension String {
    var isBlank: Bool { trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
}
