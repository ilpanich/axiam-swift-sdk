# AXIAM Swift SDK

[![CI](https://github.com/ilpanich/axiam-swift-sdk/actions/workflows/sdk-ci-swift.yml/badge.svg?branch=main)](https://github.com/ilpanich/axiam-swift-sdk/actions/workflows/sdk-ci-swift.yml)
[![Coverage Status](https://coveralls.io/repos/github/ilpanich/axiam-swift-sdk/badge.svg?branch=main)](https://coveralls.io/github/ilpanich/axiam-swift-sdk?branch=main)
[![Swift](https://img.shields.io/badge/Swift-6.2%2B-orange.svg)](https://swift.org)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20iOS%20%7C%20Linux-lightgrey.svg)](https://swift.org)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![SPM](https://img.shields.io/badge/SwiftPM-compatible-brightgreen.svg)](https://swift.org/package-manager)
[![Docs](https://img.shields.io/badge/docs-DocC-blue.svg)](https://ilpanich.github.io/axiam-swift-sdk/)

The official Swift SDK for **AXIAM** (Access eXtended Identity and Authorization Management).

**Platform documentation:** <https://ilpanich.github.io/axiam/> — getting started, the authorization model, the OAuth2/OIDC surface, and the operations guides. This README covers the SDK; the site covers the server it talks to.

> **This SDK conforms to contract 1.77: §1–§7 (with §6.2 and §6.3 on REST), §9–§13, §14,
> §15, §17, §19, §20, §21, §22, §23, §24, §25, §26, §27, §28, §28.12, §29, §30, §31, §32, §33,
> §36, §37 and §38 (rows 1, 2 and 3), with §32.7 and §33.2 signed
> (including §6.1 mTLS —
> now including rules 6–10, the mTLS device login `authenticateDevice()` — §5.2 rule 1's
> acting tenant, §12.7 logout, the §11 rule 9 decision reason codes, the §23 OPAQUE login
> path — which needs `libaxiam_opaque_ffi` installed, see below — and §28's REST surface:
> `serveProtectedResourceMetadata` is not a function here, since this
> SDK's core carries no Vapor dependency and its §10/§11 guard is likewise framework-agnostic,
> so the route is a documented `AsyncMiddleware` wiring; §28.5 rule 8's gRPC/AMQP challenge
> form does not apply, as this SDK's guard covers neither transport).**
>
> **Contract 1.77 (§34.21).** `CONTRACT.md`, `openapi.json`, `management-registry.json`,
> `proto/` and the conformance vectors are those of contract 1.77 (218 operations in 30
> namespaces). See [What contract 1.77 changes](#what-contract-177-changes). In short:
>
> | Posture | This SDK |
> |---|---|
> | §6 `https` only, loopback `http` excepted | yes, with no opt-out |
> | §6 a custom CA | adds to the system roots |
> | §10.4.1 revocation feed | polled in the background, one request at a time, over the client's TLS settings |
> | §11.2 rule 15 `batchCheck` over 100 items | split into requests of 100; all or nothing |
> | §11.2 type-level guards | none: every guard is a value (`AxiamGuards`) |
> | §27.10 manifest grant drift | not applicable: grants only order the apply |
>
> **Contract 1.76 (§34.20).** `CONTRACT.md`, `openapi.json`, `management-registry.json` and
> `proto/` of that contract had 216 operations in 30 namespaces. The `emailTemplates`
> namespace and `privacy.getOIDCConsentClient` need **AXIAM 1.9.0** or later. See
> [What contract 1.76 changes](#what-contract-176-changes).
>
> **Server floor:** federation-config admin calls (`federation.create_config`, `get_config`,
> `list_configs`, `update_config`) of this 1.2-line SDK need an AXIAM server **1.2.0 or later**:
> `FederationConfigResponse.nativeLogin` is required from 1.2.0, and a response from an older
> server fails to decode.
>
> §22 is §22.1–§22.8 and §22.14 over a **caller-supplied transport**: this SDK vendors no AMQP
> client, and you conform `ReactorTransport` over whichever one you already trust (§22.11).
> "Conforms to … §22" is the claim; "ships an AMQP client" is not.
>
> **§1.1.1 / §10.3 `validate_token` / `introspect_token` are declined** (contract 1.51):
> both are gRPC-only operations, and this SDK ships no gRPC transport at all (§1.1's
> "the first three operations served only over gRPC" already excludes Swift from every
> gRPC-only surface, and 1.51 adds two more to that list). The §8 rule 7 test "the gRPC
> wrappers read `cnf`" therefore does not apply to this port.
>
> **§27.6.2's `network` manifest namespace (contract 1.62) is implemented**, beside the
> flat-entity tier below: segments, reply profiles and the policy, with the natural keys,
> the order and the version-conditional `replace_*` the contract gives. This SDK's manifest has
> no pruning (omission is never deletion), so §27.6.2 item 6's opt-in `Delete` is not offered:
> **manifest pruning: not offered in any namespace** (§27.10). §36 (the `network` management
> namespace, with `AuthzError.reasonCode` and §36.3's call-site documentation) is named in the
> statement above in the form the contract's Conformance Statement gives; the decision route
> `POST /api/v1/network/decide` (§36.11) is not SDK surface and is no part of the claim.
>
> **§27.6.1's manifest additions land at the flat-entity tier** (§27.10): `resources[].metadata`,
> the resource-scoped role binding (`{role, resource, inherit}`) and `service_accounts` are
> all implemented, including group → role and service-account → role bindings — new in this
> port; before contract 1.51 this manifest had no role bindings of any kind. The tier gap
> itself is unchanged and stays a recorded decline: no `users` and no `scopes` manifest
> entities (§7.2 of the dogfooding remediation plan; PHP, C and C++ are in the same tier).
>
> **Contract 1.53–1.58 (§28.12, §29–§33).** §28.12's RFC 7592 client configuration ships on
> `AxiamClient`; the `saml` (§29), `directory` (§30), `scim_targets` (§31) and `ssf` (§32)
> management namespaces are generated with their call-site notes, explicit-null members and
> read-modify-write helpers. Two sections are **MAY** for Swift and ship anyway: §32.7's SSF
> receiver helper (`SsfReceiver`) and §33's CIBA helpers (`cibaInitiate`, `cibaPoll`,
> `cibaAwait`, `cibaHandlePing`), including the §33.2 signed request under **all three**
> algorithms — PS256 (`CryptoExtras`, already a dependency for DPoP), ES256 and EdDSA. No
> carve-out: nothing in these sections is declined. All three algorithms are round-tripped end
> to end by the suite (signed by the SDK, verified with the caller's public key).
>
> **Contract 1.59 (§34, the cross-SDK review of the 1.53–1.58 ports).** The statement above is
> unchanged in its sections; what 1.59 changed is how they are met, and this port follows
> its clarifications (§34.2) and fixes the rows of follow-up F-59-09 (§34.3): `Sensitive` is
> `CustomReflectable`, so `dump` and `Mirror` print no secret (R-19); `SsfReceiver.poll` never
> keeps a `jti` it does not return (P1 — the accepted SETs are returned and the rest listed in
> `unjudged`, unrecorded) and the replay store reports failure by throwing, failing closed
> (P4); `cibaAwait` ends on a failure after the `200` (P9) and a `5xx` on `cibaPoll` is
> retried whatever its body (P8); `ScimTargetAuth` / `ScimTargetScope` keep only their
> declared members (P12.1); SSF event types are open strings (`SsfEventType`, §32.2); every
> paginated list has an auto-paging `…All(page:)` form (§27.4 rule 4); §21.3.1 vector A is
> read from this `CONTRACT.md` by the suite.
>
> **Contract 1.70 §6.2 (post-quantum key exchange): implemented for REST, this SDK's only TLS
> transport.** Every client the SDK builds offers the hybrid group `X25519MLKEM768` (ML-KEM-768
> with X25519) **first** in its TLS 1.3 handshakes, then `x25519`, `secp256r1` and `secp384r1`,
> with or without a §6.1 client certificate. BoringSSL sends an X25519 key share beside the
> hybrid one, so a classical-only server answers without a `HelloRetryRequest`. The hybrid group
> is never required: a server that does not select it gets a classical session and nothing fails.
> The list is set on the `TLSConfiguration` of that one client — swift-nio-ssl vendors its own
> BoringSSL and applies groups per `SSL_CTX` — so no process-wide TLS state is touched, and the
> list is spelled out rather than inherited from swift-nio-ssl's default (which has led with the
> hybrid group since 2.37.1), so the offer does not move if that default does.
> **Floor:** swift-nio-ssl **2.31.0** is the first release with the group. `Package.swift`
> requires 2.37.5, so every build SwiftPM can resolve offers it, on Linux and Apple platforms
> alike (BoringSSL is linked in, not the OS's TLS). Below the floor — reachable only by editing
> the manifest — the group cannot be named and the package does not build. **gRPC:** not shipped.
> **AMQP:** declined — this SDK ships no AMQP client; a §22 reactor's broker connection is the
> caller's `ReactorTransport`, whose TLS (and its post-quantum posture) is the caller's.
> **The capability query** is `client.postQuantumKexAvailable`, a `PostQuantumKexAvailability`
> with one member, `rest`. It is derived, not hard-coded: `true` only when the client's TLS
> configuration lists `X25519MLKEM768` first, does not cap TLS below 1.3, and builds an
> `NIOSSLContext` with the BoringSSL linked into this binary (which refuses a group it does not
> implement). It opens no connection. There is no public way to hand this SDK your own HTTP
> client; a client built over any transport the SDK did not create (the internal test seam)
> reports `false`, honestly, rather than vouching for an offer it cannot see.
> **The negotiated group (rule 5) is not exposed:** AsyncHTTPClient does not surface the
> connection's TLS handle, so the SDK cannot read which group a connection negotiated. Against
> AXIAM 1.5.0 or later, whose listeners take the client's first supported group, it is
> `X25519MLKEM768` whenever `rest` reads `true`.
> **The two further hybrid groups (§6.2 rules 7 and 8) are declined:** `SecP256r1MLKEM768` and
> `SecP384r1MLKEM1024` are not offered, and there is no `preferStrongestKex` setting, because the
> BoringSSL bundled with swift-nio-ssl (2.39.1, the latest release) implements neither group —
> naming either code point fails to build an `NIOSSLContext`, which the test suite asserts. The
> offered classical groups are swift-nio-ssl's own defaults, so none is lost.
>
> **Contract 1.75 (§34.19, §27.17), second round of the audit: implemented.** `CONTRACT.md`,
> `openapi.json` and `management-registry.json` are those of contract 1.75 (207 operations in 29
> namespaces). [CHANGELOG.md](CHANGELOG.md) lists what changed. AXIAM 1.8.0 is the first server release that
> implements it; the SDK also works with an older one, which does not have what is new:
>
> - `oauth2Clients.revokeRegistrationToken(tokenID:)` ends an initial access token that has not been
>   used (RFC 7591). Repeating it succeeds. `404`: not a token of the tenant, or cleaned up. `409`:
>   already used; delete the client that was registered with it, if there is one.
>   `listRegistrationTokens()` gives `revokedAt`.
> - `tokenExchange(… clientIP:)`: the end user's address, see [Token exchange](#token-exchange-15).
> - `managesAccounts` of a federation configuration, and `allowedClientIds` and `singleUse` of its
>   `tokenExchange` block. From a server up to AXIAM 1.7.1, which sends none of them, they read as
>   `false`, an empty list and `false`. On an update an omitted one keeps its stored value.
> - After a change of a webhook's `secret` the previous one keeps signing for `secretGraceSecs`
>   (default one day); `previousSecretExpiresAt` says until when.
> - `AxiamUser.actingTenantName`: the display name of the acting tenant. A label to show; never compare
>   it or send it as a tenant. `nil` when the server does not send it.
>
> **Contract 1.74 (§34.18, security audit 2026-12-16 remediation): implemented.** (a) own-account
> step-up: `UpdateUserRequest.currentPassword` (`Sensitive`), an optional `currentPassword:` on
> `users.deleteMFAMethod` / `users.resetMFA` (body exactly `{"current_password": …}` when given,
> no body and no `Content-Type` when not), and on `mfaConfirm(_:currentPassword:)` and
> `webauthnRegisterFinish(…currentPassword:)` (omitted from the body when `nil`); a request that
> carries the password is never re-sent by the §9 guard after its `401`. (b) account-lock reports:
> `users.listLockReports` / `getLockReport` / `resolveLockReport` with `AccountLockReport`,
> `UnlockRequest`, `UnlockOutcome`, `UnlockResponse` (open enumerations); `users.update` (also to
> `pendingVerification`) and `users.unlock` answer `409` while a report is open. After resolving one,
> read `accountStatus` of the answer: an account that was `inactive` or `locked` before keeps that
> status, so do not take `active` for granted. (d) `users.listRoles`
> answers `[UserRoleAssignment]` (`source`, `groupID`, `groupName`). (e) `OidcAuthorizeRequest`
> gains `currentPassword`, `OidcAuthorizeResponse` the server's `state`, `OidcCallbackResponse`
> `externalAccount`. §38 provider linking: see [Linking a sign-in provider](#linking-a-sign-in-provider-to-an-existing-account-38-contract-174).
> (f)–(i) change no SDK code. The registry is 206 operations in 29 namespaces.
>
> | SDK | Row 1 (browser link) | Row 3 (native link) | Row 2 (`users.invite_provider_link`) |
> |---|---|---|---|
> | Swift | MUST — implemented | MUST — implemented | MUST — implemented |
>
> **Contract 1.73 §6.3 (TLS 1.3 minimum): implemented.** The `TLSConfiguration` the SDK builds
> sets `minimumTLSVersion = .tlsv13`, so TLS 1.2 and older are never offered. That one
> configuration backs every connection the SDK opens — REST, the JWKS, discovery and
> revocation-feed fetches (they share the REST transport), and every §6.1 mTLS connection — on
> Linux and Apple platforms alike, since the TLS stack is swift-nio-ssl's BoringSSL, not
> `URLSession` or the OS's. It is set on that client's configuration only, never on a
> process-wide default, and no API lowers it: a peer that speaks only TLS 1.2 or older (a load
> balancer or ingress in front of AXIAM, for instance) fails the handshake, surfaced as
> `AxiamError.network`. **Rule 4 exception:** a §22 reactor's broker connection runs over the
> caller's `ReactorTransport`, so its floor is enforced by the caller, not by this SDK. The suite
> runs a TLS 1.2-only and a TLS 1.3 local server, with and without a client certificate.
>
> **Contract 1.71 (§34.15, ECDSA P-384 and P-521 keys).** `KeyAlgorithm` gains `.ecdsaP384`
> (`EcdsaP384`) and `.ecdsaP521` (`EcdsaP521`), regenerated from the re-vendored spec. It is
> decoded open, exactly as `CertificateType` is (§27.13 rule 2): an unrecognised `key_algorithm` on
> a `CaCertificate`, `GeneratedCaCertificate`, `Certificate`, `GeneratedCertificate` or any list of
> them reads `.unknown` instead of failing the response (a Swift enum case carries no text, as
> for `CertificateType`), and `.unknown` is refused locally, before any request, if copied into a
> request (§34.4 R-22). Request builders take both new values and send them as given.
> **(d) client identities: implemented for P-384 and P-521.** A PEM PKCS#8 P-384 or P-521 key
> loads into `ClientCertificate.pem` and is presented: swift-nio-ssl's BoringSSL signs with both
> curves, and the suite runs a real mutual-TLS handshake for each against a local server.
> **(e) server chains: implemented for P-384 and P-521.** BoringSSL's default list of signatures
> it accepts from a server omits `ecdsa_secp521r1_sha512`, so a P-521 server could not complete a
> handshake with this SDK before 1.71. The list omits `ed25519` too, so a server with an Ed25519
> certificate (AXIAM's own default PKI) could not either. The TLS configuration the SDK builds now
> offers BoringSSL's default list with P-521 added and Ed25519 appended (per client, no
> process-wide setting). A P-384, P-521 or Ed25519 chain trusted through `customCA` is verified
> like any other, and a loopback handshake test covers each.
> For a `Server` certificate a browser will validate, issue `EcdsaP384` (or RSA) under an
> `EcdsaP384` (or RSA) CA: browsers refuse Ed25519 certificates and P-521 TLS leaves.
>
> **Contract 1.62 (§34.6, the 1.1.0 release).** Additive; no section changes meaning. In this
> SDK: the **`network`** management namespace (§36) — twelve operations on `client.network`
> (`listSegments`, `createSegment`, `getSegment`, `replaceSegment`, `deleteSegment`,
> `listProfiles`, `createProfile`, `getProfile`, `replaceProfile`, `deleteProfile`, `getPolicy`,
> `replacePolicy`), 202 operations in 29 namespaces in all, with a `409`'s `reason_code` on
> `AuthzError.reasonCode` (§36.4); `network` as a **§27.6 manifest namespace** (§27.6.2:
> segments by site + kind + name, profiles by their segment, the policy a singleton); the
> **device grant authenticates its client** (§14.1: a configured secret goes in the form body at
> `deviceAuthorize` and at the poll, a public client sends none, never `Authorization: Basic`);
> and the **change-taking form** for an SSF stream, `SsfStreamInput.changing(_:_:)` (§32.2),
> with the three meanings of `eventsRequested` stated at `updateStream`. The request `user_id`
> was already an untyped `String?`, an assigned `nil` on `userID` and `expectedUpdatedAt` was
> already "none", and `SsfStream.updatedAt` was already the server's own string, so §27.11
> rule 5 and §32.2's string rule needed no change here.
>
> **Contract 1.61 (§34.5, the 1.0.1 fields).** Additive; the sections are unchanged. In this
> SDK: `userID` (`user_id`) on `Certificate` and `GeneratedCertificate` — optional, with a
> UUID, `null` and an absent member (a server before 1.0.1) decoding, the last two as `nil`,
> "no account named" — and on `CreateCertificateRequest` and `SignCertificateCsrRequest`,
> sent as set and omitted, never `null`, when `nil` (§27.11 rule 5); `expectedUpdatedAt` on
> `SsfStreamInput`, which `SsfStreamInput(copying:)` fills from the read together with the
> `eventsRequested` it read, `[]` as `[]` (§32.2). `CibaPendingList` (§33.3 rule 16) belongs
> to the console and no operation of this SDK returns it, so it is not modelled.
>
> **Contract 1.60 (§34.4, the 1.0.0 release).** The sections are unchanged; the port closes
> every row §34.4 assigns to Swift. The generated `encode(to:)` of every open enum refuses
> `.unknown` before any request (A4), and SSF event types are sent as the strings held (B4).
> The §27 surface carries the release's additive members: `windowMinutes` on the notification
> rules (§27.15 note 1, passed through and never clamped), `allowSha1Signatures` and
> `idpMetadataSigningCertPEM` on the federation configuration (notes 6 and 7 — an older
> server's response without `allow_sha1_signatures` reads `false`), the ten nullable members
> of `UpdateFederationConfigRequest` typed `String??` so that `.some(nil)` clears and `nil`
> leaves the value (note 8), and `expectedUpdatedAt` on `ScimTargetInput` (§31.3 rule 4),
> which `ScimTargetInput(copying:)` fills from the read. `SsfReceiver`'s key cache expires
> after five minutes and counts a failed fetch toward the once-a-minute limit (§34.2 P6), and
> a `poll` that leaves SETs unjudged emits the §19.1 `ssfUnjudged` event. `oidcRefresh` takes
> the `scope` of the refresh response, which a narrowed registration can shrink (§12.1), and
> the discovery model decodes the four revocation and introspection members as optional
> (§21.5).
>
> From 1.0.0 this SDK is stable and follows [Semantic Versioning](https://semver.org): a
> breaking change to the public API needs a new major version. A contract record that **adds a
> member or widens a type** is a minor release (1.1.0 is one); **a removal waits for 2.0.0**.
>
> Sections are named individually rather than folded into ranges: widening a
> range silently turns a statement that was true when written into a different
> claim. **§16 and §18 are absent by that same rule, not by omission** — the
> contract makes retry policy and deterministic shutdown MUST-level and says
> they are not named, because an SDK is either conformant on them or it is not.
> This one is.

It is a REST client built on [`async-http-client`](https://github.com/swift-server/async-http-client)
+ [`swift-nio-ssl`](https://github.com/apple/swift-nio-ssl) (so custom-CA and client-certificate
mutual TLS work on **Linux** as well as Apple platforms) and
[`swift-crypto`](https://github.com/apple/swift-crypto) for Ed25519 and ES384 (P-384) JWKS verification.

> URLSession is deliberately **not** used: client-certificate mTLS (§6.1) via URLSession
> depends on Apple's Security.framework and does not work on Linux. AsyncHTTPClient + NIOSSL
> gives one code path across all platforms.

## Scope

| Area | Status |
|------|--------|
| §1 methods, §2 errors, §3 CSRF, §4 cookies, §5 tenant | ✅ implemented |
| §6 TLS + §6.1 mTLS (rules 1–10: config + `authenticateDevice()`), §7 `Sensitive`, §9 single-flight refresh | ✅ implemented |
| §6.2 post-quantum key exchange (`X25519MLKEM768` offered first, `postQuantumKexAvailable`) | ✅ implemented (contract 1.70) — REST, the only TLS transport this SDK ships; the negotiated group is not exposed (AsyncHTTPClient does not surface it) |
| §5.2 rule 1 acting tenant (`AxiamConfig.actingTenant`, `AxiamClient.actingTenant(_:)`) | ✅ implemented (contract 1.51) — REST-only, since this SDK ships no gRPC transport |
| §1.1.1 / §10.3 `validate_token` / `introspect_token` | ⏭️ declined (contract 1.51) — both gRPC-only; see the conformance statement above |
| §10 route-guard, §11 declarative helpers, EdDSA and ES384 JWKS | ✅ implemented |
| gRPC transport (incl. `getUserInfo`, CONTRACT §1.1) | ⏭️ deferred follow-up (no §-requirement for Swift; no REST substitution per §1.1) |
| §8 AMQP HMAC | ⏭️ deferred (contract lists AMQP for Rust/TS/Go/Python/Java/PHP, **not** Swift) |
| §22 reactors (`reactorServe`) | ✅ implemented (contract 1.28) — §22.1–§22.8 and §22.14 in full, over a **caller-supplied transport**. §22.11 now defers only the *connection*: this SDK vendors no AMQP client, and you conform `ReactorTransport` over whichever one you already trust. "Conforms to … §22" is the claim; **"ships an AMQP client" is not** |
| §11 rule 9 decision reason codes | ✅ implemented |
| §16 bounded read-only retry, §17 decision memo, §18 `close()`, §19 telemetry hooks | ✅ implemented |
| §12 OIDC/SSO relying-party helpers | ✅ implemented (contract 1.11; the four login-provider operations added at 1.37, rule 12a at 1.38) — the **thirteen** operations on `AxiamClient`, under the names §12.2 had reserved for Swift while the section was deferred |
| §12.7 logout, §14 device grant, §15 token exchange | ✅ implemented (contract 1.11) — all three build on §12's discovery cache, token endpoint and ID-token validation, which is exactly why they land together with it |
| §24 WebAuthn / passkeys | ✅ implemented (contract 1.45) — the eight relying-party operations (register, authenticate, discoverable, and the setup-token pair added at 1.45 for forced first-login enrolment) and §24.6a's JSON bridge on **every** target, plus §24.6b's linked-API ceremony helpers on iOS 16+ and macOS 13+, including the setup-token composed helper. The Linux build keeps the RP layer and the bridge; `webauthnCeremonySupported` answers `false` there rather than throwing |
| §25 account lifecycle & MFA enrolment | ✅ implemented (contract 1.45) — voluntary and forced TOTP enrolment, a passkey or security key as the first factor at forced enrolment (contract 1.45), email verification, and the password-reset triple |
| §26 Pushed Authorization Requests (RFC 9126) | ✅ implemented (contract 1.28) — required for a FAPI 2.0 client, which cannot authorize any other way (§21.1) |
| §27 management API | ✅ implemented — 218 operations across 30 namespaces (contract 1.77; contract 1.62 adds `network`, §36), generated from the vendored `management-registry.json` (every paginated list with its auto-paging `…All(page:)` form, contract 1.59), plus the §27.6/§27.7 declarative manifest with a `@resultBuilder` DSL, and `network` as a manifest namespace (§27.6.2, contract 1.62). §27.6.1's three additions (contract 1.51) — `resources[].metadata`, resource-scoped role bindings with `inherit`, and `service_accounts` (with role bindings) — are implemented at the **flat-entity tier**: no `users`, no `scopes` (§27.10, unchanged tier gap) |
| §28.12 RFC 7592 client configuration | ✅ implemented (contract 1.53) — `readClientRegistration` / `updateClientRegistration` / `deleteClientRegistration`, origin-pinned, bearer-only, no SDK session, writes never retried |
| §29 `saml`, §30 `directory`, §31 `scim_targets`, §32 `ssf` | ✅ implemented (contracts 1.54–1.57) — generated namespaces plus explicit-null members, call-site notes, `ParseSamlSpMetadata.fromURL`/`.fromXML` and the `init(copying:)` read-modify-write helpers |
| §32.7 SSF receiver helper | ✅ implemented (contract 1.56, MAY for Swift) — `SsfReceiver.verifySet` / `poll`; at contract 1.59 `poll` returns what it judged and lists the rest in `unjudged` (§34.2 P1) and the replay store fails closed by throwing (P4); at contract 1.60 the key cache expires after five minutes, a failed key fetch counts toward the once-a-minute limit (P6), and `poll` emits `ssfUnjudged` (§19.1) |
| §33 CIBA (poll and ping, signed form) | ✅ implemented (contract 1.58, MAY for Swift) — `cibaInitiate`, `cibaPoll`, `cibaAwait`, `cibaHandlePing`; §33.2 signed with PS256, ES256 or EdDSA (all three round-tripped by the suite). §21.3.1's seventh `mtls_endpoint_aliases` member is decoded and used |
| §20 UMA 2.0 Protection API + ticket grant | ✅ implemented, and it landed *before* §12 rather than waiting for it: UMA carries its own discovery document (`/.well-known/uma2-configuration`), the Protection API is ordinary bearer-authenticated REST, and the ticket grant returns an opaque RPT with no `id_token` to validate. That §20 could ship alone is part of what showed the §12 deferral was cutting across the wrong seam — see contract §12.6 |

## Installation

### Swift Package Manager

```swift
dependencies: [
    .package(url: "https://github.com/ilpanich/axiam-swift-sdk.git", from: "1.9.0")
],
targets: [
    .target(name: "MyApp", dependencies: [
        .product(name: "AxiamSDK", package: "axiam-swift-sdk")
    ])
]
```

The package is distributed through Swift Package Manager only. There is no AXIAM pod on the
CocoaPods trunk: do not install one found under that name.

## Supported Swift versions

| | Version | Why this one |
|---|---|---|
| **Floor** | 6.2 | The `swift-tools-version` in `Package.swift`. SwiftPM refuses to resolve the package on anything older. It is the Swift in Xcode 26 — the oldest Xcode App Store Connect accepts since April 2026 — and the oldest Swift the current swift-crypto (5.x) and async-http-client (1.36) releases support. Exported as `SupportedVersions.minimumSwiftToolsVersion`. |
| **Newest** | 6.4 | The newest GA Swift (Xcode 27), with an official Linux container image, which is what CI runs. Exported as `SupportedVersions.newestTestedSwift`. |

Swift 6.3 sits between the two and is supported. The coverage and docs workflows
run on 6.4.

**Platforms:** macOS 13+, iOS 16+ and Linux, unchanged. Xcode 26 and 27 still build
for those deployment targets.

> **The floor moved from 5.9 to 6.2 after 1.1.x.** Swift 5.9/5.10 toolchains (Xcode
> 15) can no longer resolve the package. Those toolchains were already stuck on
> dependency releases from 2024: swift-nio has required 6.1 since 2.98.0, and
> swift-crypto 6.2 since 5.0.0. Stay on AxiamSDK 1.1.x if you cannot move.

**The floor enforces itself; the ceiling does not.** SwiftPM reads
`swift-tools-version` before resolving anything, so an old toolchain refuses the
package with a clear message. Nothing does the equivalent at the top: a package
resolves and builds on a newer toolchain whether or not anybody ever compiled it
there — and the differences that matter there (strict concurrency, `Sendable`
inference, isolation checking) are exactly the ones that surface as errors only
when someone tries.

### One manifest, and Swift 6 language mode

The package ships a single `Package.swift` at tools-version 6.2, and every target
in it sets `.swiftLanguageMode(.v6)`: **full strict-concurrency checking** on every
supported toolchain — data-race safety enforced as errors, not deferred as warnings.

Up to 1.1.x the floor was 5.9, which cannot express `.swiftLanguageMode`, so a
second, version-specific `Package@swift-6.0.swift` carried the language mode for 6.x
toolchains and a test kept the two manifests identical by hand. With the floor at
6.2 that file would only shadow `Package.swift` on every supported toolchain, so it
is gone — and `VersionPolicyTests` fails if a `Package@swift-*.swift` ever comes back.

**Every target is in Swift 6 language mode** — the library, all fourteen examples,
and the test suite — and all of them compile with zero diagnostics. "This SDK is
data-race-safe under full checking" is therefore a claim about the artifact you get
*and* about the harness that proves it, checked on every build.

The test target was the last holdout: 48 strict-concurrency errors across 19 files,
all of them fixture plumbing rather than anything the shipped SDK does. What cleared
them, since the same four patterns come up in any suite being migrated:

| Pattern | Fix |
|---|---|
| `NSLock.lock()`/`unlock()` inside `async` test doubles | `NSLock.locked(_:)`, a synchronous-closure critical section. A non-`async` closure cannot contain a suspension point, so "the lock is never held across an `await`" becomes true by construction instead of by inspection. |
| `[String: Any]` JSON fixtures captured by `@Sendable` router closures | Serialized to `Data` where the fixture is built (`TestResponse.jsonBody`). `Data` is `Sendable`; the bytes are what the response was always going to carry. |
| `TestSigner` captured by those same closures | Stores its Ed25519 seed as `Data` rather than a `Curve25519.Signing.PrivateKey`, which swift-crypto does not make `Sendable`. The fixture is now genuinely `Sendable`. |
| `self` captured in 11 `OidcTests` routers | The harness is `static`. A `@Sendable` closure can never capture an `XCTestCase`, and no annotation makes that safe. |

Nothing was migrated with `nonisolated(unsafe)`. The two remaining `@unchecked
Sendable` conformances in the harness are NIO handler state guarded by the event
loop, and each states its invariant at the declaration.

> **Opting a target out has to be explicit.** Under `swift-tools-version: 6.x`,
> Swift 6 is the *default* language mode for every target — omitting
> `.swiftLanguageMode` does not opt a target out, it leaves it at the default, and
> *deleting* the setting from a target is therefore not how you revert one. Only an
> explicit `.swiftLanguageMode(.v5)` opts out, and no target declares one.

`VersionPolicyTests` pins the arrangement in both directions: it fails if any target
loses the mode, if any target is pinned back to `.v5`, and — reading the compiler
rather than the manifest, via `#if swift(>=6.0)` — if the suite itself is somehow
compiled in Swift 5 mode anyway.

Per-target `.swiftLanguageMode(.v6)` is the one mechanism that scopes to this
package and nothing else. `swift build -Xswiftc -swift-version -Xswiftc 6` applies to
*every* target in the dependency graph, and `.unsafeFlags` in `swiftSettings` makes a
package unusable as a dependency at all.

`SupportedVersions.isSwiftSixLanguageMode` reports which mode you actually got.
See [`Examples/VersionCompatibility`](./Examples/VersionCompatibility).

## Quickstart

```swift
import AxiamSDK

let config = try AxiamConfig(
    baseURL: URL(string: "https://id.example.com")!,
    tenantSlug: "acme",           // §5: a tenant identifier is mandatory (no default tenant)
    orgSlug: "acme"               // §5.1: login/refresh also require organization context
)
let client = try AxiamClient(config: config)

switch try await client.login(email: "user@example.com", password: "correct horse") {
case .authenticated(let user):
    print("logged in as \(user.userID)")
case .mfaRequired(let methods):
    print("MFA needed: \(methods)")
    try await client.verifyMfa("123456")
case .mfaSetupRequired:
    print("enrol a second factor first")
}

// Authorization
let canEdit = try await client.can("edit", resource: "1f2e...-uuid")
let result  = try await client.checkAccess("delete", resource: "1f2e...-uuid", scope: "field:title")
let batch   = try await client.batchCheck([
    AccessCheck(action: "read",  resource: "res-a"),
    AccessCheck(action: "write", resource: "res-b"),
])

try await client.logout()
try await client.shutdown()   // release the underlying HTTP client
```

Tokens are delivered by the server via `httpOnly` cookies and managed by the client's
in-memory cookie jar (§4); your code never handles raw token strings.

A refresh still in flight when you log in, log out or close is discarded: it restores nothing,
and the calls waiting on it fail with `AuthError` rather than run under the new session. The
same holds for any request still in flight across a login, logout or tenant switch: it is not
sent again. `logout()` clears the cookies and CSRF token **before** it sends, so the client is
signed out whatever the server answers, a login made meanwhile is not touched, and an
authenticated call after it throws without making a request.

The server ends a session only for a valid access token. If the access token has expired (or the
logout is answered `401`) and a refresh cookie is held, `logout()` refreshes once with the
detached credentials and then logs out once. A refresh
already running is always waited for, and its new token ends the session; if it fails, the logout
is still sent once with the access token held.

Only a `204` of the logout is a success. Everything else is thrown, a refused refresh included,
because the session may still be live at the server. **After a failed `logout()` do not tell the
person that they are signed out**; say that the sign-out could not be confirmed.

`logout()` ends only a session this client's own sign-in created. A device-certificate token names
no session: it is discarded, nothing is sent, and the call succeeds. `deviceLogin`, `cibaAwait` and
`loginClientCredentials` install nothing in this client, so `logout()` does not end what they issued:
an application holding a refresh token from CIBA or the device grant ends that grant with `revoke`.

A sign-in answered without the session cookie fails with `AuthError` and leaves the previous session
as it was; there is no public way to give the client a transport that keeps cookies itself.

Sign-ins are ordered by when they start. One that a logout or a close overtakes, or that
completes after a later-started one was adopted, sends nothing more, keeps nothing and throws `AuthError`; a
later-started sign-in that fails does not block an earlier one. A new sign-in or a logout also resets the acting
tenant to the configured one. `listAll()`, `manifest.plan` and `manifest.apply` stop with
`AuthError` when the session or acting tenant changes between two of their requests.

`requestTimeout` is a deadline for the whole exchange, response body included.

### Organization-level principals (§5.2)

The `AxiamUser` a completed login hands back reports whether the account it signed in is an
**organization-level** principal — one whose record lives in its organization's reserved
tenant, so its global grants apply in every tenant of that organization:

```swift
if user.organizationLevel {
    // This principal can act on another tenant by sending a different X-Tenant-ID on the
    // next request — no re-login, because it already is a principal of every tenant in the
    // organization. Offer the tenant selector.
}
```

An ordinary tenant principal is a principal of exactly one tenant; the same header change
produces a `403` for it, so an admin UI checks this flag *before* offering the switch rather
than discovering the answer from a failed request.

It is **derived, never asserted**: resolved server-side from the caller's own tenant record,
never a constructor argument, and never sent by this SDK. It is `false` when the login
response omits it — what a server older than contract 1.31 answers — and `false` on the
resource-server guard path, where the value is built from token claims that do not carry it.
Both are the safe direction.

#### Signing one in (§5.2.1)

The reserved tenant has a fixed slug, `organization`, the same in every deployment — so
signing in as an organization-level principal needs no new surface, only the ordinary
initializer:

```swift
let config = try AxiamConfig(
    baseURL: URL(string: "https://iam.example.com")!,
    tenantSlug: "organization",
    orgSlug: "globex"
)
let result = try await AxiamClient(config: config).login(email: "root@example.com", password: password)
```

Prefer that form. The server also reads a login body naming *no* tenant as "the
organization's own scope", but §5 rule 2 still requires a tenant on the `X-Tenant-ID` header
of every request after the login, so the client needs one either way.

What §5.2.1 forbids is the third possibility: an empty-string slug. Nothing can carry one, so
`tenant_slug: ""` resolves nothing — and on `/auth/opaque/login/start` it fails on the
workspace *before* the tenant's OPAQUE mode is read, so the `404` that means "OPAQUE is not
offered here" never arrives and this SDK has no fallback to take. Sign-in then fails even
against a tenant with OPAQUE disabled.

`AxiamConfig` rejects a blank `tenantSlug`, `tenantID`, `orgSlug` or `orgID`, whitespace
included. A **nil** identifier stays fine — that is what "not named" looks like, and it is
the difference between an unset optional and a blank one.

#### Switching tenants: the acting tenant (§5.2 rule 1, contract 1.51)

An organization-level principal acts on a different tenant by sending `X-Axiam-Tenant` — a
header distinct from the unconditional `X-Tenant-ID` (§5 rule 2), which the server does not
read for this purpose. Two forms, matching every other SDK's shape for this header:

```swift
// At construction:
let config = try AxiamConfig(
    baseURL: url, tenantSlug: "organization", orgSlug: "globex",
    actingTenant: UUID(uuidString: "…"))

// On an existing, signed-in client:
try await client.actingTenant(otherTenantID)   // throws client-side if this principal cannot
await client.clearActingTenant()               // or: try await client.actingTenant(nil)
```

The header is sent **only when set** — a client that never calls either form sends nothing,
byte for byte what every client sent before contract 1.51. `actingTenant(_:)` takes a `UUID`,
never a `String`: the server silently ignores a header value that does not parse as one and
acts on the caller's own tenant instead, so typing this as `UUID` makes "refuse a malformed
value client-side, before any wire call" a property of the type rather than a check this SDK
has to remember to perform.

**Gated on what this client knows, and nothing more.** A client holding a login result is
refused client-side — zero wire calls — unless that principal is `organizationLevel`, and
unless the target tenant is inside `reachableTenantIDs` when that field narrows it (§5.2.3
rule 4). A client holding **no** login result (a service account from client credentials or
`authenticateDevice()`, or an injected token) has nothing to gate on: it sends the header as
asked and lets the server's `403` answer — an organization-level *service account* is a
supported design this client cannot distinguish from a tenant one from here.

It is **REST-only**: this SDK ships no gRPC transport, so there is no metadata-key
equivalent to invent. The §17 decision memo's key includes the acting tenant, so two
identical `checkAccess` calls under two different acting tenants never collide within the
TTL.

**Which sessions carry a login result, for this gate.** `login`, `verifyMfa`, OPAQUE login,
and the forced MFA/WebAuthn setup completions all report `LoginUserInfo` and so *set* the
gate. Every other session-completing call — a plain WebAuthn authentication
(`webauthnAuthenticateFinish`/`webauthnDiscoverableFinish`) and every SSO/federation
completion (`ssoComplete`, `ssoCompleteOauth2`, `ssoCompleteHandoff`) — carries no
`LoginUserInfo` and *resets* the gate to unknown rather than leaving a previous session's
principal in place. A refused completion leaves the gate exactly as it was. This is the
same choice TypeScript, Go, Python, C#, Java, Kotlin and PHP made — **not** the same as the
Rust reference, which resets the gate for OPAQUE and the setup-completion flows too; this
port keeps a login result from those two because their response bodies, in this SDK's
existing decode path, already carry the full `AxiamUser` shape.

### The mTLS device login (§6.1 rules 6–10, contract 1.51)

Configuring a client certificate (below) lets a device log in with it — `authenticateDevice()`
issues `POST /auth/device` with no body and returns a certificate-bound access token:

```swift
let config = try AxiamConfig(
    baseURL: url, tenantID: tenantID,
    clientCertificate: .pem(certificate: certPEM, privateKey: keyPEM))
let client = try AxiamClient(config: config)

let session = try await client.authenticateDevice()
print(session.tokenType, session.expiresIn)   // "Bearer", 900
// session.accessToken is Sensitive<String> — session.accessToken.expose() to read it
```

Reachable **only** on a client configured with a certificate: without one this refuses
client-side with `AuthError` and **zero wire calls**, rather than sending a request the
server would refuse anyway. This is §6.1 rule 7's run-time form: the compile-time
form, a type with no `authenticateDevice()` unless a certificate is configured, is declined,
because the certificate is one option on the single `AxiamConfig`. On success the token is adopted as this client's credential —
every later REST call, including every `management()` operation, sends it as `Authorization:
Bearer <token>` and **withholds this client's own cookie jar**, so a session cookie from an
earlier `login()` can never ride alongside it (the server reads `axiam_access` before
`Authorization`). There is **no refresh token** for it (D-6 of the dogfooding remediation
plan): a later `401` is surfaced as `AuthError` with no refresh attempt, and the caller
recovers by calling `authenticateDevice()` again — one TLS handshake.

Every refusal is a `401` → `AuthError`; the route's own per-IP rate limiter answers `429`,
which maps to `NetworkError`, never `AuthError`, and is never retried.

The token may carry `cnf.x5t#S256` (when AXIAM itself terminated the TLS handshake); verify
it with `AxiamRequestAuthenticator.authenticateSenderConstrained(_:presentedThumbprint:)`
rather than the plain `authenticate(_:)`, which — per this SDK's own §10.1 rule 9 fix, below
— refuses a bound token it has no evidence for.

## TLS & mutual TLS

Strict server verification is **always on**. There is no insecure/skip-verify option — by
design (§6).

**`https` only (contract 1.77), with no opt-out.** Every address the SDK sends a request to, or
hands out to be requested, is `https`. `http` is accepted for a loopback host only: exactly
`localhost`, an IPv4 address in `127.0.0.0/8`, or `[::1]`. This holds for `baseURL` (and the
JWKS, token, revocation feed and SSF poll addresses made from it) and for the SSF receiver's
`keySource`, checked at construction, and for every endpoint of a discovery document, checked
before its first use. Where you configure `expectedIssuer`, a discovery document that names
another `issuer` is refused.

**A custom CA adds to the system roots.** `customCA` certificates are trusted beside the
system's, not in their place.

```swift
_ = try AxiamConfig(baseURL: URL(string: "http://id.example.com")!, tenantSlug: "acme")
// throws NetworkError: baseURL must use the encrypted `https://` scheme …

_ = try AxiamConfig(baseURL: URL(string: "http://localhost:8080")!, tenantSlug: "acme")  // OK (dev)
```

```swift
// Development self-signed server: add a custom CA (PEM), trusted beside the system roots (§6).
let config = try AxiamConfig(
    baseURL: URL(string: "https://localhost:8443")!,
    tenantSlug: "acme",
    orgSlug: "acme",                                     // §5.1: org context for login/refresh
    customCA: try Data(contentsOf: caPemURL)
)

// IoT / service-account mutual TLS: present a client identity certificate (§6.1).
let mtls = try AxiamConfig(
    baseURL: URL(string: "https://id.example.com")!,
    tenantSlug: "acme",
    orgSlug: "acme",                                     // §5.1: org context for login/refresh
    clientCertificate: .pem(
        certificate: try Data(contentsOf: clientCertPemURL),  // PEM cert chain
        privateKey:  try Data(contentsOf: clientKeyPemURL)     // PEM PKCS#8 / PKCS#1 key
    )
)
```

The mTLS private key is held behind `Sensitive` and never appears in logs or debug output
(§7); presenting a client certificate never relaxes server verification (§6.1 rule 2).

### RFC 8705 §5 `mtls_endpoint_aliases` (contract 1.40, CONTRACT.md §21.3 rule 2)

A TLS listener decides whether to ask for a client certificate during the handshake, before
it has seen a byte of HTTP, so "request one on `/oauth2/token` but not on
`/oauth2/authorize`" is not something a single listener can do. A deployment that wants both
runs two — and `mtls_endpoint_aliases` in the discovery document is how the second one is
named.

Once a client carries a `clientCertificate`, every request it makes presents that
certificate, so the §12 operations **prefer the alias** over the top-level entry of the same
name wherever the document publishes one:

| Operation | Endpoint aliased |
|---|---|
| `oidcExchange`, `oidcRefresh`, `loginClientCredentials`, `devicePoll`, `tokenExchange` | `tokenEndpoint` |
| `introspect` | `introspectionEndpoint` |
| `revoke` | `revocationEndpoint` |
| `deviceAuthorize` | `deviceAuthorizationEndpoint` |
| `oidcPar` | `pushedAuthorizationRequestEndpoint` |

The parsed document exposes them as `OidcConfiguration.mtlsEndpointAliases`, an
`MtlsEndpointAliases?`. Three things this deliberately does **not** do:

- **A `nil` `mtlsEndpointAliases` is not an error.** It means "this deployment terminates
  mutual TLS on the issuer's own host", so the conventional endpoints keep being used. A
  deployment running `client_auth = optional` on one listener serves both populations there
  and correctly publishes nothing. The same holds one level in: every property of
  `MtlsEndpointAliases` is itself optional, and an endpoint the object does not name falls
  back rather than failing the document.
- **No alias is ever synthesised.** Only the six endpoints RFC 8705 §5 lists can be aliased —
  never `authorizationEndpoint`, `endSessionEndpoint` or `jwksURI`. The first two are
  front-channel and the third is public key material; sending a browser to an mTLS host
  raises a native certificate-chooser dialog most users cannot answer.
- **`issuer` does not move.** It is an identifier, not an endpoint. §12.4 rule 3 still
  requires a token's `iss` to equal the document's `issuer` by exact string comparison,
  including for a token minted at an alias endpoint — the expected issuer is never derived
  from the host that was called.

A client without a `clientCertificate` keeps using the top-level endpoints even when the
document publishes aliases: the alias exists for the handshake, and there is no handshake to
make.

The **UMA 2.0 ticket grant is deliberately untouched**: it reads its token endpoint from the
separate `Uma2Configuration` document (`/.well-known/uma2-configuration`), which carries no
aliases, and §21.3 rule 2 is scoped to the OIDC discovery document.

#### An unusable alias is refused, never fallen back from (§21.3.1 vector C, contract 1.43)

A published alias that cannot carry a client certificate throws `AxiamError.auth` naming the
member. It does **not** quietly fall back to the top-level endpoint.

Falling back looks like the safe answer and is the dangerous one. The caller asked to
authenticate with a certificate; the operator published something unusable; presenting the
certificate to the front-channel host authenticates nothing while appearing to work. A
refusal is loud, local to one endpoint, and fixable by the operator who caused it.

Two defects, each a refusal on its own:

- **Not an absolute URL.** A relative alias resolves against nothing the client holds, and
  the one base that might seem obvious — the issuer's host — is precisely the host the alias
  exists to name a different one from.
- **A scheme weaker than the endpoint it replaces.** An alias substitutes for exactly one
  top-level endpoint, so that is what it is compared against. `https` → `http` is a downgrade
  and mutual TLS over cleartext is a contradiction; `http` → `http` is a development
  deployment, which AXIAM's own `build_mtls_aliases` supports, and it is accepted.

It is `.auth` rather than `.network` deliberately. Nothing failed in transport, and §16.3
retries `NetworkError` and only `NetworkError` — classifying this as one would attempt a
permanent, deterministic misconfiguration three times and then report it as transient.

The check is scoped to the alias actually used, so a broken `introspectionEndpoint` leaves the
token endpoint working, and a client with no certificate never reads the member at all.

## The session-revocation feed (CONTRACT.md §10.4, contract 1.44, opt-in)

The §10 guard proves a token was issued by this deployment and has not expired. It cannot
prove the session behind it still exists — so a logout, a role removal or an account disable
does not reach a token already in a caller's hands until that token expires, up to fifteen
minutes later. §10.2 records this, and its standing answer is to route the decision through
gRPC introspection, which is correct and costs a round trip **per request**.

A deployment may instead publish `GET /oauth2/revocations`: the base64url-unpadded SHA-256 of
every session id revoked within the last access-token lifetime. Polling it narrows the window
to **one poll interval**, for one cacheable fetch per interval.

```swift
let config = try AxiamConfig(
    baseURL: URL(string: "https://axiam.example.com")!,
    tenantID: tenantID,
    expectedAudience: "axiam:user",      // every guard states its audience (§10.1)
    revocationFeedEnabled: true          // default false — omit it and nothing below happens
)
let client = try AxiamClient(config: config)
let user = try await client.makeAuthenticator().authenticate(context)
```

Five properties, each of which is a test in `Tests/AxiamSDKTests/RevocationFeedTests.swift`:

| Rule | What it means here |
|---|---|
| **Default off** | `revocationFeedEnabled` defaults to `false`, and when it is `false` **no poller is constructed at all** — there is nothing to call, not a poller that declines to fetch. Asserted by counting requests on the wire. |
| **Never on the request path** | `authenticate` answers from the held set. A poll that is due starts in the background, one at a time; only before the first attempt has ended do guards wait for it, together. The fetch has its own timeout of at most 5 s. |
| **Never fails closed** | Unreachable, non-`200`, unparseable, unknown `alg`, or more than `maxEntries` entries — every one behaves exactly as no feed at all, and specifically **not** as an empty list, which would assert that nothing has been revoked. A failed poll leaves the last good set in place until the document's `ttl`, counted from the last good fetch. Three failures in a row, and the next success, are told to `AxiamConfig.warningHook` (standard error by default). |
| **Only ever rejects** | Every §10.1 rule runs first and still decides. A token that fails one is rejected whatever the feed says, and the feed is not consulted — nor fetched — for it. |
| **No `sid`, never matched** | A client-credentials token, an RPT or a token exchange has no session behind it. There is no `jti` fallback: hashing `jti` would match nothing while looking like it worked. |

The poll interval defaults to 30 s and is **clamped** to a 15 s floor rather than refused, so a
caller who asks for something faster gets the fastest thing on offer. The feed is an `actor`,
so every guard built from one client polls once between them.

This is a narrowing, not a control. It shortens the window in which a revoked session is still
accepted; it does not close it, and a deployment that does not publish the feed is unaffected.

## Sensitive values (§7)

Secret material (the MFA challenge token, the mTLS private key) is wrapped in `Sensitive<T>`,
whose textual representation is always `"[SENSITIVE]"`:

```swift
let s = Sensitive("super-secret")
print(s)                 // [SENSITIVE]
print("\(s)")            // [SENSITIVE]
```

`Sensitive` is also `CustomReflectable` with no children, so the reflection sinks — `dump(_:)`
and `Mirror(reflecting:)`, which read stored properties rather than `description` — show the
placeholder too, for a `Sensitive` on its own and for every struct that holds one:

```swift
dump(UpdateDirectoryConfig(bindSecret: Sensitive(secret)))   // … some: [SENSITIVE]
Mirror(reflecting: Sensitive("super-secret")).children.isEmpty   // true
```

There is no public getter for the wrapped value. Equality is **constant-time** over the wrapped
bytes (`Sensitive` is `Equatable` for `String`, `Data`, `[UInt8]`, and anything else you conform
to `ConstantTimeComparable`), so comparing a secret never leaks how long a prefix matched.
`Sensitive` is deliberately **not** `Hashable`: secrets should not become dictionary/`Set` keys,
where lookup is a hash-bucketed comparison that is not constant time.

## Resource-server integration (§10 / §11)

The SDK ships a **framework-agnostic** guard that operates on request headers/cookies and
returns an `AxiamUser`, plus declarative helper factories. This keeps the core dependency-light
(no Vapor in the core).

```swift
// Both throw unless the config states expectedAudience(s) or acceptAnyTenantAudience.
let authenticator = try client.makeAuthenticator()      // §10
let guards        = try client.makeGuards()             // §11 factories

// A guard handler: (AxiamRequestContext) async throws -> AxiamUser
let requireAuth   = guards.requireAuth()
let requireEdit   = guards.requireAccess("edit", resource: "doc-uuid")
let requireAdmin  = guards.requireRole("admin")

let ctx  = AxiamRequestContext(
    headers: ["Authorization": "Bearer \(jwt)", "X-Tenant-ID": "acme"],
    cookies: ["axiam_access": cookieJwt],
    method: "GET"                                       // always pass the request method (§3a)
)
let user = try await requireEdit(ctx)                   // throws AuthError/AuthzError/NetworkError
```

**Cookie credentials and CSRF (CONTRACT §3a).** Every guard applies the double-submit check when
the credential came from the `axiam_access` cookie rather than `Authorization: Bearer` and the
request method is not `GET`, `HEAD` or `OPTIONS`: the `X-CSRF-Token` header must equal (constant
time) the `axiam_csrf` cookie, otherwise the guard throws `AuthzError` (403) before the token is
verified and before any authorization call. Bearer-authenticated requests are exempt. Set
`AxiamRequestContext.method` from your framework's request; a context built without a method is
treated as state-changing (fail closed), so a cookie-only request then needs the CSRF header.

- `requireAuth` — authenticated identity required (401 on failure).
- `requireAccess(action, resource:)` — the **authenticated caller** (`subject_id`) must pass
  an AXIAM authorization check; 403 on deny. Argument order is `(action, resource)` (§1/§11).
  The check is asked about the caller, but sent with this client's own session, so the client
  must be signed in, as an account with a role that grants `authz:check_as`. A failure of that own
  session is a `NetworkError` (503), never an `AuthError`: the caller's token was accepted.
- `requireRole(_:)` — local check against the verified token's `roles` claim (no server round-trip);
  documented as coarser than, and not a substitute for, `requireAccess`. It reads `roles` and
  nothing else, never `scope` (§11.2 rule 11(a)). A token with no `roles` claim, or one that is
  not an array of strings, is refused with 403 exactly as `[]` is (rule 11(b)), and
  `AxiamUser.rolesClaimPresent` keeps the two distinguishable (`roles` itself reads `[]` for
  both, as before).
- `requireScope(_:)` — local check that the token's `scope` claim (RFC 6749 §3.3, split on single
  spaces, exact case-sensitive entries) contains at least one of the given scopes (§11.2 rule
  11(d)); no `scope` claim, or a non-string one, is 403. A route that needs several scopes
  stacks the helper and every one must pass. The granted scopes are `AxiamUser.scopes`, a
  member separate from `roles` that is never merged into it.

§11.2 rule 11 is implemented in full: 11(a), 11(b) and 11(d) in the guard and the identity members
above, 11(c) not applicable (this SDK has no framework authority list), and 11(e) and 11(f)
documented here:

- **11(e):** `roles` is a **snapshot taken when the token was minted**; a role granted or revoked
  afterwards is stale for up to one access-token lifetime (15 minutes by default). Use
  `requireAccess` where the decision must be live.
- **11(f):** the server issues `roles` only to a client that has the `roles` scope registered and
  requests it. Register it on the client and request it, or **every `requireRole` is a 403**.

### What the guard checks (§10.1 minimum local-verification set)

`authenticate(_:presentedProofs:)` applies all of these rules; a signature check alone is not
a guard.

| # | Claim | Rule |
|---|---|---|
| 1 | signature | Against the org JWKS (`GET /oauth2/jwks`, cached 300s, fetched single-flight), with `alg` held to **`EdDSA` or `ES384` before key lookup**, and equal to the algorithm of the key the `kid` selects — `alg: none` and HS-family confusion never reach a key. The JWK must allow it too: `kty` `OKP`, `crv` `Ed25519`, and `alg`, where stated, `EdDSA`. An entry that cannot be read is skipped, not the whole set. |
| 2 | `exp` | **Required.** Absent or non-numeric ⇒ reject. An absent `exp` is a permanent credential, not "no expiry constraint". |
| 3 | `nbf` | Honoured when present; a future `nbf` rejects. Absent `nbf` is fine. |
| 4 | `tenant_id` | **Required** and matched against the configured `tenantID` (never the slug). |
| 5 | `iss` | Checked only when `AxiamConfig.expectedIssuer` is set. |
| 6 | `aud` | **Required**: one of `AxiamConfig.expectedAudience` / `expectedAudiences` (string and array forms both honoured), unless `acceptAnyTenantAudience`. A guard with neither, or both, does not start. |
| 7 | clock skew | One named 60s constant, `AxiamRequestAuthenticator.clockSkewTolerance`, on rules 2 and 3. Not settable. |
| 8 | subject of the decision | The guard decides on the CALLER'S credential and no other. On failure it rejects — it never retries, refreshes, or falls back to a different credential (in particular not this SDK client's own session). This is a runtime refusal on the credential actually presented, not a compile-time guarantee: nothing in the guard's signature stops a caller from threading a different credential through, the check is what stops it at the call. |
| 9 | `cnf` | A token carrying `cnf` is **not** a bearer token. See below — this rule is where contract 1.51 found and fixed a real defect at this entry point. |
| 10 | header `typ` | When present it must be `at+jwt` (case-insensitive, an `application/` prefix allowed). `JWT`, `axiam-mfa-challenge+jwt`, `logout+jwt` and everything else is refused; an absent `typ` is accepted. **Access-token path only.** |
| 11 | `purpose` | A token carrying a `purpose` member **at all** is refused, `"purpose": null` included: presence is read from the verified payload, not from a decoded optional. **Access-token path only.** |
| 12 | `kid` | The header must carry a `kid` and the key is selected by it: no single-key fallback. An unknown `kid` causes at most one JWKS re-fetch per 60 s cooldown window (§12.4 rule 2) and is then refused, so a key rotation is picked up without a fetch per forged token. A failed or empty JWKS fetch is rate-limited by the same window, during which keys already held keep verifying tokens, so a JWKS outage costs one fetch per window, not one per token. |
| 14 | `permissions` | A UMA permission token (RPT) is refused unless `AxiamConfig.acceptPermissionTokens`. Admitted, it carries only its unexpired entries in `AxiamUser.permissions`, and narrows: `requireAccess` denies anything outside them without a check call, `requireRole` and `requireScope` refuse it. |

When the JWKS endpoint fails, the held keys keep verifying for up to 600 s (300 s cache TTL plus 300 s
maximum staleness), and a failed fetch is retried at most once a minute; past that, tokens are refused.

Rules 10 and 11 apply to the **access-token path only**. The ID-token (`typ: JWT`), back-channel
logout-token (`typ: logout+jwt`) and SSF paths reach the same signature verifier but are not
subject to them, and tests pin that. The back-channel logout token is selected by `kid` too
(contract 1.69): a token with no `kid` (a pre-1.69 server's) or an unknown one is refused as
`unknown_kid`.

**Migration note (servers older than 1.67):** their access tokens carry `typ: JWT` and are
refused by rule 10, as the 1.67 server itself refuses them by default. Holders refresh within
one access-token lifetime (15 minutes by default); upgrade the server first, or accept one
refresh cycle.

Every time claim (`exp`, `nbf`, `iat`) must be a JSON number from 0 to 253402300799, and `sub`
a non-empty string.

Every rule fails **closed** — a required claim that is absent, unparseable, or of the wrong JSON
type rejects the token.

`AxiamGuards`' `requireAuth`/`requireAccess`/`requireRole`/`requireScope` all route through this same
`authenticate(_:presentedProofs:)`, and none of them thread transport evidence through it:
this guard cannot obtain a certificate or a verified DPoP proof from Vapor's request on its
own, so every guard `AxiamGuards` returns refuses a `cnf`-bound (device- or DPoP-bound)
access token outright, per rule 9. A resource server that must accept one calls
`authenticateSenderConstrained(_:presentedThumbprint:)` (or threads `PresentedProofs`
through `authenticate(_:presentedProofs:)`) directly, outside `AxiamGuards`.

#### Rule 9 (`cnf`) at the DEFAULT entry point — a fixed defect (contract 1.51)

`authenticate(_:presentedProofs:)` gained a `presentedProofs: PresentedProofs = .none`
parameter. **Before this fix**, the default `authenticate(_:)` applied rules 1–7 only and
never checked `cnf` at all: a certificate-bound token — notably a §6.1 device login's token
— was accepted here as an ordinary bearer credential, with no check that the caller held the
key it named. A device token lifted off a device and replayed as a bearer credential opened
every route this guard protects. This is the same defect independently found, and fixed the
same way, in the Rust, TypeScript, Go, Python, Java, C#, Kotlin and PHP ports.

The fix reads rule 9's own first row (`absent cnf → accept`) as the *default*: a caller who
does not thread through transport evidence gets the SAFE reading — an **unbound** token
(every token before §6.1 existed, and every one a non-mTLS deployment will ever mint)
verifies exactly as before; a **bound** token is refused unless evidence is supplied:

```swift
// Default: no evidence. A bound token is now REFUSED here (was silently accepted before 1.51).
let user = try await authenticator.authenticate(context)

// A caller that DOES have transport evidence (an embedding server that terminated mTLS
// itself, or a resource server verifying DPoP) threads it through explicitly:
let user = try await authenticator.authenticate(context, presentedProofs: .certificate(thumbprint))
```

`authenticateSenderConstrained(_:presentedThumbprint:)` is unchanged in meaning — a
convenience over the general form for the common single-certificate case — and now shares
this same code path rather than re-verifying the token a second time.

**This is a Breaking change** (see `CHANGELOG.md`): a caller relying on the pre-1.51
behaviour of accepting a `cnf`-bound token as bearer through the default `authenticate(_:)`
now sees it refused with `AuthError`. This is a security fix, not a compatibility
regression.

Because the JWKS is **organization-wide**, a valid signature alone does not prove the token was
issued for your tenant. Access tokens carry the tenant **UUID**, so configure `tenantID` (not
only `tenantSlug`) on a client used as a resource-server guard:

```swift
let config = try AxiamConfig(
    baseURL: URL(string: "https://id.example.com")!,
    tenantID: "6f1c…-uuid",             // matched against the token's tenant_id claim
    tenantSlug: "acme",
    expectedIssuer: "https://id.example.com",   // optional; unset ⇒ `iss` not checked
    expectedAudience: "axiam:user"              // "axiam:m2m" for a service that serves machines
)
```

Use `expectedAudiences: ["axiam:user", "axiam:m2m"]` to serve both. `acceptAnyTenantAudience:
true` instead admits a token issued for any other service of the tenant.

`JwksVerifier.verifySignatureOnlyUnchecked(token:)` is the raw signature primitive §10.1 permits
for integrators writing their own policy. As its name says, it checks **no** claims — it is not a
guard, and the SDK's own guards never stop there.

### DPoP (§21.7, RFC 9449)

**This SDK verifies DPoP proofs and does not generate them.** That is the posture CONTRACT.md
§21.9 records for it, and this paragraph is the one §21.9's row points at.

*Verifying* is the resource-server half, and it is implemented in full: `DpopVerifier.verifyProof(_:request:jtiStore:)`
runs all ten §21.7.2 checks — including check 8's single-use `jti` within the freshness window,
through a `DpopJtiStore` — and returns the proof's `jkt`, which you hand to
`AxiamRequestAuthenticator.verifyTokenBinding(_:proofs:)` as `PresentedProofs.dpop(_:)`. A
`jkt`-bound access token presented without a verified proof is rejected rather than accepted as
a bearer token (§10.1 rule 9). Check 6 compares `htu` against the request URI with query and
fragment removed and **no further normalisation**: a normalising comparison is where two
unequal URIs become equal, and §21.7.2 is explicit that the strict comparison is the required
one even though the server's own comparison is defined differently.

A leeway that is negative or not finite is refused.

*Generating* is the client half, and it is not offered. It would mean this SDK holding and
managing a signing key on the application's behalf, and an application that does DPoP already
owns that key. Where a DPoP thumbprint has to travel, it is accepted as a parameter rather than
computed: `oidcPar(…, dpopJkt:)` sends the caller's RFC 7638 thumbprint (RFC 9449 §10.1) and
sends nothing when given nothing.

## MCP resource-server helpers (CONTRACT.md §28, RFC 9728)

The resource-server half of the Model Context Protocol authorization handshake: publishing the
RFC 9728 *protected-resource metadata* document that tells an MCP client which authorization
server guards your MCP server, and emitting the RFC 6750 `WWW-Authenticate` challenge that starts
the client's discovery. AXIAM is the authorization server and implements none of this — your MCP
server is the resource server, and §28 is its side.

**Additive to §10/§11 and opt-in.** Nothing below changes what `authenticate(_:)` or
`AxiamGuards` do; it adds one middleware option, `AxiamConfig.resourceMetadataUrl`. Leave it unset
and every guard is byte-for-byte what it was before this section existed — no `WWW-Authenticate`
header on any response, no status changed, no body changed.

**No operation performs network I/O.** `protectedResourceMetadata` and `bearerChallenge` are pure
local computation, like `oidcBegin` and `umaParseChallenge` — so neither §16's retry policy nor
§9's single-flight refresh applies, and neither touches the client's own session. The *client*
half of the handshake — parsing a challenge, fetching the document, deciding whether to trust the
authorization server it names — is deliberately not shipped: a helper that read a 401 and acted on
it would send a credential to whatever host the 401 asked it to.

```swift
let metadata = try AxiamClient.protectedResourceMetadata(
    resource: "https://mcp.example.com/mcp",
    authorizationServers: ["https://axiam.example.com"],
    scopesSupported: ["mcp:read", "mcp:tools"]
)
metadata.metadataPath   // "/.well-known/oauth-protected-resource/mcp"
metadata.metadataUrl    // "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"

let config = try AxiamConfig(
    baseURL: URL(string: "https://id.example.com")!,
    tenantID: "6f1c…-uuid",
    expectedAudience: metadata.document.resource,   // MANDATORY once resourceMetadataUrl is set
    resourceMetadataUrl: metadata.metadataUrl        // turns §28 on
)
```

**`expectedAudience` is mandatory once `resourceMetadataUrl` is set**, and `AxiamConfig.init`
refuses the configuration — naming both options — rather than publishing a document your guard
does not honour: a resource server that announces "tokens for me carry this `aud`" and does not
check `aud` is opened by a token minted for somebody else. This is §28's *only* audience option —
it reuses `expectedAudience` rather than adding a second one.

Once configured, every guard `AxiamGuards` returns picks up the challenge automatically:

- `authenticate(_:)`'s `AuthError` (and `AxiamGuards.requireAuth()`/`requireRole(_:)`'s, which
  wrap it) carries a formatted `WWW-Authenticate: Bearer …` value on `AuthError.challenge` — no
  `error` parameter when the request carried no credential at all, `error="invalid_token"` for
  every other rejection (expired, wrong tenant, wrong audience, bad signature, an unsatisfiable
  `cnf`, a revoked session). The challenge never says which: every distinction a 401 draws for an
  unauthenticated stranger is an oracle.
- `requireAccess(_:resource:scope:)`'s `AuthzError.challenge` carries
  `error="insufficient_scope", scope="…"` for exactly one case: the route named a `scope` and the
  decision's `reasonCode` is `ReasonCode.noGrant`. A `deniedByRule` decision, an absent/unknown
  reason code, and a denial with no `scope` argument all carry no header — `noGrant` means *ask
  for more*, which is what a challenge invites; `deniedByRule` means *an administrator has already
  decided*. A §20.3 `umaChallenge`, where configured, wins the tie — only one
  `WWW-Authenticate` value is ever emitted.
- A framework adapter that ignores `.challenge` gets exactly the 401/403 it always did: the JSON
  shape this SDK's callers already build is unchanged, and `insufficient_scope` never appears
  there — only inside the header value.

### Wiring the route and the exemption into Vapor

`serveProtectedResourceMetadata` is not a function in this SDK (no Vapor in the core, same
reason the §10/§11 guard is framework-agnostic) — wire the route and the unauthenticated
exemption into your `AsyncMiddleware` yourself:

```swift
import Vapor
import AxiamSDK

struct AxiamMiddleware: AsyncMiddleware {
    let authenticator: AxiamRequestAuthenticator
    let guardHandler: AxiamGuardHandler

    func respond(to request: Request, chainingTo next: AsyncResponder) async throws -> Response {
        // §28.3 rule 2: the metadata document MUST answer with no credential, even where this
        // middleware is applied globally.
        if authenticator.isProtectedResourceMetadataRequest(
            method: request.method.rawValue, path: request.url.path
        ) {
            return try await next.respond(to: request)
        }
        do {
            let user = try await guardHandler(AxiamRequestContext(/* … */))
            request.storage[AxiamUserKey.self] = user
            return try await next.respond(to: request)
        } catch let error as AuthError {
            var headers = HTTPHeaders()
            if let challenge = error.challenge { headers.add(name: .wwwAuthenticate, value: challenge) }
            throw Abort(.unauthorized, headers: headers)
        } catch let error as AuthzError {
            var headers = HTTPHeaders()
            if let challenge = error.challenge { headers.add(name: .wwwAuthenticate, value: challenge) }
            throw Abort(.forbidden, headers: headers)
        } catch is NetworkError {
            throw Abort(.serviceUnavailable)
        }
    }
}

// Registered on the bare app, never behind AxiamMiddleware — it serves itself unauthenticated.
app.get(".well-known", "oauth-protected-resource", "mcp") { _ -> Response in
    var headers = HTTPHeaders()
    headers.add(name: .contentType, value: "application/json")
    headers.add(name: .cacheControl, value: "public, max-age=3600")
    headers.add(name: "Access-Control-Allow-Origin", value: "*")
    return Response(status: .ok, headers: headers, body: .init(data: metadata.jsonBody))
}
```

`metadata.jsonBody` is the document serialized once at startup, so every caller — including a
browser-based MCP client, which is what the `Access-Control-Allow-Origin: *` header is for —
receives the identical bytes (§28.3 rule 4); nothing here reads the request.

## Decision reason codes (CONTRACT.md §11 rule 9)

`AccessResult.reasonCode` distinguishes `no_grant` ("ask an admin for access") from
`denied_by_rule` ("an admin has already decided") — opposite instructions to the person on
the other end, which is why the contract forbids collapsing them into a bare `false`.

```swift
let decision = try await client.checkAccess("orders:read", resource: orderID)
switch decision.reasonCode {
case ReasonCode.noGrant:      showRequestAccessButton()
case ReasonCode.deniedByRule: showBlockedByPolicyMessage()
default:                      break
}
```

`ReasonCode` is a caseless enum of constants rather than a `String`-backed enum with cases,
so an unrecognised code is surfaced verbatim and never changes `allowed`; `nil` means the
server did not send one. `can()` still answers `false` for either refusal — the clause is
about *reporting*, not enforcement.

## Retry, memo, shutdown and telemetry (§16–§19)

Retry is **on by default** and applies only to operations that change no server state —
`checkAccess`, `can`, `batchCheck`, the JWKS fetch and the device-grant poll (`devicePoll`, on a
transport failure or a `5xx` only — a `429` is the polling loop's wait, never retried inside the
poll; see the device grant section). That is not the same as "HTTP GET": the
authorization check is a `POST` with a body and is the operation this policy exists for. `login`,
`verifyMfa`, `logout` and `refresh` are never retried automatically, both because they change
state and because their credentials are single-use.

The policy is 3 attempts, 200 ms base, 5 s cap, **full jitter** over `[0, backoff]`, and
`Retry-After` honored as a **floor** — it can lengthen a wait, never shorten one, so a
`Retry-After: 0` cannot defeat the backoff. Only the switch is public; the attempt cap, base and
cap are deliberately not settable, because §16.1 permits *lowering* the budget and never raising
it.

```swift
let config = try AxiamConfig(
    baseURL: url,
    tenantSlug: "acme",
    retryEnabled: false,        // exactly one attempt — you own your retry layer
    decisionMemoTtl: 5,         // §17, opt-in; nil (the default) means disabled
    telemetryHook: { event in metrics.record(event) }
)
```

> **Read-your-own-writes is not guaranteed** with the memo enabled. The staleness bound is the TTL
> in *both* directions: a grant revoked on the server can still read as allowed for up to the TTL,
> and a grant just *added* can still read as denied for up to the TTL. An admin UI that grants a
> role and immediately re-checks is the case that breaks, and it breaks silently. A TTL above 5 s
> is **clamped** to 5 s, and the clamp is announced through the `configClamped` telemetry event
> rather than applied in silence.

`TelemetryEvent` is an `enum` with a closed case list and no dictionary payload, which is what
makes "no event carries a token" checkable by reading one declaration. Contract 1.60 adds one
case, `ssfUnjudged`, emitted only by the SSF receiver ([below](#ssf-receiver-327)); a `switch`
over the events wants a `default` arm so that a future case is not a compile error. Events
carry the *path template* (`/api/v1/authz/check`), never a URL with ids substituted in — a metric label with a
UUID in it is a cardinality bomb — and a retried call emits one `requestStart`/`requestEnd` pair
per **attempt**, so a caller can count real wire calls. The hook runs on the calling task and must
not block; buffering is yours to choose.

`close()` releases the HTTP client and clears the cookie jar, the CSRF token and any retained
`Sensitive` challenge token. It issues **no request** — it does not log out, because the
server-side session deliberately outlives the client object. It is idempotent, and any operation
attempted afterwards throws `NetworkError` naming the cause rather than silently reopening.
`shutdown()` remains as an alias, so existing call sites keep working.

> Swift's `deinit` cannot `await` and releasing an `AsyncHTTPClient` is async, so this SDK cannot
> make deallocation a complete shutdown. `close()` is the only complete form, and this README says
> so rather than implying it.

## OIDC / SSO relying-party helpers (§12)

"Login with AXIAM", plus the service-to-service and token-lifecycle operations that come with
it. Thirteen operations, all on `AxiamClient`, all built on this SDK's existing transport,
`Sensitive` wrapper and JWKS verifier — §12 adds no second HTTP path and no second key-fetching
path.

```swift
let config = try AxiamConfig(
    baseURL: baseURL,
    tenantID: tenantUUID,              // §12.3 rule 4: the token endpoint needs a UUID
    oidcClientID: "my-app",
    oidcClientSecret: Sensitive(secret))  // omit for a public client
let client = try AxiamClient(config: config)

let configuration = try await client.oidcDiscover()
let request = try await client.oidcBegin(
    redirectURI: "https://app.example/callback", configuration: configuration)

// YOUR application stores these three — this SDK stores none of them (§12.3 rule 1).
session.save(state: request.state, nonce: request.nonce, verifier: request.codeVerifier)

// …after the callback:
let tokens = try await client.oidcExchange(
    code: callbackCode,
    redirectURI: "https://app.example/callback",  // byte-identical to the one above
    codeVerifier: session.verifier,
    nonce: session.nonce)
print(tokens.idClaims?.subject ?? "")
```

The rules this surface exists to enforce:

- **Stateless by default.** `oidcBegin` and `oidcExchange` keep no `state`, `nonce` or
  `codeVerifier` anywhere — not on the client, not in a global, not in an implicit cache. The
  caller owns that storage and passes the last two back explicitly.
- **`oidcBegin` performs no network I/O.** It is `await` only because `AxiamClient` is an actor.
  (Its convenience overload fetches the discovery document, which this client caches anyway.)
- **The ID token is validated in full, or the whole token set is discarded.** All seven §12.4
  rules run before `oidcExchange` returns — `alg` held to `EdDSA` or `ES384` before key lookup, signature by
  `kid`, exact-string issuer, audience with `azp` when plural, time with at most 60 s skew, and
  the nonce by constant-time comparison. On any failure the access and refresh tokens from the
  same response are discarded with it: there is no partial success and no "skip validation"
  option anywhere on the public API.
- **A slug-only client is refused client-side.** Five of the nine operations need a tenant
  **UUID** for the `?tenant_id=` query parameter, and a slug is never a substitute — so the SDK
  raises before the request rather than sending one that could not have succeeded.
- **`revoke` is idempotent.** A `200` for a token this client never issued is success (RFC 7009);
  a `5xx` is still a `NetworkError`, because returning void does not make a server failure a
  success.
- **A refresh may narrow the scope** (contract 1.60). The server intersects a grant's scopes
  with the client's current registration at every refresh, so `oidcRefresh` can answer with a
  narrower `scope` — and no ID token once `openid` is gone. `OidcTokenSet.scope` is always the
  response's, never the original grant's.
- **`oidcRefresh` is single-flight** (§9, §12.1). A burst of concurrent calls presenting the
  same refresh token makes **one** wire call and shares its outcome — token set or error — with
  every caller. This matters more from contract 1.65: the token is single-use and rotating, and a
  replay is answered `invalid_grant` *and ends the session on the server* (the default
  `oauth2.refresh_reuse_response = revoke_session`). `invalid_grant` on `oidcRefresh` therefore
  means the session is over: re-authorize, never retry with the same token. The guard is per client
  instance, so refreshing one token from two places is a defect.
- **No `/oauth2/userinfo`.** A relying party's claims come from the validated ID token
  (`OidcTokenSet.idClaims`); §12.3 rule 5 keeps that endpoint out of the vocabulary.

Runnable: [`Examples/OidcLogin`](Examples/OidcLogin/main.swift).

### Choosing the provider: `idpHint` (contract 1.65, §12.1)

A relying party that already knows which provider its user should use can send the browser
straight to it. `oidcBegin` (both overloads) and `oidcPar` take an optional `idpHint`, emitted as
the query parameter `axiam_idp_hint` — exactly once, and only when set:

```swift
let request = try client.oidcBegin(
    redirectURI: "https://app.example/callback",
    idpHint: "corp-okta",            // a provider's UUID, its slug, or a branded kind name
    configuration: configuration)
```

The value is checked for emptiness and length (256 bytes of UTF-8) and for nothing else — never
trimmed, case-folded or looked up, because the server resolves it and ignores one that names
nothing. There is no `kc_idp_hint` alias. Under PAR the hint travels in the **pushed body**
(`oidcPar(…, idpHint:)`) and never in the redirect URL, which stays `client_id` and `request_uri`.

For a client registered `honour`, a request with `prompt=login`, `consent` or `select_account`, or
with `max_age=0`, is completed only in the browser that started it and after the interaction took
place; otherwise the callback gets `login_required`. Do not repeat it automatically, and never add
`axiam_login_hop` or `axiam_consent_hop`: those are the server's own parameters.

### Native sign-in with a provider ID token (§37, contract 1.65)

An app that used Google's, Apple's or Facebook's *native* SDK holds an ID token the provider
signed for it and no authorization code. `loginWithProviderIdToken` presents that token to
AXIAM's token endpoint (grant `urn:axiam:params:oauth:grant-type:provider-id-token`) and returns
the client's ordinary `OidcTokenSet`. `nativeNonce()` makes the nonce pair the grant needs:

```swift
let client = try AxiamClient(config: try AxiamConfig(
    baseURL: baseURL, tenantID: tenantUUID, oidcClientID: "my-ios-app"))  // public client: no secret

let pair = client.nativeNonce()
// Give the provider's SDK `pair.hashed` (SHA-256 of the raw value, lower-case hex) as ITS nonce…
let providerIdToken = try await googleSignIn(nonce: pair.hashed)

// …and give AXIAM the ID token it returned plus the RAW nonce. Hold the raw nonce only for this attempt.
let tokens = try await client.loginWithProviderIdToken(
    provider: "google-prod",               // the provider's UUID or its slug — not a kind name
    idToken: Sensitive(providerIdToken),
    nonce: pair.raw,
    scopes: ["openid", "profile"])         // nothing is added for you; omit and no ID token returns
```

What to know before you ship it:

- **Never retried.** The provider's token is single-use across the whole deployment. Every
  refusal of it is one generic `invalid_grant` (`AuthError.oauthError`), which this SDK does not
  refine and you cannot tell apart; recover with a **fresh** provider token and a **fresh**
  nonce. A transport failure after the request left is indeterminate for the same reason. A
  `429 rate_limit_exceeded` spends nothing, so you may try the same pair again later.
- **`consent_required` has spent the token.** It is not turned into a browser flow; complete
  consent some other way (an authorization-code sign-in for that scope) and start from a fresh
  provider token.
- **The raw nonce is a credential**, like the token. Both are `Sensitive`, neither is logged,
  put in an error or kept by the SDK, and the result is not adopted as the client's session.
- **A public client is the normal case**: `client_id` alone goes out. A client with
  `oidcClientSecret` also sends `client_secret` in the body. A client registered for DPoP cannot
  be driven from here (§21.9) and gets the server's `401 invalid_client`.
- **Not token exchange.** `tokenExchange` refuses ID tokens by name and this never falls back to it.

### The four public login-provider operations, and their rules

Contract 1.37 added the operations a login *page* needs — which buttons to render, and how to
finish the two flows that cannot set a `SameSite=Strict` cookie on their own response. Contract
1.38 added rule 12a. All four sit on `AxiamClient` beside the other nine.

| Operation | Endpoint |
|-----------|----------|
| `ssoProviders(orgID:orgSlug:tenantID:tenantSlug:)` | `GET /api/v1/auth/federation/providers` |
| `ssoStartOauth2(federationConfigID:redirectURI:)` | `POST /api/v1/auth/federation/oauth2/start` |
| `ssoCompleteOauth2(code:state:)` | `POST /api/v1/auth/federation/oauth2/callback` |
| `ssoCompleteHandoff(code:)` | `POST /api/v1/auth/federation/handoff` |

```swift
for provider in try await client.ssoProviders(orgSlug: typedByTheUser) {
    // §12.1 note 10: `protocol` selects the start operation. Never `providerKind` —
    // a SAML config can carry provider_kind "google", and guessing sends it to the
    // wrong endpoint, which the server refuses with 400 rather than accepting.
    switch provider.`protocol` {
    case FederationProvider.protocolOidcConnect:
        let start = try await client.ssoStart(
            federationConfigID: provider.id, redirectURI: callbackURL)
        navigate(to: start.authorizeURL)
    case FederationProvider.protocolOAuth2:
        let start = try await client.ssoStartOauth2(
            federationConfigID: provider.id, redirectURI: callbackURL)
        navigate(to: start.authorizeURL)
    case FederationProvider.protocolSaml:
        navigate(to: samlLoginURL(for: provider.id))   // not a §12 operation
    default:
        continue                                        // a protocol this build predates
    }
}
```

- **An empty list is a success, and the only success there is** (§12.1 note 9). An unknown
  organization, a known one with no providers, and a request naming no organization at all all
  answer `200` with an empty array. `ssoProviders` therefore never synthesises a not-found
  error, never refuses client-side for missing workspace context, and gives you no way to tell
  the three apart — the endpoint is shaped so it cannot enumerate org or tenant slugs. A caller
  learns it named the workspace wrongly at the start operations, where every failure is a
  uniform `401`.
- **`protocol` is a `String`, deliberately.** A closed enum would fail the decode of the whole
  list over one provider this build predates. Compare against
  `FederationProvider.protocolOidcConnect` / `.protocolOAuth2` / `.protocolSaml` and treat
  anything else as unsupported.
- **PKCE on the OAuth2 path is mandatory and entirely server-side** (§12.1 note 11). This SDK
  computes no verifier and no challenge, and sends neither; nothing PKCE-shaped appears in the
  request or the response. The OAuth2 variant also carries **reduced assurance** — no ID token,
  so no signature, no `nonce`, no `aud` — which is worth surfacing rather than presenting
  `OAuth2` and `OidcConnect` buttons as equivalent.
- **A handoff code is single-use and lives 60 seconds** (§12.1 note 12). It arrives on your
  callback route in the `axiam_handoff` query parameter (`FederationHandoff.queryParameter`);
  redeem it from the same origin. A `401` is **terminal** — unknown, expired and
  already-redeemed all answer the same `401`, and the code is gone either way, so this SDK
  issues the redemption exactly once and never retries it.
- **A `400` is a configuration error, not a retry** (§12.1 rule 12a). On the SAML and Apple
  flows the `redirect_uri` must be on an origin the deployment accepts, and the server refuses
  anything else with `400`. §2 maps `400` to `NetworkError` — this taxonomy's
  configuration/programming-error member, as distinct from the `AuthError` a `401` gets. Never
  build a `redirect_uri` from a value the identity provider supplied.
- **Inheritance is resolved server-side** (§12.1 note 13). `FederationProvider.inherited` tells
  you a provider belongs to the organization rather than the tenant; pass the `id` you were
  handed and let the server work out the rest.

### Logout (§12.7)

`logoutURL` builds the `end_session_endpoint` redirect — from the **discovery document**, never
concatenated onto the issuer — and `verifyLogoutToken` validates a back-channel logout token the
OP pushed to your endpoint.

```swift
let url = try await client.logoutURL(idToken: tokens.idToken!, state: myState)

// On your back-channel endpoint:
let verified = try await client.verifyLogoutToken(postedToken)
// End `verified.sid` ONLY — falling back to every session for `sub` is an over-reach the
// server itself refuses to make. `verified.jwtID` is there so you can dedup; this SDK does not,
// because a library with no durable store would drop a real second logout after a restart.
```

Without a valid `id_token_hint` for the browser's current session, AXIAM (1.9.0) asks the person
"Do you want to sign out?". They may stay signed in, so your `post_logout_redirect_uri` is not
certain to be called.

`verifyLogoutToken` refuses a token whose `iat` is more than five minutes (plus the clock skew)
old. It rejects a replayed ID token twice over: it requires the back-channel logout
`events` key, and it rejects any token carrying a `nonce` (Back-Channel Logout 1.0 §2.4 forbids
one, and its presence is the documented signature of exactly that replay).

The key is selected by the token's `kid` (contract 1.69): a back-channel logout token from a server
older than 1.69 carries no `kid` and is refused as `unknown_kid`, as is a token naming an unknown `kid`.

## Device authorization grant (§14)

RFC 8628 — signing in something that cannot show a browser.

```swift
let tokens = try await client.deviceLogin(scope: "openid profile") { authorization in
    // Called BEFORE polling starts. Display it however the device can — screen, QR code,
    // e-ink panel. The SDK never prints it for you (§14.3 rule 2).
    print("visit \(authorization.verificationURI) and enter \(authorization.userCode)")
}
```

**The grant authenticates its client (§14.1, contract 1.62).** A **public** client — the usual
device, configured with neither `oidcClientSecret` nor a client certificate — sends `client_id`
and no credential at `deviceAuthorize` or at the poll, and is not refused client-side. A client
configured with `oidcClientSecret` sends it at **both** endpoints as `client_secret` in the form
body, exactly as at `/oauth2/token` — **never as `Authorization: Basic`**, whichever of
`client_secret_post` and `client_secret_basic` it is registered for (§12.1 rule 3) — and a client
with a §6.1 certificate presents it on the connection and sends no secret. The poll sends
`client_id` every time. A `401` `invalid_client` from either call is an `AuthError` whose
`oauthError` is `invalid_client`, after one request, and is not a §9 refresh. This SDK does not
generate `private_key_jwt` assertions (§21.8) or DPoP proofs (§21.9), so a client registered for
either cannot be driven from here: its poll is refused `invalid_client` and surfaces that way.

Polling follows §14.2 exactly, and four of its rules are the ones implementations get wrong:

- **`slow_down` raises the interval permanently**, by 5 s, and never resets it. Backing off for
  one round and returning to the original interval earns another `slow_down`, forever.
- **The interval comes from the response**, defaulting to 5 s when the server omits it. No faster
  floor is hard-coded.
- **Polling stops at `expires_in`** — and stops *before* a poll that would land past it, not
  merely when the clock has already run out. `access_denied` and `expired_token` stay distinct:
  one means a human said no, the other that nobody answered, and only the second is worth
  retrying.
- **The status decides on a poll** (contract 1.64, rules 6 and 9). A `5xx` is a transport
  failure whatever its body — AXIAM's own `500 {"error":"server_error"}` included. It is
  retried inside the poll under §16 (three attempts in all, jittered backoff, `Retry-After` a
  floor, off with `retryEnabled: false`, and never past the deadline); when that budget is spent
  `deviceLogin` keeps polling, waiting at least the 5xx's `Retry-After` and otherwise the same
  interval. Any `429` is waited out, whatever its body
  names: `deviceLogin` waits `Retry-After` (a minimum, so a longer interval still wins) in place
  of that one interval, does **not** raise the interval for it (a `429 slow_down` included), and
  polls again; a wait that would pass the `expires_in` deadline ends the grant with
  `expired_token` before anything more is sent. Only the `400 slow_down` raises the interval. A
  single `devicePoll` call throws instead: a `5xx` as the `NetworkError`, a `429` with an OAuth
  body as the `rate_limit_exceeded` `AuthError` (a `429` without one as the `NetworkError`); the
  loop is what waits.

A polling loop (`deviceLogin`, `cibaAwait`) belongs to the session in effect when it was called,
though it adopts nothing: a sign-in, logout, `close` or tenant switch on the same client abandons
it with an `AuthError`, and nothing more is sent. An application that signs users in while a device
grant waits gives the grant a client of its own.

Runnable: [`Examples/DeviceLogin`](Examples/DeviceLogin/main.swift).

## Token exchange (§15)

RFC 8693 — a backend holding a user's token trades it for a **narrower** one before calling the
next service.

```swift
// The actor token is this SAME client's own client_credentials token (§15.2 rule 9): the
// server answers any token issued to another client with `invalid_request`.
let actor = try await client.loginClientCredentials()

let narrowed = try await client.tokenExchange(
    subjectToken: usersToken,
    subjectTokenType: AxiamClient.accessTokenType,  // required (§15.1), no default
    actorToken: actor.accessToken,    // present → delegation; absent → impersonation
    scopes: ["orders:read"],
    audience: "inventory-service")
print(narrowed.scope ?? "")           // what you were GRANTED, which may be narrower
```

The SDK supplies no default actor token (§15.2 rule 1) and never reuses the client's session as
one. An `actorToken` issued to another client, a console sign-in or a service account is
answered `400 invalid_request` (`actor_token was not issued to the exchanging client`), and
that surfaces unchanged — one request, no retry, never rewritten into an impersonation.

An exchange only ever narrows, and this SDK does not hide the refusals:
`unauthorized_client` surfaces verbatim (no retry, no rewriting the request into a delegation),
`invalid_scope` is never auto-narrowed and re-sent, and a cross-tenant subject token surfaces
`invalid_grant` without any attempt to refine it — the server collapses that case deliberately,
because telling it apart is a tenant-enumeration signal.

`clientIP` is a statement, not evidence (§15.2 rule 11). Optional: the end user's address as your
backend saw it, one IPv4 or IPv6 address without a port. The server records it, marked as
unverified, in its audit and reactor events; no decision uses it. The SDK sends it as given and
never takes it from a request header by itself. A malformed one is `invalid_request`. AXIAM before
1.8.0 ignores it.

There is no refresh token, ever: `ExchangedToken` has nowhere to put one, the result never enters
the §9 refresh guard, and re-running the exchange is how you get a fresh token. The result is
also never adopted as this client's own credential — a MUST NOT where adoption elsewhere is a
MAY, because adopting it would silently re-privilege every subsequent call.

Runnable: [`Examples/TokenExchange`](Examples/TokenExchange/main.swift).

### External-IdP subject tokens (§15.7)

The same method exchanges a token minted by a **trusted external IdP** — a partner's Entra, Okta
or Keycloak — for an AXIAM token scoped to what the resolved AXIAM user may actually do. There is
no separate operation:

```swift
let narrowed = try await client.tokenExchange(
    subjectToken: partnersToken,
    subjectTokenType: AxiamClient.jwtTokenType,   // required; named, never guessed
    scopes: ["read:orders"],
    audience: "https://orders.internal")
```

- **`subjectTokenType` is yours to state, and is required** (§15.1). The SDK never decodes the
  subject token to pick it, and never overrides what you named. There is no default — omitting
  it does not compile, and a blank string is refused client-side with no wire call.
- **No actor token.** Delegation across a trust boundary is unsupported in v1; sending one is
  `invalid_request`, which the SDK will not work around by dropping it and re-sending.
- **One refusal is distinguishable.** `invalid_grant` whose `oauthErrorDescription` is `the
  subject token's issuer is not configured for token exchange` means *fix the AXIAM trust
  configuration*. Every other `invalid_grant` means *fix your token*, and is deliberately generic.
- **Forward the result as-is.** It carries an `ext_exchange` claim naming the partner issuer;
  never strip it, and never read it as an authorization input. It also cannot be exchanged again
  — exchanges do not compose.

The operator guide is `docs/api/federated-token-exchange.md`.

## UMA 2.0 — Protection API and ticket grant (§20)

The resource-server side of User-Managed Access: register what you guard, ask the authorization
server what a caller would need, and redeem the resulting ticket.

```swift
// A PAT is a client-credentials token carrying `uma_protection` — never a user token, and never
// this client's own session (§20.2 rule 1). This SDK does not mint one; obtain it however your
// deployment does and pass it in.
let pat = Sensitive(protectionApiToken)

let resource = try await client.umaRegisterResource(
    pat: pat, name: "invoice-7", type: "document", resourceScopes: ["view"])

// The returned id IS the AXIAM resource id — no translation step.
let ticket = try await client.umaRequestTicket(
    pat: pat,
    permissions: [UmaRequestedPermission(resourceID: resource.id!, resourceScopes: ["view"])])

response.headers.add(
    name: "WWW-Authenticate",
    value: AxiamClient.umaChallengeHeader(realm: "invoices", asURI: issuer, ticket: ticket))
```

…and on the client side, having caught that `401`:

```swift
if let challenge = AxiamClient.umaParseChallenge(response.headers["WWW-Authenticate"].first ?? ""),
   let ticket = challenge.ticket {
    let rpt = try await client.umaExchangeTicket(
        ticket: ticket,
        claimToken: Sensitive(usersAccessToken),
        credentials: UmaClientCredentials(clientID: id, clientSecret: Sensitive(secret)))
}
```

The rules this surface exists to enforce:

- **A ticket is never retried** — not on `5xx`, not on a timeout, not on `invalid_grant`. It is the
  one documented exception to §16's retry policy, and a security rule rather than a performance
  one: the ticket is consumed *before* the exchange is evaluated, so a failed exchange has already
  spent it and a retry is a *second redemption*. Under concurrency that is exactly the redemption
  a server whose storage engine the SDK cannot attest may admit twice
  ([`ilpanich/axiam#302`](https://github.com/ilpanich/axiam/issues/302)).
  On failure, request a **new** ticket.
- **`umaParseChallenge` does not exchange what it parsed.** The `as_uri` names an authorization
  server you have not necessarily chosen to trust; auto-exchanging would send the requesting
  party's `claim_token` to whatever host answered the `401`.
- **`claimToken` is required, never defaulted** — it is the only channel that names the requesting
  party. An empty one, an empty PAT, or a client configured with only a tenant *slug* is refused
  client-side with no wire call, so a request that could not have succeeded never spends a ticket.
- **No auto-narrowing on `access_denied`.** A partial grant is refused whole; whether two-of-three
  permissions is useful is your application's judgement, not the SDK's.
- **The RPT is never adopted** as this client's credential, and `RequestingPartyToken` has no
  refresh-token property.
- **`umaUpdateResource` replaces the scope list rather than merging it**, so omitting a scope
  removes it. There is no read-modify-write.

### Emitting the challenge from the §11 guard

`requireAccess(_:resource:scope:umaChallenge:)` mints and formats the challenge for you, so you do
not hand-roll it on every denial:

```swift
let challenger = UmaChallenger(realm: "invoices", asURI: configuration.issuer, pat: pat)
let guardFn = try client.makeGuards().requireAccess(
    "invoices:read", resource: invoiceID, umaChallenge: challenger)

// The resource server that redeems this ticket's RPT must opt in:
// AxiamConfig(…, expectedAudience: "axiam:user", acceptPermissionTokens: true)

// A denial now throws an AuthzError whose `challenge` carries
//   UMA realm="invoices", as_uri="…", ticket="…"
// A framework adapter copies it onto the 403 it already returns.
```

Two properties are deliberate, and both are asserted by counting Protection API calls:

- **Opt-in.** Emitting a challenge means minting a credential. A guard that did that on every
  denial by default would put a Protection API call — and a live ticket — behind every
  unauthorized request, which is a denial-of-service amplifier pointed at your own authorization
  server. An allow mints nothing.
- **A minting failure is not an escalation.** An expired PAT or an unreachable Protection API
  still yields the plain `AuthzError` with no challenge — never a 503, and never an allow.

`AuthzError.challenge` is deliberately absent from its `description`: the value carries a live
ticket, and `description` is what ends up in a log line.

The requested scope is the AXIAM **action**, so the ticket asks for exactly the authority that was
refused and the engine's deny rules keep applying to whatever RPT comes back.

Both halves run in [`Examples/UmaResourceServer`](Examples/UmaResourceServer/main.swift) and
[`Examples/UmaClient`](Examples/UmaClient/main.swift).

`access_denied` answers HTTP `403` on this grant where RFC 8628's answers `400`, so the mapping
dispatches on the body's `error` field rather than the status. The code arrives on
`AuthError.oauthError`: Swift structs cannot be subclassed, so an `AuthError` carrying the protocol
code is this SDK's rendering of the contract's `OAuthProtocolError`-as-an-`AuthError`-subtype, and
the §2 taxonomy stays at exactly three cases.

## Webhook signature verification (§13)

AXIAM signs every webhook delivery:

```
X-Axiam-Signature: t=<unix_seconds>,v1=<hex>,v2=<hex>
v1 = HMAC-SHA256(secret, "<t>.<raw_body>")
v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n<X-Axiam-Event>\n<raw_body>")
```

`v2` covers the delivery id and the event type; `v1` covers neither. After a secret change the
server signs with the new and the previous secret until the grace window ends, so a version may
occur twice. `AxiamWebhooks.verify(...)` checks the signature in constant time over the decoded
bytes, with a two-sided freshness window (default 300s).

Pass the `X-Axiam-Delivery` and `X-Axiam-Event` headers (the `headers:` form reads them itself).
When your server is AXIAM 1.8.0 or later, switch on `requireV2`: without it, somebody who captured
a delivery can strip the new signature and replay the body for up to five minutes under another
delivery id.

A `v1` or `v2` value that is not hex of its length does not match, but it is present: with both
values given, a delivery whose only `v2` is malformed is refused even beside a good `v1`.

```swift
// In your webhook receiver — `rawBody` is the UNPARSED request body.
do {
    let event = try AxiamWebhooks.verify(
        secret: Sensitive(webhookSecret),   // the webhook's plaintext secret
        headers: requestHeaders,            // X-Axiam-Signature/-Timestamp/-Event/-Delivery
        body: rawBody,                      // Data, exactly as received
        requireV2: true                     // AXIAM 1.9.0 or later
    )
    // Deduplicate on (this webhook, deliveryID); `deliveryID` is nil unless v2 was verified.
    guard let key = event.deliveryID.map({ "orders-webhook:\($0)" }) else {
        try await handle(event)
        return .init(status: .noContent)
    }
    // One atomic step: set if absent, with a lease that is longer than the work takes and
    // shorter than the retry time that remains.
    switch try await seen.claim(key, lease: .minutes(1)) {
    case .done: return .init(status: .noContent)
    case .inProgress: return .init(status: .serviceUnavailable)   // AXIAM sends it again
    case .claimed: break
    }
    do {
        try await handle(event)
    } catch {
        await seen.release(key)                                   // the retry may claim it again
        throw error
    }
    try await seen.markDone(key, keepFor: .hours(24))             // only after the work succeeded
    return .init(status: .noContent)
} catch is AxiamWebhookError {
    return .init(status: .badRequest)       // fail closed; never "assume valid"
}
```

- **The body must be the raw bytes off the wire.** Decoding the JSON and re-serializing it
  changes key order and whitespace, which changes the MAC input and makes every signature fail.
  Read the body as `Data` *before* any JSON decoding (Vapor: `request.body.data`, not
  `request.content.decode(...)`).
- **Deduplication.** The SDK ships no store. The key is the webhook plus `deliveryID`, only from
  a result verified with `v2`; keep it at least as long as the webhook retries and never less than
  24 hours. A key that is done is answered `2xx`. One that is in progress is answered `503`, so
  that AXIAM sends the delivery again: a `2xx` there loses the event if the first copy fails. A new
  one is claimed in one atomic step before the work (set if absent, with a short lease, for example
  Redis `SET key value NX EX 60`), marked done after the work succeeded and released when the work
  failed: a separate read and write lets two concurrent deliveries both run. The lease is **shorter
  than the retry time that remains**, or a crash during the work loses the event: AXIAM retries at
  most `retry_policy.max_retries` times (default 5, may be 0). The
  `seen` store above is your code. Never key on the signature, `t` or the body. With a `v1` result
  there is no safe key. Give each webhook its own secret.
- **After `v1`, `eventType` is `nil` for AXIAM's user events:** their body has no `event` member.
  Do not read the `X-Axiam-Event` header in its place, `v1` does not cover it. Upgrade the server
  first.
- An empty secret, and a tolerance that is negative or not finite, are refused.
- Verification is fail-closed and quiet: `AxiamWebhookError` never carries the expected
  signature or the secret. A header with neither `v1` nor `v2` is a failure, never a pass.
- For tests, inject the clock: `AxiamWebhooks.verify(..., now: Date(timeIntervalSince1970: …))`.

### Wiring into Vapor

A first-party `AxiamVapor` product is a follow-up; wire the guard into a Vapor `AsyncMiddleware`
yourself in the meantime:

```swift
import Vapor
import AxiamSDK

struct AxiamMiddleware: AsyncMiddleware {
    let guardHandler: AxiamGuardHandler

    func respond(to request: Request, chainingTo next: AsyncResponder) async throws -> Response {
        let ctx = AxiamRequestContext(
            headers: Dictionary(request.headers.map { ($0.name, $0.value) }, uniquingKeysWith: { a, _ in a }),
            cookies: Dictionary(request.cookies.all.map { ($0.key, $0.value.string) }, uniquingKeysWith: { a, _ in a }),
            method: request.method.rawValue                 // required for the §3a CSRF check
        )
        do {
            let user = try await guardHandler(ctx)
            request.storage[AxiamUserKey.self] = user       // available downstream via Request.storage
            return try await next.respond(to: request)
        } catch is AuthError {
            throw Abort(.unauthorized)
        } catch is AuthzError {
            throw Abort(.forbidden)
        } catch is NetworkError {
            throw Abort(.serviceUnavailable)                // §11.2: fail closed on transport failure
        }
    }
}

struct AxiamUserKey: StorageKey { typealias Value = AxiamUser }
```

## OPAQUE — RFC 9807 (§23)

`loginOpaque` proves the password to the server without the password — or anything from which it
can be cheaply recovered — ever crossing the wire. The server stores a **registration record**
sealed under a tenant-scoped oblivious PRF instead of a password hash, and what travels is a
blinded group element and a MAC, neither of which is useful without that record *and* the tenant's
OPRF seed.

```swift
let result = try await client.loginOpaque(usernameOrEmail: "alice", password: password)
```

It takes the same arguments as `login` and returns the same `LoginResult`, MFA branch included, so
switching a tenant to OPAQUE needs no change to how the result is handled. A runnable end-to-end
example, including the fallback and the enrolment call, is
[`Examples/OpaqueLogin`](Examples/OpaqueLogin/main.swift).

### What this buys, and what it does not

OPAQUE closes holes TLS 1.3 does not:

- a TLS-terminating reverse proxy, ingress controller, CDN or service mesh sees every plaintext
  password today; under OPAQUE it sees `KE1` and `KE3`;
- an accidental request-body log, a heap dump or a crash reporter can no longer capture a plaintext
  password, because the server never has one;
- **a stolen record database is not offline-crackable on its own.** This is the substantive gain
  over the SRP-6a this replaces. An SRP verifier is `g^x mod N` with a public salt: anyone holding
  the database can grind candidate passwords locally. An OPAQUE record is sealed under the tenant's
  OPRF seed, so an attacker who takes the records and not the seed has nothing to grind against.
  That property is called pre-computation resistance and SRP does not have it.

It does **not** protect against a compromised AXIAM server, and this SDK does not claim it does.

### This SDK does not implement OPAQUE, and that is the design

CONTRACT.md §23.1 forbids it. OPAQUE needs an oblivious PRF, `hash_to_curve`, `expand_message_xmd`,
an envelope construction and a three-message authenticated key exchange; eleven independent
implementations of that is eleven chances to be subtly and silently wrong, in a way no test vector
catches because the wrong answer is still a well-formed group element.

So this package binds **`libaxiam_opaque_ffi`**, the C ABI of the same audited `opaque-ke` core the
AXIAM server runs. There is no cryptography anywhere in `Sources/AxiamSDK/Opaque/`.

The library is a **per-platform release asset** of
[`ilpanich/axiam-opaque`](https://github.com/ilpanich/axiam-opaque) — deliberately *not* a SwiftPM
dependency. It is resolved with `dlopen` at run time rather than declared as a `systemLibrary`
target, so a consumer who never touches OPAQUE is not made to link it and does not fail to build
without it. Where it is looked for:

- **`AXIAM_OPAQUE_LIBRARY`**, when set, is the only candidate. It must be an **absolute** path; a
  relative one is refused (it would resolve against the process working directory).
- **Apple platforms:** otherwise only `libaxiam_opaque_ffi.dylib` in the directory of the image
  that holds this SDK (your executable, or the framework the SDK is built into), opened by
  absolute path. The SDK never hands `dlopen` a bare name there, because dyld's leaf-name search
  may consult the working directory. If that file is absent, OPAQUE is unavailable until
  `AXIAM_OPAQUE_LIBRARY` is set.
- **Linux:** otherwise the bare `libaxiam_opaque_ffi.so` through the dynamic loader's own search.
  That search does not include the working directory, with two caveats: an **empty or relative
  element in `LD_LIBRARY_PATH`** (`a::b`, a leading or trailing `:`, `lib`) is read against it, so
  the SDK **refuses** the bare name then — OPAQUE is unavailable, with an error naming both
  variables, until you fix `LD_LIBRARY_PATH` or set `AXIAM_OPAQUE_LIBRARY`; and a **relative
  `DT_RUNPATH` / `DT_RPATH`** in your executable is outside the SDK's control.

```bash
export AXIAM_OPAQUE_LIBRARY=/usr/local/lib/libaxiam_opaque_ffi.dylib
```

```swift
guard client.opaqueAvailable() else {
    // The library is not installed. Ask BEFORE collecting a password.
}
```

### Swift no longer needs a `pbkdf2_sha256` tenant

The SRP client this replaces was **doubly conditional**, and the second condition was the awkward
one. Swift Crypto ships PBKDF2 and scrypt but no Argon2, and there is no Argon2 that ships on every
platform this SDK supports — so a tenant on AXIAM's *default* `argon2id` was refused outright, and
operators had to reconfigure the tenant to `pbkdf2_sha256` for Swift clients to work at all. That
meant weaker, non-memory-hard stretching chosen for a client-language reason.

That is gone. The key stretching happens inside `libaxiam_opaque_ffi`, so `argon2id` is no longer a
Swift-shaped hole — and `pbkdf2_sha256` is not an OPAQUE key-stretching function at all. `scrypt`
is the alternative, and this SDK can ask for either.

One condition remains, and it is honest rather than hidden: `opaqueAvailable()` reports whether the
library is present. Unlike the `srpAvailable` it replaces — hard-coded `true` while an `argon2id`
tenant still failed at login — a `true` here **is** a promise that every tenant will work.

### The bundled bignum is gone

`SrpBigInt`, a hand-written `[UInt64]`-limb modular exponentiation with its own Montgomery
multiplication, is deleted along with the six §23.7 SRP vectors that stood between a
carry-propagation slip and a login that failed one time in a thousand. Nothing in this SDK
now does field arithmetic. The old §23.8 caveat that it was **not constant-time** goes with it.

### The server names the cost, every time

The `*/start` response names the key-stretching function and its parameters for **that exchange**.
This SDK never caches them across exchanges and never defaults them locally:

| rule | what it means here |
|---|---|
| §23.4 rule 2 | costs come from the server per exchange — a credential enrolled under one cost keeps working after a tenant raises its policy, so a client that guessed would derive a different randomized password and report "invalid password" for a correct one |
| §23.4 rule 3 | an unrecognised `ksf` is **refused**, never substituted — substituting produces a well-formed randomized password no AXIAM server agrees with |
| §23.4 rule 5 | a cost field that does not apply to the named function is **absent, not zero** — which is why `KsfParams`' cost properties are `Int?` |
| §23.4 rule 7 | nothing is sent to `login/finish` once the envelope fails to open, and what happens next is decided by the `mode` the response carries — see below |

Costs are additionally range-checked here, so a refusal names the field:

| field | accepted band |
|---|---|
| `memory_kib` | 8192 – 1048576 (8 MiB – 1 GiB) |
| `iterations` | 1 – 10 |
| `parallelism` | 1 – 16 |
| `log_n` | 14 – 20 |
| `r`, `p` | 1 – 16 |

A server is trusted to name its own policy, not to name a cost that would wedge every device an
account owns. The library range-checks too; doing it here as well means the error says which field.

### One round trip, and no server-proof step

SRP had to guess a group before the server named one, and restart the exchange if it guessed wrong.
`KE1` does not depend on the key-stretching function, so there is no such dance.

And where the old §23.3 rule 6 had to mandate an `M2` check **in capitals** — because an SDK that
skipped it implemented only half the protocol and no test would notice — RFC 9807's AKE
authenticates the server during the handshake. Opening `KE2` *is* the proof that the server holds
the record. Mutual authentication is no longer something a client can forget.

### Tenant policy, and the errors that are not credential failures

`opaque_mode` is an organization baseline a tenant may tighten:

| mode | `login` | `loginOpaque` |
|---|---|---|
| `disabled` (default) | works | `.network` — `*/start` answers `404` |
| `optional` | works | works, and falls back to `login` for an account that has no record yet (§23.4 rule 7) |
| `required` | `.authz` (`opaque_required`) | works |

Neither is `.auth`:

- `.network` from `loginOpaque` means *this tenant does not offer OPAQUE*, *`libaxiam_opaque_ffi` is
  not installed*, *the server named a key-stretching function this SDK cannot ask for*, or *the
  response was not the shape §23 defines* — a property of the tenant, the build or the deployment,
  never of any user. Fall back to `login`.
- `.authz` from `login` means *this tenant refuses password login*. The credentials were never
  examined. Telling a user their perfectly good password is invalid is the failure this mapping
  exists to prevent.

`.auth` from `loginOpaque` means the envelope did not open: a wrong password, an account that does
not exist, an account with no registration record, or a server that does not hold the record —
indistinguishable by design, and the whole credential check now that both halves of mutual
authentication live in it. **Do not retry it over `login` by hand**: where a retry is right,
`loginOpaque` has already done it, and where it is not, it is refused anyway.

### When `KE2` does not open, `mode` decides (§23.4 rule 7, contract 1.29)

The `login/start` response carries the tenant's `opaque_mode` as a `mode` field, and rule 7
branches on it and on nothing else:

| `mode` in `login/start` | what `loginOpaque` does when `KE2` fails to open |
|---|---|
| `optional` | **retries over `login`** with the same credentials and returns that call's outcome — its success on success, its error on failure |
| `required` | `.auth`, the exchange is over, nothing is retried |
| absent (a server older than the field), or a value this SDK does not recognise | the same as `required` — fail closed |

The `optional` retry is not a convenience. `optional` is the state a tenant lives in for the whole
migration: every account has no OPAQUE record the moment an operator enables it, and acquires one
only when its password is next set. An SDK that reported the failed exchange would lock out every
user of the tenant, and enabling `optional` would be indistinguishable from enabling `required`
with nobody enrolled. One mistyped password of a user who has a record then counts as **two** failed
attempts at the server: the OPAQUE exchange, then the password sign-in.

`mode` is **not** downgrade protection, and this SDK does not treat it as such: a hostile server
that wanted the plaintext could answer `404` and get a caller's fallback whatever it puts here.
What closes that is `required` **server-side**, which refuses `/auth/login` for every principal
before examining any credential. A `.network` failure — a refused key-stretching function, a
malformed response — never triggers the retry either: it is not a credential check.

`required` refuses **every** principal in the tenant, not only the enrolled ones. Splitting the
response on whether an account has a record would turn `/auth/login` into an enumeration oracle
costing one junk password per name. It also means `required` locks out anyone not yet enrolled: a
record needs the plaintext password, and a stored Argon2id hash is not invertible, so nobody can be
enrolled retroactively. Operators turn it on last, after a password-reset campaign.

### Enrolment

The server cannot build a registration record, so any request that **sets** a password has to carry
one. `opaqueEnrollment` produces the `opaque` object for `POST /api/v1/users`,
`/auth/password/change`, `/auth/reset/confirm` and `/admin/bootstrap`. It is `Encodable` in exactly
§23.5's shape:

```swift
let enrolment = try await client.opaqueEnrollment(password: newPassword)
body["opaque"] = enrolment
```

The typed management API takes its own type for the same two values; convert with
`managementModel`:

```swift
let opaque = enrolment.managementModel // for CreateUserRequest(..., opaque: opaque, ...)
```

Three things about it differ from the `srpEnrollment` it replaces, and all three are improvements:

- **It performs I/O** — one `register/start` round trip. OPAQUE's envelope is sealed under the
  server's oblivious PRF, so there is no offline computation that produces a valid record. The SRP
  version was pure and could be called anywhere; this one needs a reachable server.
- **There is no `identity` argument.** SRP derived `x` over `identity ":" password` using the
  identity the challenge endpoint handed back, so passing an email where a username was wanted
  produced a verifier no login could ever satisfy — and **renaming a user invalidated their
  verifier**, which the server had to clear. An OPAQUE record binds to a credential identifier the
  server chooses. A rename is now just a rename.
- **There is no `group` and no `kdf`.** Those come from the `register/start` response, so a caller
  cannot pick a cost the server will not honour.

Never log `registration_record`. It is the credential material.

### Cost

`loginOpaque` runs the tenant's key-stretching function — Argon2id at 19 MiB and t=2 by default,
tens to hundreds of milliseconds of CPU plus that memory — and it runs on the calling task. That
cost is the point: it is what makes a stolen record expensive to attack even by someone holding the
OPRF seed. Do not call it from a UI-blocking context.

### Cryptographic parameters

`OPAQUE-3DH` over **ristretto255**, with **SHA-512**, **HKDF-SHA-512** and **HMAC-SHA-512**. The
ciphersuite is fixed in `libaxiam_opaque_ffi`; it is not negotiated and is deliberately **not** read
from the server, because a server-selected ciphersuite is a downgrade channel.

### Handle lifetime

An exchange owns one Rust-side allocation. It is single-use — `finish` spends it — and `close()` is
idempotent, so the `defer { exchange.close() }` in `loginOpaque` and `opaqueEnrollment` is a no-op
on the success path and the thing that prevents a leak on every failure path: a refused KSF, a
malformed response, a non-200 `/start`. `deinit` is a backstop, not the mechanism.

The key-stretching handle is built **before** the exchange state is spent, and the order is
load-bearing: a server that names a cost outside the accepted band must not leave the state
unreachable.

### Zeroization

§23.4 rule 8 requires clearing what can be cleared and **saying so** where it cannot be. In Swift it
largely cannot: `String` and `Array` are copy-on-write values the runtime may have duplicated before
this SDK saw them, and there is no supported way to overwrite the storage behind one. This SDK does
not pretend otherwise. What it does do is keep the password's residency short — it is passed
straight across the ABI, and the sensitive derivations happen and are cleared on the Rust side. If a
password's residency in Swift memory matters to your threat model, Swift's value semantics are
working against you and no SDK-level change fixes that.

## WebAuthn / passkeys (§24)

Eight wire operations (six session-bearing, plus the setup-token pair added at contract
1.45, covered in the MFA enrolment section below), two ceremonies, and — on Apple
platforms — three named composed helpers that do the whole thing in one call, plus a
fourth this SDK adds for the setup-token pair.

```swift
// Enrolment — requires a session (§24.1), refused client-side without one.
let challenge = try await client.webauthnRegisterStart()
let credential = try await client.webauthnRegisterFinish(
    stateToken: challenge.stateToken,
    credentialName: "Alice's laptop",
    response: platformResponseJSON            // verbatim
)

// Sign-in with no username at all — the authenticator picks the account.
let signIn = try await client.webauthnDiscoverableStart()
let session = try await client.webauthnDiscoverableFinish(
    stateToken: signIn.stateToken,
    response: assertionJSON
)
```

**The server chooses every option and verifies every response; this SDK passes both through
byte-for-byte** (§24.0). `WebauthnChallenge.challengeData` holds the raw JSON rather than a
decoded model, and the `*Finish` body is assembled as bytes with the caller's response
string spliced in unmodified — decoding and re-encoding it would reorder keys and round
every number through a `Double`, handing the server a byte sequence the authenticator never
signed.

### One helper set, both Apple platforms (§24.6b)

`ASAuthorizationPlatformPublicKeyCredentialProvider` and its security-key sibling exist on
iOS and macOS alike, and the presentation anchor is the only genuinely per-platform part —
which is why the caller supplies it:

```swift
final class Anchor: WebauthnPresentationAnchorProviding {
    @MainActor func webauthnPresentationAnchor() -> ASPresentationAnchor { window }
}

let credential = try await client.webauthnRegister(
    credentialName: "iPhone",
    anchor: anchor,
    attachment: .platform          // §24.6b rule 4: the ONE permitted addition
)

let session = try await client.webauthnDiscoverableLogin(
    anchor: anchor,
    conditional: client.webauthnConditionalMediationSupported
)
```

`attachment` is a hint about which authenticator the user is reaching for, and the **only**
thing this SDK ever adds to the server's options — without it a user who asked for a
security key is prompted for Face ID instead. The SDK never infers it and never defaults it.

Conditional mediation (passkey autofill) may never settle — the user simply may not pick a
passkey — so cancel the enclosing `Task` to abandon it. That surfaces as
`WebauthnFailure.cancelled`, **not** as an authentication failure (§24.6b rule 3).

**The composed helpers are additive** (§24.6b rule 1): every wire operation stays public,
because a caller running a virtual authenticator in a test, or holding a response produced
on another device, needs the pieces.

### Linux, and the §24.6a bridge

`AuthenticationServices` does not exist there, so the helpers are compiled out and
`webauthnCeremonySupported` answers `false` — a **query, not an exception** (§24.6b rule 6),
so a caller hides a button rather than offering one that throws. `challenge.requestJson` is
the string to send to whatever *does* have an authenticator, and its response JSON comes
straight back into the matching `*Finish`. Nothing is destructured, nothing is re-encoded.

Passing something that is not JSON, or is not a JSON object, raises `AxiamError.auth`
client-side with no wire call: the SDK will not POST a body it already knows the server
cannot verify.

### The two authentication ceremonies are different flows (§24.2)

`webauthnAuthenticateStart`/`Finish` is a **second factor** — it continues a `login` that
answered `.mfaRequired` with `"webauthn"` among its methods, and the challenge token names
the user so the server can send an `allowCredentials` list. `webauthnDiscoverableStart`/
`Finish` is a **primary factor**: nothing precedes it, `allowCredentials` is empty, and the
assertion itself identifies the user. They are not one operation with an optional token —
merging them reproduces a bug the server already fixed, which is why the token is required
on one and rejected on the other.

One difference a reactor author will ask about: `discoverable/finish` fires the
`login.post_auth` hook event (§22.5) and `authenticate/finish` does not. The latter
continues a login already gated at its password step; the former has no such step.

### Two error rows that are not the §2 defaults (§24.4)

- A **403 from `register/finish`** is the tenant's *attestation policy* rejecting this
  particular authenticator. The server's message is the only place that says which one would
  be accepted, so it is lifted into the `AuthzError`'s message rather than discarded.
- A **503 from `register/start`** means the policy needs FIDO metadata the server cannot
  reach. That is a configuration state, not a transient one, and it is **not retried** — the
  second documented exception to §16 after §20's.

Worked end to end in [`Examples/WebauthnPasskeys`](Examples/WebauthnPasskeys)
(`swift run WebauthnPasskeysExample`).

## Account lifecycle and MFA enrolment (§25)

Ten operations covering the things a user does to their own account — none of which is
administration.

```swift
switch try await client.login(email: email, password: password) {
case let .mfaSetupRequired(setupToken):
    // The third outcome. The tenant requires MFA, this account has none, and the
    // server handed back a token to finish with. There is no session yet.
    let enrollment = try await client.mfaSetupEnroll(setupToken: setupToken)
    renderQR(enrollment.totpURI.expose())
    let user = try await client.mfaSetupConfirm(setupToken: setupToken, totpCode: code)
case .mfaRequired:
    try await client.verifyMfa(code)
case let .authenticated(user):
    break
}
```

> **Breaking, deliberately.** `LoginResult.mfaSetupRequired` gained an associated value in
> contract 1.28. A caller that matched it exhaustively needs one line changed; the
> alternative was an SDK that tells you enrolment is required and withholds the only thing
> that can complete it (§25.2 rule 1).

`mfaSetupConfirm` adopts credentials exactly as `login` does, because it *is* the completion
of a login (§25.2 rule 2). `mfaEnroll`/`mfaConfirm` are the voluntary pair, from inside an
existing session, and they do **not** clear the §17 decision memo — the subject has not
changed, and discarding a warm memo on an unrelated profile action costs a round trip on
every check that follows.

Enrolment is two calls and the first is not enough. §25.2 rule 4 forbids a composed one-call
helper here, because the human step in the middle — scanning the URI, reading a code — is
not something a helper can wait for, and one that returned after `enroll` would report MFA
as enabled when it is not.

Both halves of an `MfaEnrollment` are `Sensitive`, and the second one matters: the
`otpauth://` URI *contains* the secret (§25.3). Wrapping the bare secret and then logging
the URI leaks the same bytes.

### A passkey instead of TOTP at forced enrolment (§24.1, §25.2, contract 1.45)

The `mfaSetupRequired` branch above is not TOTP-only. `webauthnSetupRegisterStart` /
`webauthnSetupRegisterFinish` are the WebAuthn twin of `mfaSetupEnroll` / `mfaSetupConfirm` —
same setup token, same **no session at all**, same completion of the interrupted login:

```swift
case let .mfaSetupRequired(setupToken):
    let challenge = try await client.webauthnSetupRegisterStart(setupToken: setupToken)
    // ... run the ceremony, or hand challenge.requestJson to a platform API ...
    let user = try await client.webauthnSetupRegisterFinish(
        setupToken: setupToken,
        stateToken: challenge.stateToken,
        credentialName: "Alice's laptop",
        response: platformResponseJSON
    )
```

`webauthnSetupRegisterFinish` adopts credentials exactly as `mfaSetupConfirm` does (§25.2
rule 2) — both are completions of the same interrupted login, and a caller ends up
authenticated the same way whichever factor the user chose. Neither call requires a session,
and neither attaches one of its own: the setup token is the only credential these two take,
even when this client happens to be signed in to something else already.

On iOS 16+ / macOS 13+, `webauthnSetupRegister(setupToken:credentialName:anchor:attachment:)`
composes the pair with a ceremony in one call, the same way `webauthnRegister` does for the
session-bearing pair — additive, and not one of §24.1's three named composed helpers.

### Password reset, and the two things it will not tell you

```swift
try await client.requestPasswordReset(PasswordResetRequest(email: "alice@example.com"))
// returns Void, whether or not that address has an account

let context = try await client.passwordResetContext(token: token)
if context.hasOpaquePolicy {
    // This tenant runs §23. Build a registration record from these parameters;
    // a plaintext password would be refused, and refused late (§25.4 rule 1).
}
try await client.confirmPasswordReset(
    PasswordResetConfirmation(token: token, newPassword: newPassword, tenantID: tenantID)
)
```

`requestPasswordReset` returns nothing and throws nothing on an unknown address, and this
SDK exposes no way to tell the two cases apart. That is not an omission to improve on: a
client that surfaced a "no such user" state — even one inferred from timing — would turn the
endpoint into the account-enumeration oracle its uniform response exists to prevent.
Likewise a `404` from `passwordResetContext` means unknown, expired **or** already-consumed,
and the SDK does not distinguish them either (§25.4 rule 3).

`verifyEmail` and `resendVerification` are unauthenticated — a user whose address is
unverified may have no session at all — and carry the tenant as a **body** field, since
§12.1 rule 2's `?tenant_id=` convention is scoped to the `/oauth2` endpoints.

### Two resends, and why neither replaces the other (§25.7)

```swift
// No session — a sign-up screen. Answers the same whatever happened; that is the point.
try await client.resendVerification(email: "alice@example.com", tenantID: tenantID)

// Signed in — a profile page. Says what happened, and names no address.
do {
    try await client.resendOwnVerification()
} catch AxiamError.authz {
    // 409: already verified, or an account state that must not be sent a live token.
} catch AxiamError.network {
    // 429: the daily resend limit.
}
```

They look like one operation and are not. `resendVerification` takes an address from an
**anonymous** caller, so it must answer identically whether the address exists, is already
verified, or is rate-limited — anything else is an oracle for which addresses have accounts.
`resendOwnVerification` is asked by a caller already signed in to the account it is asking
about, so none of those outcomes discloses anything it did not bring with it, and this one
tells the truth.

**Neither is routed to the other**, in either direction, and this SDK does not fall back
from the authenticated one to the public one on a `409` or a `429`: that fallback turns both
failures back into a silent success and restores the exact bug §25.7 describes, with an
extra round trip. `resendOwnVerification` also takes no address parameter and sends no
address field — a parameter here would let an authenticated session mail an arbitrary one.
With no session it refuses client-side, with no wire call.

Returning means the mail was **enqueued**, not delivered. Delivery is asynchronous and can
still fail at the provider.

Worked end to end in [`Examples/AccountLifecycle`](Examples/AccountLifecycle).

## Linking a sign-in provider to an existing account (§38, contract 1.74)

Five operations on the client, beside the §25 ones, for a person who is **already signed in**
and wants to add "Sign in with Google/Apple/GitHub" to their account. An administrator's
invitation to do so is the generated `client.users.inviteProviderLink(userID:body:)`.

```swift
_ = try await client.login(email: email, password: password)       // a console sign-in
let mine = try await client.listMyProviderLinks()                    // links + linkable providers

// Browser providers (linkableInBrowser): this SDK does not open the URL.
let start = try await client.startProviderLink(
    federationConfigID: google.id, redirectURI: "https://console.example/federation/callback",
    currentPassword: Sensitive(password))
// … run start.authorizeURL in ASWebAuthenticationSession, read state + code at the callback …
let result = try await client.completeProviderLink(state: state, code: Sensitive(code))
show(result.link.externalAccount)          // alreadyLinked == true is a success too

// Sign in with Apple (linkableInBrowser == false, linkableWithNativeToken == true):
let nonce = client.nativeNonce()           // nonce.hashed → ASAuthorizationAppleIDRequest.nonce
let linked = try await client.linkProviderIdToken(
    provider: apple.id, idToken: Sensitive(appleIDToken), nonce: nonce.raw,
    currentPassword: Sensitive(password))

try await client.unlinkProvider(linkID: linked.link.id, currentPassword: Sensitive(password))
```

- **A console sign-in, and nothing else** (§38.1 rule 9). The calls ride this client's session
  from `login` (or another first-party sign-in). A token minted for an OAuth2 client — including
  the token set `loginWithProviderIdToken` (§37) returns, which this client does not adopt — is
  refused `403`, and the SDK never retries with another credential. An app that signs its users
  in only with §37 cannot link through these calls; send the person to the AXIAM console.
- **Same client from start to completion** (rule 10). `startProviderLink` sets the
  `__Host-axiam_fed_bind` cookie in this client's jar and `completeProviderLink` presents it;
  completing on another client is refused `401`.
- **The SDK does not run the browser leg** (rule 11): no URL opened, no redirect followed, no
  PKCE or nonce made; `redirectURI` is sent verbatim and must be on the deployment's SPA origin
  list.
- **One request each, never retried** (rule 12) — no §16 retry, no §9 refresh-and-re-send. A
  `409` (identity linked elsewhere, or the last way into the account) is surfaced, never turned
  into an unlink and re-link.
- **Step-up.** Start, native link and unlink take the current password; an account with no
  password of its own is refused `403` and uses the operations below.
- `currentPassword`, `invitationToken`, `code`, `idToken` and `nonce` are `Sensitive`; `state`,
  `authorizeURL` and `externalAccount` are not secret.

Errors (§38.2): `400` → validation `NetworkError` (one generic answer for a refused native ID
token); `401` → `AuthError`; `403` → `AuthzError`; `404` → `AuthzError` with
`managementFailure == .notFound`; `409` → `AuthzError` with `.conflict`; `429` → `NetworkError`
with `statusCode == 429`.

### An account without a password (contract 1.75, §38.1 rules 14 to 16)

`stepUp` of `listMyProviderLinks()` says how the account confirms a change: `.password`, `.provider`
or `.unavailable`. With `.provider`, sign in again at a linked provider whose `canStepUp` is `true`
and use the token once, within five minutes:

```swift
let step = try await client.startProviderLinkStepUp(linkID: link.id, redirectURI: callbackURL)
// … run step.authorizeURL; at the callback compare `state` with step.state first …
let confirmed = try await client.completeProviderLinkStepUp(state: step.state, code: Sensitive(code))
let start = try await client.startProviderLinkWithProof(
    federationConfigID: github.id, redirectURI: callbackURL,
    proof: .stepUpToken(confirmed.stepUpToken))
```

`LinkProof.password(_:)` is the other proof; `unlinkProviderWithProof` and
`linkProviderIdTokenWithProof` take one too. The SDK never chooses a proof or starts a step-up.
A `403` is an `AuthzError` with `errorCode` (`step_up_required`, `step_up_unavailable`),
`reasonCode` and `serverMessage`. Show the server's message; do not add advice of your own. What
helps after `step_up_unavailable`, by `reasonCode` (an open set):

| `reasonCode` | What helps |
|---|---|
| `sign_in_too_old` | sign out at the provider, then try again |
| `sign_in_time_missing`, `provider_cannot_prove_sign_in` | another linked provider, or a password (`firstPassword` of `listMyProviderLinks()` says how to get one) |
| `managed_by_provider` | only an administrator can change the links |

At the callback the provider can return `error` instead of `code`: `another_identity`,
`sign_in_time_missing`, `sign_in_too_old`, `provider_error` or a code of its own (an open set).

**An account managed by its provider** (rule 19). `managed` of `listMyProviderLinks()` is `true`
(`false` from a server that does not send it). Its links are changed by an administrator only; every
change by the person is `403` `managed_by_provider`, whatever `stepUp` and `canStepUp` say. The SDK
refuses nothing by itself, and an application should not either: an administrator's invitation
(`invitationToken`) still works. Do not offer "forgot password" as a way out.

**Native link, new code** (rule 16). Call `startNativeProviderLink(provider:)` first, give
`nonceSHA256` to the provider's SDK and ask it for a new sign-in, then
`linkProviderIdTokenWithProof(provider:idToken:nonce:proof:state:)` with the `nonce` and `state` of
the start.

### An address that already has an account (contract 1.75, §38.1 rules 17 and 18)

A first provider sign-in whose address belongs to an account is refused with `409`, which may carry
an offer to link the two. The person signs in to the account once, in the ordinary way, and accepts:

```swift
do {
    _ = try await client.ssoComplete(code: code, state: state)
} catch let AxiamError.authz(refused) {
    guard let token = refused.linkOffer else { throw AxiamError.authz(refused) }
    let offer = try await client.getProviderLinkOffer(token)
    // Show BOTH names before asking for a password. The offer does not say whether the account has one.
    showProviderAccount(offer.providerName, offer.externalName, offer.externalAccount)
    if case .mfaRequired = try await client.login(email: offer.email, password: password) {
        try await client.verifyMfa(totpCode)
    }
    _ = try await client.acceptProviderLinkOffer(token)   // or declineProviderLinkOffer(token)
}
```

Use one `AxiamClient` for all of it. An offer lives fifteen minutes. `logout()` empties the cookie
jar and with it the cookie the offer needs, so after `409` `signed_in_to_another_account` sign in as
the other person without logging out; the offer can still be used. `401` with `reasonCode`
`link_offer_invalid` means that it cannot; `401` without one is a wrong proof. A session from before
the offer, or from a provider, needs a `proof`: on `403` `step_up_required` with `reasonCode`
`current_password` send the password, without it a step-up token. SAML and Apple return to your
callback page instead, with `error=account_exists`, `state` and `axiam_link_offer`: compare `state`
before you use the offer. An offer, a step-up token and a nonce are `Sensitive` and are in no log or
error.

## Pushed Authorization Requests (§26, RFC 9126)

PAR moves the authorization request off the browser. Instead of putting `scope`,
`redirect_uri`, `state` and the PKCE challenge into a URL the user agent carries, the client
POSTs them straight to AXIAM over an authenticated back channel and puts an opaque
`request_uri` in the redirect.

```swift
let document = try await client.oidcDiscover()
guard document.pushedAuthorizationRequestEndpoint != nil else {
    // §26 is optional; fall back to the plain oidcBegin redirect.
    return
}

let begun = try client.oidcBegin(
    redirectURI: redirectURI, scope: "openid profile", configuration: document)
let pushed = try await client.oidcPar(
    request: begun, redirectURI: redirectURI, scope: "openid profile", configuration: document)

redirect(to: pushed.url)      // ?client_id=…&request_uri=…&tenant_id=…
```

Four things worth knowing:

- **The server answers `201`,** not `200` — RFC 9126 §2.2 specifies *Created*. A success
  predicate written `== 200` treats every successful push as a failure.
- **The redirect URL carries the two authorization parameters and nothing else.** The server
  refuses a request that mixes a `request_uri` with inline authorization parameters rather
  than merging them; merging is where parameter confusion lives (§26.2 rule 2). Any query the
  discovered `authorizationEndpoint` already carried is dropped — with one exception,
  `tenant_id`, which is routing rather than an authorization parameter. Since contract 1.42
  the discovery document publishes `authorization_endpoint` already scoped as
  `…/oauth2/authorize?tenant_id=<uuid>`, and a redirect that dropped it would send a browser
  with no session to an endpoint with no tenant, which answers `401` rather than a login page.
  The resolved tenant — the one the push itself authenticated against — is the one that ends
  up on the URL.
- **`dpopJkt:` is accepted and never invented.** RFC 9449 §10.1 binds the authorization code
  to a DPoP key from the moment it is issued. CONTRACT.md §21.9 records this SDK as *verifying*
  DPoP proofs but not generating them (see [DPoP](#dpop-217-rfc-9449) below), so it holds no client key and
  has no thumbprint of its own: pass one computed over your own key (RFC 7638) and it is sent,
  omit it and nothing is. `request_uri` is deliberately **not** offered as a push parameter —
  RFC 9126 §2.1 makes it the one authorization parameter a client MUST NOT push, and the
  server models it only so it can refuse it.
- **`oidcBegin` still owns `state`, `nonce` and the PKCE pair.** There is no second generator
  (§26.2 rule 1), and `PushedAuthorizationRequest` carries all three straight through to the
  exchange.

The push is **not retried** on a 5xx or a transport failure: it is a POST that creates server
state, so it falls outside §16.2's read-only eligibility exactly as `oidcExchange` does. The
safe recovery is a fresh push, which costs one round trip and cannot double-consume
anything. The `requestURI` is `Sensitive` because between the push and the redirect it is a
bearer handle to a fully-formed authorization request (§26.5).

A **FAPI 2.0 client has no alternative**: `profile: "fapi2"` refuses a registration that does
not set `require_par`, so such a client cannot authorize any other way (§21.1).

Worked end to end in [`Examples/ParLogin`](Examples/ParLogin).

## Reactors (§22) — the protocol core over your own transport

A **reactor** is an external service AXIAM consults synchronously at five points
in its own flows: it may veto a login, enrich a token, or adjust a user before
creation. This SDK ships §22.1–§22.8 and §22.14 in full — the §8 v2 verification
set on the event, the canonical serialization and MAC in both directions, the
§22.5 registry and its allow-lists, §22.8's strictest-wins default, the runtime,
and the declarative builder.

**What it does not ship is a connection.** §22.11 defers the transport, and only
the transport:

> the convenience that genuinely needed a vendored dependency was the
> **connection**, and the runtime around it needed none.

Until contract 1.28 this SDK shipped nothing from §22 at all while the section
still bound an integrator to §22.1–§22.8. The half deferred for want of a
*dependency* was the transport; the half every integrator was left to hand-roll
from prose was the **protocol** — v2 HMAC over a canonical serialization with a
`null` signature placeholder, freshness in both directions, nonce and correlation
binding, the per-event allow-lists. That is the half with the sharp edges, none
of them AMQP-shaped, and asking every integrator to reimplement it is how a
signing bug ships.

```swift
// §8b rules 1–5, BEFORE anything opens a socket. A public, tested function
// rather than a doc comment — §22.11 rule 3.
let endpoint = try amqpsEndpoint(brokerURL, caPEM: caPEM)

// §22.14: one handler per event. An unregistered name is refused AT BIND TIME,
// and the strongly-typed `on(_:_:)` cannot even spell one.
var router = ReactorRouter()
try router.on(.loginPostAuth) { event in
    let payload = try event.decodePayload(LoginPayload.self)
    return suspicious(payload) ? .allowWithStepUp : .allow
}

let config = ReactorConfig(tenantID: tenantID, reactorID: reactorID, signingKey: subkey)
try await reactorServe(config: config, transport: yourTransport, handler: router.handler())
```

**The transport protocol has exactly two capabilities** (§22.11 rule 1): take the
next delivery, and publish a reply to a named destination. It is not wider than
that on purpose — a protocol that also exposed declare, bind or queue-name
derivation would hand you the tools §22.1 forbids using. A reactor that can bind
is a reactor that can bind itself to `*.token.pre_issue` and read another
tenant's issuance events.

**An empty signing key is refused** before anything is consumed, and `verifyEvent` and
`buildReply` throw for one.

**It fails closed on its own errors** (§22.10 rule 2). A handler that throws, a
body it cannot verify, or a window that has closed all produce **no reply**, and
the registration's `failure_policy` decides. A runtime that answered `.allow` for
a handler that threw would have overridden the operator's `fail_closed` setting
from inside the library — which is exactly the defect §22.14 exists to keep out of
*your* code too, where a `default:` arm returning `.allow` does the same thing
from a file nobody reads. An unbound event abstains; returning `nil` is how any
handler says so.

**It does not filter a patch** (§22.4 rule 1). One forbidden key rejects the
whole patch server-side, including the fields that would have been fine — and
dropping the offender to rescue the rest would leave the author believing a field
was set when it was dropped. `ReactorEventName.allowsPatchField(_:)` will *tell*
you what the registry admits; nothing in this SDK calls it to prune anything.

**The three hot-path decision operations are not hookable** (§22.7), and they
appear in no case of `ReactorEventName`. A reactor round trip is milliseconds;
the check path's budget is microseconds. An application needing external input on
an authorization decision writes a **deny grant**, which the engine evaluates in
the hot path at hot-path cost.

**A builder rather than an attribute**, and §22.14 records why: a Swift reactor
handler is an `async` closure, and collecting `async` members by reflection costs
a runtime dependency an SDK should not add to hand out an attribute. The builder
type-checks the closure against `(ReactorEvent) async throws -> ReactorAnswer` at
compile time, which is stricter than what the reflection would have bought.
Kotlin made the same trade for the same reason.

Correctness is not asserted against this implementation's own opinion: the suite
runs the committed **§22.13 reference vectors** in both directions, generated by
the server's own sign path and vendored at
`Tests/AxiamSDKTests/Support/reactor_v2_reference_vectors.json`. Worked example,
including a transport skeleton: [`Examples/Reactor`](Examples/Reactor/main.swift).

## Management API (§27)

### What contract 1.77 changes

- **`https` only** and an added, not replacing, custom CA: see [TLS & mutual TLS](#tls--mutual-tls).
- **Ids in paths are UUIDs** (`8-4-4-4-12`); anything else is refused before a request. The three
  text parameters (`withdrawScopeConsent(clientID:)`, `deleteMFAMethod(methodID:)`, the export
  download token) are sent as given.
- **Second factor.** A change of the account's own factors or provider links on an account with a
  second factor needs `factorProof:` (`SecondFactorProof.totp` or `.webauthn`, from
  `webauthnStepUpStart()`); without it the error is an `AuthzError` with `secondFactorRequired`,
  and the session is as it was. An account without a password sends `stepUpToken:` instead of
  `currentPassword:`.
- **`introspect`** reports `cnf` and `permissions`. A token with a `cnf` is not a bearer token.
- **Tokens and proofs.** ES384 is verified beside EdDSA; DPoP proofs are EdDSA, ES256, ES384 or
  PS256, with a `jti` of at most 256 bytes.
- **Mailed links** (§25.4 rule 4). A reset or verification link is
  `…?tenant_id=<uuid>#token=<token>`; older servers sent `?token=`. The SDK has no helper that
  parses one: a page of your own reads the fragment first, then the query, and removes both
  from the address bar.
- **Reactors** are bounded to 1 MiB and 128 levels, verified over the received bytes, and every
  delivery is settled (`ReactorTransport.settle`).
- **Revocation feed.** Polled in the background; set `AxiamConfig(warningHook:)` to hear when it
  cannot be fetched.
- Not in this SDK: `validate_token` and its possession helper (gRPC), and a guard that reads a
  resource id from the request.

### What contract 1.76 changes

**The two exports return their content** (§27.8), as `Data`, byte for byte. Before, it was dropped.

```swift
// Personal data. The link works once: store the bytes, and request a new export if the answer was lost.
let personal = try await client.privacy.downloadExport(token: token)
try personal.write(to: URL(fileURLWithPath: "export.json"))

// A large export can need a longer requestTimeout: it covers the transfer.
// A body above 1 GiB is refused with a NetworkError.
// The audit trail as NDJSON, held in memory; tenants.delete asks for an export made in the last 6 hours.
let trail = try await client.tenants.exportAudit(tenantID: tenantID)
try trail.write(to: URL(fileURLWithPath: "audit.ndjson"))
```

**`privacy.cancelDelete`, `platform.health` and `platform.ready` need no session** (§27.4 rule 1): the
owner of an account marked for deletion, who cannot sign in, cancels with a new client and the token of
the mail.

- **`client.emailTemplates`** (AXIAM 1.9.0): list, read, replace and delete the mail templates of
  an organization or a tenant. `kind` is a string such as `"password_reset"`, sent as one path
  segment. `setOrg`/`setTenant` replace all three texts.
- **`client.privacy.getOIDCConsentClient`** (AXIAM 1.9.0): what a consent screen shows about a
  client. It needs the token of a console sign-in.
- **Optional members:** `ServiceAccountResponse.tokensValidAfter`, `AccountLockReport.addressHistory`
  (empty when absent; printing a report shows no address), `linkDeletionGraceDays` on the directory
  models (a `set` without it goes back to the server's default; `SetDirectoryConfig(copying:)`
  carries it) and `algorithm` on the passkey models.
- **`serviceAccounts.rotateSecret`** ends every token of the account. A client that signed in as
  that account with `authenticateDevice()` and makes the rotation itself drops its token; call
  `authenticateDevice()` again.
- **Path values:** `""`, `"."` and `".."` are refused before the request, and a reserved character
  is escaped once.
- **`organizations.list`** can return more than one organization: match on id or slug, never take
  the first.
- **Guards:** answer a refused request with a fixed body. An error's message is for your log.

218 operations across 30 namespaces, reached through namespace handles that sit directly on
the client — the form §27.3's Swift row specifies (property, camelCase, `async`):

```swift
let page = try await client.roles.list()
print("\(page.count) on this page, \(page.total) in the tenant")

let role = try await client.roles.create(body: CreateRoleRequest(
    description: "Read and write documents", isGlobal: false, name: "editor"))

let secret = try await client.serviceAccounts.rotateSecret(saID: account.id)
```

The same handles are also reachable behind one accessor (§27.2 rule 4), which reads better
where a call site is already dense with §1 operations:

```swift
let same = try await client.management.roles.list()
```

The two forms are **equivalent** — rule 4 requires it, the direct accessors and the aggregate
build the same handle from the same initializer, and the suite asserts it by comparing the
method and path each actually puts on the wire.

Everything below the handles is **generated** by
[`Scripts/gen_management.py`](Scripts/gen_management.py) from the vendored
`management-registry.json` and `openapi.json`, and the output is committed, so `swift build`
needs no code-generation step and no Python. CI re-runs the generator with `--check` and fails
on any drift — which is what makes committed generated code trustworthy rather than merely
convenient.

**It sits on the SDK's existing request path** (§27.8), not beside it. Every operation
inherits §3 CSRF, the §4 cookie jar, §5's tenant header, §6's TLS floor, §9's single-flight
refresh, §16's retry policy and §19's telemetry by construction. The suite drives the stub at
the bottom of a *real* client, so an operation that opened its own request path would reach
nothing and fail the tests rather than passing them.

### The four rules worth knowing before you write against it

**Paging does not lie (§27.4 rule 4).** `Page.total` is the server's count across every page;
`Page.count` is how many are in your hand. They are separate properties and neither is derived
from the other, because deriving one from the other is how a management tool silently reports
the first fifty of four hundred rows. Auto-paging stops on an **empty** page, never a short one
— a server may return fewer rows than asked for and still have more:

```swift
// The auto-paging form: every paginated `list…(page:)` has an `…All(page:)` twin, an
// AsyncSequence of items that walks page after page until one comes back empty.
for try await role in client.roles.listAll() {
    process(role)
}
let everyProvider = try await client.saml.listServiceProvidersAll().collect()

// The same walk by hand, one page at a time.
var request = PageRequest()
while true {
    let batch = try await client.roles.list(page: request)
    if batch.isEmpty { break }        // NOT `batch.count < request.limit`
    process(batch.items)
    if batch.total > 0, request.offset + batch.count >= batch.total { break }
    request = batch.nextRequest
}
```

The server returns at most 200 rows a page, whatever `limit` asks for. `nextRequest` advances by
the rows received; `PageRequest.next()` advances by `limit` and is right only up to 200.
Stop on an empty page or once `total` has arrived: the organization list ignores `offset`, so it
never answers an empty one.

A bare JSON array response is not a page and is never modelled as one; those operations return
an `Array`.

**Searching a list (§27.4 rule 4).** All twenty paginated operations take an optional
free-text term, matched case-insensitively by the **server** against the identifying fields
of whatever is being listed — a name or username, plus the record id, so a UUID pasted out of
a log line finds its row. `Page.total` then counts *matches*, not rows.

```swift
let page = try await client.users.list(page: PageRequest(search: "ada"))
for try await user in client.users.listAll(page: PageRequest(search: "ada")) {
    process(user)                          // the term is on every request of the walk
}

var request = PageRequest(search: "ada")   // the term rides on the page request…
while true {
    let batch = try await client.users.list(page: request)
    if batch.isEmpty { break }
    process(batch.items)
    if batch.total > 0, request.offset + batch.count >= batch.total { break }
    request = batch.nextRequest            // …so the whole walk stays filtered
}
```

It lives on `PageRequest` rather than as an extra argument on twenty generated `list`
methods, and that is what makes the walk above work: a per-method argument has nowhere to
live between one request and the next, so a walk built on one would return the matches
followed by the unfiltered tail.

`nil` sends no `search` parameter, and an empty or whitespace-only term is the **same
request** — a search box that fires on every keystroke sends one the moment it is cleared,
and "rows containing the empty string" is a different question from "all rows". The term is
trimmed but never truncated: the server caps its length, and a client-side truncation the
server would not have made is a silently different query the caller cannot see.

**Enums are open (§27.11 rule 1).** A value this SDK's copy of the spec does not list decodes
to that enum's `.unknown` case rather than throwing. Throwing would fail the *whole*
response, so one field of one record would take down the page it was on — including the
records the caller did ask for. `.unknown` is never confused with a known case, and its raw
value is the empty string, which no server value is, so `.unknown` is **never sent**: the
generated `encode(to:)` of every one of these enums refuses it locally, before any request, as
a `ValidationError`-category failure (`NetworkError` with `isValidation`) — a read-modify-write
of an `SsfStream` or a `ScimTargetResponse` that carries a value this SDK does not know raises
instead of writing `""` (contract 1.60, §34.2 P12.2). The `init(rawValue:)` initializer stays
strict, so code that parses a raw string keeps its check — only *decoding* is lenient. A
`switch` over one of these enums needs an `.unknown` arm:

```swift
switch tenant.kind {
case .some(.organization): …
case .some(.standard), .none: …
case .some(.unknown): …    // a kind this SDK predates
}
```

One exception, by §32.2's own rule: **SSF event types are strings**, not an enum.
`SsfEventType` is an open string type with the six URIs as named constants
(`SsfEventType.sessionRevoked`, …): an unseen URI decodes **as itself** (`rawValue` kept,
`isKnown == false`), so nothing the server sent is lost, and it is **sent as the string held**:
read from the server, it goes back unchanged on `ssf.updateStream`, and the server judges one
you typed. This SDK keeps no client-side list of URIs to refuse, because such a list goes
stale (contract 1.60 B4, §34.2 P12.2 (b)).

`Certificate.boundServiceAccountID` is a **projection**, not a property: the server resolves
it for a whole page in one query, so `certificates.list()` populates it and
`certificates.get(id:)` leaves it `nil`. `nil` there means "this read does not carry it", not
"there is nothing bound" — the SDK does not issue a second request to fill it in, because a
`get` that silently costs two round trips is the behaviour §27.4 rule 3 forbids for slug
resolution, for the same reason (§27.11 rule 4).

**Re-scoping returns a new handle (§27.4 rule 3).** `inOrg(_:)` and `forTenant(_:)` hand back a
fresh handle rather than repointing the one you called them on. On a read surface that mistake
reads the wrong tenant; on this one it *writes* to it.

**Sparse means absent, not null (§27.4 rule 5).** An update model's optional properties are
omitted from the body when unset, so a field you did not touch keeps whatever the server holds.
Replacement models require every field — `CreateRoleRequest` has no defaults at all — so the two
cannot be confused by accident.

**The error map is not where you would guess (§27.4 rule 7).** Swift's §2 taxonomy is an enum
over three *structs*, and a struct cannot be subclassed, so the sub-types rule 7 names are
carried as a discriminator on the existing struct — the same accommodation this SDK already
makes for `OAuthProtocolError` on `AuthError`:

| Status | Case | Discriminator | Why there |
|--------|------|---------------|-----------|
| 404 | `.authz` | `managementFailure == .notFound` | AXIAM answers 404 for an object in another tenant *precisely so* a probing caller cannot tell "does not exist" from "exists, not yours". Classifying it as an authorization outcome keeps the SDK from re-drawing a line the server deliberately refused to draw. |
| 409 | `.authz` | `managementFailure == .conflict` | §2 already mapped 409 there; rule 7 keeps that mapping rather than moving it. |
| 400, 422 | `.network` | `isValidation == true` | Inherited from §2's own 400 row. §16 retries network failures, so this one is explicitly excluded from retry — a body the server has already rejected does not get sent three times. |

The property rule 7 is actually asking for survives the rendering: a `catch AxiamError.authz`
written before §27 existed still catches a 404 and a 409.

### One-time secrets (§27.5)

`ServiceAccountCreatedResponse.clientSecret`, `RotateSecretResponse`,
`GeneratedCertificate.privateKeyPEM` and twelve others are `Sensitive<T>`. They render as
`[SENSITIVE]` in every stringification sink and still reach the wire. Getting the bytes out is
deliberate and narrow — `.expose()`, at the one point of use.

`Sensitive` is deliberately **not** `Codable`, so that serializing a value can never emit the
secret it protects. Six §27.5 fields are request-side and have to send one anyway; rather than
weaken the type for everything, the generated `encode(to:)` calls `.expose()` on exactly those
six, at exactly the point the contract puts the secret on the wire. Every such call site comes
from the registry's `sensitive_request_fields`, so the set is a property of the surface rather
than a list somebody maintains.

The server returns these once and stores nothing, so if you do not persist one when it goes
past, nobody can recover it — and the corresponding `get` returns the non-secret projection
with no indication that anything is missing.

### Declarative manifests (§27.6/§27.7)

The imperative surface is fine for one change and a poor way to describe a *tenant*. A manifest
is re-runnable by construction:

```swift
let manifest = Manifest {
    Declare.resource("root", name: "documents", type: "folder") {
        Declare.resource("drafts", name: "drafts", type: "folder")
    }
    Declare.permission("read", name: "documents:read", action: "documents:read")
    Declare.role("editor", description: "Edits documents", dependsOn: "read")
    Declare.group("editors", description: "The editors", dependsOn: "editor")
}

let plan = try await client.manifest.plan(manifest)   // reads only; safe against production
if !plan.isConverged {
    let report = try await client.manifest.apply(manifest)
    report.describe.forEach { print($0) }
}
```

That is §27.7's Swift row — a `@resultBuilder` DSL — with one deliberate divergence from the
shape its example sketches. The factories live under `Declare` rather than being bare
`Role(…)` / `Resource(…)` functions because `Role`, `Permission`, `Resource` and `Group` are all
names of **generated model types** in this module, and a free function sharing a name with a
type is a resolution puzzle at every call site rather than a DSL. The namespace costs seven
characters and the lowering is identical, which is what §27.7 actually requires: whatever the
surface syntax, it lowers to the same `Manifest` value and goes through the same `plan`/`apply`.
The builder supports `if` and `for` like any other result builder.

Four properties, all load-bearing:

- **`plan` writes nothing.** Safe in CI, safe on a schedule, safe against a live tenant.
- **`apply` stops at the first failure and does not roll back.** The `ApplyReport` names what
  landed, what failed and what was never attempted, so a partial apply is a state you resume
  from. An automatic rollback would fire a second wave of writes at the moment the server is
  telling you something is wrong.
- **Ordering is derived, not declared** — by kind, then dependency, then key. The final
  tie-break on key is what makes a plan stable across runs, and therefore readable as a diff.
  Nesting a resource inside another derives the parent link, which is the one thing nesting is
  for here.
- **Omission never deletes an object.** `ChangeAction` has no `delete` case. Role bindings are
  the one exception, described below: `apply` removes assignments of a role the manifest names
  that it does not list. Run `plan` first and read the `remove` lines.

Incoherence is refused *before the first request*: a duplicate key, a `dependsOn` naming
nothing, or a dependency cycle throws `ManifestError` from `validate(_:)`, which `plan` calls
itself. Discovering that halfway through, with no rollback, is strictly worse.

**A resource is identified by its name and its parent** (§27.6 rule 2). `dependsOn` naming
another declared resource is the parent; without it the resource is a root, and a resource of the
same name further down the tree is not matched. `plan` refuses two server resources of one name
under one parent.

**A nested resource's `Create` now carries `parent_id` on the wire** (§13 row 17, fixed in
this port). Before contract 1.51 this SDK derived the parent link in the DSL — `dependsOn`
was always set correctly — but never actually SENT `parent_id` when creating the child, so a
nested manifest was created **flat** on the server despite reading as nested in the manifest
itself. `apply` now resolves each resource's server id as it is created (or reads it from an
existing one) and threads it to any child ordered after it. A resource entity built by hand
(not through `Declare.resource`, whose own default is explicit) **must** state a
`resourceType`: an unstated one is refused client-side rather than silently sent as
`"folder"`, which is what this port did before — a default CONTRACT.md never specified.

### Manifest additions (§27.6.1, contract 1.51)

Three additions, all implemented at this SDK's flat-entity tier (`resources`, `permissions`,
`roles`, `groups`, `service_accounts` — still no `users`, no `scopes`):

```swift
let manifest = Manifest {
    Declare.resource("root", name: "documents", type: "folder", metadata: .object(["team": .string("docs")]))
    Declare.role("admin", description: "Full access", isGlobal: true)
    Declare.role("editor", description: "Edits documents")
    Declare.group("editors", description: "The editors", roles: [
        RoleBindingSpec(role: "editor"),                                   // plain
        RoleBindingSpec(role: "admin", resource: "root", inherit: false),  // scoped, non-inheritable
    ])
    Declare.serviceAccount("fleet", name: "device-fleet", roles: [
        RoleBindingSpec(role: "editor"),
    ])
}
let report = try await client.manifest.apply(manifest)
```

- **`resources[].metadata`** compares by JSON value equality of the whole object — never a
  key-by-key merge, so `apply` can remove a key by stating a smaller object.
- **A role binding is a plain key (`RoleBindingSpec(role:)`) or scoped
  (`RoleBindingSpec(role:resource:inherit:)`)**, keyed on (subject, role, resource), so one role
  can be bound on several resources and tenant-wide at once. `inherit` defaults to `true` and is
  sent **only when `false`**. A changed `inherit` is unassign then assign, and if the assign
  fails the previous binding is assigned again and both outcomes are reported:
  `failedBinding?.restored` says whether that worked, and when it did not,
  `ApplyReport.restoreError` is the restore's own error. **If the process ends between the two
  calls, the subject holds neither until the next `apply`, and losing a role that carries a deny
  widens its access**: run `apply` again, and do not treat an interrupted one as harmless.
  **Cancelling `apply` during the pair** (contract 1.76) does not leave the subject without the
  role: an unassign that was sent is not aborted but waited for, and then
  the previous binding is restored by a task the cancellation does not reach, each request
  bounded by `requestTimeout`. Nothing is restored after a definite refusal of the unassign.
  Closing the client, signing out or signing in as somebody else ends the pair too, and what is
  left of it is refused locally: wait for `apply` before you close or sign out. `plan` and `apply`
  of one client do **not** wait for each other: cancel an `apply` instead of abandoning it (and wait
  for it to return), and never run two at once. After a rebind whose assign and restore both failed,
  run `plan` and look before applying again.
- **The listed scopes of a role are complete.** For a subject and a role the manifest names
  together, every other assignment of that role is removed (`BindingAction.remove`), assignments
  made by hand included. New assignments are made before old ones are removed, so a move never
  leaves a gap. A role or subject the manifest does not name is left alone. AXIAM's
  own `404` on an unassign (`errorCode` is `not_found`) means the assignment is already gone:
  `apply` counts it as removed and goes on. Any other `404`, a gateway's for example, fails the
  step. When the assignment was already gone and the new one of a changed `inherit` fails,
  `bindingFailure` says that the subject holds neither. A direct `roles.unassignFrom*` call still
  fails with `ManagementFailure.notFound`.
- **`tenant_scope`** is never dropped: a new scope for a role already held carries the held one. A first
  assignment has none and, in an organization scope, reaches every tenant of the organization.
  If the held assignments differ, `plan` fails; make that assignment with `roles.assignTo…`.
- **One role on several scopes needs AXIAM 1.8.0 or later.** An older one
  answers the second assignment `409`; `apply` stops there and removes nothing.
- **`service_accounts[]`** reconciles by `name`, which the server does **not** enforce
  (only `client_id` is unique): `plan` fails, before any write, when a stated name matches
  more than one existing account. A `Create`'s one-time `client_secret` reaches
  `PlannedChange.serviceAccountSecret` as `Sensitive<String>`, exactly once, even when a
  later action of the same `apply` fails; a re-run is `NoChange` and never rotates.
- **Refused before any request** (zero wire calls): a manifest binding one role to one
  subject twice on one scope, two roles, groups or service accounts with one name, and a
  global role bound with `inherit: false` (the server refuses this with `400` — a global
  role ignores resource scope — and this SDK checks it client-side too, since it needs no
  server state).

### The `network` manifest namespace (§27.6.2, contract 1.62)

`Manifest(entities:network:)` takes a `NetworkManifest` of segments, profiles and a policy:

```swift
let manifest = Manifest(entities: [], network: NetworkManifest(
    segments: [
        Declare.networkSegment("lab", site: "default", kind: .access, name: "lab",
                               vlanID: 20, rank: .value(1), filterIds: ["corp", "guest"]),
        Declare.networkSegment("quarantine", site: "default", kind: .quarantine, name: "quarantine",
                               vlanID: 99, rank: .null),
    ],
    profiles: [
        Declare.networkProfile(segment: "lab", sessionTimeoutSecs: 3600, filterID: .value("corp")),
    ],
    policy: Declare.networkPolicy(sessionTimeoutMaxSecs: 7200)))
let report = try await client.manifest.apply(manifest)
```

- **Natural keys.** A segment is `site` + `kind` + `name`, where `kind` is the **wire** spelling
  (`.access` or `.quarantine`) — there is no `zones` spelling anywhere; a profile is its
  segment (it names the manifest-local `key` of a segment spec of the same manifest); the policy
  is a singleton, so a manifest cannot carry two. Two segments with one natural key, a Filter-Id
  listed twice in one segment, and a profile naming no segment are refused by `validate(_:)`
  with **zero wire calls**.
- **Order.** The policy, then the segments, then the profiles, each in key order, after
  everything else — so a manifest without a `network` section plans exactly as before. A
  profile's `session_timeout_secs` is checked against the cap at the write, which is why the
  policy goes first.
- **Judged on the read.** `plan` issues `GET`s only (`getPolicy`, `listSegments`,
  `listProfiles`, each walked to exhaustion) and compares every **stated** member with the
  value as the read returns it: for a profile, the *effective* (clamped) one. `filterIds` compare
  as a **set** — a reorder is `NoChange`, and a write sends the order you stated. A stated
  `sessionTimeoutSecs` above a lowered cap differs from the read, so `plan` shows an `Update`,
  and `apply`'s `replaceProfile` is refused by the server with `403 authorization_denied`:
  `apply` reports it as given, stops, and does not retry or lower the value.
- **Stated, silent, none.** `NetworkMember` has three states for the members that can be null
  (`rank`, `idleTimeoutSecs`, `filterID`, `serviceType`): `.unstated` (not compared, carried from
  the read), `.null` (compared; the key is left **out** of the replacement body, never sent as
  `null`) and `.value(_)`. `terminationAction` has no `.null`: the server always returns one, so a
  stated "none" could never converge.
- **Version-conditional and never retried.** Every `replace_*` is built from the read — your
  stated members, the read's for the rest — and sends the version `plan` read. A profile's
  `segment_version` is the response `version` of this `apply`'s own write of its segment when
  there was one, not the stale one. A `409` is that action's failure: `apply` stops and
  `ApplyReport.networkFailureReasonCode` carries its `reason_code` (`stale_version`,
  `strands_profile`, `duplicate_vlan`, … — open, never parsed from the message); run `apply`
  again, which re-reads. `networkFailureError` is the `AxiamError` as given.
- **No pruning.** The namespace never deletes (`ChangeAction` has no `delete`), so a
  segment or profile the manifest does not state is left alone.
- **Human-only.** The namespace answers a service-account token `401`.

### Worked examples

- [`Examples/ManagementBasics`](Examples/ManagementBasics/main.swift) — paging, per-call scope,
  a sparse update, and the three error sub-types.
- [`Examples/ManagementManifest`](Examples/ManagementManifest/main.swift) — plan and apply over
  a manifest built with the DSL.
- [`Examples/DeviceMtlsProvisioning`](Examples/DeviceMtlsProvisioning/main.swift) — the flow the
  certificate namespaces exist for, end to end: create a service account, issue a device
  certificate from the tenant signing CA, bind it, mark the CA an mTLS trust anchor, then
  configure a second client with that certificate and let the device authorize as itself over
  §6.1 mTLS. This is the one place a §27.5 one-time secret has to be caught as it goes past. In the
  answer to the trust-anchor call, `restartRequired` can be `true` beside a number of
  `trustedAnchors`: do not derive one from the other.

## RFC 7592 client configuration (§28.12)

A client that registered itself through `POST /oauth2/register` received a
`registration_client_uri` and a `registration_access_token`. With them it reads, replaces and
deletes **its own** registration:

```swift
let token = Sensitive(storedRegistrationToken)          // from your encrypted store
var registration = try await client.readClientRegistration(
    registrationClientURI: storedURI, registrationAccessToken: token)

registration.clientName = "Agent v2"                     // read, change, send it all back
let updated = try await client.updateClientRegistration(
    registrationClientURI: storedURI, registrationAccessToken: token, metadata: registration)
// PERSIST THIS FIRST: the token you presented is now dead for every operation.
try store(updated.registrationAccessToken!)

try await client.deleteClientRegistration(
    registrationClientURI: storedURI, registrationAccessToken: updated.registrationAccessToken!)
```

- The URI is used verbatim, and only at this client's configured origin (scheme, host, port);
  anything else is refused locally, before a request, as a `ValidationError`.
- The token travels as `Authorization: Bearer` only. None of this client's session — cookie,
  CSRF token, device bearer — rides along, and a `401` never triggers the §9 refresh.
- `metadata` is the **whole** registration: start from a read, which keeps every member the
  SDK does not name in `ClientRegistration.extra` so the replacement round-trips them.
- Update and delete are **never retried**; the read follows §16. A body with an `error` member
  is an `AuthError` carrying `oauthError` (`invalid_token`, `invalid_client_metadata`, …).

## Directory, SAML, SSF and SCIM targets (§29 – §32)

Four management namespaces, generated like every §27 one. `{tenant_id}` defaults from the
client's configured tenant for `directory`, `saml` and `ssf`.

```swift
// §30 directory — a sparse PATCH: nil is not sent, .some(nil) sends JSON null.
_ = try await client.directory.update(body: UpdateDirectoryConfig(
    enabled: false, groupFilter: .some(nil)))       // {"enabled": false, "group_filter": null}

// Moving the connection (url, startTLS, bindDn, trustAnchorsPEM) needs the secret again —
// the SDK holds no copy to re-send. bindSecret is Sensitive and is never logged.
_ = try await client.directory.update(body: UpdateDirectoryConfig(
    bindSecret: Sensitive(newSecret), url: "ldaps://dc2.corp.example"))
// Map external_id only to an attribute that users cannot write themselves: it decides which
// account an entry is (§30.3 rule 11). The server answers 400 for the commonly writable ones.

// §29 saml — parse (stores nothing), review the draft, then create from it unchanged.
let draft = try await client.saml.parseSpMetadata(
    body: .fromURL("https://sp.example/metadata"))   // or .fromXML(document); never both
let sp = try await client.saml.createServiceProvider(body: draft.serviceProvider)

// Replacement updates: copy the read, change one member, send it back.
var input = SamlServiceProviderInput(copying: sp)
input.displayName = "Payroll (EU)"
_ = try await client.saml.updateServiceProvider(spID: sp.id, body: input)

// §31 scim_targets / §32 ssf — the write-only credential and push header are left absent by
// init(copying:), which keeps the stored ones (unless the URL moves). init(copying:) also sets
// expectedUpdatedAt to the read's updatedAt (contract 1.60): if another administrator wrote
// the target since, the update is a 409 ConflictError and changes nothing — reload, retry.
let target = try await client.scimTargets.get(id: targetID)
var targetInput = ScimTargetInput(copying: target)
targetInput.enabled = false
_ = try await client.scimTargets.update(id: targetID, body: targetInput)

let created = try await client.scimTargets.create(body: ScimTargetInput(
    auth: .oauth2ClientCredentials(tokenURL: "https://idp.example/token", clientID: "axiam"),
    baseURL: "https://idp.example/scim/v2",
    credential: Sensitive(clientSecret),
    name: "Downstream",
    scope: .groups([groupID])))

var streamInput = SsfStreamInput(copying: try await client.ssf.getStream(streamID: streamID))
streamInput.statusReason = "maintenance"
_ = try await client.ssf.updateStream(streamID: streamID, body: streamInput)
```

The `federation` configuration's sparse update follows the same rule as `directory`
(contract 1.60, §27.15 note 8): its ten nullable strings — `metadataURL`, `idpSigningCertPEM`,
`idpMetadataSigningCertPEM`, `providerSlug`, the three OAuth2 endpoints, `appleTeamID`,
`appleKeyID` and `buttonIcon` — are `String??`, so `nil` is not sent and leaves the value and
`.some(nil)` sends `null` and clears it. Setting or clearing `appleTeamID` and `appleKeyID` needs
`clientSecret` in the same request (`400` otherwise):

```swift
// Stop pinning the IdP's metadata signing certificate; nothing else changes.
_ = try await client.federation.updateConfig(
    id: configID, body: UpdateFederationConfigRequest(idpMetadataSigningCertPEM: .some(nil)))
```

`SsfStreamInput(copying:)` (contract 1.61, §32.2) also sends back what the read carried: its
`updatedAt` as `expectedUpdatedAt`, so a write that landed since — the receiver's pause or
narrowing included — makes the update a `409` (`ConflictError`, never retried) instead of
being reverted; and its `eventsRequested`, where `[]` stays `[]` (the receiver's "none")
rather than being omitted. An `eventsRequested` you leave `nil` on an input you build yourself
is *absent*, which resets the stream to every event of `eventsAllowed`; if you lower
`eventsAllowed`, cut `eventsRequested` to the new ceiling before sending.

**The change-taking form (contract 1.62, §32.2).** `SsfStreamInput.changing(_:_:)` takes the
stream you read and a closure that edits the copy, and does the part a plain converter cannot:

```swift
let stream = try await client.ssf.getStream(streamID: streamID)
let body = SsfStreamInput.changing(stream) { $0.eventsAllowed = [.sessionRevoked] }
_ = try await client.ssf.updateStream(streamID: streamID, body: body)
```

It sends `eventsRequested` and `expectedUpdatedAt` **as read** — the server's own string, never
rendered again — and **cuts `eventsRequested` to the new `eventsAllowed`** when the closure lowers
the ceiling. An `eventsRequested` the closure sets to something other than what was read is sent
as given and the server judges it; setting `expectedUpdatedAt` to `nil` is "none" (the key is
left out, `null` is never sent). `SsfStreamInput(copying:)` remains the plain converter: it cannot
know you will lower the ceiling, so **the cut is your duty there**. The three meanings of
`eventsRequested` on an update — absent *resets* the stream to every event of `eventsAllowed`,
`[]` is the receiver's "none", a list is stored as given and refused `400` outside the ceiling —
are stated in the documentation of `updateStream` itself.

`allowSha1Signatures` (SAML only; `false` unless set) and `idpMetadataSigningCertPEM` are sent
only when you set them. `windowMinutes` on a notification rule is sent as given — the SDK does
not clamp it to the server's 1 to 1440 — and omitted when unset (the server stores 15).

Responses carry no secret (`DirectoryConfig`, `ScimTargetResponse`, `SsfStream` and
`SamlIdpCredential` declare no member for one, so a decoder meeting one drops it). Every
enum and the `ScimTargetAuth` / `ScimTargetScope` unions are open: an unknown value decodes,
and an unknown `type` is refused locally on the way back out. The two unions keep **only
declared members** (contract 1.59, §34.2 P12.1): a known arm its own members, an unknown arm
its `type` and nothing else, so a member the server should not have sent is neither surfaced
nor echoed back by `init(copying:)`. Writes are never retried.

## SSF receiver (§32.7)

For the relying party that *receives* CAEP / RISC events:

```swift
let receiver = try SsfReceiver(client: client, configuration: SsfReceiverConfiguration(
    issuer: "https://iam.example.com/t/\(tenantID)",
    audience: "https://rp.example",
    keySource: .jwksURI("https://iam.example.com/oauth2/jwks"),
    accessTokenProvider: { try await client.loginClientCredentials(scope: "ssf.manage").accessToken }))

// Push (RFC 8935): verify, then answer 202 — or 400 {"err": reason.pushErrorCode}.
do {
    let event = try await receiver.verifySet(body)
    handle(event.eventType, event.subID)
} catch let error as AxiamError {
    if let reason = error.setFailureReason { reply(400, ["err": reason.pushErrorCode]) }
    else { throw error }                               // a JWKS fetch failure: not a verdict
}

// Poll (RFC 8936): acknowledge what you PROCESSED, refuse the rest with setErrs.
var ack: [String] = []
var errs: [String: SetErr] = [:]
let page = try await receiver.poll(streamID: streamID)
for event in page.events { handle(event.eventType, event.subID); ack.append(event.jti) }
for refused in page.refused {
    if refused.reason == .replayed { ack.append(refused.jti) }   // accepted earlier (P2)
    else { errs[refused.jti] = SetErr(reason: refused.reason) }
}
// page.unjudged: no verdict was reached (a key fetch or the replay store failed, see
// page.interruption). Neither acknowledge nor refuse them: they are offered again.
_ = try await receiver.poll(streamID: streamID, options: SsfPollOptions(ack: ack, setErrs: errs))
```

A SET is accepted only while its `iat` is no older than the replay window and at most 300 s
ahead (`SsfReceiver.maximumIssuedAtLead`); a `nbf`, if present, is bounded the same way. Keep
the receiver's clock synchronized.

A SET that verified is **recorded** (replay window: seven days, never less): one re-offered
because it was not acknowledged reads as `replayed` — acknowledge it rather than reporting it
in `setErrs`, since this receiver did accept it (contract 1.59, §34.2 P2). Nothing is
acknowledged for you.

**`poll` never keeps a `jti` it does not return** (§34.2 P1, this SDK's form: return what was
judged). A failure that is not a verdict — a JWKS or discovery fetch that fails, a replay store
that cannot answer — stops the batch at that SET: the SETs already accepted are returned in
`events`, that SET and every later one are listed in `unjudged`, unrecorded, with the failure
in `interruption`. When nothing of the batch was accepted, the failure is thrown instead,
having recorded nothing. For a push endpoint, such a failure is a `5xx`, never `400` (P3).

**The key cache expires, and a failed fetch is rate-limited** (contract 1.60, §34.2 P6). The
JWKS is fetched on the first SET and used for `SsfReceiver.keyCacheLifetime` (five minutes);
the next SET after that fetches it again, so a key the transmitter removed stops verifying. An
unknown `kid` costs one refetch at most once a minute, and so does a **failed** fetch: within
the minute after one, a SET makes no fetch and gets no verdict (`NetworkError`; in `poll`, it
is unjudged). A successful fetch of an empty or expired cache is not counted.

A `poll` that returns leaving SETs unjudged emits
`TelemetryEvent.ssfUnjudged(operation:count:category:)` (§19.1) — the count and whether the key
fetch or the replay store failed, never a `jti` — so an outage that only ever delays events is
still visible.

**The replay store fails closed** (§34.2 P4). `SsfReplayStore.checkAndRecord` is `async
throws`: a shared store that cannot answer must **throw**, never return `true`; `verifySet`
then raises a `NetworkError` with no reason code and the SET is not accepted. The default
`InMemorySsfReplayStore` always answers; it is bounded by the window in **time**, not in
count — every `jti` accepted in the last seven days is held — and is lost on restart. A
receiver that restarts, has several instances, or sees more events than one process should hold
must supply a shared persistent store; the store is asked to keep each `jti` for the window plus
600 s.

## CIBA (§33)

Authenticate a user on another device. The client always authenticates (`oidcClientSecret`,
or the §6.1 certificate for a `tls_client_auth` client); `cibaInitiate` is **never retried**,
and a success proves nothing about the user.

```swift
// Poll mode.
let initiated = try await client.cibaInitiate(CibaInitiateRequest(
    scope: "openid", hint: .loginHint("ada"), bindingMessage: "W4SCT"))
do {
    let tokens = try await client.cibaAwait(initiated)   // interval, slow_down, deadline handled
    store(tokens)                                          // redeemed once: keep it now
} catch let error as AxiamError where error.isAccessDenied {
    // the user said no
} catch let error as AxiamError where error.isExpiredToken {
    // nobody answered in time
}

// Ping mode: keep the token you sent; in your notification endpoint —
let notificationToken = Sensitive(randomToken())
let pending = try await client.cibaInitiate(CibaInitiateRequest(
    scope: "openid", hint: .loginHint("ada"),
    delivery: .ping(clientNotificationToken: notificationToken)))
// ... later, in the HTTP handler: answer 204 first, then poll once.
let authReqID = try client.cibaHandlePing(
    headers: requestHeaders, body: requestBody, expectedToken: notificationToken)
let tokens = try await client.cibaPoll(authReqID: authReqID)
// No ping after expires_in / 2? Fall back to `cibaAwait(pending)`.

// Signed form (a client registered with backchannel_authentication_request_signing_alg).
let signer = try CibaRequestSigner(
    algorithm: .edDSA, privateKeyPEM: Sensitive(pem), keyID: "client-key-1")  // or .es256, .ps256
_ = try await client.cibaInitiate(CibaInitiateRequest(
    scope: "openid", hint: .loginHint("ada"), bindingMessage: "W4SCT", signer: signer))
```

`cibaAwait` treats a transport failure, `408`, `429` and any `5xx` — with or without an
`error` member, AXIAM's own `500 {"error":"server_error"}` included — as transient, and a
`4xx` without an `error` member as decisive (contract 1.59, §34.2 P8, P9). The next wait is the
interval or the answer's `Retry-After`, whichever is longer, and a §16 retry wait or a loop
wait that would reach `receivedAt + expiresIn` is never taken: nothing more is sent and
`expired_token` is raised at once (§34.2 P10; a bare `cibaPoll` has no deadline). **Anything that
fails after the `200`** — a body that does not decode, an ID token that does not validate, the
key fetch validation needs — ends the loop with that failure: the request is already
redeemed, so polling again could only earn `invalid_grant`. Start a new request.

`authReqID`, the notification token, the signing key and the signed `request` are
`Sensitive`. `cibaHandlePing` is synchronous and performs no I/O; the token comparison is
constant-time.

## Development

```bash
swift build
swift test --enable-code-coverage
```

Tests run against a small in-process NIO HTTP server (no external services) and are
Linux-runnable in CI. All test PKI (Ed25519 signing keys, mTLS certs) is generated at runtime —
no private keys are committed.

## Contract & specs

This repo vendors the source-of-truth [`CONTRACT.md`](CONTRACT.md), [`openapi.json`](openapi.json)
and [`proto/`](proto) from the AXIAM platform repo; re-sync them downstream when they change.

## License

Apache-2.0 — see [LICENSE](LICENSE).
