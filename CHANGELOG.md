# Changelog

All notable changes to the AXIAM Swift SDK are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **A sign-in that a logout, a close or a later sign-in overtakes sends nothing more (contract 1.77, §9
  rule 8).** `loginOpaque` still sent `login/finish`, which opened a session at the server that nobody
  held. The composed passkey sign-ins (`webauthnLogin`, `webauthnDiscoverableLogin`,
  `webauthnSetupRegister`) take their place in the order before their first request, so one overtaken
  during the ceremony no longer signs in.
- **A closed client sends nothing (§18.1 rule 4).** A call of several requests (a UMA ticket exchange, the
  key fetch of a code exchange) went on after `close()`. Every throwing call on a closed client now fails
  first with the `NetworkError` that says so: `oidcBegin`, `logoutURL` and `cibaHandlePing` used to
  succeed, and `deviceLogin`, `cibaAwait`, `tokenExchange`, `opaqueEnrollmentForSelf`, `makeAuthenticator`,
  `makeGuards`, `SsfReceiver`, the manifest and some management calls reported something else.
- When the session's own running refresh fails, `logout()` sends the access token held also when its `exp`
  has passed by the local clock (§9 rule 9); an access cookie that has expired is still not held.
- Documentation: a directory account sends its directory password to enrol its first factor; the comments on
  `mfaConfirm` and `webauthnRegisterFinish` said it omits it.
- `callbackConfigID:` and `iss:` on `ssoComplete`, `ssoCompleteOauth2`, `completeProviderLink` and
  `completeProviderLinkStepUp` (contract 1.77, §12.1 rule 12e).
- `IntrospectionResult` gains `cnf` and `permissions` (contract 1.77): a sender-constrained token was
  reported with nothing to say so.
- Check limits (contract 1.77, §11.2 rule 15): `batchCheck` splits a list into requests of 100 and fails as
  a whole, an `action` or `scope` over 256 UTF-8 bytes is refused before a request, and an answer with
  another number of results than checks is an error.
- A second factor on the account's own changes (contract 1.77): `SecondFactorProof` (`factorProof:`) and
  `stepUpToken:` on `mfaConfirm`, `webauthnRegisterFinish`, `users.deleteMFAMethod` and `users.resetMFA`,
  `factorProof:` on the provider link operations, the new `webauthnStepUpStart()`, and
  `AuthzError.secondFactorRequired`. A request with them is not re-sent after a `401`.
- **Breaking.** An id that is a path parameter must be a UUID in the `8-4-4-4-12` form (contract 1.77,
  §27.4 rule 2), a federation `linkID` and a UMA resource id included; anything else is refused before a
  request. `clientID` of `privacy.withdrawScopeConsent`, `methodID` of `users.deleteMFAMethod` and the
  export download `token` stay text.
- Tenant, issuer, audience, role, scope and permission names and DPoP `htm`/`htu` are compared byte for
  byte, not under Unicode canonical equivalence.
- `isProtectedResourceMetadataRequest` exempts only a `/.well-known/oauth-protected-resource` path (or one
  below it); a `resourceMetadataUrl` with another path is still announced and no longer opens that path.
- The in-memory DPoP replay store no longer scans all its records on every claim.
- A manifest may use one key in two kinds (a role and a group both `admins`); it was refused or resolved to
  the wrong id.
- **Breaking.** **`https` only (contract 1.77, §6).** `http` is accepted for loopback hosts only (exactly
  `localhost`, `127.0.0.0/8`, `[::1]`). A base URL with another scheme or with no host is refused at
  construction (a loopback host used to pass with any scheme), and so are the SSF receiver's `jwksURI` and
  `discoveryURL`; endpoints of a discovery document are refused before their first use.
- **Breaking.** `customCA` is now **added** to the system roots; it used to replace them.
- A discovery document that names another issuer than a configured `expectedIssuer` is refused (§12.3
  rule 6).
- **`ES384` beside `EdDSA` (contract 1.77, §12.4).** Access, ID and logout tokens and SETs signed with
  `ES384` verify. The algorithm is the key's (its `alg`, or what its type implies) and the header must
  name it.
- **Breaking.** **DPoP proofs (§21.7.2).** Only `PS256`, `ES256`, `ES384` and `EdDSA` are accepted, each for
  its one key type and named in the header (`ES384` is new). A `jti` over 256 bytes is refused, and the
  replay record now outlives the acceptance window by 5 s.
- **Revocation feed (contract 1.77, §10.4).** Polls run in the background, one at a time, and a guard is
  answered from the held set; only before the first attempt ends do guards wait, together. The fetch has
  its own timeout of at most 5 s, a held set ages out after the document's `ttl`, and three failures in a
  row (and the next success) are told to the new `AxiamConfig.warningHook` (standard error by default).
- **SSF receiver (§32.7).** SETs that need the keys at the same time share one JWKS fetch, and a cancelled
  caller neither stops it nor opens the once-a-minute limit.
- **Breaking.** **Reactor (contract 1.77, §22.2, §22.3).** An event of more than 1 MiB or 128 levels is
  refused; the MAC is checked over the bytes as received, which must end with
  `,"hmac_signature":"<64 hex>"}`, before anything is decoded; a top-level name that occurs twice and a
  `payload` that is no object are refused. A validly shaped delivery whose `payload` was not an object
  ended the process before. `ReactorEvent.payloadJSON` is now the payload's received text.
- **Reactor (§22.10 rules 5 and 6).** Every delivery is settled through the new
  `ReactorTransport.settle(_:_:)` (the default does nothing; a transport with manual acknowledgement must
  implement it), `ReactorDelivery.deliveryTag` carries what it needs, a handler is abandoned when
  `timeout_ms` has passed, and `ReactorConfig.warning` is told of each delivery that gets no reply.
- The example reactor denies a `grant.pre_assign` with an unknown `grantee_kind` (§22.5).

### Changed: contract 1.77 is vendored and the management surface regenerated

- 218 operations in 30 namespaces; new: the audit verification, new federation, OAuth2 client and key
  members, and `factorProof` on the request bodies that accept it. The members of `FactorProof` are
  `Sensitive`. Response members that an older server omits are optional or read as their default.

### Security

- `SECURITY.md` states how to report a vulnerability and which releases are supported.
- CI: the SonarQube job, which holds an OIDC token, runs no script of the checkout.
- CI: the release job no longer reads `COCOAPODS_TRUNK_TOKEN`; its step only printed the
  command and pushed nothing.
- README: the CocoaPods line is gone. The SDK was never published there, so the name is free for
  anybody to register.

## [1.9.0] - 2026-12-31

### Fixed: health, readiness and the cancel link need no session (contract 1.76, §27.4)

- `platform.health`, `platform.ready` and `privacy.cancelDelete` were refused with `AuthError` without a
  session, so the owner of an account marked for deletion could not cancel it. They are sent now, without
  a session credential, a `401` to them starts no refresh, and nothing in their answer is stored.
- A §16 retry of any other operation is refused with `AuthError` when the session ended during the backoff;
  it is no longer sent without a credential.

### Fixed: the cancel link is sent once (contract 1.76)

- `privacy.cancelDelete` spends a single-use token and is no longer retried by §16.

### Security: `amqpsEndpoint` errors repeat nothing of the broker URL

- `AmqpsEndpointError.unparseable` carries an empty string and its text names no URL; an unknown scheme
  is not quoted either. The URL can hold a password.

### Changed: a redirected JWKS fetch is a network error (contract 1.76, §12.1 rule 3)

- The SDK follows no redirect (now under test, discovery and JWKS included). A `3xx` from the JWKS
  endpoint threw `AuthError`; it throws `AxiamError.network`. **Upgrade note:** catch that case there.

### Fixed: the two exports return their content (contract 1.76, §27.8)

- `privacy.downloadExport` and `tenants.exportAudit` return `Data`, the body exactly as the server
  sent it, up to 1 GiB (above that, a `NetworkError`). Before, it was thrown away, and the personal export's link works only once.
  **Upgrade note:** the return type changed from `Void`; a caller that ignores the result now gets an
  unused-result warning.
- The download is sent once: no §16 retry.
- A management call replayed after a `401` that then fails emits its `requestEnd`.
- A failed download quotes neither the token nor the request URL: transport errors used to name the path.
- The request timeout covers the transfer: a large export can need a longer `requestTimeout`.

### Added: contract 1.76 (CONTRACT.md §34.20)

- `CONTRACT.md` (1.76), `openapi.json`, `management-registry.json` and `proto/` are re-vendored;
  the §27 surface has 216 operations in 30 namespaces. New: `emailTemplates` (eight operations)
  and `privacy.getOIDCConsentClient`. Both need **AXIAM 1.9.0** or later.
- Optional members `tokensValidAfter`, `addressHistory`, `linkDeletionGraceDays` and `algorithm`
  (also on `WebauthnCredential`). Printing an `AccountLockReport` or `AddressChange` shows no
  address.
- A test that a JWKS with two keys verifies both and refuses an unlisted one.

### Changed: a missing organization or tenant id is a network error (§27.4 rule 3)

- A management call whose client has no `orgID` or `tenantID` for the route throws `AxiamError.network`
  (`isValidation`), with the same text as before, instead of `AxiamError.auth`.
- **Upgrade note:** code that caught `AxiamError.auth` for this case has to catch `AxiamError.network`.

### Changed: contract 1.76

- `serviceAccounts.rotateSecret` drops the device token the client holds for the rotated account.
- A cancelled `manifest.apply` restores a role binding only when the unassign may have taken
  effect, sends nothing of a rebind cancelled before it began, and reports a failed restore also
  when the cancellation hit the unassign.
- A cancellation no longer aborts an unassign that was sent: the restore overtook it on the server,
  was answered `409`, and the subject lost the role. The answer is waited for first.
- README: cancel an `apply` rather than abandoning it and never run two at once; after a rebind
  whose assign and restore both failed, look at `plan` first. `CONTRACT.md` re-vendored.
- `""`, `"."` and `".."` are refused as path values before the request (management routes, UMA
  resource sets, SSF poll).

### Fixed: path and query values

- `logoutURL`, `oidcBegin`, the PAR authorization URL and every other query the SDK writes send a `+`
  as `%2B`; a `state` or redirect URI containing one no longer arrives with a space. Form bodies did
  already.
- A management path value with a reserved character was escaped twice (`/` arrived as `%252F`).
- A `+` in a management query value was sent as it is, which a server reads as a space.

### Fixed: a directory read-modify-write keeps the grace period

- `SetDirectoryConfig(copying:)` did not copy `linkDeletionGraceDays`, so writing the result back
  reset it to the server's default.

### Added

- The hand-written parts of contract 1.76

### Changed

- Re-vendored `openapi.json` and `management-registry.json`. The spec gains the browser-only
  `POST /oauth2/authorize/logout`, AXIAM's own sign-out confirmation, which no SDK operation calls.
  That re-vendoring changed neither the SDK's API nor `CONTRACT.md`; contract 1.76 is above.

- Hold a shared refresh until every caller has joined it

- One apply at a time, and what to do after a failed restore

- re-vendor CONTRACT.md

- Totp and a URL client id reach the wire as one segment

- Contract 1.76 in the README and CHANGELOG; the sign-out question of AXIAM 1.9.0

- re-vendor contract 1.76 and regenerate the management surface

- re-vendor openapi.json and management-registry.json

### Fixed

- A manifest rebind cancelled while its unassign is in flight restores the previous assignment
  (CONTRACT §27.6.1). The server may have removed it although the caller never heard the answer.

- An anonymous answer is not adopted, no retry goes out bare

- Health, ready and cancelDelete need no session

- cancel_delete is sent once

- A redirected JWKS fetch is a network error, no broker URL in an error

- Cap raw bodies at 1 GiB and end a failed replay's attempt

- No export token in a transport error

- The two exports return their content

- A missing organization or tenant id is a network error

- Do not abort a sent unassign when the apply is cancelled

- Send a plus sign in a query value as %2B

- Carry link_deletion_grace_days in the read-modify-write copy

- Restore a cancelled rebind only when the unassign may have taken effect

- Encode a path value once, and refuse one that names another route

- Restore a rebind cancelled during its unassign

- Report the error of a failed role restore

### Fixed: a failed role restore reports its own error (CONTRACT §27.6.1)

- `ApplyReport.restoreError` is new and optional: the error of the restore that failed after a
  failed role rebind. It is `nil` when the restore succeeded or was not attempted. Before, that
  error was thrown away. Existing initialiser calls compile unchanged.

## [1.8.0] - 2026-12-28

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3 rule 1)

- `roles.assignTo…` with `tenantScope: []` now throws a validation error and sends nothing. Before,
  the member was left out and the role was assigned for every tenant.
- A role manifest refuses, before any write, to carry an empty `tenant_scope` the server holds.
- **Upgrade note:** pass `nil`, not an empty array, to assign for every tenant.

### Added

- `OpaqueEnrollment.managementModel` gives the type `CreateUserRequest.opaque` takes.

Conforms to the AXIAM SDK contract 1.75.
**Do not release it before AXIAM 1.8.0, the first server release that implements contract 1.75.**

- `AxiamConfig.expectedAudiences`, `acceptAnyTenantAudience`, `acceptPermissionTokens`,
  `AxiamUser.permissions`, `SsfReceiver.maximumIssuedAtLead`, `BindingAction.remove`.
- One role on several scopes in a manifest (resources and tenant-wide).

- Convert an OPAQUE enrolment for user requests

- Vendor contract 1.75 and its management surface

- Expose managed on listMyProviderLinks

- Link a provider without a password, and link offers at sign-in

- Verify the v2 signature (H-131, CA-08)

- One role on several scopes (RS-1)

- Record that the two further hybrid groups are unavailable (PQ-1)

### Added: contract 1.75 management surface, and the end user's address on a token exchange

Vendors `CONTRACT.md` 1.75 with its `openapi.json` and `management-registry.json` (207 operations).

- **`oauth2Clients.revokeRegistrationToken(tokenID:)`** ends an initial access token that has not been
  used; `RegistrationTokenResponse.revokedAt`. Needs AXIAM 1.8.0 or later.
- **`tokenExchange(… clientIP:)`** sends the end user's address as `axiam_client_ip`, as given. Never
  taken from a request header, never logged. AXIAM before 1.8.0 ignores it.
- **`AxiamUser.actingTenantName`**: the display name of the acting tenant, a label only.
- New model members: `managesAccounts` of a federation configuration; `allowedClientIds` and `singleUse`
  of its `tokenExchange` block; `secretGraceSecs` and `previousSecretExpiresAt` of a webhook;
  `previousStatus` of an account-lock report.
- A federation configuration of a server up to AXIAM 1.7.1 reads `managesAccounts`, `allowedClientIds`
  and `singleUse` as `false`, an empty list and `false`.
- **Upgrade note:** `FederationConfigResponse.init` and `TokenExchangeTrustResponse.init` have new required
  parameters. Only code or test data that builds such a response by hand must add them. A reference to
  `tokenExchange` as a function value names one more parameter.

### Fixed: a sign-in sends nothing of the previous session (CONTRACT §9 rule 10)

- The access, refresh and CSRF cookies, the device bearer token and `X-CSRF-Token` of the session before
  it stay behind. The provider sign-in's binding cookie and cookies that are not AXIAM's are still sent.

### Documentation

- The conformance statement is now contract 1.75 as a whole.
- Which attribute may be mapped to `external_id`; which operations take a console sign-in only, and which
  an organization-level principal only; the permission `authz:check_as` that `requireAccess` needs.

### Added: provider linking without a password, and link offers (CONTRACT §38, contract 1.75)

Additive; the released operations send the same requests.

- **Step-up at a linked provider**: `startProviderLinkStepUp(linkID:redirectURI:)` and
  `completeProviderLinkStepUp(state:code:)`. The token or the current password goes into the new type
  `LinkProof` (`.stepUpToken(_:)`, `.password(_:)`) for `startProviderLinkWithProof`,
  `unlinkProviderWithProof` and `linkProviderIdTokenWithProof`.
- **Native attempts that start at the server**: `startNativeProviderLink(provider:)`; pass its
  `nonce` and `state` to `linkProviderIdTokenWithProof`.
- **Link offers at sign-in**: `AuthzError.linkOffer` on the `409` of `ssoComplete`,
  `ssoCompleteOauth2` and `ssoCompleteHandoff`; `getProviderLinkOffer(_:)`,
  `declineProviderLinkOffer(_:)` and `acceptProviderLinkOffer(_:proof:)`.
- `MyProviderLinks` has `stepUp` and `firstPassword`, `LinkedProvider` has `canStepUp`; all optional.
  One of another type reads as `nil` and does not fail the list.
- **`MyProviderLinks.managed`**: a provider manages the account, so the person cannot change its links
  (`403` with `reasonCode` `managed_by_provider`) unless an administrator invited them. `false` for an
  older server. The SDK refuses nothing by itself.
- `AuthzError.serverMessage`, `AuthError.reasonCode`, and `AuthzError.reasonCode` on a `403` of these
  operations. New types: `ProviderLinkStepUp`, `NativeProviderLinkStart`, `ProviderLinkOffer`,
  `LinkStepUpKind`, `FirstPasswordKind`.
- A sign-in keeps the browser-binding cookie of a provider sign-in (`__Host-axiam_fed_bind`); before,
  it dropped it with the previous session's cookies. A logout still drops it.
- An error body with a member of an unexpected type no longer hides its other members.

### Security: webhook signature v2 (CONTRACT §13, contract 1.75)

- `AxiamWebhooks.verify` checks the `v2` signature, which covers the delivery id and the event
  type. With a `v2` present and both values supplied (the `headers:` form reads them itself), a
  wrong `v2` is refused whatever `v1` says. A header with only `v2` is accepted.
- New: the parameter `requireV2` (off by default) on all three `verify` forms, refusing a delivery
  that cannot be checked with `v2`; the enum `AxiamWebhookSignatureVersion`; the member
  `AxiamWebhookEvent.signatureVersion` (the public initializer takes it with a `.v1` default).
- **Behaviour changes:** `deliveryID` is now `nil` unless the result was verified with `v2`, so it
  is `nil` for every delivery of a server older than AXIAM 1.8.0; do not deduplicate on a `v1` result.
  After `v1`, `eventType` is the body's `event` member, not the header. `t` must be digits only,
  and a stale delivery is now reported as stale before its signature is checked. Only spaces and
  tabs are removed around an element, a key and a value.
- An element without `=` is a key with an empty value: a second, bare `t` is refused, and a bare
  `v2` counts as a `v2` that does not match.
- After `v1`, `eventType` is `nil` for AXIAM's user events, whose body has no `event`. Do not use
  the `X-Axiam-Event` header in its place.
- Deduplicate on webhook plus `deliveryID` from a `v2` result only: claim it atomically with a short
  lease before the work, and extend it to at least 24 hours after the work succeeded.
- Upgrade order: the server (AXIAM 1.8.0 or later), then the SDK, then switch `requireV2` on.

### Fixed: a manifest `apply` treats a `404` on an unassign as removed

- AXIAM 1.8.0 answers `404` when a role is unassigned on a scope the subject does not hold it on.
  `manifest.apply` counts that as removed (for a `remove` and for the first half of a `rebind`,
  which then restores nothing) and goes on; other errors are reported as before. A direct
  `roles.unassignFrom*` call still fails with `ManagementFailure.notFound`.
- Only AXIAM's own `404` counts: its body says `"error": "not_found"`. A `404` of a gateway, or one
  without a body, fails the step. New optional member `AuthzError.errorCode`.
- When a `rebind` finds the old assignment gone and the new one fails, `bindingFailure` says that the
  subject holds neither.

### Breaking, and how to upgrade

- **A §10 guard needs an audience.** `makeAuthenticator()` and `makeGuards()` now throw, and
  refuse to start without `expectedAudience` / `expectedAudiences`. Change the call to
  `let guards = try client.makeGuards()`, and set `expectedAudience: "axiam:user"` (people) or
  `"axiam:m2m"` (machines). `acceptAnyTenantAudience: true` keeps the old behaviour and admits
  tokens of every service of the tenant.
- **UMA permission tokens (RPTs) are refused by the guards.** A UMA resource server sets
  `acceptPermissionTokens: true`; `requireAccess` then allows only what the token lists, and
  `requireRole` / `requireScope` refuse such a token.
- **`verifyEvent` (reactor) now `throws`** for an empty signing key: add `try`.
- **`BindingAction` has a new case, `remove`**: an exhaustive `switch` over it needs one.
- **`manifest.apply` removes assignments.** For a subject and a role the manifest names together,
  the listed scopes are the whole list: any other assignment of that role, including one made by
  hand, is removed. Run `plan` first and read the `remove` lines. Moving or adding a scope needs
  AXIAM 1.8.0 or later; an older server answers `409` and nothing is removed.
- **`manifest` matches a resource by name and parent** (§27.6 rule 2), not by name alone, which
  could update or bind a namesake elsewhere in the tree. A resource declared without `dependsOn`
  is a root: if the server holds that name only under a parent, `plan` now shows `create`, so
  declare the parent chain first and read the `plan`. Two resources of one name under one parent
  on the server are refused.
- **`manifest` refuses two roles, groups or service accounts with one name**, and a role that
  holds different `tenant_scope` values when a new scope is to be added.
- A token, logout token or security event token with a time claim that is not a number from 0 to
  253402300799, or without a non-empty `sub` where one is required, is refused.
- **An SSF receiver refuses a SET older than its replay window**, or with `iat` more than 300 s
  ahead. Keep the clock synchronized, and use a shared persistent `SsfReplayStore` where the
  receiver restarts or has several instances.
- A resource server with `resourceMetadataUrl` must name exactly one audience.
- **After `logout()`, authenticated calls throw `AuthError` without a request** until the next
  login (a client with a client certificate excepted). Code that called them anyway, or called
  `logout()` twice, now sees that error.
- A request in flight while another login, logout or `actingTenant(_:)` happens is not refreshed
  or sent again; it throws `AuthError`.
- **A sign-in that is overtaken throws.** When a logout or a close completes while a sign-in is
  on the wire, or a sign-in that started after it has been adopted, the late one keeps nothing and
  throws `AuthError`. Of two concurrent logins the later-started one wins; treat the error of the
  other as "superseded", not as wrong credentials.
- **`deviceLogin` and `cibaAwait` are abandoned by any session change** (sign-in, logout, close,
  tenant switch) with `AuthError`. Give a poll that must outlive one its own client.
- **`oidcExchange` needs an `id_token`** in the answer and throws `AuthError`
  (`id_token_missing`) without one.
- **The acting tenant ends with its session.** A logout, or a sign-in replacing a session, sets it
  back to `AxiamConfig.actingTenant`. Call `actingTenant(_:)` again after it.
- **`logout()` may send a refresh first** (access token expired, or logout answered `401`), and
  waits for one already running. The client is signed out either way.
- **`logout()` succeeds only when the server answers `204`** (§9 rule 9). Everything else is thrown, a
  refresh refused with `401` included: it does not prove that the session is over. After an error do
  not tell the person that they are signed out.
- **`refresh()` on a device-certificate session throws `AuthError` without a request**; call
  `authenticateDevice()` again.
- **`requireAccess` answers `NetworkError` (503), not `AuthError` (401),** when the application's
  own session has failed.
- **`listAll()`, `manifest.plan` and `manifest.apply` stop with `AuthError`** when the session or
  acting tenant changes between two of their requests.
- **`requestTimeout` now covers the response body.** A large or slow response that used to finish
  after the timeout now fails with `NetworkError`.
- **`verifyLogoutToken` refuses an `iat` older than 300 s** (plus `oidcClockSkew`).
- **`manifest` also refuses two permissions with one action, and two resources with one name under
  one parent.**
- `oidcBegin` adds `openid` to a scope that lacks it, so an ID token now comes back where none did.
- An empty SSF key set is a failed fetch (`NetworkError`, no verdict), not a refused SET.

### Changed

- Longer timeouts and generated passwords in the session tests

- Vendor contract 1.75 with the passed empty tenant scope rule

- Name server versions by release, and correct five notes

- Release a held refresh before awaiting the logout that waits for it

- Upgrade notes for sign-in order, polls and the code exchange

- An interrupted inherit change leaves the subject without the role

- Session, deadline and manifest behaviour; MCP metadata route

- Upgrade notes, README and examples for the contract 1.75 changes

### Security

- Guards: a stated audience is required and RPTs are refused by default (H-059).
- The JWK decides the signature algorithm: a key that is not an Ed25519 signing key verifies
  nothing, and one unreadable JWKS entry no longer rejects the whole set (CA-07).
- A captured security event token cannot be replayed after the window (H-116).
- Empty AMQP signing keys and non-finite tolerances are refused (H-046).
- Time claims are range-checked before any conversion (a huge `iat` in a security event token
  stopped the process), and ID and logout tokens require a non-empty subject (H-046).
- A logout token or security event token with a `nbf` in the future is refused.
- A refresh overtaken by a login, logout or close no longer restores the old session; its callers
  get `AuthError`. `logout()` clears local state and cookies even when the request fails.
- A `401` or retryable failure that arrives after another login is no longer replayed under the
  new session, and a late response no longer changes its cookies, CSRF token or decision memo.
- A reactor nonce and a DPoP `jti` are kept through the last instant their message is accepted.
- OPAQUE: a password holding a NUL character is refused before the native library is called, which would
  otherwise use only the part before it. **Upgrade note:** an account enrolled with such a password was enrolled
  with the truncated value.
- `AxiamWebhooks.verify` refuses an empty secret (`signatureMismatch`): a MAC under the empty key can be
  computed by anybody.
- The route guard compares `tenant_id` with the configured `tenantID` only, never with `tenantSlug`
  (CONTRACT.md §10.1 rule 4). **Upgrade note:** a slug-only guard rejects every token.
- `verifyLogoutToken` refuses a logout token without `exp`, and a NaN `oidcClockSkew` is read as the default
  instead of disabling the time checks.
- Session credentials are committed in one place. A late answer of an earlier session (refresh,
  logout, sign-in, or any other call) can no longer change a newer one, and a refresh cannot send
  the new session's single-use refresh cookie.
- `logout()` also ends the session at the server when the access token has expired.
- A successful refresh clears the decision memo, as does the moment a new session is adopted.
- A logout token carrying `"nonce": null` is refused.
- The revocation feed makes one fetch for concurrent callers; a clock stepped back no longer stops
  it, the SSF key cache or the decision memo from expiring.
- An SSF receiver picks the EdDSA key when another key shares its `kid`.
- `close()` ends a waiting retry and the device-grant and CIBA polling loops with `AuthError`;
  before, the loops went on waiting until the grant expired.
- Very large or small timeouts and server polling intervals no longer crash or busy-loop.
- `AmqpsEndpoint`, its URL error, `AxiamRequestContext` and `DpopVerifier.Request` no longer print
  keys, passwords or tokens.

### Fixed

- `revoke` works for a public client (no `oidcClientSecret`): it sends `client_id` alone instead
  of failing before the request.
- `logout` after `authenticateDevice()` sends nothing and succeeds (it used to fail with the
  server's `401`).
- A tenant switched away and back (A, B, A) counts as a change: polls and requests in flight
  across it are abandoned.
- `mfaEnroll`, `resendOwnVerification`, `webauthnRegisterStart` and `listMyProviderLinks` refresh
  once and send again after a `401`, like other calls. Calls that carry a password or a single-use
  code or token are still sent once.
- A sign-in answered `200` without a live `axiam_access` cookie fails with `AuthError` and leaves
  the previous session as it was. Upgrade: a proxy in front of the server must pass `Set-Cookie`,
  and over plain `http` a `Secure` cookie cannot be used.
- `oidcExchange` refuses an answer without an `id_token` (`AuthError`, `oauthError`
  `id_token_missing`) and returns none of its other tokens. Upgrade: request the `openid` scope,
  which `oidcBegin` always adds.
- `deviceLogin` and `cibaAwait` belong to the session in effect when they are called. A sign-in,
  logout, close or tenant switch now abandons them with the authentication error (before, only
  close did), and their tokens are not returned. Upgrade: sign in first, then start polling; an
  application that signs a user in while a poll runs must start the poll on a separate client.
- A `401` that arrives after another call has already refreshed is answered by sending the request
  again with the new token; it no longer starts a second refresh.
- Sign-ins are ordered by when they started. The later-started one wins even if the earlier one
  completed first; one that completes after a later-started one was adopted fails with the
  authentication error.
- `logout` waits for a running refresh also when the access token is still valid, and ends the
  session with what the refresh returned. If that refresh fails, the logout is still sent once.
- **A walk with a limit above 200 no longer skips rows.** The server returns at most 200 rows
  a page; `…All(page:)` and `Page.nextRequest` now continue at the offset plus the rows received.
  `PageRequest.next()` sees no page and still advances by `limit`: use it only up to 200.
- **A walk also ends once the page's `total` has arrived**, not only on an empty page, so
  `organizations.listAll()` ends although that route ignores `offset`. A loop of your own over
  `nextRequest` needs the same check.
- Cookies honour `Max-Age` and `Expires`.
- After an SSO or WebAuthn sign-in, a client configured with slugs can refresh.
- `manifest.plan` reads every page, not only the first 200 entries.
- A manifest rebind cancelled between its two calls still restores the previous assignment.

- Refuse an empty tenant scope instead of dropping it

- A sign-in sends nothing of the previous session

- Read the signature header as the shared vectors do

- Report every logout the server did not confirm

- Count only AXIAM's own 404 on unassign as removed

- Treat a 404 on unassign as removed (S2-R6)

- A public client can revoke a token (CONTRACT.md 12.1 rule 4)

- Logout of a device token sends nothing and succeeds (CONTRACT.md 6.1)

- A tenant switched away and back is a session change (CONTRACT.md 9 rule 10)

- Account operations refresh and replay once after a 401 (CONTRACT.md 9)

- A sign-in without a session cookie changes nothing (CONTRACT.md 9)

- Refuse a code exchange without an id_token (CONTRACT.md 12.4)

- A session change abandons device and CIBA polls (CONTRACT.md 9 rule 10)

- A late 401 does not start a second refresh (CONTRACT.md 9 rule 6d)

- Order sign-ins by their start (CONTRACT.md 9)

- Logout waits for any running refresh (CONTRACT.md 9 rule 9)

- A walk skips no rows and ends at total (CONTRACT.md 27.4 rule 4)

- Match a resource by name and parent (CONTRACT.md 27.6 rule 2)

- close() ends waiting retries and polling loops (CONTRACT.md 9 rule 9)

- Manifest reads every page, restores a cancelled rebind, refuses duplicates; guard errors

- Commit session credentials in one place (CONTRACT.md 9 rules 8 and 9)

- oidcBegin always requests openid (CONTRACT.md 12.1 rule 4)

- Do not print keys, passwords or tokens

- Refuse a logout token with a null nonce or an old iat

- Bound intervals, use a monotonic memo clock, select the EdDSA SSF key

- Total request deadline over head and body; one revocation-feed fetch at a time

- Cookies honour Max-Age and Expires

- Keep a nonce or jti through the last instant its message is accepted

- Keep a request to the session it was sent under, and sign out for good

- Refuse a logout token or SET that is not yet valid

- Discard a refresh overtaken by a login, logout or close

- range-check signed time claims and require a subject (H-046)

- Refuse an empty AMQP signing key and non-finite tolerances (H-046)

- Bound a SET's age so a captured one cannot be replayed (H-116)

- Let the JWK decide the signature algorithm (CA-07)

- Require a stated audience and refuse RPTs in the guards (H-059)

- Require exp in a logout token and bound a NaN skew (H-049)

- Compare tenant_id with the tenant id only (H-047)

- Refuse an empty webhook secret (H-046)

- Refuse an OPAQUE password with an embedded NUL (H-054)

## [1.7.1] - 2026-12-22

### Changed

- Maintenance release — no notable changes since v1.7.0.

## [1.7.0] - 2026-12-21

### Breaking

- **`users.listRoles(userID:)` now returns `[UserRoleAssignment]`** instead of `[RoleAssignment]`
  (CONTRACT.md §27.16 (a), contract 1.74). The new type keeps every `RoleAssignment` member and
  adds `source` (`.direct`, `.group`, or `.unknown` for a value this SDK does not know),
  `groupID` and `groupName`. Code that named `RoleAssignment` for this result must change the
  type name; code that read its members keeps compiling. A role held directly and through a
  group is now listed twice.
- **`OidcAuthorizeResponse.state` and `OidcCallbackResponse.externalAccount` are required**
  (§27.16 (f)): decoding a response from a server older than contract 1.74 fails.

### Added

- **Contract 1.74 (§34.18).** Re-vendored `CONTRACT.md`, `openapi.json` and
  `management-registry.json` (206 operations in 29 namespaces); `proto/` unchanged.
- **§38 provider linking** on the client: `listMyProviderLinks()`, `startProviderLink(…)`,
  `completeProviderLink(state:code:)`, `unlinkProvider(linkID:currentPassword:)` (browser link)
  and `linkProviderIdToken(provider:idToken:nonce:currentPassword:)` (native link, takes
  `nativeNonce().raw`), with `MyProviderLinks`, `LinkedProvider`, `LinkableProvider`,
  `ProviderLinkProtocol` (open), `ProviderLinkStart` and `ProviderLinkResult`. Console sign-in
  only; never retried; start and completion share the client's cookie jar.
- `users.inviteProviderLink`, `users.listLockReports` (+ `listLockReportsAll`),
  `users.getLockReport`, `users.resolveLockReport`, and the `AccountLockReport`,
  `AccountLockReportStatus`, `UnlockRequest`, `UnlockOutcome`, `UnlockResponse`,
  `CreateFederationLinkInvitationRequest`, `FederationLinkInvitationResponse` models.
- **Own-account step-up (§5.2 rule 4):** `UpdateUserRequest.currentPassword` and
  `OidcAuthorizeRequest.currentPassword` (`Sensitive<String>?`); an optional
  `currentPassword:` on `users.deleteMFAMethod`, `users.resetMFA`, `mfaConfirm`,
  `webauthnRegisterFinish` and `webauthnRegister` — sent only when given. Source-compatible
  (defaulted).

### Changed

- A management request carrying `current_password` is no longer re-sent by the §9
  refresh-then-retry after a `401` (§5.2 rule 4): a wrong password is one request and one
  lockout count.
- `Scripts/gen_management.py`: `STEP_UP_BODY_OPS` gives the two `untyped`-body MFA operations
  their optional step-up body (the generator otherwise emits no body for `untyped`).
- Documentation only (contract 1.74 (f)–(i)): a sign-in refused for any account status is
  `401` "invalid credentials" — do not infer an account's status from a sign-in error.

- CI: the docs workflow now publishes to `gh-pages` from a job under the `docs` environment, so required reviewers and a `v*` deployment-tag rule configured in repository settings gate the force-push (O-6).
- Contract 1.72: re-vendored `CONTRACT.md`. §12.8 now binds the Go SDK's login glue; no new rule, no
  new operation.
- Contract 1.73: re-vendored `CONTRACT.md`. §6.3 adds the TLS 1.3 minimum (implemented, see
  Security; recorded in §34.17); no new operation.

### Security

- **TLS 1.3 minimum (CONTRACT.md §6.3, contract 1.73).** Every connection the SDK opens — REST,
  the JWKS, discovery and revocation-feed fetches, and §6.1 mTLS — now refuses TLS 1.2 and older,
  set per client on the SDK's own `TLSConfiguration`, with no opt-out. **Behaviour change:** a
  TLS 1.2-only hop between the SDK and AXIAM now fails the handshake with `AxiamError.network`.
- CI: the docs workflow grants `contents: write` only to the job that publishes to `gh-pages`;
  the workflow default is now `contents: read` (Sonar githubactions:S8233).
- Guards: apply the CONTRACT §3a double-submit CSRF check (N12, N21). A credential taken from the
  `axiam_access` cookie on a request whose method is not `GET`, `HEAD` or `OPTIONS` is now refused
  with `AuthzError` (403) unless `X-CSRF-Token` equals the `axiam_csrf` cookie (constant-time),
  before verification and before any authorization call, for `requireAuth`, `requireAccess`,
  `requireRole`, `requireScope` and `AxiamRequestAuthenticator.authenticate`. `Authorization:
  Bearer` is exempt. **Behaviour change:** a cookie-only request through a context built without a
  method is treated as state-changing and refused; pass the request method.
- **The OPAQUE library is never handed to `dlopen` by bare or relative name on Apple platforms
  (SB-31, audit lead N26).** With `AXIAM_OPAQUE_LIBRARY` unset, the loader passed
  `libaxiam_opaque_ffi.dylib` as a leaf name, leaving dyld's search — which may include the working
  directory — to pick the image that later receives the password. On Apple platforms the only
  default is now `libaxiam_opaque_ffi.dylib` beside the image that holds this SDK, by absolute path;
  with neither that file nor the variable, OPAQUE reports unavailable. Linux keeps the loader's
  search, which reads the working directory only through an empty or relative `LD_LIBRARY_PATH`
  element (refused, below) or a relative `DT_RUNPATH`/`DT_RPATH` in the host binary (the deployer's).
- **Linux: an `LD_LIBRARY_PATH` with an empty or relative element is refused** when
  `AXIAM_OPAQUE_LIBRARY` is unset (wave-7 review): the loader reads such an element as the working
  directory, so the bare name could find a planted library. OPAQUE then reports unavailable, naming
  both variables.
- **Guard (wave-7 review):** the §3a safe-method test is exact and case-sensitive (`get` is
  state-changing); the Apple SDK-directory helper refuses a non-absolute `dli_fname`.
- **`AXIAM_OPAQUE_LIBRARY` must be an absolute path** on every platform. A relative value was
  resolved against the working directory; it is now refused and OPAQUE reports unavailable.
  **Upgrade note (Apple platforms):** a library installed only on dyld's default search path (for
  example `/usr/local/lib`) is no longer found; set the variable to its absolute path.

### Added

- `AxiamRequestContext.method` (additive `method:` initialiser parameter, default `nil`).

## [1.6.0] - 2026-12-16

### Changed

- Maintenance release — no notable changes since v1.5.7.

## [1.5.7] - 2026-12-15

### Changed

- re-sync CONTRACT.md, openapi.json and the management registry

## [1.5.6] - 2026-12-10

### Changed

- Maintenance release — no notable changes since v1.5.5.

## [1.5.5] - 2026-12-10

### Changed

- Maintenance release — no notable changes since v1.5.1.

## [1.5.1] - 2026-12-07

### Added

- Contract 1.70 (CONTRACT.md §6.2, post-quantum key exchange): the REST transport offers the
  hybrid group `X25519MLKEM768` first, then X25519, P-256 and P-384, set on the TLS
  configuration of each client the SDK builds (never process-wide). The hybrid group is never
  required: a classical-only server is reached as before.
- `AxiamClient.postQuantumKexAvailable` (`PostQuantumKexAvailability`, one member, `rest`):
  derived from the client's TLS configuration and the swift-nio-ssl linked into the build, no
  network I/O; `false` for a transport the SDK did not build. Covered by loopback handshakes
  against a hybrid-only and an X25519-only swift-nio-ssl server, with and without a §6.1 client
  certificate, and a no-global-state check.

- Implement contract 1.70 §6.2 — post-quantum key exchange

### Changed

- re-sync CONTRACT.md at contract version 1.71

- re-sync CONTRACT.md with all eleven §6.2 posture rows

## [1.5.0] - 2026-12-06

### Added

- Contract 1.71 (CONTRACT.md §34.15, ECDSA P-384 and P-521 keys): `KeyAlgorithm.ecdsaP384` and
  `KeyAlgorithm.ecdsaP521`, regenerated from the re-vendored `openapi.json` and
  `management-registry.json`. `key_algorithm` decodes open, as `CertificateType` does: an
  unrecognised value reads `.unknown` rather than failing the response, and is never re-sent.
  `EcdsaP384` is the value for a `Server` certificate a browser will validate (browsers refuse
  Ed25519 and P-521 TLS leaves).
- §6.1: a PEM PKCS#8 P-384 or P-521 client key loads and is presented; covered by a mutual-TLS
  handshake test per curve, with the test PKI generated by `openssl` at run time.

- Implement contract 1.71 §34.15 — ECDSA P-384 and P-521 keys

### Fixed

- The TLS configuration now accepts `ecdsa_secp521r1_sha512` from the server (BoringSSL's
  default list plus P-521, set per client), so a server presenting a P-521 certificate — which
  AXIAM issues from contract 1.71 — completes the handshake (§34.15 (e)).
- The TLS configuration also accepts `ed25519` from the server (appended to the same per-client
  list), so a server presenting an Ed25519 certificate — the server's own default PKI — completes
  the handshake; BoringSSL's default list omits it. Covered by a loopback handshake against an
  Ed25519 server leaf under an Ed25519 CA.

- Accept Ed25519 server signatures

## [1.4.2] - 2026-12-05

### Changed

- Maintenance release — no notable changes since v1.4.1.

## [1.4.1] - 2026-12-05

### Changed

- Maintenance release — no notable changes since v1.4.0.

## [1.4.0] - 2026-11-28

Conforms to contract 1.69.

### Fixed

- Review follow-ups for the tenant-normalised refresh key (#95)

- Normalise the tenant in the oidc_refresh flight key (#95)

- OI-42 follow-up, readings 7 to 9 (axiam#883)

- OI-42 review round 1 (axiam#883)

- Clamp JWKS cache TTL to 300 s, pin bounded stale-if-error (OI-42, axiam#883)

- re-check the stale bound after the fetch, document it (OI wave B, round 3)

- Bound the stale JWKS fallback (OI wave B, round 3)

- JWKS failure no longer refuses held keys, gated in-flight test, 11(e)/(f) labels (OI wave B, round 2)

- Rule 11(e)/(f) docs, rule 11(g) tests, JWKS failure rate-limit, fail-closed payload parse (OI wave B, round 1)

- Rule 11 refuses purpose:null, unknown-kid cooldown, logout kid, roles/scope (OI-20, #91, axiam#880)

- Enforce access-token rules 10-12 in the guard (SA-30, N14)

### Security

- **Rule 11 now refuses `"purpose": null`** (SWI-R1-1, CONTRACT.md section 10.1). Presence of `purpose` is read
  from the verified payload, not from a decoded optional that reads `null` as absent.
- **Unknown-`kid` re-fetch with a cooldown** (CONTRACT.md section 12.4 rule 2; O-1). `JwksVerifier` re-fetches the JWKS once
  per 60 s window when a token names a `kid` it does not hold, so a key rotation is accepted without waiting out
  the 300 s cache; further unknown `kid`s in the window are refused with no network call. A kid-less token is
  still refused without a fetch. The doc comment that claimed this behaviour now describes code that has it.
- **A failed or empty JWKS fetch is rate-limited** (CONTRACT.md section 12.4 rule 2). An unavailable JWKS endpoint
  costs one fetch per 60 s window rather than one per presented token. While the failure is inside its window the
  keys already held keep verifying tokens (only the network call is throttled), and a throttled fetch does not
  open an unknown-`kid` window. A cold cache with no keys refuses tokens until the window passes.
- **The stale-JWKS fallback is bounded** (CONTRACT.md section 12.4 rule 2). While refreshes fail, the held keys serve
  only while at most 600 s old (300 s cache TTL plus 300 s); past that tokens are refused with the recorded
  failure, so a key removed upstream cannot keep verifying for as long as the JWKS fetch is blocked.
- **The JWKS cache TTL is clamped to at most 300 s; the stale-if-error conformance test is added** (CONTRACT.md 1.69,
  section 12.4 rule 2; D-10, #883). `JwksVerifier`'s `cacheTTL` is clamped down to 300 s (a smaller value is honoured), so
  the refresh interval and the TTL + 300 s stale bound cannot be stretched. `cacheTTL` is an internal initializer
  parameter that `AxiamConfig` does not expose, so no `config_clamped` event is due. The stale margin is a fixed 300 s
  (no longer a parameter), and only a `200` counts as a successful JWKS fetch (a `203` or `206` is a failed refresh).
  The held-keys behaviour (never replaced or discarded by a failed or empty refresh, anchor moved only by a
  successful fetch, refused past TTL + 300 s, an unknown-`kid` refresh that fails never extends the window)
  already conformed and is pinned by `JwksStaleIfErrorTests`. Swift has no AMQP transport, so rule items A to C do not apply.
- **JWKS refresh hardening** (CONTRACT.md section 12.4 rule 2, settled readings 7 to 9; #883). Verification no longer waits
  for a refresh while keys inside TTL + 300 s are held: the single-flight fetch is started and the held keys answer at
  once, and the flight records its own outcome (cache, anchor, failure) whether or not anyone awaits it. The JWKS fetch
  has a total deadline (`requestTimeout`) covering the body read, not only the response head, so a dripped body cannot
  hold the flight, and the body is capped at 1 MiB (`HTTPTransport` gains an `execute(_:timeout:maxBodyBytes:)`
  requirement with a default, enforced by the AsyncHTTPClient transport; other requests keep their 32 MiB cap). A clock
  stepped back is handled: a negative age never trusts held keys and makes a refresh due, and a cooldown window whose
  start is in the future is over.
- **Back-channel logout token selected by `kid`** (CONTRACT.md 1.69, section 12.7.3 rule 1; #880, O-2). A server-shaped token
  (header exactly `alg`, `typ: logout+jwt`, `kid`) verifies against a two-key JWKS; a kid-less or unknown-`kid`
  token is refused as `unknown_kid` (also on the ID-token path). A logout token from a server older than 1.69 has
  no `kid` and is refused, as before. Rules 10 and 11 stay off the logout and ID-token paths.

- The guard now refuses anything that is not an access token (CONTRACT.md 1.68 section 10.1 rules 10-12; N14).
  A token whose header `typ` is present and not `at+jwt` (case-insensitive, `application/` prefix allowed)
  is refused, as is one whose claims carry `purpose` (the MFA challenge, MFA setup and WebAuthn state tokens),
  and a header with no `kid` stays refused (there is no single-key fallback). A token with no `typ` still verifies.
  The checks apply to the access-token path only; the ID-token, logout-token and SSF paths are unchanged.

### Added

- `AuditLogEntry.organizationID` (`organization_id`, set on system-partition rows the server could attribute;
  SA-02), from the regenerated model (SWI-R1-3).
- `AxiamGuards.requireScope(_:)` (CONTRACT.md section 11.2 rule 11(d); O-3): local check of the `scope` claim, split on
  single spaces, exact entries, at least one must match, 403 when absent or not a string.
- `AxiamUser.rolesClaimPresent` and `AxiamUser.scopes` (section 11.2 rule 11(b); O-3): an absent `roles` claim is
  distinguishable from `[]`, and the granted scopes are a member separate from `roles`. Additive; `roles` still
  reads `[]` for both.

### Changed

- `requireRole` now answers 403 for a token with no `roles` claim or one that is not an array of strings
  (previously a non-array `roles` failed the claims decode and answered 401).
- README states conformance to contract 1.69 and documents all twelve guard rules (SWI-R1-2).
- Tests: ID-token fixtures carry `typ: JWT` and logout-token fixtures `typ: logout+jwt`, and every rule 10-12
  negative asserts the reason it was refused for (SWI-R1-4, SWI-R1-5).
- Vendored `CONTRACT.md` re-synced to 1.69 (typed event consumer, byte-order-mark refusal, bounded JWKS
  stale-if-error and the wire-form clarification; axiam#883).

- Capture the configuration explicitly in the refresh window test (#95)

- re-vendor CONTRACT.md 1.69 (§9 rule 7: oidc_refresh single-flight per tenant and token)

- Bound every wait in the refresh-key tests (#95)

- re-vendor CONTRACT.md after the server merged ilpanich/axiam#893

- re-vendor CONTRACT.md 1.69 (typed consume, BOM refusal, bounded JWKS stale-if-error; axiam#883)

- re-vendor CONTRACT.md 1.69 wire-form clarification (axiam#883)

- re-vendor CONTRACT.md for the contract 1.69 §8 correction

- re-vendor CONTRACT.md, openapi.json and the management registry

### Changed (migration note)

- **Behaviour change for integrators of AXIAM servers older than 1.67:** their access tokens carry `typ: JWT`
  and are now refused by the guard, as the 1.67 server itself refuses them by default. Holders refresh (at most
  one access-token lifetime, 15 minutes by default). Upgrade the server first, or accept one refresh cycle.
- Vendored `CONTRACT.md`, `openapi.json`, `proto/` and `management-registry.json` re-synced to contract 1.68.

## [1.3.1] - 2026-11-11

### Changed

- Bump actions/checkout from 4.4.0 to 7.0.1

- Bump actions/upload-artifact from 4.6.2 to 7.0.2

- Potential fix for code scanning alert no. 1: Workflow does not contain permissions

- Potential fix for code scanning alert no. 5: Workflow does not contain permissions

- Configure Dependabot ecosystems and least-privilege workflow tokens

- Potential fix for code scanning alert no. 2: Workflow does not contain permissions

- Potential fix for code scanning alert no. 3: Workflow does not contain permissions

- Potential fix for code scanning alert no. 4: Workflow does not contain permissions

- Potential fix for code scanning alert no. 6: Workflow does not contain permissions

- Fix formatting in dependabot.yml

## [1.3.0] - 2026-11-08

### Changed

- Maintenance release — no notable changes since v1.2.5.

## [1.2.5] - 2026-11-06

### Changed

- re-vendor openapi.json and the management registry (axiam 1.2.3)

## [1.2.2] - 2026-11-04

Contract 1.66 (post-1.2.0 sign-in hardening, §34.10). `CONTRACT.md`, `openapi.json` and
`management-registry.json` re-vendored byte for byte from `ilpanich/axiam` `5f9d079`; `proto/` is
unchanged. **No API change**: the registry moves only its `spec_digest`, and
`Scripts/gen_management.py --check` reports the §27 surface current. The optional
`reauthenticate` start input (§12.1 rule 12c) is not exposed.

### Fixed

- **The `oidcRefresh` single-flight key normalises the tenant** (CONTRACT.md section 9 rule 7, #95).
  The key digest took `tenantID ?? config.tenantID` as spelled, so the same tenant in upper and lower case
  (or explicit versus the client default) made two flights and two wire calls with one rotating refresh token,
  a replay that ends the session under contract 1.65. The resolved tenant now enters the key as the
  lower-case hyphenated UUID, validated before keying: an invalid tenant is refused with no
  request of any kind (it no longer costs a discovery fetch first), and cannot collide with a valid key.

- **The federated starts now keep the §12.1 rule 12b binding cookie** (contract 1.66, #837).
  `ssoStart` and `ssoStartOauth2` reached the server through `oidcJSONPost` → `umaSendAbsolute`,
  which neither stores nor presents a cookie, so the `__Host-axiam_fed_bind` / `axiam_fed_bind`
  cookie the start sets never reached the §4 jar, and against a 1.66 server every
  `ssoComplete` / `ssoCompleteOauth2` / `ssoCompleteHandoff` would be refused with `401`. Both now
  go through `federationSessionPost` (`rawSend`), the path the three completions already take: the
  start's `Set-Cookie` lands in the jar, and a binding the jar already holds is presented. Start and
  complete one sign-in through the same `AxiamClient`. Found by the rule 12b confirmation test,
  `Contract166FederatedBindingTests`: the start's cookie is presented on the following
  `ssoComplete` from the same client, and absent from a second client's.

Contract 1.65 (the 1.2.0 platform release). Additive; nothing here changes the behaviour of a
call that did not use it, and the release number is the maintainer's.

- Contract 1.65 review findings (C165-04, -08, -11, -14, -17)

### Added

- **Native sign-in with a provider ID token** (contract 1.65, CONTRACT.md §37).
  `AxiamClient.loginWithProviderIdToken(provider:idToken:nonce:scopes:resource:tenantID:configuration:)`
  — one `POST /oauth2/token` with `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`,
  returning the ordinary `OidcTokenSet`. The raw nonce is sent byte for byte; `openid` is never
  added; empty `provider`, `idToken` or `nonce` and a slug-only client are refused with no request;
  the call is never retried and `invalid_grant` is never refined; the provider token and the raw
  nonce are `Sensitive` and appear in no error, telemetry event or state. An `id_token` in the
  response is validated under §12.4 with the raw nonce. The set is not adopted (the posture of
  `loginClientCredentials` and `deviceLogin`).
- **`AxiamClient.nativeNonce()` and `ProviderNonce`** (§37.4): a synchronous, network-free pair —
  `raw` (`Sensitive`, 32 CSPRNG bytes, base64url without padding) and `hashed` (`SHA-256(raw)`,
  64 lower-case hex characters) — for the provider's SDK and for the call above.
- **`idpHint:` on `oidcBegin` (both overloads) and `oidcPar`** (§12.1, §26.2 rule 8): emitted as
  `axiam_idp_hint` exactly once, and in the pushed body — never the redirect URL — under PAR.
  Empty or over 256 UTF-8 bytes is refused with no URL built and no request; nothing else is
  validated. No `kc_idp_hint`.
- Regenerated (`Scripts/gen_management.py`) from the contract 1.65 registry and `openapi.json`
  1.2.0: `OAuth2Policy` (new), `SetOrgSettings` and `TenantSettingsOverride` gain
  `refreshReuseResponse` (the new `RefreshReuseResponse` open enum, `revoke_session` | `refuse`);
  `CreateOAuth2ClientRequest`, `UpdateOAuth2ClientRequest` and `OAuth2ClientResponse` gain
  `defaultIdp`; the create/update/response models of a federation configuration gain `nativeLogin`
  (new `NativeLoginTrustRequest` / `NativeLoginTrustResponse`). `TokenRequest.provider` / `idToken` /
  `nonce` and `PushedAuthorizationRequest.axiamIdpHint` are wire schemas this SDK does not model —
  `loginWithProviderIdToken` and `oidcPar(idpHint:)` are their surface. The registry still has 202
  operations in 29 namespaces. `settings.setOrg` is a `replace` (§27.4 rule 5) and this SDK has no
  composed read-modify-write form for it: a `SetOrgSettings` built without `refreshReuseResponse`
  moves an organization that was on `refuse` back to `revoke_session` (the stricter direction),
  so pass the value you read.

- Native sign-in with a provider ID token and idp_hint (contract 1.65 §37)

### Changed

- **`oidcRefresh` is now single-flight** (§9, §12.1: "MUST be governed by a §9-conformant
  single-flight guard"). A burst of concurrent calls with the same refresh token makes one wire
  call and shares its outcome with every caller; previously each caller made its own, which for a
  single-use rotating token is a replay. A call starting after the first has settled makes its own
  request. No signature changed. The new §9 confirmation test (`400 invalid_grant`, a burst of
  eight, one wire call) is `Contract165NativeSignInTests`.
- **Behaviour you may observe from the server, no SDK change needed:** a replayed refresh token is
  still answered `400 invalid_grant`, and by default (`oauth2.refresh_reuse_response =
  revoke_session`) it now also ends the session server-side and revokes every refresh token under
  it, the legitimate successor included. `invalid_grant` on `oidcRefresh` means re-authorize;
  never retry it with the same token. An organization can set `refuse` to keep the old behaviour.
- **Server floor (D-N33):** federation-config admin calls (`federation.create_config`,
  `get_config`, `list_configs`, `update_config`) of this 1.2-line SDK need an AXIAM server
  **1.2.0 or later**: `FederationConfigResponse.nativeLogin` is required from 1.2.0, and a
  response from an older server fails to decode (a `NetworkError`, "Failed to decode response
  body").
- `oidcPar` pushes the `axiam_idp_hint` the begin URL carries when its own `idpHint` argument is
  `nil`, so `oidcBegin(idpHint: "x")` followed by `oidcPar(request:)` no longer loses the hint; the
  argument wins when both are set, and exactly one value is pushed (§26.2 rule 8, D-N36). The
  redirect URL is unchanged.
- A `3xx` answer to a `POST` to an `/oauth2/*` endpoint is now a `NetworkError` (§12.1 rule 3,
  §37.2 rule 12). The transport never followed a redirect, so no form was ever re-sent; this makes
  the refusal explicit and stops the `3xx` from falling through to the generic status mapping. It
  is not retried.
- `AuthError.retryAfter` (additive, trailing defaulted initializer parameter): the `Retry-After` of
  a `429` OAuth2 answer, in seconds, so a caller can honour the server's wait; `nil` otherwise.
- Vendored `CONTRACT.md` (1.65, as amended 2026-10-31) re-synced from axiam `d93976b`;
  `openapi.json` (1.2.0), `management-registry.json` (from `76d35d9`) and `proto/` are unchanged.

- re-vendor CONTRACT.md 1.66 as amended at ilpanich/axiam 5f9d079

- re-sync contract 1.66 and openapi.json; confirm the federated sign-in cookie binding (§12.1 rule 12b)

- re-vendor openapi.json and the management registry (logout/reset-mfa 500, D-N44)

- re-vendor openapi.json and the management registry (end_session 500, D-N42)

- re-vendor contract 1.65, openapi 1.2.0 and the management registry

### Source compatibility

- `FederationConfigResponse` gained the required `nativeLogin` (it is a non-defaulted parameter of
  the memberwise `init`): code that builds one, such as a test fixture or a mock, must supply it.
  Decoding a server's response is unaffected from server 1.2.0 (see the server floor above).
  Everything else regenerated this release is additive with defaulted parameters.

## [1.1.3] - 2026-10-29

Dependency and toolchain refresh. **The Swift floor moves from 5.9 to 6.2**, which is a
consumer-visible change: a Swift 5.9/5.10 toolchain (Xcode 15) can no longer resolve the package.
No public type, member or signature of the SDK changes.

### Changed

- **Swift floor 5.9 → 6.2** (`swift-tools-version` in `Package.swift`,
  `SupportedVersions.minimumSwiftToolsVersion`, the lower CI leg, the podspec). 6.2 is the Swift in
  Xcode 26, the oldest Xcode App Store Connect accepts since 2026-04-28, and the oldest Swift the
  current swift-crypto (5.x) and async-http-client (1.36.x) releases support. A 5.9 toolchain was
  already resolving dependency releases from 2024 (swift-nio has required 6.1 since 2.98.0).
- **Newest tested Swift 6.3 → 6.4** (`SupportedVersions.newestTestedSwift`, the upper CI leg). 6.4
  now has an official Linux image; the coverage and docs workflows move from `swift:5.10-jammy`
  to `swift:6.4-jammy` with it.
- **One manifest.** `Package@swift-6.0.swift` is removed. It existed only to carry
  `.swiftLanguageMode(.v6)` while the floor was 5.9; at a 6.2 floor `Package.swift` carries the
  setting on every target itself, and a version-specific manifest would only shadow it. Every
  target is still built in Swift 6 language mode. `VersionPolicyTests` drops the manifest-parity
  checks and now fails if any `Package@swift-*.swift` reappears, and checks that the coverage and
  docs workflow containers sit inside the supported range.
- **Dependencies** (lower bounds, `Package.swift` and the podspec): async-http-client 1.21.0 →
  1.36.2, swift-nio-ssl 2.25.0 → 2.37.5, swift-nio 2.62.0 → 2.104.0, swift-docc-plugin 1.3.0 →
  1.5.0, and swift-crypto `from: "3.2.0"` (3.x only) → `"4.0.0"..<"6.0.0"` (resolves 5.0.3).
  swift-crypto 4 and 5 change no API this SDK uses; the range follows swift-crypto's own guidance
  and matches swift-certificates'.
- **`_CryptoExtras` → `CryptoExtras`.** swift-crypto 4.0 renamed the product; the SDK and its tests
  now import the non-underscored module. The old name is a compatibility alias upstream, so
  nothing changes for consumers.
- Platforms are unchanged: macOS 13+, iOS 16+, Linux.

- Record the 6.2 floor, the 6.4 newest leg and the single manifest

- Generate DocC with the native build system on Swift 6.4

- Raise the Swift floor to 6.2, test 6.4, update dependencies

### CI

- The coverage workflow's lcov export also accepts `AxiamSDKTests.so`, the test object
  swiftbuild (SwiftPM's default build system since Swift 6.4) emits in place of an `.xctest`, and
  fails with a message if it finds neither. The 92% line-coverage floor is unchanged (95.20%
  locally on 6.4.1).
- The docs workflow builds DocC with `--build-system native`: under swiftbuild the DocC plugin's
  symbol extraction fails in swift-nio-extras' bundled zlib headers.

### Fixed

- An unused `verified` binding in id_token validation that Swift 6.4 reports as a warning. Only
  the verifier's throw was ever used; behaviour is unchanged.

- Drop the unused id_token verification binding Swift 6.4 warns on

## [1.1.2] - 2026-10-23

Contract 1.64 (§34.8, the 1.1.2 release). **No source-breaking change in this SDK**, so this is a
patch release under the repository's rule: no public type, member or signature changes, and the
one behaviour change (item (b)) turns an error the device loop used to raise into a wait. The
contract adds no operation (202 in 29 namespaces). `CONTRACT.md` is re-vendored byte for byte from
ilpanich/axiam `b3f8687` (contract 1.64 as amended twice on 2026-10-23; branch
`claude/release-1.1.2-w7`),
`openapi.json` and `management-registry.json` from `356a6da` (platform PR #793 merge); `proto/` and
`opaque-test-vectors.json` are unchanged; `Scripts/gen_management.py --check` finds the committed §27 surface current. The
README states conformance at contract 1.64.

- **Item (b)** (§14.2 rule 9, last paragraph; §14.6): a `429 rate_limit_exceeded` on a poll is no
  longer terminal in `deviceLogin`. The loop waits `Retry-After` (a minimum: the wait is the longer
  of the interval and the header; capped by the deadline check, so a wait past `expires_in` raises
  `expired_token` at once and sends nothing after it), counts that wait as one interval, does not
  raise the interval, and polls again. The single `devicePoll` call is unchanged and still throws
  the `rate_limit_exceeded` `AuthError`. The wait goes through the client's existing sleep seam, so
  the new tests (`Contract164DeviceGrantRateLimitTests`) assert the recorded schedule, not a
  stopwatch. The 1.63 §14.6 tests are unchanged.
- **Contract 1.64 (amended): the status decides on a device poll** (§14.2 rules 6 and 9;
  C164-03, C164-04, C164-17). Behaviour changes, none of them a signature change:
  - A `5xx` on a poll is a transport failure whatever its body. `500 {"error":"server_error"}`
    used to end `deviceLogin` with a terminal `AuthError`; it now keeps polling at the unchanged
    interval. A single `devicePoll` that meets a `5xx` throws the §2 `NetworkError` (with its
    `statusCode`) where it threw an `AuthError` with `oauthError == "server_error"` for a `5xx`
    carrying an OAuth body; a caller driving its own loop should treat both as "keep going".
  - Any `429` on a poll is the rule-9 wait. `429 {"error":"slow_down"}` no longer raises the
    interval, and a bodiless `429` (a proxy's) honours its `Retry-After` as a floor. A single
    `devicePoll` throws a `429` with an OAuth body as `rate_limit_exceeded`, and one without as
    the §2 `NetworkError` with `statusCode: 429`.
- **C164-25 / C164-33** (addendum round 1): a `5xx` or transport failure on the device poll is
  now retried **inside the attempt** under §16 (three attempts in all, 200 ms base, full jitter,
  `Retry-After` a floor, a `retry` telemetry event per retry; off with `retryEnabled: false`),
  as §14.2 rule 6 and §16.2 require; before, the poll was one request and only the loop's next
  interval retried it. A `429` is never retried inside the poll (it is rule 9's wait), and an
  in-poll wait that would pass the `expires_in` deadline is not taken. A single `devicePoll`
  therefore makes up to three requests on a `5xx`. A single `devicePoll` on a `429 slow_down` is
  covered by a test (it surfaces `rate_limit_exceeded`). The README's §16 text lists the poll.
- **C164-38 / C164-41** (addendum round 2; tests, and one behaviour): transport failures on the
  device poll are covered like 5xx (two failures then a `200` is three requests and the tokens;
  three exhaust the cap; retry off is one request per poll; inside `deviceLogin` they complete
  within one interval). `deviceLogin` is tested to pass its deadline into the poll (an in-poll
  wait past `expires_in` is not taken, no `retry` event), a bodiless `429` is tested to be one
  request with no in-poll retry, and a single `devicePoll` on one throws `NetworkError(429)`.
  Behaviour: a `5xx`'s `Retry-After` is no longer dropped when §16's budget is spent or the
  deadline refused an in-poll wait; it is the floor of `deviceLogin`'s next wait (which ends the
  grant with `expired_token` at once if that wait would pass the deadline), as a `429`'s already
  was.
- **C164-43** (addendum round 3; §33.7 rule 5, §34.2 P10, §33.8 test 7; pre-existing): the §16
  retry inside the poll that `cibaAwait` makes no longer waits past the request's deadline. With
  `expires_in` 30 and every poll answered `503` + `Retry-After: 120`, requests used to go at 125 s
  and 245 s; now one goes at the first interval, no retry is slept, and `expired_token` is raised
  at once. `cibaAwait` passes its deadline and its injected clock into the poll's retry, and a
  `5xx` or `429`'s `Retry-After` is the floor of the loop's next wait (as for the device grant). A
  bare `cibaPoll` has no deadline and keeps §16's bounded budget. No public signature changes.
- **C164-54** (addendum round 4; text and test strength, no behaviour change): the `cibaAwait`
  doc comment and the README's CIBA paragraph now say that the next wait is the interval or the
  answer's `Retry-After`, whichever is longer, and that a §16 or loop wait that would reach
  `receivedAt + expiresIn` is never taken (`expired_token` at once, §34.2 P10). New tests pin
  the two surviving mutants: a `429 rate_limit_exceeded` + `Retry-After` is the floor of the
  loop's wait (`[5, 20]`), and a wait that lands exactly on the deadline is not taken.
- **C164-14** (review of this PR): the adopted-device-bearer run of
  `Contract162Oauth2NoSessionCredentialTests` now ends with the management `POST` control and
  asserts `Authorization: Bearer …`.
- **Item (c)** (the refusal at `plan` names the member, and the value where the SDK keeps it): no
  port. §34.8 lists Swift among the SDKs with a text-less `Unknown`, but this SDK's
  `ProfileRead` keeps the wire text of both open-enum members, so the refusal names the member
  **and** the server's value, which the relaxed wording allows.
- Items (a), (d) to (j) are informative and need no SDK change.
- **C163-08** (issue #77): `Contract162Oauth2NoSessionCredentialTests` now sets
  `Set-Cookie: axiam_csrf=…` on the login mock and, after the `/oauth2/*` calls, sends a
  management `POST` (`groups.create`) asserted to carry the session `Cookie` (both cookies) and
  `X-CSRF-Token`, so the absence asserted on `/oauth2/*` cannot pass for want of a session.
- **C163-18** (issue #77): the README install snippets state the current version, 1.1.2
  (`AxiamSDK.podspec` too).

## [1.1.1] - 2026-10-20

Contract 1.63 (§34.7, the 1.1.1 release). **No source-breaking change in this SDK.**
`CONTRACT.md`, `openapi.json` and `management-registry.json` are re-vendored byte for byte from
ilpanich/axiam `d919ba0cc` (branch `claude/release-1.1.1`; `proto/` and `opaque-test-vectors.json`
are unchanged) and the §27 surface regenerated with `Scripts/gen_management.py` (doc comments
only; no new operation). The README states conformance at contract 1.63.

- **Item (a)** (`/oauth2/*` carries no `axiam_*` session cookie and no `X-CSRF-Token`; §6.1
  rule 11, §12.1 rule 3): already withheld here. The §14.6 test is
  `Contract162Oauth2NoSessionCredentialTests` (a login session holding the cookie and CSRF token,
  then device authorization, device poll, token request, introspection and revocation: none of
  `Authorization`, `Cookie`, `X-CSRF-Token` is sent).
- **`DeviceAuthorizationRequest.client_id`** is now optional in `openapi.json`; this SDK does not
  model that request body (the device grant builds the form itself), so nothing changes.
- **Issue #75 (C162-17):** the doc comment of `SsfStreamInput.changing(_:_:)` states that an
  `eventsRequested` set to exactly the value read is treated as not named and is cut to the new
  `eventsAllowed`, unlike §32.2 read literally; the behaviour is unchanged.
- §21.7.4: this SDK verifies DPoP proofs but generates none, so the key-retention and terminal
  `invalid_grant` duty does not apply.
- (b) and (c) do not apply (Swift ships no AMQP producer; (b) is for Java, Kotlin and C).
- **C162-07 / C163-02 (§27.6.2 item 4):** `plan` (and so `apply`) now refuses, before any write, a
  profile update that would carry a `termination_action` or `service_type` this SDK does not know
  (the manifest leaves it unstated, the server returned a value outside the spec) — it raised
  only inside `apply`, from the generated `encode(to:)`, after earlier writes. The error is
  `AxiamError.network` with `statusCode: 400`, `isValidation: true`, naming the member and the
  server's value. The profile list is read through a wrapper that keeps the wire text of both
  members. Stating the member, or nothing differing, is unchanged.

## [1.1.0] - 2026-10-16

Contract 1.62 (§34.6, the 1.1.0 release) on top of contract 1.61 (§34.5, the fields of the
never-tagged 1.0.1, merged into this release): every change is additive, and **there is no
source-breaking change in this SDK**. `CONTRACT.md`, `openapi.json` and
`management-registry.json` are re-vendored from ilpanich/axiam `e8722b668` (branch
`claude/release-1.1.0`; `proto/` and `opaque-test-vectors.json` are unchanged) and the §27 surface
regenerated with `Scripts/gen_management.py` — 202 operations in 29 namespaces. (Contract 1.61's
fields were first vendored from ilpanich/axiam `058d8e0`, branch `claude/release-1.0.1`, with no new
operation, no changed status code and no breaking change; that section is merged here.) The README states
conformance at contract 1.62 and its SemVer promise now says that a contract record may add a
member or widen a type in a minor release, and that a removal waits for 2.0.0.

The 1.62 items that name the Swift SDK and where each landed: **(l)** the `network` namespace,
**(n), (u), (v), (w)** `network` in the §27.6 manifest, **(m), (t)** the device grant's client
authentication, **(e), (h)** the SSF change-taking form and the `updateStream` call-site text.
**(f), (g), (i)** needed no change: an assigned `nil` on `userID` or `expectedUpdatedAt` was
already "none" (the key is omitted, `null` never sent), `SsfStream.updatedAt` is already the
server's own string (this SDK's models hold timestamps as `String`), and the request `userID` was
already an untyped `String?` since 1.61. **(a)–(d), (j), (k), (o)–(s)** are informative or
contract-side, with no SDK work.

### Added

- **The `network` management namespace** (contract 1.62, §36, item (l)): twelve operations on
  `client.network` — `listSegments`, `createSegment`, `getSegment`, `replaceSegment`,
  `deleteSegment`, `listProfiles`, `createProfile`, `getProfile`, `replaceProfile`,
  `deleteProfile`, `getPolicy` and `replacePolicy` — with the models `NetworkSegmentResponse`,
  `NetworkReplyProfile`, `NetworkReplyProfileInput`, `NetworkPolicyResponse`, the create and
  replace requests, and the open enums `NetworkSegmentKind`, `RadiusTerminationAction` and
  `RadiusServiceType`; both lists have their `…All(page:)` auto-pager, `listSegments` carrying
  `site`. The decision route `POST /api/v1/network/decide` is not SDK work and has no method
  (§27.0, §36.11).
- `AuthzError.reasonCode`: the `reason_code` a `409` of a management write carried
  (`stale_version`, `strands_profile`, `has_children`, `site_gone`, `duplicate_name`,
  `duplicate_vlan`, `duplicate_rank`, `profile_exists`, `other`) verbatim — the vocabulary is
  open — and `nil` when the server omits it or for any status but `409` (§36.3 rule 2, §36.4).
- **`network` in the declarative manifest** (§27.6.2, items (n), (u), (v), (w)):
  `Manifest(entities:network:)` with `NetworkManifest`, `NetworkSegmentSpec`, `NetworkProfileSpec`,
  `NetworkPolicySpec` and `NetworkMember` (`.unstated` / `.null` / `.value`), the `Declare`
  factories, and `ManagementPlan.networkChanges` / `pendingNetwork` and the `ApplyReport`
  members `appliedNetwork`, `failedNetwork`, `networkFailure`, `networkFailureError`,
  `networkFailureReasonCode` and `remainingNetwork`. A segment is keyed by site + kind (the wire
  spelling `access` | `quarantine`) + name, a profile by its segment, the policy is a singleton;
  the order is the policy, the segments, the profiles. `plan` judges every stated member on the
  read (a profile's *effective*, clamped timeout; `filter_ids` as a set) and refuses a
  duplicate natural key, a repeated Filter-Id and a dangling profile with zero wire calls;
  `apply` builds each version-conditional `replace_*` from the read (a stated null is left out of
  the body), sends the segment write's response version as a profile's `segment_version`, never
  retries, and stops at a `409` (with its `reason_code`) or at the server's `403` for a stated
  timeout above the cap. This SDK's manifest has no pruning, so §27.6.2 item 6 is not offered.
- **`SsfStreamInput.changing(_:_:)`**, the change-taking read-modify-write form (§32.2, item
  (e)): it sends `eventsRequested` and `expectedUpdatedAt` as read and cuts `eventsRequested` to
  the new `eventsAllowed`. The plain converter `init(copying:)` stays, and its documentation names
  the caller's duty to cut.
- `userID` (`user_id`, `String?`) on `Certificate` and `GeneratedCertificate`: a UUID, `null`
  and an absent member (a server before 1.0.1) decode, the last two as `nil`, "no account
  named" — never coalesced or synthesised. Contract 1.61, §27.11 rule 5.
- `userID` on `CreateCertificateRequest` and `SignCertificateCsrRequest`, sent exactly as set
  and omitted (never `null`) when `nil`. Contract 1.61, §27.11 rule 5.
- `expectedUpdatedAt` (`expected_updated_at`) on `SsfStreamInput` (update only; sent as the
  string given, omitted when `nil`). Contract 1.61, §32.2.

### Changed

- **Contract 1.62 corrections re-vendored** (the 1.1.0 fix pass): `CONTRACT.md`,
  `openapi.json` (version `1.1.0`, digest
  `sha256:7c3a5091d9d515b1aa3e157e74d342faf64a2c88e735f3c873b66951b3fac8a1`) and
  `management-registry.json` now come from axiam `e8722b668`; `proto/` is unchanged and
  `Scripts/gen_management.py --check` is clean. The README's conformance statement names §36 in
  the form the contract's Conformance Statement gives and states that manifest pruning is not
  offered in any namespace (§27.10). No SDK source changed; a regression test pins that no
  session or adopted credential reaches an `/oauth2/*` request.
- **`deviceAuthorize` sends the client's credential** (§14.1 rule 2, items (m) and (t)). A client
  configured with `oidcClientSecret` sends it as `client_secret` in the form body at
  `deviceAuthorize` — it already did at `devicePoll` — never as `Authorization: Basic`,
  whichever of `client_secret_post` and `client_secret_basic` it is registered for. A public
  client (no secret, no certificate) still sends `client_id` only and is not refused client-side;
  an mTLS client presents its §6.1 certificate and sends no secret. *Behaviour, not source:* a
  confidential client that relied on 1.0.x not sending its secret here, against a server that
  refused it, now authenticates, as the 1.1.0 server requires. This SDK generates no
  `private_key_jwt` assertion (§21.8) and no DPoP proof (§21.9), so a client registered for
  either cannot be driven through the device grant from here; its poll is refused `401
  invalid_client` and surfaces as an `AuthError` with that `oauthError`, once, with no §9 refresh.
- The documentation of `ssf.updateStream` states the three meanings of `eventsRequested` (absent
  resets, `[]` is none, a list is stored as given and refused `400` outside `eventsAllowed`) and
  the caller's duty with the plain converter (§32.2, item (h)). A raw API client is bound by the
  same meaning.
- `SsfStreamInput(copying:)` also sets `expectedUpdatedAt` to the read's `updatedAt`, verbatim,
  and keeps the `eventsRequested` it read (`[]` as `[]`, never omitted), so an edit built from
  a read can neither silently overwrite a write that landed since (a `409`, not retried) nor
  widen what the receiver narrowed. Contract 1.61, §32.2, §32.3 rule 4, §32.8 test 1.
- `CibaPendingList.total_pending` and `truncated` (§33.3 rule 16) are not modelled: this SDK
  generates the models a registry operation reaches, and none returns the console's
  pending-request list (contract 1.62 item (d): "not modelled" is conformant).
- The package version is **1.1.0** (`AxiamSDK.podspec`, the README's install lines).

### Tests

- `NetworkManagementTests` (§36.8's five tests), `NetworkManifestTests` (§27.9 "Manifest,
  `network`"), `Contract162DeviceGrantTests` (§14.6 as amended: confidential, public and mTLS
  clients at both endpoints, no `Authorization` header, `client_id` on every poll, `401
  invalid_client` once), and §32.8 test 7 in `SsfManagementTests` (the cut, as read, `[]` as
  `[]`, the nine-digit `+00:00` string byte for byte, an assigned `nil`, the documentation
  check).
- `Contract161ManagementTests` (§27.11 rule 5's required test) and three cases in
  `SsfManagementTests` (§32.8 test 1's contract 1.61 assertions, the `409` that is not
  retried, and `init(copying:)`).
- `Contract162Oauth2NoSessionCredentialTests` (review finding C162-05): a client holding a login
  session (cookie and CSRF token) or an adopted device bearer sends none of `Authorization`,
  `Cookie` or `X-CSRF-Token` to any `/oauth2/*` request (device authorization, poll, introspect,
  revoke, client credentials).

## [1.0.0] - 2026-10-10

AXIAM Swift SDK 1.0.0 is the first stable release: from this version the public API follows
Semantic Versioning, and a breaking change needs a new major version. The SDK is a REST client
for Swift 5.9 and later on macOS 13+, iOS 16+ and Linux, built on AsyncHTTPClient and NIOSSL so
that custom-CA trust and client-certificate mutual TLS work on every platform. It ships no gRPC
or AMQP transport; §22 reactors run over a transport you supply. It conforms to **contract
1.60** §1–§7, §9–§13, §14, §15, §17, §19, §20, §21, §22, §23, §24, §25, §26, §27, §28, §28.12,
§29, §30, §31, §32 and §33, with §32.7 and §33.2 signed — including §6.1 mTLS and the mTLS
device login, the §23 OPAQUE login path, the §27 management API (190 operations across 28
namespaces, generated from the vendored `management-registry.json`), the §32.7 SSF receiver
helper and the §33 CIBA helpers — and to the MUST-level §16 (retry) and §18 (shutdown), which
the contract does not name. §1.1.1 / §10.3 `validate_token` / `introspect_token` are declined:
both are gRPC-only. `CONTRACT.md`, `openapi.json` and `management-registry.json` are vendored
from axiam `8df0e11`; `proto/` is unchanged.

### Breaking changes

Since `v1.0.0-beta17`:

- **A value this SDK cannot name is never sent** (contract 1.60 A4, §34.2 P12.2, R-22). The
  generated `encode(to:)` of every open management enum refuses `.unknown` locally — a
  `NetworkError` with `isValidation`, before any request — where beta17 sent `""`. Decoding is
  unchanged and still reads a value it does not know as `.unknown`. *Migration:* a
  read-modify-write of a record that carries a value newer than this SDK now throws instead of
  sending a blank; set the member to a known case before writing the record back, or catch the
  validation error.
- **Ten members of `UpdateFederationConfigRequest` are `String??`** (contract 1.60, §27.15
  note 8): `metadataURL`, `idpSigningCertPEM`, `idpMetadataSigningCertPEM`, `providerSlug`,
  `authorizationEndpoint`, `tokenEndpoint`, `userinfoEndpoint`, `appleTeamID`, `appleKeyID`
  and `buttonIcon`. `nil` is not sent and leaves the stored value; `.some(nil)` is sent as
  `null` and clears it. *Migration:* a literal or a non-optional `String` argument compiles and
  behaves as before. **A `String?` variable does not**: Swift wraps a `nil` `String?` as
  `.some(nil)`, which now clears the value. Pass `url.map { .some($0) }` to keep "unset means
  unchanged", and read the properties as `String??`.
- **`TelemetryEvent` has a new case, `ssfUnjudged(operation:count:category:)`** (§19.1,
  contract 1.60). An exhaustive `switch` over `TelemetryEvent` with no `default` arm no longer
  compiles. *Migration:* handle the case, or add `default:` so a future case is not a compile
  error either.
- **Two generated response initialisers take a new argument.** `FederationConfigResponse.init`
  takes `allowSha1Signatures:` and `NotificationRuleResponse.init` takes `windowMinutes:`;
  both members are always present on a 1.0.0 server. *Migration:* code that builds these
  responses itself — usually a test fixture — passes the value.

### Added

- **Contract 1.60's §27 members.** `windowMinutes` on `CreateNotificationRuleRequest`,
  `UpdateNotificationRuleRequest` and `NotificationRuleResponse` (§27.15 note 1): sent as given
  and never clamped to the server's 1 to 1440, omitted when unset (the server then stores 15).
  `allowSha1Signatures` and `idpMetadataSigningCertPEM` on the federation configuration's
  create, update and response models (notes 6 and 7, SAML only): sent only when set; a response
  from a server older than 1.0.0, which lacks `allow_sha1_signatures`, reads `false`.
  `expectedUpdatedAt` on `ScimTargetInput` (§31.3 rule 4): sent exactly as given, and an update
  overtaken by another administrator's write since that read is a `409` `ConflictError` that
  changes nothing. `federation.updateConfig` documents the clearing rule at its call site.
- **The §27 namespaces of contracts 1.53 – 1.58**: `directory` (§30), `saml` (§29),
  `scim_targets` (§31) and `ssf` (§32) — `{tenant_id}` defaulting from the client's tenant for
  `directory`, `saml` and `ssf` — with their call-site notes, explicit-null members
  (`UpdateDirectoryConfig.groupBaseDn` / `.groupFilter`, `SamlIdpInfo.activeCredentialID` /
  `.nextCredentialID`), `ParseSamlSpMetadata.fromURL` / `.fromXML` (both or neither is refused
  locally), `ScimTargetAuth.bearer()` / `.oauth2ClientCredentials(...)`,
  `ScimTargetScope.allUsers()` / `.groups(_:)`, and `init(copying:)` read-modify-write
  initialisers for `SamlServiceProviderInput`, `SetDirectoryConfig`, `ScimTargetInput` and
  `SsfStreamInput` (whose members are `var`). `ScimTargetInput(copying:)` sets
  `expectedUpdatedAt` from the read. `ScimTargetAuth` and `ScimTargetScope` are open unions: an
  unknown `type` decodes, and is refused locally on the way back out.
- **An auto-paging form for every paginated list** (§27.4 rule 4): `ManagementPager<Item>`, an
  `AsyncSequence`, and an `…All(page:)` twin on each of the 24 paginated operations
  (`roles.listAll()`, `saml.listServiceProvidersAll()`, `ssf.listStreamsAll()`, …) that carries
  the `search` term on every request.
- **SSF event types as open strings** (§32.2): `SsfEventType` is a `RawRepresentable` string
  with the six URIs as named constants, `allKnown` and `isKnown`. An event-type URI this SDK
  does not list decodes as itself and is sent back unchanged on `ssf.updateStream`; a URI you
  type is sent as typed and judged by the server (contract 1.60 B4 — the local refusal a 1.59
  build of `main` carried is gone). `SsfEventTypeURI` holds the URIs as strings.
- **§28.12 RFC 7592 client configuration**: `readClientRegistration`,
  `updateClientRegistration` and `deleteClientRegistration`, with `ClientRegistration` keeping
  unknown members in `extra` and its token and secret in `Sensitive`. Origin-pinned,
  bearer-only, never carrying the SDK session; update and delete are never retried.
- **§32.7 SSF receiver helper**: `SsfReceiver.verifySet` and `poll`, `SetFailureReason`
  (`AuthError.setFailureReason`, with its RFC 8935 `pushErrorCode`), `SetErr`,
  `SsfReplayStore` and `InMemorySsfReplayStore`. `poll` never keeps a `jti` it does not
  return (§34.2 P1): the SETs it judged come back in `events` and `refused`, and when a key
  fetch or the replay store fails, that SET and the rest of the batch are listed, unrecorded,
  in `SsfPollResult.unjudged` with the failure in `.interruption` — or, when nothing was
  accepted, the failure is thrown. Such a `poll` emits `TelemetryEvent.ssfUnjudged` with the
  count and the category (`keyFetch` or `replayStore`) and no `jti` (§19.1, contract 1.60).
  `SsfReceiver.keyCacheLifetime` (five minutes) bounds the key cache (§34.2 P6).
- **§33 CIBA**: `cibaInitiate`, `cibaPoll`, `cibaAwait` (with an injectable `CibaClock`) and
  `cibaHandlePing`, the §33.2 signed request via `CibaRequestSigner` under PS256, ES256 or
  EdDSA, and `AxiamError.isAccessDenied` / `.isExpiredToken` / `.oauthErrorCode`. `cibaAwait`
  retries a `5xx` on `cibaPoll` whatever its body (§34.2 P8) and ends on a failure after the
  `200` — a body that does not decode, an ID token that does not validate — rather than
  re-polling a redeemed request (P9). Its deadline is anchored at the instant the initiate
  response arrived (`CibaInitiateResponse.receivedAt`).
- **Discovery members.** `MtlsEndpointAliases.backchannelAuthenticationEndpoint` (the seventh
  alias, §21.3.1) and the four CIBA members of `OidcConfiguration`; and, from contract 1.60
  (§21.5), `revocationEndpointAuthMethodsSupported`,
  `introspectionEndpointAuthMethodsSupported`,
  `revocationEndpointAuthSigningAlgValuesSupported` and
  `introspectionEndpointAuthSigningAlgValuesSupported` — all optional, so a document from a
  server before 1.0.0 still decodes. They describe the deployment and never change how the SDK
  authenticates.

- The SSF key cache expires and counts a failed fetch; ssf_unjudged; refresh scope and the 1.60 discovery members

- Contract 1.60 §27.15 and §31 members — null clears a federation member, an older response reads allow_sha1_signatures false, expected_updated_at

- An auto-paging form for every paginated list (R-30, SW-7)

- CIBA initiation, polling and ping helpers, signed form (CONTRACT §33, §21.3.1)

- SSF stream management tests and the receiver helper (CONTRACT §32, §32.7)

- Directory namespace semantics and §29–§32 generator support (CONTRACT §30)

- RFC 7592 client configuration operations (CONTRACT §28.12)

### Changed

- **Contract artefacts re-vendored at contract 1.60** — `CONTRACT.md`, `openapi.json` and
  `management-registry.json` byte for byte from axiam `8df0e11`, through contracts 1.58
  (`21a9c22e`) and 1.59 (`fe369eb`); `proto/` is unchanged. The §27 surface is regenerated
  from them with `Scripts/gen_management.py`, and the README states conformance at 1.60.
- **`oidcRefresh` takes the response's `scope`** (contract 1.60, §12.1). The server now
  narrows a grant to the client's current registration at every refresh, so the answer can
  carry a narrower `scope` — and no ID token once `openid` is gone. `OidcTokenSet.scope` was
  already the response's; this is now documented and tested.
- **The token-exchange actor token** (§15.2 rule 9): the `tokenExchange` documentation, the
  README and `Examples/TokenExchange` obtain it from the same client's
  `loginClientCredentials()`. The server refuses one issued to another client with
  `400 invalid_request`, which the SDK surfaces unchanged after exactly one request.
- **Call-site documentation**: `scimTargets.create` and `.update` state that the credential is
  bound to its URL (§31.3 rule 2) and how `expectedUpdatedAt` makes a write conditional;
  `spSigningCertPEM` notes that an ECDSA certificate verifies HTTP-POST requests only (§29.3
  rule 2).

- re-vendor at axiam 8df0e11 (the R1W1 tls_client_auth note, the spec digest)

- README at contract 1.60; the 1.0.0 changelog

- re-vendor contract 1.60, the spec and the registry (axiam 3ed6547)

- Actor token from the same client (contract 1.60 15.2 rule 9); store-failure case pinned (B1 verify)

- re-vendor CONTRACT.md at contract 1.60

- Contract 1.59 conformance statement and changelog

- Pin vector A from the vendored CONTRACT.md and round-trip PS256 (R-31, SW-17, Q8)

- State §31.3 rule 2 at scim_targets.create and the ECDSA note on spSigningCertPEM (R-29, SW-14, SW-15)

- re-vendor CONTRACT.md at contract 1.59 (axiam fe369eb)

- Contract 1.58 conformance statement, usage, changelog

- scim_targets namespace required tests (CONTRACT §31)

- Saml namespace required tests (CONTRACT §29)

- re-vendor contract 1.58 artifacts and regenerate §27 surface

- re-vendor openapi.json + management-registry.json after utoipa 6

### Fixed

- An open management enum's `.unknown` was encoded as `""` and reached the server as a value
  nobody had chosen; it is now refused before the request (see Breaking changes).
- The generated conformance suite resolves enum fixtures nested in arrays and objects, and
  pins the wire value of each URI-valued enum case. The suite reads §21.3.1 vector A from the
  vendored `CONTRACT.md` rather than a retyped copy, and round-trips the §33.2 PS256 signed
  form with an RSA key generated at run time.

- Every open enum refuses .unknown on encode; an unseen event-type URI is sent back unchanged (contract 1.60 A4, B4)

- Event types are open strings that keep an unseen URI (R-22, SW-10)

- ScimTargetAuth and ScimTargetScope keep only declared members (R-20, SW-9)

- cibaAwait ends on a failure after the 200; a 5xx on ciba_poll is retried whatever its body (R-12, SW-3; §33.8 t8, P8)

- Poll never keeps a jti it does not return; the replay store can fail closed (R-1, SW-2; R-4, SW-4)

- Dump and Mirror reflect no wrapped secret (R-19, SW-1)

- Resolve nested enum fixtures and pin URI enum wire values

### Security

- **`dump` and `Mirror` no longer print secrets** (§7 rule 1, R-19). `Sensitive` is
  `CustomReflectable` with no children, so the reflection sinks show `[SENSITIVE]` for a
  `Sensitive` and for every struct that holds one; the redaction tests cover
  `String(describing:)`, `String(reflecting:)`, interpolation, `print`, `debugPrint`, `dump`
  and a `Mirror` walk.
- **The SSF replay store fails closed** (§32.7 step 9, §34.2 P4). `SsfReplayStore.checkAndRecord`
  is `async throws`: a store that cannot answer throws, and `verifySet` raises a `NetworkError`
  with the store's error as its cause and no reason code — the SET is never accepted on a store
  outage. `InMemorySsfReplayStore` is bounded by the seven-day window in time, not in count.
- **The SSF key cache expires and a JWKS outage is rate-limited** (contract 1.60, §34.2 P6). A
  key set is used for at most five minutes, so a key the transmitter removed stops verifying;
  an unknown `kid` costs one refetch at most once a minute, and so does a failed fetch — a SET
  inside the minute after one makes no request and gets no verdict.
- **Open unions keep only declared members** (§31.2, §34.2 P12.1). A known `ScimTargetAuth` /
  `ScimTargetScope` arm keeps its own members and an unknown arm its `type` alone, so a member
  the server should not have sent — a secret included — is neither surfaced nor echoed back by
  `ScimTargetInput(copying:)`.

## [1.0.0-beta17] - 2026-09-25

### Added

- Metadata, resource-scoped role bindings, service accounts, and the §13 row-17 parent_id / resource_type defects (CONTRACT §27.6.1)

- Acting tenant, the mTLS device login, and the C-5 gate-reset fix

- Re-vendor contract 1.51 and regenerate the §27 surface

- **§5.2 rule 1 — the acting tenant, `X-Axiam-Tenant`.** `AxiamConfig.actingTenant: UUID?` at
  construction; `AxiamClient.actingTenant(_:)` / `clearActingTenant()` on an existing client.
  Sent only when set, on every `/api/v1` REST call, **including** `login`/`verifyMfa` — the
  server reads no acting tenant there (neither has a session yet to act on), but accepts the
  header harmlessly, which CONTRACT 1.52 N-5.1 (C-12) confirms is conforming either way.
  Gated client-side (zero wire calls) on `organizationLevel` and `reachableTenantIDs` when
  this client holds a login result; sent as asked otherwise. The §17 decision memo key now
  includes the acting tenant, so two identical checks under two different acting tenants
  never collide within the TTL.

- **§6.1 rules 6–10 — `authenticateDevice()`, the mTLS device login.** `POST /auth/device`
  with no body; reachable only on a client configured with `clientCertificate`, refusing
  client-side with zero wire calls otherwise. Adopts the returned token as this client's
  credential: every later REST call carries it as `Authorization: Bearer <token>` and
  withholds this client's own cookie jar, so a stale session cookie from an earlier `login()`
  can never ride alongside it. No refresh token exists for it; a later `401` is `AuthError`
  with no refresh attempt.

- **§27.6.1 — the manifest additions**, at the flat-entity tier: `resources[].metadata`
  (compared by whole-object JSON equality); a role binding's resource-scoped shape,
  `{role, resource, inherit}`, with `inherit` sent only when `false`; and `service_accounts`,
  including group → role and service-account → role bindings (new — this manifest previously
  had no role bindings of any kind). A changed binding is unassign-then-assign with restore
  on failure; a service account's one-time `client_secret` reaches
  `PlannedChange.serviceAccountSecret`, once, and `apply` never rotates to reconcile. One role
  bound twice to one subject, and a global role bound with `inherit: false`, are refused
  client-side with zero wire calls.

- **Contract-1.51 generated model fixes** (`Scripts/gen_management.py`): `SubjectAltName` is
  now a proper externally-tagged enum (`{"dns": …}` / `{"ip": …}`) with hand-rolled `Codable`,
  rather than the empty struct the generator emitted for any `oneOf` schema it did not
  otherwise recognise (which serialized as `{}` for every case). The `inherit` field on the
  three role-side listings (`RoleGroupAssignment`, `RoleServiceAccountAssignment`,
  `RoleUserAssignment`) is always decoded as `Bool?`, regardless of the schema's own
  "required" marking, plus a new `inherits` computed property that reads an absent value as
  `true` — a naive required `Bool` would fail the whole listing against a pre-1.51 server
  that omits the key. `CertificateType.server` (`"Server"`) decodes on the already-open enum
  with no generator change needed.

### Changed

- Re-vendor CONTRACT.md at contract 1.52

- §6.1 rule 7 is a run-time refusal here, and the compile-time form is declined

- Retarget three more actingTenant(_:) gate-refusal catches to AuthzError

- §10.1 rule numbering, acting-tenant header wording, AxiamGuards N1

- Self-service header, plain-over-scoped update, secret-survives-later-failure, and full-addition convergence

- README conformance at contract 1.51, CHANGELOG, .gitignore

- **CONTRACT.md re-vendored at contract 1.52.** Copied byte for byte from axiam `80bc7aa`
  (sha256 `c7954eec…`), the merge of the C-12 cross-SDK conformance review
  (ilpanich/axiam#500). 1.52 changes no wire behaviour: it writes rules N1–N6, which
  this SDK's C-12 fixes (#67) already implement. The README's conformance line
  moves to 1.52.

- **Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` to contract 1.51**
  (`ilpanich/axiam@56fbe44`). `proto/` was already byte-identical. Regenerated the §27 surface
  with `Scripts/gen_management.py`.

- **Orchestrator review follow-up.** Four reference behaviours confirmed with new tests
  (no behaviour change — each already worked; this is test coverage, not a fix):
  `X-Axiam-Tenant` on a self-service POST (`resendOwnVerification()`); a plain binding
  over a resource-scoped server assignment plans as an `Update` (unassign, then assign
  with no `resource_id`), never `NoChange`; a created service account's `client_secret`
  survives a *later* action's failure in the same `apply` and is never rotated to
  reconcile; `apply` followed by `plan` converges over `resources[].metadata`, a
  resource-scoped binding with `inherit: false`, and a `service_accounts` entry, all
  three together.

### Fixed

- A later login replaces the held device credential

- ActingTenant(_:) gate refusal throws AuthzError, not AuthError

- Compare acting-tenant reach as UUIDs, not strings

- AxiamRequestAuthenticator.authenticate() enforces §10.1 rule 9

- **§13 row 17 — the SDK manifest defects `axiam` §27.10 records for this port.** A nested
  resource's `Create` body now carries the created parent's `parent_id`; before this fix the
  DSL derived the parent link correctly but the wire body never carried it, so a nested
  manifest was created flat on the server. An unstated `resourceType` is now refused
  client-side rather than silently sent as `"folder"` — a default CONTRACT.md never stated.

- **A real §10.1 rule 9 defect at the default guard entry point.** `authenticate(_:)` applied
  rules 1–8 of the minimum local-verification set and never checked `cnf`: a
  certificate-bound token (notably a §6.1 device login's token) was accepted here as an
  ordinary bearer credential, with no check that the caller held the key it named. Every
  route guard in this SDK (`AxiamGuards`, the §11 helpers, the §28 MCP guard) reaches this
  method. `authenticate(_:presentedProofs:)` now gained a `presentedProofs: PresentedProofs
  = .none` parameter and checks rule 9 unconditionally; the default (no evidence) refuses a
  bound token, while an unbound token is unaffected.

- **Session-completion calls now reset the §5.2 acting-tenant gate and clear the §17 memo**
  when their own response carries no `LoginUserInfo` — a plain WebAuthn authentication
  (`webauthnAuthenticateFinish`/`webauthnDiscoverableFinish`) and every SSO/federation
  completion (`ssoComplete`, `ssoCompleteOauth2`, `ssoCompleteHandoff`). Previously the gate
  kept whatever a PREVIOUS session's principal had left there, so a client that authenticated
  as an organization-level principal, switched its acting tenant, then signed in again over
  WebAuthn as a different principal would keep acting on that tenant under the stale gate. A
  refused completion leaves the gate exactly as it was.

- **`ssoComplete(code:state:)` (`/auth/federation/oidc/callback`) now actually adopts the
  session.** It previously reached the server through `oidcJSONPost` → `umaSendAbsolute`,
  which deliberately attaches and captures no cookie at all (correct for the §20 discovery
  calls it otherwise serves) — so the `Set-Cookie` this call's own documentation promised
  never actually landed in the cookie jar, on top of never marking the client as
  authenticated. Routed through the same `completeFederationSession` helper
  `ssoCompleteOauth2`/`ssoCompleteHandoff` already use.

- **CONTRACT 1.52 N-5.6 (C-12) — `actingTenant(_:)` compared `reachableTenantIDs` as
  strings, not UUIDs.** `UUID.uuidString` is always upper-case; the server sends
  `reachable_tenant_ids` lower-case, so the case-sensitive comparison refused every real
  tenant switch for a principal whose reach §5.2.3 had narrowed. Now compared as `UUID`
  values, which is case- and formatting-independent.

- **CONTRACT 1.52 N-4.4 (C-12) — a later `login()` did not replace a held device
  credential.** `authenticateDevice()`'s token was cleared only by `close()`/`logout()`; a
  subsequent `login()`, `verifyMfa()`, `loginOpaque()` finish, WebAuthn authentication, SSO
  completion, MFA setup confirm or WebAuthn setup finish left it in place, so every request
  after that call kept presenting the stale device bearer and kept withholding the new
  session's cookie. All of these now replace it.

### Breaking

- A caller relying on the pre-1.51 behaviour of `AxiamRequestAuthenticator.authenticate(_:)`
  accepting a `cnf`-bound (certificate- or DPoP-bound) access token as an ordinary bearer
  token will now see it refused with `AuthError`. This is a security fix, not a compatibility
  regression: pass `presentedProofs:` explicitly if your integration has transport evidence
  to offer.

- **CONTRACT 1.52 N-5.4 (C-12) — `actingTenant(_:)`'s two client-side gate refusals now
  throw `AuthzError`, not `AuthError`.** Both mirror the 403 the server would answer for the
  same header change, which §2 maps to `AuthzError`; code that caught `AuthError` around
  this call no longer sees them.

### Declined

- **§1.1.1 / §10.3 `validate_token` / `introspect_token`** (contract 1.51): both are
  gRPC-only operations, and this SDK ships no gRPC transport at all.

- The flat-entity tier's `users` and `scopes` manifest entities remain undeclared (§7.2 of
  the dogfooding remediation plan; unchanged from before this port).

- `webhooks` in the manifest (§27.6: named and unspecified; no consumer has asked for it).

## [1.0.0-beta16] - 2026-09-19

### Added

- Resource-server helpers for RFC 9728 + RFC 6750 (CONTRACT.md §28, contract 1.48)

- MCP resource-server helpers — RFC 9728 protected-resource metadata and the RFC 6750 bearer
  challenge (CONTRACT.md §28, contract 1.48)

- **The resource-server half of the Model Context Protocol authorization handshake.** Two new
  operations, both pure local computation with no network I/O (like `oidcBegin` and
  `umaParseChallenge`, so neither §16's retry policy nor §9's single-flight refresh applies):
  `AxiamClient.protectedResourceMetadata(resource:authorizationServers:scopesSupported:bearerMethodsSupported:resourceDocumentation:)`
  and `AxiamClient.bearerChallenge(resourceMetadataUrl:error:errorDescription:scope:)`, plus one
  new `AxiamConfig` option, `resourceMetadataUrl`. AXIAM is the authorization server and
  implements none of this; your MCP server is the resource server, and this is its side. The
  *client* half of the handshake — parsing a challenge, fetching the document, deciding whether to
  trust the authorization server it names — is deliberately not shipped.

- **Opt-in and off by default, and a regression test proves it.** With `resourceMetadataUrl`
  unset, `AxiamRequestAuthenticator` and every `AxiamGuards` factory behave byte-for-byte as they
  did before this change: no `WWW-Authenticate` challenge on `AuthError`/`AuthzError`, no other
  behaviour changed.

- **`expectedAudience` is now mandatory when `resourceMetadataUrl` is set**, and
  `AxiamConfig.init` refuses the configuration, naming both options, rather than publish a
  document your guard does not honour. This is §28's only audience option — it reuses
  `AxiamConfig.expectedAudience` rather than adding a second one. Nothing existing is affected:
  `resourceMetadataUrl` is new, so there is no configuration that was valid before and is refused
  now.

- **Every 401 `authenticate(_:)` throws now carries the challenge on `AuthError.challenge`** once
  configured — `AxiamGuards.requireAuth()` and `requireRole(_:)` inherit it for free, since both
  wrap `authenticate(_:)`. No `error` parameter for a request that carried no credential at all
  (RFC 6750 §3: no credential is not a bad credential); `error="invalid_token"` for every other
  rejection — expired, not yet valid, wrong tenant, wrong audience, bad signature, an
  unsatisfiable `cnf`, a revoked session — indistinguishably. The message `AuthError` already
  carried is unchanged; only the new `challenge` field is added.

- **One class of `AuthzError` from `requireAccess(_:resource:scope:umaChallenge:)` gains a
  challenge, and only one.** A denial whose route named a `scope` and whose decision's
  `reasonCode` is `ReasonCode.noGrant` now carries `AuthzError.challenge` set to
  `error="insufficient_scope", scope="…"`. A `deniedByRule` decision, an absent or unrecognised
  reason code, and a denial with no `scope` argument all carry `nil` — `noGrant` means *ask for
  more*, which is what a challenge invites; `deniedByRule` means *an administrator has already
  decided*. Where a §20.3 `umaChallenge` also applies, it wins the tie; exactly one challenge is
  ever produced. `requireRole(_:)`'s own denial never carries one (§28.5 rule 5 scopes this to
  `requireAccess` alone).

- **The challenge never says why.** `bearerChallenge` refuses — rather than escapes — any `error`
  outside `invalid_request`/`invalid_token`/`insufficient_scope`, any `errorDescription` or `scope`
  containing a character RFC 6750 forbids, and any `resourceMetadataUrl` outside CONTRACT.md
  §28.2's own rules, raising `NetworkError` with `isValidation` set (this SDK's rendering of the
  contract's `ValidationError` — §28.6: no new error type). `AxiamConfig.init` applies the same
  validation to `resourceMetadataUrl` at construction, so a malformed value is a startup failure
  rather than a surprise on the first 401.

- **`protectedResourceMetadata` validates and refuses; it never repairs** — absolute URI with no
  query and no fragment, `https` except on `127.0.0.1`/`[::1]`/`localhost`, at least one
  authorization server with no duplicates, `NQCHAR` scope tokens in caller order,
  `bearerMethodsSupported` exactly `["header"]`. An empty `scopesSupported` and an absent
  `resourceDocumentation` omit their members from the document rather than emitting `null`.
  Nothing in the document may come from a request — there is no overload that builds one from a
  request's `Host` header or URL.

- **`AxiamRequestAuthenticator.isProtectedResourceMetadataRequest(method:path:)`** — the §28.3
  rule 2 exemption a global-middleware integrator needs: `true` for the unauthenticated
  `GET`/`HEAD` of the metadata document, `false` unconditionally when `resourceMetadataUrl` is
  unset. The README's Vapor wiring example checks this before extracting a credential.

- **Tests**: `Tests/AxiamSDKTests/McpResourceServerTests.swift` — §28.9's five required tests on
  its own fixture (document shape and validation negatives; challenge quoting and its refusals;
  401 with the challenge, including the unauthenticated metadata-document exemption; 403
  `insufficient_scope` and the three cases that carry no header; a token whose `aud` is not the
  resource, refused, alongside the matching-audience positive and the construction-time
  negative), plus the off-by-default regression.

- **Contract**: the vendored `CONTRACT.md` is re-synced to **1.48** (§28, and 1.47's two
  additions) from `ilpanich/axiam` branch `claude/t21-2a-public-clients` — **ahead of
  `ilpanich/axiam` `main` until Phase 21 lands**. `openapi.json`'s own 1.48-era diff (T21.3's RFC
  8707 `resource` parameter, unrelated to §28) is **not** re-vendored in this change, matching the
  TypeScript reference implementation's own scoping: §28 needs no AXIAM-side endpoint or schema
  change, and pulling it in here would fail this repository's §27 management drift-check gate
  (`Scripts/gen_management.py --check`) with ~800 lines of generated-code diff that has nothing to
  do with this section. `proto/` is unchanged — byte-identical to the vendored copy already
  committed. **That deferred re-sync now has a name and a schedule: F-28-01 below.** The T21.9
  T9d cross-SDK review upheld this decision and made it the rule for all eleven SDKs.

### Changed

- F-28-01 — re-sync CONTRACT.md 1.49, openapi.json and management-registry.json from axiam main @ e4c62180e

- Name §28 in the conformance statement; record F-28-01 (T21.9 T9d)

- **Contract conformance statement corrected** (CONTRACT.md Closing Notes, §28.11 row R-3,
  T21.9 T9d). The statement did not name §28 at all, although this SDK's §28 support shipped
  with the vendored contract 1.48. The contract's own rule is that the statement follows the
  code, never the contract's expectation of it; it now names §28 and says what this SDK's §28
  surface is — REST only, guard-side, with no first-party Vapor adapter, matching the
  framework-agnostic shape its §10/§11 guard already has.

- **F-28-01 done — the vendored contract artefacts are re-synced from a merged `main`.** Deferred
  during T21.9 T9c/T9d (contract 1.49's vendoring rule: re-sync from a **merged**
  `ilpanich/axiam` `main`, never a phase branch), now run once, from `ilpanich/axiam` `main` @
  `e4c62180e`, with the §27 regeneration in the same commit:

  | Artefact | Git blob |
  |---|---|
  | `CONTRACT.md` (contract **1.49**) | `2493348c3285` |
  | `openapi.json` | `b75e30eaa359` |
  | `management-registry.json` | `4619f441aac0` |

  `proto/` was already byte-identical and is untouched. `Scripts/gen_management.py` regenerated
  `ManagementModels.swift`, `ManagementNamespaces.swift` and `ManagementGeneratedTests.swift`
  from the new registry (spec digest `sha256:45743915…`), and `--check` is clean. What it brought
  in is Phase 21's server surface:
  - **Two new operations, 160 → 162** (24 namespaces unchanged): `oauth2Clients`'
    `createRegistrationToken(body:)` and `listRegistrationTokens()` — RFC 7591 dynamic client
    registration initial access tokens — with the new models `CreateRegistrationTokenRequest`,
    `CreateRegistrationTokenResponse` and `RegistrationTokenResponse`.
  - **OAuth2 client fields**: `OAuth2ClientResponse` gains `allowedResources` (RFC 8707),
    `lastAuthorizedAt`, and `managedBy` — a new `ManagedBy` enum, `admin` / `dcr` / `cimd`,
    with the generator's usual `unknown` case for a value this copy of the spec does not list.
    `CreateOAuth2ClientRequest` and `UpdateOAuth2ClientRequest` gain an optional
    `allowedResources`.
  - **DCR and CIMD policy**: `OidcPolicy`, `SetOrgSettings` and `TenantSettingsOverride` gain
    `dynamicRegistration`, `dcrAllowedRedirectHosts`, `dcrAllowedScopes`, `dcrMaxClients`,
    `dcrUnusedClientTTLDays`, `externalClientAllowedResources` and `cimd` — a new
    `CimdPolicy` model for client ID metadata documents.
  - **Source-breaking, from the spec, not a choice made here**:
    `OAuth2ClientCreatedResponse.clientSecret` is now `Sensitive<String>?`, since a public
    client (contract 1.47) is created without a secret. A caller that read it unconditionally
    needs a `?` or an unwrap. `OAuth2ClientResponse`'s memberwise initializer also takes the
    two new required members, `allowedResources` and `managedBy`, so decoding it needs a
    server that sends them.

  The README's conformance statement now names the contract version it vendors, **1.49**,
  as the Closing Notes require, and its two §27 operation counts read 162.

### Fixed

- Re-sync to 1.50 — initial_access_token becomes Sensitive<String>

### Breaking

- **`CreateRegistrationTokenResponse.initialAccessToken` is now `Sensitive<String>`, was
  `String`** (CONTRACT.md §27.5, contract **1.50**, `ilpanich/axiam#480`). The field carries the
  plaintext RFC 7591 §1.2 initial access token a registering client presents as
  `Authorization: Bearer` — returned **once**, never retrievable, exactly like
  `scim_tokens.create`'s `provisioningToken`. T21.4 added the operation but never added
  `("CreateRegistrationTokenResponse", "initial_access_token")` to the registry's curated
  `(schema, field)` table, so `management-registry.json` published
  `sensitive_response_fields: []` and this SDK's generator emitted a bare `String`: the one-time
  credential appeared in the model's `description`/`debugDescription`, the leak §7 rule 1 and
  §27.5 exist to prevent. It was found by the generator review during the F-28-01 re-sync.

  **Migration — the explicit reveal.** Reading the token now goes through `.expose()`, at the one
  point of use:

  ```swift
  let created = try await client.management.oauth2Clients.createRegistrationToken(body: req)
  // before: let token = created.initialAccessToken
  let token = created.initialAccessToken.expose()
  ```

  Construction takes the wrapper too — `CreateRegistrationTokenResponse(initialAccessToken:
  Sensitive("…"), token: …)`. **No plain-`String` accessor is kept alongside it**: contract 1.50
  forbids one, since the plain accessor is precisely the leak. Decoding and encoding are
  unchanged on the wire — `openapi.json` and `proto/` do not move, only the SDK-side type does.

- **The vendored contract artefacts are re-synced to contract 1.50**, from `ilpanich/axiam`
  `main` @ `da94e1d04` (the merge of `ilpanich/axiam#481`, which closed `#480`), with the §27
  regeneration in the same commit:

  | Artefact | Git blob |
  |---|---|
  | `CONTRACT.md` (contract **1.50**) | `28c163e32d25` |
  | `openapi.json` | `b75e30eaa359` — unchanged |
  | `management-registry.json` | `aab87fd79910` |

  `proto/` was already byte-identical and is untouched. `management-registry.json` changes by
  exactly one key, `oauth2_clients.create_registration_token`'s `sensitive_response_fields`, and
  `Scripts/gen_management.py --check` is clean. The operation and namespace counts do not move
  (162 operations, 24 namespaces); the generated `createRegistrationToken(body:)` gains §27.5
  rule 3's *returned once* note at the call site. §27.5 now lists **fifteen** operations, and the
  README's conformance statement names **1.50**.

## [1.0.0-beta15] - 2026-09-15

### Added

- Setup-token passkey enrolment and CSR-signed certificates (contract 1.45) (#61)

- **Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` to
  contract 1.45** (upstream `ilpanich/axiam` `3d5b279`).

- **`certificates.signCSR` — issue an end-entity certificate from a caller-built
  CSR (§27.1, §27.5, contract 1.45).** `POST /api/v1/certificates/sign-csr`,
  generated by `Scripts/gen_management.py` from the vendored registry like every
  other §27 operation. Takes a PEM PKCS#10 request for a key AXIAM never holds
  and answers the existing `Certificate` — **not** `GeneratedCertificate`, whose
  `privateKeyPEM` is mandatory and would always be absent here. No key crosses
  the wire in either direction; a model round-trip test asserts the decoded
  response structurally carries no private-key field at all, and contrasts it
  with `GeneratedCertificate`, which legitimately does. The management surface
  moves 159 → 160 operations across the same 24 namespaces — the generated
  conformance suite's own count assertion was regenerated along with it.

- **`webauthnSetupRegisterStart` / `webauthnSetupRegisterFinish` — a passkey or
  security key as the first factor at forced first-login enrolment (§24.1,
  §24.5, §24.7, §24.8, §25.1, §25.2, contract 1.45).**
  `POST /api/v1/auth/webauthn/setup/register/{start,finish}`, the WebAuthn twin
  of `mfaSetupEnroll` / `mfaSetupConfirm`: a tenant that requires MFA no longer
  limits a new user's first factor to a TOTP app.

  Both calls take **no session** — the setup token from `login`'s `403` is the
  only credential, and it travels in the body. Unlike `webauthnRegisterStart` /
  `webauthnRegisterFinish`, neither requires a session client-side, and neither
  attaches this client's own session credential, even when one happens to be
  configured: a new `AxiamClient.setupTokenRawSend(path:body:)` transport is
  used in place of `webauthnRawSend`, which still emits the §5 tenant header and
  still captures a `Set-Cookie` / `X-CSRF-Token` the response sets (so
  `setupRegisterFinish` can complete the interrupted login), but never sends a
  `Cookie` header of its own. A test asserts on the transport that neither call
  carries the session's cookie even with one genuinely configured.

  `webauthnSetupRegisterFinish` adopts credentials **exactly as
  `mfaSetupConfirm` does** — it mirrors that function's implementation, clearing
  the §17 decision memo and adopting the session through the same
  `LoginSuccessResponse` → `AxiamUser` path, because both are the completion of
  the same interrupted login and a caller must end up authenticated the same way
  regardless of which factor the user chose. A `403` from `setupRegisterFinish`
  surfaces the tenant's attestation-policy message verbatim, exactly as
  `webauthnRegisterFinish` already does.

  `setupToken` is `Sensitive<String>`, per this SDK's existing convention for
  every bearer credential named in the contract.

  On iOS 16+ / macOS 13+, `webauthnSetupRegister(setupToken:credentialName:anchor:attachment:)`
  additionally composes the new pair with a ceremony, mirroring `webauthnRegister`
  exactly (same `WebauthnCeremony`, same guards). It is not one of §24.1's three
  named composed helpers — the contract does not canonicalize a fourth for the
  setup pair — but is added anyway since it invents no new authenticator API and
  closes the one gap where the composed convenience this SDK ships for every
  other WebAuthn flow would otherwise be missing for the flow M-3 exists to
  unblock. Absent on Linux, like every §24.6b helper.

### Changed

- Re-vendor CONTRACT.md at 1.46

## [1.0.0-beta14] - 2026-09-13

### Added

- **CONTRACT.md §10.4 — an optional session-revocation feed poller (contract
  1.44).** The new `RevocationFeed` actor, switched on with
  `AxiamConfig.revocationFeedEnabled` (and paced by `revocationPollInterval`),
  plus `RevocationFeed.entry(for:)` and the three bounds the contract names.

  Local verification proves a token was issued and has not expired, never that
  the session behind it still exists — so a logout or a role removal does not
  reach a token already in a caller's hands until it expires, up to fifteen
  minutes. A deployment that publishes `GET /oauth2/revocations` lets a guard
  close that to **one poll interval**, for one cacheable fetch per interval.

  Nothing changes unless you enable it: the flag defaults to `false`, and when
  it is `false` **no poller is constructed at all** — "default off" is a
  structural property here rather than a branch taken at verification time. It
  never fetches on the request path after the first call; `authenticate` reads a
  cached set. And it never fails closed: an unreachable feed, a non-`200`, an
  unparseable body or an unknown `alg` all behave exactly as no feed at all, and
  specifically **not** as an empty list, which would assert that nothing has
  been revoked. A token with no `sid` is never matched against it, and there is
  no fallback to `jti`. The feed is an `actor`, so one instance serves every
  guard built from a client.

- `JwtClaims.sid`, decoded from the OIDC Core `sid` claim; `nil` when the token
  carries none, which keeps "no session behind this token" distinct from "a
  session named the empty string".

- Two tests pinning CONTRACT.md §16 against the server's new answer for a
  contended write — `503` with `Retry-After: 1` (AXIAM T-262). No behaviour
  changed: §16.3 already retried an eligible read and already honoured
  `Retry-After` as a floor, and a non-idempotent call already made exactly one
  attempt. Both halves are asserted through the public surface with a wire
  count, because a retry policy nobody exercises that way is the failure §16.7
  exists for.

### Changed

- Fix the test target: await the actor-isolated revocationFeed

- Re-vendor CONTRACT.md: fill this SDK's §10.4.1 and §21.10 rows

- R-6, R-8, R-4: §10.4 revocation feed, §21.3.1 vector C, T-262 retry tests

- **A malformed `mtls_endpoint_aliases` entry now throws instead of falling back
  to the top-level endpoint** (CONTRACT.md §21.3.1 vector C, contract 1.43).

  Falling back looks like the safe answer and is the dangerous one: the caller
  asked to authenticate with a certificate, the operator published something
  unusable, and sending the certificate to the front-channel host authenticates
  nothing while appearing to work.

  "Malformed" means not an absolute URL, or a scheme weaker than the top-level
  endpoint the alias replaces — comparing like with like, so an `http` alias for
  an `http` endpoint (a development deployment) is still accepted.

  The refusal is an `AxiamError.auth`, not `.network`: nothing failed in
  transport, and §16.3 retries `NetworkError` and only `NetworkError`, so the
  other choice would have retried a permanent misconfiguration three times and
  reported it as a transient one. It is per endpoint, so one malformed alias
  leaves every other endpoint working, and a client built without
  `clientCertificate` never reads the member at all.

- Re-vendored `CONTRACT.md` (1.44), `openapi.json` and
  `management-registry.json` from `axiam`, and regenerated the §27 management
  surface. The surface gains `SessionResponse`, whose T-254 replay fields were
  published server-side at 1.0.0-beta13.

## [1.0.0-beta13] - 2026-09-12

### Added

- Accept a caller-supplied dpop_jkt, and stop stripping the tenant

- Model the two contract 1.42 RFC 8414 discovery members

- Prefer RFC 8705 §5 mtls_endpoint_aliases on mTLS calls

- **Two RFC 8414 discovery members (SDK contract 1.42, CONTRACT.md §21.5).**
  `OidcConfiguration` gains `codeChallengeMethodsSupported` (AXIAM publishes
  `["S256"]`; the authorization endpoint refuses `plain`) and
  `tokenEndpointAuthSigningAlgValuesSupported` (`["PS256", "ES256", "EdDSA"]` —
  the JWS algorithms accepted on a `private_key_jwt` client assertion).

  Both are **optional** although `openapi.json` marks them required, and
  deliberately: RFC 8414 defines no default for either, so absence does not mean
  `S256`, it means the OP did not say. AXIAM itself published neither before
  1.42, and this model has to keep parsing a document from any other OP.
  Modelling them required would reject documents the SDK accepts today.

- **`oidcPar(…, dpopJkt:)` (RFC 9449 §10.1).** An optional, caller-supplied JWK
  SHA-256 thumbprint, sent in the push form **only when given**, binding the
  authorization code to that key from the moment it is issued. Caller-supplied
  because CONTRACT.md §21.9 records this SDK as *verifying* DPoP proofs and not
  generating them: it holds no client key and has no thumbprint of its own. No
  proof generator was added.

  `request_uri` is deliberately **not** offered as a push parameter, although
  contract 1.42 adds it to the `PushedAuthorizationRequest` wire schema. RFC 9126
  §2.1 makes it the one authorization parameter a client MUST NOT push; the
  server models it so it can refuse it, and a client able to send it is a client
  able to chain one pushed request into another. The other nine new optional PAR
  members (`acr_values`, `claims`, `claims_locales`, `display`, `id_token_hint`,
  `login_hint`, `max_age`, `prompt`, `ui_locales`) are additive 1.41 surface and
  are not added either — nine new parameters is a feature, not a re-sync.

- **A DPoP section in the README.** CONTRACT.md §21.9's row for this SDK reads
  "no — see its README", and the README did not mention DPoP at all. It now
  states the posture, what `DpopVerifier` does, and why no proof generator ships.

- **RFC 8705 §5 `mtls_endpoint_aliases` (SDK contract 1.40, CONTRACT.md §21.3
  rule 2).** `OidcConfiguration` gains an optional `mtlsEndpointAliases`
  property (the new `MtlsEndpointAliases`), and the §12 operations now prefer an
  alias over the top-level entry of the same name on any call made over mutual
  TLS — that is, from a client carrying a `clientCertificate`. Five operations
  reach the token endpoint (`oidcExchange`, `oidcRefresh`,
  `loginClientCredentials`, `devicePoll`, `tokenExchange`), plus `introspect`,
  `revoke`, `deviceAuthorize` and `oidcPar`.

  A `nil` property means "this deployment terminates mutual TLS on the issuer's
  own host", never "mTLS is unsupported": a client without it keeps using the
  conventional endpoints instead of failing. Every property of
  `MtlsEndpointAliases` is itself optional, so an endpoint a partial object does
  not name falls back rather than failing the whole document. No alias is
  synthesised for `authorizationEndpoint`, `endSessionEndpoint` or `jwksURI`,
  which are front-channel or public. `issuer` does not move, and §12.4 rule 3
  still compares a token's `iss` against it by exact string — including for a
  token minted at an alias endpoint.

  The UMA 2.0 ticket grant is deliberately untouched: it reads its token
  endpoint from the separate `Uma2Configuration` document, which carries no
  aliases, and §21.3 rule 2 is scoped to the OIDC discovery document.

### Changed

- Record contract 1.42, the ID-token break, and the §21.9 DPoP posture

- Re-vendor at SDK contract 1.42 and regenerate the §27 surface

- **Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json`
  from `ilpanich/axiam` at SDK contract 1.42** — two revisions in one step, 1.40
  → 1.42. The registry grows from 155 to **158 operations across the same 24
  namespaces**: `privacy.list_consents`, `privacy.grant_scope_consent` and
  `privacy.withdraw_scope_consent`. The §27 surface is regenerated, not
  hand-edited.

  Generated model changes, all from the spec: new `ConsentView`,
  `GrantScopeConsent`, `OidcPolicy` and `AuthnRequestParamsMode`;
  `ClientAuthMethod` gains `client_secret_basic`; `CreateOAuth2ClientRequest`
  and `UpdateOAuth2ClientRequest` gain optional `authnRequestParams` and
  `browserSSO`; `SetOrgSettings` and `TenantSettingsOverride` gain optional
  `defaultLocale` and `sensitiveScopesEnabled`.

- Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` from
  `ilpanich/axiam` at SDK contract 1.40. The registry's 155 operations are
  unchanged, so the generated §27 surface is unchanged; `openapi.json` gained
  the `MtlsEndpointAliases` schema and one optional property on
  `OidcDiscoveryDocument`.

  Additive and server-side: no deployment publishes `mtls_endpoint_aliases`
  until an operator sets `AXIAM__AUTH__OAUTH2_MTLS_BASE_URL`, so every existing
  consumer keeps working unchanged against every existing deployment. No public
  API was removed or renamed.

### Breaking

- **AXIAM no longer puts `tenant_id`, `org_id` or `email` in the ID token**
  (server change, SDK contract 1.42, OIDC Core §5.4). This is a behaviour
  change in the server, not an API change here, and it is listed as breaking
  because code that compiles unchanged now reads `nil` where it used to read a
  value: `IdTokenClaims.tenantID` and `IdTokenClaims.email` are `nil` on every
  login against a 1.42 deployment.

  **Neither property is removed and neither stops being parsed.** Another OP
  this same code is pointed at may still emit them, and removing them would be
  a source break stacked on top of a behavioural one. What changes is where an
  application should read them from:

  | wanted | read it from |
  |---|---|
  | the tenant | `AxiamUser.tenantID` — resolved from **access-token** claims by both a §5 login and the §10 guard, which still requires `tenant_id` and matches it against the configured tenant |
  | the email | `AxiamUser.email` from a §5 login, or UserInfo |
  | the org | UserInfo, which carries `tenant_id` and `org_id` as always-present members |

  `OidcTests.testAnIdTokenWithoutTenantOrEmailValidatesAndReportsThemAbsent`
  pins the new shape: a token carrying none of the three validates, reports the
  two properties **absent** rather than empty-string-as-present, and leaves the
  rest of the claim set intact.

- **`oidcPar`'s redirect URL now carries `tenant_id`.** It previously cleared
  the discovered `authorization_endpoint`'s query entirely when building the
  `client_id` + `request_uri` redirect. Since contract 1.42 the server publishes
  that endpoint already scoped as `…/oauth2/authorize?tenant_id=<uuid>`
  (`axiam-oauth2` `tenant_scoped`) whenever the discovery request named a tenant
  or the deployment sets `oauth2_default_tenant_id` — so clearing the query
  stripped the tenant and sent a browser with no session to an endpoint that
  answers `401` rather than a login page.

  `tenant_id` is routing, not an authorization parameter, so carrying it does
  not reopen the §26.2 rule 2 parameter confusion: every *authorization*
  parameter the endpoint carried is still dropped. The resolved tenant — the one
  the push itself authenticated against — wins over whatever the advertised URL
  carried. Listed as breaking only because an assertion written against the old
  two-parameter URL will now see three.

## [1.0.0-beta12] - 2026-09-06

### Changed

- Make the §27 drift-check gate the release

## [1.0.0-beta11] - 2026-09-04

### Fixed

- Regenerate the §27 surface for the WebAuthn policy fields

- Regenerated the §27 management surface from the vendored
  `management-registry.json` / `openapi.json`. The v1.0.0-beta09 re-vendor
  carried the WebAuthn user-verification policy — `SecuritySettings.webauthn`,
  and `webauthn_user_verification` on the organization and tenant settings
  requests — without regenerating the code emitted from it, so
  `python3 Scripts/gen_management.py --check` was red from that release
  onward and a caller could neither read nor set the new policy.

## [1.0.0-beta10] - 2026-09-03

### Changed

- Maintenance release — no notable changes since v1.0.0-beta09.

## [1.0.0-beta09] - 2026-09-02

### Changed

- Maintenance release — no notable changes since v1.0.0-beta08.

## [1.0.0-beta08] - 2026-09-02

### Added

- **The four public login-provider operations (CONTRACT §12.1, contract 1.38).**
  `ssoProviders`, `ssoStartOauth2`, `ssoCompleteOauth2` and `ssoCompleteHandoff`
  join the nine §12 operations already on `AxiamClient`, under the names §12.2
  reserves for Swift. They are what a login *page* needs: which "Sign in with X"
  buttons to render, and how to finish the two flows that cannot set a
  `SameSite=Strict` cookie on their own response. `FederationProvider` models the
  public provider shape faithfully, including the nullable `buttonIcon` data URL,
  `hasBundledMark` and `inherited`; `FederationHandoff` carries the `axiam_handoff`
  query-parameter name and the 60-second code TTL.

  Five rules are load-bearing and each has a test.

  - **An empty list is a success, and the only success there is** (note 9). An
    unknown organization, a known one with no providers, and a request naming no
    organization at all all answer `200 []`. `ssoProviders` never turns that into a
    not-found error and never refuses client-side for missing workspace context — a
    client-side `400` would restore exactly the two-valued organization-slug oracle
    the empty list exists to remove.
  - **`protocol` selects the start operation, never `providerKind`** (note 10). It
    is surfaced as the wire `String` rather than an enum, so a protocol the server
    adds later cannot fail the decode of the whole list.
  - **PKCE on the OAuth2 path is generated and held server-side** (note 11). This
    SDK computes no verifier and no challenge and sends neither.
  - **A handoff `401` is terminal** (note 12). Unknown, expired and
    already-redeemed answer alike, the code is gone either way, and the redemption
    is issued exactly once.
  - **A `400` is a configuration error** (rule 12a, new at 1.38). §2 puts it on the
    `NetworkError` row — this taxonomy's configuration/programming-error member, as
    distinct from the `AuthError` a `401` gets — and it is not retried. A
    `redirect_uri` is never built from a value the identity provider supplied.

### Changed

- §12.1: the four public login-provider operations (contract 1.38) (#55)

- **Re-vendored contract 1.38.** `CONTRACT.md`, `openapi.json` and
  `management-registry.json` are byte-for-byte copies of the `sdks/` sources in
  [`ilpanich/axiam`](https://github.com/ilpanich/axiam) (ilpanich/axiam#398).
  `proto/` and `opaque-test-vectors.json` did not change. The §27 management
  surface was regenerated with `Scripts/gen_management.py`, as §27.8 requires
  whenever the vendored artifacts move: `openapi.json` gained fields on the
  federation-config schemas.

## [1.0.0-beta07] - 2026-08-30

### Changed

- Re-vendor AXIAM contract 1.36

- **Documented contract 1.36, which this SDK already vendors.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` were re-vendored from the
  `sdks/` sources in [`ilpanich/axiam`](https://github.com/ilpanich/axiam)
  (ilpanich/axiam#396) as part of the 1.0.0-beta06 release, whose note recorded
  only "no notable changes". That understated it — the contract moved in that
  release — and v1.0.0-beta06 is tagged, so the correction is recorded here
  rather than by editing a released section. No SDK code changed with the
  artifacts; the three entries below are why not.

- **§5.2.2 rule 4 is new, and is an errata rather than a wire change.** The
  server now scopes every *self-service* endpoint to `principal_tenant_id`
  rather than to the acting tenant — `GET`/`PUT /users/{own id}`, that user's
  `mfa-methods`, `POST /users/{own id}/reset-mfa`, `POST /auth/mfa/enroll` and
  `/confirm`, `POST /auth/webauthn/register/start` and `/finish`, `POST
  /users/me/resend-verification`, the §25 account export and erasure for the
  caller's own id, and `GET /oauth2/userinfo`. Each of those answered `404` for
  an organization-level caller that had switched to another tenant and now
  succeeds. No request or response field is added, so nothing here is a wire
  change.

  The rule also forbids the obvious workaround: an SDK MUST NOT clear or rewrite
  the acting-tenant header for those calls, because that header is what makes
  the **administrative** form of the same endpoints reach the tenant the caller
  asked for — stripping it would break reading another tenant's user in order to
  fix reading your own. This SDK was audited for such a workaround and has none:
  every request path in `AxiamClient.swift` sends `config.tenantHeaderValue`
  under `X-Tenant-ID`; no endpoint is special-cased.

- **Issue #395 is settled: the acting-tenant header is `X-Axiam-Tenant`**, and
  §5.2, §5.2.2 and §5.2.3 now name it. The note under 1.0.0-beta05 below
  recorded the contract and the server disagreeing on it; they no longer do, and
  the name this SDK documents was already the server's. §5 rule 2's
  *unconditional* `X-Tenant-ID` is deliberately **not** renamed, and the
  contract now carries a note saying why it must not be: it names the client's
  *constructor* tenant, so folding it into `X-Axiam-Tenant` would override the
  acting tenant on every request an organization-level principal made after a
  switch. Every existing §5 rule 2 send is left exactly as it was.

- **`openapi.json` gained `/api/v1/auth/me`, `/api/v1/auth/password/change` and
  `/api/v1/admin/bootstrap`.** All three were always served and always normative
  in `CONTRACT.md`; they were missing from the generated document only because
  their handlers were never listed in its `paths(…)`. `management-registry.json`
  keeps `operation_count` at **155** — bootstrap is excluded on the §27.0
  boundary — so §27 code generation is unaffected and the generated surface is
  unchanged.

## [1.0.0-beta06] - 2026-08-30

### Changed

- Maintenance release — no notable changes since v1.0.0-beta05.

## [1.0.0-beta05] - 2026-08-30

### Added

- Contract 1.35 (carrying 1.34) — principal tenant, tenant_scope, service-account RBAC

- **Contract 1.35, which carries contract 1.34 with it.** Nothing had been fanned
  out since 1.33, so this re-vendors `CONTRACT.md`, `openapi.json` and
  `management-registry.json` across both revisions. The registry still holds 155
  operations across 24 namespaces — 1.35 changed only its `spec_digest` — so the
  eight §27 operations below arrived with 1.34 and are new here regardless.

- **§27: service accounts as RBAC principals** (contract 1.34) — eight generated
  operations across `roles`, `groups` and `serviceAccounts`, with the
  `AssignRoleToServiceAccountRequest`, `RoleServiceAccountAssignment` and
  `AddServiceAccountMemberRequest` models they need.
  `roles.unassignFromServiceAccount` takes the same optional `resourceID` query
  parameter as the user and group unassign calls: omitting it removes the *global*
  grant specifically, not every grant of that role.

- **§5.2.2: the acting tenant and the principal tenant are different things**
  (contract 1.34). `AxiamUser` gains `principalTenantID`, `principalTenantSlug`,
  `orgID` and `reachableTenantIDs` — appended and defaulted on the initializer, so
  every call site written before contract 1.34 still compiles.

  `principalTenantID` is filled from `tenantID` when the server omits it. Absent
  means *equal*, not unknown: a server older than 1.34 cannot switch the acting
  tenant either, so the fallback is the only value the field could have had. Read
  `orgID` from the session instead of resolving a slug through
  `GET /api/v1/organizations`, which is `super-admin`-only and returns only the
  caller's own organization.

- **§5.2.3: tenant-scoped role assignments** (contract 1.35). `tenantScope` appears
  on the three assignment request structs and on the assignment objects the read
  paths return. Omitted means unrestricted, which is what every assignment written
  before the field existed already meant.

  `reachableTenantIDs` pairs with it on `AxiamUser`: a narrowed organization-level
  principal still reports `organizationLevel == true`, so an application gating a
  tenant switcher on that flag alone offers tenants the server refuses at the
  header.

- **`AxiamClient.opaqueEnrollmentForSelf(password:)`** — see below.

### Fixed

- **A registration record for your own password was sealed against the wrong
  tenant.** CONTRACT.md §5.2.2 rule 2: the caller's credentials live in the tenant
  the *account* lives in, not whichever tenant the client is currently pointed at,
  and a record sealed against the acting tenant is refused with "the OPAQUE session
  was issued for a different tenant".

  `opaqueEnrollment(password:)` had one behaviour for a method documented for three
  callers — user creation, change-password and reset completion — and only the
  first of those wants the acting tenant. It keeps that behaviour; the new
  `opaqueEnrollmentForSelf(password:)` seals against the principal tenant the login
  reported (naming it by id and sending no `tenant_slug`, which would otherwise
  out-vote the id server-side) and is what a self-service password change must
  call. It throws `AxiamError.network` before any login has completed, because
  there is nothing to seal against then and falling back to the acting tenant is
  the bug itself.

  The two collapse to the same request for every ordinary principal, so this only
  bit an organization-level account that had switched tenant.

- **`tenant_scope: []` no longer reaches the wire** (§5.2.3 rule 1, refused with
  `400`). `encodeIfPresent` — what gives §27.4 rule 5 its teeth — covers `nil` and
  nothing else, so an array that is present but empty is encoded. And an empty
  array is exactly what building the field from a filtered collection produces for
  "no tenants named". `Scripts/gen_management.py` now emits, for that one field:

  ```swift
  if let tenantScope, !tenantScope.isEmpty {
      try container.encode(tenantScope, forKey: .tenantScope)
  }
  ```

  The allowlist is one field wide on purpose: elsewhere an empty array is
  meaningful — a replacement body clearing a list — and `Contract135Tests` pins
  that `UpdateWebhookRequest(events: [])` still sends `"events": []`.

### Note on `X-Tenant-ID` vs `X-Axiam-Tenant`

CONTRACT.md §5.2.2 and §5.2.3 name the acting-tenant header `X-Tenant-ID`, but the
AXIAM server reads **`X-Axiam-Tenant`** (`ACTIVE_TENANT_HEADER` in
`crates/axiam-api-rest/src/extractors/auth.rs`), as do its own tests, the admin UI,
and the `openapi.json` vendored alongside that contract. The server never reads
`X-Tenant-ID` at all.

Documentation updated here names `X-Axiam-Tenant`, because a tenant switch sent
under the other name is not refused — it is ignored, and the request quietly acts on
the principal's own tenant instead. The discrepancy has been reported upstream; this
SDK's existing `X-Tenant-ID` sends are left as they are, being out of scope for a
contract re-vendor.

## [1.0.0-beta04] - 2026-08-28

### Changed

- Re-vendor the 1.0.0-beta03 spec stamp

- Pin actions by digest, record why SwiftPM needs no attestation, re-vendor contract 1.33

- **CONTRACT 1.32 — signing in an organization-level principal (§5.2.1).**
  `CONTRACT.md`, `openapi.json` and `management-registry.json` re-vendored from
  the AXIAM server, where the same bug class had made an organization-level
  administrator unable to sign in at all (ilpanich/axiam#388).

  Naming no tenant now resolves the organization's own reserved scope on
  `/auth/login`, `/auth/opaque/login/start`, `/auth/opaque/register/start` and
  `/auth/webauthn/authenticate/discoverable/start`. That reserved tenant's slug
  is `organization`, so this SDK reaches it through the ordinary initializer,
  and the "no tenant" refusal now says so:

  ```swift
  try AxiamConfig(baseURL: url, tenantSlug: "organization", orgSlug: "globex")
  ```

  Prefer that over omitting the tenant: §5 rule 2 still requires one on the
  `X-Tenant-ID` header of every request after the login.

### Fixed

- Reject a blank tenantSlug or orgSlug instead of sending it as ""

- **`AxiamConfig` now rejects a blank `tenantSlug`, `tenantID`, `orgSlug` or
  `orgID`** (CONTRACT.md §5, §5.1, §5.2.1 rule 2), whitespace included. A **nil**
  identifier stays accepted — that is what "not named" looks like, and it is the
  difference between an unset optional and a blank one.

  The §5 tenant check was an *aggregate* — `(tenantID?.isEmpty == false) ||
  (tenantSlug?.isEmpty == false)` — so a blank `tenantSlug` **beside a valid
  `tenantID`** satisfied it, and the blank one was stored and serialized into
  every login body.

  An SDK MUST NOT send an empty-string slug. Nothing can carry one, so the
  server resolves nothing — and on `/auth/opaque/login/start` it fails on the
  workspace *before* the tenant's OPAQUE mode is read, so the `404` of §23.4
  rule 10 never arrives, this SDK has no fallback to take, and sign-in fails
  even against a tenant with OPAQUE **disabled**.

## [1.0.0-beta02] - 2026-08-28

### Added

- **CONTRACT.md contract 1.31 — list search, the truthful resend, and organization scope.**
  The vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` are re-synced
  from `axiam@main`, and four behaviours follow from them.

  **`PageRequest` gained a third component, `search` (§27.4 rule 4).** All twenty paginated
  operations accept an optional free-text term, matched case-insensitively by the **server**
  against the identifying fields of whatever is being listed — a name or username, plus the
  record id, so a UUID pasted out of a log line finds its row. `Page.total` then counts
  *matches*, not rows.

  It lives beside `offset` and `limit` rather than becoming an extra argument on twenty
  generated `list` methods, and that is what makes `PageRequest.next()` — and so
  `Page.nextRequest`, and so every walk written against it — carry the term across the whole
  walk. A per-method argument has nowhere to live between one request and the next, so a
  walk built on one would return the matches followed by the unfiltered tail. `nil`, `""`
  and `"   "` are the same request: no `search` parameter at all. The term is trimmed but
  never truncated — the server's length cap stays the server's, because a client-side
  truncation the server would not have made is a silently different query the caller cannot
  see.

- **`AxiamClient.resendOwnVerification()` (§25.1, §25.7).** `POST
  /api/v1/users/me/resend-verification`, session-authenticated, taking **no address** — the
  server reads it off the caller's own record, and the signature deliberately offers no way
  to name a different one. Refused client-side, with no wire call, when there is no session.

  It does not replace `resendVerification(email:tenantID:)`, and neither is routed to the
  other. The unauthenticated one takes an address from an anonymous caller, so it must
  answer identically whether the address exists, is already verified, or is rate-limited:
  anything else is an oracle for which addresses have accounts. This one is asked by a
  caller already signed in to the account it is asking about, so it tells the truth — a
  `409` raises `AxiamError.authz` and a `429` raises `AxiamError.network`, and this SDK does
  **not** fall back to the public endpoint on either (§25.7 rule 2). That fallback would
  turn both failures back into a silent success and restore the bug this operation exists to
  fix, with an extra round trip. Returning means the mail was *enqueued*, not delivered.

- **`AxiamUser.organizationLevel` (§5.2).** A completed login now reports whether the account
  it signed in is an organization-level principal — one whose record lives in its
  organization's reserved tenant, so its global grants apply in every tenant there and it can
  act on a different one by sending a different `X-Tenant-ID`, with no re-login.

  An ordinary tenant principal is a principal of exactly one tenant; the same header change
  produces a `403` for it. The flag is what an admin UI checks *before* offering a tenant
  selector, rather than discovering the answer from a failed request. It is derived from the
  response and never asserted: never sent, and `false` when absent — which is what a server
  older than contract 1.31 answers, and what the resource-server guard path yields, since
  token claims do not carry it. Added as a defaulted initializer parameter, so every existing
  `AxiamUser(...)` construction still compiles.

- **Three §27.11 model additions**, regenerated: `Tenant.kind` (`TenantKind`, the new
  `standard` | `organization` enum), `MtlsTrustAnchorResponse.trustedAnchors` (`Int?` —
  `nil` is *not* zero: "the listener trusts no CAs" and "there was no listener to ask" are
  different operational states), and `Certificate.boundServiceAccountID`.

  That last one is a **projection**, not a property of the certificate: the server resolves
  it for a whole page in one query, so `certificates.list()` populates it and
  `certificates.get(id:)` leaves it `nil`, with no second request to fill it in (§27.11
  rule 4). `Scripts/gen_management.py` learned to read the registry's
  `response.projected_fields` and fold such a field onto its base model as optional — the
  server expresses a projection as an `allOf` of the named base and an anonymous object, and
  a generator that reads only for a `$ref` sees a response with no element name at all.

### Changed

- Re-vendor openapi.json and management-registry.json from axiam main (#50)

- Contract 1.31: list search, the truthful resend, organization scope (#49)

- Re-vendor the contract artifacts: spec digest + §27.10 posture (#48)

- Cover the §27 code the first CI run showed was unreached

- Add the CONTRACT.md §27 management surface to the Swift SDK

- Re-vendor CONTRACT.md, openapi.json and the §27 registry

- **Generated enums are now open (§27.11 rule 1).** Each one gained an `unknown` case, and a
  hand-written `init(from:)` that decodes an unrecognised value to it instead of throwing.

  Throwing failed the **whole** response, so one field of one record on a page took down
  every record on it — including the ones the caller did ask for. That is the failure
  §27.11 rule 1 exists to prevent, and it is why this is a fix rather than a loosening.

  It still never reads an unrecognised value as one of the **known** cases: reading a new
  value as whichever case was declared first turns a new server state into a wrong one, and
  on this surface these values gate access. `.unknown`'s own raw value is the empty string —
  which no server value is, so carrying an unrecognised value back into an update is refused
  by the server rather than written as a spelling it never used.

  `init(rawValue:)` is **unchanged** and still strict, so code that deliberately parses a raw
  string keeps its check; only decoding is lenient. **A `switch` over one of these enums now
  needs an `.unknown` arm.**

- **CONTRACT.md §27 — the management API.** 146 operations across 24 namespaces, reached
  through namespace handles that sit directly on the client (`client.serviceAccounts
  .rotateSecret(saID:)`), which is the form §27.3's Swift row specifies. The same handles
  are also reachable behind one accessor, `client.management` (§27.2 rule 4); the two are
  equivalent, and the suite asserts it per namespace by comparing the method and path each
  actually puts on the wire.

  The models, the 24 handles and one call per operation are **generated** by
  `Scripts/gen_management.py` from the vendored `management-registry.json` and
  `openapi.json`; the output is committed, so `swift build` still needs no code-generation
  step and no Python. A new `management-drift-check` CI job re-runs the generator with
  `--check` and fails on drift — without that gate a re-vendor adding an operation would
  leave the SDK shipping a surface that disagrees with the contract while every test still
  passed, because the generated tests come from the same stale copy.

  The generated layer sits on the **existing** request path (§27.8): every operation
  inherits §3 CSRF, the §4 cookie jar, §5's tenant header, §6's TLS floor, §9's
  single-flight refresh, §16's retry policy and §19's telemetry. The suite drives the stub
  at the bottom of a real client, so an operation that opened its own request path fails
  the tests rather than passing them.

  Hand-written on top: `Page`/`PageRequest` (§27.4 rule 4 — `total` is the server's count
  and is never derived from the page in hand; auto-paging stops on an empty page, not a
  short one), `CallScope` with `inOrg(_:)` / `forTenant(_:)` returning a **new** handle
  (§27.4 rule 3), and `ManagementJSON` for the schema properties the spec leaves free-form.

  Three shape decisions worth naming, all forced by the language:

  - **Explicit `Codable` rather than synthesis.** Every model carries hand-written
    `CodingKeys`, `init(from:)` and `encode(to:)`. §27.4 rule 5 makes "absent, not null"
    normative for a sparse update, and `encodeIfPresent` says that where relying on
    synthesis says it only by convention.
  - **`Sensitive<T>` stays un-`Codable`.** Six §27.5 fields are request-side and have to
    reach the wire; rather than weaken the type for everything, the generated
    `encode(to:)` calls `.expose()` on exactly those six, generated from the registry's
    `sensitive_request_fields`.
  - **Handles are `Sendable` structs over the client actor**, and the accessors are
    `nonisolated`, so `try await client.roles.list()` needs the one `await` §27.3's Swift
    row shows rather than two.

- **§27.4 rule 7's error sub-types.** `AuthzError.managementFailure` (`.notFound` for 404,
  `.conflict` for 409) and `NetworkError.isValidation` (400/422). Swift's §2 taxonomy is an
  enum over three structs and a struct cannot be subclassed, so the sub-types are carried
  as discriminators on the existing types — the same accommodation this SDK already makes
  for `OAuthProtocolError` on `AuthError`. Both are additive: a `catch AxiamError.authz`
  written before §27 existed still catches a 404 and a 409, which is the property rule 7 is
  asking for. `ValidationError` is excluded from §16 retry, so a body the server has
  already rejected is not sent three times.

- **§27.6/§27.7 declarative manifests.** `client.manifest` gives a `ManifestApi` with
  `plan`, `apply`, `validate` and `ordered`. `Manifest { … }` is §27.7's Swift row — a
  `@resultBuilder` DSL — with the entity factories under `Declare` rather than as bare
  `Role(…)` / `Resource(…)` functions, because those four names are all generated model
  types in this module and a free function sharing a name with a type is a resolution
  puzzle at every call site. The lowering is identical, which is what §27.7 requires.
  Ordering is derived from kind and `dependsOn` and is stable across runs; nesting a
  resource derives the parent link; omission is never deletion, and `ChangeAction` has no
  `delete` case at all.

- Three worked examples: `Examples/ManagementBasics`, `Examples/ManagementManifest`, and
  `Examples/DeviceMtlsProvisioning` — the last provisioning an IoT device end to end
  (service account, device certificate from the tenant signing CA, certificate binding,
  mTLS trust anchor) and then configuring a second client with that certificate so the
  device authorizes as itself over §6.1 mTLS.

## [1.0.0-alpha44] - 2026-08-25

### Changed

- Re-vendor openapi.json at alpha43 for tenant signing CAs (axiam#379)

- **Re-vendor `openapi.json` at 1.0.0-alpha43** for AXIAM server PR #379, which
  adds **tenant signing CAs**: an intermediate CA created beneath one of the
  organization's CAs and scoped to a single tenant, so a tenant's user, service
  and device certificates chain through a CA that can be revoked, rotated or
  handed to a different operator without redistributing the anchor the rest of
  the estate trusts. `CONTRACT.md` and `proto/` were untouched by that PR and are
  already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto any `/api/v1/organizations/{org_id}/...` CA route — and this SDK
  models none of the schemas below, so nothing here gains, loses, or changes a
  symbol. The spec is vendored so what this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - **`POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas`**
    (`generate_intermediate`) — create a tenant signing CA under an organization
    CA, with AXIAM generating the key. Returns `GeneratedCaCertificate`; the
    private key comes back exactly once, and not at all under `vault_pki`, where
    it was born inside Vault and no API exports it.
  - **`GET .../signing-cas`** (`list_intermediates`) — a paginated list of one
    tenant's signing CAs.
  - **`POST .../signing-cas/sign-csr`** (`sign_intermediate_csr`) — the BYOK
    counterpart: sign a PKCS#10 CSR produced elsewhere, so the private key never
    reaches AXIAM at all. The response carries no `private_key_pem` because there
    is none to carry.
  - **`CaCertificate` gains two nullable fields** — `tenant_id`, the tenant a CA
    signs for, and `parent_ca_id`, the CA in the organization that signed it.
    Both are absent for an organization-level CA, which is the trust anchor and
    the only kind that existed before this change.
  - **Four new schemas**: `CreateIntermediateCa`, `CreateIntermediateCaRequest`,
    `SignIntermediateCsr` and `SignIntermediateCsrRequest`.

  The spec version moves from **1.0.0-alpha40** to **1.0.0-alpha43**; the
  intervening alpha41 and alpha42 releases changed nothing in it but that string.

## [1.0.0-alpha43] - 2026-08-24

### Added

- Adopt Swift 6 language mode via a version-specific manifest (#43)

- **Swift 6 language mode, via a version-specific manifest.** The package now
  ships `Package@swift-6.0.swift` alongside `Package.swift`. SwiftPM selects by
  toolchain: 5.9/5.10 get the 5.9 manifest as before, and 6.0+ get the new one,
  which sets `.swiftLanguageMode(.v6)` on the library and every example. Their
  sources are therefore compiled under full strict-concurrency checking — as
  errors — wherever a Swift 6 toolchain is present, **without** raising the floor
  for consumers still on 5.9.

  **Every target** is in Swift 6 language mode — the library, all fourteen
  examples, and the test suite — and every one of them compiles with **zero**
  diagnostics. No target declares `.swiftLanguageMode(.v5)`.

  Note that omission is not an opt-out: under `swift-tools-version: 6.0`, Swift 6
  is the **default** language mode for every target, so deleting the setting from
  a target does not revert it. Only an explicit `.v5` does.

  The two obvious alternatives do not work. `-Xswiftc -swift-version 6` applies
  to the whole dependency graph including swift-nio and async-http-client, and
  `.unsafeFlags` makes a package unusable as a dependency at all.

- **Swift 6.3 is now a CI leg.** The gating matrix is floor + newest (5.9, 6.3)
  rather than 5.9/5.10 — two Swift 5 toolchains that between them proved nothing
  about Swift 6. 6.3 is the newest Swift with an official Linux container image;
  6.4 exists for Apple platforms but has no Linux image yet. 5.10 remains
  supported and still runs the full suite under the Coverage and docs workflows.

- **`SupportedVersions`** — `minimumSwiftToolsVersion`, `newestTestedSwift`, and
  `isSwiftSixLanguageMode`. The last reports which language mode a build actually
  got, which is invisible from the outside and is the difference between the
  concurrency guarantees having been *checked* and merely *intended*.

- **`VersionPolicyTests`** — asserts the constants against both manifests and the
  CI matrix, that the 6.0 manifest really declares tools-version 6.0 (the
  filename selects it, but only the declared version unlocks the language mode),
  that every target in it carries the language-mode setting and none is pinned
  back to `.v5`, that the suite itself really was compiled in Swift 6 mode
  (`#if swift(>=6.0)` reads the compiler, where the other assertions only read
  the manifest), that the newest CI leg is a 6.x toolchain so the manifest is
  exercised at all, and that **both manifests declare the same targets**. SwiftPM
  has no include mechanism, so that duplication is unavoidable and nothing but a
  test can hold it together.

- **`Examples/VersionCompatibility`** — reports the compiling toolchain and
  whether Swift 6 language mode is in effect.

- **A "Supported Swift versions" section in the README.**

### Changed

- Migrate the test suite to Swift 6 language mode

- **The test harness is migrated to Swift 6 language mode.** 48 strict-concurrency
  sites across 19 files, all of them fixture plumbing rather than anything the
  shipped SDK does. No assertion was weakened, skipped or removed to get there,
  and no site was migrated with `nonisolated(unsafe)`; the test count is
  unchanged apart from one assertion added. Four patterns cover all of it:

  - **`NSLock` in `async` test doubles** (`MockTransport`, `ScriptedTransport`,
    `RefreshProbeTransport`, and the doubles inside `OpaqueLoginTests` and
    `UmaTests`) now go through `NSLock.locked(_:)`, a synchronous-closure critical
    section that returns a snapshot. Swift 6 makes bare `lock()`/`unlock()`
    unavailable from asynchronous contexts because a lock held across a suspension
    point can deadlock the cooperative pool; these doubles already unlocked before
    every `await`, and a non-`async` closure makes that structural rather than a
    property you have to read the function to confirm.
  - **`[String: Any]` JSON fixtures captured by `@Sendable` router closures** are
    serialized to `Data` at the point the fixture is built, via the new
    `TestResponse.jsonBody(_:)`. `Data` is `Sendable`; the bytes are what the
    response was always going to carry.
  - **`TestSigner`** stores its Ed25519 seed as `Data` instead of a
    `Curve25519.Signing.PrivateKey`, which swift-crypto does not make `Sendable`,
    and is now genuinely `Sendable`. This alone cleared eight capture sites.
  - **`OidcTests`'s router harness is `static`.** A `@Sendable` closure cannot
    capture an `XCTestCase` and no annotation makes it safe to; moving the
    fixtures off the instance removes the capture rather than suppressing it.

  Three fixtures held as statics were also reworked: the WebAuthn challenge
  dictionaries are computed rather than stored (no shared state at all),
  `ReactorTests` keeps the §22.13 vector *bytes* in the static and parses per
  instance, and `DpopProofTests`'s `jti` counter is now per-instance — which is
  the lifetime it always wanted, since the store it disambiguates is rebuilt in
  `setUp`.

### Fixed

- **`OpaqueLibrary`'s memoized load state is no longer non-isolated global
  mutable state.** Two `private static var`s guarded by an `NSLock` are rejected
  outright by Swift 6's strict concurrency checking — correctly, since nothing
  in the type system enforced that every access went through the lock; that was
  a convention held by two call sites. The storage now lives in a lock-guarded
  box, which makes the invariant structural rather than conventional. Behaviour
  is unchanged: still one `dlopen` attempt per process, memoizing failure as
  well as success.

## [1.0.0-alpha41] - 2026-08-24

### Added

- Branch on login/start's `mode` when KE2 fails to open (§23.4 rule 7)

### Changed

- Re-vendor openapi.json for the vault_pki CA custodian (axiam#368)
- Re-vendor CONTRACT.md at 1.29 and openapi.json at 1.0.0-alpha40

## [1.0.0-alpha40] - 2026-08-23

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha39.

## [1.0.0-alpha39] - 2026-08-23

### Changed

- Name the conformance sections individually
- Re-vendor CONTRACT.md for the §14.1 anchor repair
- Claim the four sections this SDK already ships
- Re-vendor openapi.json at 1.0.0-alpha38

## [1.0.0-alpha38] - 2026-08-22

### Added

- The §22 reactor protocol core over a caller-supplied transport

- **CONTRACT.md §22 — the reactor protocol core, over a caller-supplied
  transport.** `Sources/AxiamSDK/Reactor/`: §22.1–§22.8 and §22.14 in full — the
  §8 v2 verification set on the event (key version, MAC, two-sided freshness,
  nonce), the canonical serialization and HMAC in both directions, the §22.5
  registry and its namespace-prefix allow-lists, §22.8's strictest-wins default,
  `reactorServe`, and the `ReactorRouter` builder.

  Contract 1.28 found the earlier deferral cut one notch too wide: the part that
  genuinely needed a vendored dependency was the *connection*, and the runtime
  around it needed none. What is still deferred is an AMQP client — conform
  `ReactorTransport`, whose two capabilities are deliberately the only two the
  runtime needs (§22.11 rule 1).

  A **builder** rather than an attribute, as §22.14 records: a Swift reactor
  handler is an `async` closure, and collecting `async` members by reflection
  costs a runtime dependency an SDK should not add to hand out an attribute.
  The builder type-checks the closure at compile time instead, and the
  strongly-typed `on(_:_:)` cannot even spell an unregistered event.

- `amqpsEndpoint` — §8b rules 1–5 as a **public, tested function** rather than a
  doc comment (§22.11 rule 3). It refuses every scheme but `amqps://` including
  `amqp://`, with **no loopback exception** (§8b rule 8); requires a client
  certificate and its key together; carries a custom CA bundle for a
  privately-issued broker certificate; and offers no verification-skip parameter
  under any name and no way to express a plaintext fallback.

- `Tests/AxiamSDKTests/ReactorTests.swift` (44), run against the committed
  §22.13 reference vectors, vendored as a test resource — generated by the
  server's own sign path, so a byte out of place in the canonical form is caught
  against a number the server computed rather than against this
  implementation's own opinion.

- `Examples/Reactor`, a `swift run ReactorExample` target: the §8b guard, the
  builder, and the runtime over a transport skeleton.

- CONTRACT.md §24 — WebAuthn / passkeys. The six relying-party operations and
  §24.6a's JSON bridge on **every** target, plus §24.6b's linked-API ceremony
  helpers (`webauthnRegister`, `webauthnLogin`, `webauthnDiscoverableLogin`) on
  iOS 16+ and macOS 13+, behind `#if canImport(AuthenticationServices)`.

  One helper set for both Apple platforms, not an iOS one and a macOS one:
  the credential providers exist on both, and the presentation anchor — the
  only genuinely per-platform part — is supplied by the caller through
  `WebauthnPresentationAnchorProviding`. The Linux build keeps the RP layer and
  the bridge, and `webauthnCeremonySupported` answers `false` there rather than
  throwing (§24.6b rule 6).

  `WebauthnFailure.classify` maps a platform error name to the five §24.6b
  rule 5 outcomes, and is present on every build — a browser front end relaying
  a `DOMException` name to a Swift service has the same five.

- CONTRACT.md §25 — account lifecycle and MFA enrolment: voluntary and forced
  TOTP enrolment, email verification, and the password-reset triple including
  the `reset/context` call a tenant with §23 enabled requires before a new
  password can be built.

- CONTRACT.md §26 — Pushed Authorization Requests, RFC 9126 (`oidcPar`,
  `PushedAuthorizationRequest`). Required for a FAPI 2.0 client, which cannot
  authorize any other way (§21.1).

- `Examples/WebauthnPasskeys`, `Examples/AccountLifecycle` and
  `Examples/ParLogin`, each a `swift run` target.

### Changed

- Await the actor-isolated oidcBegin in the PAR tests

- Await the actor-isolated oidcBegin in the PAR example

- Make LoginSuccessResponse.toUser internal

- Re-vendor CONTRACT.md at 1.28

- Add WebAuthn, account lifecycle and PAR (CONTRACT §24–§26)

- **Re-vendor `openapi.json`** for AXIAM server PR #368, which adds a third CA
  key custodian, `vault_pki`, having HashiCorp Vault's PKI secrets engine
  generate the CA key inside Vault and sign on AXIAM's behalf. The spec version
  is unchanged at **1.0.0-alpha40**; `CONTRACT.md` and `proto/` are untouched by
  that PR and are already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto `/api/v1/organizations/{org_id}/ca-certificates`, and this SDK
  models none of the five schemas below — so nothing here gains, loses, or
  changes a symbol. It is vendored so the spec this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - `CaCertificate` gains a nullable `chain_pem`: the issuers above
    `public_cert_pem`, concatenated PEM, nearest issuer first and the root last.
    Absent for a CA that is its own root, which is every CA AXIAM generated
    before this. Present for a `vault_pki` CA, where it is the only copy of the
    root certificate anything outside Vault will ever see.
  - `CaCertificate.public_cert_pem` is now documented as the certificate that
    *signs*, which under `vault_pki` custody is the intermediate rather than the
    root beneath which it was created. The field itself is unchanged.
  - `GeneratedCaCertificate.private_key_pem` is **no longer required**. Under
    `vault_pki` custody the key is born inside Vault and no API exports it, so
    there is nothing to return. The field is omitted rather than sent as `null`,
    which keeps a client that has always read it working unchanged against every
    custodian that does produce a key.
  - `GeneratedCertificate` gains a nullable `chain_pem`, present only when the
    signer returned one — the `vault_pki` case, where the root's certificate
    exists nowhere a client could fetch it from.
  - `CreateCaCertificate` and `CreateCaCertificateRequest` gain the optional
    `issue_from_root`, `intermediate_subject` and `intermediate_validity_days`.
    All three are `vault_pki`-only and ignored by every other custodian.
    `issue_from_root` defaults to off: a root that signs only one intermediate
    can have that intermediate revoked and replaced without redistributing the
    trust anchor, and a root that signs leaves directly cannot.

- **CONTRACT.md §23.4 rule 7 (contract 1.29): what happens after `KE2` fails to
  open now depends on the tenant's `opaque_mode`.** `POST
  /api/v1/auth/opaque/login/start` gained an optional `mode` field carrying
  `"optional"` or `"required"` (never `"disabled"` — that path answers `404`),
  and `loginOpaque` branches on it and on nothing else:

  - `"optional"` — `loginOpaque` **retries over `login(email:password:)`** with
    the same credentials before reporting any failure, and returns that call's
    outcome: its success on success, its error on failure. `optional` is the
    mid-migration state — every account has no OPAQUE record the moment an
    operator enables it and acquires one only when its password is next set — so
    an SDK that treated the failed exchange as final locked out every user of the
    tenant, which made enabling `optional` indistinguishable from enabling
    `required` with nobody enrolled.
  - `"required"`, **a response with no `mode` field at all** (a server older than
    the field), and any value this SDK does not recognise — `.auth`, the exchange
    is over, and nothing is retried. Failing closed is the default.

  Unchanged: `KE3` is still never sent once the envelope fails to open, the error
  is still the existing `AxiamError.auth`, a `.network` failure (a refused
  key-stretching function, a malformed response) never triggers the retry, and a
  `404` from `/auth/opaque/*` is still the distinguishable "this tenant has
  OPAQUE disabled" network error.

  `mode` is **not** downgrade protection and is not documented as such: a hostile
  server that wanted the plaintext could answer `404` and get a caller's fallback
  whatever it puts here. What closes that is `required` server-side, which
  refuses `/auth/login` for every principal before examining any credential.

- Re-vendor `CONTRACT.md` at **1.29** and `openapi.json` at
  **1.0.0-alpha40**, byte-identical to the platform repo's `sdks/`. §23.4 rule 7
  above is the one normative change; the rest is additive.

- Re-vendor `CONTRACT.md`. Repairs §14.1's link to the `device_login` heading,
  which dropped a hyphen the em dash leaves behind and so rendered as a link
  that went nowhere; the same heading's other two links were already correct.
  Link target only — no normative change and no contract-version bump.

- **Conformance statement names §17 and §19 individually.** `§16–§19` was a
  range where the contract asks for individual naming. §16 and §18 are now
  absent rather than folded in — the contract makes them MUST-level and says
  they are not named — with a note saying so, so their absence does not read as
  a narrowing.

- **Conformance statement now names §22, §24, §25 and §26.** All four have been
  implemented since contract 1.28 and documented in the Scope table; the headline
  statement had not caught up, so this SDK was formally claiming less than it
  ships. §22 is stated with its §22.11 rule 4 qualifier: the reactor protocol is
  in the library, the transport is caller-supplied.

- Re-vendor `openapi.json` at **1.0.0-alpha38**. The server registered the four
  GDPR data-subject endpoints (`POST /api/v1/account/export`,
  `GET /api/v1/account/export/{token}`, `POST /api/v1/account/delete`,
  `GET /api/v1/auth/account/delete/cancel`), taking the document to 181
  operations across 121 paths. Purely additive, and no SDK surface changes with
  it: nothing in this repo is generated from the spec, so the cross-repo
  artifact-drift gate was the only thing reporting `STALE`.

- **Breaking:** `LoginResult.mfaSetupRequired` gained an associated value —
  the setup token (§25.2 rule 1). A caller that matched it exhaustively needs
  one line changed. Taken because the alternative was an SDK that reports a
  recoverable, guided state and withholds the only thing that can complete it.

- `OidcConfiguration` gained `pushedAuthorizationRequestEndpoint`, optional and
  parsed from discovery.

- Re-vendored `CONTRACT.md` and `openapi.json` at contract 1.28.

## [1.0.0-alpha37] - 2026-08-21

### Changed

- Cover the OIDC grants, introspection and UMA guards that had none

## [1.0.0-alpha34] - 2026-08-21

### Added

- Replace SRP-6a with OPAQUE (RFC 9807)

- OPAQUE (RFC 9807) login and enrolment (CONTRACT §23): `loginOpaque` and
  `opaqueEnrollment` on `AxiamClient`, plus `opaqueAvailable()` for choosing the
  password path up front. `loginOpaque` returns the same `LoginResult` as
  `login`, MFA branch included.

- `Examples/OpaqueLogin` (`OpaqueLoginExample`).

- `opaqueEnrollment` refuses a `register/start` response with no
  `registration_response` rather than sealing an envelope against an empty
  string, which would produce a record no server can ever accept.

### Changed

- Link to the AXIAM platform documentation site

- Re-vendor openapi.json at alpha32 (#35)

- Cover the enrolment refusals; exclude the un-runnable ABI edge from the coverage gate

- **BREAKING** — the OPAQUE protocol is NOT implemented in this SDK. CONTRACT
  §23.1 forbids it, so the client half is a `dlopen`/`dlsym` binding to
  `libaxiam_opaque_ffi` — the same implementation the AXIAM server links,
  published as a per-platform asset on the axiam-opaque release page. It is
  resolved at run time rather than declared as a SwiftPM `systemLibrary`
  target, so a consumer who never touches OPAQUE is not made to link it. Put
  the library on the loader path or point `AXIAM_OPAQUE_LIBRARY` at it.

- **Swift no longer needs a `pbkdf2_sha256` tenant.** The SRP client refused an
  `argon2id` tenant outright — Swift has no Argon2 that ships on every
  supported platform — so AXIAM's *default* KDF was unreachable here and
  operators had to weaken the tenant for Swift callers. Key stretching now
  happens inside the native library, so `argon2id` and `scrypt` both work. The
  one remaining condition is having the library, which `opaqueAvailable()`
  reports honestly: unlike `srpAvailable`, which was hard-coded `true` while an
  `argon2id` tenant still failed at login, a `true` here is a promise that every
  tenant will work.

- `opaqueEnrollment` performs I/O — one `register/start` round trip — where
  `srpEnrollment` was pure. OPAQUE's envelope is sealed under the server's
  oblivious PRF, so there is no offline computation that produces a valid
  record. It also loses the `identity` argument: a record binds to a credential
  identifier the server chooses, so passing an email where a username was wanted
  can no longer produce an unusable credential, and **renaming a user no longer
  invalidates it**.

- Re-vendor `openapi.json` at **1.0.0-alpha32**, matching the server. The
  content was already byte-identical in every path and schema; only
  `info.version` differed, which is what the cross-repo artifact-drift gate
  reports as `STALE`.

### Removed

- **BREAKING** — SRP-6a. `loginSrp`, `srpEnrollment`, `srpAvailable`, the
  `Sources/AxiamSDK/Srp/` module (including the hand-written `SrpBigInt`
  modular exponentiation), `srp-test-vectors.json` and `Examples/SrpLogin` are
  all gone. AXIAM's server-side SRP endpoints are removed in the same release,
  so keeping the client would leave a method that only ever returns 404.

### Fixed

- Drop autoreleasepool, which corelibs Foundation does not vend on Linux

- Await the actor-isolated opaqueAvailable() probe

## [1.0.0-alpha31] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha30.

## [1.0.0-alpha30] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha29.

## [1.0.0-alpha29] - 2026-08-20

### Added

- SRP-6a login client with a bundled bignum (CONTRACT §23) (#33)

## [1.0.0-alpha28] - 2026-08-19

### Changed

- Re-vendor openapi.json at 1.0.0-alpha27 (#32)

## [1.0.0-alpha27] - 2026-08-17

### Changed

- Re-vendor CONTRACT.md 1.23 (§8b rules 7 and 8)
- Re-vendor CONTRACT.md 1.22 and openapi.json from the server repo

## [1.0.0-alpha25] - 2026-08-16

### Added

- Extend §10.1 rule 9 for DPoP and implement §21.7.2 (#27)
- SubjectTokenType is required (contract 1.13)
- §15.7 — external-IdP subject tokens at the exchange (X4)
- §12, §12.7, §14 and §15 — the ported deferral (contract 1.11)
- §20.3 — emit a UMA challenge from the §11 guard (#20)
- §20 UMA 2.0 — Protection API and ticket grant (#19)
- §16 retry, §17 decision memo, §18 close(), §19 telemetry (D5)
- §11 rule 9 decision reason codes; contract re-sync (D6) (#16)
- **CONTRACT.md §10.1 rule 9 extended for DPoP, and §21.7.2 proof verification
  implemented (contract 1.16/1.17).**

  `CnfClaim` gains `jkt` (RFC 9449 §6.1), and
  `AxiamRequestAuthenticator.verifyTokenBinding(_:proofs:)` applies the full
  ten-row rule against a certificate thumbprint, a verified DPoP key thumbprint,
  or **both**. A `cnf` naming both methods is a **conjunction** — satisfying only
  the more convenient one is not compliance — and a `cnf` naming nothing this SDK
  can check (including an *empty* one, which is how proto3 delivers an empty
  `CnfClaim`) is refused rather than read as unbound. `verifyCertificateBinding`
  remains for certificate-only transports and now **refuses** a DPoP-bound or
  both-bound token rather than ignoring the half it cannot check.

  New `DpopVerifier` implements all ten §21.7.2 checks and returns the proof key's
  RFC 7638 thumbprint, so a value passed to `PresentedProofs` could only have come
  from a proof that verified. `InMemoryDpopJtiStore` covers check 8 for a single
  process; the `DpopJtiStore` argument is required, not optional, because there is
  no safe default that skips replay tracking.

  `Package.swift` gains swift-crypto's `_CryptoExtras` product for RSASSA-PSS
  (PS256) — the same package already depended on, so this is a product, not a new
  dependency. `Crypto` alone covers Ed25519 and P-256.

  Not a breaking change: an unbound token is still accepted with no certificate and
  no proof, asserted directly by the first test in the new group.

- **CONTRACT.md §10.1 rule 9 — sender-constrained (certificate-bound) access tokens**
  (contract 1.15, RFC 8705 §3 / RFC 7800). A token carrying `cnf` is **not** a bearer
  token; accepting one without proving the caller holds the named key converts it back
  into one.
  - `JwtClaims.cnf` / `CnfClaim` — the decoded confirmation claim. The `x5t#S256` wire key
    is not a legal Swift identifier, so it is mapped through an explicit `CodingKey`.
  - `AxiamRequestAuthenticator.authenticateSenderConstrained(_:presentedThumbprint:)` —
    the guard entry point for a resource server that accepts bound tokens.
  - `AxiamRequestAuthenticator.certificateThumbprintS256(der:)` — RFC 8705 §3.1
    `x5t#S256`: base64url, **unpadded**, SHA-256 over the DER certificate.

  **Not a breaking change, and it does not make certificates mandatory.** An *unbound*
  token is still accepted with or without a certificate.

  `authenticate(_:)` deliberately does **not** apply rule 9: it has no transport to ask for
  a peer certificate. The thumbprint must come from the transport, never from a
  caller-settable header. A `cnf` naming an unimplemented method is **rejected**, never
  read as "unconstrained".

- **CONTRACT.md §21** — the FAPI 2.0 posture as an SDK sees it. Only rule 9 is normative
  for this SDK.
- **§15.7 external-IdP subject tokens (X4).** `tokenExchange` can now exchange a token minted by a
  trusted external IdP — a partner's Entra, Okta or Keycloak — for an AXIAM token scoped to what
  the resolved AXIAM user may actually do. No new operation: the same method, plus a
  `subjectTokenType` parameter and the new `AxiamClient.jwtTokenType`. `accessTokenType` becomes
  public alongside it, so a caller naming either value does not have to retype the URN.

  **The type is the caller's to name, never the SDK's to guess.** §15.7 forbids inspecting the
  subject token to pick it, because which kind of token you hold is something only you know and a
  wrong guess is the difference between a request that is refused and one that is silently
  reinterpreted. A JWT-shaped subject token does **not** change what is sent, which is asserted by
  a test. (This shipped as `String? = nil` with an `…:access_token` default; contract 1.13 made it
  required — see *Changed* above.)

  Also asserted: an `actorToken` alongside an external subject token surfaces `invalid_request`
  with no retry and no request rewriting; a refused refresh or ID token type is never retried as a
  different type; the one normative description — `the subject token's issuer is not configured
  for token exchange`, meaning *fix the AXIAM trust config* rather than *fix your token* — reaches
  the caller intact; and nothing re-exchanges an exchanged token, which both server paths refuse
  because exchanges do not compose.

  `CONTRACT.md` and `openapi.json` re-synced from `ilpanich/axiam@main` (contract 1.11 → 1.12 plus
  §15.7), which also brings contract 1.12's `/oauth2/*` error rows dispatching on the `error`
  field at any status, and the `TokenExchangeTrust` schemas behind the X4 provider configuration.

- **§12 OIDC/SSO relying-party helpers, §12.7 logout, §14 device grant and §15 token exchange.**
  All four land together, because all four were blocked by the same thing: contract §12.6
  required this SDK to defer §12 in its entirety, and §12.7 was scoped to SDKs that ship §12.
  Contract 1.11 (ilpanich/axiam#306) lifts that deferral, and this is the port.

  The nine §12 operations are on `AxiamClient` under the names §12.2 had already reserved for
  Swift: `oidcDiscover`, `oidcBegin`, `oidcExchange`, `oidcRefresh`, `loginClientCredentials`,
  `introspect`, `revoke`, `ssoStart`, `ssoComplete`. They are built on the existing transport,
  `Sensitive` wrapper and JWKS verifier — §12 forks none of them, and adds no second
  key-fetching path.

  What is load-bearing rather than incidental, and tested as such:

  - **Statelessness** (§12.3 rule 1). `oidcBegin` returns `state`, `nonce` and `codeVerifier`
    and keeps none of them; two calls share nothing.
  - **The §12.4 checklist, with one failing test per rule** — the contract asks for exactly
    that. `alg` pinned to EdDSA before key lookup, signature by `kid`, exact-string issuer,
    audience with a mandatory `azp` when plural, time with at most 60 s skew, nonce by
    constant-time comparison. Rule 7 makes it all-or-nothing: a validation failure discards the
    access and refresh tokens from the same response, and there is no "skip validation" option
    anywhere on the public surface.
  - **A slug-only client is refused client-side**, with no wire call, on the five operations
    that need a tenant UUID (§12.3 rule 4).
  - **§14.2's polling rules**, including the one this port got wrong first and a test caught:
    the deadline check must reject a poll *scheduled* past `expires_in`, not merely one issued
    after it. Checking `now < deadline` before sleeping looks equivalent and is not — after a
    `slow_down` pushes the interval past the time remaining, that check passes, the loop sleeps
    through the deadline and polls anyway. `slow_down` raises the interval permanently by 5 s;
    `access_denied` and `expired_token` stay distinct.
  - **§15's refusals surface verbatim**: no retry on `unauthorized_client`, no auto-narrowing on
    `invalid_scope`, no attempt to refine `invalid_grant` into "wrong tenant". No refresh token
    exists on `ExchangedToken`, and the result is never adopted as this client's credential.
  - **§12.7's back-channel verifier rejects a replayed ID token twice over**: it requires the
    back-channel `events` key and rejects any token carrying a `nonce`. The result carries
    `sid`/`sub`/`jti` and is never collapsed to a boolean.

  `AxiamConfig` gains `oidcClientID`, `oidcClientSecret`, `oidcDiscoveryTTL` (clamped up to the
  five-minute floor) and `oidcClockSkew` (clamped down to 60 s). Three runnable examples:
  `Examples/OidcLogin`, `Examples/DeviceLogin`, `Examples/TokenExchange`.

- **§20.3 challenge emission from the §11 guard.** `requireAccess(_:resource:scope:umaChallenge:)`
  takes a `UmaChallenger` (realm, `as_uri`, PAT); with one, a denial mints a permission ticket for
  the action that was refused and carries the formatted `WWW-Authenticate: UMA` value on the thrown
  `AuthzError`, so a framework adapter can copy it onto the 403 it already returns.

  It is **opt-in** because emitting a challenge means minting a credential: a guard that did it by
  default would turn every unauthorized request into a Protection API call, which is a
  denial-of-service amplifier pointed at your own authorization server. An allow mints nothing.
  And a **minting failure is not an escalation** — an expired PAT or an unreachable Protection API
  still yields the plain `AuthzError`, never a 503 and never an allow. Both are asserted by
  counting Protection API calls. The requested scope is the AXIAM *action*, so the ticket asks for
  exactly the authority just refused and the engine's deny rules keep applying to whatever RPT
  comes back.

  Paired with the new `Examples/UmaResourceServer` and `Examples/UmaClient` targets, which run both
  halves — including the trust decision §20.3 keeps in the caller's hands rather than
  auto-exchanging against whatever host a 403 named.

### Changed

- Point the Scope table at CONTRACT.md §22.11, the deferred reactor runtime (#29)
- Re-vendor CONTRACT.md 1.19, openapi.json and proto/ from main (R5.8) (#28)
- Contract 1.15 — §10.1 rule 9, sender-constrained access tokens (#26)
- Retire the "measured residual" justification (contract 1.14)
- Re-sync to contract 1.14 (#302 closed)
- Runnable §16–§19 example for the Swift SDK (F3)
- Re-vendor `openapi.json` at 1.0.0-alpha27 — the copy was pinned at alpha26 and
  failing the cross-repo artifact-drift gate
- **README's Scope table now points at CONTRACT.md §22.11 (the deferred reactor
  runtime).** §22.11 carries a SHOULD that these READMEs point at it "so an
  integrator finds the wire chapter rather than concluding reactors are
  unavailable" — the Scope table listed §8 AMQP as deferred and said nothing about
  §22, which is exactly where a reader would draw that wrong conclusion. The new
  row says the accurate thing: §22.11 defers the `reactorServe` *helper* for the
  same reason §8 has never listed Swift — no vendorable AMQP client for this
  target — but §22.1–§22.8 is a wire protocol and binds a hand-rolled integrator in
  full, and the §22.13 vectors are the conformance surface.

  Documentation only: no code change, and **no §22 conformance claim** — §22.11's
  MUST NOT forbids claiming the chapter while shipping no runtime, and the
  conformance statement is untouched.
- **Re-sync vendored `CONTRACT.md` / `openapi.json` to contract 1.15.**
- **Re-sync vendored `CONTRACT.md` to contract 1.14** — documentation only, no code change.
  §20.2 rule 6 (a permission ticket MUST NOT be retried) cited a "measured residual
  (ilpanich/axiam#302) … roughly 1 in 640" as its second reason. That residual is closed: the
  server now decides the ticket race with a transaction its storage engine arbitrates plus a
  redemption nonce read back after the commit. **The rule is unchanged, and this SDK's
  behaviour is unchanged** — `uma_exchange_ticket` stays excluded from every automatic retry
  path. What changed is the reasoning: the first reason (a spent ticket makes the retry
  useless) always stood alone, and the second now rests on what an SDK can actually know —
  it is talking to a server whose storage engine it cannot attest, and the guarantee is
  conditional on that engine being persistent.
- **BREAKING (contract 1.13): `tokenExchange`'s `subjectTokenType` is now required**, losing its
  `= nil` default and narrowing from `String?` to `String`.

  It shipped optional, defaulting to `accessTokenType` — which satisfied §15.7's "never inspect
  the subject token" while leaving the rule it serves unenforced: a defaulted parameter *is* a
  default the SDK applies whenever the caller says nothing. §15.1 now makes it required, so
  Swift refuses the call outright: omitting the argument no longer compiles.

  The case the compiler cannot catch is a **blank** string — the shape a config-driven caller
  produces — so that is refused client-side with no wire call, naming both constants. Asserted
  over `""`, `"   "` and a tab.

  **Migration** — one argument, naming what you were previously getting by silence:

  ```swift
  let narrowed = try await client.tokenExchange(
      subjectToken: usersToken,
      subjectTokenType: AxiamClient.accessTokenType,  // <- add this
      scopes: ["orders:read"])
  ```

  This closes a gap rather than opening one: `subject_token_type` has always been required *on
  the wire*, and the SDK was covering for that with a constant which stopped being the only legal
  value when X4 landed.
- **`AuthzError` gains a `challenge` property** (optional, defaulting to `nil`), holding the
  formatted challenge described above. Additive: every existing initialiser call keeps compiling,
  and an adapter that ignores it emits exactly the 403 it always did. It is deliberately **not**
  part of `description` — the value carries a live ticket (§20.6), and `description` is what ends
  up in a log line.
- **`Sensitive.expose()` is now public.** §20 hands the *requesting party's* token to the calling
  application: an RPT exists to be sent onward on the retried request, so a
  `RequestingPartyToken.accessToken` that could never be read made the ticket grant unusable
  outside this module. Widening from module-internal is additive; every textual representation
  still redacts, and the doc comment says plainly that the result must never reach a log or
  serialisation sink.

## [1.0.0-alpha24] - 2026-08-04

### Added

- Apply the full CONTRACT §10.1 local-verification set
- **UMA 2.0 — Protection API and ticket grant (CONTRACT §20).** `umaDiscover`,
  `umaRegisterResource`, `umaReadResource`, `umaUpdateResource`, `umaDeleteResource`,
  `umaListResources`, `umaRequestTicket` and `umaExchangeTicket` on `AxiamClient`, plus the two
  synchronous challenge helpers `AxiamClient.umaParseChallenge` / `.umaChallengeHeader`. New types
  `UmaResourceSet`, `UmaRequestedPermission`, `UmaRptPermission`, `RequestingPartyToken`,
  `UmaChallenge`, `UmaClientCredentials` and `Uma2Configuration`.

  **This ships while §12 does not, and that is not an inconsistency.** §12.7, §14 and §15 stay
  blocked because each reaches for §12's discovery cache and ID-token validation. §20 does not:
  UMA carries its own discovery document, the Protection API is ordinary bearer-authenticated REST,
  and the ticket grant returns an opaque RPT with nothing to validate. No PKCE, no state store, no
  JWKS interaction, no §9 coupling.

  The load-bearing rules, all asserted in `Tests/AxiamSDKTests/UmaTests.swift`:

  - **`umaExchangeTicket` is never retried** — not on `5xx`, not on a transport failure, not on
    `invalid_grant`. This is the one documented exception to §16, and a security rule rather than a
    performance one: the ticket is consumed *before* the exchange is evaluated, so a retry is a
    second redemption — the concurrency case whose measured residual `ilpanich/axiam#302` records.
  - **`umaParseChallenge` performs no exchange.** The `as_uri` names an authorization server the
    caller has not chosen to trust.
  - **The RPT is never adopted**, and `RequestingPartyToken` has no refresh-token property.
  - **`umaUpdateResource` replaces the scope list rather than merging it** — no read-modify-write,
    so omitting a scope removes it.
  - **An empty PAT or `claimToken`, or a slug-only tenant, is refused client-side** with no wire
    call, so a request that could not have succeeded never spends a ticket.

- **Bounded read-only retry (CONTRACT §16).** `checkAccess`, `can`, `batchCheck` and
  the JWKS fetch now retry a transient failure: 3 attempts total, 200 ms base, 5 s cap,
  **full jitter** over `[0, backoff]`, and `Retry-After` honored as a **floor** — it can
  lengthen a wait, never shorten one, so a `Retry-After: 0` cannot defeat the backoff. On
  by default; `AxiamConfig(retryEnabled: false)` gives exactly one attempt for a caller
  who owns their own retry layer. The attempt cap, base and delay cap are deliberately
  **not** settable: §16.1 permits lowering or disabling, never raising, and a caller who
  can raise them turns one client into the herd a backoff exists to prevent.

  Eligibility is "changes no server state", **not** "is a `GET`". The authorization check
  is a `POST` with a body and is the operation this policy exists for; `login`,
  `verifyMfa`, `logout` and `refresh` are never retried, both because they change state
  and because their credentials are single-use. A `CancellationError` is re-thrown rather
  than retried — a cancelled task is the caller withdrawing their request, and retrying
  would keep the work alive past the point its scope was cancelled.

- **Client-side decision memo (CONTRACT §17).** `AxiamConfig.decisionMemoTtl` enables a
  bounded, TTL-clamped cache of authorization decisions. **Disabled by default** (`nil`),
  and a TTL above 5 s is clamped rather than rejected. Allows and denies are cached
  identically, `reasonCode` comes back with the decision, failures are never cached, and
  any credential change clears it. Unlike the Go, Java and C memos this one takes no lock:
  it is only ever touched from inside the `AxiamClient` actor, whose isolation already
  serialises every access.

  **Read-your-own-writes is not guaranteed.** The staleness bound is the TTL in both
  directions — a grant just *added* can still read as denied for up to the TTL — which is
  the direction that surprises people, and it breaks silently.

- **Deterministic shutdown (CONTRACT §18).** `AxiamClient.close()` releases the HTTP
  client and clears the cookie jar, the CSRF token and any retained `Sensitive` challenge
  token. It is idempotent and issues **no request**: the server-side session deliberately
  outlives the client object, so a close that logged out would silently end every user's
  session on each deploy. A call on a closed client throws `NetworkError` naming the cause
  rather than silently reopening. `shutdown()` remains as an alias, so no existing call
  site changes.

- **Telemetry hooks (CONTRACT §19).** `AxiamConfig.telemetryHook` installs a sink for
  `requestStart`, `requestEnd`, `retry`, `refresh` and `configClamped` events, so metrics
  can be wired without this package taking a dependency on any metrics library. One
  request pair per **attempt**, so a caller can count real wire calls from the events.
  `TelemetryEvent` is an `enum` with a closed case list and no dictionary payload, which
  is what makes "no event carries a token" checkable by reading one declaration, and it
  carries the path *template* rather than a URL with ids substituted in.
- **`iss` and `aud` verification, conditional on configuration (§10.1 rules 5 and 6).**
  `AxiamConfig.expectedIssuer` and `AxiamConfig.expectedAudience` are optional and unset by
  default: unset means the claim is not checked, exactly as §10.1 specifies. When one is set,
  `AxiamRequestAuthenticator` rejects a token whose claim is absent or does not match — an
  absent claim is never treated as "nothing to check". `aud` is decoded in both the RFC 7519
  single-string and array forms (`JwtAudience`); a wrong-typed `aud` fails the claim decode
  rather than reading as "no audience". A resource server guarding a user-facing API SHOULD set
  `expectedAudience = "axiam:user"`.
- **`AxiamRequestAuthenticator.clockSkewTolerance` (§10.1 rule 7)** — the single named, bounded
  60 s leeway applied to the `exp` and `nbf` comparisons. It is a constant, not an inline
  literal, and deliberately has no setter: the contract forbids an operator raising it to an
  unbounded value.
- `JwtClaims` now models `nbf`, `iss` and `aud`. The SDK could not check what it never decoded —
  that omission is what let rules 3, 5 and 6 go unenforced.
- The full §10.1 negative-test set (`LocalVerificationSetTests`): expired; no `exp`; non-numeric
  `exp`; future `nbf`; different tenant; no `tenant_id`; `alg: none`; an HS-signed token bearing
  an EdDSA key id; and issuer/audience mismatch and absent-claim cases. The `alg: none` and
  HS-confusion cases additionally assert that the JWKS endpoint was never contacted, pinning
  "rejected without consulting a key".
- Vendored `CONTRACT.md` re-synced to add §10.1.
- **T-145 / CONTRACT §13 — `AxiamWebhooks.verify(...)`**, the webhook-signature verifier every
  SDK must ship. Recomputes `HMAC-SHA256(secret, "<t>.<raw_body>")`, parses the
  `t=`/`v1=` fields of `X-Axiam-Signature` (unknown keys ignored for forward compatibility, a
  header with **no** `v1` is a failure), compares **constant-time over the decoded bytes**
  against every supplied candidate, and enforces a **two-sided** freshness window defaulting to
  300 s so a future-dated timestamp is rejected as well as a stale one. Failures surface as a
  typed `AxiamWebhookError` that never carries the expected signature or the secret. Overloads
  take the secret as `Sensitive<String>` (§7) or plain `String`, and either the raw
  `X-Axiam-Signature` value or a case-insensitive header dictionary; `now:` is the test
  injection seam. The body is taken as raw `Data` — re-serializing parsed JSON changes key order
  and whitespace and breaks the MAC, which the API docs and README state explicitly, along with
  `X-Axiam-Delivery` being the at-least-once dedup key.
- `ConstantTimeComparable` + the internal `ConstantTime.equals` primitive, shared by `Sensitive`
  equality and the webhook verifier.
- Tests: cross-tenant token rejected with and without an `X-Tenant-ID` header, token with no
  `tenant_id` claim rejected, `assertTenant` unit semantics; token with no `exp` claim rejected
  and a malformed non-numeric `exp` pinned as rejected (SEC-080); `http://` rejected, loopback
  `http://` accepted, loopback-host predicate; constant-time equality over `String`/`Data`/
  `[UInt8]` including length mismatches; and the full §13.4 webhook suite (valid+fresh, tampered
  body, re-serialized body, wrong secret, stale `t`, future `t`, malformed headers, duplicate
  `t`, non-hex `v1`, multiple candidates, timestamp-header cross-check, no-leak assertion, and
  the shared cross-SDK vector computed in test setup).

### Changed

- Add the §10.1 rule-8 guardrail regression tests (#15)
- Device (mTLS) tokens now carry aud=axiam:m2m (#14)
- Service accounts can use login_client_credentials (#13)
- Re-vendored `CONTRACT.md` at **1.10** and `openapi.json` (the server's `/uma2/*` surface).
- `AuthError` gained `oauthError` and `oauthErrorDescription`, both optional and both `nil` for
  every failure that is not an OAuth2 protocol error, so existing callers are unaffected. §20.4
  requires dispatching on the body's `error` field rather than the HTTP status — `access_denied`
  answers `403` on the ticket grant where RFC 8628's answers `400` — and the code has to reach the
  caller somewhere. The contract models it as an `OAuthProtocolError` *sub-type of* `AuthError`;
  Swift structs cannot be subclassed, so an `AuthError` that carries the code is the equivalent,
  and the §2 taxonomy stays at exactly three cases rather than gaining a fourth (which would have
  broken every exhaustive `switch` over `AxiamError`).
- Vendored `CONTRACT.md` re-synced with the new **§13 Webhook Signature Verification**.

### Changed — BREAKING

- **The §10 route guard now applies the full CONTRACT.md §10.1 "minimum local-verification set",
  which tightens what it accepts.** Two rules change acceptance for tokens that used to pass:

  1. **`nbf` is now honoured.** `JwtClaims` did not model `nbf` at all, so a token whose
     not-before instant was in the future was accepted. It is now rejected.
  2. **An absent `exp` is now rejected** (landed as SEC-080, restated here because §10.1 requires
     the tightening be called out). A token with no `exp` is a permanent credential, not a token
     without an expiry constraint.

  **A token minted by the AXIAM server is unaffected** — it always carries `exp` and never a
  future `nbf`. The break is real for a guard fed tokens from *another* signer that shares the
  organization JWKS: such a guard may start rejecting tokens it used to accept. That is the
  intent of the change.

  Two further API changes accompany it:

  - `JwksVerifier.verify(token:)` is renamed **`verifySignatureOnlyUnchecked(token:)`**. It is
    the raw signature primitive §10.1 permits, and its name now says at the call site that it
    checks no claims. `AxiamRequestAuthenticator.authenticate(_:)` remains the guard entry point
    and routes through it. (Internal to the module; no public API is removed.)
  - `AxiamConfig.init` gains two optional trailing parameters, `expectedIssuer` and
    `expectedAudience`, both defaulting to `nil`. Callers using the memberwise initializer with
    argument labels are unaffected.

### Fixed

- Require a kid when selecting a JWKS key (§13.4 observation 7) (#12)
- Reject tokens with no exp claim (SEC-080)
- Bind sessions to the configured tenant, refuse plaintext base URLs, constant-time Sensitive equality; add webhook verifier

### Security

- **JWKS key selection is now by `kid` only (§13.4 observation 7).** `selectKey`
  fell back to "the sole EdDSA key, when unambiguous" whenever a token's header
  carried no `kid`. Kotlin, PHP and Java all reject that outright, and the
  fallback is fragile in exactly the situation key ids exist for: during a key
  rotation the JWKS holds two keys, so a token that verified yesterday starts
  failing for a reason that has nothing to do with the token.

  The same fallback was also reached when a `kid` **was** present but matched
  nothing — a stricter problem than the observation named. A token naming a key
  the server does not publish was verified against whichever single key happened
  to be there, and if it was signed by that key it was **accepted**. Confirmed by
  falsification: against the previous code, both new tests report acceptance, not
  a late signature failure.

  A `kid` is now required, and one that names no published EdDSA key is a hard
  failure. Tokens minted by the AXIAM server always carry a `kid`, so this is not
  expected to affect any working deployment.
- **SEC-080 — a token with no `exp` claim was previously accepted (SEC-072 residual).**
  `AxiamRequestAuthenticator.authenticate` enforced expiry as `if let exp = claims.exp, exp <
  now { throw }`; a token carrying **no** `exp` claim decodes to `nil`, so the `if let` never
  fired and the token was accepted with no expiry ever applied. A malformed non-numeric `exp`
  already failed closed (JSON decode error) — only the absent case leaked. The check is now
  `guard let exp = claims.exp else { throw }` followed by the expiry comparison, mirroring the
  C/C++ SDKs' fail-closed handling of an absent `exp`. Bounded in practice by the AXIAM server
  always minting `exp`, but the JWKS trust anchor is organization-wide, so the guard must not
  rely on that invariant holding for every signer that shares it.

- **SEC-072 — the §10 route guard now binds every verified session to the configured tenant.**
  `AxiamRequestAuthenticator` only compared tenants when the request happened to carry an
  `X-Tenant-ID` header *and* the token carried a `tenant_id` claim *and* the two differed; the
  configured tenant was used merely as a fallback field value. Since the JWKS is
  organization-wide, a validly-signed token issued for **another tenant** was accepted whenever
  the request omitted the header (or presented a self-consistent foreign pair). The new
  `assertTenant` runs on every verified token, matching `tenant_id` against the configured
  tenant identifier(s) and failing closed when the claim is absent or empty — mirroring the
  Kotlin SDK's `assertTenant` and the Python/Go guards. The `X-Tenant-ID` cross-check is kept as
  defense in depth. **Note:** AXIAM access tokens carry the tenant *UUID*, so a client used as a
  resource-server guard must be configured with `tenantID`; a slug-only configuration now
  rejects every token rather than accepting any.
- **SEC-073 — a plaintext `http://` base URL is rejected at construction (§6).** `AxiamConfig`
  validated the tenant and org identifiers but never the URL scheme, so a misconfigured base
  silently sent login credentials, session cookies, the CSRF token and the tenant header in
  cleartext while TLS "strictness" looked intact. Construction now throws `NetworkError` for any
  non-`https` base URL, with a loopback exception (`localhost`, `127.0.0.1`, `::1`) for local
  development and integration tests. This is the `X-2` hardening the Rust SDK already had
  (`ensure_secure_scheme`); there is no flag that disables it for a routable host.
- **SEC-077 — `Sensitive` equality is constant-time.** `Equatable` was a plain `==` over the
  wrapped secret, which short-circuits at the first differing byte. Equality now runs through a
  new `ConstantTime.equals` accumulator loop over the raw bytes that never returns early and
  folds the length check into the same accumulator. The conformance is constrained to the new
  `ConstantTimeComparable` protocol (`String`, `Data`, `[UInt8]`) instead of `Equatable`, so a
  wrapped type cannot silently fall back to a short-circuiting comparison. `Sensitive` remains
  deliberately **not** `Hashable` — secrets should not become `Set`/dictionary keys, where
  lookup is a hash-bucketed comparison that is not constant time.

## [1.0.0-alpha23] - 2026-08-02

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha21.

## [1.0.0-alpha21] - 2026-07-30

### Added

- **§9 rule 6 regression tests** (`Tests/AxiamSDKTests/RefreshRule6Tests.swift`), covering contract
  1.6's three added test requirements plus Swift-specific cancellation semantics: a caller landing
  in the publish-before-vacate bookkeeping window joins the settled outcome and adds **no** second
  wire call (6a/6b, on both the success and the §9.3 failure path); a caller arriving after full
  settlement performs its **own** wire call and receives *that* call's outcome, not the previous
  burst's (6d); a lagging attempt does not clear a newer leader's slot (6c); and cancelling the
  leading caller neither cancels the shared refresh (stranding the callers that joined it) nor
  leaves the slot permanently occupied. The tests pin the windows open deterministically with a
  new visible-for-testing `RefreshPhase` hook that is never installed in production.
- The four rule-6 invariants, and why each holds for the `actor` + shared-`Task` mechanism §9
  prescribes for Swift, are documented at the guard itself (`AxiamClient.refreshOnce()`).

### Changed

- Re-sync vendored CONTRACT.md to contract 1.6

### Fixed

- Identity-check the single-flight refresh slot vacate (rule 6c) + rule 6 regression tests
- **§9 rule 6c (contract 1.6): the single-flight refresh slot is now vacated identity-checked.**
  `AxiamClient.refreshOnce()` cleared `refreshTask` unconditionally on both its success and its
  failure path. The invariant held only by a whole-function argument (ownership is taken and
  released with no intervening suspension point, so the slot could not change identity underneath
  an owner) — nothing local prevented a lagging attempt from wiping a *newer* leader's live entry,
  which is the shape of the bug fixed in the C++ SDK and would open the door to a second wire call
  against an already-consumed, single-use refresh token. The clear now happens only while the slot
  still holds the clearing attempt's own `Task`.

## [1.0.0-alpha18] - 2026-07-24

### Changed

- Add line-coverage regression gate (floor 92%) + publish lcov (#6)

## [1.0.0-alpha16] - 2026-07-22

### Changed

- Adopt CONTRACT 1.3; defer gRPC get_user_info
- Adopt CONTRACT.md 1.3: the new gRPC-only `getUserInfo` operation (CONTRACT §1.1) is
  documented as a deferred follow-up (this SDK ships no gRPC transport in v1) and the
  vendored contract/proto copies are re-synced. Per §1.1 the REST `/oauth2/userinfo` endpoint is not substituted.

## [1.0.0-alpha15] - 2026-07-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha12.

## [1.0.0-alpha12] - 2026-07-19

### Changed

- Add examples, align README badges, sync CONTRACT §5.1 org context (#4)

## [1.0.0-alpha11] - 2026-07-18

### Changed

- Publish theme-settings.json and root redirect (#3)

## [1.0.0-alpha10] - 2026-07-18

### Added

- Initial AXIAM Swift SDK (`AxiamSDK`), conforming to CONTRACT.md §1–§7, §9–§11
  (including §6.1 mTLS).
- `AxiamClient` actor with the canonical §1 operations: `login(email:password:)`,
  `verifyMfa(_:)`, `refresh()`, `logout()`, `checkAccess(_:resource:scope:)`,
  `can(_:resource:scope:)`, `batchCheck(_:)`.
- `AxiamConfig` requiring a tenant identifier (`tenantSlug`/`tenantID`, §5), with optional
  mutually-exclusive `orgSlug`/`orgID`, `customCA` (§6), `clientCertificate` (§6.1 mTLS), and
  timeouts.
- §2 error taxonomy: `AuthError`, `AuthzError`, `NetworkError` with the HTTP-status mapping
  table; `NetworkError` carries the underlying transport error as `cause`.
- §3 CSRF token capture and echo on state-changing requests.
- §4 in-memory, per-client cookie jar honouring domain / path / secure attributes
  (AsyncHTTPClient does not manage cookies).
- §5 `X-Tenant-ID` header injected on every request.
- §6 strict TLS verification always on, with an additive custom-CA trust root; §6.1 optional
  client-certificate mutual TLS via NIOSSL. No TLS-bypass surface exists.
- §7 `Sensitive<T>` wrapper redacting secret material (MFA challenge token, mTLS private key)
  in all textual output.
- §9 single-flight token refresh via an actor holding one shared in-flight `Task`.
- Org-wide EdDSA/Ed25519 JWKS verification with swift-crypto (`Curve25519.Signing`),
  300-second cache, single-flighted fetch, and algorithm rejection before key lookup.
- §10 framework-agnostic route guard (`AxiamRequestAuthenticator`) and §11 declarative
  helpers (`requireAuth` / `requireAccess(_:resource:)` / `requireRole(_:)`).

### Changed

- Resolve org_id from access-token claim for the refresh body (D-14) (#2)
- Force bash for gh-pages publish step
- Publish API docs to gh-pages branch
- Drop configure-pages step, mirror C SDK template
- Auto-enable GitHub Pages (enablement: true)
- Add docs publish workflow to GitHub Pages

### Deferred (follow-ups)

- gRPC transport (no §-requirement lists it for Swift).
- §8 AMQP HMAC consumption (the contract lists AMQP for Rust/TS/Go/Python/Java/PHP, not Swift).
- A first-party `AxiamVapor` product (Vapor wiring is documented in the README instead).

[Unreleased]: https://github.com/ilpanich/axiam-swift-sdk/compare/v1.3.1...HEAD
