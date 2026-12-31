import Foundation

/// A guard handler: given an inbound request context, return the authenticated user or throw.
///
/// - ``AuthError`` → the framework adapter should respond 401 `authentication_failed`.
/// - ``AuthzError`` → 403 `authorization_denied`.
/// - ``NetworkError`` → **fail closed** with 503 `authz_unavailable` (§11.2 rule 5); never allow
///   on transport failure.
///
/// Answer the caller with a fixed body. An error's message says which check failed, and may quote
/// the transport when the signing keys could not be fetched: it is for your log, never for the
/// response.
public typealias AxiamGuardHandler = @Sendable (AxiamRequestContext) async throws -> AxiamUser

/// Declarative authorization helper factories (§11 of CONTRACT.md).
///
/// These compose strictly on top of the §10 ``AxiamRequestAuthenticator``: each returned
/// handler authenticates first, then applies its additional check. They never re-implement the
/// verification path. `requireAuth` and `requireAccess` are SHOULD-level; `requireRole` is the
/// MAY-level local check.
public struct AxiamGuards: Sendable {
    let authenticator: AxiamRequestAuthenticator
    let client: AxiamClient

    init(authenticator: AxiamRequestAuthenticator, client: AxiamClient) {
        self.authenticator = authenticator
        self.client = client
    }

    /// `require_auth` (§11): the endpoint requires any authenticated AXIAM identity.
    ///
    /// With ``AxiamConfig/acceptPermissionTokens`` that identity may come from a UMA permission
    /// token: the handler must read ``AxiamUser/permissions``. ``requireRole(_:)`` and
    /// ``requireScope(_:)`` refuse such an identity.
    public func requireAuth() -> AxiamGuardHandler {
        let authenticator = self.authenticator
        return { context in
            try await authenticator.authenticate(context)
        }
    }

    /// `require_access(action, resource[, scope])` (§11): the **authenticated caller** must pass
    /// an AXIAM authorization check. `subject_id` is the end user's id (§11.2 rule 2), not the
    /// application's service-account session.
    ///
    /// A failure of the application's **own** session (expired, refused, signed out) is a
    /// ``NetworkError`` (503), not an ``AuthError``: the caller's credential was accepted.
    ///
    /// With `umaChallenge` (§20.3), the ``AuthzError`` a denial throws additionally carries a
    /// formatted `WWW-Authenticate: UMA` value naming a freshly minted ticket — see
    /// ``UmaChallenger`` for why that is opt-in and why a minting failure still denies plainly.
    public func requireAccess(
        _ action: String,
        resource: String,
        scope: String? = nil,
        umaChallenge: UmaChallenger? = nil
    ) -> AxiamGuardHandler {
        let authenticator = self.authenticator
        let client = self.client
        return { context in
            let user = try await authenticator.authenticate(context)
            // §11.2 rule 12: an RPT narrows what its user may do and never widens it. Outside its
            // list the answer is "no" with no check request; inside it, the server still decides.
            if let permissions = user.permissions,
               !permissions.contains(where: { $0.covers(action: action, resource: resource) }) {
                let uma = await Self.umaChallenge(umaChallenge, client: client, action: action, resource: resource)
                throw AuthzError(
                    "Access denied for '\(action)': the permission token does not cover it.",
                    action: action, resourceID: resource, challenge: uma)
            }
            let result: AccessResult
            do {
                result = try await client.checkAccessInternal(
                    action: action,
                    resource: resource,
                    scope: scope,
                    subjectID: user.userID
                )
            } catch AxiamError.auth(let own) {
                // The check travels on the application's own session. Its failure says nothing
                // about the caller, so it is not a 401 for them.
                throw AxiamError.network(NetworkError(
                    "authorization unavailable: the application's own session failed: \(own.message)"))
            }
            guard result.allowed else {
                // §20.3's UMA challenge wins where both apply: it is per-route opt-in and carries
                // a live ticket for the exact authority just refused, where §28.5 rule 5's is the
                // generic "ask for this scope" hint. Only one `WWW-Authenticate` value is ever
                // emitted.
                let uma = await Self.umaChallenge(umaChallenge, client: client, action: action, resource: resource)
                throw AuthzError(
                    "Access denied for '\(action)'.",
                    action: action,
                    resourceID: resource,
                    challenge: uma ?? Self.mcpInsufficientScopeChallenge(
                        authenticator: authenticator, scope: scope, result: result)
                )
            }
            return user
        }
    }

    /// Mints one ticket for the pair that was just refused and formats the challenge, or returns
    /// `nil` when there is no challenger or minting fails.
    ///
    /// The requested scope is the AXIAM *action* (§20.2): asking for anything else would offer the
    /// caller authority other than the one they were denied, and would step outside the grants the
    /// engine just evaluated — deny rules included.
    ///
    /// Every failure is swallowed deliberately. A PAT that expired, a Protection API that is down,
    /// a resource that declares none of the requested scopes — none of these change the answer to
    /// the request, which was already "no". Letting them turn a deny into a 503 would give the
    /// outage a second consequence; letting them turn it into an allow would be a security bug.
    private static func umaChallenge(
        _ challenger: UmaChallenger?,
        client: AxiamClient,
        action: String,
        resource: String
    ) async -> String? {
        guard let challenger else { return nil }
        do {
            let ticket = try await client.umaRequestTicket(
                pat: challenger.pat,
                permissions: [UmaRequestedPermission(resourceID: resource, resourceScopes: [action])]
            )
            return AxiamClient.umaChallengeHeader(
                realm: challenger.realm, asURI: challenger.asURI, ticket: ticket)
        } catch {
            return nil
        }
    }

    /// CONTRACT.md §28.5 rule 5 — the one class of 403 that gains a `WWW-Authenticate` header:
    /// a `require_access` denial whose route named a `scope` and whose decision's `reason_code`
    /// is `no_grant`. Every other denial — `denied_by_rule`, an absent/unrecognised reason code,
    /// or no `scope` argument at all — returns `nil` (§11.2 rule 9 already requires an unknown
    /// code to leave the outcome, and here the header, alone).
    private static func mcpInsufficientScopeChallenge(
        authenticator: AxiamRequestAuthenticator, scope: String?, result: AccessResult
    ) -> String? {
        guard let scope, result.reasonCode == ReasonCode.noGrant, let mcpChallenges = authenticator.mcpChallenges
        else { return nil }
        return mcpChallenges.insufficientScope(forScope: scope)
    }

    /// `require_role(role...)` (§11, MAY): a local check that the verified token's roles contain
    /// at least one of `roles`. No server round-trip; coarser than ``requireAccess(_:resource:scope:)``,
    /// which remains the authoritative check.
    ///
    /// Reads the `roles` claim and nothing else (§11.2 rule 11(a)): never `scope`, never a
    /// fallback. A token with no `roles` claim, or one that is not an array of strings, is
    /// refused with 403 (``AuthzError``) exactly as `[]` is (rule 11(b)); a role matches by
    /// exact, case-sensitive equality.
    ///
    /// **`roles` is a snapshot taken when the token was minted (§11.2 rule 11(e))**: a role
    /// granted or revoked afterwards is not reflected for up to one access-token lifetime. Use
    /// ``requireAccess(_:resource:scope:)`` where the decision must be live. **And the token must
    /// carry `roles` at all (rule 11(f))**: the server issues the claim only when the client
    /// requested the `roles` scope and has it registered; register it on the client and request
    /// it, or every `requireRole` is a 403.
    public func requireRole(_ roles: String...) -> AxiamGuardHandler {
        let authenticator = self.authenticator
        let required = Set(roles)
        return { context in
            let user = try await authenticator.authenticate(context)
            guard user.permissions == nil, user.rolesClaimPresent, !required.isDisjoint(with: Set(user.roles)) else {
                throw AuthzError("Caller lacks any of the required roles: \(roles.joined(separator: ", ")).")
            }
            return user
        }
    }

    /// `require_scope(scope...)` (§11.1 SHOULD where `requireRole` ships; §11.2 rule 11(d)): a
    /// local check that the verified token's `scope` claim contains at least one of `scopes`.
    ///
    /// Reads only the `scope` claim — the space-separated list of RFC 6749 §3.3, split on single
    /// spaces, each entry compared by exact, case-sensitive equality (so `administrator` does
    /// not satisfy `admin`). A token with no `scope` claim, or one that is not a string, is
    /// refused with 403 (``AuthzError``). A route that needs **several** scopes stacks the
    /// helper — run each handler in turn, and every one must pass. Local, no server round-trip,
    /// strictly after the §10 guard (401 when the credential is bad), and coarser than
    /// ``requireAccess(_:resource:scope:)``.
    public func requireScope(_ scopes: String...) -> AxiamGuardHandler {
        let authenticator = self.authenticator
        let required = Set(scopes)
        return { context in
            let user = try await authenticator.authenticate(context)
            guard user.permissions == nil, let granted = user.scopes, !required.isDisjoint(with: Set(granted)) else {
                throw AuthzError("Caller lacks any of the required scopes: \(scopes.joined(separator: ", ")).")
            }
            return user
        }
    }
}
