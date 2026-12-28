import Foundation

// MARK: - Public result types

/// An authenticated AXIAM identity.
///
/// Produced both by a successful `login`/`verifyMfa` (from the login response) and by the
/// resource-server guard (from verified JWT claims). `roles` is populated from token claims
/// in the guard path and is empty on the login path (the login response does not carry roles).
public struct AxiamUser: Sendable, Equatable {
    public let userID: String
    public let tenantID: String
    public let roles: [String]
    public let username: String?
    public let email: String?
    /// Whether this is an **organization-level** principal (CONTRACT.md §5.2).
    ///
    /// Such a principal's record lives in its organization's reserved tenant, so its global
    /// grants apply in every tenant of that organization, and it can act on a different one
    /// by sending a different `X-Axiam-Tenant` on the next request — no re-login, because it
    /// already is a principal of every tenant there.
    ///
    /// An ordinary tenant principal is a principal of exactly one tenant; the same header
    /// change produces a `403` for it. This flag is therefore what an application checks
    /// *before* offering a tenant switch, rather than discovering the answer from a failed
    /// request.
    ///
    /// **Derived, never asserted** (§5.2 rule 2): resolved server-side from the caller's own
    /// tenant record, and never sent by this SDK. `false` when the login response omits it —
    /// which is what a server older than contract 1.31 answers — and `false` on the guard
    /// path, where this value is built from token claims that do not carry it. Both are the
    /// safe direction: the application then offers no cross-tenant action.
    ///
    /// Since contract 1.35 that reach can be narrowed per assignment, so this flag alone no
    /// longer decides what to offer: consult ``reachableTenantIDs`` as well (§5.2.3 rule 3).
    public let organizationLevel: Bool

    /// The tenant this principal's record **lives in** (CONTRACT.md §5.2.2).
    ///
    /// Distinct from ``tenantID``, which is the tenant being *acted on* — what the
    /// `X-Axiam-Tenant` header names. The two hold the same value for every ordinary
    /// principal and diverge only once an organization-level principal selects another
    /// tenant to act on.
    ///
    /// This is where the account's own credentials belong, and what a §23 registration
    /// record for *this* account must be sealed against — see
    /// ``AxiamClient/opaqueEnrollmentForSelf(password:)``. Filled from ``tenantID`` when the
    /// server omits `principal_tenant_id`, which is exactly right there: absent means
    /// *equal*, not unknown, because a server that cannot switch the acting tenant cannot
    /// make the two differ. `nil` on the guard path, which builds this value from token
    /// claims that do not carry it.
    public let principalTenantID: String?

    /// Slug of ``principalTenantID`` — `"organization"` for an organization-level principal.
    /// `nil` when the server omits it.
    public let principalTenantSlug: String?

    /// Display name of the tenant being acted on, ``tenantID`` (§5.2.2, contract 1.75). A label
    /// to show: never compare it or send it as a tenant. `nil` when the server does not send it.
    public let actingTenantName: String?

    /// The caller's organization as a UUID (§5.2.2 rule 3).
    ///
    /// Read this rather than resolving an organization slug through
    /// `GET /api/v1/organizations`, which is `super-admin`-only and returns only the caller's
    /// own organization — a resolver that cannot work for an ordinary administrator.
    public let orgID: String?

    /// The tenants this caller's roles reach, when they are narrowed (§5.2.3).
    ///
    /// `nil` means **unrestricted**, which is both the common case and the only thing a
    /// server older than contract 1.35 can mean — never "reaches nothing". A present list is
    /// a deliberately narrowed organization-level account: confine any tenant switch to it,
    /// because naming anything outside is refused at the header. An empty list on the wire
    /// arrives as `nil`, for the same reason.
    public let reachableTenantIDs: [String]?

    /// Whether the token carried a well-formed `roles` claim (a JSON array of strings),
    /// **empty or not** (CONTRACT.md §11.2 rule 11(b)).
    ///
    /// ``roles`` alone cannot say: an absent claim and `[]` both read as an empty list there.
    /// The two mean different things to an integrator — absent says "this token was not issued
    /// the `roles` scope, ask for it", `[]` says "the user holds none" — and `false` here is
    /// also what a `roles` claim that is not an array of strings produces. ``AxiamGuards/requireRole(_:)``
    /// refuses with 403 whenever this is `false`. Defaults to `!roles.isEmpty`, which is exact
    /// for an identity built by hand; only the guard path can tell `[]` from absent.
    public let rolesClaimPresent: Bool

    /// The granted scopes of the verified token (the `scope` claim split on single spaces,
    /// RFC 6749 §3.3), or `nil` when the token carries no string `scope` claim.
    ///
    /// A separate member from ``roles`` and never merged into it (§11.2 rule 11): a scope
    /// names what the *client* asked for, a role what the *user* holds. `nil` on the login
    /// path.
    public let scopes: [String]?

    /// The unexpired permissions of a UMA permission token (CONTRACT.md §10.1 rule 14): `nil` for
    /// an ordinary token, a list (possibly empty) for an RPT, which a guard admits only under
    /// ``AxiamConfig/acceptPermissionTokens``. It records what was granted when the RPT was minted.
    public let permissions: [UmaRptPermission]?

    /// The four §5.2.2/§5.2.3 parameters are appended and defaulted, so every call site
    /// written before contract 1.34 still compiles.
    public init(
        userID: String,
        tenantID: String,
        roles: [String] = [],
        username: String? = nil,
        email: String? = nil,
        organizationLevel: Bool = false,
        principalTenantID: String? = nil,
        principalTenantSlug: String? = nil,
        orgID: String? = nil,
        reachableTenantIDs: [String]? = nil,
        rolesClaimPresent: Bool? = nil,
        scopes: [String]? = nil,
        permissions: [UmaRptPermission]? = nil,
        actingTenantName: String? = nil
    ) {
        self.userID = userID
        self.tenantID = tenantID
        self.roles = roles
        self.username = username
        self.email = email
        self.organizationLevel = organizationLevel
        self.principalTenantID = principalTenantID
        self.principalTenantSlug = principalTenantSlug
        self.orgID = orgID
        self.reachableTenantIDs = reachableTenantIDs
        self.rolesClaimPresent = rolesClaimPresent ?? !roles.isEmpty
        self.scopes = scopes
        self.permissions = permissions
        self.actingTenantName = actingTenantName
    }
}

/// Outcome of `login` (§1). Tokens are delivered out-of-band via `httpOnly` cookies, so no
/// token material appears here.
public enum LoginResult: Sendable, Equatable {
    /// Login succeeded with no MFA step required. The session cookies are now set.
    case authenticated(AxiamUser)
    /// The account requires a second factor. Call `verifyMfa(_:)` with the TOTP code.
    /// `availableMethods` lists the offered factors (e.g. `["totp"]`). The challenge token
    /// is retained internally (as `Sensitive`) and never surfaced here.
    case mfaRequired(availableMethods: [String])
    /// The tenant requires MFA and this account has no factor yet (CONTRACT.md §25.2
    /// rule 1). **Not a failure**: the server handed back a token to finish enrolment with,
    /// and there is no session until `mfaSetupConfirm` completes the login this interrupted.
    ///
    /// Pass `setupToken` to ``AxiamClient/mfaSetupEnroll(setupToken:)`` and then to
    /// ``AxiamClient/mfaSetupConfirm(setupToken:totpCode:)``. It is ``Sensitive`` because it
    /// is a bearer credential that completes a login (§25.3).
    ///
    /// > Important: this case gained its associated value in contract 1.28. A caller that
    /// > matched it exhaustively needs one line changed — the alternative was an SDK that
    /// > tells you enrolment is required and withholds the only thing that can complete it.
    case mfaSetupRequired(setupToken: Sensitive<String>)
}

/// Outcome of a single authorization check (§1: `checkAccess`, `batchCheck`).
public struct AccessResult: Sendable, Equatable {
    /// Whether the checked action is permitted.
    ///
    /// **This property alone carries the outcome.** ``reasonCode`` explains it and never
    /// contradicts it.
    public let allowed: Bool

    /// The server's human-readable explanation, when it sent one.
    public let reason: String?

    /// Machine-readable decision reason (CONTRACT.md §11 rule 9, B1 deny-override):
    /// ``ReasonCode/allowed``, ``ReasonCode/noGrant`` or ``ReasonCode/deniedByRule``.
    ///
    /// **The two refusals mean opposite things to the person on the other end.**
    /// `no_grant` says *ask an admin for access*; `denied_by_rule` says *an admin has
    /// already decided*. An application that cannot tell them apart sends users to raise
    /// tickets that will be refused — which is why the contract forbids collapsing them
    /// into a bare `false`.
    ///
    /// `nil` when the server omits the field: a newer SDK against an older server treats
    /// it as absent, never as an error. An unrecognised value is surfaced verbatim and
    /// never changes ``allowed`` — which is why this is a `String` rather than an enum, so
    /// a code this SDK has never heard of still reaches the caller intact.
    public let reasonCode: String?

    public init(allowed: Bool, reason: String? = nil, reasonCode: String? = nil) {
        self.allowed = allowed
        self.reason = reason
        self.reasonCode = reasonCode
    }
}

/// The three `reason_code` values CONTRACT.md §11 rule 9 defines.
///
/// A caseless enum of constants rather than a `String`-backed `enum` with cases, so an
/// unrecognised server value is still a valid ``AccessResult/reasonCode`` and reaches the
/// caller — a backed enum's failable init would force the SDK to drop what it cannot name.
public enum ReasonCode {
    /// An allow grant matched and no deny did.
    public static let allowed = "allowed"

    /// Nothing matched — default deny. *Ask an admin for access.*
    public static let noGrant = "no_grant"

    /// An explicit deny rule matched and overrode any allow. *An admin has already decided.*
    public static let deniedByRule = "denied_by_rule"
}

/// A single entry in a `batchCheck` request (§1).
public struct AccessCheck: Sendable, Equatable {
    public let action: String
    public let resource: String
    public let scope: String?
    public let subjectID: String?

    public init(action: String, resource: String, scope: String? = nil, subjectID: String? = nil) {
        self.action = action
        self.resource = resource
        self.scope = scope
        self.subjectID = subjectID
    }
}

// MARK: - Wire DTOs (internal)

struct LoginRequest: Encodable {
    let username_or_email: String
    let password: String
    let tenant_id: String?
    let tenant_slug: String?
    let org_id: String?
    let org_slug: String?
}

struct LoginUserInfo: Decodable {
    let id: String
    let username: String
    let email: String
    let tenant_id: String
    let tenant_slug: String?
    let org_slug: String?
    // §5.2. Optional here rather than defaulted at the decoder, so "absent" and "false"
    // stay distinguishable at this layer; `toUser()` collapses them, in that direction.
    let organization_level: Bool?
    // §5.2.2 (contract 1.34) and §5.2.3 (contract 1.35). All optional: a server older than
    // 1.34 sends none of them. `toUser()` applies the two rules that make them useful —
    // "absent principal tenant means EQUAL to the acting tenant" and "an empty reach is no
    // reach restriction at all" — rather than leaving either to the caller.
    let principal_tenant_id: String?
    let principal_tenant_slug: String?
    let tenant_name: String?
    let org_id: String?
    let reachable_tenant_ids: [String]?
}

struct LoginSuccessResponse: Decodable {
    let session_id: String
    let expires_in: Int
    let user: LoginUserInfo
}

struct MfaRequiredResponse: Decodable {
    let mfa_required: Bool
    let challenge_token: String
    let available_methods: [String]
}

struct MfaSetupRequiredResponse: Decodable {
    let mfa_setup_required: Bool
    let setup_token: String
}

struct MfaVerifyRequest: Encodable {
    let challenge_token: String
    let totp_code: String
}

struct RefreshRequest: Encodable {
    let tenant_id: String
    let org_id: String
}

struct CheckAccessBody: Encodable {
    let action: String
    let resource_id: String
    let scope: String?
    let subject_id: String?
}

struct CheckAccessResponse: Decodable {
    let allowed: Bool
    let reason: String?
    /// B1 deny-override decision reason (CONTRACT.md §11 rule 9). Optional so an older
    /// server that omits it still decodes.
    let reason_code: String?
}

struct BatchCheckAccessBody: Encodable {
    let checks: [CheckAccessBody]
}

struct BatchCheckAccessResponse: Decodable {
    let results: [CheckAccessResponse]
}

/// Shape of AXIAM's standardized JSON error body: `{ "error": ..., "message": ... }`.
struct ErrorBody: Decodable {
    let error: String?
    let message: String?
    let action: String?
    let resource_id: String?
    /// The sub-code: which conflict a `409` is (§36.4, contract 1.62), and which refusal a `401`,
    /// `403` or `409` of the provider links is (§38, contract 1.75).
    let reason_code: String?
    /// The link offer on the `409` of a provider sign-in (§38.1 rule 17). A secret.
    let link_offer: Sensitive<String>?

    private enum CodingKeys: String, CodingKey {
        case error, message, action, resource_id, reason_code, link_offer
    }

    /// A member of another type is read as absent and does not hide the others.
    init(from decoder: any Decoder) throws {
        let members = try decoder.container(keyedBy: CodingKeys.self)
        func string(_ key: CodingKeys) -> String? { try? members.decode(String.self, forKey: key) }
        error = string(.error)
        message = string(.message)
        action = string(.action)
        resource_id = string(.resource_id)
        reason_code = string(.reason_code)
        link_offer = string(.link_offer).map { Sensitive($0) }
    }
}
