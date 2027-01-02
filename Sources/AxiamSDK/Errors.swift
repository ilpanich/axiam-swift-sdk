import Foundation

/// The three error types every AXIAM SDK exposes (§2 of CONTRACT.md).
///
/// Additional context is carried as associated data, but the taxonomy is fixed to exactly
/// these three cases. Token strings never appear in any of these values (§2, §7).
public enum AxiamError: Error, Sendable {
    /// Authentication failure: wrong credentials, expired session, MFA failure,
    /// or a 401 on the refresh call itself.
    case auth(AuthError)
    /// Authorization failure: the caller is authenticated but lacks permission.
    case authz(AuthzError)
    /// Transport-level failure: connection refused, timeout, TLS error, DNS failure,
    /// malformed request, server (5xx) error.
    case network(NetworkError)
}

/// Authentication failure (§2). Carries a human-readable `message`.
///
/// When the failure came from an OAuth2 endpoint that answered an `OAuth2ErrorResponse` body —
/// currently only the §20 UMA ticket grant — ``oauthError`` carries the machine-readable code and
/// ``oauthErrorDescription`` the server's text. The contract models that as an `OAuthProtocolError`
/// *sub-type of* `AuthError`; Swift structs cannot be subclassed, so an `AuthError` that carries
/// the code is this SDK's rendering of it, and the §2 taxonomy stays at exactly three cases.
///
/// Both are `nil` for every other authentication failure, so a caller that ignores them sees the
/// same `AuthError` it always did.
public struct AuthError: Error, Sendable, CustomStringConvertible {
    public let message: String
    /// The `error` field of an `OAuth2ErrorResponse` — e.g. `invalid_grant`, `access_denied`.
    ///
    /// Dispatch on this rather than on the HTTP status: §20.4 puts `access_denied` on a `403`
    /// where RFC 8628's is a `400`, and the code is what stays correct if either moves.
    public let oauthError: String?
    /// The `error_description` field, when the server sent one.
    public let oauthErrorDescription: String?
    /// A formatted `WWW-Authenticate: Bearer …` challenge value (CONTRACT.md §28.4), present only
    /// when the guard that threw this error was configured with ``AxiamConfig/resourceMetadataUrl``
    /// (§28.5). A framework adapter should copy it onto the 401 it already returns; one that
    /// ignores it emits exactly the 401 it always did (§28.5 rule 1's off-by-default regression).
    ///
    /// Unlike ``AuthzError/challenge``, nothing in a §28 challenge is sensitive (§28.8) — it is
    /// excluded from ``description`` anyway, for consistency with that field and because a
    /// challenge belongs on a response header, not scrolled past in a log line.
    public let challenge: String?
    /// Why the §32.7 SSF receiver helper refused a Security Event Token, when it did
    /// (contract 1.56). `nil` for every other authentication failure — including a JWKS fetch
    /// failure inside `verifySet`, which is a ``NetworkError`` and not a verdict on the SET.
    ///
    /// Pass ``SetFailureReason/pushErrorCode`` back to the transmitter (RFC 8935 `err`), or
    /// `SetErr(reason:)` in the next poll's `setErrs`.
    public let setFailureReason: SetFailureReason?
    /// The `Retry-After` of a `429` OAuth2 answer (e.g. `rate_limit_exceeded` from the route
    /// limiter, CONTRACT.md §37.3), in seconds, clamped to one hour. `nil` for every
    /// other failure and for a `429` that carried no usable header. Added in 1.2.0, additively.
    public let retryAfter: TimeInterval?
    /// The `reason_code` of a `401` of the provider link operations (CONTRACT.md §38, contract
    /// 1.75), verbatim. `link_offer_invalid`: the link offer cannot be used any more. `nil`
    /// otherwise.
    public let reasonCode: String?

    public init(
        _ message: String,
        oauthError: String? = nil,
        oauthErrorDescription: String? = nil,
        challenge: String? = nil,
        setFailureReason: SetFailureReason? = nil,
        retryAfter: TimeInterval? = nil,
        reasonCode: String? = nil
    ) {
        self.message = message
        self.oauthError = oauthError
        self.oauthErrorDescription = oauthErrorDescription
        self.challenge = challenge
        self.setFailureReason = setFailureReason
        self.retryAfter = retryAfter
        self.reasonCode = reasonCode
    }

    public var description: String { "AuthError: \(message)" }
}

/// Authorization failure (§2). Carries a `message` and, when the server provided them,
/// the denied `action` and `resourceID`.
public struct AuthzError: Error, Sendable, CustomStringConvertible {
    public let message: String
    public let action: String?
    public let resourceID: String?
    /// A formatted `WWW-Authenticate: UMA` value (§20.3), present only when the guard was
    /// configured with a ``UmaChallenger`` and minting succeeded. A framework adapter should copy
    /// it onto the 403 it already returns; one that ignores it emits exactly the 403 it always did.
    ///
    /// Deliberately NOT part of ``description``: the value carries a live permission ticket, and a
    /// credential in a log line is a credential in a log line, 60-second life or not (§20.6).
    public let challenge: String?
    /// Which §27.4 rule 7 sub-type this is, on the management surface only.
    ///
    /// Rule 7 describes `NotFoundError` (404) and `ConflictError` (409) as sub-types OF
    /// `AuthzError`. Swift's §2 taxonomy is an enum over three structs and a struct cannot be
    /// subclassed, so the sub-type is carried here — the same accommodation this file already
    /// makes for `OAuthProtocolError` on ``AuthError``.
    ///
    /// The property rule 7 asks for survives it: a `catch AxiamError.authz` written before §27
    /// existed still catches both, which is precisely why 404 belongs under authorization at
    /// all. `nil` for every failure that is not one of those two.
    public let managementFailure: ManagementFailure?
    /// The `409` sub-code a management write answered (CONTRACT.md §36.3 rule 2, §36.4; contract
    /// 1.62) — `stale_version`, `strands_profile`, `has_children`, `site_gone`, `duplicate_name`,
    /// `duplicate_vlan`, `duplicate_rank`, `profile_exists` or `other`.
    ///
    /// Branch on this, never on ``message``, which an SDK does not parse. The vocabulary is
    /// **open**: a value this SDK does not name is surfaced verbatim, and is a conflict whose
    /// message is for a human. It is not the `reason` of an authorization decision (§3); the name
    /// follows that decision's own `reason_code`.
    ///
    /// The provider link operations (§38, contract 1.75) also carry one on a `403`:
    /// `current_password` with `step_up_required`, and why a provider's sign-in proves nothing
    /// with `step_up_unavailable`.
    ///
    /// `nil` for every other failure — and for a `409` from a server that predates the member, or
    /// from an operation that does not carry one.
    public let reasonCode: String?
    /// The body's `error` code, verbatim, or `nil` when the body is not a JSON object carrying
    /// one. AXIAM's own `404` says `not_found`; another server or a proxy in front does not.
    public let errorCode: String?
    /// The body's `message`, for a person to read. Set by the provider link operations and the
    /// provider sign-ins (§38, §12.1).
    public let serverMessage: String?
    /// On the `409` of a first provider sign-in whose address belongs to an account: the offer to
    /// link the two (§38.1 rule 17), for ``AxiamClient/getProviderLinkOffer(_:)`` and
    /// ``AxiamClient/acceptProviderLinkOffer(_:proof:)``. `nil` when the server made none.
    public let linkOffer: Sensitive<String>?
    /// `SecondFactorRequired` (§2, contract 1.77): a change on the caller's own account needs a
    /// ``SecondFactorProof``. Set for a `403` with `error` `step_up_required` and `reason_code`
    /// `second_factor` only. The session is as it was: repeat the operation with the proof and
    /// the password or step-up token again.
    public let secondFactorRequired: Bool

    public init(
        _ message: String,
        action: String? = nil,
        resourceID: String? = nil,
        challenge: String? = nil,
        managementFailure: ManagementFailure? = nil,
        reasonCode: String? = nil,
        errorCode: String? = nil,
        serverMessage: String? = nil,
        linkOffer: Sensitive<String>? = nil,
        secondFactorRequired: Bool = false
    ) {
        self.message = message
        self.action = action
        self.resourceID = resourceID
        self.challenge = challenge
        self.managementFailure = managementFailure
        self.reasonCode = reasonCode
        self.errorCode = errorCode
        self.serverMessage = serverMessage
        self.linkOffer = linkOffer
        self.secondFactorRequired = secondFactorRequired
    }

    public var description: String { "AuthzError: \(message)" }
}

/// Transport-level failure (§2). Carries the underlying transport error as `cause`
/// where one exists (connection refused, timeout, TLS handshake failure, DNS).
///
/// `@unchecked Sendable`: the only non-`Sendable`-typed field is `cause` (`any Error`), which is
/// set once at construction and never mutated; the struct is otherwise immutable.
public struct NetworkError: Error, @unchecked Sendable, CustomStringConvertible {
    public let message: String
    /// The underlying OS/transport error, when the failure originated below the HTTP layer.
    public let cause: (any Error)?
    /// The HTTP status code, when the failure was an HTTP error response.
    public let statusCode: Int?
    /// `true` when this is §27.4 rule 7's `ValidationError` — a `400` or `422` from the
    /// management surface.
    ///
    /// Rule 7 puts that sub-type under `NetworkError`, inherited from §2's own `400` row, and
    /// that placement has one consequence worth naming: §16 retries `NetworkError`. So the
    /// management request path checks this flag and does not retry — a body the server has
    /// already rejected must not be sent three times.
    public let isValidation: Bool

    public init(
        _ message: String,
        cause: (any Error)? = nil,
        statusCode: Int? = nil,
        isValidation: Bool = false
    ) {
        self.message = message
        self.cause = cause
        self.statusCode = statusCode
        self.isValidation = isValidation
    }

    public var description: String { "NetworkError: \(message)" }
}

// MARK: - Typed checks over the OAuth2 protocol errors (§33.4)

extension AxiamError {
    /// The `error` member of the `OAuth2ErrorResponse` this failure carries, when it is an
    /// `OAuthProtocolError` (an ``AuthError`` with ``AuthError/oauthError`` set); `nil`
    /// otherwise.
    public var oauthErrorCode: String? {
        if case .auth(let error) = self { return error.oauthError }
        return nil
    }

    /// Whether this is the `access_denied` answer — at a CIBA or device poll, **the user
    /// refused** (§33.4, §14.2 rule 3). Distinct from ``isExpiredToken``.
    public var isAccessDenied: Bool { oauthErrorCode == "access_denied" }

    /// Whether this is the `expired_token` answer — at a CIBA or device poll, **nobody decided
    /// in time**; `cibaAwait` raises the same outcome locally when it reaches its deadline
    /// (§33.4, §33.7 rule 4). Distinct from ``isAccessDenied``.
    public var isExpiredToken: Bool { oauthErrorCode == "expired_token" }

    /// Why the §32.7 SSF receiver helper refused a SET, when this is such a refusal.
    public var setFailureReason: SetFailureReason? {
        if case .auth(let error) = self { return error.setFailureReason }
        return nil
    }
}

// MARK: - HTTP status → error mapping (§2)

enum ErrorMapper {
    /// The provider link operations and the provider sign-ins (§38, §12.1): the case `mapped`
    /// is, with the codes, the message and the link offer of the body.
    static func withLinkDetails(_ mapped: AxiamError, _ body: ErrorBody?) -> AxiamError {
        switch mapped {
        case .auth(let error):
            return .auth(AuthError(error.message, reasonCode: body?.reason_code))
        case .authz(let error):
            return .authz(AuthzError(
                error.message, action: error.action, resourceID: error.resourceID,
                managementFailure: error.managementFailure, reasonCode: body?.reason_code,
                errorCode: body?.error, serverMessage: body?.message, linkOffer: body?.link_offer))
        case .network:
            return mapped
        }
    }

    /// `mapped` with the codes of a `403`'s body, and marked where they name a missing second
    /// factor (§2, contract 1.77).
    static func withStepUp(_ mapped: AxiamError, status: Int, _ body: ErrorBody?) -> AxiamError {
        guard status == 403, case .authz(let error) = mapped, body?.error == "step_up_required"
        else { return mapped }
        return .authz(AuthzError(
            error.message, action: error.action, resourceID: error.resourceID,
            managementFailure: error.managementFailure, reasonCode: body?.reason_code,
            errorCode: body?.error, serverMessage: body?.message, linkOffer: body?.link_offer,
            secondFactorRequired: body?.reason_code == "second_factor"))
    }

    /// The §27.4 rule 7 mapping, which REFINES `map(status:...)` rather than replacing it.
    ///
    /// Every status keeps the case §2 already gave it — 404 and 409 stay `.authz`, 400 and 422
    /// stay `.network` — and gains a discriminator saying which sub-type it is. An SDK that
    /// moved a status to a different case here would break `catch` blocks written against §2.
    ///
    /// 404 is the one worth reading twice. §2 has no row for it; rule 7 puts it under
    /// authorization because AXIAM answers 404 for an object in another tenant precisely so a
    /// probing caller cannot distinguish "does not exist" from "exists, not yours".
    static func mapManagement(
        status: Int,
        message: String,
        action: String? = nil,
        resourceID: String? = nil,
        reasonCode: String? = nil,
        errorCode: String? = nil
    ) -> AxiamError {
        switch status {
        case 404:
            return .authz(AuthzError(
                message, action: action, resourceID: resourceID, managementFailure: .notFound,
                errorCode: errorCode))
        case 409:
            // §36.4: a `409`'s `reason_code` is surfaced as the server spelled it. It is read
            // for a 409 only, so no other status grows a member it was never specified to have.
            return .authz(AuthzError(
                message, action: action, resourceID: resourceID, managementFailure: .conflict,
                reasonCode: reasonCode, errorCode: errorCode))
        case 400, 422:
            return .network(NetworkError(message, statusCode: status, isValidation: true))
        default:
            return map(status: status, message: message, action: action, resourceID: resourceID)
        }
    }

    /// Maps an HTTP status code to the contract's error taxonomy (§2). Only called for
    /// non-2xx statuses. `body` is the (already-read) response body used to enrich
    /// `AuthzError` with `action`/`resource_id` when available.
    static func map(status: Int, message: String, action: String? = nil, resourceID: String? = nil) -> AxiamError {
        switch status {
        case 401:
            return .auth(AuthError(message))
        case 403, 409:
            return .authz(AuthzError(message, action: action, resourceID: resourceID))
        case 400, 408, 429:
            return .network(NetworkError(message, statusCode: status))
        default:
            // 5xx and any other unexpected status are transport-level per §2.
            return .network(NetworkError(message, statusCode: status))
        }
    }
}
