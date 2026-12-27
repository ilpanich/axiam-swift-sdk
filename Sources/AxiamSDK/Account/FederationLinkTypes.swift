import Foundation

// CONTRACT.md §38 (contract 1.74) — the values the self-service link operations return.
//
// The inputs that are secret (`current_password`, `invitation_token`, `id_token`, `nonce`,
// `code`, `offer`) are `Sensitive` arguments and are never stored on a result; the step-up token
// and the server's nonce (contract 1.75) are `Sensitive` on theirs. `state` is
// single-use but not secret (§38.3), and `authorizeURL`, `externalAccount` and `externalEmail` are shown to the person, so none of those is wrapped.

/// A federation protocol as `list_my_provider_links` reports it (`OidcConnect`, `OAuth2`,
/// `Saml`), decoded **openly**: a value this SDK does not list keeps its text rather than
/// failing the response or collapsing into an anonymous unknown case (§38.5 test 3).
public struct ProviderLinkProtocol: RawRepresentable, Hashable, Sendable, Codable,
    CustomStringConvertible
{
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }

    /// OpenID Connect.
    public static let oidcConnect = ProviderLinkProtocol(rawValue: "OidcConnect")
    /// Plain OAuth2 (a provider such as GitHub that issues no ID token).
    public static let oauth2 = ProviderLinkProtocol(rawValue: "OAuth2")
    /// SAML 2.0. Never linkable in the browser flow (`linkableInBrowser` is `false`).
    public static let saml = ProviderLinkProtocol(rawValue: "Saml")

    /// Whether this is one of the three values this SDK names.
    public var isKnown: Bool { [Self.oidcConnect, .oauth2, .saml].contains(self) }

    public var description: String { rawValue }

    public init(from decoder: any Decoder) throws {
        rawValue = try decoder.singleValueContainer().decode(String.self)
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// One provider identity linked to the signed-in account (`LinkedProviderResponse`).
public struct LinkedProvider: Sendable, Equatable {
    /// The link's id — what ``AxiamClient/unlinkProvider(linkID:currentPassword:)`` takes.
    public let id: String
    /// The federation provider (configuration) this link belongs to.
    public let federationConfigID: String
    /// The provider's display name, as the sign-in page shows it.
    public let providerName: String
    /// The provider's kind (`google`, `apple`, `github`, `generic_oidc`, …), as the server
    /// spelled it. An open set: a kind this SDK has never seen is kept verbatim.
    public let providerKind: String
    /// **Show this to the person before calling the link done** (§38.1 rule 3, rule 13): the
    /// email the provider reported or, when it reported none, its subject masked to the last
    /// four characters — how the owner recognises which of their accounts was linked.
    public let externalAccount: String
    /// The email the provider reported when the link was made, if any.
    public let externalEmail: String?
    /// When the link was made (RFC 3339, as the server sent it).
    public let createdAt: String
    /// Whether a new sign-in at this provider can confirm a change to the links (contract 1.75).
    /// `true` is no promise: the provider may turn out not to say when the person signed in.
    /// `nil` when the server did not say.
    public let canStepUp: Bool?

    public init(
        id: String,
        federationConfigID: String,
        providerName: String,
        providerKind: String,
        externalAccount: String,
        externalEmail: String? = nil,
        createdAt: String,
        canStepUp: Bool? = nil
    ) {
        self.id = id
        self.federationConfigID = federationConfigID
        self.providerName = providerName
        self.providerKind = providerKind
        self.externalAccount = externalAccount
        self.externalEmail = externalEmail
        self.createdAt = createdAt
        self.canStepUp = canStepUp
    }
}

/// A provider the signed-in account could link (`LinkableProviderResponse`).
public struct LinkableProvider: Sendable, Equatable {
    /// The provider's configuration id — what ``AxiamClient/startProviderLink(federationConfigID:redirectURI:currentPassword:invitationToken:)``
    /// and ``AxiamClient/linkProviderIdToken(provider:idToken:nonce:currentPassword:)`` take.
    public let id: String
    /// Display name.
    public let providerName: String
    /// Kind (`google`, `apple`, `github`, `generic_oidc`, …), kept verbatim.
    public let providerKind: String
    /// The provider's protocol, decoded openly.
    public let `protocol`: ProviderLinkProtocol
    /// Whether the browser flow (start → provider → complete) supports it. `false` for SAML
    /// providers and for **Sign in with Apple**, whose browser return is a cross-site form post:
    /// Apple is linked from an app with a native ID token.
    public let linkableInBrowser: Bool
    /// Whether an app may link it with a native ID token (the provider lists the app's client
    /// IDs).
    public let linkableWithNativeToken: Bool

    public init(
        id: String,
        providerName: String,
        providerKind: String,
        protocol: ProviderLinkProtocol,
        linkableInBrowser: Bool,
        linkableWithNativeToken: Bool
    ) {
        self.id = id
        self.providerName = providerName
        self.providerKind = providerKind
        self.protocol = `protocol`
        self.linkableInBrowser = linkableInBrowser
        self.linkableWithNativeToken = linkableWithNativeToken
    }
}

/// The answer to ``AxiamClient/listMyProviderLinks()`` (`MyFederationLinksResponse`).
public struct MyProviderLinks: Sendable, Equatable {
    /// The signed-in account's links.
    public let links: [LinkedProvider]
    /// The providers effective for the account's tenant, each saying how it can be linked.
    public let providers: [LinkableProvider]
    /// How the account confirms a change to its links (contract 1.75). `nil` when the server did
    /// not say.
    public let stepUp: LinkStepUpKind?
    /// Only with ``LinkStepUpKind/unavailable``: how the account can get a password.
    public let firstPassword: FirstPasswordKind?
    /// Whether a provider manages the account (§38.1 rule 19); `false` when an older server does
    /// not say. Then only an administrator can change the links, or invite the person to add one:
    /// any other change is a `403` with ``AuthzError/reasonCode`` `managed_by_provider`, whatever
    /// ``stepUp`` and ``LinkedProvider/canStepUp`` say. Leave the decision to the server.
    public let managed: Bool

    public init(
        links: [LinkedProvider], providers: [LinkableProvider],
        stepUp: LinkStepUpKind? = nil, firstPassword: FirstPasswordKind? = nil,
        managed: Bool = false
    ) {
        self.links = links
        self.providers = providers
        self.stepUp = stepUp
        self.firstPassword = firstPassword
        self.managed = managed
    }
}

/// The answer to ``AxiamClient/startProviderLink(federationConfigID:redirectURI:currentPassword:invitationToken:)``
/// (`StartFederationLinkResponse`).
///
/// Send the browser to ``authorizeURL`` — this SDK does not open it (§38.1 rule 11) — and, at
/// the `redirect_uri` callback, pass the `state` and `code` the provider returned to
/// ``AxiamClient/completeProviderLink(state:code:)`` **on the same client** (rule 10).
public struct ProviderLinkStart: Sendable, Equatable {
    /// The provider's authorization URL. Not secret; not wrapped.
    public let authorizeURL: String
    /// The `state` the provider will return. Not secret, but single-use: keep it to recognise
    /// this link attempt at the callback.
    public let state: String
    /// Seconds until the attempt expires (ten minutes on the reference server).
    public let expiresInSecs: Int

    public init(authorizeURL: String, state: String, expiresInSecs: Int) {
        self.authorizeURL = authorizeURL
        self.state = state
        self.expiresInSecs = expiresInSecs
    }
}

/// The outcome of a link (`FederationLinkResultResponse`) — browser or native.
///
/// **Both values of ``alreadyLinked`` are a success** (§38.1 rule 12): `true` means the
/// identity was linked to this account already and nothing was written. Either way, show
/// ``link``'s ``LinkedProvider/externalAccount`` to the person (rule 13).
public struct ProviderLinkResult: Sendable, Equatable {
    /// The link.
    public let link: LinkedProvider
    /// `true` when this identity was already linked to the caller and nothing changed.
    public let alreadyLinked: Bool

    public init(link: LinkedProvider, alreadyLinked: Bool) {
        self.link = link
        self.alreadyLinked = alreadyLinked
    }
}

// MARK: - Contract 1.75: step-up, native attempts and link offers

/// How an account confirms a change to its links (§38.1 rule 14), an open set.
public struct LinkStepUpKind: RawRepresentable, Hashable, Sendable {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }

    /// Send ``LinkProof/password(_:)``.
    public static let password = LinkStepUpKind(rawValue: "password")
    /// Step up at a linked provider whose ``LinkedProvider/canStepUp`` is `true`.
    public static let provider = LinkStepUpKind(rawValue: "provider")
    /// Neither; see ``FirstPasswordKind``.
    public static let unavailable = LinkStepUpKind(rawValue: "unavailable")
}

/// How an account that cannot confirm a change gets a password, an open set.
///
/// Whether an account without a password can set one by "forgot password" depends on its
/// providers. Show the server's message, or use this value; do not add advice of your own.
public struct FirstPasswordKind: RawRepresentable, Hashable, Sendable {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }

    /// "Forgot password" works.
    public static let resetMail = FirstPasswordKind(rawValue: "reset_mail")
    /// "Forgot password" works once the address is verified.
    public static let verifyEmailFirst = FirstPasswordKind(rawValue: "verify_email_first")
    /// An administrator sets it.
    public static let administrator = FirstPasswordKind(rawValue: "administrator")
}

/// What confirms a change to the links (§38.1 rule 15): the caller's current password, or the
/// token of a step-up at a linked provider.
///
/// The application chooses; the SDK never picks, keeps or converts one. The content cannot be
/// read back and is in no log or error.
public struct LinkProof: Sendable, CustomStringConvertible {
    let currentPassword: Sensitive<String>?
    let stepUpToken: Sensitive<String>?

    /// The account's current password (a directory account: its directory password).
    public static func password(_ currentPassword: Sensitive<String>) -> LinkProof {
        LinkProof(currentPassword: currentPassword, stepUpToken: nil)
    }

    /// The ``ProviderLinkStepUp/stepUpToken`` of
    /// ``AxiamClient/completeProviderLinkStepUp(state:code:)``. Used once, valid five minutes.
    public static func stepUpToken(_ token: Sensitive<String>) -> LinkProof {
        LinkProof(currentPassword: nil, stepUpToken: token)
    }

    public var description: String { "LinkProof([SENSITIVE])" }
}

/// The answer to ``AxiamClient/completeProviderLinkStepUp(state:code:)``.
public struct ProviderLinkStepUp: Sendable {
    /// Give it to ``LinkProof/stepUpToken(_:)``. Used once, and belongs to this session.
    public let stepUpToken: Sensitive<String>
    /// Seconds until the token expires (five minutes on the server).
    public let expiresInSecs: Int
}

/// The answer to ``AxiamClient/startNativeProviderLink(provider:)``.
public struct NativeProviderLinkStart: Sendable {
    /// Pass it with the ID token to
    /// ``AxiamClient/linkProviderIdTokenWithProof(provider:idToken:nonce:proof:state:)``.
    public let state: String
    /// The raw nonce, to pass beside ``state``. Not for the provider.
    public let nonce: Sensitive<String>
    /// The lower-case SHA-256 hex of ``nonce``: give this one to the provider's SDK.
    public let nonceSHA256: String
    /// Seconds until the attempt expires (ten minutes on the server).
    public let expiresInSecs: Int
}

/// Who is about to be linked, all of it as the provider reported it (§38.1 rule 17).
///
/// It says nothing about the account, so do not conclude that the account has a password.
public struct ProviderLinkOffer: Sendable, Equatable {
    /// The provider's display name.
    public let providerName: String
    /// The provider's kind, kept verbatim.
    public let providerKind: String
    /// The provider, as in the public provider list.
    public let federationConfigID: String
    /// The account at the provider. **Show it, and ``externalName``, before asking for a
    /// password.** Without an ``externalName`` it is the provider's masked subject.
    public let externalAccount: String
    /// The provider's name for the person, if it gave one.
    public let externalName: String?
    /// The address, to fill in on the sign-in page.
    public let email: String
    /// The organization to sign in to.
    public let orgSlug: String
    /// The tenant to sign in to; `nil` for the organization's own scope.
    public let tenantSlug: String?
    /// Seconds until the offer expires.
    public let expiresInSecs: Int
}

// MARK: - Wire types

struct LinkedProviderWire: Decodable {
    let id: String
    let federation_config_id: String
    let provider_name: String
    let provider_kind: String
    let external_account: String
    let external_email: String?
    let created_at: String
    let can_step_up: Lenient<Bool>?

    var value: LinkedProvider {
        LinkedProvider(
            id: id, federationConfigID: federation_config_id, providerName: provider_name,
            providerKind: provider_kind, externalAccount: external_account,
            externalEmail: external_email, createdAt: created_at, canStepUp: can_step_up?.value)
    }
}

struct LinkableProviderWire: Decodable {
    let id: String
    let provider_name: String
    let provider_kind: String
    let `protocol`: ProviderLinkProtocol
    let linkable_in_browser: Bool
    let linkable_with_native_token: Bool

    var value: LinkableProvider {
        LinkableProvider(
            id: id, providerName: provider_name, providerKind: provider_kind,
            protocol: `protocol`, linkableInBrowser: linkable_in_browser,
            linkableWithNativeToken: linkable_with_native_token)
    }
}

struct MyFederationLinksWire: Decodable {
    let links: [LinkedProviderWire]
    let providers: [LinkableProviderWire]
    let step_up: Lenient<String>?
    let first_password: Lenient<String>?
    let managed: Lenient<Bool>?
}

/// An optional member that must not fail the whole answer: another type reads as `nil`.
struct Lenient<Value: Decodable>: Decodable {
    let value: Value?
    init(from decoder: any Decoder) throws { value = try? Value(from: decoder) }
}

struct StartFederationLinkWire: Decodable {
    let authorize_url: String
    let state: String
    let expires_in_secs: Int

    var value: ProviderLinkStart {
        ProviderLinkStart(authorizeURL: authorize_url, state: state, expiresInSecs: expires_in_secs)
    }
}

struct LinkStepUpWire: Decodable {
    let step_up_token: String
    let expires_in_secs: Int
}

struct StartNativeFederationLinkWire: Decodable {
    let state: String
    let nonce: String
    let nonce_sha256: String
    let expires_in_secs: Int
}

struct LinkOfferWire: Decodable {
    let provider_name: String
    let provider_kind: String
    let federation_config_id: String
    let external_account: String
    let external_name: String?
    let email: String
    let org_slug: String
    let tenant_slug: String?
    let expires_in_secs: Int
}

struct FederationLinkResultWire: Decodable {
    let link: LinkedProviderWire
    let already_linked: Bool

    var value: ProviderLinkResult {
        ProviderLinkResult(link: link.value, alreadyLinked: already_linked)
    }
}
