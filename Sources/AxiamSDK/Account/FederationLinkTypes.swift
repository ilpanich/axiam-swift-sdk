import Foundation

// CONTRACT.md §38 (contract 1.74) — the values the self-service link operations return.
//
// None of them carries a secret: the inputs that are secret (`current_password`,
// `invitation_token`, `id_token`, `nonce`, `code`) are `Sensitive` arguments and are never
// stored on a result. `state` is single-use but not secret (§38.3), and `authorizeURL`,
// `externalAccount` and `externalEmail` are shown to the person, so none of those is wrapped.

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

    public init(
        id: String,
        federationConfigID: String,
        providerName: String,
        providerKind: String,
        externalAccount: String,
        externalEmail: String? = nil,
        createdAt: String
    ) {
        self.id = id
        self.federationConfigID = federationConfigID
        self.providerName = providerName
        self.providerKind = providerKind
        self.externalAccount = externalAccount
        self.externalEmail = externalEmail
        self.createdAt = createdAt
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

    public init(links: [LinkedProvider], providers: [LinkableProvider]) {
        self.links = links
        self.providers = providers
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

// MARK: - Wire types

struct LinkedProviderWire: Decodable {
    let id: String
    let federation_config_id: String
    let provider_name: String
    let provider_kind: String
    let external_account: String
    let external_email: String?
    let created_at: String

    var value: LinkedProvider {
        LinkedProvider(
            id: id, federationConfigID: federation_config_id, providerName: provider_name,
            providerKind: provider_kind, externalAccount: external_account,
            externalEmail: external_email, createdAt: created_at)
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
}

struct StartFederationLinkWire: Decodable {
    let authorize_url: String
    let state: String
    let expires_in_secs: Int
}

struct FederationLinkResultWire: Decodable {
    let link: LinkedProviderWire
    let already_linked: Bool

    var value: ProviderLinkResult {
        ProviderLinkResult(link: link.value, alreadyLinked: already_linked)
    }
}
