import XCTest
@testable import AxiamSDK

/// Contract 1.75 (§27.17, §5.2.2): the members a server up to AXIAM 1.7.1 does not send, revoking
/// an initial access token, and the name of the acting tenant.
final class Contract175Tests: XCTestCase {
    private static let id = "55555555-5555-4555-8555-555555555555"

    /// A `FederationConfigResponse` as AXIAM 1.7.1 sends it, with the given members added.
    private static func config(_ extra: String = "", trust: String = "") -> String {
        """
        {"allow_sha1_signatures":false,"allow_tenant_inheritance":false,"allowed_algorithms":[],\
        "allowed_issuer_tenants":[],"attribute_map":null,"client_id":"rp","created_at":"2026-10-05T00:00:00Z",\
        "effective_scopes":[],"enabled":true,"has_bundled_mark":false,"id":"\(id)",\
        "mints_client_secret":false,"native_login":{"client_ids":[],"enabled":false,"max_token_age_secs":300},\
        "pkce_required":true,"protocol":"OidcConnect","provider":"idp","provider_kind":"generic_oidc",\
        "scopes":[],"tenant_id":"\(ManagementFixture.tenantID)","updated_at":"2026-10-05T00:00:00Z",\(extra)\
        "token_exchange":{\(trust)"accepted_audiences":["api"],"enabled":true,"max_token_age_secs":300,\
        "scope_map":{},"subject_mapping":"email"}}
        """
    }

    private func assertLastBody(_ transport: ManagementStubTransport, _ expected: String) throws {
        let decoder = JSONDecoder()
        let sent = try decoder.decode(ManagementJSON.self, from: XCTUnwrap(transport.last?.body))
        XCTAssertEqual(sent, try decoder.decode(ManagementJSON.self, from: Data(expected.utf8)))
    }

    /// §27.17 (p), required test.
    func testAConfigurationOfAnOlderServerDecodesWithTheDefaultsEverywhere() async throws {
        let (client, _) = try await ManagementFixture.signedIn([
            (status: 200, body: #"{"items":[\#(Self.config())],"total":1,"offset":0,"limit":50}"#),
            (status: 200, body: Self.config()),
            (status: 200, body: Self.config()),
            (status: 201, body: Self.config()),
        ])
        var reads = try await client.federation.listConfigs().items
        reads.append(try await client.federation.getConfig(id: Self.id))
        reads.append(try await client.federation.updateConfig(id: Self.id, body: UpdateFederationConfigRequest()))
        reads.append(try await client.federation.createConfig(body: CreateFederationConfigRequest(
            clientID: "rp", clientSecret: Sensitive(SecretKit.random()), protocol: "OidcConnect", provider: "idp")))

        XCTAssertEqual(reads.count, 4)
        for read in reads {
            XCTAssertFalse(read.managesAccounts)
            XCTAssertEqual(read.tokenExchange.allowedClientIds, [])
            XCTAssertFalse(read.tokenExchange.singleUse)
            XCTAssertEqual(read.tokenExchange.acceptedAudiences, ["api"])
        }
    }

    func testWhatANewerServerSendsIsKept() async throws {
        let (client, _) = try await ManagementFixture.signedIn([
            (status: 200, body: Self.config(
                #""manages_accounts":true,"#, trust: #""allowed_client_ids":["gateway"],"single_use":true,"#)),
        ])
        let read = try await client.federation.getConfig(id: Self.id)
        XCTAssertTrue(read.managesAccounts)
        XCTAssertEqual(read.tokenExchange.allowedClientIds, ["gateway"])
        XCTAssertTrue(read.tokenExchange.singleUse)
    }

    /// An empty list or string that is given clears; it does not mean "not set".
    func testAnEmptyListOrStringThatIsGivenIsSentAndAnOmittedMemberIsNot() async throws {
        let (client, transport) = try await ManagementFixture.signedIn([
            (status: 200, body: Self.config()), (status: 200, body: Self.config()),
        ])
        _ = try await client.federation.updateConfig(id: Self.id, body: UpdateFederationConfigRequest(
            allowedIssuerTenants: [], metadataURL: "",
            tokenExchange: TokenExchangeTrustRequest(acceptedAudiences: [], allowedClientIds: [])))
        try assertLastBody(
            transport,
            #"{"allowed_issuer_tenants":[],"metadata_url":"","#
                + #""token_exchange":{"accepted_audiences":[],"allowed_client_ids":[]}}"#)

        _ = try await client.federation.updateConfig(
            id: Self.id, body: UpdateFederationConfigRequest(managesAccounts: true))
        try assertLastBody(transport, #"{"manages_accounts":true}"#)
    }

    func testRevokingAnInitialAccessTokenSendsOneDeleteWithoutABody() async throws {
        let (client, transport) = try await ManagementFixture.signedIn([(status: 204, body: "")])
        try await client.oauth2Clients.revokeRegistrationToken(tokenID: Self.id)
        XCTAssertEqual(transport.count, 1)
        XCTAssertEqual(transport.last?.method, "DELETE")
        XCTAssertEqual(transport.last?.path, "/api/v1/oauth2-clients/registration-tokens/\(Self.id)")
        XCTAssertNil(transport.last?.body)
    }

    func testARevocationAnswered404Or409IsReportedAndNotRepeated() async throws {
        for (status, failure) in [(404, ManagementFailure.notFound), (409, .conflict)] {
            let (client, transport) = try await ManagementFixture.signedIn([
                (status: status, body: #"{"error":"x","message":"y"}"#),
            ])
            do {
                try await client.oauth2Clients.revokeRegistrationToken(tokenID: Self.id)
                XCTFail("\(status): expected an error")
            } catch let AxiamError.authz(error) {
                XCTAssertEqual(error.managementFailure, failure)
            }
            XCTAssertEqual(transport.count, 1)
        }
    }

    func testTheTokenListSaysWhenATokenWasRevoked() async throws {
        let tokens = ["", #","revoked_at":null"#, #","revoked_at":"2026-10-05T01:00:00Z""#].map {
            #"{"id":"\#(Self.id)","tenant_id":"\#(ManagementFixture.tenantID)","created_by":"\#(Self.id)","name":"ci","#
                + #""created_at":"2026-10-05T00:00:00Z","expires_at":"2026-10-06T00:00:00Z","used_at":null\#($0)}"#
        }
        let (client, _) = try await ManagementFixture.signedIn([
            (status: 200, body: "[\(tokens.joined(separator: ","))]"),
        ])
        let revoked = try await client.oauth2Clients.listRegistrationTokens().map(\.revokedAt)
        XCTAssertEqual(revoked, [nil, nil, "2026-10-05T01:00:00Z"])
    }

    /// §5.2.2: `tenant_name` is a label, `nil` when the server does not send it.
    func testTheActingTenantsNameIsReported() throws {
        for name in ["Acme Ltd", nil] {
            var body = TestKit.loginSuccessBody()
            var user = try XCTUnwrap(body["user"] as? [String: Any])
            user["tenant_name"] = name
            body["user"] = user
            let decoded = try JSONDecoder().decode(
                LoginSuccessResponse.self, from: JSONSerialization.data(withJSONObject: body))
            XCTAssertEqual(decoded.toUser().actingTenantName, name)
        }
    }
}
