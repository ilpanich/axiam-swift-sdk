import XCTest
import Foundation
@testable import AxiamSDK

/// §13.3 rules 9 to 11 (contract 1.75): every case of `webhook-signature-vectors.json`.
final class WebhookV2Tests: XCTestCase {
    private struct Vector: Decodable {
        let name: String
        let secret: String
        let now: Double
        let require_v2: Bool
        let signature_header: String
        let delivery_header: String?
        let event_header: String?
        let body_hex: String
        let expect: String
        let signed_by: String?

        var body: Data { Data(AxiamWebhooks.hexDecode(body_hex) ?? []) }

        func verify(header: String? = nil, delivery: String? = nil, event: String? = nil) throws -> AxiamWebhookEvent {
            try AxiamWebhooks.verify(
                secret: secret, signatureHeader: header ?? signature_header, body: body,
                eventType: event ?? event_header, deliveryID: delivery ?? delivery_header,
                now: Date(timeIntervalSince1970: now), requireV2: require_v2)
        }
    }

    private struct File: Decodable { let cases: [Vector] }

    private func vectors() throws -> [Vector] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "webhook-signature-vectors", withExtension: "json"))
        return try JSONDecoder().decode(File.self, from: Data(contentsOf: url)).cases
    }

    private func vector(_ name: String) throws -> Vector {
        try XCTUnwrap(vectors().first { $0.name == name })
    }

    private func check(_ vector: Vector, _ result: Result<AxiamWebhookEvent, Error>) throws {
        switch result {
        case .failure(let error):
            XCTAssertEqual(vector.expect, "reject", "\(vector.name): \(error)")
            XCTAssertTrue(error is AxiamWebhookError, vector.name)
        case .success(let event):
            XCTAssertEqual(vector.expect, "accept", vector.name)
            XCTAssertEqual(event.signatureVersion.rawValue, vector.signed_by, vector.name)
            XCTAssertEqual(event.body, vector.body, vector.name)
            if event.signatureVersion == .v2 {
                XCTAssertEqual(event.deliveryID, vector.delivery_header, vector.name)
                XCTAssertEqual(event.eventType, vector.event_header, vector.name)
            } else {
                XCTAssertNil(event.deliveryID, vector.name)
                let json = try JSONSerialization.jsonObject(with: vector.body) as? [String: Any]
                XCTAssertEqual(event.eventType, json?["event"] as? String, vector.name)
            }
        }
    }

    func testEveryVector() throws {
        let all = try vectors()
        XCTAssertEqual(all.count, 40)
        for vector in all {
            try check(vector, Result { try vector.verify() })
        }
    }

    /// The `headers:` form reads both values itself, names in any case.
    func testEveryVectorThroughTheHeadersForm() throws {
        for vector in try vectors() {
            var headers = ["x-axiam-signature": vector.signature_header]
            headers["X-AXIAM-DELIVERY"] = vector.delivery_header
            headers["x-Axiam-Event"] = vector.event_header
            try check(vector, Result {
                try AxiamWebhooks.verify(
                    secret: Sensitive(vector.secret), headers: headers, body: vector.body,
                    now: Date(timeIntervalSince1970: vector.now), requireV2: vector.require_v2)
            })
        }
    }

    func testAValueOutsideVisibleAsciiOrTooLongIsRefused() throws {
        let mixed = try vector("mixed")
        for bad in ["", " ", "a b", "a\nb", "é", String(repeating: "a", count: 129)] {
            XCTAssertThrowsError(try mixed.verify(delivery: bad), bad)
        }
        for bad in ["", "a\tb", String(repeating: "a", count: 256)] {
            XCTAssertThrowsError(try mixed.verify(event: bad), bad)
        }
    }

    func testAnUndecodableV2IsNotFallenBackFrom() throws {
        let v1Only = try vector("v1_only_default")
        for bad in ["v2=", "v2=zz", "v2=00"] {
            XCTAssertThrowsError(try v1Only.verify(header: v1Only.signature_header + "," + bad), bad)
        }
    }

    /// §13.3 rule 3: only spaces and tabs are removed, and only ASCII hex is hex.
    func testOnlySpacesTabsAndAsciiHexAreRead() throws {
        let mixed = try vector("mixed")
        let hex = try XCTUnwrap(mixed.signature_header.components(separatedBy: "v2=").last)
        XCTAssertEqual(
            try mixed.verify(header: "\tt = 1785700000\t, v2 =\t\(hex) ").signatureVersion, .v2)
        XCTAssertThrowsError(try mixed.verify(header: "\u{a0}t=1785700000,v2=\(hex)"))
        XCTAssertThrowsError(try mixed.verify(header: "t=1785700000,v2=\(hex)\u{a0}"))
        let fullWidth = hex.replacingOccurrences(of: "0", with: "\u{ff10}")
        XCTAssertThrowsError(try mixed.verify(header: "t=1785700000,v2=\(fullWidth)"))
    }

    /// Bytes decide, not grapheme clusters: a combining mark after `=` does not hide the `v2`.
    func testACombiningMarkDoesNotHideAnElement() throws {
        let v1Only = try vector("v1_only_default")
        XCTAssertThrowsError(try v1Only.verify(header: v1Only.signature_header + ",v2=\u{301}00"))
    }

    func testTheSecondOfTwoSignaturesMayMatchAndABadOneStopsNothing() throws {
        let mixed = try vector("mixed")
        let zeros = String(repeating: "0", count: 128)
        let header = mixed.signature_header
            .replacingOccurrences(of: ",v1=", with: ",v1=zz,v1=\(zeros.prefix(64)),v1=")
            .replacingOccurrences(of: ",v2=", with: ",v2=zz,v2=\(zeros),v2=")
        XCTAssertEqual(try mixed.verify(header: header).signatureVersion, .v2)
    }

    func testAFailureNamesNeitherTheSecretNorAnExpectedValue() throws {
        let wrong = try vector("wrong_v2_good_v1")
        let expected = try XCTUnwrap(try vector("mixed").signature_header.components(separatedBy: "v2=").last)
        do {
            _ = try wrong.verify()
            XCTFail("expected a failure")
        } catch {
            let rendered = "\(error)"
            XCTAssertFalse(rendered.contains(expected))
            XCTAssertFalse(rendered.contains(wrong.secret))
        }
    }
}
