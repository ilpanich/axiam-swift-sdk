import Crypto
import Foundation
import XCTest

@testable import AxiamSDK

/// The shared vectors of contract 1.77 (`conformance-vectors.json`, §34.21), every case of every
/// group that binds this SDK, through its public entry points.
enum ConformanceVectors {
    private static let data: Data = {
        guard let url = Bundle.module.url(forResource: "conformance-vectors", withExtension: "json"),
              let data = try? Data(contentsOf: url)
        else { fatalError("conformance-vectors.json is missing from the test bundle") }
        return data
    }()

    static var groups: [String: Any] {
        let root = try! JSONSerialization.jsonObject(with: data) as! [String: Any]
        return root["groups"] as! [String: Any]
    }

    static func group(_ name: String) -> [String: Any] { groups[name] as! [String: Any] }

    static func cases(_ name: String) -> [[String: Any]] {
        group(name)["cases"] as! [[String: Any]]
    }

    /// A `body_parts` body: the parts one after the other, each `repeat` times.
    static func body(_ item: [String: Any]) -> Data {
        var body = Data()
        for part in item["body_parts"] as! [[String: Any]] {
            let bytes = Data(base64Encoded: part["b64"] as! String)!
            for _ in 0..<(part["repeat"] as? Int ?? 1) { body.append(bytes) }
        }
        return body
    }

    static func hex(_ text: String) -> Data {
        var out = Data()
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            out.append(UInt8(text[index..<next], radix: 16)!)
            index = next
        }
        return out
    }
}

final class ConformanceVectorsTests: XCTestCase {
    private func refuses(_ item: [String: Any], _ yes: String = "refuse", _ no: String) -> Bool? {
        switch item["expect"] as? String {
        case yes: return true
        case no: return false
        default:
            XCTFail("unknown expect in \(item["name"] ?? "?")")
            return nil
        }
    }

    // MARK: - §22.2, §22.3

    func testReactorEvents() throws {
        let group = ConformanceVectors.group("reactor_events")
        let key = Sensitive(ConformanceVectors.hex(group["subkey_hex"] as! String))
        let now = Date(timeIntervalSince1970: (group["now"] as! NSNumber).doubleValue)
        var seen: [String: Date] = [:]
        for item in ConformanceVectors.cases("reactor_events") {
            guard let refused = refuses(item, "refuse", "handle") else { continue }
            let result = try ReactorProtocol.verifyEvent(
                signingKey: key, body: ConformanceVectors.body(item),
                expectedTenantID: group["tenant_id"] as! String, now: now, seenNonces: &seen)
            let name = item["name"] as! String
            switch result {
            case .success(let event):
                XCTAssertFalse(refused, "\(name) was handled")
                XCTAssertNotNil(
                    try? JSONSerialization.jsonObject(with: Data(event.payloadJSON.utf8))
                        as? [String: Any],
                    name)
            case .failure(let why):
                XCTAssertTrue(refused, "\(name) was refused: \(why)")
            }
        }
    }

    // MARK: - §10.4 rule 3

    func testRevocationFeed() async {
        let group = ConformanceVectors.group("revocation_feed")
        let held = group["held_sid"] as! String
        let first = #"{"alg":"SHA-256","ttl":900,"revoked":["\#(RevocationFeed.entry(for: held))"]}"#
        for item in ConformanceVectors.cases("revocation_feed") {
            let name = item["name"] as! String
            guard ["replaced", "kept"].contains(item["set"] as? String ?? "") else {
                XCTFail("unknown expectation in \(name)")
                continue
            }
            let transport = GateTransport()
            transport.answer("/revocations", .body(200, first, []))
            let feed = RevocationFeed(
                transport: transport, baseURL: URL(string: "https://iam.example.test")!)
            await feed.refresh()
            transport.answer(
                "/revocations",
                .body((item["status"] as! NSNumber).intValue, item["body"] as! String, []))
            await feed.refresh()
            for sid in item["revoked"] as! [String] {
                let revoked = await feed.isRevoked(sid)
                XCTAssertTrue(revoked, "\(name): \(sid) was admitted")
            }
            for sid in item["admitted"] as! [String] {
                let revoked = await feed.isRevoked(sid)
                XCTAssertFalse(revoked, "\(name): \(sid) was rejected")
            }
        }
    }
}
