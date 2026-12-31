import XCTest
@testable import AxiamSDK

/// A broker URL can hold a password: no refusal repeats any of it.
final class AmqpsErrorTextTests: XCTestCase {
    func testNoRefusalRepeatsTheURL() {
        let secret = "s" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let urls = [
            "user:\(secret)", "\(secret)", "\(secret)://broker", "amqps://user:\(secret)",
            "amqps://u:\(secret)@/v", "amqps://u:\(secret)@broker:99x/v", "amqps:///\(secret)",
            "amqps://:5671/\(secret)", "amqps://[broker/\(secret)",
        ]
        for url in urls {
            XCTAssertThrowsError(try amqpsEndpoint(url)) { error in
                for rendering in SecretKit.renderings(error) {
                    XCTAssertFalse(SecretKit.leaks(rendering, secret), url.replacingOccurrences(of: secret, with: "…"))
                }
            }
        }
    }
}
