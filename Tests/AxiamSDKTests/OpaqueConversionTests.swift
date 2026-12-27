import XCTest
@testable import AxiamSDK

final class OpaqueConversionTests: XCTestCase {
    func testAnEnrolmentConvertsToTheTypeTheManagementRequestsCarry() {
        let model = OpaqueEnrollment(opaque_session: "session", registration_record: "0a1b").managementModel

        XCTAssertEqual(model.opaqueSession, "session")
        XCTAssertEqual(model.registrationRecord, "0a1b")
    }
}
