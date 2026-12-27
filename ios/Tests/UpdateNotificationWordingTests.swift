import XCTest
@testable import IPAWatch

final class UpdateNotificationWordingTests: XCTestCase {
    func testUpdateNotificationDoesNotClaimStoredBaselineIsInstalled() {
        let notice = UpdateNotice(id: "notice", appID: "app", name: "Madeira",
            installed: "0.2.0", version: "0.3.0", iconData: nil, iconURL: nil)
        XCTAssertEqual(notice.notificationBody(format: "Update available: %@"), "Update available: 0.3.0")
        XCTAssertFalse(notice.notificationBody(format: "Update available: %@").contains("0.2.0"))
        let unknown = UpdateNotice(id: "notice", appID: "app", name: "Madeira",
            installed: "", version: "0.3.0", iconData: nil, iconURL: nil)
        XCTAssertEqual(unknown.notificationBody(format: "Update available: %@"), "Update available: 0.3.0")
    }
}
