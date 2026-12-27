import XCTest
@testable import IPAWatch

final class WatchMotionSwipeTests: XCTestCase {
    func testRevealIsClampedAndVerticalScrollIgnored() {
        XCTAssertFalse(WatchMotionSwipeGeometry.isHorizontal(7, 30))
        XCTAssertTrue(WatchMotionSwipeGeometry.isHorizontal(42, 12))
        XCTAssertEqual(WatchMotionSwipeGeometry.reveal(width: 136, opened: false, delta: 1000), 136)
        XCTAssertEqual(WatchMotionSwipeGeometry.reveal(width: 136, opened: true, delta: -1000), 0)
    }
    func testSwipeSettlementDoesNotOpenForSmallMovementAndCanClose() {
        XCTAssertFalse(WatchMotionSwipeGeometry.shouldOpen(width: 136, opened: false, delta: 5, projected: 25))
        XCTAssertTrue(WatchMotionSwipeGeometry.shouldOpen(width: 136, opened: false, delta: 62, projected: 80))
        XCTAssertFalse(WatchMotionSwipeGeometry.shouldOpen(width: 136, opened: true, delta: -90, projected: -100))
    }
}
