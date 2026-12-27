import XCTest
@testable import IPAWatch

final class WatchTabMotionTests: XCTestCase {
    func testEachTabHasADistinctMotion() {
        let motions = WatchTabMotion.allCases.map(\.pose)
        for (index, motion) in motions.enumerated() {
            XCTAssertNotEqual(motion, .resting)
            XCTAssertFalse(motions.dropFirst(index + 1).contains(motion))
        }
    }

    func testMotionAlwaysRestsWhenInactiveOrReduceMotionEnabled() {
        for motion in WatchTabMotion.allCases {
            XCTAssertEqual(motion.pose(active: false, reduceMotion: false), .resting)
            XCTAssertEqual(motion.pose(active: true, reduceMotion: true), .resting)
            XCTAssertEqual(motion.pose(active: true, reduceMotion: false), motion.pose)
        }
    }

    func testDirectionsAndBoundedTransforms() {
        XCTAssertLessThan(WatchTabMotion.home.pose.y, 0)
        XCTAssertGreaterThan(WatchTabMotion.updates.pose.y, 0)
        XCTAssertGreaterThan(WatchTabMotion.add.pose.degrees, WatchTabMotion.settings.pose.degrees)
        for motion in WatchTabMotion.allCases {
            XCTAssertLessThanOrEqual(abs(motion.pose.y), 4)
            XCTAssertLessThanOrEqual(motion.pose.scale, 1.16)
            XCTAssertGreaterThanOrEqual(motion.pose.scale, 0.96)
        }
    }
}
