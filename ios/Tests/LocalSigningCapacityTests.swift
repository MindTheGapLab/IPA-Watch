#if IPA_WATCH_LOCAL_SIGNING
import XCTest
@testable import IPAWatch

final class LocalSigningCapacityTests: XCTestCase {
    func testExpansionLimitIncludesMadeiraSizedPayloadAndRejectsOverflow() {
        let limit: UInt64 = 3 * 1024 * 1024 * 1024
        XCTAssertTrue(LocalSigningOperation.archiveExpansionFits(existing: 0, entry: 1_691_271_072))
        XCTAssertTrue(LocalSigningOperation.archiveExpansionFits(existing: limit - 1, entry: 1))
        XCTAssertFalse(LocalSigningOperation.archiveExpansionFits(existing: limit, entry: 1))
        XCTAssertFalse(LocalSigningOperation.archiveExpansionFits(existing: UInt64.max, entry: 1))
        XCTAssertFalse(LocalSigningOperation.archiveExpansionFits(existing: 0, entry: UInt64.max))
    }

    func testDiskSpaceMustAccommodateTwoCopiesAndReserve() {
        let expanded: UInt64 = 1_691_271_072
        let needed = expanded * 2 + 256 * 1024 * 1024
        XCTAssertTrue(LocalSigningOperation.hasWorkspaceCapacity(expanded: expanded, free: needed))
        XCTAssertFalse(LocalSigningOperation.hasWorkspaceCapacity(expanded: expanded, free: needed - 1))
        XCTAssertFalse(LocalSigningOperation.hasWorkspaceCapacity(expanded: UInt64.max, free: UInt64.max))
    }
}
#endif
