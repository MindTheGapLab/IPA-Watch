#if IPA_WATCH_LOCAL_SIGNING
import XCTest
@testable import IPAWatch

final class LocalSigningCapacityTests: XCTestCase {
    func testLargeAndariumInputAndBoundaries() {
        let limit: Int64 = 3 * 1024 * 1024 * 1024
        XCTAssertTrue(LocalSigningSource.inputSizeFits(1_288_224_509))
        XCTAssertTrue(LocalSigningSource.inputSizeFits(limit))
        XCTAssertFalse(LocalSigningSource.inputSizeFits(limit + 1))
        XCTAssertFalse(LocalSigningSource.inputSizeFits(0))
        XCTAssertFalse(LocalSigningSource.inputSizeFits(-1))
        XCTAssertFalse(LocalSigningSource.inputSizeFits(Int64.max))
        XCTAssertTrue(LocalSigningSource.transferSizeFits(received: 0, expected: -1))
        XCTAssertTrue(LocalSigningSource.transferSizeFits(received: 1_288_224_509, expected: 1_288_224_509))
        XCTAssertTrue(LocalSigningSource.transferSizeFits(received: limit, expected: -1))
        XCTAssertFalse(LocalSigningSource.transferSizeFits(received: limit + 1, expected: -1))
        XCTAssertFalse(LocalSigningSource.transferSizeFits(received: 1, expected: limit + 1))
        XCTAssertFalse(LocalSigningSource.transferSizeFits(received: -1, expected: -1))
        XCTAssertTrue(LocalSigningSource.inputStorageFits(size: 1_288_224_509, free: 2 * 1024 * 1024 * 1024))
        XCTAssertFalse(LocalSigningSource.inputStorageFits(size: 1_288_224_509, free: 1_288_224_509))
        XCTAssertFalse(LocalSigningSource.inputStorageFits(size: Int64.max, free: UInt64.max))
    }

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
