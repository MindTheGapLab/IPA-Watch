#if os(iOS) && IPA_WATCH_LOCAL_SIGNING
import Foundation
import XCTest
@testable import IPAWatch
final class SigningMotionTests: XCTestCase {
    func testActualStagesAndInstallHandoffAreDistinct() {
        var progress = IPAWatchSigningMotion(id: UUID(), localInput: false, exportOnly: false,
                                             stage: .input, outcome: .running)
        XCTAssertEqual(progress.node(.input), .active)
        XCTAssertEqual(progress.node(.signing), .waiting)
        progress.stage = .signing
        XCTAssertEqual(progress.node(.input), .complete)
        XCTAssertEqual(progress.node(.signing), .active)
        XCTAssertEqual(progress.node(.install), .waiting)
        progress.stage = .install
        progress.outcome = .confirmIOS
        XCTAssertEqual(progress.node(.signing), .complete)
        XCTAssertEqual(progress.node(.install), .needsConfirmation)
        progress.outcome = .stopped
        XCTAssertEqual(progress.node(.install), .stopped)
        progress.outcome = .verified
        XCTAssertEqual(progress.node(.install), .complete)
    }
    func testExportSkipsInstallation() {
        var progress = IPAWatchSigningMotion(id: UUID(), localInput: true, exportOnly: true,
                                             stage: .signing, outcome: .running)
        XCTAssertEqual(progress.node(.input), .complete)
        XCTAssertEqual(progress.node(.install), .skipped)
        progress.outcome = .exported
        XCTAssertEqual(progress.node(.signing), .complete)
        XCTAssertEqual(progress.node(.install), .skipped)
    }
}
#endif
