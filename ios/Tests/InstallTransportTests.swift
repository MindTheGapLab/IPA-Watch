#if IPA_WATCH_ONDEVICE_INSTALL
import XCTest
@testable import IPAWatch
final class InstallTransportTests: XCTestCase {
    func testPairedReconnectOnlyBeforeTransferOrSubmission() {
        for stage in [PairedInstallFailure.tunnel, .proxy, .inventory, .afc] {
            XCTAssertTrue(stage.mayReconnect)
        }
        for stage in [PairedInstallFailure.unavailable, .pairing, .staging, .submitted, .selfUpdate] {
            XCTAssertFalse(stage.mayReconnect)
        }
    }

    func testPreserveExistingHTTPSAndRequireExplicitPairingPreference() {
        XCTAssertEqual(InstallTransport.resolve(hasHTTPS: true, hasPairing: true, preferPaired: false), .https)
        XCTAssertEqual(InstallTransport.resolve(hasHTTPS: true, hasPairing: true, preferPaired: true), .paired)
        XCTAssertEqual(InstallTransport.resolve(hasHTTPS: false, hasPairing: true, preferPaired: false), .unavailable)
        XCTAssertEqual(InstallTransport.resolve(hasHTTPS: false, hasPairing: true, preferPaired: true), .paired)
        XCTAssertEqual(InstallTransport.resolve(hasHTTPS: true, hasPairing: false, preferPaired: true), .https)
        XCTAssertEqual(InstallTransport.resolve(hasHTTPS: false, hasPairing: false, preferPaired: true), .unavailable)
    }
}
#endif
