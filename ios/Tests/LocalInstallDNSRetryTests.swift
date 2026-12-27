#if os(iOS) && IPA_WATCH_ONDEVICE_INSTALL
import XCTest
@testable import IPAWatch

final class LocalInstallDNSRetryTests: XCTestCase {
    func testDNSOnlyAllowsExactIPv4LoopbackOrMappedEquivalent() {
        let loopback: [UInt8] = [127, 0, 0, 1]
        let mapped: [UInt8] = Array(repeating: 0, count: 10) + [255, 255] + loopback
        XCTAssertEqual(LocalInstallDNS.classify([]), .unavailable)
        XCTAssertEqual(LocalInstallDNS.classify([loopback]), .local)
        XCTAssertEqual(LocalInstallDNS.classify([loopback, mapped]), .local)
        XCTAssertEqual(LocalInstallDNS.classify([loopback, [127, 0, 0, 2]]), .nonLoopback)
        XCTAssertEqual(LocalInstallDNS.classify([loopback, [192, 168, 1, 3]]), .nonLoopback)
        XCTAssertEqual(LocalInstallDNS.classify([Array(repeating: 0, count: 15) + [1]]), .nonLoopback)
        XCTAssertEqual(LocalInstallDNS.classify([Array(repeating: 0, count: 10) + [255, 255, 8, 8, 8, 8]]), .nonLoopback)
    }
    func testDNSUnavailableDiagnosticIsSpecific() {
        XCTAssertEqual(LocalInstallDiagnostics.key(for: LoopbackInstallListener.Failure.dnsUnavailable), "local-install-diag-dns-unavailable")
        XCTAssertEqual(LocalInstallDiagnostics.key(for: LoopbackInstallListener.Failure.notLoopback), "local-install-diag-dns")
    }
}
#endif
