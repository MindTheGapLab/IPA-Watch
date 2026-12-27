#if os(iOS) && IPA_WATCH_ONDEVICE_INSTALL
import Foundation
import XCTest
@testable import IPAWatch

final class LocalInstallDiagnosticsTests: XCTestCase {
    func testLocalInstallFailureMappings() {
        XCTAssertEqual(LocalInstallDiagnostics.key(for: LoopbackInstallListener.Failure.notLoopback), "local-install-diag-dns")
        XCTAssertEqual(LocalInstallDiagnostics.key(for: LoopbackInstallListener.Failure.badTrust), "local-install-diag-probe")
        XCTAssertEqual(LocalInstallDiagnostics.key(for: LoopbackInstallListener.Failure.notReady), "local-install-diag-listener")
        XCTAssertEqual(LocalInstallDiagnostics.key(for: LoopbackTLSIdentity.Failure.mismatchedKey), "local-install-diag-identity")
        XCTAssertEqual(LocalInstallDiagnostics.key(for: LoopbackTLSIdentity.Failure.untrusted), "local-install-diag-trust")
        XCTAssertEqual(LocalInstallDiagnostics.key(for: LocalInstallManifest.Invalid.metadata), "local-install-diag-metadata")
        XCTAssertEqual(LocalInstallDiagnostics.key(for: URLError(.timedOut)), "local-install-diag-connect")
        XCTAssertEqual(LocalInstallDiagnostics.key(for: URLError(.cannotFindHost)), "local-install-diag-dns")
        XCTAssertEqual(LocalInstallDiagnostics.key(for: CocoaError(.fileReadNoSuchFile)), "local-install-diag-chain")
    }
}
#endif
