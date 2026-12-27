#if IPA_WATCH_AUTOMATIC_TLS
import Foundation
import XCTest
@testable import IPAWatch

final class AutomaticTLSClientTests: XCTestCase {
    func testPublicBrokerCannotUseLoopbackZone() throws {
        XCTAssertThrowsError(try AutomaticTLSClient(service: XCTUnwrap(URL(string: "http://example.org")), zone: "install.example.net"))
        XCTAssertThrowsError(try AutomaticTLSClient(service: XCTUnwrap(URL(string: "https://service.install.example.net")), zone: "install.example.net"))
    }

    func testOnlyAssignedZoneAndRandomLabelAccepted() throws {
        let client = try AutomaticTLSClient(service: XCTUnwrap(URL(string: "https://enroll.example.org")), zone: "install.example.net")
        let name = String(repeating: "a", count: 32)
        func record(_ host: String) -> AutomaticTLSClient.Installation {
            .init(installation_id: String(repeating: "I", count: 32), hostname: host, enrollment_token: String(repeating: "T", count: 48))
        }
        XCTAssertTrue(client.valid(record(name + ".install.example.net")))
        XCTAssertFalse(client.valid(record(name + ".install.example.net.other.org")))
        XCTAssertFalse(client.valid(record(name + ".nested.install.example.net")))
        XCTAssertFalse(client.valid(record("example.install.example.net")))
    }
}
#endif
