#if os(iOS) && IPA_WATCH_SAVED_INSTALL_TLS
import Foundation
import XCTest
@testable import IPAWatch

final class AutomaticCertificateNameTests: XCTestCase {
    private let host = "0123456789abcdef0123456789abcdef.ipawatch-stg.dynv6.net"

    private func field(_ tag: UInt8, _ content: Data) -> Data {
        if content.count < 128 { return Data([tag, UInt8(content.count)]) + content }
        if content.count <= 255 { return Data([tag, 0x81, UInt8(content.count)]) + content }
        return Data([tag, 0x82, UInt8(content.count >> 8), UInt8(content.count & 255)]) + content
    }

    private func stub(with names: Data, duplicate: Bool = false) -> Data {
        let empty = field(0x30, Data())
        let san = field(0x30, field(0x06, Data([0x55, 0x1d, 0x11])) +
                        field(0x04, field(0x30, names)))
        let extensions = field(0xa3, field(0x30, duplicate ? san + san : san))
        let tbs = field(0x30, field(0xa0, field(0x02, Data([2]))) + field(0x02, Data([1])) +
                        empty + empty + empty + empty + empty + extensions)
        return field(0x30, tbs + empty + field(0x03, Data([0])))
    }

    func testExactDNSNameOnly() {
        let dnsName = field(0x82, Data(host.utf8))
        XCTAssertTrue(AutomaticCertificateName.matches(stub(with: dnsName), hostname: host))
        XCTAssertFalse(AutomaticCertificateName.matches(stub(with: field(0x82, Data("*.ipawatch-stg.dynv6.net".utf8))), hostname: host))
        XCTAssertFalse(AutomaticCertificateName.matches(stub(with: dnsName + field(0x82, Data("unrelated.invalid".utf8))), hostname: host))
        XCTAssertFalse(AutomaticCertificateName.matches(stub(with: dnsName, duplicate: true), hostname: host))
        XCTAssertFalse(AutomaticCertificateName.matches(stub(with: field(0x86, Data(host.utf8))), hostname: host))
        XCTAssertFalse(AutomaticCertificateName.matches(Data(stub(with: dnsName).dropLast()), hostname: host))
    }
}
#endif
