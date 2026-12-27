import Foundation
import XCTest
@testable import IPAWatch

final class LocalInstallManifestTests: XCTestCase {
    func testManifestKeepsBothRoutesOnSameHTTPSOrigin() throws {
        let id = UUID(uuidString: "c2019d06-e755-470f-8601-471c097e41a1")!
        let manifest = try LocalInstallManifest(host: "device.install.example.org", port: 8123, requestID: id)
        let data = try manifest.encode(bundleID: "org.example.demo", version: "2.0", title: "Demo & Co")
        let root = try XCTUnwrap(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
        let item = try XCTUnwrap((root["items"] as? [[String: Any]])?.first)
        let asset = try XCTUnwrap((item["assets"] as? [[String: String]])?.first)
        XCTAssertEqual(asset["kind"], "software-package")
        let url = try XCTUnwrap(asset["url"].flatMap(URL.init(string:)))
        XCTAssertEqual(url.scheme, "https")
        XCTAssertEqual(url.host, manifest.manifestURL.host)
        XCTAssertEqual(url.port, manifest.manifestURL.port)
        XCTAssertEqual(url.path, manifest.packagePath)
        XCTAssertEqual((item["metadata"] as? [String: String])?["title"], "Demo & Co")
    }

    func testRejectsRawIPHostOverridesAndInvalidMetadata() throws {
        for invalid in ["localhost", "127.0.0.1", "https://example.org", "device.example.org@other.test",
                        "example.org/path", "example.org:443", "device.local", "-x.example.org"] {
            XCTAssertThrowsError(try LocalInstallManifest(host: invalid, port: 8123), invalid)
        }
        let manifest = try LocalInstallManifest(host: "device.install.example.org", port: 8123)
        XCTAssertThrowsError(try manifest.encode(bundleID: "org..demo", version: "2.0", title: "Demo"))
        XCTAssertThrowsError(try manifest.encode(bundleID: "org.example.demo", version: "2.0\n", title: "Demo"))
    }

#if os(iOS)
    func testRangeBoundaryHandling() {
        XCTAssertEqual(LoopbackInstallListener.range("bytes=0-9", count: 10), 0..<10)
        XCTAssertEqual(LoopbackInstallListener.range("bytes=3-90", count: 10), 3..<10)
        XCTAssertEqual(LoopbackInstallListener.range("bytes=-3", count: 10), 7..<10)
        XCTAssertEqual(LoopbackInstallListener.range("bytes=8-", count: 10), 8..<10)
        XCTAssertNil(LoopbackInstallListener.range("bytes=10-", count: 10))
        XCTAssertNil(LoopbackInstallListener.range("bytes=1-3,5-6", count: 10))
        XCTAssertNil(LoopbackInstallListener.range("bytes=9-3", count: 10))
    }
#endif
}
