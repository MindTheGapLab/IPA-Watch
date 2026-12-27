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
    func testLargeSignedIPAInstallCapacityAndRanges() throws {
        let temp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: temp, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: temp) }
        let file = temp.appendingPathComponent("signed.ipa")
        XCTAssertTrue(FileManager.default.createFile(atPath: file.path, contents: Data()))
        let handle = try FileHandle(forWritingTo: file)
        defer { try? handle.close() }
        let max = 3 * 1024 * 1024 * 1024
        XCTAssertEqual(LoopbackInstallListener.maximumPackageBytes, max)
        XCTAssertThrowsError(try LoopbackInstallListener.validatedPackageSize(file))
        for size in [536_870_913, 1_288_224_509, max] {
            try handle.truncate(atOffset: UInt64(size))
            XCTAssertEqual(try LoopbackInstallListener.validatedPackageSize(file), size)
            XCTAssertEqual(LoopbackInstallListener.range("bytes=-65536", count: size), (size - 65536)..<size)
            XCTAssertEqual(LoopbackInstallListener.range("bytes=\(size - 1)-", count: size), (size - 1)..<size)
        }
        try handle.truncate(atOffset: UInt64(max) + 1)
        XCTAssertThrowsError(try LoopbackInstallListener.validatedPackageSize(file))
        try handle.truncate(atOffset: 1)
        let link = temp.appendingPathComponent("symlink.ipa")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        XCTAssertThrowsError(try LoopbackInstallListener.validatedPackageSize(link))
        XCTAssertThrowsError(try LoopbackInstallListener.validatedPackageSize(temp))
    }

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
