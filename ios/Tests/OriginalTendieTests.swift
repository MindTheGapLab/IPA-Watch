import XCTest
@testable import IPAWatch

final class OriginalTendieTests: XCTestCase {
    func testOriginalPackPlaybackUsesVerifiedSequenceAndDuration() {
        let fog = OriginalTendiePack.fogata
        let ron = OriginalTendiePack.ronin
        XCTAssertEqual(fog.frameCount, 122)
        XCTAssertEqual(ron.frameCount, 400)
        let icu = OriginalTendiePack.icu
        XCTAssertEqual(icu.frameCount, 400)
        XCTAssertEqual(icu.duration, 20.0, accuracy: 0.000001)
        XCTAssertEqual(icu.downloadURL.lastPathComponent, "I_C_U.tendies")
        XCTAssertEqual(fog.duration, 5.067655429002428, accuracy: 0.000001)
        XCTAssertEqual(ron.duration, 18.33333318763309, accuracy: 0.000001)
        for pack in [fog, ron, icu] {
            XCTAssertEqual(pack.frameIndex(at: 0), 0)
            XCTAssertEqual(pack.frameIndex(at: pack.duration * 0.5), pack.frameCount / 2)
            XCTAssertEqual(pack.frameIndex(at: pack.duration - pack.cadence / 2), pack.frameCount - 1)
            XCTAssertEqual(pack.frameIndex(at: pack.duration), 0)
            XCTAssertEqual(pack.frameIndex(at: Double.nan), 0)
            XCTAssertEqual(pack.frameIndex(at: -2), 0)
            XCTAssertTrue(pack.entryPath(0).hasSuffix("/assets/0.jpg"))
            XCTAssertTrue(pack.entryPath(pack.frameCount - 1).hasSuffix("/assets/\(pack.frameCount - 1).jpg"))
            XCTAssertEqual(pack.downloadURL.host, "github.com")
            XCTAssertEqual(pack.downloadURL.lastPathComponent, pack.rawValue + ".tendies")
            XCTAssertEqual(pack.sha256.count, 64)
        }
    }

    func testAuthenticPacksImportAndDecodeOriginalFrames() throws {
        for pack in OriginalTendiePack.allCases {
            let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: pack.rawValue, withExtension: "tendies"))
            let folder = try OriginalTendieDisk.folder(pack)
            // The simulator uses a fresh test container; clean only these specific cache folders.
            defer { try? FileManager.default.removeItem(at: folder) }
            try OriginalTendieDisk.install(pack, archiveURL: url)
            XCTAssertTrue(OriginalTendieDisk.installed(pack))
            for index in [0, pack.frameCount / 2, pack.frameCount - 1] {
                let image = try XCTUnwrap(OriginalTendieDisk.loadFrame(pack, index: index))
                XCTAssertEqual(image.width, 584)
                XCTAssertEqual(image.height, 1264)
            }
        }
    }

    func testBundledOriginalFramesAreAvailableOfflineWithoutDownload() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let fm = FileManager.default
        for pack in OriginalTendiePack.allCases {
            let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: pack.rawValue, withExtension: "tendies"))
            let folder = try OriginalTendieDisk.folder(pack)
            defer { try? fm.removeItem(at: folder) }
            try OriginalTendieDisk.install(pack, archiveURL: url)
            let bundle = root.appendingPathComponent("BundledOriginalTendies", isDirectory: true)
            try fm.createDirectory(at: bundle, withIntermediateDirectories: true)
            let dest = bundle.appendingPathComponent(folder.lastPathComponent, isDirectory: true)
            try fm.copyItem(at: folder, to: dest)
            let selected = try XCTUnwrap(OriginalTendieDisk.bundledFolder(pack, resourceRoot: root))
            XCTAssertEqual(selected.path, dest.path)
            let image = try XCTUnwrap(OriginalTendieDisk.loadFrame(pack, index: pack.frameCount / 2, framesDirectory: selected))
            XCTAssertEqual(image.width, 584)
            XCTAssertEqual(image.height, 1264)
            let wrongMarker = selected.appendingPathComponent("verified.sha256")
            try "wrong".write(to: wrongMarker, atomically: true, encoding: .utf8)
            XCTAssertNil(OriginalTendieDisk.bundledFolder(pack, resourceRoot: root))
        }
    }

    func testOriginalFrameUsesSameWindowCropOnScrolledPage() {
        let whole = CGRect(x: 0, y: 0, width: 430, height: 932)
        let page = CGRect(x: 0, y: 120, width: 430, height: 700)
        XCTAssertEqual(OriginalFramePlayback.center(window: whole, page: whole), CGPoint(x: 215, y: 466))
        XCTAssertEqual(OriginalFramePlayback.center(window: whole, page: page), CGPoint(x: 215, y: 346))
    }

    func testInvalidDownloadCannotInstallTheme() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        try Data("not the publisher's pack".utf8).write(to: url)
        XCTAssertThrowsError(try OriginalTendieDisk.install(.fogata, archiveURL: url))
    }
}
