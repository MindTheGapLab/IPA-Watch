#if IPA_WATCH_LOCAL_SIGNING
import XCTest
import ZIPFoundation
@testable import IPAWatch

final class LocalSigningSignatureMetadataTests: XCTestCase {
    private typealias FixtureEntry = (path: String, type: Entry.EntryType, data: Data)

    private func withArchive(_ entries: [FixtureEntry], corrupt: Data? = nil, compressFiles: Bool = false,
                             _ check: (Archive) throws -> Void) throws {
        let fm = FileManager.default
        let temp = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: temp, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: temp) }
        let file = temp.appendingPathComponent("Fixture.ipa")
        do {
            let archive = try Archive(url: file, accessMode: .create)
            for fixture in entries {
                try archive.addEntry(with: fixture.path, type: fixture.type,
                                     uncompressedSize: Int64(fixture.data.count),
                                     compressionMethod: compressFiles && fixture.type == .file ? .deflate : .none) { position, size in
                    let start = Int(position)
                    return fixture.data.subdata(in: start..<min(start + size, fixture.data.count))
                }
            }
        }
        if let corrupt {
            var bytes = try Data(contentsOf: file)
            let match = try XCTUnwrap(bytes.range(of: corrupt))
            bytes[match.lowerBound] ^= 1
            try bytes.write(to: file)
        }
        let archive = try Archive(url: file, accessMode: .read)
        try check(archive)
    }

    private var payload: [FixtureEntry] {
        [("Payload/", .directory, Data()),
         ("Payload/Fixture.app/", .directory, Data()),
         ("Payload/Fixture.app/Info.plist", .file, Data("fixture".utf8)),
         ("Payload/Fixture.app/Fixture", .file, Data([0, 1, 2, 3]))]
    }

    #if IPA_WATCH_WIDGET_SIGNING
    func testOfficialKeyReachAndAltLoadExtensionArchivePreflight() throws {
        let inputs = [("KeyReach-1.0.6-unsigned", "KeyReach", "dev.keyreach.beta", "KeyReachKeyboard",
                       "dev.keyreach.beta.keyboard", "com.apple.keyboard-service"),
                      ("AltLoad", "AltLoad", "com.mirazbakis.altload", "AltLoadWidgets",
                       "com.mirazbakis.altload.widgets", "com.apple.widgetkit-extension")]
        for (file, app, rootID, ext, extensionID, point) in inputs {
            let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: file, withExtension: "ipa"))
            let archive = try Archive(url: url, accessMode: .read)
            let checked = try LocalSigningOperation.preflightArchiveEntries(archive)
            XCTAssertGreaterThan(checked.expanded, 0)
            let base = "Payload/" + app + ".app/"
            func info(_ path: String) throws -> [String: Any] {
                let entry = try XCTUnwrap(archive[path])
                let bytes = try IPAMetadata.extract(archive, entry, limit: 524_288)
                return try XCTUnwrap(try PropertyListSerialization.propertyList(from: bytes, format: nil) as? [String: Any])
            }
            XCTAssertEqual(try info(base + "Info.plist")["CFBundleIdentifier"] as? String, rootID)
            let extensionInfo = try info(base + "PlugIns/" + ext + ".appex/Info.plist")
            XCTAssertEqual(extensionInfo["CFBundleIdentifier"] as? String, extensionID)
            let settings = try XCTUnwrap(extensionInfo["NSExtension"] as? [String: Any])
            XCTAssertEqual(settings["NSExtensionPointIdentifier"] as? String, point)
            XCTAssertTrue(WidgetSigningPlan.supportsExtensionPoint(point))
        }
    }
    #endif

    func testOnlyRecognizedFlatSignatureMetadataPathsAreAllowed() {
        let file = "Signatures/SomeFramework.xcframework-ios.signature"
        XCTAssertEqual(LocalSigningOperation.safeOuterSignaturePath("Signatures/", type: .directory), "Signatures")
        XCTAssertEqual(LocalSigningOperation.safeOuterSignaturePath(file, type: .file), file)
        XCTAssertNil(LocalSigningOperation.safeEntryPath(file), "Do not treat signature metadata as payload")
        for invalid in [
            "/Signatures/SomeFramework.xcframework-ios.signature",
            "signatures/SomeFramework.xcframework-ios.signature",
            "Signatures//SomeFramework.xcframework-ios.signature",
            "Signatures/../SomeFramework.xcframework-ios.signature",
            "Signatures/Sub/SomeFramework.xcframework-ios.signature",
            "Signatures/SomeFramework.xcframework-ios.signature/",
            "Signatures/SomeFramework.xcframework-ios.signature.exe",
            "Signatures/.xcframework-ios.signature",
            "Signatures/../Payload/other",
            "Signatures/Other\\File.xcframework-ios.signature",
            "Signatures/Other\nFile.xcframework-ios.signature"
        ] {
            XCTAssertNil(LocalSigningOperation.safeOuterSignaturePath(invalid, type: .file), invalid)
        }
        XCTAssertNil(LocalSigningOperation.safeOuterSignaturePath(file, type: .directory))
        XCTAssertNil(LocalSigningOperation.safeOuterSignaturePath(file, type: .symlink))
        XCTAssertNil(LocalSigningOperation.safeOuterSignaturePath("Signatures", type: .file))
        XCTAssertNil(LocalSigningOperation.safeOuterSignaturePath("Signatures/other", type: .directory))
    }

    func testRealArchivePreflightDiscardsFourSignaturesAndKeepsPayloadOnly() throws {
        let signature = Data("opaque CMS signature fixture".utf8)
        let metadata: [FixtureEntry] = [("Signatures/", .directory, Data())] + (1...4).map { (index: Int) -> FixtureEntry in
            ("Signatures/Framework\(index).xcframework-ios.signature", .file, signature)
        }
        try withArchive(payload + metadata, compressFiles: true) { archive in
            let checked = try LocalSigningOperation.preflightArchiveEntries(archive)
            XCTAssertEqual(checked.payload.map { $0.path },
                           ["Payload", "Payload/Fixture.app", "Payload/Fixture.app/Info.plist", "Payload/Fixture.app/Fixture"])
            XCTAssertEqual(checked.expanded, UInt64(11 + 4 * signature.count))
        }
    }

    func testUnknownOuterFilesAndCaseCollisionsStillFailArchivePreflight() throws {
        let signature = Data([42])
        let invalidEntries: [[FixtureEntry]] = [
            [("Other/file", .file, signature)],
            [("Signatures/unexpected.plist", .file, signature)],
            [("Signatures/Framework.xcframework-ios.signature", .symlink, Data("../Payload".utf8))],
            [("Signatures/Framework.xcframework-ios.signature", .file, signature),
             ("Signatures/framework.xcframework-ios.signature", .file, signature)],
            [("Payload/fixture.app/Info.plist", .file, signature)],
            [("Signatures/Large.xcframework-ios.signature", .file, Data(repeating: 0, count: 2 * 1024 * 1024 + 1))]
        ]
        for invalid in invalidEntries {
            try withArchive(payload + invalid) { archive in
                XCTAssertThrowsError(try LocalSigningOperation.preflightArchiveEntries(archive)) { error in
                    XCTAssertEqual(error as? LocalSigningFailure, .archive)
                }
            }
        }
    }

    func testAppleTVPackagesAreNotEligibleForIPhoneSigning() {
        XCTAssertTrue(LocalSigningOperation.targetsAppleTV(["CFBundleSupportedPlatforms": ["AppleTVOS"]]))
        XCTAssertTrue(LocalSigningOperation.targetsAppleTV(["DTPlatformName": "appletvsimulator"]))
        XCTAssertFalse(LocalSigningOperation.targetsAppleTV(["CFBundleSupportedPlatforms": ["iPhoneOS"]]))
        XCTAssertFalse(LocalSigningOperation.targetsAppleTV([:]))
    }

    func testCorruptedSignatureCRCIsNotSilentlyIgnored() throws {
        let signature = Data("distinct unique opaque signature data".utf8)
        try withArchive(payload + [("Signatures/Framework.xcframework-ios.signature", .file, signature)],
                        corrupt: signature) { archive in
            XCTAssertThrowsError(try LocalSigningOperation.preflightArchiveEntries(archive)) { error in
                XCTAssertEqual(error as? LocalSigningFailure, .archive)
            }
        }
    }
}
#endif
