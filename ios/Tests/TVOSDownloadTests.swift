import Foundation
import XCTest
@testable import IPAWatch

final class TVOSDownloadTests: XCTestCase {
    private let url = URL(string: "https://example.com/NuvioTV-3.6.1-unsigned-release.ipa")!

    private var asset: Release.Asset { .init(name: "Nuvio-tvOS.ipa", url: url) }
    private var package: VerifiedPackage {
        .init(bundleID: "org.example.tv", version: "3.6.1", build: "29", assetURL: url, platform: .tvOS)
    }
    private var tvData: String { "UEsDBBQAAAAAAAAAIVAnzhzHMAIAADACAAAbAAAAUGF5bG9hZC9UZXN0LmFwcC9JbmZvLnBsaXN0PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4KPCFET0NUWVBFIHBsaXN0IFBVQkxJQyAiLS8vQXBwbGUvL0RURCBQTElTVCAxLjAvL0VOIiAiaHR0cDovL3d3dy5hcHBsZS5jb20vRFREcy9Qcm9wZXJ0eUxpc3QtMS4wLmR0ZCI+CjxwbGlzdCB2ZXJzaW9uPSIxLjAiPgo8ZGljdD4KCTxrZXk+Q0ZCdW5kbGVJZGVudGlmaWVyPC9rZXk+Cgk8c3RyaW5nPm9yZy5leGFtcGxlLnR2PC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlTmFtZTwva2V5PgoJPHN0cmluZz5UViBFeGFtcGxlPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlU2hvcnRWZXJzaW9uU3RyaW5nPC9rZXk+Cgk8c3RyaW5nPjMuNi4xPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlU3VwcG9ydGVkUGxhdGZvcm1zPC9rZXk+Cgk8YXJyYXk+CgkJPHN0cmluZz5BcHBsZVRWT1M8L3N0cmluZz4KCTwvYXJyYXk+Cgk8a2V5PkNGQnVuZGxlVmVyc2lvbjwva2V5PgoJPHN0cmluZz4yOTwvc3RyaW5nPgoJPGtleT5EVFBsYXRmb3JtTmFtZTwva2V5PgoJPHN0cmluZz5hcHBsZXR2b3M8L3N0cmluZz4KPC9kaWN0Pgo8L3BsaXN0PgpQSwECFAMUAAAAAAAAACFQJ84cxzACAAAwAgAAGwAAAAAAAAAAAAAAgAEAAAAAUGF5bG9hZC9UZXN0LmFwcC9JbmZvLnBsaXN0UEsFBgAAAAABAAEASQAAAGkCAAAAAA==" }
    private var iosData: String { "UEsDBBQAAAAAAAAAIVC54RB3LgIAAC4CAAAbAAAAUGF5bG9hZC9UZXN0LmFwcC9JbmZvLnBsaXN0PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4KPCFET0NUWVBFIHBsaXN0IFBVQkxJQyAiLS8vQXBwbGUvL0RURCBQTElTVCAxLjAvL0VOIiAiaHR0cDovL3d3dy5hcHBsZS5jb20vRFREcy9Qcm9wZXJ0eUxpc3QtMS4wLmR0ZCI+CjxwbGlzdCB2ZXJzaW9uPSIxLjAiPgo8ZGljdD4KCTxrZXk+Q0ZCdW5kbGVJZGVudGlmaWVyPC9rZXk+Cgk8c3RyaW5nPm9yZy5leGFtcGxlLnR2PC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlTmFtZTwva2V5PgoJPHN0cmluZz5UViBFeGFtcGxlPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlU2hvcnRWZXJzaW9uU3RyaW5nPC9rZXk+Cgk8c3RyaW5nPjMuNi4xPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlU3VwcG9ydGVkUGxhdGZvcm1zPC9rZXk+Cgk8YXJyYXk+CgkJPHN0cmluZz5pUGhvbmVPUzwvc3RyaW5nPgoJPC9hcnJheT4KCTxrZXk+Q0ZCdW5kbGVWZXJzaW9uPC9rZXk+Cgk8c3RyaW5nPjI5PC9zdHJpbmc+Cgk8a2V5PkRUUGxhdGZvcm1OYW1lPC9rZXk+Cgk8c3RyaW5nPmlwaG9uZW9zPC9zdHJpbmc+CjwvZGljdD4KPC9wbGlzdD4KUEsBAhQDFAAAAAAAAAAhULnhEHcuAgAALgIAABsAAAAAAAAAAAAAAIABAAAAAFBheWxvYWQvVGVzdC5hcHAvSW5mby5wbGlzdFBLBQYAAAAAAQABAEkAAABnAgAAAAA=" }
    private var wrongVersionData: String { "UEsDBBQAAAAAAAAAIVCHgOkrMAIAADACAAAbAAAAUGF5bG9hZC9UZXN0LmFwcC9JbmZvLnBsaXN0PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4KPCFET0NUWVBFIHBsaXN0IFBVQkxJQyAiLS8vQXBwbGUvL0RURCBQTElTVCAxLjAvL0VOIiAiaHR0cDovL3d3dy5hcHBsZS5jb20vRFREcy9Qcm9wZXJ0eUxpc3QtMS4wLmR0ZCI+CjxwbGlzdCB2ZXJzaW9uPSIxLjAiPgo8ZGljdD4KCTxrZXk+Q0ZCdW5kbGVJZGVudGlmaWVyPC9rZXk+Cgk8c3RyaW5nPm9yZy5leGFtcGxlLnR2PC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlTmFtZTwva2V5PgoJPHN0cmluZz5UViBFeGFtcGxlPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlU2hvcnRWZXJzaW9uU3RyaW5nPC9rZXk+Cgk8c3RyaW5nPjMuNi4wPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlU3VwcG9ydGVkUGxhdGZvcm1zPC9rZXk+Cgk8YXJyYXk+CgkJPHN0cmluZz5BcHBsZVRWT1M8L3N0cmluZz4KCTwvYXJyYXk+Cgk8a2V5PkNGQnVuZGxlVmVyc2lvbjwva2V5PgoJPHN0cmluZz4yOTwvc3RyaW5nPgoJPGtleT5EVFBsYXRmb3JtTmFtZTwva2V5PgoJPHN0cmluZz5hcHBsZXR2b3M8L3N0cmluZz4KPC9kaWN0Pgo8L3BsaXN0PgpQSwECFAMUAAAAAAAAACFQh4DpKzACAAAwAgAAGwAAAAAAAAAAAAAAgAEAAAAAUGF5bG9hZC9UZXN0LmFwcC9JbmZvLnBsaXN0UEsFBgAAAAABAAEASQAAAGkCAAAAAA==" }
    private var wrongBuildData: String { "UEsDBBQAAAAAAAAAIVDZGmPBMAIAADACAAAbAAAAUGF5bG9hZC9UZXN0LmFwcC9JbmZvLnBsaXN0PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4KPCFET0NUWVBFIHBsaXN0IFBVQkxJQyAiLS8vQXBwbGUvL0RURCBQTElTVCAxLjAvL0VOIiAiaHR0cDovL3d3dy5hcHBsZS5jb20vRFREcy9Qcm9wZXJ0eUxpc3QtMS4wLmR0ZCI+CjxwbGlzdCB2ZXJzaW9uPSIxLjAiPgo8ZGljdD4KCTxrZXk+Q0ZCdW5kbGVJZGVudGlmaWVyPC9rZXk+Cgk8c3RyaW5nPm9yZy5leGFtcGxlLnR2PC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlTmFtZTwva2V5PgoJPHN0cmluZz5UViBFeGFtcGxlPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlU2hvcnRWZXJzaW9uU3RyaW5nPC9rZXk+Cgk8c3RyaW5nPjMuNi4xPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlU3VwcG9ydGVkUGxhdGZvcm1zPC9rZXk+Cgk8YXJyYXk+CgkJPHN0cmluZz5BcHBsZVRWT1M8L3N0cmluZz4KCTwvYXJyYXk+Cgk8a2V5PkNGQnVuZGxlVmVyc2lvbjwva2V5PgoJPHN0cmluZz4yODwvc3RyaW5nPgoJPGtleT5EVFBsYXRmb3JtTmFtZTwva2V5PgoJPHN0cmluZz5hcHBsZXR2b3M8L3N0cmluZz4KPC9kaWN0Pgo8L3BsaXN0PgpQSwECFAMUAAAAAAAAACFQ2RpjwTACAAAwAgAAGwAAAAAAAAAAAAAAgAEAAAAAUGF5bG9hZC9UZXN0LmFwcC9JbmZvLnBsaXN0UEsFBgAAAAABAAEASQAAAGkCAAAAAA==" }
    private var wrongBundleData: String { "UEsDBBQAAAAAAAAAIVAfc+XmMwIAADMCAAAbAAAAUGF5bG9hZC9UZXN0LmFwcC9JbmZvLnBsaXN0PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4KPCFET0NUWVBFIHBsaXN0IFBVQkxJQyAiLS8vQXBwbGUvL0RURCBQTElTVCAxLjAvL0VOIiAiaHR0cDovL3d3dy5hcHBsZS5jb20vRFREcy9Qcm9wZXJ0eUxpc3QtMS4wLmR0ZCI+CjxwbGlzdCB2ZXJzaW9uPSIxLjAiPgo8ZGljdD4KCTxrZXk+Q0ZCdW5kbGVJZGVudGlmaWVyPC9rZXk+Cgk8c3RyaW5nPm9yZy5leGFtcGxlLm90aGVyPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlTmFtZTwva2V5PgoJPHN0cmluZz5UViBFeGFtcGxlPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlU2hvcnRWZXJzaW9uU3RyaW5nPC9rZXk+Cgk8c3RyaW5nPjMuNi4xPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlU3VwcG9ydGVkUGxhdGZvcm1zPC9rZXk+Cgk8YXJyYXk+CgkJPHN0cmluZz5BcHBsZVRWT1M8L3N0cmluZz4KCTwvYXJyYXk+Cgk8a2V5PkNGQnVuZGxlVmVyc2lvbjwva2V5PgoJPHN0cmluZz4yOTwvc3RyaW5nPgoJPGtleT5EVFBsYXRmb3JtTmFtZTwva2V5PgoJPHN0cmluZz5hcHBsZXR2b3M8L3N0cmluZz4KPC9kaWN0Pgo8L3BsaXN0PgpQSwECFAMUAAAAAAAAACFQH3Pl5jMCAAAzAgAAGwAAAAAAAAAAAAAAgAEAAAAAUGF5bG9hZC9UZXN0LmFwcC9JbmZvLnBsaXN0UEsFBgAAAAABAAEASQAAAGwCAAAAAA==" }

    private func workspace() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    func testTVDownloadReceiptIsVerifiedPersistentShareOnly() throws {
        let expected = try XCTUnwrap(TVDownloadExpectation(package: package, asset: asset))
        let request = BackgroundIPARequest(asset: asset, installer: .share, expectedBundleID: "org.example.tv",
                                           expectedTVOS: expected)
        XCTAssertEqual(request.fileName, "Nuvio-tvOS.ipa")
        let max: Int64 = 3 * 1024 * 1024 * 1024
        XCTAssertTrue(BackgroundIPAStorage.transferSizeFits(received: max, expected: -1))
        XCTAssertFalse(BackgroundIPAStorage.transferSizeFits(received: max + 1, expected: -1))
        XCTAssertFalse(BackgroundIPAStorage.transferSizeFits(received: 1, expected: max + 1))
        XCTAssertEqual(try JSONDecoder().decode(BackgroundIPARequest.self, from: JSONEncoder().encode(request)), request)
        XCTAssertNil(BackgroundIPARequest(asset: asset, installer: .lcSign,
                                           expectedBundleID: "org.example.tv", expectedTVOS: expected).fileName)
        XCTAssertNil(BackgroundIPARequest(asset: asset, installer: .share,
                                           expectedBundleID: "org.example.other", expectedTVOS: expected).fileName)
        XCTAssertNil(TVDownloadExpectation(package: .init(bundleID: "org.example.tv", version: "3.6.1",
                                                         build: "29", assetURL: url, platform: .iOS), asset: asset))
        XCTAssertNil(TVDownloadExpectation(package: package,
                    asset: .init(name: "Nuvio-tvOS.ipa", url: URL(string: "https://example.org/other.ipa")!)))
    }

    func testTVDownloadStagesActualArchiveOnlyAfterExactIdentityMatch() throws {
        let expected = try XCTUnwrap(TVDownloadExpectation(package: package, asset: asset))
        let directory = try workspace()
        defer { try? FileManager.default.removeItem(at: directory) }
        let storage = BackgroundIPAStorage(root: directory.appendingPathComponent("receipts"))
        let response = try XCTUnwrap(HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil))

        for (fixture, valid) in [(tvData, true), (iosData, false), (wrongVersionData, false),
                                 (wrongBuildData, false), (wrongBundleData, false)] {
            let input = directory.appendingPathComponent(UUID().uuidString)
            try XCTUnwrap(Data(base64Encoded: fixture)).write(to: input)
            let request = BackgroundIPARequest(asset: asset, installer: .share, expectedBundleID: expected.bundleID,
                                               expectedTVOS: expected)
            try storage.write(request)
            if valid {
                let downloaded = try storage.stage(input, response: response, request: request)
                XCTAssertEqual(downloaded.lastPathComponent, asset.name)
                XCTAssertEqual(try IPAMetadata.read(downloaded).platform, .tvOS)
                XCTAssertFalse(FileManager.default.fileExists(atPath: input.path))
            } else {
                XCTAssertThrowsError(try storage.stage(input, response: response, request: request))
                XCTAssertTrue(FileManager.default.fileExists(atPath: input.path))
                XCTAssertFalse(FileManager.default.fileExists(atPath: try XCTUnwrap(storage.destination(request)).path))
            }
        }
    }

    func testVerifiedTVDownloadPersistsInUnsignedAndSurvivesReceiptRemoval() throws {
        let expected = try XCTUnwrap(TVDownloadExpectation(package: package, asset: asset))
        let directory = try workspace()
        defer { try? FileManager.default.removeItem(at: directory) }
        let files = IPAUserFiles(root: directory.appendingPathComponent("Documents", isDirectory: true))
        let storage = BackgroundIPAStorage(root: directory.appendingPathComponent("receipts"), userFiles: files)
        let request = BackgroundIPARequest(asset: asset, installer: .share, expectedBundleID: expected.bundleID,
                                           expectedTVOS: expected)
        try storage.write(request)
        let input = directory.appendingPathComponent("URLSession-temp")
        try XCTUnwrap(Data(base64Encoded: tvData)).write(to: input)
        let response = try XCTUnwrap(HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil))
        let saved = try storage.stage(input, response: response, request: request)
        XCTAssertEqual(saved.deletingLastPathComponent().standardizedFileURL.path,
                       files.directory(.unsigned).standardizedFileURL.path)
        XCTAssertEqual(saved.pathExtension, "ipa")
        XCTAssertEqual(storage.readyFile(request), saved)
        XCTAssertFalse(FileManager.default.fileExists(atPath: input.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: storage.directory(request.id).appendingPathComponent(asset.name).path))
        storage.remove(request.id)
        XCTAssertNil(storage.read(request.id))
        XCTAssertTrue(files.containsRegularIPA(saved))
        XCTAssertEqual(try IPAMetadata.read(saved).platform, .tvOS)
    }

    func testLegacyVerifiedDownloadMigratesWithoutDuplication() throws {
        let expected = try XCTUnwrap(TVDownloadExpectation(package: package, asset: asset))
        let directory = try workspace()
        defer { try? FileManager.default.removeItem(at: directory) }
        let files = IPAUserFiles(root: directory.appendingPathComponent("Documents", isDirectory: true))
        let storage = BackgroundIPAStorage(root: directory.appendingPathComponent("receipts"), userFiles: files)
        let request = BackgroundIPARequest(asset: asset, installer: .share, expectedBundleID: expected.bundleID,
                                           expectedTVOS: expected)
        try storage.write(request)
        let old = storage.directory(request.id).appendingPathComponent(asset.name)
        try XCTUnwrap(Data(base64Encoded: tvData)).write(to: old)
        let moved = try XCTUnwrap(storage.readyFile(request))
        XCTAssertEqual(moved, storage.destination(request))
        XCTAssertFalse(FileManager.default.fileExists(atPath: old.path))
        XCTAssertTrue(files.containsRegularIPA(moved))
        XCTAssertEqual(storage.readyFile(request), moved)
    }

    func testLegacyReceiptDecodesAndCannotStageDisguisedTVFile() throws {
        let ordinary = Release.Asset(name: "generic.ipa", url: url)
        let request = BackgroundIPARequest(asset: ordinary, installer: .share, expectedBundleID: "org.example.tv")
        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as? [String: Any])
        json.removeValue(forKey: "expectedTVOS")
        let legacy = try JSONDecoder().decode(BackgroundIPARequest.self, from: JSONSerialization.data(withJSONObject: json))
        XCTAssertEqual(legacy, request)
        XCTAssertNil(legacy.expectedTVOS)
        let directory = try workspace()
        defer { try? FileManager.default.removeItem(at: directory) }
        let storage = BackgroundIPAStorage(root: directory.appendingPathComponent("receipts"))
        try storage.write(legacy)
        let input = directory.appendingPathComponent("downloaded")
        try XCTUnwrap(Data(base64Encoded: tvData)).write(to: input)
        let response = try XCTUnwrap(HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil))
        XCTAssertThrowsError(try storage.stage(input, response: response, request: legacy))
        XCTAssertTrue(FileManager.default.fileExists(atPath: input.path))
    }
}
