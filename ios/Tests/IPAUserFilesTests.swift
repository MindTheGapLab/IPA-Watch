import XCTest
@testable import IPAWatch

final class IPAUserFilesTests: XCTestCase {
    private func workspace() throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("IPAUserFilesTest-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        return folder
    }

    private func fixture(_ folder: URL, name: String = "Test.ipa") throws -> URL {
        let file = folder.appendingPathComponent(name)
        // The verified package stage is exercised by the existing tests. The
        // file manager only moves a regular, bounded IPA with the ZIP signature.
        try Data([0x50, 0x4b, 0x03, 0x04, 1, 2, 3]).write(to: file)
        return file
    }

    func testOnlyFourIPAFoldersAndNoDurableDuplicate() throws {
        let isolated = try workspace()
        let docs = isolated.appendingPathComponent("Documents", isDirectory: true)
        let files = IPAUserFiles(root: docs)
        try files.ensureFolders()
        let names = try FileManager.default.contentsOfDirectory(atPath: docs.path)
        XCTAssertEqual(Set(names), Set(["Input", "Output", "Signed", "Unsigned"]))
        for kind in IPAUserFiles.Folder.allCases {
            let source = try fixture(isolated)
            let result = try files.moveValidatedIPA(from: source, into: kind, preferredName: source.lastPathComponent)
            XCTAssertEqual(result.deletingLastPathComponent(), files.directory(kind))
            XCTAssertFalse(FileManager.default.fileExists(atPath: source.path))
            XCTAssertTrue(files.containsRegularIPA(result))
        }
    }

    func testCollisionAndInvalidPackageLeaveSourceUntouched() throws {
        let isolated = try workspace()
        let files = IPAUserFiles(root: isolated.appendingPathComponent("Documents", isDirectory: true))
        let first = try fixture(isolated)
        let id = UUID()
        let result = try files.moveValidatedIPA(from: first, into: .signed, preferredName: "Same.ipa", id: id)
        let duplicate = try fixture(isolated)
        XCTAssertThrowsError(try files.moveValidatedIPA(from: duplicate, into: .signed, preferredName: "Same.ipa", id: id))
        XCTAssertTrue(FileManager.default.fileExists(atPath: duplicate.path))
        XCTAssertTrue(files.containsRegularIPA(result))
        let secret = isolated.appendingPathComponent("Certificate.p12")
        try Data([0x50, 0x4b, 0x03, 0x04]).write(to: secret)
        XCTAssertThrowsError(try files.moveValidatedIPA(from: secret, into: .input, preferredName: "Fake.ipa"))
        XCTAssertTrue(FileManager.default.fileExists(atPath: secret.path))
        XCTAssertNil(files.destination(.unsigned, preferredName: "../Escape.ipa", id: UUID()))
    }

    func testSymlinkFoldersAndSignedCleanupNeverDeleteDocuments() throws {
        let isolated = try workspace()
        let files = IPAUserFiles(root: isolated.appendingPathComponent("Documents", isDirectory: true))
        try files.ensureFolders()
        let source = try fixture(isolated)
        let saved = try files.moveValidatedIPA(from: source, into: .signed, preferredName: "Test.ipa")
        XCTAssertNil(IPAUserFiles.temporaryWorkspace(containing: saved, prefix: "IPAWatchSigned-", temporaryRoot: isolated))
        IPAUserFiles.removeTemporaryWorkspace(containing: saved, prefix: "IPAWatchSigned-")
        XCTAssertTrue(files.containsRegularIPA(saved))
        let temp = isolated.appendingPathComponent("IPAWatchSigned-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: temp, withIntermediateDirectories: false)
        let temporary = try fixture(temp)
        XCTAssertEqual(IPAUserFiles.temporaryWorkspace(containing: temporary, prefix: "IPAWatchSigned-", temporaryRoot: isolated), temp)
        let output = files.directory(.output)
        try FileManager.default.removeItem(at: output)
        try FileManager.default.createSymbolicLink(at: output, withDestinationURL: isolated)
        let next = try fixture(isolated)
        XCTAssertThrowsError(try files.moveValidatedIPA(from: next, into: .output, preferredName: "Test.ipa"))
        XCTAssertTrue(FileManager.default.fileExists(atPath: next.path))
    }
}
