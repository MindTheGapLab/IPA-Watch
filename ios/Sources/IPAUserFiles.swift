import Foundation
import Darwin

/// Only user-selected IPA packages belong under Documents, which iOS exposes
/// through Files. All credential, profile, pairing, index and cache data stays
/// in the existing private stores. This helper never overwrites a user file.
struct IPAUserFiles: Sendable {
    enum Folder: String, CaseIterable, Sendable {
        case input = "Input"
        case output = "Output"
        case signed = "Signed"
        case unsigned = "Unsigned"
    }
    enum Failure: Error { case invalidFolder, invalidPackage, collision }
    static let maximumBytes: Int64 = 3 * 1024 * 1024 * 1024
    let root: URL

    static var application: Self {
        Self(root: FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0])
    }

    func directory(_ folder: Folder) -> URL {
        root.appendingPathComponent(folder.rawValue, isDirectory: true)
    }

    private static func mode(_ url: URL) -> mode_t? {
        var information = stat()
        guard url.isFileURL, lstat(url.path, &information) == 0 else { return nil }
        return information.st_mode & mode_t(S_IFMT)
    }

    private func prepareDirectory(_ url: URL) throws {
        if Self.mode(url) == nil {
            do {
                try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
            } catch {
                // Another transfer may have created this same directory.
                guard Self.mode(url) == mode_t(S_IFDIR) else { throw error }
            }
        }
        guard Self.mode(url) == mode_t(S_IFDIR) else { throw Failure.invalidFolder }
    }

    func ensureFolders() throws {
        try prepareDirectory(root)
        for folder in Folder.allCases {
            try prepareDirectory(directory(folder))
        }
    }

    /// The request UUID gives a stable, different path per download. User-created
    /// file collisions fail instead of replacing or deleting an existing file.
    func destination(_ folder: Folder, preferredName: String, id: UUID) -> URL? {
        guard !preferredName.hasPrefix("."), !preferredName.contains("/"),
              !preferredName.contains("\\"),
              !preferredName.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
              URL(fileURLWithPath: preferredName).pathExtension.lowercased() == "ipa"
        else { return nil }
        let stem = String(preferredName.dropLast(4))
        guard !stem.isEmpty else { return nil }
        // Bound by UTF-8 length for the on-device filesystem. Keep the human-
        // readable name and a short unique transfer suffix.
        var truncated = ""
        for character in stem {
            if truncated.utf8.count + String(character).utf8.count > 180 { break }
            truncated.append(character)
        }
        guard !truncated.isEmpty else { return nil }
        let name = truncated + "-" + String(id.uuidString.lowercased().prefix(12)) + ".ipa"
        return directory(folder).appendingPathComponent(String(name), isDirectory: false)
    }

    static func isRegularIPA(_ file: URL) -> Bool {
        file.pathExtension.lowercased() == "ipa" && isRegularArchive(file)
    }

    private static func isRegularArchive(_ file: URL) -> Bool {
        var information = stat()
        guard file.isFileURL,
              lstat(file.path, &information) == 0,
              information.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG),
              information.st_size > 0, information.st_size <= maximumBytes,
              let handle = try? FileHandle(forReadingFrom: file) else { return false }
        defer { try? handle.close() }
        return (try? handle.read(upToCount: 4)) == Data([0x50, 0x4b, 0x03, 0x04])
    }

    /// Called only after the existing package identity/signature checks. Using
    /// a move avoids leaving a second multi-gigabyte copy in a private cache.
    func moveValidatedIPA(from source: URL, into folder: Folder, preferredName: String,
                          id: UUID = UUID(), allowTransientFilename: Bool = false) throws -> URL {
        guard (allowTransientFilename ? Self.isRegularArchive(source) : Self.isRegularIPA(source)),
              let target = destination(folder, preferredName: preferredName, id: id)
        else { throw Failure.invalidPackage }
        try ensureFolders()
        guard Self.mode(target) == nil else { throw Failure.collision }
        try FileManager.default.moveItem(at: source, to: target)
        return target
    }

    func containsRegularIPA(_ file: URL) -> Bool {
        guard Self.mode(root) == mode_t(S_IFDIR),
              Folder.allCases.contains(where: { folder in
                  let dir = directory(folder)
                  return Self.mode(dir) == mode_t(S_IFDIR) &&
                      file.deletingLastPathComponent().standardizedFileURL.path == dir.standardizedFileURL.path
              }) else { return false }
        return Self.isRegularIPA(file)
    }

    /// Cleanup may only remove app-created temporary UUID workspaces. It must
    /// never remove the parent directory of a package kept in Files.
    static func temporaryWorkspace(containing file: URL, prefix: String,
                                   temporaryRoot: URL = FileManager.default.temporaryDirectory) -> URL? {
        let folder = file.deletingLastPathComponent()
        guard folder.deletingLastPathComponent().standardizedFileURL.path == temporaryRoot.standardizedFileURL.path,
              folder.lastPathComponent.hasPrefix(prefix),
              UUID(uuidString: String(folder.lastPathComponent.dropFirst(prefix.count))) != nil,
              mode(folder) == mode_t(S_IFDIR) else { return nil }
        return folder
    }

    static func removeTemporaryWorkspace(containing file: URL, prefix: String) {
        if let workspace = temporaryWorkspace(containing: file, prefix: prefix) {
            try? FileManager.default.removeItem(at: workspace)
        }
    }
}
