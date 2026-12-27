#if IPA_WATCH_WIDGET_SIGNING
import CryptoKit
import Foundation
import Zsign

enum WidgetProfileStore {
    enum Failure: Error { case invalid, tooMany }
    private static let limit = 11

    private static func directory(create: Bool) throws -> URL {
        let fm = FileManager.default
        var url = try fm.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: create)
            .appendingPathComponent("AuthorizedWidgetProfiles", isDirectory: true)
        if create {
            try fm.createDirectory(at: url, withIntermediateDirectories: true,
                                   attributes: [.protectionKey: FileProtectionType.complete, .posixPermissions: 0o700])
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try url.setResourceValues(values)
        }
        return url
    }

    static func paths() throws -> [URL] {
        let url = try directory(create: false)
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        return try FileManager.default.contentsOfDirectory(at: url, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "mobileprovision" }.sorted { $0.path < $1.path }
    }

    @discardableResult
    static func add(_ inputs: [URL]) throws -> Int {
        guard !inputs.isEmpty, inputs.count <= limit else { throw Failure.tooMany }
        let destination = try directory(create: true)
        var additions: [URL: Data] = [:]
        for input in inputs {
            let scope = input.startAccessingSecurityScopedResource()
            defer { if scope { input.stopAccessingSecurityScopedResource() } }
            let info = try input.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
            guard input.pathExtension.lowercased() == "mobileprovision", info.isRegularFile == true,
                  info.isSymbolicLink != true, let size = info.fileSize, (1...(4*1024*1024)).contains(size),
                  Zsign.verifiedMobileProvision(input.path) != nil else { throw Failure.invalid }
            let material = try Data(contentsOf: input)
            guard material.count == size else { throw Failure.invalid }
            let hash = SHA256.hash(data: material).map { String(format: "%02x", $0) }.joined()
            additions[destination.appendingPathComponent(hash + ".mobileprovision")] = material
        }
        let old = Set(try paths())
        let new = Set(additions.keys)
        guard old.union(new).count <= limit else { throw Failure.tooMany }
        var created: [URL] = []
        do {
            for (file, bytes) in additions where !old.contains(file) {
                try bytes.write(to: file, options: [.atomic, .completeFileProtection])
                created.append(file)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            }
        } catch {
            for file in created { try? FileManager.default.removeItem(at: file) }
            throw error
        }
        return old.union(new).count
    }

    static func clear() throws {
        let folder = try directory(create: false)
        if FileManager.default.fileExists(atPath: folder.path) { try FileManager.default.removeItem(at: folder) }
    }
}
#endif
