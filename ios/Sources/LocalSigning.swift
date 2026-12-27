#if IPA_WATCH_LOCAL_SIGNING
import Foundation
#if IPA_WATCH_PRIVATE_INSTALL_TRIAL || IPA_WATCH_WIDGET_SIGNING
import CryptoKit
#endif
import Security
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import ZIPFoundation
import Zsign

enum LocalSigningFailure: String, Error {
    case archive = "local-sign-invalid-archive"
    case expandedLimit = "local-sign-expanded-limit"
    case inputLimit = "local-sign-input-limit"
    case inputSpace = "local-sign-input-space"
    case insufficientSpace = "local-sign-insufficient-space"
    case identity = "local-sign-invalid-identity"
    case appExtension = "local-sign-app-extension"
    case nestedApp = "local-sign-nested-app"
    case appStorePackage = "local-sign-app-store-package"
    case workspace = "local-sign-workspace-failed"
    case setup = "local-sign-engine-setup-failed"
    case engine = "local-sign-engine-execution-failed"
    case verification = "local-sign-output-verification-failed"
    case invalidBundleID = "local-sign-invalid-bundle-id"
    case export = "local-sign-export-failed"
}

struct LocalSigningOperation: Sendable {
    let ipa: URL
    let certificate: URL
    let profile: URL
    let password: String
    let expectedBundleID: String?
    var replacementBundleID: String? = nil
    var preferSeparateProfiles = false

    private static let queue = DispatchQueue(label: "org.ipawatch.app.local-signing", qos: .userInitiated)
    // Bounded archive expansion. Never remove path, symlink, entry-count,
    // signature, identity or entitlement checks to accommodate large IPAs.
    private static let maximumExpandedBytes: UInt64 = 3 * 1024 * 1024 * 1024

    static func archiveExpansionFits(existing: UInt64, entry: UInt64) -> Bool {
        entry <= maximumExpandedBytes && existing <= maximumExpandedBytes - entry
    }

    static func hasWorkspaceCapacity(expanded: UInt64, free: UInt64) -> Bool {
        // Allow for extracted contents and a second output copy, plus reserve.
        guard expanded <= maximumExpandedBytes else { return false }
        return free >= expanded * 2 + 256 * 1024 * 1024
    }

    func run() async throws -> URL {
        try await withCheckedThrowingContinuation { continuation in
            Self.queue.async {
                continuation.resume(with: Result { try signAndExport() })
            }
        }
    }

    static func safeEntryPath(_ name: String) -> String? {
        guard !name.hasPrefix("/"), !name.contains("\\"),
              !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else { return nil }
        let clean = name.hasSuffix("/") ? String(name.dropLast()) : name
        let segments = clean.split(separator: "/", omittingEmptySubsequences: false)
        guard segments.first == "Payload",
              segments.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else { return nil }
        return clean
    }

    static func safeOuterSignaturePath(_ name: String, type: Entry.EntryType) -> String? {
        if type == .directory {
            return name == "Signatures" || name == "Signatures/" ? "Signatures" : nil
        }
        guard type == .file, !name.hasSuffix("/") else { return nil }
        let parts = name.split(separator: "/", omittingEmptySubsequences: false)
        let suffix = ".xcframework-ios.signature"
        guard parts.count == 2, parts[0] == "Signatures", parts[1].hasSuffix(suffix) else { return nil }
        let stem = parts[1].dropLast(suffix.count)
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
        guard !stem.isEmpty, stem.utf8.count <= 200, stem.first != ".",
              stem.unicodeScalars.allSatisfy(allowed.contains) else { return nil }
        return name
    }

    // Archive-wide validation remains ahead of archive extraction. Signature metadata
    // participates in the same count, normalization, symlink and expansion limits as payload.
    // Only the Payload entries returned here ever reach the extraction/signing stages.
    static func preflightArchiveEntries(_ archive: Archive) throws -> (payload: [(entry: Entry, path: String)], expanded: UInt64) {
        var payload: [(entry: Entry, path: String)] = []
        var ignoredSignatureFiles: [Entry] = []
        var seen = Set<String>()
        var expanded: UInt64 = 0
        var metadataBytes: UInt64 = 0
        let maximumSignatureBytes: UInt64 = 2 * 1024 * 1024
        let maximumMetadataBytes: UInt64 = 16 * 1024 * 1024
        for entry in archive {
            let payloadPath = Self.safeEntryPath(entry.path)
            let metadataPath = Self.safeOuterSignaturePath(entry.path, type: entry.type)
            guard let clean = payloadPath ?? metadataPath, entry.type != .symlink,
                  seen.insert(clean.precomposedStringWithCanonicalMapping.lowercased()).inserted,
                  seen.count <= 30_000 else { throw LocalSigningFailure.archive }
            let size = UInt64(entry.uncompressedSize)
            guard Self.archiveExpansionFits(existing: expanded, entry: size)
            else { throw LocalSigningFailure.expandedLimit }
            expanded += size
            if metadataPath != nil {
                // Reject fake directories, oversized metadata and excessive signature lists.
                // Stream files into a discard consumer below, instead of extracting them to disk.
                if entry.type == .directory {
                    guard size == 0, entry.compressedSize == 0, entry.checksum == 0
                    else { throw LocalSigningFailure.archive }
                } else {
                    guard size > 0, size <= maximumSignatureBytes,
                          metadataBytes <= maximumMetadataBytes - size,
                          ignoredSignatureFiles.count < 64 else { throw LocalSigningFailure.archive }
                    metadataBytes += size
                    ignoredSignatureFiles.append(entry)
                }
                continue
            }
            payload.append((entry: entry, path: clean))
        }

        // Even discarded metadata must decompress correctly, match its declared byte
        // count and pass CRC. Never parse it as code, identity, entitlements or a profile.
        for entry in ignoredSignatureFiles {
            let expected = UInt64(entry.uncompressedSize)
            var read: UInt64 = 0
            let checksum: UInt32
            do {
                checksum = try archive.extract(entry) { chunk in
                    guard UInt64(chunk.count) <= expected - read else { throw LocalSigningFailure.archive }
                    read += UInt64(chunk.count)
                }
            } catch { throw LocalSigningFailure.archive }
            guard read == expected, checksum == entry.checksum else { throw LocalSigningFailure.archive }
        }
        return (payload: payload, expanded: expanded)
    }

    // Explicit Apple TV packages are supported for tracking only, not iPhone signing.
    static func targetsAppleTV(_ plist: [String: Any]) -> Bool {
        let names = (plist["CFBundleSupportedPlatforms"] as? [String] ?? [])
                    + [plist["DTPlatformName"] as? String ?? ""]
        return names.contains {
            ["appletvos", "appletvsimulator", "tvos", "tvossimulator"].contains($0.lowercased())
        }
    }

    static func unsupportedComponent(in entry: String) -> LocalSigningFailure? {
        for part in entry.split(separator: "/").dropFirst(2) {
            let name = part.lowercased()
            if name == "sc_info" { return .appStorePackage }
            if name.hasSuffix(".appex") { return .appExtension }
            if name.hasSuffix(".app") { return .nestedApp }
        }
        return nil
    }

    // The pinned signer calls back synchronously only after beginning bundle signing.
    static func engineFailure(returnedSuccess: Bool, callbackResult: Bool?) -> LocalSigningFailure? {
        guard let callbackResult else { return .setup }
        return returnedSuccess && callbackResult ? nil : .engine
    }

    private func signAndExport() throws -> URL {
        let fm = FileManager.default
        let inputs = [ipa, certificate, profile]
        let scoped = inputs.filter { $0.startAccessingSecurityScopedResource() }
        defer { scoped.forEach { $0.stopAccessingSecurityScopedResource() } }
        guard ipa.pathExtension.lowercased() == "ipa", certificate.pathExtension.lowercased() == "p12",
              profile.pathExtension.lowercased() == "mobileprovision", !password.utf8.contains(0),
              bounded(certificate, 4 * 1024 * 1024), bounded(profile, 4 * 1024 * 1024) else {
            throw LocalSigningFailure.identity
        }
        let id = UUID().uuidString
        let working = fm.temporaryDirectory.appendingPathComponent("IPAWatchSigning-" + id, isDirectory: true)
        let inputRoot = working.appendingPathComponent("Input", isDirectory: true)
        let outputRoot = fm.temporaryDirectory.appendingPathComponent("IPAWatchSigned-" + id, isDirectory: true)
        let protection: [FileAttributeKey: Any] = [.protectionKey: FileProtectionType.complete]
        defer { try? fm.removeItem(at: working) }
        do { try fm.createDirectory(at: inputRoot, withIntermediateDirectories: true, attributes: protection) }
        catch { throw LocalSigningFailure.workspace }
        let archive: Archive
#if IPA_WATCH_WIDGET_SIGNING
        // The official unsigned KeyReach 1.0.6 has no embedded entitlement
        // slot; use a bounded immutable copy only if its exact release hash
        // matches. Other IPAs keep their actual executable entitlements.
        let verifiedKeyReach: Data? = {
            guard let values = try? ipa.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]),
                  values.isRegularFile == true, values.isSymbolicLink != true,
                  values.fileSize == WidgetSigningPlan.keyReach106Size,
                  let data = try? Data(contentsOf: ipa), data.count == WidgetSigningPlan.keyReach106Size,
                  SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == WidgetSigningPlan.keyReach106SHA256
            else { return nil }
            return data
        }()
        if let verifiedKeyReach {
            guard let known = try? Archive(data: verifiedKeyReach, accessMode: .read) else { throw LocalSigningFailure.archive }
            archive = known
        } else {
            guard let source = try? Archive(url: ipa, accessMode: .read) else { throw LocalSigningFailure.archive }
            archive = source
        }
#else
        guard let source = try? Archive(url: ipa, accessMode: .read) else { throw LocalSigningFailure.archive }
        archive = source
#endif
        let preflight = try Self.preflightArchiveEntries(archive)
        var files: [(Entry, URL)] = []
        var appRoots = Set<String>()
#if IPA_WATCH_WIDGET_SIGNING
        var widgetPaths = Set<String>()
#endif
        for (entry, clean) in preflight.payload {
            let path = clean.split(separator: "/")
            if path.count > 1 {
                guard path[1].lowercased().hasSuffix(".app") else { throw LocalSigningFailure.archive }
                appRoots.insert(String(path[1]))
            }
            if let reason = Self.unsupportedComponent(in: clean) {
#if IPA_WATCH_WIDGET_SIGNING
                if reason == .appExtension {
                    let candidates = path.enumerated().filter { $0.element.lowercased().hasSuffix(".appex") }
                    guard !path.contains(where: { $0.lowercased() == "sc_info" }),
                          !path.dropFirst(2).contains(where: { $0.lowercased().hasSuffix(".app") }),
                          candidates.count == 1, candidates.first?.offset == 3,
                          path.count >= 4, path[2] == "PlugIns",
                          path[3].hasSuffix(".appex") else { throw LocalSigningFailure.appExtension }
                    widgetPaths.insert(String(path[2]) + "/" + String(path[3]))
                    guard widgetPaths.count < WidgetSigningPlan.maxTargets else { throw LocalSigningFailure.appExtension }
                } else {
                    throw reason
                }
#else
                throw reason
#endif
            }
            files.append((entry, inputRoot.appendingPathComponent(clean)))
        }
        guard appRoots.count == 1, let root = appRoots.first else { throw LocalSigningFailure.archive }
        guard let space = try? fm.attributesOfFileSystem(forPath: inputRoot.path),
              let free = space[.systemFreeSize] as? NSNumber,
              Self.hasWorkspaceCapacity(expanded: preflight.expanded, free: free.uint64Value)
        else { throw LocalSigningFailure.insufficientSpace }
        for (entry, destination) in files.sorted(by: { $0.1.path < $1.1.path }) {
            if entry.type == .directory {
                try fm.createDirectory(at: destination, withIntermediateDirectories: true, attributes: protection)
            } else {
                try fm.createDirectory(at: destination.deletingLastPathComponent(), withIntermediateDirectories: true,
                                       attributes: protection)
                do { _ = try archive.extract(entry, to: destination) }
                catch { throw LocalSigningFailure.archive }
            }
        }
        let payload = inputRoot.appendingPathComponent("Payload", isDirectory: true)
        let app = payload.appendingPathComponent(root, isDirectory: true)
        let info = app.appendingPathComponent("Info.plist")
        guard bounded(info, 2 * 1024 * 1024),
              let infoData = try? Data(contentsOf: info),
              let plist = (try? PropertyListSerialization.propertyList(from: infoData, options: [], format: nil)) as? [String: Any],
              !Self.targetsAppleTV(plist),
              let bundle = plist["CFBundleIdentifier"] as? String, !bundle.isEmpty,
              expectedBundleID.map({ $0.caseInsensitiveCompare(bundle) == .orderedSame }) ?? true,
              let executable = plist["CFBundleExecutable"] as? String, executable != ".", executable != "..",
              !executable.isEmpty, !executable.contains("/"), !executable.contains("\\"),
              fm.isReadableFile(atPath: app.appendingPathComponent(executable).path)
        else { throw LocalSigningFailure.archive }

#if IPA_WATCH_WIDGET_SIGNING
        if let requested = replacementBundleID, !WidgetSigningPlan.validBundleIdentifier(requested) {
            throw LocalSigningFailure.invalidBundleID
        }
        let changedID: String? = replacementBundleID.flatMap { $0 == bundle ? nil : $0 }
        let didSignWidgets = WidgetSigningPlan.useExplicitTargetProfiles(hasExtensions: !widgetPaths.isEmpty,
            changedBundleID: changedID != nil, preferSeparateProfiles: preferSeparateProfiles)
        if didSignWidgets {
            try WidgetSigningOperation.sign(app: app, widgetPaths: Array(widgetPaths), identity: certificate,
                                            password: password, primary: profile,
                                            additional: WidgetProfileStore.paths(), workspace: working,
                                            replacementBundleID: changedID,
                                            verifiedKeyReach106: verifiedKeyReach != nil)
        }
#else
        if replacementBundleID != nil { throw LocalSigningFailure.invalidBundleID }
        let didSignWidgets = false
#endif
        if !didSignWidgets {
#if IPA_WATCH_WIDGET_SIGNING
        let effectiveProfile = try WidgetSigningOperation.automaticPrimary(bundleID: bundle, preferred: profile,
            additional: WidgetProfileStore.paths(), identity: certificate, password: password)
#else
        let effectiveProfile = profile
#endif
        // Ordinary whole-bundle signing, no Bundle ID changes or custom
        // entitlement overrides; the device determines installation eligibility.
#if IPA_WATCH_WIDGET_SIGNING
        let ordinaryTargets: [WidgetSigningOperation.OrdinaryExtensionVerification]
        if widgetPaths.isEmpty { ordinaryTargets = [] }
        else {
            do {
                ordinaryTargets = try WidgetSigningOperation.prepareOrdinaryExtensions(
                    app: app, widgetPaths: Array(widgetPaths), profile: effectiveProfile, identity: certificate, password: password)
            } catch let known as WidgetSigningError {
                throw known
            } catch {
                throw OrdinarySigningDiagnostic(stage: .preflight, error: error)
            }
        }
#endif
        let embedded = app.appendingPathComponent("embedded.mobileprovision")
        do {
            if fm.fileExists(atPath: embedded.path) { try fm.removeItem(at: embedded) }
        } catch { throw LocalSigningFailure.workspace }
        var callbackResult: Bool?
        let signed = Zsign.sign(appPath: app.path, provisionPath: effectiveProfile.path,
                                p12Path: certificate.path, p12Password: password,
                                completion: { callbackResult = $0 })
        if let failure = Self.engineFailure(returnedSuccess: signed, callbackResult: callbackResult) {
            throw failure
        }
        guard bounded(embedded, 4 * 1024 * 1024),
              let embeddedData = try? Data(contentsOf: embedded),
              let originalData = try? Data(contentsOf: effectiveProfile),
              embeddedData == originalData,
              let signedInfoData = try? Data(contentsOf: info),
              let signedInfo = (try? PropertyListSerialization.propertyList(from: signedInfoData, options: [], format: nil)) as? [String: Any],
              signedInfo["CFBundleIdentifier"] as? String == bundle,
              fm.fileExists(atPath: app.appendingPathComponent("_CodeSignature/CodeResources").path)
        else { throw LocalSigningFailure.verification }
#if IPA_WATCH_WIDGET_SIGNING
        if !ordinaryTargets.isEmpty {
            do {
                try WidgetSigningOperation.verifyOrdinaryExtensions(app: app, targets: ordinaryTargets, profile: effectiveProfile)
            } catch let known as WidgetSigningError {
                throw known
            } catch {
                throw OrdinarySigningDiagnostic(stage: .verification, error: error)
            }
        }
#endif
        }
        let file = outputRoot.appendingPathComponent(String(root.dropLast(4)) + "-signed.ipa")
        do {
            try fm.createDirectory(at: outputRoot, withIntermediateDirectories: true, attributes: protection)
            try fm.zipItem(at: payload, to: file, shouldKeepParent: true)
            return file
        } catch {
            try? fm.removeItem(at: outputRoot)
            throw LocalSigningFailure.export
        }
    }

    private func bounded(_ url: URL, _ maximum: Int) -> Bool {
        guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
              let size = values.fileSize else { return false }
        return values.isRegularFile == true && size > 0 && size <= maximum
    }
}

struct LocalSigningSource {
    static let maximumInputBytes: Int64 = 3 * 1024 * 1024 * 1024
    private static let downloadReserve: UInt64 = 128 * 1024 * 1024

    static func inputSizeFits(_ size: Int64) -> Bool {
        size > 0 && size <= maximumInputBytes
    }

    static func inputStorageFits(size: Int64, free: UInt64) -> Bool {
        guard inputSizeFits(size) else { return false }
        return free >= UInt64(size) + downloadReserve
    }

    static func validateInputStorage(size: Int64, at directory: URL) throws {
        let attributes = try FileManager.default.attributesOfFileSystem(forPath: directory.path)
        guard let free = attributes[.systemFreeSize] as? NSNumber,
              inputStorageFits(size: size, free: free.uint64Value) else {
            throw LocalSigningFailure.inputSpace
        }
    }

    static func transferSizeFits(received: Int64, expected: Int64) -> Bool {
        received >= 0 && received <= maximumInputBytes &&
            (expected < 0 || expected <= maximumInputBytes)
    }

    let bundleID: String
    let asset: Release.Asset

    init?(app: TrackedApp) {
        guard !app.isTVOS, !app.isAppStoreSource, app.officialStoreInstallation != true, app.sourceMissing != true,
              let release = app.release,
              let bundleID = app.bundleId ?? release.verifiedPackage?.bundleID,
              !bundleID.isEmpty else { return nil }
        let assets = release.assets.filter {
            isAppIPA($0.name) && $0.url.scheme?.lowercased() == "https" &&
                publicURL($0.url.absoluteString) != nil
        }
        let chosen: Release.Asset?
        if let verified = release.verifiedPackage,
           verified.bundleID.caseInsensitiveCompare(bundleID) == .orderedSame,
           let match = assets.first(where: { $0.url == verified.assetURL }) {
            chosen = match
        } else {
            chosen = assets.count == 1 ? assets.first : nil
        }
        guard let chosen else { return nil }
        self.bundleID = bundleID
        self.asset = chosen
    }

    func download(into directory: URL) async throws -> URL {
        // This download is disk-backed; reserve capacity even for unknown sizes.
        try Self.validateInputStorage(size: Self.maximumInputBytes, at: directory)
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.timeoutIntervalForRequest = 90
        config.timeoutIntervalForResource = 30 * 60
        let target = directory.appendingPathComponent("Source.ipa")
        let transfer = BoundedDownload(target: target)
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 1
        let session = URLSession(configuration: config, delegate: transfer, delegateQueue: queue)
        defer { session.finishTasksAndInvalidate() }
        return try await transfer.run(session: session, url: asset.url)
    }

    /// Disk-backed delegate with a hard bound during both known-length and
    /// unknown-length transfers. Never expose a partial file to the signer.
    private final class BoundedDownload: NSObject, URLSessionDownloadDelegate, @unchecked Sendable {
        private let target: URL
        private let lock = NSLock()
        private var continuation: CheckedContinuation<URL, Error>?
        private var activeTask: URLSessionDownloadTask?
        private var cancelled = false
        // These are accessed only by the serial URLSession delegate queue.
        private var result: Result<URL, Error>?
        private var limitExceeded = false

        init(target: URL) { self.target = target }

        func run(session: URLSession, url: URL) async throws -> URL {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (waiting: CheckedContinuation<URL, Error>) in
                    lock.lock()
                    if cancelled {
                        lock.unlock()
                        waiting.resume(throwing: CancellationError())
                        return
                    }
                    let task = session.downloadTask(with: url)
                    continuation = waiting
                    activeTask = task
                    task.resume()
                    lock.unlock()
                }
            } onCancel: {
                self.lock.lock()
                self.cancelled = true
                let task = self.activeTask
                self.lock.unlock()
                task?.cancel()
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                        completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
            let allowed = request.url.map {
                $0.scheme?.lowercased() == "https" && publicURL($0.absoluteString) != nil
            } ?? false
            completionHandler(allowed ? request : nil)
        }

        func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask,
                        didWriteData bytesWritten: Int64, totalBytesWritten: Int64,
                        totalBytesExpectedToWrite: Int64) {
            if !LocalSigningSource.transferSizeFits(received: totalBytesWritten, expected: totalBytesExpectedToWrite) {
                limitExceeded = true
                downloadTask.cancel()
            }
        }

        func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask,
                        didFinishDownloadingTo location: URL) {
            result = Result {
                guard let http = downloadTask.response as? HTTPURLResponse,
                      http.statusCode == 200, let finalURL = http.url,
                      finalURL.scheme?.lowercased() == "https",
                      publicURL(finalURL.absoluteString) != nil else { throw URLError(.badServerResponse) }
                let values = try location.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
                guard values.isRegularFile == true, values.isSymbolicLink != true,
                      let size = values.fileSize, size > 0 else { throw URLError(.cannotDecodeContentData) }
                guard LocalSigningSource.inputSizeFits(Int64(size)),
                      LocalSigningSource.transferSizeFits(received: Int64(size), expected: http.expectedContentLength),
                      !limitExceeded else { throw LocalSigningFailure.inputLimit }
                try FileManager.default.moveItem(at: location, to: target)
                return target
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            lock.lock()
            let waiting = continuation
            continuation = nil
            activeTask = nil
            let wasCancelled = cancelled
            lock.unlock()
            let outcome: Result<URL, Error>
            if limitExceeded { outcome = .failure(LocalSigningFailure.inputLimit) }
            else if wasCancelled { outcome = .failure(CancellationError()) }
            else if let error { outcome = .failure(error) }
            else { outcome = result ?? .failure(URLError(.cannotDecodeContentData)) }
            if case .failure = outcome { try? FileManager.default.removeItem(at: target) }
            waiting?.resume(with: outcome)
        }
    }
}

struct SavedSigningIdentity: Codable {
    let certificate: Data
    let profile: Data
    let password: String
    let name: String

    static let limit = 4 * 1024 * 1024
    var isValid: Bool {
        (1...Self.limit).contains(certificate.count) &&
        (1...Self.limit).contains(profile.count) &&
        password.utf8.count <= 4096 && !password.utf8.contains(0) &&
        !name.isEmpty && name.utf8.count <= 1024
    }

    func stage(in directory: URL) throws -> (URL, URL) {
        let fm = FileManager.default
        try fm.createDirectory(at: directory, withIntermediateDirectories: false,
                               attributes: [.protectionKey: FileProtectionType.complete, .posixPermissions: 0o700])
        let certificateURL = directory.appendingPathComponent("Identity.p12")
        let profileURL = directory.appendingPathComponent("Profile.mobileprovision")
        for (data, url) in [(certificate, certificateURL), (profile, profileURL)] {
            try data.write(to: url, options: .completeFileProtection)
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        }
        return (certificateURL, profileURL)
    }
}

struct SigningIdentityKeychain {
    enum Failure: Error { case invalid, unavailable }
    var service = "org.ipawatch.app.local-signing.identity.v1"

    private var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: "default",
         kSecAttrSynchronizable as String: false]
    }

    func load() throws -> SavedSigningIdentity? {
        var request = query
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var value: CFTypeRef?
        let result = SecItemCopyMatching(request as CFDictionary, &value)
        if result == errSecItemNotFound { return nil }
        guard result == errSecSuccess, let data = value as? Data else { throw Failure.unavailable }
        let identity = try PropertyListDecoder().decode(SavedSigningIdentity.self, from: data)
        guard identity.isValid else { throw Failure.invalid }
        return identity
    }

    func save(_ identity: SavedSigningIdentity) throws {
        guard identity.isValid else { throw Failure.invalid }
        let data = try PropertyListEncoder().encode(identity)
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        var add = query
        add.merge(attributes) { _, replacement in replacement }
        let result = SecItemAdd(add as CFDictionary, nil)
        if result == errSecSuccess { return }
        guard result == errSecDuplicateItem,
              SecItemUpdate(query as CFDictionary, attributes as CFDictionary) == errSecSuccess
        else { throw Failure.unavailable }
    }

    func remove() throws {
        let result = SecItemDelete(query as CFDictionary)
        guard result == errSecSuccess || result == errSecItemNotFound else { throw Failure.unavailable }
    }
}

#if IPA_WATCH_PRIVATE_INSTALL_TRIAL
struct PrivateInstallTrial {
    static let bundleID = "org.ipawatch.installtrial"
    static let fixtureDigest = "b59871b8786fd9356c9b078ae958299a94ff9c569843f49e9ce50ecddf139190"
    private static let token = #"[A-Za-z0-9_-]{43}"#
    static var configuredHost: String? {
        Bundle.main.object(forInfoDictionaryKey: "IPAWatchPrivateTrialHost") as? String
    }
    let target: URL

    init?(invite: String, host: String?) {
        guard let host, host.range(of: #"^[a-z0-9-]+[.][a-z0-9-]+[.]ts[.]net$"#, options: .regularExpression) != nil,
              let c = URLComponents(string: invite.trimmingCharacters(in: .whitespacesAndNewlines)),
              c.scheme == "https", c.host == host, c.user == nil, c.password == nil,
              c.query == nil, c.fragment == nil, c.port == nil,
              c.percentEncodedPath.range(of: "^/probe/" + Self.token + "$", options: .regularExpression) != nil,
              let u = c.url else { return nil }
        target = u
    }

    struct Handoff {
        let native: URL
        let web: URL
    }

    func handoff(for path: String) -> Handoff? {
        guard path.range(of: "^/probe/" + Self.token + "/open$", options: .regularExpression) != nil,
              var parts = URLComponents(url: target, resolvingAgainstBaseURL: false) else { return nil }
        parts.path = path
        guard let web = parts.url else { return nil }
        parts.path = String(path.dropLast(4)) + "manifest.plist"
        guard let manifest = parts.url,
              let native = SelfUpdate.systemInstallLink(httpsManifest: manifest.absoluteString) else { return nil }
        return Handoff(native: native, web: web)
    }

    struct ApprovedSource: Decodable {
        let bundleID: String
        let url: String
        let sha256: String
        let size: Int

        func matches(bundle: String, assetURL: URL) -> Bool {
            bundle.caseInsensitiveCompare(bundleID) == .orderedSame &&
            url == assetURL.absoluteString && (1...33_554_432).contains(size) &&
            sha256.range(of: #"^[0-9a-f]{64}$"#, options: .regularExpression) != nil
        }

        func verify(_ file: URL) throws {
            guard (1...33_554_432).contains(size), !bundleID.isEmpty,
                  sha256.range(of: #"^[0-9a-f]{64}$"#, options: .regularExpression) != nil,
                  let actualSize = try file.resourceValues(forKeys: [.fileSizeKey]).fileSize, actualSize == size,
                  SHA256.hash(data: try Data(contentsOf: file, options: .mappedIfSafe))
                    .map({ String(format: "%02x", $0) }).joined() == sha256
            else { throw URLError(.cannotDecodeContentData) }
        }
    }
    func approvedSource() async throws -> ApprovedSource {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.httpShouldSetCookies = false
        cfg.urlCache = nil
        cfg.timeoutIntervalForResource = 12
        let session = URLSession(configuration: cfg)
        defer { session.finishTasksAndInvalidate() }
        var request = URLRequest(url: target)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let (body, response) = try await session.data(for: request, delegate: NoRedirect())
        guard let http = response as? HTTPURLResponse, http.statusCode == 200, http.url == target,
              body.count <= 8192 else { throw URLError(.badServerResponse) }
        return try JSONDecoder().decode(ApprovedSource.self, from: body)
    }

    func prepare(_ file: URL, maximumBytes: Int = 2_097_152) async throws -> Handoff {
        struct Result: Decodable { let path: String }
        let size = try file.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        guard (1...min(maximumBytes, 33_554_432)).contains(size) else { throw URLError(.dataLengthExceedsMaximum) }
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.urlCache = nil
        config.timeoutIntervalForResource = 20
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }
        var req = URLRequest(url: target)
        req.httpMethod = "POST"
        req.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        let (body, response) = try await session.upload(for: req, fromFile: file, delegate: NoRedirect())
        guard let http = response as? HTTPURLResponse, http.statusCode == 201, http.url == target,
              body.count <= 1024, let parsed = try? JSONDecoder().decode(Result.self, from: body),
              let handoff = handoff(for: parsed.path) else { throw URLError(.badServerResponse) }
        return handoff
    }

    static func fixture() throws -> URL {
        guard let url = Bundle.main.url(forResource: "IPA-Watch-Install-Test-unsigned", withExtension: "ipa"),
              let data = try? Data(contentsOf: url), data.count < 50_000,
              SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == fixtureDigest
        else { throw LocalSigningFailure.archive }
        return url
    }

    private final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                        completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }
}
#endif

struct LocalSigningPage: View {
    enum Input: String, CaseIterable, Identifiable {
        case ipa, certificate, profile
#if IPA_WATCH_ONDEVICE_INSTALL
        case tlsChain
#endif
#if IPA_WATCH_WIDGET_SIGNING
        case widgetProfiles
#endif
        var id: String { rawValue }
        var key: LocalizedStringKey { LocalizedStringKey("local-sign-input-" + rawValue) }
        var fileExtension: String {
            switch self {
            case .ipa: return "ipa"
            case .certificate: return "p12"
            case .profile: return "mobileprovision"
#if IPA_WATCH_ONDEVICE_INSTALL
            case .tlsChain: return "json"
#endif
#if IPA_WATCH_WIDGET_SIGNING
            case .widgetProfiles: return "mobileprovision"
#endif
            }
        }

        var pickerTypes: [UTType] {
            // Providers may tag the same extension as generic data rather than
            // the certificate/profile type. Verify the extension after selection.
            let common: [UTType] = [.item, .data]
            return UTType(filenameExtension: fileExtension).map { [$0] + common } ?? common
        }

        func accepts(_ url: URL) -> Bool {
            url.isFileURL && url.pathExtension.lowercased() == fileExtension && !url.hasDirectoryPath
        }

        var selectionError: LocalizedStringKey {
            switch self {
            case .ipa: return "local-sign-choose-ipa"
            case .certificate: return "local-sign-choose-p12"
            case .profile: return "local-sign-choose-profile"
#if IPA_WATCH_ONDEVICE_INSTALL
            case .tlsChain: return "local-install-choose-json"
#endif
#if IPA_WATCH_WIDGET_SIGNING
            case .widgetProfiles: return "local-sign-choose-profile"
#endif
            }
        }
    }

    var source: LocalSigningSource? = nil
    let pageBackdrop: AnyView
    let rowBackdrop: AnyView
    let usesThemedBackground: Bool
    @State private var inputs: [Input: URL] = [:]
    @State private var pickingInput: Input?
#if IPA_WATCH_ONDEVICE_INSTALL
    @State private var tlsChainSelection: String?
#endif
    @State private var chosenNames: [Input: String] = [:]
#if IPA_WATCH_WIDGET_SIGNING
    @State private var widgetMessage: String?
    @State private var requiredProfileBundleID: String?
    @State private var confirmClearWidgets = false
    @State private var preferSeparateProfiles = false
#endif
    @State private var fileMessage: LocalizedStringKey?
    @State private var password = ""
    @State private var savedName: String?
    @State private var checkedKeychain = false
    @State private var useSaved = false
    @State private var confirmRemove = false
    @State private var confirmSave = false
    private let keychain = SigningIdentityKeychain()
    @State private var hasPermission = false
    @State private var showAdvancedSigning = false
    @State private var missingAdditionalProfile = false
    @State private var preferPairedInstall = false
    @State private var offerPairedInstall = false
    @State private var needsInstallSetup = false
    @State private var replacementBundleID = ""
    @State private var bundleMessage: LocalizedStringKey?
    @State private var phase: LocalizedStringKey?
    @State private var signingMotion: IPAWatchSigningMotion?
    @State private var status: LocalizedStringKey?
    @State private var file: URL?
    @State private var confirmDelivery = false
#if IPA_WATCH_PRIVATE_INSTALL_TRIAL
    @State private var trialInvite = ""
    @State private var confirmTrial = false
    @State private var trialFallback: URL?
#endif
    @Environment(\.openURL) private var openURL

    private var hasPackage: Bool { source != nil || inputs[.ipa] != nil }
    private var inProgress: Bool { phase != nil }
    private var hasSigningIdentity: Bool {
        (useSaved && savedName != nil) || (inputs[.certificate] != nil && inputs[.profile] != nil)
    }

    private var signingForm: some View {
        ScrollViewReader { proxy in
            Form {
                identitySection
                packageSection
                appInfoSection
                actionSection
                setupSections
            }
            .onChange(of: signingMotion?.id) { _ in
                guard let motion = signingMotion else { return }
                // UI only: bring the replaced action into view.
                let slot = motion.exportOnly ? "ipa-watch-signing-export-slot" : "ipa-watch-signing-install-slot"
                Task { @MainActor in
                    await Task.yield()
                    guard signingMotion?.id == motion.id else { return }
                    proxy.scrollTo(slot, anchor: .center)
                }
            }
        }
    }

    private func signingIcon(_ symbol: String, size: CGFloat = 48) -> some View {
        Image(systemName: symbol)
            .font(.system(size: size * 0.44, weight: .semibold))
            .foregroundStyle(Color.accentColor)
            .frame(width: size, height: size)
            .background(Color.accentColor.opacity(0.15), in: RoundedRectangle(cornerRadius: 14))
            .accessibilityHidden(true)
    }

    private var identitySummary: some View {
        HStack(alignment: .center, spacing: 14) {
            signingIcon("lock.shield", size: 56)
            VStack(alignment: .leading, spacing: 5) {
                Text("local-sign-identity-section")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("ipa-watch-local-sign-identity-card")
                if useSaved, let savedName {
                    Text("local-sign-saved-identity").font(.headline)
                    Text(verbatim: savedName).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                } else if hasSigningIdentity {
                    Text("local-sign-ui-files-selected").font(.headline)
                    if let name = chosenNames[.certificate] {
                        Text(verbatim: name).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                    }
                } else {
                    Text("local-sign-ui-no-identity").font(.headline)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 6)
    }

    @ViewBuilder private var packageSection: some View {
        Section {
            if let source {
                VStack(spacing: 9) {
                    signingIcon("doc.zipper", size: 60)
                    Text("local-sign-file-from-source")
                        .font(.headline)
                    Text(verbatim: source.asset.name)
                        .font(.subheadline).foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .lineLimit(3)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 16)
            } else {
                Button {
                    fileMessage = nil
                    pickingInput = .ipa
                } label: {
                    VStack(spacing: 9) {
                        signingIcon("square.and.arrow.down", size: 60)
                        Text("local-sign-ui-import-ipa")
                            .font(.title3.weight(.semibold))
                            .foregroundStyle(Color.primary)
                        if let name = chosenNames[.ipa] {
                            Text(verbatim: name).font(.subheadline)
                                .foregroundStyle(.secondary).lineLimit(3)
                        } else {
                            Text("local-sign-input-ipa").font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 16)
                    .padding(.horizontal, 8)
                    .background(Color.accentColor.opacity(0.06), in: RoundedRectangle(cornerRadius: 16))
                    .overlay { RoundedRectangle(cornerRadius: 16).strokeBorder(Color.accentColor.opacity(0.32), style: StrokeStyle(lineWidth: 1, dash: [5, 4])) }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("ipa-watch-local-sign-ipa")
            }
        } header: {
            Text("local-sign-package-section")
        }
        .listRowBackground(rowBackdrop)
        .disabled(inProgress)
    }

    private var appInfoSection: some View {
        Section {
            HStack(alignment: .top, spacing: 12) {
                signingIcon("info.circle")
                VStack(alignment: .leading, spacing: 5) {
                    Text("local-sign-ui-app-info").font(.headline)
                        .accessibilityIdentifier("ipa-watch-local-sign-app-info")
                    if let source {
                        Text("local-sign-ui-source-bundle").font(.caption).foregroundStyle(.secondary)
                        Text(verbatim: source.bundleID).font(.subheadline.monospaced())
                            .textSelection(.enabled)
                    } else if let name = chosenNames[.ipa] {
                        Text(verbatim: name).font(.subheadline).lineLimit(2)
                        Text("local-sign-ui-info-on-sign").font(.caption).foregroundStyle(.secondary)
                    } else {
                        Text("local-sign-ui-no-package").font(.subheadline).foregroundStyle(.secondary)
                    }
                }
                Spacer(minLength: 0)
            }
            .padding(.vertical, 6)
#if IPA_WATCH_WIDGET_SIGNING
            if hasPackage {
                TextField("local-sign-edit-bundle-id", text: $replacementBundleID)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.asciiCapable)
                    .accessibilityIdentifier("ipa-watch-local-sign-bundle-id")
                    .disabled(inProgress)
                Button("local-sign-use-profile-id", action: fillProfileBundleID)
                    .accessibilityIdentifier("ipa-watch-local-sign-profile-bundle-id")
                    .disabled(!hasSigningIdentity || inProgress)
                if !replacementBundleID.isEmpty {
                    Button("local-sign-keep-original-id") { replacementBundleID = ""; bundleMessage = nil }
                        .disabled(inProgress)
                    Text("local-sign-bundle-id-help").font(.caption).foregroundStyle(.secondary)
                }
                if let bundleMessage { Text(bundleMessage).font(.caption).foregroundStyle(.secondary) }
            }
#endif
        }
        .listRowBackground(rowBackdrop)
    }

#if IPA_WATCH_WIDGET_SIGNING
    // Read only the Apple-verified profile's explicit App ID. The actual
    // signing operation independently validates certificate and permissions.
    private func fillProfileBundleID() {
        bundleMessage = nil
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("IPAWatchProfilePreview-" + UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        do {
            let url: URL
            if useSaved && savedName != nil {
                guard let identity = try keychain.load() else { throw LocalSigningFailure.identity }
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                        attributes: [.protectionKey: FileProtectionType.complete,
                                                                     .posixPermissions: 0o700])
                url = directory.appendingPathComponent("Profile.mobileprovision")
                try identity.profile.write(to: url, options: [.atomic, .completeFileProtection])
            } else if let selected = inputs[.profile] {
                url = selected
            } else { throw LocalSigningFailure.identity }
            guard let exact = try WidgetSigningOperation.explicitBundleID(for: url) else {
                bundleMessage = "local-sign-profile-id-wildcard"
                return
            }
            replacementBundleID = exact
        } catch {
            bundleMessage = "local-sign-profile-id-invalid"
        }
    }
#endif

    @ViewBuilder private var identitySection: some View {
        Section {
            identitySummary
            if savedName != nil {
                Toggle("local-sign-use-saved", isOn: $useSaved)
                    .accessibilityIdentifier("ipa-watch-local-sign-use-saved")
                if source == nil {
                    Button("local-sign-remove-identity", role: .destructive) { confirmRemove = true }
                }
            }
            if !useSaved || savedName == nil {
                importer(.certificate)
                importer(.profile)
                SecureField("local-sign-password", text: $password)
                    .textContentType(nil)
                    .autocorrectionDisabled()
                if !useSaved || savedName == nil {
                    Button(LocalizedStringKey(savedName == nil ? "local-sign-save-identity" : "local-sign-replace-identity")) {
                        confirmSave = true
                    }
                    .disabled(inputs[.certificate] == nil || inputs[.profile] == nil)
                    .accessibilityIdentifier("ipa-watch-local-sign-save-identity")
                }
            }
            if let fileMessage {
                Text(fileMessage).font(.footnote).foregroundStyle(.red)
                    .accessibilityIdentifier("ipa-watch-local-sign-file-message")
            }
        } footer: {
            Text("local-sign-keychain-privacy")
        }
        .listRowBackground(rowBackdrop)
        .disabled(inProgress)
    }

    private var installTransport: InstallTransport {
#if IPA_WATCH_DIRECT_SCAN && IPA_WATCH_ONDEVICE_INSTALL
        return .resolve(hasHTTPS: LoopbackInstallCoordinator.hasChain,
                        hasPairing: DirectInventory.hasPairing, preferPaired: preferPairedInstall)
#elseif IPA_WATCH_ONDEVICE_INSTALL
        return .resolve(hasHTTPS: LoopbackInstallCoordinator.hasChain, hasPairing: false, preferPaired: false)
#else
        return .unavailable
#endif
    }

    @ViewBuilder private var setupSections: some View {
#if IPA_WATCH_ONDEVICE_INSTALL
        Section {
            DisclosureGroup("local-sign-advanced", isExpanded: $showAdvancedSigning) {
#if IPA_WATCH_DIRECT_SCAN
                Toggle("local-paired-prefer", isOn: $preferPairedInstall)
                    .accessibilityIdentifier("ipa-watch-prefer-paired-install")
                    .disabled(inProgress || !DirectInventory.hasPairing)
                Text("local-paired-optional-guide").font(.caption).foregroundStyle(.secondary)
                if !DirectInventory.hasPairing {
                    Text("local-paired-pair-first").font(.caption).foregroundStyle(.secondary)
                }
#endif
#if IPA_WATCH_WIDGET_SIGNING
                Button("Add provisioning profiles") { pickingInput = .widgetProfiles }
                if (try? WidgetProfileStore.paths().isEmpty) == false {
                    Button("Remove saved profiles", role: .destructive) { confirmClearWidgets = true }
                }
                Toggle("local-sign-separate-profiles", isOn: $preferSeparateProfiles)
                Text("local-sign-separate-profiles-help").font(.caption).foregroundStyle(.secondary)
#endif
                LocalInstallEnrollmentControls(pickChain: { tlsChainSelection = nil; pickingInput = .tlsChain }, importStatus: tlsChainSelection)
            }
            .accessibilityIdentifier("ipa-watch-signing-advanced")
        }
        .listRowBackground(rowBackdrop)
        .disabled(inProgress)
#endif
    }

    // Replaces the exact tapped action row, not a second row below it.
    private func signingMotionActionCard(_ motion: IPAWatchSigningMotion) -> some View {
        VStack(spacing: 8) {
            IPAWatchSigningMotionRail(motion: motion, localInput: motion.localInput, hasPackage: hasPackage)
                .accessibilityIdentifier("ipa-watch-signing-journey")
            HStack(spacing: 8) {
                if let phase {
                    ProgressView().controlSize(.small).accessibilityHidden(true)
                    Text(phase).font(.footnote).foregroundStyle(.secondary)
                } else if let status {
                    Text(status).font(.footnote).foregroundStyle(.secondary).lineLimit(3)
                }
                Spacer(minLength: 4)
                if !inProgress && motion.outcome != .handingOff {
                    Button("done") { signingMotion = nil }
                        .buttonStyle(.borderless)
                        .accessibilityIdentifier("ipa-watch-signing-journey-dismiss")
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity)
        .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 14))
        .overlay { RoundedRectangle(cornerRadius: 14).strokeBorder(Color.accentColor.opacity(0.25), lineWidth: 1) }
        .accessibilityIdentifier("ipa-watch-signing-journey-action-card")
    }

    @ViewBuilder private var actionSection: some View {
        Section {
            Toggle("local-sign-authorization", isOn: $hasPermission)
                .disabled(inProgress)
#if IPA_WATCH_ONDEVICE_INSTALL
#if IPA_WATCH_DIRECT_SCAN
            if installTransport == .paired {
                Text("local-paired-active-method").font(.caption).foregroundStyle(.secondary)
            }
#endif
            if let motion = signingMotion, !motion.exportOnly {
                signingMotionActionCard(motion)
                    .id("ipa-watch-signing-install-slot")
            } else {
                Button {
                    guard installTransport != .unavailable else {
                        needsInstallSetup = true
                        status = "local-paired-needs-setup"
                        return
                    }
                    needsInstallSetup = false
                    start()
                } label: {
                    Label("local-sign-install", systemImage: "signature")
                        .font(.headline)
                        .frame(maxWidth: .infinity, minHeight: 30)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(!hasPackage || !hasSigningIdentity || !hasPermission || inProgress)
                .accessibilityIdentifier("ipa-watch-local-sign-run")
                .id("ipa-watch-signing-install-slot")
            }
#elseif IPA_WATCH_PRIVATE_INSTALL_TRIAL
            if let trialHost = PrivateInstallTrial.configuredHost {
                SecureField("private-install-invite", text: $trialInvite)
                    .textContentType(nil)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("local-sign-install") {
                    guard PrivateInstallTrial(invite: trialInvite, host: trialHost) != nil else {
                        status = "private-install-invite-required"
                        return
                    }
                    confirmTrial = true
                }
                .disabled(!hasPackage || !hasSigningIdentity || !hasPermission || inProgress)
                .accessibilityIdentifier("ipa-watch-local-sign-run")
                if let trialFallback { Link("private-install-browser", destination: trialFallback) }
            } else {
                Button("local-sign-install") {}
                    .disabled(true)
                    .accessibilityIdentifier("ipa-watch-local-sign-run")
                Text("local-sign-install-unavailable")
            }
#else
            if let motion = signingMotion, !motion.exportOnly {
                signingMotionActionCard(motion)
                    .id("ipa-watch-signing-install-slot")
            } else if SigningInstallHandoff.configured != nil {
                Button("local-sign-install") { confirmDelivery = true }
                    .disabled(!hasPackage || !hasSigningIdentity || !hasPermission || inProgress)
                    .accessibilityIdentifier("ipa-watch-local-sign-run")
                    .id("ipa-watch-signing-install-slot")
            } else {
                Button("local-sign-install") {}
                    .disabled(true)
                    .accessibilityIdentifier("ipa-watch-local-sign-run")
                Text("local-sign-install-unavailable")
            }
#endif
            if source == nil {
                if let motion = signingMotion, motion.exportOnly {
                    signingMotionActionCard(motion)
                        .id("ipa-watch-signing-export-slot")
                } else {
                    Button("local-sign-export") { start(exportOnly: true) }
                        .disabled(!hasPackage || !hasSigningIdentity || !hasPermission || inProgress)
                        .accessibilityIdentifier("ipa-watch-local-sign-export")
                        .id("ipa-watch-signing-export-slot")
                }
            }
            if let phase { ProgressView(phase) }
            if let status { Text(status).accessibilityIdentifier("ipa-watch-local-sign-status") }
#if IPA_WATCH_DIRECT_SCAN && IPA_WATCH_ONDEVICE_INSTALL
            if offerPairedInstall && !preferPairedInstall {
                Text("local-paired-dns-guide").font(.caption).foregroundStyle(.secondary)
                Button("local-paired-open-settings") { showAdvancedSigning = true }
                    .accessibilityIdentifier("ipa-watch-paired-dns-help")
                    .disabled(inProgress)
            }
#endif
#if IPA_WATCH_WIDGET_SIGNING
            if missingAdditionalProfile {
                Button("local-sign-add-needed-profile") { pickingInput = .widgetProfiles }
                    .accessibilityIdentifier("ipa-watch-add-needed-profile")
                    .disabled(inProgress)
            }
            if let widgetMessage { Text(verbatim: widgetMessage).font(.footnote) }
#endif
#if IPA_WATCH_ONDEVICE_INSTALL
            if needsInstallSetup {
                Button("local-sign-advanced") { showAdvancedSigning = true }
            }
#endif
            if let file {
                ShareLink(item: file) { Label("local-sign-save", systemImage: "square.and.arrow.up") }
                    .disabled(inProgress)
                Text("local-sign-files-location").font(.caption).foregroundStyle(.secondary)
            }
        } header: {
            Text("local-sign-activity-section")
        } footer: {
            Text("local-sign-system-note")
#if IPA_WATCH_WIDGET_SIGNING
            if !preferSeparateProfiles { Text("local-sign-standard-profile-note") }
#endif
        }
        .listRowBackground(rowBackdrop)
    }

    private func selectedInput(_ kind: Input, _ urls: [URL]) {
        guard !urls.isEmpty else { return }
#if IPA_WATCH_WIDGET_SIGNING
        if kind == .widgetProfiles {
            do {
                let savedCount = try WidgetProfileStore.add(urls)
                widgetMessage = "Saved profiles: " + String(savedCount)
                if let required = requiredProfileBundleID {
                    let coverage = try WidgetSigningOperation.savedProfileScopeDiagnostic(bundleID: required)
                    widgetMessage = "Saved profiles: " + String(savedCount) + ". App ID scopes: " +
                        coverage.scopes.joined(separator: ", ")
                    missingAdditionalProfile = !coverage.matches
                    if coverage.matches {
                        status = "A current profile scope matches. Tap Sign & Install to verify certificate and permissions."
                    } else {
                        status = LocalizedStringKey("No saved current profile covers " + required +
                            ". Add a matching profile for the same signing certificate (PROFILE-01).")
                    }
                } else {
                    missingAdditionalProfile = false
                    status = "local-sign-profile-added"
                }
            }
            catch { widgetMessage = "These profiles could not be saved. Choose valid Apple provisioning profiles." }
            return
        }
#endif
        guard urls.count == 1, let selected = urls.first else {
            fileMessage = "local-sign-choose-one"
            return
        }
#if IPA_WATCH_ONDEVICE_INSTALL
        if kind == .tlsChain {
            guard kind.accepts(selected) else {
                tlsChainSelection = "Choose the issued .json file."
                return
            }
            do {
                try LoopbackInstallCoordinator.importChain(selected)
                tlsChainSelection = "Local HTTPS certificate validated."
            } catch {
                tlsChainSelection = "This certificate did not match the device key or domain, or iOS did not trust it."
            }
            return
        }
#endif
        stage(selected, for: kind)
    }

    var body: some View {
        signingForm
#if IPA_WATCH_PRIVATE_INSTALL_TRIAL
        .alert("local-sign-install", isPresented: $confirmTrial) {
            Button("local-sign-install") { runPrivateTrial() }
            Button("cancel", role: .cancel) {}
        } message: {
            Text("private-install-source-consent")
        }
#endif
        .scrollContentBackground(usesThemedBackground ? .hidden : .visible)
        .background { pageBackdrop }
        .navigationTitle("local-sign-workspace")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(inProgress)
        .confirmationDialog("local-sign-install", isPresented: $confirmDelivery, titleVisibility: .visible) {
            Button("local-sign-install") { start() }
            Button("cancel", role: .cancel) {}
        } message: {
            if let host = SigningInstallHandoff.configured?.host {
                Text(WatchLanguage.text("local-sign-delivery-consent") + " " + host)
            }
        }
        .background {
            SigningFilesPresenter(selection: $pickingInput, onSelect: selectedInput)
                .frame(width: 0, height: 0)
        }
#if IPA_WATCH_WIDGET_SIGNING
        .confirmationDialog("Remove saved extension profiles?", isPresented: $confirmClearWidgets) {
            Button("Remove extension profiles", role: .destructive) {
                do { try WidgetProfileStore.clear(); widgetMessage = "Saved extension profiles removed." }
                catch { widgetMessage = "The profiles could not be removed." }
            }
        }
#endif
        .onAppear {
            guard !checkedKeychain else { return }
            checkedKeychain = true
            refreshSavedIdentity()
        }
        .alert("local-sign-save-identity", isPresented: $confirmSave) {
            Button("local-sign-confirm-save") { saveIdentity() }
            Button("cancel", role: .cancel) {}
        } message: {
            Text("local-sign-keychain-privacy")
        }
        .alert("local-sign-remove-identity", isPresented: $confirmRemove) {
            Button("local-sign-remove-identity", role: .destructive) {
                do {
                    try keychain.remove()
                    savedName = nil
                    useSaved = false
                    fileMessage = nil
                } catch {
                    fileMessage = "local-sign-keychain-error"
                }
            }
            Button("cancel", role: .cancel) {}
        }
        .onDisappear {
            // Presenting Files must not clear inputs from this navigation page.
            guard pickingInput == nil else { return }
            password = ""
            for file in inputs.values {
                IPAUserFiles.removeTemporaryWorkspace(containing: file, prefix: "IPAWatchInput-")
            }
            inputs = [:]
            chosenNames = [:]
            discardOutput()
        }
    }

    private func stage(_ selected: URL, for kind: Input) {
        guard kind.accepts(selected) else {
            fileMessage = kind.selectionError
            return
        }
        let scoped = selected.startAccessingSecurityScopedResource()
        defer { if scoped { selected.stopAccessingSecurityScopedResource() } }
        let fm = FileManager.default
        let staging = fm.temporaryDirectory.appendingPathComponent("IPAWatchInput-" + UUID().uuidString, isDirectory: true)
        let target = staging.appendingPathComponent("Selection." + kind.fileExtension)
        do {
            let keys: Set<URLResourceKey> = [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]
            let values = try selected.resourceValues(forKeys: keys)
            let maximum = kind == .ipa ? Int(LocalSigningSource.maximumInputBytes) : 4 * 1024 * 1024
            guard values.isRegularFile == true, values.isSymbolicLink != true,
                  let length = values.fileSize, length > 0 else {
                throw LocalSigningFailure.archive
            }
            guard length <= maximum else {
                throw kind == .ipa ? LocalSigningFailure.inputLimit : LocalSigningFailure.archive
            }
            let imported: URL
            if kind == .ipa && IPAUserFiles.application.containsRegularIPA(selected) {
                let meta = try IPAMetadata.read(selected)
                guard meta.platform != .tvOS else { throw LocalSigningFailure.archive }
                imported = selected
            } else {
                if kind == .ipa {
                    try LocalSigningSource.validateInputStorage(size: Int64(length), at: fm.temporaryDirectory)
                }
                try fm.createDirectory(at: staging, withIntermediateDirectories: false,
                                       attributes: [.protectionKey: FileProtectionType.complete,
                                                    .posixPermissions: 0o700])
                try fm.copyItem(at: selected, to: target)
                let copiedLength = try target.resourceValues(forKeys: [.fileSizeKey]).fileSize
                guard copiedLength == length else { throw LocalSigningFailure.archive }
                try fm.setAttributes([.protectionKey: FileProtectionType.complete,
                                      .posixPermissions: 0o600], ofItemAtPath: target.path)
                if kind == .ipa {
                    let meta = try IPAMetadata.read(target)
                    guard meta.platform != .tvOS else { throw LocalSigningFailure.archive }
                    imported = try IPAUserFiles.application.moveValidatedIPA(from: target, into: .input,
                                                                               preferredName: selected.lastPathComponent)
                    try? fm.removeItem(at: staging)
                } else {
                    imported = target
                }
            }
            if let previous = inputs[kind] {
                IPAUserFiles.removeTemporaryWorkspace(containing: previous, prefix: "IPAWatchInput-")
            }
            discardOutput()
            inputs[kind] = imported
            if kind == .ipa { replacementBundleID = ""; bundleMessage = nil }
            chosenNames[kind] = selected.lastPathComponent
            fileMessage = nil
            status = nil
        } catch {
            try? fm.removeItem(at: staging)
            if let issue = error as? LocalSigningFailure, issue == .inputLimit || issue == .inputSpace {
                fileMessage = LocalizedStringKey(issue.rawValue)
            } else {
                fileMessage = "local-sign-open-failed"
            }
        }
    }

    private func importer(_ kind: Input) -> some View {
        Button {
            fileMessage = nil
            pickingInput = kind
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text(kind.key)
                    if let name = chosenNames[kind] {
                        Text(verbatim: name).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
                Spacer()
                if inputs[kind] != nil {
                    Image(systemName: "checkmark.circle.fill").accessibilityHidden(true)
                }
            }
        }
        .accessibilityIdentifier("ipa-watch-local-sign-" + kind.rawValue)
    }

    private func discardOutput() {
        signingMotion = nil
        if let file { IPAUserFiles.removeTemporaryWorkspace(containing: file, prefix: "IPAWatchSigned-") }
        file = nil
    }

    private func refreshSavedIdentity() {
        do {
            savedName = try keychain.load()?.name
            useSaved = savedName != nil
        } catch {
            useSaved = false
            fileMessage = "local-sign-keychain-error"
        }
    }

    private func saveIdentity() {
        guard let cert = inputs[.certificate], let profile = inputs[.profile] else { return }
        do {
            let identity = SavedSigningIdentity(certificate: try Data(contentsOf: cert),
                                                profile: try Data(contentsOf: profile),
                                                password: password,
                                                name: chosenNames[.certificate] ?? "Signing identity")
            try keychain.save(identity)
            savedName = identity.name
            useSaved = true
            fileMessage = nil
            password = ""
            for kind in [Input.certificate, .profile] {
                if let file = inputs.removeValue(forKey: kind) {
                    IPAUserFiles.removeTemporaryWorkspace(containing: file, prefix: "IPAWatchInput-")
                }
                chosenNames.removeValue(forKey: kind)
            }
        } catch {
            fileMessage = "local-sign-keychain-error"
        }
    }

#if IPA_WATCH_PRIVATE_INSTALL_TRIAL
    private func runPrivateTrial() {
        guard !inProgress, hasPermission, hasPackage, hasSigningIdentity,
              let trial = PrivateInstallTrial(invite: trialInvite, host: PrivateInstallTrial.configuredHost) else { return }
        trialInvite = ""
        trialFallback = nil
        discardOutput()
        status = nil
        phase = source == nil ? "local-sign-signing" : "downloading-ipa"
        let selectedSource = source
        let localIPA = inputs[.ipa]
        let manualCertificate = inputs[.certificate]
        let manualProfile = inputs[.profile]
        let saved = useSaved && savedName != nil
        let typedPassword = password
        password = ""
        Task { @MainActor in
            let downloadFolder = FileManager.default.temporaryDirectory
                .appendingPathComponent("IPAWatchApprovedDownload-" + UUID().uuidString, isDirectory: true)
            let folder = FileManager.default.temporaryDirectory
                .appendingPathComponent("IPAWatchPrivateTrial-" + UUID().uuidString, isDirectory: true)
            defer {
                try? FileManager.default.removeItem(at: folder)
                try? FileManager.default.removeItem(at: downloadFolder)
                phase = nil
            }
            do {
                let ipa: URL
                let approval: PrivateInstallTrial.ApprovedSource
                do {
                    approval = try await trial.approvedSource()
                    if let selectedSource {
                        guard approval.matches(bundle: selectedSource.bundleID, assetURL: selectedSource.asset.url) else {
                            status = "private-install-source-mismatch"
                            return
                        }
                        try FileManager.default.createDirectory(at: downloadFolder, withIntermediateDirectories: false,
                                                               attributes: [.protectionKey: FileProtectionType.complete])
                        ipa = try await selectedSource.download(into: downloadFolder)
                    } else if let localIPA {
                        ipa = localIPA
                    } else { return }
                    try approval.verify(ipa)
                } catch {
                    status = "private-install-source-mismatch"
                    return
                }
                phase = "local-sign-signing"
                let p12: URL
                let profile: URL
                let secret: String
                if saved {
                    do {
                        guard let identity = try keychain.load() else { throw SigningIdentityKeychain.Failure.unavailable }
                        (p12, profile) = try identity.stage(in: folder)
                        secret = identity.password
                    } catch {
                        status = "local-sign-keychain-error"
                        return
                    }
                } else {
                    guard let manualCertificate, let manualProfile else { throw LocalSigningFailure.identity }
                    p12 = manualCertificate
                    profile = manualProfile
                    secret = typedPassword
                }
                let output = try await LocalSigningOperation(ipa: ipa, certificate: p12, profile: profile,
                    password: secret, expectedBundleID: approval.bundleID).run()
                defer { try? FileManager.default.removeItem(at: output.deletingLastPathComponent()) }
                phase = "local-sign-preparing-install"
                do {
                    let handoff = try await trial.prepare(output, maximumBytes: 33_554_432)
                    trialFallback = handoff.web
                    openURL(handoff.native) { accepted in
                        status = accepted ? "local-sign-confirm-ios" : "private-install-browser-needed"
                    }
                } catch {
                    status = "private-install-network-error"
                }
            } catch let error as LocalSigningFailure {
                status = LocalizedStringKey(error.rawValue)
            } catch {
                status = "local-sign-failed"
            }
        }
    }
#endif

    private func start(exportOnly: Bool = false) {
        guard hasSigningIdentity, hasPermission, !inProgress,
              source != nil || inputs[.ipa] != nil else { return }
        discardOutput()
        let localIPA = inputs[.ipa]
        let chosen = source
        let transport = installTransport
        offerPairedInstall = false
        missingAdditionalProfile = false
#if IPA_WATCH_WIDGET_SIGNING
        requiredProfileBundleID = nil
        widgetMessage = nil
#endif
        let trimmedBundleID = replacementBundleID.trimmingCharacters(in: .whitespacesAndNewlines)
        let overrideID: String? = trimmedBundleID.isEmpty ? nil : trimmedBundleID
#if IPA_WATCH_WIDGET_SIGNING
        let separateProfiles = preferSeparateProfiles
#else
        let separateProfiles = false
#endif
#if IPA_WATCH_WIDGET_SIGNING
        if let overrideID, !WidgetSigningPlan.validBundleIdentifier(overrideID) {
            status = "local-sign-invalid-bundle-id"
            return
        }
#endif
        let manualCertificate = inputs[.certificate]
        let manualProfile = inputs[.profile]
        let saved = useSaved && savedName != nil
        let typedPassword = password
        password = ""
        status = nil
        phase = chosen == nil ? "local-sign-signing" : "downloading-ipa"
        let motionID = UUID()
        signingMotion = IPAWatchSigningMotion(id: motionID, localInput: chosen == nil, exportOnly: exportOnly,
            stage: chosen == nil ? .signing : .input, outcome: .running)
        Task { @MainActor in
            defer {
                if signingMotion?.id == motionID && signingMotion?.outcome == .running {
                    signingMotion?.outcome = .stopped
                }
                phase = nil
            }
            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("IPAWatchSource-" + UUID().uuidString, isDirectory: true)
            defer {
                if chosen != nil { try? FileManager.default.removeItem(at: directory) }
            }
            let identityDirectory = FileManager.default.temporaryDirectory
                .appendingPathComponent("IPAWatchSavedInput-" + UUID().uuidString, isDirectory: true)
            defer { if saved { try? FileManager.default.removeItem(at: identityDirectory) } }
            do {
                let ipa: URL
                if let chosen {
                    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                           attributes: [.protectionKey: FileProtectionType.complete])
                    do {
                        let downloaded = try await chosen.download(into: directory)
                        let metadata = try IPAMetadata.read(downloaded)
                        guard metadata.platform != .tvOS,
                              metadata.bundleId.caseInsensitiveCompare(chosen.bundleID) == .orderedSame
                        else { throw LocalSigningFailure.archive }
                        let name = URL(fileURLWithPath: chosen.asset.name.replacingOccurrences(of: "\\", with: "/")).lastPathComponent
                        ipa = try IPAUserFiles.application.moveValidatedIPA(from: downloaded, into: .unsigned,
                                                                             preferredName: name)
                    } catch {
                        if let issue = error as? LocalSigningFailure, issue == .inputLimit || issue == .inputSpace {
                            status = LocalizedStringKey(issue.rawValue)
                        } else {
                            status = "local-sign-source-failed"
                        }
                        return
                    }
                } else if let localIPA {
                    ipa = localIPA
                } else {
                    return
                }
                phase = "local-sign-signing"
                if signingMotion?.id == motionID { signingMotion?.stage = .signing }
                let certificate: URL
                let profile: URL
                let secret: String
                if saved {
                    do {
                        guard let identity = try keychain.load() else { throw SigningIdentityKeychain.Failure.unavailable }
                        let staged = try identity.stage(in: identityDirectory)
                        certificate = staged.0
                        profile = staged.1
                        secret = identity.password
                    } catch {
                        status = "local-sign-keychain-error"
                        return
                    }
                } else {
                    guard let manualCertificate, let manualProfile else { throw LocalSigningFailure.identity }
                    certificate = manualCertificate
                    profile = manualProfile
                    secret = typedPassword
                }
                let operation = LocalSigningOperation(ipa: ipa, certificate: certificate, profile: profile,
                                                     password: secret, expectedBundleID: chosen?.bundleID,
                                                     replacementBundleID: overrideID,
                                                     preferSeparateProfiles: separateProfiles)
                let temporarySigned = try await operation.run()
                defer { IPAUserFiles.removeTemporaryWorkspace(containing: temporarySigned, prefix: "IPAWatchSigned-") }
                let signed: URL
                do {
                    signed = try IPAUserFiles.application.moveValidatedIPA(from: temporarySigned,
                        into: exportOnly ? .output : .signed, preferredName: temporarySigned.lastPathComponent)
                } catch { throw LocalSigningFailure.export }
                file = signed
                if exportOnly {
                    if signingMotion?.id == motionID { signingMotion?.outcome = .exported }
                    status = "local-sign-ready"
                } else {
                    // The retained verified signed IPA is real; installation is not yet complete.
                    if signingMotion?.id == motionID { signingMotion?.stage = .install }
#if IPA_WATCH_ONDEVICE_INSTALL
                    phase = "local-sign-preparing-install"
#if IPA_WATCH_DIRECT_SCAN
                    if transport == .paired {
                        phase = "local-paired-installing"
                        defer { IPAUserFiles.removeTemporaryWorkspace(containing: signed, prefix: "IPAWatchSigned-") }
                        do {
                            try await DirectInventory.installSignedPackage(signed, expectedBundleID: overrideID ?? chosen?.bundleID)
                            if signingMotion?.id == motionID { signingMotion?.outcome = .verified }
                            status = "local-paired-verified"
                        } catch let err as PairedInstallFailure {
                            status = LocalizedStringKey(err.rawValue)
                        } catch {
                            status = "local-paired-unavailable"
                        }
                        return
                    }
#endif
                    do {
                        let launch = try await LoopbackInstallCoordinator.shared.start(signedIPA: signed, expectedBundleID: overrideID ?? chosen?.bundleID)
                        if signingMotion?.id == motionID { signingMotion?.outcome = .handingOff }
                        openURL(launch) { accepted in
                            if signingMotion?.id == motionID {
                                signingMotion?.outcome = accepted ? .confirmIOS : .stopped
                            }
                            status = accepted ? "local-sign-confirm-ios" : "local-sign-install-request-failed"
                        }
                    } catch {
                        IPAUserFiles.removeTemporaryWorkspace(containing: signed, prefix: "IPAWatchSigned-")
                        let diagnostic = LocalInstallDiagnostics.key(for: error)
                        status = LocalizedStringKey(diagnostic)
                        offerPairedInstall = diagnostic == "local-install-diag-dns" || diagnostic == "local-install-diag-dns-unavailable"
                    }
#else
                    if let delivery = SigningInstallHandoff.configured {
                    defer { IPAUserFiles.removeTemporaryWorkspace(containing: signed, prefix: "IPAWatchSigned-") }
                    phase = "local-sign-preparing-install"
                    do {
                        let link = try await delivery.prepare(signedIPA: signed)
                        if signingMotion?.id == motionID { signingMotion?.outcome = .handingOff }
                        openURL(link) { accepted in
                            if signingMotion?.id == motionID {
                                signingMotion?.outcome = accepted ? .confirmIOS : .stopped
                            }
                            status = accepted ? "local-sign-confirm-ios" : "local-sign-install-request-failed"
                        }
                    } catch {
                        status = "local-sign-install-request-failed"
                    }
                    } else {
                    IPAUserFiles.removeTemporaryWorkspace(containing: signed, prefix: "IPAWatchSigned-")
                    status = "local-sign-install-unavailable"
                }
#endif
                }

            } catch {
#if IPA_WATCH_WIDGET_SIGNING
                if let diagnostic = error as? OrdinarySigningDiagnostic {
                    status = LocalizedStringKey(diagnostic.message)
                    return
                }
                if let problem = error as? WidgetSigningError {
                    switch problem {
                    case .primaryProfileMismatch(let id, let reason, let scope, let savedCount):
                        requiredProfileBundleID = id
                        missingAdditionalProfile = true
                        switch reason {
                        case .expired:
                            status = "The main app provisioning profile has expired. Choose a current profile for this app."
                        case .certificate:
                            status = "The main app provisioning profile does not include the selected signing certificate. Choose a matching profile."
                        case .team:
                            status = "The main app provisioning profile has inconsistent signing team details."
                        case .bundleIdentifier:
                            status = LocalizedStringKey("The main app provisioning profile does not cover " + id + ". Profile scope: " + scope + ". Additional saved profiles checked: " + String(savedCount) + ". No authorized match (PROFILE-01).")
                        }
                    case .missingWidgetProfile(let id):
                        requiredProfileBundleID = id
                        missingAdditionalProfile = true
                        status = LocalizedStringKey("Missing compatible provisioning profile for extension " + id + ".")

                    case .ambiguousProfile:
                        status = "More than one saved profile matches. Check the saved profiles or choose the main profile explicitly."
                    case .invalidProfile:
                        status = "Could not verify the Apple provisioning profile."
                    case .invalidIdentity:
                        status = "Could not open or validate the saved signing certificate."
                    case .permissions(let id):
                        requiredProfileBundleID = id
                        missingAdditionalProfile = true
                        status = LocalizedStringKey("Required app or extension permissions are missing from matching provisioning profiles for " + id + ". Add a profile that authorizes this target.")
                    case .layout:
                        status = "This IPA has an unsupported or malformed extension layout. No changes were installed."
                    case .signing, .verification:
                        status = "Extension signing could not be verified. Nothing was installed."
                    }
                    return
                }
#endif
                if let error = error as? LocalSigningFailure {
                    status = LocalizedStringKey(error.rawValue)
                } else {
                    status = "local-sign-failed"
                }
            }
        }
    }
}

// Actual operation milestones only; openURL acceptance is not verified installation.
struct IPAWatchSigningMotion {
    enum Stage: Int, CaseIterable, Equatable { case input, signing, install }
    enum Outcome: Equatable { case running, handingOff, confirmIOS, verified, exported, stopped }
    enum NodeState: Equatable {
        case waiting, active, complete, needsConfirmation, stopped, skipped
        var key: LocalizedStringKey {
            switch self {
            case .waiting: return "sign-motion-waiting"
            case .active: return "sign-motion-active"
            case .complete: return "sign-motion-complete"
            case .needsConfirmation: return "sign-motion-confirm"
            case .stopped: return "sign-motion-stopped"
            case .skipped: return "sign-motion-skipped"
            }
        }
        var color: Color {
            switch self {
            case .waiting, .skipped: return .secondary
            case .active: return .accentColor
            case .complete: return .green
            case .needsConfirmation: return .orange
            case .stopped: return .red
            }
        }
    }
    let id: UUID
    let localInput: Bool
    let exportOnly: Bool
    var stage: Stage
    var outcome: Outcome
    func node(_ candidate: Stage) -> NodeState {
        if candidate == .install && exportOnly { return .skipped }
        if outcome == .verified { return .complete }
        if outcome == .exported && candidate != .install { return .complete }
        if candidate.rawValue < stage.rawValue { return .complete }
        if candidate.rawValue > stage.rawValue { return .waiting }
        switch outcome {
        case .running, .handingOff: return .active
        case .confirmIOS: return .needsConfirmation
        case .stopped: return .stopped
        case .exported, .verified: return .complete
        }
    }
}
private struct IPAWatchSigningMotionRail: View {
    typealias Motion = IPAWatchSigningMotion
    let motion: Motion?
    let localInput: Bool
    let hasPackage: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.layoutDirection) private var direction
    private func state(_ stage: Motion.Stage) -> Motion.NodeState {
        if let motion { return motion.node(stage) }
        if stage == .input && localInput && hasPackage { return .complete }
        return .waiting
    }
    private func label(_ stage: Motion.Stage) -> LocalizedStringKey {
        switch stage {
        case .input: return localInput ? "sign-motion-input" : "sign-motion-download"
        case .signing: return "sign-motion-sign"
        case .install: return "sign-motion-install"
        }
    }
    private func symbol(_ stage: Motion.Stage) -> String {
        switch stage {
        case .input: return localInput ? "doc.zipper" : "arrow.down.to.line"
        case .signing: return "signature"
        case .install: return "iphone"
        }
    }
    private func node(_ stage: Motion.Stage) -> some View {
        let value = state(stage)
        let imageName = value == .complete ? "checkmark" : value == .stopped ? "exclamationmark" :
            value == .needsConfirmation ? "clock" : symbol(stage)
        return VStack(spacing: 4) {
            Image(systemName: imageName)
                .font(.system(size: 18, weight: .semibold))
                .foregroundStyle(value.color)
                .frame(width: 44, height: 44)
                .background(Color(uiColor: .secondarySystemBackground), in: Circle())
                .overlay { Circle().strokeBorder(value.color.opacity(value == .waiting ? 0.25 : 0.65), lineWidth: 1.5) }
                .accessibilityHidden(true)
            Text(label(stage)).font(.caption.weight(.semibold))
                .lineLimit(2).minimumScaleFactor(0.8).multilineTextAlignment(.center)
            Text(value.key).font(.caption2).foregroundStyle(value.color)
                .lineLimit(2).minimumScaleFactor(0.8).multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }
    private var showToken: Bool {
        guard let motion else { return false }
        return motion.outcome == .running || motion.outcome == .handingOff || motion.outcome == .confirmIOS
    }
    var body: some View {
        VStack(spacing: 3) {
            GeometryReader { geo in
                let width = geo.size.width
                let offset = CGFloat(motion?.stage.rawValue ?? 0)
                let center = width * (offset + 0.5) / 3
                Image(systemName: "doc.zipper")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
                    .frame(width: 28, height: 28)
                    .background(Color.accentColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 8))
                    .position(x: direction == .rightToLeft ? width - center : center, y: 14)
                    .opacity(showToken ? 1 : 0)
            }
            .frame(height: 28)
            .accessibilityHidden(true)
            HStack(alignment: .top, spacing: 0) {
                ForEach(Motion.Stage.allCases, id: \.rawValue) { stage in node(stage) }
            }
            .background(alignment: .top) {
                GeometryReader { geo in
                    let span = geo.size.width * 2 / 3
                    let fraction = CGFloat(motion?.stage.rawValue ?? 0) / 2
                    Capsule().fill(Color.secondary.opacity(0.2))
                        .overlay(alignment: .leading) { Capsule().fill(Color.accentColor.opacity(0.8)).frame(width: span * fraction) }
                        .frame(width: span, height: 3)
                        .position(x: geo.size.width / 2, y: 22)
                }
                .accessibilityHidden(true)
            }
        }
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.32), value: motion?.stage)
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.22), value: motion?.outcome)
    }
}
// Present the system picker as its own UIKit controller instead of embedding
// it as the content of a SwiftUI sheet. "Open" explicitly confirms a selection.
private struct SigningFilesPresenter: UIViewControllerRepresentable {
    @Binding var selection: LocalSigningPage.Input?
    let onSelect: (LocalSigningPage.Input, [URL]) -> Void

    func makeCoordinator() -> Coordinator { Coordinator() }
    func makeUIViewController(context: Context) -> UIViewController { UIViewController() }

    func updateUIViewController(_ controller: UIViewController, context: Context) {
        guard let kind = selection, !context.coordinator.presenting else { return }
        let coordinator = context.coordinator
        coordinator.presenting = true
        // Do not present while SwiftUI is applying this update.
        Task { @MainActor in
            guard controller.viewIfLoaded?.window != nil else {
                coordinator.presenting = false
                selection = nil
                return
            }
            var presenter = controller
            while let parent = presenter.parent { presenter = parent }
            while let presented = presenter.presentedViewController, !presented.isBeingDismissed {
                presenter = presented
            }
            coordinator.completion = { urls in
                onSelect(kind, urls)
                selection = nil
                coordinator.completion = nil
                coordinator.presenting = false
            }
            let picker = UIDocumentPickerViewController(forOpeningContentTypes: kind.pickerTypes, asCopy: true)
            picker.delegate = coordinator
            picker.allowsMultipleSelection = true
            picker.isModalInPresentation = true
            presenter.present(picker, animated: true)
        }
    }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        var presenting = false
        var completion: (([URL]) -> Void)?

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            completion?(urls)
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            completion?([])
        }
    }
}
#endif
