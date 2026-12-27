import Foundation
import ImageIO
import UniformTypeIdentifiers
import ZIPFoundation

enum ImportError: Error { case invalidSource, invalidIPA, invalidDownload, sourceTooLarge, sourceFormat, sourceUnavailable }

func publicURL(_ input: String, base: URL? = nil) -> URL? {
    guard !input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
          let url = URL(string: input, relativeTo: base)?.absoluteURL,
          url.scheme?.lowercased() == "https", url.host?.isEmpty == false,
          url.user == nil, url.password == nil else { return nil }
    return url
}

/// One catalog URL per line, deduplicated after normalization. Each URL is
/// validated independently so one bad line cannot block the rest.
func bulkSourceURLs(_ input: String) -> [URL] {
    var seen: Set<String> = []
    return input.components(separatedBy: .newlines).compactMap { line in
        guard let url = publicURL(line.trimmingCharacters(in: .whitespacesAndNewlines)),
              seen.insert(url.absoluteString).inserted else { return nil }
        return url
    }
}

// Keep isAppIPA as the iPhone/iPad filter used by signing/download paths.
enum AppPlatform: String, Codable, Hashable, CaseIterable {
    case iOS, tvOS

    var label: String { self == .tvOS ? "Apple TV (tvOS)" : "iPhone / iPad (iOS)" }

    private static let tvHint = try! NSRegularExpression(pattern: #"(?:^|[^a-z0-9])(?:tvos|appletvos|appletv|apple[-_. ]tv|nuviotvos|twitchunblock[-_. ]?tv)(?=$|[^a-z0-9])"#)
    private static let phoneHint = try! NSRegularExpression(pattern: #"(?:^|[^a-z0-9])(?:ios|iphoneos|iphone|ipad|ipados)(?=$|[^a-z0-9])"#)

    static func hint(_ text: String?) -> AppPlatform? {
        guard let text else { return nil }
        // Identical explicit token rules, compiled once rather than per catalog variant.
        let value = text.lowercased()
        let range = NSRange(value.startIndex..., in: value)
        if tvHint.firstMatch(in: value, range: range) != nil { return .tvOS }
        if phoneHint.firstMatch(in: value, range: range) != nil { return .iOS }
        return nil
    }

    // Verified platform-specific application identifiers, not guesses based
    // on a generic "TV" suffix. This only classifies; packages still need
    // independent Info.plist platform and bundle verification.
    static func knownTVBundle(_ bundle: String?) -> AppPlatform? {
        guard let bundle else { return nil }
        switch bundle.lowercased() {
        case "com.mxfia19.twitchunblocktv", "io.github.biolend83.tubehaus.tv": return .tvOS
        default: return nil
        }
    }

    static func plist(_ info: [String: Any]) -> AppPlatform? {
        let values = (info["CFBundleSupportedPlatforms"] as? [String] ?? []) +
            [info["DTPlatformName"] as? String ?? ""]
        let platforms = Set(values.compactMap { hint($0) })
        return platforms.count == 1 ? platforms.first : nil
    }

    static func matches(_ package: VerifiedPackage, expected: AppPlatform) -> Bool {
        // Older cached iOS packages did not have a recorded platform. A TV
        // package must positively identify tvOS from its own Info.plist.
        expected == .tvOS ? package.platform == .tvOS : package.platform != .tvOS
    }
}

func isProductionIPA(_ name: String) -> Bool {
    guard name.lowercased().hasSuffix(".ipa") else { return false }
    let stem = String(name.dropLast(4))
    return stem.range(of: #"(?:ui[-_. ]?tests?|unit[-_. ]?tests?|test[-_. ]?runner|xctest)"#,
                      options: [.regularExpression, .caseInsensitive]) == nil &&
        stem.range(of: #"(?:^|[-_. ])(?:runner|tests?)(?=$|[-_. ])"#,
                   options: [.regularExpression, .caseInsensitive]) == nil &&
        stem.range(of: #"Tests(?:Runner)?$"#, options: .regularExpression) == nil
}

func isAppIPA(_ name: String) -> Bool {
    isProductionIPA(name) && AppPlatform.hint(name) != .tvOS
}

func isPlatformIPA(_ name: String, url: URL, platform: AppPlatform,
                   defaultPlatform: AppPlatform = .iOS) -> Bool {
    guard isProductionIPA(name) else { return false }
    let explicit = AppPlatform.hint(name) ?? AppPlatform.hint(url.path)
    return (explicit ?? defaultPlatform) == platform
}

func declaredCatalogPlatform(_ item: [String: Any]) -> AppPlatform? {
    for key in ["platform", "platforms", "supportedPlatforms", "operatingSystem"] {
        if let text = item[key] as? String, let hint = AppPlatform.hint(text) { return hint }
        if let values = item[key] as? [String] {
            let hints = Set(values.compactMap { AppPlatform.hint($0) })
            if hints.count == 1 { return hints.first }
        }
    }
    return nil
}

func bulkRepositories(_ input: String) -> [String] {
    var seen: Set<String> = []
    return input.split(whereSeparator: { $0.isWhitespace || $0 == "," || $0 == ";" })
        .compactMap { repository(String($0)) }
        .filter { seen.insert($0).inserted }
}

func sourceVariant(_ bundleID: String, _ label: String, platform: AppPlatform = .iOS) -> String {
    bundleID.lowercased() + "|" + label.split(whereSeparator: \.isWhitespace).joined(separator: " ").lowercased() +
        (platform == .tvOS ? "|tvos" : "")
}

enum SourceCatalogLimits {
    static let bytes = 16 * 1024 * 1024
    static let rawEntries = 15_000
    static let uniqueApps = 1_500
}

func sourceApps(_ data: Data, url: URL? = nil, filename: String? = nil) throws -> [TrackedApp] {
    guard data.count <= SourceCatalogLimits.bytes else { throw ImportError.sourceTooLarge }
    guard let object = try? JSONSerialization.jsonObject(with: data),
          let json = object as? [String: Any],
          let apps = json["apps"] as? [Any] else { throw ImportError.sourceFormat }
    guard apps.count <= SourceCatalogLimits.rawEntries else { throw ImportError.sourceTooLarge }
    var seen: Set<String> = []
    let catalogID = url?.absoluteString ?? filename.map { "file:" + $0.lowercased() } ?? "legacy-local-catalog"
    let catalogName = (json["name"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? url?.host ?? filename
    return try apps.flatMap { value -> [TrackedApp] in
        guard let app = value as? [String: Any],
              let bundleId = app["bundleIdentifier"] as? String, !bundleId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let name = app["name"] as? String, !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else { return [] }
        let defaultPlatform = AppPlatform.knownTVBundle(bundleId) ?? declaredCatalogPlatform(app) ?? AppPlatform.hint(name) ??
            declaredCatalogPlatform(json) ?? AppPlatform.hint(catalogName) ?? AppPlatform.hint(url?.path) ?? .iOS
        let versions = (app["versions"] as? [[String: Any]] ?? []) + [app]
        let releases: [(AppPlatform, Release)] = versions.prefix(500).compactMap { version in
            guard let tag = version["version"] as? String, !tag.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  let link = version["downloadURL"] as? String, let download = publicURL(link, base: url),
                  version["hidden"] as? Bool != true else { return nil }
            let filename = download.lastPathComponent
            if filename.lowercased().hasSuffix(".ipa"), !isProductionIPA(filename) { return nil }
            let platform = declaredCatalogPlatform(version) ?? AppPlatform.hint(filename) ??
                AppPlatform.hint(download.path) ?? defaultPlatform
            let manifest = ["json", "plist", "xml"].contains(download.pathExtension.lowercased())
            let asset = filename.lowercased().hasSuffix(".ipa") ? filename : name + ".ipa"
            let website = ((app["website"] ?? json["website"]) as? String).flatMap { publicURL($0, base: url) }
            let officialRyuk = url?.host == "source.ryuksign.com" &&
                name.range(of: #"^RyukGram(?:$|\s*\()"#, options: [.regularExpression, .caseInsensitive]) != nil
            let notes = version["localizedDescription"] as? String ?? version["versionDescription"] as? String
            let subtitle = tag == (app["version"] as? String) ? app["subtitle"] as? String : nil
            let tweak = version["tweakVersion"] as? String ?? (officialRyuk ? ryukGramTweak(notes) ?? ryukGramTweak(subtitle) : nil)
            return (platform, Release(tag: tag, url: website ?? url ?? download,
                           assets: manifest ? [] : [Release.Asset(name: asset, url: download)],
                           checked: Date(), source: "source", build: buildNumber(version["buildVersion"]),
                           baseVersion: version["baseVersion"] as? String, tweakVersion: tweak,
                           tweakBuild: buildNumber(version["tweakBuildVersion"]), manifestURL: manifest ? download : nil))
        }
        let iconURL = (app["iconURL"] as? String).flatMap { publicURL($0, base: url) }
        let platforms = releases.isEmpty ? [defaultPlatform] :
            AppPlatform.allCases.filter { platform in releases.contains { $0.0 == platform } }
        return try platforms.compactMap { platform -> TrackedApp? in
            let variant = sourceVariant(bundleId, name, platform: platform)
            guard seen.insert(variant).inserted else { return nil }
            guard seen.count <= SourceCatalogLimits.uniqueApps else { throw ImportError.sourceTooLarge }
            return TrackedApp(repo: "", installed: "", latest: releases.first { $0.0 == platform }?.1, channel: .stable,
                              key: "source:" + catalogID + "|" + variant, provider: .source,
                              name: name, bundleId: bundleId, developerName: app["developerName"] as? String,
                              developerURL: (app["website"] as? String).flatMap { publicURL($0, base: url) },
                              iconURL: iconURL, sourceURL: url,
                              catalogID: catalogID, catalogLabel: catalogName,
                              showcase: AppShowcase.fromCatalog(app, base: url), platform: platform)
        }
    }
}

@MainActor
final class SourceClient {
    private var cached: [URL: (until: Date, apps: [TrackedApp])] = [:]
    private var pending: [URL: Task<[TrackedApp], Error>] = [:]

    func read(_ url: URL, refresh: Bool = false) async throws -> [TrackedApp] {
        if !refresh, let entry = cached[url], entry.until > .now { return entry.apps }
        if let request = pending[url] { return try await request.value }
        let request = Task {
            do {
                let (file, response) = try await URLSession.shared.download(
                    for: URLRequest(url: url, timeoutInterval: 15))
                guard let http = response as? HTTPURLResponse, http.statusCode == 200,
                      let resultURL = http.url, publicURL(resultURL.absoluteString) != nil else {
                    throw ImportError.sourceUnavailable
                }
                // Large feeds (e.g. AppTesters) must not decode JSON and
                // thousands of variants on the UI actor during Check All.
                let decode = Task.detached(priority: .utility) {
                    try Task.checkCancellation()
                    guard let size = try file.resourceValues(forKeys: [.fileSizeKey]).fileSize,
                          size <= SourceCatalogLimits.bytes else { throw ImportError.sourceTooLarge }
                    let entries = try sourceApps(Data(contentsOf: file), url: url)
                    try Task.checkCancellation()
                    return entries
                }
                return try await withTaskCancellationHandler {
                    try await decode.value
                } onCancel: {
                    decode.cancel()
                }
            } catch let error as ImportError {
                throw error
            } catch {
                throw ImportError.sourceUnavailable
            }
        }
        pending[url] = request
        defer { pending[url] = nil }
        let result = try await request.value
        cached[url] = (Date().addingTimeInterval(900), result)
        return result
    }
}

/// One Check All round shares each exact metadata result, including errors.
@MainActor
final class CheckSnapshot<Key: Hashable, Value> {
    private let load: @MainActor (Key) async throws -> Value
    private var requests: [Key: Task<Value, Error>] = [:]

    init(load: @escaping @MainActor (Key) async throws -> Value) {
        self.load = load
    }

    func read(_ key: Key) async throws -> Value {
        if let request = requests[key] { return try await request.value }
        let request = Task { try await load(key) }
        requests[key] = request
        return try await request.value
    }

    func cancel() {
        for request in requests.values { request.cancel() }
    }
}

typealias CheckCatalogBatch = CheckSnapshot<URL, [TrackedApp]>
typealias CheckPackageBatch = CheckSnapshot<Release.Asset, VerifiedPackage>

struct IPAMetadata {
    let name: String
    let bundleId: String
    let version: String?
    let build: String?
    let icon: Data?
    var developerName: String? = nil
    var developerURL: URL? = nil
    var commit: String? = nil
    var combinedLiveContainer = false
    var platform: AppPlatform? = nil

    static func read(_ url: URL) throws -> IPAMetadata {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let archive = try Archive(url: url, accessMode: .read)
        let entries = Array(archive.prefix(30_000))
        guard let info = entries.first(where: {
            $0.type == .file && $0.path.range(of: #"^Payload/[^/]+\.app/Info\.plist$"#,
                                             options: [.regularExpression, .caseInsensitive]) != nil
        }),
        let plist = try PropertyListSerialization.propertyList(from: extract(archive, info, limit: 2 * 1024 * 1024),
                                                               options: [], format: nil) as? [String: Any],
        let bundle = plist["CFBundleIdentifier"] as? String, !bundle.isEmpty else {
            throw ImportError.invalidIPA
        }
        let version = (plist["CFBundleShortVersionString"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let build = buildNumber(plist["CFBundleVersion"])
        guard version?.isEmpty == false || build != nil else { throw ImportError.invalidIPA }
        let folder = String(info.path.dropLast("Info.plist".count))
        let name = plist["CFBundleDisplayName"] as? String ?? plist["CFBundleName"] as? String ??
            String(folder.split(separator: "/").last?.dropLast(4) ?? "")
        let candidates: [[String: Any]] = ["CFBundleIcons", "CFBundleIcons~ipad"].compactMap {
            (plist[$0] as? [String: Any])?["CFBundlePrimaryIcon"] as? [String: Any]
        }
        var iconNames = plist["CFBundleIconFiles"] as? [String] ?? []
        for key in ["CFBundleIconName", "CFBundleIconFile"] {
            if let filename = plist[key] as? String { iconNames.append(filename) }
        }
        for candidate in candidates {
            iconNames += candidate["CFBundleIconFiles"] as? [String] ?? []
            if let iconName = candidate["CFBundleIconName"] as? String { iconNames.append(iconName) }
        }
        let stems = iconNames.map(iconStem)
        let icons = entries.filter { entry in
            guard entry.type == .file, entry.path.hasPrefix(folder) else { return false }
            let basename = String(entry.path.dropFirst(folder.count))
            guard !basename.contains("/"), basename.lowercased().hasSuffix(".png") else { return false }
            let stem = iconStem(basename)
            return stem.hasPrefix("appicon") || stems.contains { stem == $0 || stem.hasPrefix($0 + "-") }
        }.sorted { $0.uncompressedSize > $1.uncompressedSize }
        let icon = icons.prefix(8).lazy.compactMap { entry -> Data? in
            guard let data = try? extract(archive, entry, limit: 4 * 1024 * 1024) else { return nil }
            return thumbnail(data)
        }.first
        let developer = (plist["CFBundleDeveloperName"] as? String ?? plist["DeveloperName"] as? String)
            .map { String($0.prefix(170)) }
        let website = (plist["DeveloperWebsite"] as? String ?? plist["Homepage"] as? String)
            .flatMap { publicURL(String($0.prefix(500))) }
        let frameworkPath = folder + "Frameworks/SideStoreApp.framework/Info.plist"
        var combined = false
        if bundle == "com.kdt.livecontainer", let framework = archive[frameworkPath],
           let data = try? extract(archive, framework, limit: 2 * 1024 * 1024),
           let nested = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any] {
            combined = nested["CFBundleIdentifier"] as? String == "com.SideStore.SideStore"
        }
        return IPAMetadata(name: name, bundleId: bundle, version: version?.isEmpty == false ? version : nil,
                           build: build, icon: icon, developerName: developer, developerURL: website,
                           commit: packageCommit(plist), combinedLiveContainer: combined, platform: AppPlatform.plist(plist))
    }

    private static func iconStem(_ name: String) -> String {
        name.lowercased()
            .replacingOccurrences(of: #"\.png$"#, with: "", options: .regularExpression)
            .replacingOccurrences(of: #"@[123]x(?:~(?:iphone|ipad))?$"#, with: "", options: .regularExpression)
    }

    static func extract(_ archive: Archive, _ entry: Entry, limit: Int) throws -> Data {
        guard entry.uncompressedSize <= UInt64(limit) else { throw ImportError.invalidIPA }
        var data = Data()
        let crc = try archive.extract(entry) { chunk in
            guard chunk.count <= limit - data.count else { throw ImportError.invalidIPA }
            data.append(chunk)
        }
        guard crc == entry.checksum, data.count == Int(entry.uncompressedSize) else { throw ImportError.invalidIPA }
        return data
    }

    private static func thumbnail(_ data: Data) -> Data? {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let image = CGImageSourceCreateThumbnailAtIndex(source, 0, [
                kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceThumbnailMaxPixelSize: 96
              ] as CFDictionary) else { return nil }
        let output = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(output as CFMutableData, UTType.png.identifier as CFString, 1, nil) else {
            return nil
        }
        CGImageDestinationAddImage(destination, image, nil)
        return CGImageDestinationFinalize(destination) ? output as Data : nil
    }
}

func buildNumber(_ value: Any?) -> String? {
    let string = (value as? String ?? (value as? NSNumber)?.stringValue ?? "")
        .trimmingCharacters(in: .whitespacesAndNewlines)
    guard string.count <= 64,
          string.range(of: #"^[0-9]+(?:\.[0-9]+)*$"#, options: .regularExpression) != nil else { return nil }
    return string
}

struct InstalledAppRecord: Decodable {
    let bundleIdentifier: String
    let originalBundleIdentifier: String?
    let name: String?
    let installedVersion: String?
    let installedBuildVersion: String?
    let installedTweakVersion: String?
    let installedTweakBuildVersion: String?

    var bundleId: String { (originalBundleIdentifier ?? bundleIdentifier).trimmingCharacters(in: .whitespacesAndNewlines) }

    static func read(_ data: Data) throws -> [Self] {
        struct Inventory: Decodable { let installedApps: [InstalledAppRecord] }
        let entries = try JSONDecoder().decode(Inventory.self, from: data).installedApps
        guard !entries.isEmpty, entries.count <= 500,
              entries.allSatisfy({ $0.bundleId.range(of: #"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"#,
                                                     options: .regularExpression) != nil }),
              Set(entries.map { $0.bundleId.lowercased() }).count == entries.count else { throw ImportError.invalidSource }
        return entries
    }
}

enum InventoryScanSelection {
    static func normalizedID(_ value: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    static func trackedBundleIDs(_ apps: [TrackedApp]) -> Set<String> {
        Set(apps.filter { $0.inMyApps && !$0.isTVOS }.compactMap { app in
            // Explicit installed identity takes priority. Only fall back to
            // locally imported or previously verified package metadata.
            // Never classify by app name or accept unrelated catalog entries.
            let candidates = [app.bundleId, app.importedBundleId,
                              app.release?.verifiedPackage?.bundleID,
                              app.latest?.verifiedPackage?.bundleID,
                              app.feed?.verifiedPackage?.bundleID]
            return candidates.compactMap { $0.map(normalizedID) }.first {
                !$0.isEmpty
            }
        })
    }

    static func isTracked(_ entry: InstalledAppRecord, in ids: Set<String>) -> Bool {
        ids.contains(normalizedID(entry.bundleId))
    }

    static func visibleEntries(_ records: [InstalledAppRecord], tracked: Set<String>, query: String,
                               untrackedOnly: Bool) -> [InstalledAppRecord] {
        let search = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let matching = records.filter { entry in
            search.isEmpty || (entry.name ?? entry.bundleId).localizedStandardContains(search)
        }
        let untracked = matching.filter { !isTracked($0, in: tracked) }
        return untrackedOnly ? untracked : untracked + matching.filter { isTracked($0, in: tracked) }
    }

    static func selectableIDs(_ records: [InstalledAppRecord], tracked: Set<String>) -> Set<String> {
        Set(records.filter { !isTracked($0, in: tracked) }.map(\.bundleId))
    }

    static func toggleVisible(_ selected: Set<String>, visibleIDs: Set<String>) -> Set<String> {
        visibleIDs.isSubset(of: selected) ? selected.subtracting(visibleIDs) : selected.union(visibleIDs)
    }
}

private func ryukGramTweak(_ text: String?) -> String? {
    guard let text,
          let range = text.range(of: #"\bRyukGram\s+v\d+(?:\.\d+)+\b"#, options: [.regularExpression, .caseInsensitive]),
          let version = text[range].split(whereSeparator: \.isWhitespace).last else { return nil }
    return VersionParts(String(version))?.version
}
