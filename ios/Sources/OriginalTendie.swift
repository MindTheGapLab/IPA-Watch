import SwiftUI
import UIKit
import ImageIO
import CryptoKit
import ZIPFoundation

// The developer's public download is opt-in. Nothing from their artwork is embedded in our app.
enum OriginalTendiePack: String, CaseIterable, Sendable {
    case fogata = "Fogata", ronin = "Ronin", icu = "I_C_U"
    var frameCount: Int { self == .fogata ? 122 : 400 }
    var duration: Double {
        switch self {
        case .fogata: return 5.067655429002428
        case .ronin: return 18.33333318763309
        case .icu: return 20.0
        }
    }
    var sizeText: String {
        switch self {
        case .fogata: return "23.3 MB"
        case .ronin: return "47.9 MB"
        case .icu: return "28.9 MB"
        }
    }
    var sha256: String {
        switch self {
        case .fogata: return "ee44e673de0178170f6ef98653fa2d6193f554f240e41f89a9fea88b0c8568bd"
        case .ronin: return "8017f2d5e0d528cee83d8b6e2138836b0cf07260fcf52fb4bf9afe20c715bfa5"
        case .icu: return "51ab9ba74dc69fc609a988eb938a6e849e8b43bdfdea05cc5dcbcd110631530e"
        }
    }
    var downloadURL: URL {
        URL(string: "https://github.com/mikevillarroel/tendiemaker/releases/download/tendies-pack-v4/\(rawValue).tendies")!
    }
    // Exact numeric frames from the verified pack's single discrete contents animation.
    func entryPath(_ frame: Int) -> String {
        "descriptors/\(rawValue)/versions/1/contents/\(rawValue)-1170w-2532h@3x~iphone.wallpaper/\(rawValue)_Background-1170w-2532h@3x~iphone.ca/assets/\(frame).jpg"
    }
    func frameIndex(at elapsed: Double) -> Int {
        guard elapsed.isFinite, elapsed > 0 else { return 0 }
        let ratio = elapsed.truncatingRemainder(dividingBy: duration) / duration
        return min(frameCount - 1, max(0, Int(ratio * Double(frameCount))))
    }
    var cadence: Double { duration / Double(frameCount) }
}

enum OriginalTendieDisk {
    private static func directoryName(_ pack: OriginalTendiePack) -> String {
        pack.rawValue + "-" + String(pack.sha256.prefix(16))
    }

    private static func writableFolder(_ pack: OriginalTendiePack) throws -> URL {
        try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                    appropriateFor: nil, create: true)
            .appendingPathComponent("OriginalTendies", isDirectory: true)
            .appendingPathComponent(directoryName(pack), isDirectory: true)
    }

    // Private test packaging can include verified original JPEG frames as
    // immutable, app-signed resources. Never copy or download them at runtime.
    static func bundledFolder(_ pack: OriginalTendiePack,
                              resourceRoot: URL? = Bundle.main.resourceURL) -> URL? {
        guard let candidate = resourceRoot?
            .appendingPathComponent("BundledOriginalTendies", isDirectory: true)
            .appendingPathComponent(directoryName(pack), isDirectory: true),
              hasVerifiedFrames(pack, in: candidate) else { return nil }
        return candidate
    }

    static func folder(_ pack: OriginalTendiePack) throws -> URL {
        if let bundled = bundledFolder(pack) { return bundled }
        return try writableFolder(pack)
    }

    private static func hasVerifiedFrames(_ pack: OriginalTendiePack, in folder: URL) -> Bool {
        guard let marker = try? String(contentsOf: folder.appendingPathComponent("verified.sha256"), encoding: .utf8),
              marker == pack.sha256 else { return false }
        return FileManager.default.fileExists(atPath: folder.appendingPathComponent("0.jpg").path)
            && FileManager.default.fileExists(atPath: folder.appendingPathComponent("\(pack.frameCount - 1).jpg").path)
    }

    static func installed(_ pack: OriginalTendiePack) -> Bool {
        guard let folder = try? folder(pack) else { return false }
        return hasVerifiedFrames(pack, in: folder)
    }

    static func install(_ pack: OriginalTendiePack, archiveURL: URL) throws {
        let fm = FileManager.default
        let attributes = try fm.attributesOfItem(atPath: archiveURL.path)
        guard let bytes = attributes[.size] as? NSNumber,
              bytes.int64Value > 0, bytes.int64Value <= 64 * 1024 * 1024 else { throw CocoaError(.fileReadCorruptFile) }
        let handle = try FileHandle(forReadingFrom: archiveURL)
        defer { try? handle.close() }
        var hash = SHA256()
        while let chunk = try handle.read(upToCount: 512 * 1024), !chunk.isEmpty {
            try Task.checkCancellation()
            hash.update(data: chunk)
        }
        guard hash.finalize().map({ String(format: "%02x", $0) }).joined() == pack.sha256 else {
            throw CocoaError(.fileReadCorruptFile)
        }

        let archive = try Archive(url: archiveURL, accessMode: .read)
        let entries = Array(archive.prefix(1000))
        guard entries.count < 1000 else { throw CocoaError(.fileReadCorruptFile) }
        let paths = Set((0..<pack.frameCount).map(pack.entryPath))
        let selected = entries.filter { $0.type == .file && paths.contains($0.path) }
        guard selected.count == pack.frameCount,
              Set(selected.map(\.path)) == paths,
              selected.allSatisfy({ $0.uncompressedSize > 0 && $0.uncompressedSize <= 1024 * 1024 }),
              selected.reduce(UInt64(0), { $0 + $1.uncompressedSize }) <= 64 * 1024 * 1024 else {
            throw CocoaError(.fileReadCorruptFile)
        }

        let destination = try writableFolder(pack)
        let root = destination.deletingLastPathComponent()
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        var excluded = root
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? excluded.setResourceValues(values)
        let stage = root.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: stage, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: stage) }
        let byPath = Dictionary(uniqueKeysWithValues: selected.map { ($0.path, $0) })
        for index in 0..<pack.frameCount {
            try Task.checkCancellation()
            guard let entry = byPath[pack.entryPath(index)] else { throw CocoaError(.fileReadCorruptFile) }
            let data = try IPAMetadata.extract(archive, entry, limit: 1024 * 1024)
            guard let source = CGImageSourceCreateWithData(data as CFData, nil),
                  let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
                  (properties[kCGImagePropertyPixelWidth] as? NSNumber)?.intValue == 584,
                  (properties[kCGImagePropertyPixelHeight] as? NSNumber)?.intValue == 1264 else {
                throw CocoaError(.fileReadCorruptFile)
            }
            // Do not honor arbitrary archive filenames, paths, CAML, or executable content.
            try data.write(to: stage.appendingPathComponent("\(index).jpg"))
        }
        try pack.sha256.write(to: stage.appendingPathComponent("verified.sha256"), atomically: true, encoding: .utf8)
        if installed(pack) { return }
        if fm.fileExists(atPath: destination.path) { try fm.removeItem(at: destination) }
        try fm.moveItem(at: stage, to: destination)
    }

    static func loadFrame(_ pack: OriginalTendiePack, index: Int, framesDirectory: URL? = nil) -> CGImage? {
        guard (0..<pack.frameCount).contains(index), let dir = framesDirectory ?? (try? folder(pack)),
              let source = CGImageSourceCreateWithURL(dir.appendingPathComponent("\(index).jpg") as CFURL, nil)
        else { return nil }
        return CGImageSourceCreateImageAtIndex(source, 0, [
            kCGImageSourceShouldCache: true,
            kCGImageSourceShouldCacheImmediately: true
        ] as CFDictionary)
    }
}

@MainActor
final class OriginalThemeStore: ObservableObject {
    @Published private(set) var ready: Set<OriginalTendiePack> = Set(OriginalTendiePack.allCases.filter(OriginalTendieDisk.installed))
    @Published private(set) var downloading: OriginalTendiePack?
    @Published private(set) var failed: OriginalTendiePack?
    let playback = OriginalFramePlayback()
    private var task: Task<Void, Never>?

    func download(_ pack: OriginalTendiePack) {
        guard !ready.contains(pack), downloading == nil else { return }
        downloading = pack
        failed = nil
        task = Task { [weak self] in
            do {
                let (temporary, response) = try await URLSession.shared.download(from: pack.downloadURL)
                defer { try? FileManager.default.removeItem(at: temporary) }
                guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode)
                else { throw URLError(.badServerResponse) }
                let owned = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".tendies")
                try FileManager.default.moveItem(at: temporary, to: owned)
                defer { try? FileManager.default.removeItem(at: owned) }
                let job = Task.detached(priority: .utility) {
                    try OriginalTendieDisk.install(pack, archiveURL: owned)
                }
                try await job.value
                self?.ready.insert(pack)
            } catch {
                self?.failed = pack
            }
            self?.downloading = nil
            self?.task = nil
        }
    }
}

// Independent observable model: the root WatchView does not subscribe to
// the 24 fps frame updates. Exactly one root task decodes frames.
@MainActor
final class OriginalFramePlayback: ObservableObject {
    @Published private(set) var frame: CGImage?
    @Published private(set) var pack: OriginalTendiePack?
    @Published private(set) var windowFrame: CGRect?
    private var start = ProcessInfo.processInfo.systemUptime

    func rememberWindow(_ value: CGRect) {
        guard value.width > 0, value.height > 0, windowFrame != value else { return }
        windowFrame = value
    }

    nonisolated static func center(window: CGRect, page: CGRect) -> CGPoint {
        CGPoint(x: window.midX - page.minX, y: window.midY - page.minY)
    }

    func run(_ selected: OriginalTendiePack, ready: Bool, animated: Bool,
             reduceTransparency: Bool, checking: Bool) async {
        if pack != selected {
            frame = nil
            pack = selected
            start = ProcessInfo.processInfo.systemUptime
        }
        guard !reduceTransparency, ready, let folder = try? OriginalTendieDisk.folder(selected) else {
            frame = nil
            return
        }
        var last = -1
        repeat {
            guard !Task.isCancelled else { return }
            let tickStart = ProcessInfo.processInfo.systemUptime
            let elapsed = animated ? tickStart - start : 0
            let index = selected.frameIndex(at: elapsed)
            if index != last {
                let image = await Task.detached(priority: .utility) {
                    OriginalTendieDisk.loadFrame(selected, index: index, framesDirectory: folder)
                }.value
                guard !Task.isCancelled, pack == selected else { return }
                if let image { frame = image }
                last = index
            }
            if !animated { break }
            let interval = checking ? max(selected.cadence, 1.0 / 15.0) : selected.cadence
            let remaining = max(0.001, interval - (ProcessInfo.processInfo.systemUptime - tickStart))
            try? await Task.sleep(nanoseconds: UInt64(remaining * 1_000_000_000))
        } while !Task.isCancelled
    }
}

@MainActor
struct OriginalTendieBackdrop: View {
    let pack: OriginalTendiePack
    @ObservedObject var assets: OriginalThemeStore
    @ObservedObject private var playback: OriginalFramePlayback
    let checking: Bool
    let drivesPlayback: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.scenePhase) private var scenePhase

    init(pack: OriginalTendiePack, assets: OriginalThemeStore, checking: Bool,
         drivesPlayback: Bool = false) {
        self.pack = pack
        self._assets = ObservedObject(wrappedValue: assets)
        self._playback = ObservedObject(wrappedValue: assets.playback)
        self.checking = checking
        self.drivesPlayback = drivesPlayback
    }

    private var animated: Bool { !reduceMotion && scenePhase == .active }
    private var key: String {
        "\(pack.rawValue)-\(assets.ready.contains(pack))-\(animated)-\(reduceTransparency)-\(checking)"
    }

    var body: some View {
        GeometryReader { geo in
            let page = geo.frame(in: .global)
            let window = drivesPlayback ? page : (playback.windowFrame ?? page)
            ZStack {
                Color.black
                if !reduceTransparency, playback.pack == pack, let frame = playback.frame,
                   window.width > 0, window.height > 0 {
                    Image(decorative: frame, scale: 1, orientation: .up)
                        .resizable().scaledToFill()
                        .frame(width: window.width, height: window.height)
                        .clipped()
                        .position(OriginalFramePlayback.center(window: window, page: page))
                }
            }
            .onAppear { if drivesPlayback { playback.rememberWindow(page) } }
            .onChange(of: page) { next in
                if drivesPlayback { playback.rememberWindow(next) }
            }
        }
        .clipped()
        .ignoresSafeArea()
        .allowsHitTesting(false)
        .accessibilityHidden(true)
        .task(id: key) {
            guard drivesPlayback else { return }
            await playback.run(pack, ready: assets.ready.contains(pack), animated: animated,
                               reduceTransparency: reduceTransparency, checking: checking)
        }
    }
}

struct OriginalThemeDownloadRow: View {
    let pack: OriginalTendiePack
    @ObservedObject var assets: OriginalThemeStore

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if OriginalTendieDisk.bundledFolder(pack) != nil {
                Label("theme-original-bundled", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("ipa-watch-bundled-original-theme")
            } else if assets.ready.contains(pack) {
                Label("theme-original-ready", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.secondary)
            } else if assets.downloading == pack {
                HStack {
                    ProgressView()
                    Text("theme-downloading-original")
                }
            } else {
                Button {
                    assets.download(pack)
                } label: {
                    HStack {
                        Label("theme-download-original", systemImage: "arrow.down.circle")
                        Spacer()
                        Text(verbatim: pack.sizeText).foregroundStyle(.secondary)
                    }
                }
                .accessibilityIdentifier("ipa-watch-download-original-theme")
                .disabled(assets.downloading != nil)
                if assets.failed == pack {
                    Text("theme-original-download-failed").font(.caption).foregroundStyle(.red)
                }
            }
            Link(destination: URL(string: "https://github.com/mikevillarroel/tendiemaker/releases/tag/tendies-pack-v4")!) {
                Text("theme-original-source").font(.caption)
            }
        }
    }
}
