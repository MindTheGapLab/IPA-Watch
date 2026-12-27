#if os(iOS)
import Foundation
import Security
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import ZIPFoundation

private let validationHost = "ipawatch-local-test.dynv6.net"

@MainActor
final class LoopbackInstallCoordinator: ObservableObject {
    static let shared = LoopbackInstallCoordinator()
    private var listener: LoopbackInstallListener?
    private var cleanup: Task<Void, Never>?
    private var outputDirectory: URL?
    private var background: UIBackgroundTaskIdentifier = .invalid

    private init() {}

#if IPA_WATCH_AUTOMATIC_TLS
    static let automatic: AutomaticTLSOperation? = {
        guard let origin = Bundle.main.object(forInfoDictionaryKey: "IPAWatchEnrollmentOrigin") as? String,
              let zone = Bundle.main.object(forInfoDictionaryKey: "IPAWatchEnrollmentZone") as? String,
              let url = URL(string: origin),
              let client = try? AutomaticTLSClient(service: url, zone: zone),
              let directory = try? chainLocation().deletingLastPathComponent() else { return nil }
        return AutomaticTLSOperation(client: client, chainFile:
            directory.appendingPathComponent("automatic-install-public-chain.json"))
    }()

    static var automaticReady: Bool {
        guard let operation = automatic else { return false }
        return (try? operation.installedIdentity()) != nil
    }
#endif


    static func enrollment() throws -> LoopbackTLSIdentity {
        try LoopbackTLSIdentity(host: validationHost)
    }

    static func chainLocation() throws -> URL {
        let root = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                appropriateFor: nil, create: true)
        return root.appendingPathComponent("local-install-public-chain.json")
    }

    static var hasChain: Bool {
#if IPA_WATCH_AUTOMATIC_TLS
        if automaticReady { return true }
#endif
        guard let file = try? chainLocation() else { return false }
        return FileManager.default.fileExists(atPath: file.path)
    }

    static func importChain(_ source: URL) throws {
        let hasScope = source.startAccessingSecurityScopedResource()
        defer { if hasScope { source.stopAccessingSecurityScopedResource() } }
        let info = try source.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard info.isRegularFile == true, let size = info.fileSize, (1...160_000).contains(size)
        else { throw LoopbackTLSIdentity.Failure.invalidChain }
        try importChain(Data(contentsOf: source))
    }

    static func importChain(_ data: Data) throws {
        guard (1...160_000).contains(data.count) else { throw LoopbackTLSIdentity.Failure.invalidChain }
        let chain = try JSONDecoder().decode([Data].self, from: data)
        _ = try enrollment().validateAndInstall(chain: chain)
        try data.write(to: chainLocation(), options: [.atomic, .completeFileProtection])
    }

    func start(signedIPA: URL, expectedBundleID: String?) async throws -> URL {
        finish()
        let prepared: (host: String, identity: SecIdentity, intermediates: [SecCertificate])
#if IPA_WATCH_AUTOMATIC_TLS
        if let operation = Self.automatic, let automatic = try? operation.installedIdentity() {
            prepared = automatic
        } else {
            prepared = try Self.manualIdentity()
        }
#else
        prepared = try Self.manualIdentity()
#endif
        let info = try Self.readInfo(signedIPA)
        guard let bundle = info["CFBundleIdentifier"] as? String,
              expectedBundleID.map({ $0 == bundle }) ?? true,
              let version = info["CFBundleVersion"] as? String,
              let fallback = info["CFBundleName"] as? String ?? info["CFBundleExecutable"] as? String
        else { throw LocalInstallManifest.Invalid.metadata }
        let title = info["CFBundleDisplayName"] as? String ?? fallback
        let live = try LoopbackInstallListener(host: prepared.host, identity: prepared.identity, intermediates: prepared.intermediates,
                                               signedIPA: signedIPA, bundleID: bundle, version: version, title: title)
        listener = live
        outputDirectory = signedIPA.deletingLastPathComponent()
        background = UIApplication.shared.beginBackgroundTask(withName: "Local IPA Install") { [weak self] in
            Task { @MainActor in self?.finish() }
        }
        do {
            let url = try await live.prepare()
            cleanup = Task { [weak self] in
                try? await Task.sleep(for: .seconds(180))
                guard !Task.isCancelled else { return }
                self?.finish()
            }
            return url
        } catch {
            finish()
            throw error
        }
    }

    private static func manualIdentity() throws -> (String, SecIdentity, [SecCertificate]) {
        let data = try Data(contentsOf: Self.chainLocation())
        let chain = try JSONDecoder().decode([Data].self, from: data)
        let (identity, intermediates) = try Self.enrollment().validateAndInstall(chain: chain)
        return (validationHost, identity, intermediates)
    }

    private func finish() {
        cleanup?.cancel()
        cleanup = nil
        listener?.stop()
        listener = nil
        if let outputDirectory { try? FileManager.default.removeItem(at: outputDirectory) }
        outputDirectory = nil
        if background != .invalid { UIApplication.shared.endBackgroundTask(background) }
        background = .invalid
    }

    private static func readInfo(_ ipa: URL) throws -> [String: Any] {
        let zip = try Archive(url: ipa, accessMode: .read)
        let entries = zip.filter { entry in
            let parts = entry.path.split(separator: "/", omittingEmptySubsequences: false)
            return entry.type == .file && parts.count == 3 && parts[0] == "Payload" &&
                   parts[1].hasSuffix(".app") && parts[2] == "Info.plist" &&
                   entry.uncompressedSize <= 524_288
        }
        guard entries.count == 1, let entry = entries.first else { throw LocalInstallManifest.Invalid.metadata }
        var data = Data()
        _ = try zip.extract(entry) { data.append($0) }
        guard let info = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else { throw LocalInstallManifest.Invalid.metadata }
        return info
    }
}

struct LocalInstallEnrollmentControls: View {
    @State private var file: URL?
    let pickChain: () -> Void
    let importStatus: String?
    @State private var typedChain = ""
    @State private var showPaste = false
    @State private var status: String?
#if IPA_WATCH_AUTOMATIC_TLS
    @State private var pilotGrant = ""
    @State private var requesting = false
    @State private var manual = false
#endif
    var body: some View {
#if IPA_WATCH_AUTOMATIC_TLS
        if let operation = LoopbackInstallCoordinator.automatic {
            if LoopbackInstallCoordinator.automaticReady {
                Text("Automatic local installation is ready.")
            } else {
                SecureField("Private test invitation", text: $pilotGrant)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button(requesting ? "Setting up…" : "Set up local installation") {
                    guard !requesting else { return }
                    let grant = pilotGrant.trimmingCharacters(in: .whitespacesAndNewlines)
                    pilotGrant = ""
                    requesting = true
                    Task { @MainActor in
                        defer { requesting = false }
                        do {
                            _ = try await operation.enroll(admission: grant.isEmpty ? nil : grant)
                            status = "Automatic local installation is ready."
                        } catch {
                            status = "Automatic setup did not finish. Your existing installation setup was not changed."
                        }
                    }
                }
                .disabled(requesting)
            }
            if let status { Text(status).font(.footnote) }
            DisclosureGroup("Existing manual setup", isExpanded: $manual) { manualControls }
        } else {
            manualControls
        }
#else
        manualControls
#endif
    }

    @ViewBuilder private var manualControls: some View {
        Button("Generate TLS request") {
            do {
                let csr = try LoopbackInstallCoordinator.enrollment().certificateRequest()
                let path = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + "-IPAWatch.csr")
                try csr.write(to: path, options: [.atomic, .completeFileProtection])
                file = path
                status = nil
            } catch { status = "Could not generate the certificate request on this device." }
        }
        if let file { ShareLink(item: file) { Text("Share public certificate request") } }
        Button("Import issued certificate chain") { status = nil; pickChain() }
            .accessibilityIdentifier("local-tls-import-files")
        DisclosureGroup("Paste public certificate chain", isExpanded: $showPaste) {
            TextField("Certificate JSON", text: $typedChain, axis: .vertical)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .lineLimit(2...4)
            Button("Validate pasted certificate") {
                do {
                    try LoopbackInstallCoordinator.importChain(Data(typedChain.utf8))
                    typedChain = ""
                    showPaste = false
                    status = "Local HTTPS certificate validated."
                } catch {
                    status = "This certificate did not match the device key or domain, or iOS did not trust it."
                }
            }
            .disabled(typedChain.isEmpty)
        }
        if let message = status ?? importStatus { Text(message).font(.footnote) }
    }
}
#endif
