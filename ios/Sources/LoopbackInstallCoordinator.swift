#if os(iOS)
import Foundation
import Security
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import ZIPFoundation

private let validationHost = "ipawatch-local-test.dynv6.net"

enum LocalInstallDiagnostics {
    static func key(for error: Error) -> String {
        if let failure = error as? LoopbackInstallListener.Failure {
            switch failure {
            case .notLoopback: return "local-install-diag-dns"
            case .dnsUnavailable: return "local-install-diag-dns-unavailable"
            case .badIdentity: return "local-install-diag-identity"
            case .notReady, .unavailable: return "local-install-diag-listener"
            case .badTrust: return "local-install-diag-probe"
            case .badFile: return "local-install-diag-file"
            }
        }
        if let failure = error as? LoopbackTLSIdentity.Failure {
            switch failure {
            case .keychain, .key, .mismatchedKey, .unavailable: return "local-install-diag-identity"
            case .invalidChain, .untrusted: return "local-install-diag-trust"
            }
        }
        if let failure = error as? LocalInstallManifest.Invalid {
            switch failure {
            case .host: return "local-install-diag-host"
            case .asset, .metadata: return "local-install-diag-metadata"
            }
        }
        if let failure = error as? URLError {
            switch failure.code {
            case .cannotFindHost, .dnsLookupFailed: return "local-install-diag-dns"
            case .secureConnectionFailed, .serverCertificateHasBadDate, .serverCertificateUntrusted,
                 .serverCertificateHasUnknownRoot, .serverCertificateNotYetValid,
                 .clientCertificateRejected, .clientCertificateRequired: return "local-install-diag-trust"
            case .cannotConnectToHost, .timedOut, .networkConnectionLost, .notConnectedToInternet:
                return "local-install-diag-connect"
            default: return "local-install-diag-probe"
            }
        }
        if error is DecodingError { return "local-install-diag-chain" }
        if let failure = error as? CocoaError {
            switch failure.code {
            case .fileNoSuchFile, .fileReadNoSuchFile: return "local-install-diag-chain"
            case .fileReadNoPermission, .fileWriteNoPermission: return "local-install-diag-file"
            default: break
            }
        }
        return "local-install-diag-other"
    }
}

@MainActor
final class LoopbackInstallCoordinator: ObservableObject {
    static let shared = LoopbackInstallCoordinator()
    private var listener: LoopbackInstallListener?
    private var cleanup: Task<Void, Never>?
    private var outputDirectory: URL?
    private var background: UIBackgroundTaskIdentifier = .invalid

    private init() {}

#if IPA_WATCH_SAVED_INSTALL_TLS
    // Retain only the already-issued, locally stored identity; no enrollment.
    static var automaticReady: Bool { (try? savedInstallIdentity()) != nil }

    private struct SavedInstallChain: Decodable {
        let host: String
        let chain: [Data]
    }

    static func savedInstallIdentity() throws -> (host: String, identity: SecIdentity, intermediates: [SecCertificate])? {
        let url = try chainLocation().deletingLastPathComponent()
            .appendingPathComponent("automatic-install-public-chain.json")
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let metadata = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard metadata.isRegularFile == true, let length = metadata.fileSize,
              (1...180_000).contains(length) else { return nil }
        let ready = try JSONDecoder().decode(SavedInstallChain.self, from: Data(contentsOf: url))
        let suffix = ".ipawatch-stg.dynv6.net"
        let label = ready.host.dropLast(suffix.count)
        guard ready.host.hasSuffix(suffix), label.utf8.count == 32,
              label.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              let leaf = ready.chain.first,
              AutomaticCertificateName.matches(leaf, hostname: ready.host) else { return nil }
        let (identity, intermediates) = try LoopbackTLSIdentity(host: ready.host).validateAndInstall(chain: ready.chain)
        return (ready.host, identity, intermediates)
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
#if IPA_WATCH_SAVED_INSTALL_TLS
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
        typealias InstallIdentity = (host: String, identity: SecIdentity, intermediates: [SecCertificate])
        var candidates: [InstallIdentity] = []
#if IPA_WATCH_SAVED_INSTALL_TLS
        if let saved = try? Self.savedInstallIdentity() { candidates.append(saved) }
#endif
        do {
            let manual = try Self.manualIdentity()
            if !candidates.contains(where: { $0.host == manual.0 }) { candidates.append(manual) }
        } catch {
            guard !candidates.isEmpty else { throw error }
        }
        let info = try Self.readInfo(signedIPA)
        guard let bundle = info["CFBundleIdentifier"] as? String,
              expectedBundleID.map({ $0 == bundle }) ?? true,
              let version = info["CFBundleVersion"] as? String,
              let fallback = info["CFBundleName"] as? String ?? info["CFBundleExecutable"] as? String
        else { throw LocalInstallManifest.Invalid.metadata }
        let title = info["CFBundleDisplayName"] as? String ?? fallback
        outputDirectory = IPAUserFiles.temporaryWorkspace(containing: signedIPA, prefix: "IPAWatchSigned-")
        background = UIApplication.shared.beginBackgroundTask(withName: "Local IPA Install") { [weak self] in
            Task { @MainActor in self?.finish() }
        }
        do {
            var lastFailure: Error = LoopbackInstallListener.Failure.unavailable
            for prepared in candidates {
                try Task.checkCancellation()
                do {
                    let live = try LoopbackInstallListener(host: prepared.host, identity: prepared.identity,
                        intermediates: prepared.intermediates, signedIPA: signedIPA,
                        bundleID: bundle, version: version, title: title)
                    listener = live
                    let url = try await live.prepare()
                    try Task.checkCancellation()
                    // Only the first successfully preflighted route is returned
                    // to the caller. No duplicate system installation request.
                    cleanup = Task { [weak self] in
                        try? await Task.sleep(for: .seconds(180))
                        guard !Task.isCancelled else { return }
                        self?.finish()
                    }
                    return url
                } catch {
                    listener?.stop()
                    listener = nil
                    if error is CancellationError { throw error }
                    if let failure = error as? LoopbackInstallListener.Failure, case .badFile = failure { throw error }
                    lastFailure = error
                }
            }
            throw lastFailure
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
    @State private var manual = false

    var body: some View {
#if IPA_WATCH_SAVED_INSTALL_TLS
        if LoopbackInstallCoordinator.automaticReady {
            Text("Local installation is ready.")
            DisclosureGroup("Manual setup", isExpanded: $manual) { manualControls }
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
