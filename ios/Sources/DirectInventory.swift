import Foundation

enum DirectInventoryError: String, Error {
    case pairing = "direct-scan-invalid-pairing"
    case connection = "direct-scan-connection"
    case inventory = "direct-scan-inventory"
}

enum DirectInventory {
    static func records(from plists: [[String: Any]]) -> [InstalledAppRecord] {
        var seen = Set<String>()
        let records: [InstalledAppRecord] = plists.compactMap { info in
            guard info["ProfileValidated"] != nil,
                  let raw = info["CFBundleIdentifier"] as? String,
                  let bundle = WatchStore.validSearchBundleID(raw) else { return nil }
            let entitlements = info["Entitlements"] as? [String: Any]
            let signer = info["SignerIdentity"] as? String ?? ""
            guard entitlements?["beta-reports-active"] as? Bool != true,
                  signer.caseInsensitiveCompare("Apple iPhone OS Application Signing") != .orderedSame,
                  seen.insert(bundle.lowercased()).inserted else { return nil }
            let name = [info["CFBundleDisplayName"], info["CFBundleName"]]
                .compactMap { $0 as? String }.first { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            return InstalledAppRecord(bundleIdentifier: bundle, originalBundleIdentifier: originalBundle(bundle, entitlements: entitlements),
                                      name: name ?? bundle,
                                      installedVersion: VersionParts(info["CFBundleShortVersionString"] as? String ?? "")?.version,
                                      installedBuildVersion: buildNumber(info["CFBundleVersion"]),
                                      installedTweakVersion: nil, installedTweakBuildVersion: nil)
        }
        let byOriginal = Dictionary(grouping: records) { $0.bundleId.lowercased() }
        return records.map { record in
            guard record.originalBundleIdentifier != nil,
                  byOriginal[record.bundleId.lowercased(), default: []].count > 1 else { return record }
            return InstalledAppRecord(bundleIdentifier: record.bundleIdentifier, originalBundleIdentifier: nil,
                                      name: record.name, installedVersion: record.installedVersion,
                                      installedBuildVersion: record.installedBuildVersion,
                                      installedTweakVersion: record.installedTweakVersion,
                                      installedTweakBuildVersion: record.installedTweakBuildVersion)
        }.sorted { ($0.name ?? $0.bundleId).localizedStandardCompare($1.name ?? $1.bundleId) == .orderedAscending }
    }

    private static func originalBundle(_ signed: String, entitlements: [String: Any]?) -> String? {
        guard let team = entitlements?["com.apple.developer.team-identifier"] as? String,
              team.range(of: #"^[A-Z0-9]{10}$"#, options: .regularExpression) != nil,
              entitlements?["application-identifier"] as? String == team + "." + signed else { return nil }
        let suffix = "." + team
        guard signed.hasSuffix(suffix) else { return nil }
        var original = String(signed.dropLast(suffix.count))
        if original.hasPrefix(team + ".") { original.removeFirst(team.count + 1) }
        return WatchStore.validSearchBundleID(original)
    }
}

#if IPA_WATCH_DIRECT_SCAN
import Darwin
import Network

enum DirectInventoryNetwork: Sendable {
    case unknown, wiFi, cellular, other

    static func changes() -> AsyncStream<Self> {
        AsyncStream { stream in
            let monitor = NWPathMonitor()
            monitor.pathUpdateHandler = { path in
                if path.usesInterfaceType(.wifi) { stream.yield(.wiFi) }
                else if path.usesInterfaceType(.cellular) { stream.yield(.cellular) }
                else { stream.yield(.other) }
            }
            stream.onTermination = { _ in monitor.cancel() }
            monitor.start(queue: DispatchQueue(label: "org.ipawatch.inventory-network"))
        }
    }
}

extension DirectInventory {
    private static var pairingURL: URL {
        URL.applicationSupportDirectory.appendingPathComponent("device-pairing.plist")
    }

    static var hasPairing: Bool { FileManager.default.fileExists(atPath: pairingURL.path) }

    static func importPairing(_ url: URL) throws {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        let limit = 1024 * 1024
        guard let data = try file.read(upToCount: limit + 1), !data.isEmpty, data.count <= limit else {
            throw DirectInventoryError.pairing
        }
        let handle = try pairingHandle(data)
        rp_pairing_file_free(handle)
        try savePairing(data)
    }

    static func saveGeneratedPairing(_ handle: OpaquePointer?, error: UnsafeMutablePointer<IdeviceFfiError>?) -> Bool {
        defer { if let handle { rp_pairing_file_free(handle) } }
        do {
            try check(error, .pairing)
            guard let handle else { return false }
            var bytes: UnsafeMutablePointer<UInt8>?
            var count: UInt = 0
            try check(rp_pairing_file_to_bytes(handle, &bytes, &count), .pairing)
            guard let bytes else { return false }
            defer { idevice_data_free(bytes, count) }
            try savePairing(Data(bytes: bytes, count: Int(count)))
            return true
        } catch {
            return false
        }
    }

    private static func savePairing(_ data: Data) throws {
        let directory = pairingURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var destination = pairingURL
        try data.write(to: destination, options: [.atomic, .completeFileProtection])
        var resources = URLResourceValues()
        resources.isExcludedFromBackup = true
        try destination.setResourceValues(resources)
    }

    private static func pairingHandle(_ data: Data) throws -> OpaquePointer {
        var handle: OpaquePointer?
        let error = data.withUnsafeBytes {
            rp_pairing_file_from_bytes($0.bindMemory(to: UInt8.self).baseAddress, UInt(data.count), &handle)
        }
        try check(error, .pairing)
        guard let handle else { throw DirectInventoryError.pairing }
        return handle
    }

    static func scan() throws -> [InstalledAppRecord] {
        do { return try scanOnce() }
        catch let failure as DirectInventoryError where failure == .connection || failure == .inventory {
            // A single read-only retry for a stale cellular route; never touch
            // the user's airplane mode or change any network settings.
            Thread.sleep(forTimeInterval: 1.0)
            return try scanOnce()
        }
    }

    private static func scanOnce() throws -> [InstalledAppRecord] {
        guard let data = try? Data(contentsOf: pairingURL) else { throw DirectInventoryError.pairing }
        let pairing = try pairingHandle(data)
        defer { rp_pairing_file_free(pairing) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(49152).bigEndian
        _ = "10.7.0.1".withCString { inet_pton(AF_INET, $0, &address.sin_addr) }
        var adapter: OpaquePointer?
        var handshake: OpaquePointer?
        defer {
            if let handshake { rsd_handshake_free(handshake) }
            if let adapter { adapter_free(adapter) }
        }
        let tunnelError = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socket in
                "IPA Watch".withCString {
                    tunnel_create_rppairing(socket, socklen_t(MemoryLayout<sockaddr_in>.size),
                                            $0, pairing, nil, nil, &adapter, &handshake)
                }
            }
        }
        try check(tunnelError, .connection)
        guard let adapter, let handshake else { throw DirectInventoryError.connection }

        var proxy: OpaquePointer?
        try check(installation_proxy_connect_rsd(adapter, handshake, &proxy), .inventory)
        guard let proxy else { throw DirectInventoryError.inventory }
        defer { installation_proxy_client_free(proxy) }
        return try readInventory(proxy: proxy)
    }

    // Same, bounded installation-proxy inventory parser used for Scan Apps
    // and paired install; does not open another tunnel.
    private static func readInventory(proxy: OpaquePointer) throws -> [InstalledAppRecord] {
        var buffer: UnsafeMutableRawPointer?
        var count = 0
        let browseError = "User".withCString {
            installation_proxy_get_apps(proxy, $0, nil, 0, &buffer, &count)
        }
        try check(browseError, .inventory)
        guard let buffer else { return [] }
        let entries = buffer.assumingMemoryBound(to: plist_t?.self)
        defer {
            idevice_plist_array_free(entries, UInt(count))
            idevice_data_free(buffer.assumingMemoryBound(to: UInt8.self), UInt(count * MemoryLayout<plist_t?>.stride))
        }
        guard count <= 5_000 else { throw DirectInventoryError.inventory }
        let metadata: [[String: Any]] = (0..<count).compactMap { index in
            var bytes: UnsafeMutablePointer<CChar>?
            var length: UInt32 = 0
            guard plist_to_bin(entries[index], &bytes, &length) == PLIST_ERR_SUCCESS,
                  let bytes else { return nil }
            defer { plist_mem_free(bytes) }
            guard length > 0, length <= 1024 * 1024 else { return nil }
            return (try? PropertyListSerialization.propertyList(
                from: Data(bytes: bytes, count: Int(length)), format: nil)) as? [String: Any]
        }
        return records(from: metadata)
    }

    private static func check(_ error: UnsafeMutablePointer<IdeviceFfiError>?, _ reason: DirectInventoryError) throws {
        if let error {
            idevice_error_free(error)
            throw reason
        }
    }
}
#endif

import Foundation

enum InstallTransport: Equatable {
    case https, paired, unavailable
    static func resolve(hasHTTPS: Bool, hasPairing: Bool, preferPaired: Bool) -> Self {
        if hasPairing && preferPaired { return .paired }
        if hasHTTPS { return .https }
        if hasPairing { return .paired }
        return .unavailable
    }
}

enum PairedInstallFailure: String, Error {
    case unavailable = "local-paired-unavailable"
    case pairing = "local-paired-pairing-failed"
    case tunnel = "local-paired-tunnel-failed"
    case proxy = "local-paired-proxy-failed"
    case inventory = "local-paired-inventory-failed"
    case afc = "local-paired-afc-failed"
    case staging = "local-paired-staging-failed"
    case submitted = "local-paired-submitted-unverified"
    case selfUpdate = "local-paired-self-update"

    var mayReconnect: Bool {
        switch self {
        case .tunnel, .proxy, .inventory, .afc: return true
        case .unavailable, .pairing, .staging, .submitted, .selfUpdate: return false
        }
    }
}

#if IPA_WATCH_DIRECT_SCAN && IPA_WATCH_ONDEVICE_INSTALL
import Darwin

extension DirectInventory {
    // Call only after the existing signing operation has validated and produced
    // the package. This is an alternative transport, not a signing method.
    static func installSignedPackage(_ ipa: URL, expectedBundleID: String?) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(with: Result {
                    do {
                        try sendSignedPackage(ipa, expectedBundleID: expectedBundleID)
                    } catch let failure as PairedInstallFailure where failure.mayReconnect {
                        // A stale cellular route may recover. At this point no
                        // bytes have been staged and no install was submitted.
                        Thread.sleep(forTimeInterval: 1.0)
                        try sendSignedPackage(ipa, expectedBundleID: expectedBundleID)
                    }
                })
            }
        }
    }

    // Open a single authenticated remote pairing tunnel for inventory,
    // staging, installation and verification. Never tear it down and
    // reconnect between the inventory and transfer steps.
    private static func sendSignedPackage(_ ipa: URL, expectedBundleID: String?) throws {
        let info = try IPAMetadata.read(ipa)
        guard expectedBundleID.map({ $0.caseInsensitiveCompare(info.bundleId) == .orderedSame }) ?? true else {
            throw PairedInstallFailure.staging
        }
        guard info.bundleId != Bundle.main.bundleIdentifier else { throw PairedInstallFailure.selfUpdate }
        guard let data = try? Data(contentsOf: pairingURL) else { throw PairedInstallFailure.pairing }
        let pairing: OpaquePointer
        do { pairing = try pairingHandle(data) }
        catch { throw PairedInstallFailure.pairing }
        defer { rp_pairing_file_free(pairing) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(49152).bigEndian
        _ = "10.7.0.1".withCString { inet_pton(AF_INET, $0, &address.sin_addr) }
        var adapter: OpaquePointer?
        var handshake: OpaquePointer?
        defer {
            if let handshake { rsd_handshake_free(handshake) }
            if let adapter { adapter_free(adapter) }
        }
        let connection = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socket in
                "IPA Watch".withCString {
                    tunnel_create_rppairing(socket, socklen_t(MemoryLayout<sockaddr_in>.size),
                                            $0, pairing, nil, nil, &adapter, &handshake)
                }
            }
        }
        try checkInstall(connection, .tunnel)
        guard let adapter, let handshake else { throw PairedInstallFailure.tunnel }

        // Use the same proven installation-proxy service as Scan Apps first.
        let before: [InstalledAppRecord]
        do {
            var inventoryProxy: OpaquePointer?
            try checkInstall(installation_proxy_connect_rsd(adapter, handshake, &inventoryProxy), .proxy)
            guard let inventoryProxy else { throw PairedInstallFailure.proxy }
            defer { installation_proxy_client_free(inventoryProxy) }
            do { before = try readInventory(proxy: inventoryProxy) }
            catch { throw PairedInstallFailure.inventory }
        }
        let upgrade = before.contains { $0.bundleIdentifier.caseInsensitiveCompare(info.bundleId) == .orderedSame }
        var afc: OpaquePointer?
        try checkInstall(afc_client_connect_rsd(adapter, handshake, &afc), .afc)
        guard let afc else { throw PairedInstallFailure.afc }
        defer { afc_client_free(afc) }
        var proxy: OpaquePointer?
        try checkInstall(installation_proxy_connect_rsd(adapter, handshake, &proxy), .proxy)
        guard let proxy else { throw PairedInstallFailure.proxy }
        defer { installation_proxy_client_free(proxy) }

        // Only a fresh, random staging file. Never enumerate or remove other files.
        let path = "PublicStaging/IPAWatch-" + UUID().uuidString + ".ipa"
        if let failure = "PublicStaging".withCString({ afc_make_directory(afc, $0) }) {
            idevice_error_free(failure) // directory may already exist
        }
        var submitted = false
        var completed = false
        defer {
            // Leave the staging file alone if the service could still be processing it.
            if !submitted || completed, let err = path.withCString({ afc_remove_path(afc, $0) }) {
                idevice_error_free(err)
            }
        }
        let staged = ipa.path.withCString { local in
            path.withCString { remote in ipa_watch_stage_signed_package(afc, local, remote) }
        }
        try checkInstall(staged, .staging)
        submitted = true
        try checkInstall(path.withCString { ipa_watch_submit_signed_package(proxy, $0, upgrade) }, .submitted)
        completed = true

        // Verify using a fresh proxy service on the SAME authenticated tunnel.
        // Never submit another installation request if this verification fails.
        var verifyProxy: OpaquePointer?
        let verificationConnection = installation_proxy_connect_rsd(adapter, handshake, &verifyProxy)
        try checkInstall(verificationConnection, .submitted)
        guard let verifyProxy else { throw PairedInstallFailure.submitted }
        defer { installation_proxy_client_free(verifyProxy) }
        guard let inventory = try? readInventory(proxy: verifyProxy), inventory.contains(where: { record in
            record.bundleIdentifier.caseInsensitiveCompare(info.bundleId) == .orderedSame
            && (info.version.flatMap { VersionParts($0)?.version }.map { expected in expected == record.installedVersion } ?? true)
            && (info.build.map { expected in expected == record.installedBuildVersion } ?? true)
        }) else { throw PairedInstallFailure.submitted }
    }

    private static func checkInstall(_ error: UnsafeMutablePointer<IdeviceFfiError>?, _ failure: PairedInstallFailure) throws {
        if let error {
            idevice_error_free(error)
            throw failure
        }
    }
}
#endif
