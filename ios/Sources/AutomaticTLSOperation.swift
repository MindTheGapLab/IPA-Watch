#if os(iOS) && IPA_WATCH_AUTOMATIC_TLS
import Foundation
import Security

/// Keeps automatic and manual enrolments separate. The device-only Keychain
/// stores the same signed CSR and idempotency key across a timed-out request.
@MainActor
final class AutomaticTLSOperation {
    enum Failure: Error { case busy, invalidState, invalidName, random, keychain(OSStatus) }
    private struct Pending: Codable {
        let installation: AutomaticTLSClient.Installation
        let idempotency: String
        let csr: Data
    }
    private struct Ready: Codable {
        let host: String
        let chain: [Data]
    }
    private let client: AutomaticTLSClient
    private let chainFile: URL
    private var active = false

    init(client: AutomaticTLSClient, chainFile: URL) {
        self.client = client
        self.chainFile = chainFile
    }

    private var selector: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "org.ipawatch.local-install.enrolment",
         kSecAttrAccount as String: client.service.absoluteString + "|" + client.zone,
         kSecAttrSynchronizable as String: false]
    }

    private func readPending() throws -> Pending? {
        var attrs = selector
        attrs[kSecReturnData as String] = true
        attrs[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(attrs as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw Failure.keychain(status) }
        guard let bytes = result as? Data, (1...12_288).contains(bytes.count) else { throw Failure.invalidState }
        let value = try JSONDecoder().decode(Pending.self, from: bytes)
        guard client.valid(value.installation), (200...4096).contains(value.csr.count),
              value.idempotency.utf8.count == 48 else { throw Failure.invalidState }
        return value
    }

    private func writePending(_ value: Pending) throws {
        var attrs = selector
        attrs[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        attrs[kSecValueData as String] = try JSONEncoder().encode(value)
        let status = SecItemAdd(attrs as CFDictionary, nil)
        // Do not replace a credential created concurrently by another window/task.
        guard status == errSecSuccess else { throw Failure.keychain(status) }
    }

    private func freshIdempotency() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 24)
        let status = bytes.withUnsafeMutableBytes { data in
            SecRandomCopyBytes(kSecRandomDefault, data.count, data.baseAddress!)
        }
        guard status == errSecSuccess else { throw Failure.random }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private func validHost(_ host: String) -> Bool {
        let suffix = "." + client.zone
        guard host.hasSuffix(suffix) else { return false }
        let label = host.dropLast(suffix.count)
        return label.utf8.count == 32 && label.utf8.allSatisfy {
            (48...57).contains($0) || (97...102).contains($0)
        }
    }

    func installedIdentity() throws -> (host: String, identity: SecIdentity, intermediates: [SecCertificate])? {
        if !FileManager.default.fileExists(atPath: chainFile.path) { return nil }
        let metadata = try chainFile.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard metadata.isRegularFile == true, let length = metadata.fileSize,
              (1...180_000).contains(length) else { throw Failure.invalidState }
        let ready = try JSONDecoder().decode(Ready.self, from: Data(contentsOf: chainFile))
        guard validHost(ready.host), let leaf = ready.chain.first,
              AutomaticCertificateName.matches(leaf, hostname: ready.host) else { throw Failure.invalidName }
        let (identity, intermediates) = try LoopbackTLSIdentity(host: ready.host).validateAndInstall(chain: ready.chain)
        return (ready.host, identity, intermediates)
    }

    /// The grant for a private pilot is provided at runtime, never embedded in
    /// the build. A resumed request uses the Keychain state, not another grant.
    func enroll(admission: String?) async throws -> String {
        if let ready = try? installedIdentity() { return ready.host }
        guard !active else { throw Failure.busy }
        active = true
        defer { active = false }

        let pending: Pending
        if let saved = try readPending() { pending = saved }
        else {
            let installation = try await client.allocate(admission: admission)
            let csr = try LoopbackTLSIdentity(host: installation.hostname).certificateRequest()
            pending = Pending(installation: installation, idempotency: try freshIdempotency(), csr: csr)
            try writePending(pending)
        }
        let host = pending.installation.hostname
        let chain = try await client.request(pending.installation, publicCSR: pending.csr,
                                             idempotencyKey: pending.idempotency)
        guard let leaf = chain.first, AutomaticCertificateName.matches(leaf, hostname: host) else {
            throw Failure.invalidName
        }
        _ = try LoopbackTLSIdentity(host: host).validateAndInstall(chain: chain)
        let record = try JSONEncoder().encode(Ready(host: host, chain: chain))
        try record.write(to: chainFile, options: [.atomic, .completeFileProtection])
        return host
    }
}
#endif
