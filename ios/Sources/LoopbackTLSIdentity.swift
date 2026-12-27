#if os(iOS)
import Foundation
import Security

/// First-party TLS enrollment for the install listener, separate from Apple
/// application-signing identities. Only the CSR and issued public chain move.
struct LoopbackTLSIdentity {
    enum Failure: Error { case keychain(OSStatus), key, invalidChain, untrusted, mismatchedKey, unavailable }
    let host: String
    private let tag: Data
    private let label: String

    init(host: String) throws {
        self.host = try LocalInstallManifest(host: host, port: 1).origin.host!
        self.tag = Data(("org.ipawatch.loopback-key." + self.host).utf8)
        self.label = "IPA Watch Local TLS: " + self.host
    }

    private func loadKey() throws -> SecKey? {
        let query: [String: Any] = [kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecReturnRef as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let result, CFGetTypeID(result) == SecKeyGetTypeID()
        else { throw Failure.keychain(status) }
        return (result as! SecKey)
    }

    private func createOrLoadKey() throws -> SecKey {
        if let old = try loadKey() { return old }
        // A device-only Secure Enclave key. Do not fall back to an exportable
        // software key on a simulator or on a device lacking an enclave.
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, &error) else { throw Failure.key }
        let params: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256, kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag, kSecAttrAccessControl as String: control]]
        if let key = SecKeyCreateRandomKey(params as CFDictionary, &error) { return key }
        if let key = try loadKey() { return key }
        throw Failure.key
    }

    private func publicBytes(_ publicKey: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(publicKey, &error) as Data?,
              data.count == 65, data.first == 4 else { throw Failure.key }
        return data
    }

    func certificateRequest() throws -> Data {
        let key = try createOrLoadKey()
        guard let publicKey = SecKeyCopyPublicKey(key) else { throw Failure.key }
        return try Self.makeCSR(host: host, point: publicBytes(publicKey)) { data in
            var error: Unmanaged<CFError>?
            guard let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, data as CFData, &error)
            else { throw Failure.key }
            return sig as Data
        }
    }

    // PKCS#10 serialization; the signature itself is entirely delegated to Security.framework.
    static func makeCSR(host: String, point: Data, sign: (Data) throws -> Data) throws -> Data {
        let name = try LocalInstallManifest(host: host, port: 1).origin.host!
        guard point.count == 65, point.first == 4 else { throw Failure.key }
        func der(_ tag: UInt8, _ bytes: Data) -> Data {
            let n = bytes.count
            if n < 128 { return Data([tag, UInt8(n)]) + bytes }
            var k = n
            var len: [UInt8] = []
            while k > 0 { len.insert(UInt8(k & 255), at: 0); k >>= 8 }
            return Data([tag, 128 | UInt8(len.count)] + len) + bytes
        }
        func seq(_ data: Data) -> Data { der(0x30, data) }
        func oid(_ bytes: [UInt8]) -> Data { der(0x06, Data(bytes)) }
        let dns = Data(name.utf8)
        let cn = seq(der(0x31, seq(oid([0x55,0x04,0x03]) + der(0x0c, dns))))
        let algorithm = seq(oid([0x2a,0x86,0x48,0xce,0x3d,0x02,0x01]) + oid([0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07]))
        let spki = seq(algorithm + der(0x03, Data([0]) + point))
        let san = seq(oid([0x55,0x1d,0x11]) + der(0x04, seq(der(0x82, dns))))
        let request = seq(oid([0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x09,0x0e]) + der(0x31, seq(san)))
        let body = seq(der(0x02, Data([0])) + cn + spki + der(0xa0, request))
        let sigAlg = seq(oid([0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x02]))
        return try seq(body + sigAlg + der(0x03, Data([0]) + sign(body)))
    }

    /// Called only with issued public DER from enrollment. Never add a new trust anchor.
    func validateAndInstall(chain: [Data]) throws -> (SecIdentity, [SecCertificate]) {
        guard (2...5).contains(chain.count), chain.allSatisfy({ (1...32768).contains($0.count) }),
              let key = try loadKey(), let expected = SecKeyCopyPublicKey(key) else { throw Failure.invalidChain }
        let certs = chain.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        guard certs.count == chain.count, let leaf = certs.first,
              let actual = SecCertificateCopyKey(leaf),
              try publicBytes(expected) == publicBytes(actual) else { throw Failure.mismatchedKey }
        let policy = SecPolicyCreateSSL(true, host as CFString)
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(certs as CFArray, policy, &trust) == errSecSuccess, let trust else { throw Failure.untrusted }
        SecTrustSetNetworkFetchAllowed(trust, false)
        guard SecTrustEvaluateWithError(trust, nil) else { throw Failure.untrusted }
        let certStatus = SecItemAdd([kSecClass as String: kSecClassCertificate, kSecValueRef as String: leaf,
            kSecAttrLabel as String: label] as CFDictionary, nil)
        guard [errSecSuccess, errSecDuplicateItem].contains(certStatus) else { throw Failure.keychain(certStatus) }
        let search: [String: Any] = [kSecClass as String: kSecClassIdentity,
            kSecReturnRef as String: true, kSecMatchLimit as String: kSecMatchLimitAll]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(search as CFDictionary, &result)
        guard status == errSecSuccess, let candidates = result as? [SecIdentity] else { throw Failure.keychain(status) }
        for identity in candidates {
            var candidate: SecCertificate?
            if SecIdentityCopyCertificate(identity, &candidate) == errSecSuccess, let candidate,
               SecCertificateCopyData(candidate) as Data == chain[0] {
                return (identity, Array(certs.dropFirst()))
            }
        }
        throw Failure.unavailable
    }
}
#endif
