#if os(iOS) && IPA_WATCH_SAVED_INSTALL_TLS
import Foundation

/// Narrows a normally trusted TLS leaf to one exact DNS name. This is not a
/// certificate validator: the caller must independently use SecTrust with
/// the normal TLS trust anchors and check the device's public key.
enum AutomaticCertificateName {
    private struct Invalid: Error {}
    private struct DER {
        let bytes: [UInt8]
        let end: Int
        var index: Int

        init(_ bytes: [UInt8], _ range: Range<Int>) {
            self.bytes = bytes
            end = range.upperBound
            index = range.lowerBound
        }

        var done: Bool { index == end }
        var nextTag: UInt8? { index < end ? bytes[index] : nil }

        mutating func field(_ required: UInt8? = nil) throws -> (UInt8, Range<Int>) {
            guard index + 2 <= end else { throw Invalid() }
            let tag = bytes[index]
            let first = Int(bytes[index + 1])
            index += 2
            guard tag & 31 != 31, required.map({ $0 == tag }) ?? true else { throw Invalid() }
            var length = first
            if first >= 128 {
                let count = first & 127
                guard (1...3).contains(count), index + count <= end,
                      bytes[index] != 0 else { throw Invalid() }
                length = 0
                for _ in 0..<count {
                    length = (length << 8) | Int(bytes[index])
                    index += 1
                }
                guard length >= 128 else { throw Invalid() }
            }
            guard length <= end - index else { throw Invalid() }
            let contents = index..<(index + length)
            index += length
            return (tag, contents)
        }
    }

    static func matches(_ certificate: Data, hostname: String) -> Bool {
        guard (1...32_768).contains(certificate.count), !hostname.isEmpty,
              hostname.utf8.allSatisfy({ (97...122).contains($0) ||
                  (48...57).contains($0) || $0 == 45 || $0 == 46 }) else { return false }
        return (try? containsExactSAN(Array(certificate), Array(hostname.utf8))) ?? false
    }

    private static func containsExactSAN(_ bytes: [UInt8], _ host: [UInt8]) throws -> Bool {
        var cert = DER(bytes, bytes.startIndex..<bytes.endIndex)
        let encoded = try cert.field(0x30).1
        guard cert.done else { return false }
        var outer = DER(bytes, encoded)
        let tbs = try outer.field(0x30).1
        _ = try outer.field(0x30)
        _ = try outer.field(0x03)
        guard outer.done else { return false }

        var body = DER(bytes, tbs)
        // Explicit version, then serial, signature, issuer, validity, subject,
        // and subjectPublicKeyInfo in the RFC 5280 TBSCertificate sequence.
        if body.nextTag == 0xa0 { _ = try body.field(0xa0) }
        for tag in [UInt8(0x02), 0x30, 0x30, 0x30, 0x30, 0x30] { _ = try body.field(tag) }
        if body.nextTag == 0x81 { _ = try body.field(0x81) }
        if body.nextTag == 0x82 { _ = try body.field(0x82) }
        let encodedExtensions = try body.field(0xa3).1
        guard body.done else { return false }
        var wrapper = DER(bytes, encodedExtensions)
        let seq = try wrapper.field(0x30).1
        guard wrapper.done else { return false }

        var entries = DER(bytes, seq)
        var found = false
        while !entries.done {
            let entry = try entries.field(0x30).1
            var extensionDER = DER(bytes, entry)
            let oid = try extensionDER.field(0x06).1
            if extensionDER.nextTag == 0x01 { _ = try extensionDER.field(0x01) }
            let value = try extensionDER.field(0x04).1
            guard extensionDER.done else { return false }
            guard bytes[oid].elementsEqual([0x55, 0x1d, 0x11]) else { continue }
            guard !found else { return false }
            found = true
            var extensions = DER(bytes, value)
            let names = try extensions.field(0x30).1
            guard extensions.done else { return false }
            var san = DER(bytes, names)
            let dnsName = try san.field(0x82).1
            guard san.done, bytes[dnsName].elementsEqual(host) else { return false }
        }
        return found
    }
}
#endif
