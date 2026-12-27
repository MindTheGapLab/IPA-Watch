import Foundation

struct LocalInstallManifest {
    enum Invalid: Error { case host, asset, metadata }
    let origin: URL
    let requestID: UUID

    init(host: String, port: UInt16, requestID: UUID = UUID()) throws {
        // The issuer provisions a developer-controlled DNS name, never an arbitrary
        // download URL, a user-supplied manifest, or the name of another service.
        let dns = host.lowercased()
        let labels = dns.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, dns.utf8.count <= 253, port != 0,
              labels.allSatisfy({ label in
                  (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" &&
                  label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
              }),
              let tld = labels.last, tld.utf8.contains(where: { (97...122).contains($0) }),
              !dns.hasSuffix(".localhost"), !dns.hasSuffix(".local") else { throw Invalid.host }
        var components = URLComponents()
        components.scheme = "https"
        components.host = dns
        components.port = Int(port)
        guard let base = components.url else { throw Invalid.host }
        self.origin = base
        self.requestID = requestID
    }

    var prefix: String { "/" + requestID.uuidString.lowercased() }
    var manifestPath: String { prefix + "/manifest.plist" }
    var packagePath: String { prefix + "/app.ipa" }
    var probePath: String { prefix + "/ready" }
    var authority: String { "\(origin.host!):\(origin.port!)" }
    var manifestURL: URL { origin.appendingPathComponent(requestID.uuidString.lowercased()).appendingPathComponent("manifest.plist") }

    func encode(bundleID: String, version: String, title: String) throws -> Data {
        guard !bundleID.isEmpty, !version.isEmpty, !title.isEmpty,
              bundleID.utf8.count <= 255, version.utf8.count <= 64, title.utf8.count <= 512,
              bundleID.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) ||
                                      (48...57).contains($0) || $0 == 45 || $0 == 46 }),
              !bundleID.hasPrefix("."), !bundleID.hasSuffix("."), !bundleID.contains(".."),
              !version.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              !title.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
        else { throw Invalid.metadata }
        let package = origin.appendingPathComponent(requestID.uuidString.lowercased()).appendingPathComponent("app.ipa").absoluteString
        let item: [String: Any] = [
            "assets": [["kind": "software-package", "url": package]],
            "metadata": ["bundle-identifier": bundleID, "bundle-version": version, "kind": "software", "title": title]
        ]
        return try PropertyListSerialization.data(fromPropertyList: ["items": [item]], format: .xml, options: 0)
    }
}
