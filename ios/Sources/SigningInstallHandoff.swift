#if IPA_WATCH_LOCAL_SIGNING
import Foundation

/// Operator-managed private HTTPS delivery for an already signed app.
/// The iOS installer, not IPA Watch, verifies the signature and provisioning.
struct SigningInstallHandoff {
    private struct Ticket: Decodable { let id: String }
    private let origin: URL
    var host: String { origin.host ?? "" }

    static var configured: Self? {
        guard let address = Bundle.main.object(forInfoDictionaryKey: "IPAWatchInstallHost") as? String
        else { return nil }
        return Self(address: address)
    }

    init?(address: String) {
        guard let parts = URLComponents(string: address),
              parts.scheme == "https", let host = parts.host, !host.isEmpty,
              parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
              parts.path.isEmpty || parts.path == "/", parts.port == nil || parts.port == 443,
              let url = parts.url else { return nil }
        self.origin = url
    }

    func installURL(ticket: String) -> URL? {
        guard ticket.utf8.count == 43, ticket.utf8.allSatisfy({
            (48...57).contains($0) || (65...90).contains($0) ||
            (97...122).contains($0) || $0 == 45 || $0 == 95
        }) else { return nil }
        let manifest = origin.appendingPathComponent("v1/install")
            .appendingPathComponent(ticket).appendingPathComponent("manifest.plist")
        return SelfUpdate.systemInstallLink(httpsManifest: manifest.absoluteString)
    }

    func prepare(signedIPA: URL) async throws -> URL {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.timeoutIntervalForResource = 180
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }
        let target = origin.appendingPathComponent("v1/install")
        var request = URLRequest(url: target)
        request.httpMethod = "POST"
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let (body, result) = try await session.upload(for: request, fromFile: signedIPA, delegate: NoRedirect())
        guard let response = result as? HTTPURLResponse, response.statusCode == 201, response.url == target,
              body.count <= 4096, let ticket = try? JSONDecoder().decode(Ticket.self, from: body),
              let url = installURL(ticket: ticket.id) else { throw URLError(.badServerResponse) }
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
