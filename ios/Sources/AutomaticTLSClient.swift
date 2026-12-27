#if os(iOS) && IPA_WATCH_AUTOMATIC_TLS
import Foundation
import Security

/// Sends only the public CSR and a scoped, anonymous enrollment token.
/// Use only against a deployed and verified project-owned HTTPS broker.
struct AutomaticTLSClient {
    enum Failure: Error { case configuration, malformed, unauthorized, throttled, timeout, network }
    let service: URL
    let zone: String

    struct Installation: Codable, Sendable {
        let installation_id: String
        let hostname: String
        let enrollment_token: String
    }

    struct Order: Codable {
        let order_id: String?
        let status: String
        let chain_der: [Data]?
    }

    private struct Request: Encodable { let csr_der: Data }
    private struct Empty: Encodable {}

    init(service: URL, zone: String) throws {
        guard let parts = URLComponents(url: service, resolvingAgainstBaseURL: false),
              parts.scheme == "https", let h = parts.host, h.contains("."),
              parts.user == nil, parts.password == nil, parts.port == nil, parts.query == nil,
              parts.fragment == nil, parts.path.isEmpty || parts.path == "/" else { throw Failure.configuration }
        let z = try LocalInstallManifest(host: zone, port: 1).origin.host!
        if h == z || h.hasSuffix("." + z) { throw Failure.configuration }
        self.service = service
        self.zone = z
    }

    private static func safeToken(_ s: String, size: ClosedRange<Int>) -> Bool {
        size.contains(s.utf8.count) && s.utf8.allSatisfy {
            (65...90).contains($0) || (97...122).contains($0) ||
            (48...57).contains($0) || $0 == 45 || $0 == 95
        }
    }

    func valid(_ item: Installation) -> Bool {
        let suffix = "." + zone
        guard item.hostname.hasSuffix(suffix), Self.safeToken(item.installation_id, size: 20...80),
              Self.safeToken(item.enrollment_token, size: 32...152) else { return false }
        let label = item.hostname.dropLast(suffix.count)
        return label.utf8.count == 32 && label.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    func allocate(admission: String? = nil) async throws -> Installation {
        if let admission, !Self.safeToken(admission, size: 32...152) { throw Failure.malformed }
        let (body, _) = try await send("POST", ["v1", "installations"], token: admission,
                                       body: JSONEncoder().encode(Empty()), idempotency: nil)
        let installation = try JSONDecoder().decode(Installation.self, from: body)
        guard valid(installation) else { throw Failure.malformed }
        return installation
    }

    func request(_ installation: Installation, publicCSR: Data, idempotencyKey: String) async throws -> [Data] {
        guard valid(installation), (200...4096).contains(publicCSR.count),
              Self.safeToken(idempotencyKey, size: 20...64) else { throw Failure.malformed }
        let segments = ["v1", "installations", installation.installation_id, "orders"]
        let (body, initialDelay) = try await send("POST", segments, token: installation.enrollment_token,
            body: JSONEncoder().encode(Request(csr_der: publicCSR)), idempotency: idempotencyKey)
        var order = try JSONDecoder().decode(Order.self, from: body)
        if let chain = try result(order) { return chain }
        guard let job = order.order_id, Self.safeToken(job, size: 20...80) else { throw Failure.malformed }
        let end = ContinuousClock.now + .seconds(100)
        var delay = initialDelay
        while ContinuousClock.now + .seconds(delay) < end {
            try await Task.sleep(for: .seconds(delay))
            let (bytes, next) = try await send("GET", segments + [job], token: installation.enrollment_token,
                                               body: nil, idempotency: nil)
            order = try JSONDecoder().decode(Order.self, from: bytes)
            guard order.order_id == job else { throw Failure.malformed }
            if let chain = try result(order) { return chain }
            delay = next
        }
        throw Failure.timeout
    }

    private func result(_ order: Order) throws -> [Data]? {
        if order.status == "pending" && order.chain_der == nil { return nil }
        guard order.status == "issued", let chain = order.chain_der, (2...5).contains(chain.count),
              chain.allSatisfy({ (1...32768).contains($0.count) }) else { throw Failure.malformed }
        return chain
    }

    private func send(_ method: String, _ path: [String], token: String?, body: Data?,
                      idempotency: String?) async throws -> (Data, Int) {
        let endpoint = path.reduce(service) { $0.appendingPathComponent($1, isDirectory: false) }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 15
        cfg.timeoutIntervalForResource = 25
        cfg.httpShouldSetCookies = false
        cfg.urlCache = nil
        let session = URLSession(configuration: cfg, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: endpoint)
        request.httpMethod = method
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if body != nil { request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        if let token { request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization") }
        if let idempotency { request.setValue(idempotency, forHTTPHeaderField: "Idempotency-Key") }

        let (bytes, response) = try await session.bytes(for: request)
        guard let status = response as? HTTPURLResponse, status.url == endpoint else { throw Failure.network }
        if status.statusCode == 401 || status.statusCode == 403 { throw Failure.unauthorized }
        if status.statusCode == 429 { throw Failure.throttled }
        guard status.statusCode == 200 || status.statusCode == 201 || status.statusCode == 202,
              response.mimeType?.lowercased() == "application/json",
              response.expectedContentLength <= 222_000 else { throw Failure.network }
        let delay = status.value(forHTTPHeaderField: "Retry-After").flatMap(Int.init) ?? 5
        guard delay <= 120 else { throw Failure.throttled }
        var json = Data()
        for try await byte in bytes {
            guard json.count < 222_000 else { throw Failure.malformed }
            json.append(byte)
        }
        return (json, max(3, delay))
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
