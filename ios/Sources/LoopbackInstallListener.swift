#if os(iOS)
import Darwin
import Foundation
import Network
import Security

// DNS remains a strict prerequisite for the operating system's HTTPS request.
enum LocalInstallDNS {
    enum Outcome: Equatable { case local, unavailable, nonLoopback }

    static func classify(_ addresses: [[UInt8]]) -> Outcome {
        guard !addresses.isEmpty else { return .unavailable }
        let loopback: [UInt8] = [127, 0, 0, 1]
        let mapped: [UInt8] = Array(repeating: 0, count: 10) + [255, 255] + loopback
        return addresses.allSatisfy { $0 == loopback || $0 == mapped } ? .local : .nonLoopback
    }

    static func resolve(_ hostname: String) -> Outcome {
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(hostname, nil, nil, &result) == 0, let first = result else { return .unavailable }
        defer { freeaddrinfo(first) }
        var node: UnsafeMutablePointer<addrinfo>? = first
        var addresses = [[UInt8]]()
        while let current = node {
            guard let address = current.pointee.ai_addr else { return .nonLoopback }
            switch current.pointee.ai_family {
            case AF_INET where Int(current.pointee.ai_addrlen) >= MemoryLayout<sockaddr_in>.size:
                let value = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                addresses.append(withUnsafeBytes(of: value) { Array($0) })
            case AF_INET6 where Int(current.pointee.ai_addrlen) >= MemoryLayout<sockaddr_in6>.size:
                let value = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                addresses.append(withUnsafeBytes(of: value) { Array($0) })
            default: return .nonLoopback
            }
            node = current.pointee.ai_next
        }
        return classify(addresses)
    }
}

/// Private, short-lived loopback server. The owner must provision a normal
/// system-trusted TLS identity for the DNS name. This type never uploads files,
/// bundles a key, alters device trust, or accepts a non-loopback DNS answer.
final class LoopbackInstallListener: @unchecked Sendable {
    enum Failure: Error { case notLoopback, dnsUnavailable, badIdentity, notReady, unavailable, badTrust, badFile }
    private let queue = DispatchQueue(label: "org.ipawatch.install-loopback")
    private let listener: NWListener
    private let host: String
    private let signedIPA: URL
    private let bundleID: String
    private let version: String
    private let title: String
    private let fileSize: Int
    private var connections: [ObjectIdentifier: NWConnection] = [:]
    private var route: LocalInstallManifest?
    private var manifest: Data?
    private var stopped = false

    init(host: String, identity: SecIdentity, intermediates: [SecCertificate] = [], signedIPA: URL, bundleID: String, version: String, title: String) throws {
        _ = try LocalInstallManifest(host: host, port: 1)
        let size = try Self.validatedPackageSize(signedIPA)
        let candidate = intermediates.isEmpty ? sec_identity_create(identity) : sec_identity_create_with_certificates(identity, intermediates as CFArray)
        guard let tlsIdentity = candidate else { throw Failure.badIdentity }
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, tlsIdentity)
        sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions, .TLSv12)
        let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: params)
        self.host = host.lowercased()
        self.signedIPA = signedIPA
        self.bundleID = bundleID
        self.version = version
        self.title = title
        self.fileSize = size
    }

    static let maximumPackageBytes = 3 * 1024 * 1024 * 1024

    static func validatedPackageSize(_ signedIPA: URL) throws -> Int {
        guard signedIPA.isFileURL else { throw Failure.badFile }
        // Obtain fresh filesystem metadata, not URL's cached resource values.
        // lstat examines the named file itself and rejects symbolic links.
        var info = stat()
        let result = signedIPA.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { return -1 }
            return lstat(path, &info)
        }
        guard result == 0, (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG),
              info.st_size > 0, info.st_size <= Int64(maximumPackageBytes) else { throw Failure.badFile }
        return Int(info.st_size)
    }

    /// Retain the instance from a foreground coordinator until iOS has read the package.
    /// The probe uses system certificate validation and contains no IPA or credentials.
    func prepare() async throws -> URL {
        let checkedHost = host
        // A transient unavailable resolver can happen immediately after
        // changing networks. A non-loopback answer never receives a retry.
        var outcome = LocalInstallDNS.Outcome.unavailable
        for attempt in 0..<3 {
            try Task.checkCancellation()
            outcome = await Task.detached(priority: .utility) { LocalInstallDNS.resolve(checkedHost) }.value
            guard outcome == .unavailable, attempt < 2 else { break }
            try await Task.sleep(for: .milliseconds(attempt == 0 ? 500 : 1000))
        }
        try Task.checkCancellation()
        guard outcome == .local else {
            throw outcome == .unavailable ? Failure.dnsUnavailable : Failure.notLoopback
        }
        let route = try await withCheckedThrowingContinuation { (c: CheckedContinuation<LocalInstallManifest, Error>) in
            queue.async {
                guard !self.stopped, self.listener.state == .setup else { c.resume(throwing: Failure.notReady); return }
                var pending: CheckedContinuation<LocalInstallManifest, Error>? = c
                self.listener.stateUpdateHandler = { state in
                    guard let result = pending else { return }
                    switch state {
                    case .ready:
                        pending = nil
                        do {
                            guard let port = self.listener.port?.rawValue else { throw Failure.notReady }
                            let route = try LocalInstallManifest(host: self.host, port: port)
                            self.manifest = try route.encode(bundleID: self.bundleID, version: self.version, title: self.title)
                            self.route = route
                            result.resume(returning: route)
                        } catch { result.resume(throwing: error); self.shutdown() }
                    case .failed, .cancelled:
                        pending = nil
                        result.resume(throwing: Failure.unavailable)
                    default: break
                    }
                }
                self.listener.newConnectionHandler = { [weak self] conn in self?.accept(conn) }
                self.listener.start(queue: self.queue)
                self.queue.asyncAfter(deadline: .now() + 5) {
                    guard let result = pending else { return }
                    pending = nil
                    result.resume(throwing: Failure.notReady)
                    self.shutdown()
                }
                self.queue.asyncAfter(deadline: .now() + 180) { [weak self] in self?.shutdown() }
            }
        }
        do {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.timeoutIntervalForResource = 8
            cfg.httpShouldSetCookies = false
            let session = URLSession(configuration: cfg)
            defer { session.finishTasksAndInvalidate() }
            let probe = route.origin.appendingPathComponent(route.requestID.uuidString.lowercased()).appendingPathComponent("ready")
            let (data, response) = try await session.data(from: probe, delegate: NoRedirect())
            guard let http = response as? HTTPURLResponse, http.statusCode == 200, http.url == probe,
                  data == Data(route.requestID.uuidString.utf8),
                  let url = SelfUpdate.systemInstallLink(httpsManifest: route.manifestURL.absoluteString)
            else { throw Failure.badTrust }
            return url
        } catch {
            stop()
            throw error
        }
    }

    func stop() { queue.async { self.shutdown() } }

    private func shutdown() {
        guard !stopped else { return }
        stopped = true
        listener.stateUpdateHandler = nil
        listener.newConnectionHandler = nil
        listener.cancel()
        for conn in connections.values { conn.cancel() }
        connections.removeAll()
        route = nil
        manifest = nil
    }

    private func accept(_ connection: NWConnection) {
        guard !stopped, connections.count < 8,
              case let .hostPort(remote, _) = connection.endpoint, remote == "127.0.0.1"
        else { connection.cancel(); return }
        let id = ObjectIdentifier(connection)
        connections[id] = connection
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 40) { [weak self, weak connection] in
            if let connection { self?.close(connection) }
        }
        receive(connection, accumulated: Data())
    }

    private func receive(_ connection: NWConnection, accumulated: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] chunk, _, complete, error in
            guard let self, error == nil, let chunk else { connection.cancel(); return }
            let data = accumulated + chunk
            guard data.count <= 8192 else { self.close(connection); return }
            if let end = data.range(of: Data([13, 10, 13, 10])) {
                guard end.upperBound == data.endIndex, let text = String(data: data[..<end.lowerBound], encoding: .utf8)
                else { self.close(connection); return }
                self.respond(connection, header: text)
            } else if !complete {
                self.receive(connection, accumulated: data)
            } else { self.close(connection) }
        }
    }

    private func respond(_ conn: NWConnection, header: String) {
        let lines = header.components(separatedBy: "\r\n")
        let request = (lines.first ?? "").split(separator: " ")
        guard let route, request.count == 3, ["GET", "HEAD"].contains(String(request[0])),
              request[2] == "HTTP/1.1", let manifest else { close(conn); return }
        let fields: [(String, String)] = lines.dropFirst().compactMap { line in
            guard let i = line.firstIndex(of: ":") else { return nil }
            return (line[..<i].lowercased(), line[line.index(after: i)...].trimmingCharacters(in: .whitespaces))
        }
        guard fields.count == lines.count - 1,
              fields.filter({ $0.0 == "host" }).map({ $0.1.lowercased() }) == [route.authority],
              !fields.contains(where: { ["transfer-encoding", "content-length"].contains($0.0) })
        else { close(conn); return }
        let head = request[0] == "HEAD"
        switch request[1] {
        case Substring(route.probePath): sendBytes(conn, content: Data(route.requestID.uuidString.utf8), type: "text/plain", head: head)
        case Substring(route.manifestPath): sendBytes(conn, content: manifest, type: "text/xml", head: head)
        case Substring(route.packagePath):
            let ranges = fields.filter { $0.0 == "range" }.map(\.1)
            guard ranges.count <= 1 else { close(conn); return }
            let selection: Range<Int>
            if let range = ranges.first {
                guard let parsed = Self.range(range, count: fileSize) else {
                    sendBytes(conn, content: Data(), type: "text/plain", head: head,
                              status: "416 Range Not Satisfiable", extra: "Content-Range: bytes */\(fileSize)\r\n")
                    return
                }
                selection = parsed
            } else { selection = 0..<fileSize }
            let extra = "Accept-Ranges: bytes\r\n" + (ranges.isEmpty ? "" : "Content-Range: bytes \(selection.lowerBound)-\(selection.upperBound - 1)/\(fileSize)\r\n")
            let response = Self.headers(size: selection.count, type: "application/octet-stream",
                                        status: ranges.isEmpty ? "200 OK" : "206 Partial Content", extra: extra)
            if head {
                conn.send(content: response, completion: .contentProcessed { [weak self] _ in self?.close(conn) })
            } else {
                do {
                    let handle = try FileHandle(forReadingFrom: signedIPA)
                    try handle.seek(toOffset: UInt64(selection.lowerBound))
                    conn.send(content: response, completion: .contentProcessed { [weak self] error in
                        guard error == nil, let self else { try? handle.close(); conn.cancel(); return }
                        self.stream(conn, handle: handle, remaining: selection.count)
                    })
                } catch { close(conn) }
            }
        default: sendBytes(conn, content: Data(), type: "text/plain", head: head, status: "404 Not Found")
        }
    }

    static func range(_ field: String, count: Int) -> Range<Int>? {
        guard count > 0, field.hasPrefix("bytes=") else { return nil }
        let pair = field.dropFirst(6).split(separator: "-", omittingEmptySubsequences: false)
        guard pair.count == 2,
              pair.allSatisfy({ $0.utf8.allSatisfy { (48...57).contains($0) } }) else { return nil }
        if pair[0].isEmpty, let tail = Int(pair[1]), tail > 0 { return max(0, count - tail)..<count }
        guard let start = Int(pair[0]), start < count else { return nil }
        if pair[1].isEmpty { return start..<count }
        guard let end = Int(pair[1]), end >= start else { return nil }
        return start..<(min(end, count - 1) + 1)
    }

    private static func headers(size: Int, type: String, status: String, extra: String) -> Data {
        Data("HTTP/1.1 \(status)\r\nContent-Type: \(type)\r\nContent-Length: \(size)\r\nConnection: close\r\nCache-Control: no-store\r\n\(extra)\r\n".utf8)
    }
    private func sendBytes(_ conn: NWConnection, content: Data, type: String, head: Bool,
                           status: String = "200 OK", extra: String = "") {
        let wire = Self.headers(size: content.count, type: type, status: status, extra: extra) + (head ? Data() : content)
        conn.send(content: wire, completion: .contentProcessed { [weak self] _ in self?.close(conn) })
    }
    private func stream(_ conn: NWConnection, handle: FileHandle, remaining: Int) {
        guard remaining > 0, let chunk = try? handle.read(upToCount: min(remaining, 65_536)), !chunk.isEmpty
        else { try? handle.close(); close(conn); return }
        conn.send(content: chunk, completion: .contentProcessed { [weak self] error in
            guard error == nil, let self else { try? handle.close(); conn.cancel(); return }
            self.stream(conn, handle: handle, remaining: remaining - chunk.count)
        })
    }
    private func close(_ conn: NWConnection) {
        connections.removeValue(forKey: ObjectIdentifier(conn))
        conn.cancel()
    }
    private final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                        completionHandler: @escaping @Sendable (URLRequest?) -> Void) { completionHandler(nil) }
    }
}
#endif
