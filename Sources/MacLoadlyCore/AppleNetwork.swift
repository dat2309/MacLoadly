import Darwin
import Foundation
import Security

public enum AnisetteServer: String, CaseIterable, Codable, Sendable {
    case stikStore = "ani.stikstore.app"
    case jkcoxson = "mac-ani.jkcoxson.com"
    case sideStore = "new.ani.sidestore.io"

    public var name: String {
        switch self {
        case .stikStore: return "StikStore (Mac)"
        case .jkcoxson: return "jkcoxson (Mac)"
        case .sideStore: return "SideStore (New)"
        }
    }

    var endpoint: String { "https://" + rawValue }
    var cachePath: String {
        // The original cache belongs exclusively to jkcoxson.
        self == .jkcoxson ? "anisette/remote-v3.json" : "anisette/\(rawValue)-v3.json"
    }
}

public enum AppleNetwork {

    public struct Request: Decodable, Sendable {
        public let url: String
        public let method: String
        public let headers: [String: String]
        public let body: Data?
        public let timeout: TimeInterval
    }

    public struct Reply: Encodable, Sendable {
        public let status: Int
        public let headers: [String: String]
        public let body: Data
    }

    public struct Failure: LocalizedError, Encodable {
        public enum Kind: String, Encodable { case policy, connection, tls, timeout }
        public let kind: Kind
        public let message: String
        public var errorDescription: String? { message }
    }

    struct Route: Sendable {
        let url: URL
        let host: String
        let method: String
        let path: String
    }

    private static let appleRoutes: [String: String] = [
        "/auth": "GET",
        "/auth/verify/phone": "PUT",
        "/auth/verify/phone/securitycode": "POST",
        "/grandslam/GsService2": "POST",
        "/auth/verify/trusteddevice": "GET",
        "/grandslam/GsService2/validate": "GET",
        "/grandslam/MidService/startMachineProvisioning": "POST",
        "/grandslam/MidService/finishMachineProvisioning": "POST"
    ]
    private static let developerHost = "developerservices2.apple.com"
    private static let developerPrefix = "/services/QH65B2/"
    private static let developerActions: Set<String> = [
        "listTeams.action", "ios/listDevices.action", "ios/addDevice.action",
        "ios/listAllDevelopmentCerts.action", "ios/submitDevelopmentCSR.action",
        "ios/revokeDevelopmentCert.action", "ios/listAppIds.action", "ios/addAppId.action",
        "ios/downloadTeamProvisioningProfile.action"
    ]
    private static let blockedHeaders: Set<String> = ["authorization", "cookie", "security-code", "proxy-authorization"]
    // URLSession calculates the routing and framing headers from the approved URL and body.
    private static let transportHeaders: Set<String> = [
        "host", "connection", "content-length", "transfer-encoding", "proxy-connection", "accept-encoding"
    ]

    public static func send(_ request: Request, caBundle: URL, auditFile: URL) async throws -> Reply {
        let route: Route
        do {
            route = try validate(request)
        } catch {
            try audit("blocked", in: auditFile)
            throw error
        }

        try audit("allowed", route: route, in: auditFile)
        let delegate = try TrustDelegate(caBundle: caBundle, host: route.host) { metrics in
            recordSMSMetrics(metrics, route: route, in: auditFile)
        }
        var wire = URLRequest(url: route.url, timeoutInterval: request.timeout)
        wire.httpMethod = route.method
        wire.httpBody = request.body
        for (name, value) in request.headers where !transportHeaders.contains(name.lowercased()) {
            wire.setValue(value, forHTTPHeaderField: name)
        }
        let session = URLSession(configuration: configuration(timeout: request.timeout), delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await session.data(for: wire)
        } catch let error as URLError {
            if error.code == .timedOut { throw Failure(kind: .timeout, message: "Kết nối Apple hoặc anisette đã hết thời gian chờ.") }
            if delegate.rejectedTrust || [
                .secureConnectionFailed, .serverCertificateHasBadDate, .serverCertificateUntrusted,
                .serverCertificateHasUnknownRoot, .serverCertificateNotYetValid
            ].contains(error.code) {
                throw Failure(kind: .tls, message: "Không xác minh được kết nối TLS tới Apple hoặc anisette.")
            }
            throw Failure(kind: .connection, message: "Không kết nối được tới dịch vụ Apple hoặc anisette.")
        }
        guard let http = response as? HTTPURLResponse else {
            throw Failure(kind: .connection, message: "Dịch vụ trả phản hồi HTTP không hợp lệ.")
        }
        if route.host == "gsa.apple.com", route.path == "/grandslam/GsService2" {
            // Record the result separately from the preflight policy decision, never the login payload.
            try? audit("login_http", route: route, in: auditFile, details: ["status": http.statusCode])
        }
        guard !(300..<400).contains(http.statusCode) else {
            throw Failure(kind: .policy, message: "Đã chặn chuyển hướng HTTP để bảo vệ thông tin đăng nhập.")
        }
        var headers: [String: String] = [:]
        for (name, value) in http.allHeaderFields {
            if let name = name as? String, let value = value as? String { headers[name] = value }
        }
        return Reply(status: http.statusCode, headers: headers, body: data)
    }

    static func provisioningSocket(server: AnisetteServer, caBundle: URL, auditFile: URL) throws -> AnisetteSocket {
        let anisetteHost = server.rawValue
        guard let url = URL(string: "wss://" + anisetteHost + "/v3/provisioning_session") else {
            throw Failure(kind: .policy, message: "Địa chỉ dịch vụ provisioning không hợp lệ.")
        }
        try audit("allowed", route: Route(url: url, host: anisetteHost, method: "WSS", path: url.path), in: auditFile)
        let delegate = try TrustDelegate(caBundle: caBundle, host: anisetteHost)
        let session = URLSession(configuration: configuration(timeout: 90), delegate: delegate, delegateQueue: nil)
        var request = URLRequest(url: url, timeoutInterval: 20)
        request.setValue("EmLoad", forHTTPHeaderField: "User-Agent")
        let task = session.webSocketTask(with: request)
        task.maximumMessageSize = 8_192 * 4
        task.resume()
        return FoundationAnisetteSocket(session: session, task: task)
    }

    static func validateAnisetteMessage(_ text: String) throws {
        let failure = Failure(kind: .policy, message: "Đã chặn payload WebSocket ngoài giao thức provisioning.")
        guard let fields = try? JSONDecoder().decode([String: String].self, from: Data(text.utf8)),
              [Set(["identifier"]), Set(["spim"]), Set(["ptm", "tk"])].contains(Set(fields.keys)),
              fields.values.allSatisfy({ $0.range(of: #"\A[A-Za-z0-9+/=]{1,8192}\z"#, options: .regularExpression) != nil }) else {
            throw failure
        }
    }

    private static func configuration(timeout: TimeInterval) -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.connectionProxyDictionary = [
            "HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0,
            "ProxyAutoConfigEnable": 0, "ProxyAutoDiscoveryEnable": 0
        ]
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout
        return configuration
    }

    static func validate(_ request: Request) throws -> Route {
        guard request.timeout.isFinite, request.timeout > 0,
              let parts = URLComponents(string: request.url), parts.scheme?.lowercased() == "https",
              let host = parts.host?.lowercased(), parts.user == nil, parts.password == nil, parts.fragment == nil,
              parts.port == nil || parts.port == 443, let url = parts.url else {
            throw Failure(kind: .policy, message: "Đã chặn kết nối không đáp ứng chính sách HTTPS.")
        }
        let method = request.method.uppercased()
        let path = parts.percentEncodedPath
        let hasQuery = parts.percentEncodedQuery?.isEmpty == false
        let blocked = Failure(kind: .policy, message: "Đã chặn địa chỉ hoặc API ngoài danh sách được phép.")
        switch host {
        case "gsa.apple.com":
            guard appleRoutes[path] == method && !hasQuery else { throw blocked }
        case developerHost:
            guard method == "POST", path.hasPrefix(developerPrefix),
                  developerActions.contains(String(path.dropFirst(developerPrefix.count))) else { throw blocked }
            if hasQuery {
                let fields = parts.queryItems ?? []
                guard fields.count == 1, fields[0].name == "clientId", fields[0].value == "XABBG36SBA" else {
                    throw blocked
                }
            }
        case _ where AnisetteServer(rawValue: host) != nil:
            guard !hasQuery else { throw blocked }
            let required: Set<String>
            switch (method, path) {
            case ("GET", "/v3/client_info"): required = []
            case ("POST", "/v3/get_headers"): required = ["identifier", "adi_pb"]
            default: throw blocked
            }
            try validateAnisetteHeaders(request.headers, body: request.body, required: required)
        default:
            throw blocked
        }
        return Route(url: url, host: host, method: method, path: path)
    }

    private static func validateAnisetteHeaders(
        _ headers: [String: String], body: Data?, required: Set<String>
    ) throws {
        for name in headers.keys.map({ $0.lowercased() }) {
            if blockedHeaders.contains(name) || name.hasPrefix("x-apple-") || name.hasPrefix("x-mme-") {
                throw Failure(kind: .policy, message: "Đã chặn gửi header đăng nhập Apple tới dịch vụ anisette.")
            }
        }
        let invalid = Failure(kind: .policy, message: "Đã chặn payload anisette ngoài định dạng được phép.")
        let fields: [String: String]
        if let body, !body.isEmpty {
            guard let decoded = try? JSONDecoder().decode([String: String].self, from: body) else { throw invalid }
            fields = decoded
        } else {
            fields = [:]
        }
        guard Set(fields.keys) == required else { throw invalid }
        for (key, value) in fields {
            guard let bytes = Data(base64Encoded: value), !bytes.isEmpty, bytes.count <= 65_536,
                  key != "identifier" || bytes.count == 16 else { throw invalid }
        }
    }

    private static func recordSMSMetrics(_ metrics: URLSessionTaskMetrics, route: Route, in file: URL) {
        guard route.host == "gsa.apple.com", route.path == "/auth" || route.path == "/auth/verify/phone" else { return }
        let requests = metrics.transactionMetrics.filter { $0.requestStartDate != nil }
        let details: [String: Any] = [
            "started_at": metrics.taskInterval.start.timeIntervalSince1970,
            "requests_started": requests.count,
            "requests_with_body": requests.filter { $0.countOfRequestBodyBytesSent > 0 }.count,
            "http_statuses": requests.compactMap { ($0.response as? HTTPURLResponse)?.statusCode }
        ]
        try? audit("sms_http", route: route, in: file, details: details)
    }

    private static let auditSizeLimit: off_t = 5 * 1_048_576

    private static func audit(_ event: String, route: Route? = nil, in file: URL, details: [String: Any] = [:]) throws {
        var info = stat()
        if lstat(file.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size >= auditSizeLimit {
            rename(file.path, file.path + ".1")
        }
        let descriptor = open(file.path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw Failure(kind: .policy, message: "Không ghi được nhật ký kết nối.") }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var entry: [String: Any] = ["event": event, "host": NSNull(), "method": NSNull(), "path": NSNull()]
        if let route {
            entry["host"] = route.host
            entry["method"] = route.method
            entry["path"] = route.path
        }
        entry.merge(details) { existing, _ in existing }
        let record = try JSONSerialization.data(withJSONObject: entry) + Data([0x0A])
        try handle.write(contentsOf: record)
        try handle.close()
    }
}

private struct FoundationAnisetteSocket: AnisetteSocket {
    let session: URLSession
    let task: URLSessionWebSocketTask

    func send(_ text: String) async throws {
        try await task.send(.string(text))
    }

    func receive(timeout: TimeInterval) async throws -> String {
        try await withThrowingTaskGroup(of: String.self) { group in
            group.addTask {
                guard case .string(let text) = try await task.receive() else {
                    throw AppleNetwork.Failure(kind: .connection, message: "Phản hồi WebSocket provisioning không hợp lệ.")
                }
                return text
            }
            group.addTask {
                try await Task.sleep(for: .seconds(timeout))
                task.cancel()
                throw AppleNetwork.Failure(kind: .timeout, message: "Kết nối provisioning đã hết thời gian chờ.")
            }
            defer { group.cancelAll() }
            guard let text = try await group.next() else {
                throw AppleNetwork.Failure(kind: .connection, message: "Dịch vụ provisioning đã đóng kết nối.")
            }
            return text
        }
    }

    func close() {
        task.cancel(with: .normalClosure, reason: nil)
        session.invalidateAndCancel()
    }
}

private final class TrustDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let host: String
    private let anchors: CFArray
    private let recordMetrics: ((URLSessionTaskMetrics) -> Void)?
    private let lock = NSLock()
    private var failedTrust = false

    var rejectedTrust: Bool {
        lock.lock()
        defer { lock.unlock() }
        return failedTrust
    }

    init(caBundle: URL, host: String, recordMetrics: ((URLSessionTaskMetrics) -> Void)? = nil) throws {
        self.host = host
        self.recordMetrics = recordMetrics
        var systemRoots: CFArray?
        guard SecTrustCopyAnchorCertificates(&systemRoots) == errSecSuccess,
              let anchors = systemRoots as? [SecCertificate], !anchors.isEmpty else {
            throw AppleNetwork.Failure(kind: .tls, message: "Không đọc được CA hệ thống của macOS.")
        }
        if AnisetteServer(rawValue: host) != nil {
            self.anchors = anchors as CFArray
            return
        }
        let pem = try String(contentsOf: caBundle, encoding: .ascii)
        let certs = pem.components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst().compactMap { section in
            guard let end = section.range(of: "-----END CERTIFICATE-----"),
                  let bytes = Data(base64Encoded: String(section[..<end.lowerBound]), options: .ignoreUnknownCharacters) else {
                return nil as SecCertificate?
            }
            return SecCertificateCreateWithData(nil, bytes as CFData)
        }
        guard !certs.isEmpty else {
            throw AppleNetwork.Failure(kind: .tls, message: "Gói chứng chỉ TLS của MacLoadly không hợp lệ.")
        }
        self.anchors = (anchors + certs) as CFArray
    }

    func urlSession(
        _ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        let protection = challenge.protectionSpace
        guard protection.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              protection.host.lowercased() == host,
              let trust = protection.serverTrust,
              SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, host as CFString)) == errSecSuccess,
              SecTrustSetAnchorCertificates(trust, anchors) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
              SecTrustEvaluateWithError(trust, nil) else {
            lock.lock()
            failedTrust = true
            lock.unlock()
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        recordMetrics?(metrics)
    }
}
