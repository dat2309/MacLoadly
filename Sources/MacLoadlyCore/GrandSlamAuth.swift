import CommonCrypto
import CryptoKit
import Foundation

public struct GrandSlamAuth {
    public struct Command: Decodable, Sendable {
        enum Operation: String, Decodable, Sendable { case authenticate, appToken }
        let operation: Operation
        let email: String?
        let password: String?
        let context: Data?
        let headers: [String: String]
        let userAgent: String?
    }

    public struct Result: Encodable, Sendable {
        let payload: Data
        var challenge: String?
    }

    enum Step: String {
        case start = "init", complete, appToken = "apptokens"
    }

    struct ServiceUnavailable: LocalizedError {
        let step: Step
        let retryAfter: Int?

        init(step: Step, headers: [String: String], now: Date = Date()) {
            self.step = step
            guard let value = headers.first(where: { $0.key.caseInsensitiveCompare("Retry-After") == .orderedSame })?
                .value.trimmingCharacters(in: .whitespacesAndNewlines) else {
                retryAfter = nil
                return
            }
            if let seconds = Int(value), seconds >= 0 {
                retryAfter = seconds
            } else {
                let formatter = DateFormatter()
                formatter.locale = Locale(identifier: "en_US_POSIX")
                formatter.timeZone = TimeZone(secondsFromGMT: 0)
                formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss 'GMT'"
                retryAfter = formatter.date(from: value).map { max(0, Int(ceil($0.timeIntervalSince(now)))) }
            }
        }

        var errorDescription: String? {
            let operation: String
            switch step {
            case .start: operation = "khởi tạo phiên đăng nhập"
            case .complete: operation = "xác thực tài khoản"
            case .appToken: operation = "cấp phiên cho MacLoadly"
            }
            let wait = retryAfter.flatMap { $0 > 0 ? "sau \($0) giây" : nil } ?? "sau vài phút"
            return "Apple tạm thời không thể \(operation) (HTTP 503). Hãy thử lại \(wait)."
        }
    }

    private static let endpoint = "https://gsa.apple.com/grandslam/GsService2"
    private static let app = "com.apple.gs.xcode.auth"
    private let send: (AppleNetwork.Request) async throws -> AppleNetwork.Reply
    private let testSecret: Data?

    public init(caBundle: URL, auditFile: URL) {
        self.init(send: { try await AppleNetwork.send($0, caBundle: caBundle, auditFile: auditFile) })
    }

    init(send: @escaping (AppleNetwork.Request) async throws -> AppleNetwork.Reply, testSecret: Data? = nil) {
        self.send = send
        self.testSecret = testSecret
    }

    public func run(_ command: Command) async throws -> Result {
        switch command.operation {
        case .authenticate:
            guard let email = command.email, let password = command.password else { throw AuthError.invalid }
            return try await authenticate(email: email, password: password, command: command)
        case .appToken:
            guard let context = command.context else { throw AuthError.invalid }
            let session = try Self.plist(context)
            return try await appToken(session, command: command)
        }
    }

    private func authenticate(email: String, password: String, command: Command) async throws -> Result {
        let srp = try SecureRemotePassword(username: email, testSecret: testSecret)
        let initial = try await exchange(.start, ["A2k": srp.publicKey, "ps": ["s2k", "s2k_fo"],
                                                  "u": email], command: command)
        guard let salt = initial["s"] as? Data, let rounds = initial["i"] as? UInt32,
              let serverKey = initial["B"] as? Data, let continuation = initial["c"] else {
            throw AuthError.invalid
        }
        let format: String
        if let advertised = initial["sp"] {
            guard let value = advertised as? String else { throw AuthError.invalid }
            format = value
        } else {
            format = "s2k"
        }
        let proof = try srp.respond(salt: salt, serverPublic: serverKey, password: password, rounds: rounds, format: format)
        let completed = try await exchange(.complete, ["c": continuation, "M1": proof.client, "u": email],
                                           command: command)
        guard let serverProof = completed["M2"] as? Data, let encrypted = completed["spd"] as? Data else { throw AuthError.invalid }
        let key = try proof.verify(serverProof)
        let session = try Self.decryptSession(encrypted, key: key)
        let advertisedChallenge = (completed["Status"] as? [String: Any])?["au"]
        let challenge = advertisedChallenge as? String
        if advertisedChallenge != nil, challenge == nil { throw AuthError.invalid }
        return Result(payload: try Self.serialize(session, format: .binary), challenge: challenge)
    }

    private func appToken(_ session: [String: Any], command: Command) async throws -> Result {
        let key: Data
        if let native = session["sk"] as? Data {
            key = native
        } else if let encoded = session["sk"] as? String, let decoded = Data(base64Encoded: encoded) {
            key = decoded
        } else {
            throw AuthError.invalid
        }
        guard let adsid = session["adsid"] as? String, let continuation = session["c"],
              let identityToken = session["GsIdmsToken"] else { throw AuthError.invalid }
        let checksum = Self.hmac(Data(("apptokens" + adsid + Self.app).utf8), key: key)
        let result = try await exchange(.appToken, ["u": adsid, "app": [Self.app], "c": continuation,
                                                   "t": identityToken, "checksum": checksum], command: command)
        guard let encrypted = result["et"] as? Data else { throw AuthError.invalid }
        let tokens = try Self.decryptTokens(encrypted, key: key)
        guard let token = (tokens["t"] as? [String: Any])?[Self.app] as? [String: Any],
              let value = token["token"] else { throw AuthError.invalid }
        var resultFields: [String: Any] = ["token": value]
        if let expiry = token["expiry"] { resultFields["expiry"] = expiry }
        return Result(payload: try Self.serialize(resultFields, format: .binary))
    }

    private func exchange(_ step: Step, _ fields: [String: Any], command: Command) async throws -> [String: Any] {
        var client: [String: Any] = ["bootstrap": true, "icscrec": true, "pbe": false, "prkgen": true,
                                    "svct": "iCloud", "loc": command.headers["X-Apple-Locale"] ?? "en_US"]
        for (key, value) in command.headers where key != "X-MMe-Client-Info" { client[key] = value }
        var request = fields
        request["o"] = step.rawValue
        request["cpd"] = client
        let payload = ["Header": ["Version": "1.0.1"], "Request": request]
        let headers = ["Content-Type": "text/x-xml-plist", "Accept": "*/*",
                       "User-Agent": command.userAgent ?? "akd/1.0 CFNetwork/808.1.4",
                       "X-MMe-Client-Info": command.headers["X-MMe-Client-Info"] ?? ""]
        let reply = try await send(AppleNetwork.Request(url: Self.endpoint, method: "POST", headers: headers,
                                                        body: Self.serialize(payload), timeout: 30))
        if reply.status == 503 { throw ServiceUnavailable(step: step, headers: reply.headers) }
        guard (200..<300).contains(reply.status) else { throw AuthError.http(reply.status) }
        guard let response = try Self.plist(reply.body)["Response"] as? [String: Any] else { throw AuthError.invalid }
        let status = response["Status"] as? [String: Any] ?? response
        if let code = status["ec"], (code as? NSNumber) != 0 {
            if let number = code as? Int { throw AuthError.apple(number) }
            throw AuthError.invalid
        }
        return response
    }

    private static func decryptSession(_ ciphertext: Data, key: Data) throws -> [String: Any] {
        let aesKey = hmac(Data("extra data key:".utf8), key: key)
        let iv = Data(hmac(Data("extra data iv:".utf8), key: key).prefix(16))
        guard !ciphertext.isEmpty, ciphertext.count.isMultiple(of: 16) else { throw AuthError.invalid }
        var output = Data(count: ciphertext.count)
        var length = 0
        let status = aesKey.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                ciphertext.withUnsafeBytes { input in
                    output.withUnsafeMutableBytes { plain in
                        CCCrypt(CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
                                keyBytes.baseAddress, keyBytes.count, ivBytes.baseAddress,
                                input.baseAddress, input.count, plain.baseAddress, plain.count, &length)
                    }
                }
            }
        }
        guard status == kCCSuccess else { throw AuthError.invalid }
        return try plist(Data(output.prefix(length)))
    }

    private static func decryptTokens(_ data: Data, key: Data) throws -> [String: Any] {
        let label = Data("XYZ".utf8)
        guard data.count >= 35, data.prefix(label.count) == label, [16, 24, 32].contains(key.count) else {
            throw AuthError.invalid
        }
        let nonce = try AES.GCM.Nonce(data: data.dropFirst(3).prefix(16))
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: data.dropFirst(19).dropLast(16), tag: data.suffix(16))
        let plain = try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: label)
        return try plist(plain)
    }

    private static func hmac(_ data: Data, key: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
    }

    private static func serialize(_ value: [String: Any], format: PropertyListSerialization.PropertyListFormat = .xml) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: value, format: format, options: 0)
    }

    private static func plist(_ data: Data) throws -> [String: Any] {
        if let value = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] { return value }
        let prolog = Data(("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                           + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n").utf8)
        guard let value = try? PropertyListSerialization.propertyList(from: prolog + data, format: nil) as? [String: Any] else {
            throw AuthError.invalid
        }
        return value
    }

    private enum AuthError: LocalizedError {
        case invalid, http(Int), apple(Int)

        var errorDescription: String? {
            switch self {
            case .invalid: return "Dữ liệu phiên Apple không hợp lệ."
            case .http(let status):
                return "Dịch vụ đăng nhập Apple trả HTTP \(status)."
            case .apple(let code): return "Apple từ chối thao tác (mã \(code))."
            }
        }
    }
}
