import CoreFoundation
import Foundation

public struct SecondFactor {
    public static let initialSMSResendDelay: TimeInterval = 30
    public static let smsResendDelay: TimeInterval = 60

    public struct Phone: Codable, Sendable {
        public let id: UInt32
        public let label: String
    }

    public struct Pending: Codable, Sendable {
        let email: String
        let adsid: String
        let idms: String
        var created_at: TimeInterval
        var method: String?
        var phones: [Phone]?
        var last_attempt: TimeInterval?
        var phone_id: UInt32?
    }

    public struct Command: Decodable, Sendable {
        enum Action: String, Decodable, Sendable { case begin, reserveSMS, sendSMS, checkCode, verifyCode }

        let action: Action
        let pending: Pending?
        let email: String?
        let challenge: String?
        let phoneID: UInt32?
        let code: String?
        let headers: [String: String]?
    }

    public struct Result: Encodable, Sendable {
        var pending: Pending?
        var status: String?
        var method: String?
        var phones: [Phone]?
        var destination: String?
        var needsVerification: Bool?
        var clearPending: Bool?
        var error: String?
    }

    private static let apple = "https://gsa.apple.com"
    private static let auth = "/auth"
    private static let sms = "/auth/verify/phone"
    private static let smsCode = "/auth/verify/phone/securitycode"
    private static let trusted = "/auth/verify/trusteddevice"
    private static let trustedCode = "/grandslam/GsService2/validate"
    private let request: (AppleNetwork.Request) async throws -> AppleNetwork.Reply

    public init(caBundle: URL, auditFile: URL) {
        self.init(request: { try await AppleNetwork.send($0, caBundle: caBundle, auditFile: auditFile) })
    }

    init(request: @escaping (AppleNetwork.Request) async throws -> AppleNetwork.Reply) {
        self.request = request
    }

    public func run(_ command: Command, now: Date = Date()) async -> Result {
        do {
            switch command.action {
            case .begin:
                return try await begin(command)
            case .reserveSMS:
                var pending = try active(command, now: now)
                _ = try phone(command, pending: pending)
                let date = now.timeIntervalSince1970
                let resendTime = pending.last_attempt.map { $0 + Self.smsResendDelay }
                    ?? (pending.created_at + Self.initialSMSResendDelay)
                guard date >= resendTime else { throw Failure.cooldown }
                pending.last_attempt = date
                return Result(pending: pending)
            case .sendSMS:
                var pending = try active(command, now: nil)
                let phone = try phone(command, pending: pending)
                guard pending.last_attempt != nil else { throw Failure.state }
                let body: [String: Any] = ["phoneNumber": ["id": phone.id], "mode": "sms"]
                let reply = try await send("PUT", Self.sms, pending: pending, headers: command.headers, body: body)
                try checkSMS(reply, verifyCode: false)
                pending.method = "sms"
                pending.phone_id = phone.id
                return Result(pending: pending, status: "2fa_required", method: "sms", destination: phone.label)
            case .checkCode:
                let pending = try checkingCode(command, now: now)
                return Result(needsVerification: pending.method != "verified")
            case .verifyCode:
                var pending = try checkingCode(command, now: nil)
                try await verify(command, pending: pending)
                pending.method = "verified"
                return Result(pending: pending)
            }
        } catch let failure as Failure {
            return Result(clearPending: failure == .expired, error: failure.localizedDescription)
        } catch let failure as AppleNetwork.Failure {
            return Result(error: failure.message)
        } catch {
            return Result(error: Failure.rejected.localizedDescription)
        }
    }

    private func begin(_ command: Command) async throws -> Result {
        guard var pending = command.pending else { throw Failure.state }
        switch command.challenge {
        case "trustedDeviceSecondaryAuth":
            let reply = try await send("GET", Self.trusted, pending: pending, headers: command.headers, json: false)
            guard reply.status == 200 else { throw Failure.trustedHTTP(reply.status) }
            pending.method = "trusteddevice"
            return Result(pending: pending, status: "2fa_required", method: "trusteddevice")
        case "secondaryAuth":
            let reply = try await send("GET", Self.auth, pending: pending, headers: command.headers)
            try checkSMS(reply, verifyCode: false)
            let phones = try Self.trustedPhones(reply.body)
            guard !phones.isEmpty else { throw Failure.noPhones }
            pending.phones = phones
            pending.method = "choose_sms"
            return Result(pending: pending, status: "choose_sms", method: "sms", phones: phones)
        default:
            throw Failure.unsupported
        }
    }

    private func active(_ command: Command, now: Date?) throws -> Pending {
        guard let pending = command.pending else { throw Failure.expired }
        if let now, now.timeIntervalSince1970 - pending.created_at > 600 { throw Failure.expired }
        let email = command.email?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard pending.email.folding(options: .caseInsensitive, locale: nil) == email.folding(options: .caseInsensitive, locale: nil) else {
            throw Failure.account
        }
        return pending
    }

    private func phone(_ command: Command, pending: Pending) throws -> Phone {
        guard pending.method == "choose_sms" || pending.method == "sms" else { throw Failure.state }
        guard let selected = command.phoneID, let row = pending.phones?.first(where: { $0.id == selected }) else {
            throw Failure.phone
        }
        return row
    }

    private func checkingCode(_ command: Command, now: Date?) throws -> Pending {
        guard let code = command.code, code.utf8.count == 6, code.utf8.allSatisfy({ (48...57).contains($0) }) else {
            throw Failure.code
        }
        var pending = try active(command, now: now)
        if pending.method == "choose_sms" {
            pending.phone_id = try phone(command, pending: pending).id
            pending.method = "sms"
        }
        guard ["sms", "trusteddevice", "verified"].contains(pending.method ?? "") else { throw Failure.state }
        return pending
    }

    private func verify(_ command: Command, pending: Pending) async throws {
        guard let code = command.code else { throw Failure.code }
        switch pending.method {
        case "sms":
            guard let selected = pending.phone_id else { throw Failure.state }
            let body: [String: Any] = ["phoneNumber": ["id": selected], "mode": "sms", "securityCode": ["code": code]]
            let reply = try await send("POST", Self.smsCode, pending: pending, headers: command.headers, body: body)
            try checkSMS(reply, verifyCode: true)
        case "trusteddevice":
            let reply = try await send("GET", Self.trustedCode, pending: pending, headers: command.headers,
                                       json: false, securityCode: code)
            guard let document = try? PropertyListSerialization.propertyList(from: reply.body, format: nil) as? [String: Any] else {
                throw Failure.rejected
            }
            let status = (document["Status"] as? [String: Any]) ?? document
            if let result = status["ec"], (result as? NSNumber) != 0 {
                if let number = result as? Int { throw Failure.apple(number) }
                throw Failure.rejected
            }
        case "verified":
            return
        default:
            throw Failure.state
        }
    }

    private func send(
        _ method: String, _ path: String, pending: Pending, headers: [String: String]?,
        body: [String: Any]? = nil, json: Bool = true, securityCode: String? = nil
    ) async throws -> AppleNetwork.Reply {
        guard let headers else { throw Failure.state }
        let identity = Data("\(pending.adsid):\(pending.idms)".utf8).base64EncodedString()
        var fields = [
            "Content-Type": "text/x-xml-plist", "User-Agent": "Xcode", "Accept": "text/x-xml-plist",
            "Accept-Language": "en-us", "X-Apple-Identity-Token": identity,
            "X-Apple-App-Info": "com.apple.gs.xcode.auth", "X-Xcode-Version": "11.2 (11B41)"
        ]
        fields.merge(headers) { _, incoming in incoming }
        if json {
            fields["Content-Type"] = "application/json"
            fields["Accept"] = "application/json"
            fields["Loc"] = headers["X-Apple-Locale"] ?? "en_US"
        }
        if let securityCode { fields["security-code"] = securityCode }
        return try await request(AppleNetwork.Request(url: Self.apple + path, method: method,
                                                     headers: fields, body: try body.map { try JSONSerialization.data(withJSONObject: $0) },
                                                     timeout: 30))
    }

    private func checkSMS(_ reply: AppleNetwork.Reply, verifyCode: Bool) throws {
        guard (200..<300).contains(reply.status) else { throw Failure.smsHTTP(reply.status) }
        guard let values = try? JSONSerialization.jsonObject(with: reply.body) as? [String: Any] else { return }
        if let errors = values["serviceErrors"], Self.hasErrors(errors) { throw Failure.rejected }
        let code = (values["securityCode"] as? [String: Any])?["valid"] as? NSNumber
        if verifyCode, let code, CFGetTypeID(code) == CFBooleanGetTypeID(), !code.boolValue { throw Failure.rejected }
    }

    private static func hasErrors(_ errors: Any) -> Bool {
        if errors is NSNull { return false }
        if let array = errors as? [Any] { return !array.isEmpty }
        if let object = errors as? [String: Any] { return !object.isEmpty }
        if let string = errors as? String { return !string.isEmpty }
        if let value = errors as? NSNumber { return value.boolValue }
        return true
    }

    static func trustedPhones(_ data: Data) throws -> [Phone] {
        let document: Any
        if let value = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) {
            document = value
        } else {
            guard let html = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1),
                  let json = bootArguments(in: html),
                  let decoded = try? JSONSerialization.jsonObject(with: Data(json.utf8)) else {
                throw Failure.phoneFormat
            }
            document = decoded
        }
        guard let values = document as? [String: Any] else { throw Failure.phoneFormat }
        let direct = values["direct"] as? [String: Any]
        let nested = direct?["phoneNumberVerification"] as? [String: Any]
        let numbers = (values["trustedPhoneNumbers"] ?? nested?["trustedPhoneNumbers"]) as? [Any] ?? []
        var seen: Set<UInt32> = []
        var phones: [Phone] = []
        for case let number as [String: Any] in numbers {
            guard let raw = number["id"] as? NSNumber, CFGetTypeID(raw) != CFBooleanGetTypeID(),
                  !["f", "d"].contains(String(cString: raw.objCType)),
                  let id = UInt32(raw.stringValue), seen.insert(id).inserted else { continue }
            let label = [number["lastTwoDigits"], number["numberWithDialCode"]].compactMap { value -> String? in
                if let string = value as? String, !string.isEmpty { return string }
                if let numeric = value as? NSNumber, numeric.boolValue { return numeric.stringValue }
                return nil
            }.first ?? ""
            let digits = label.unicodeScalars.filter { CharacterSet.decimalDigits.contains($0) }
            let masked = digits.count >= 2 ? "•••• " + String(String.UnicodeScalarView(digits.suffix(2))) : "Số tin cậy #\(id)"
            phones.append(Phone(id: id, label: masked))
            if phones.count == 10 { break }
        }
        return phones
    }

    private static func bootArguments(in html: String) -> String? {
        let source = html as NSString
        let scripts = try? NSRegularExpression(pattern: #"(?is)<script\b((?:[^>"']|"[^"]*"|'[^']*')*)>(.*?)</script\s*>"#)
        let classes = try? NSRegularExpression(pattern: #"(?i)(?:^|\s)class\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>]+))"#)
        let chunks = scripts?.matches(in: html, range: NSRange(location: 0, length: source.length)).compactMap { script -> String? in
            let attributes = source.substring(with: script.range(at: 1)) as NSString
            guard let names = classes?.firstMatch(in: attributes as String, range: NSRange(location: 0, length: attributes.length)),
                  let className = (1...3).map({ names.range(at: $0) }).first(where: { $0.location != NSNotFound }),
                  attributes.substring(with: className).split(whereSeparator: \.isWhitespace).contains("boot_args") else { return nil }
            return source.substring(with: script.range(at: 2))
        } ?? []
        return chunks.isEmpty ? nil : chunks.joined()
    }

    private enum Failure: LocalizedError, Equatable {
        case expired, account, state, code, phone, cooldown, unsupported, noPhones, phoneFormat, rejected
        case smsHTTP(Int), trustedHTTP(Int), apple(Int)

        var errorDescription: String? {
            switch self {
            case .expired: return "[E_2FA_EXPIRED] Phiên xác thực hết hạn. Đóng cửa sổ và đăng nhập lại."
            case .account: return "[E_2FA_ACCOUNT] Email không khớp phiên xác thực đang chờ."
            case .state: return "[E_2FA_STATE] Phiên này chưa ở bước xác thực đã chọn."
            case .code: return "Mã xác thực phải gồm 6 chữ số."
            case .phone: return "[E_2FA_PHONE] Chỉ được chọn một số tin cậy Apple đã trả về."
            case .cooldown: return "[E_2FA_COOLDOWN] Chờ hết thời gian đếm ngược trước khi gửi lại mã SMS."
            case .unsupported: return "[E_2FA_UNSUPPORTED] Apple yêu cầu một bước xác minh khác mà MacLoadly chưa hỗ trợ."
            case .noPhones: return "[E_2FA_NO_PHONE] Không lấy được số điện thoại tin cậy từ Apple."
            case .phoneFormat: return "[E_2FA_PHONE_LIST] Apple không trả danh sách số tin cậy ở định dạng hỗ trợ."
            case .rejected: return "[E_2FA_REJECTED] Apple không chấp nhận yêu cầu hoặc mã xác thực."
            case .smsHTTP(let status): return "[E_2FA_HTTP_\(status)] Apple từ chối yêu cầu xác thực."
            case .trustedHTTP(let status): return "[E_APPLE_HTTP_\(status)] Apple chưa gửi mã tới thiết bị tin cậy."
            case .apple(let code): return "Apple từ chối thao tác (mã \(code))."
            }
        }
    }
}
