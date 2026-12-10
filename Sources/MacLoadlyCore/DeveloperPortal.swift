import Foundation

public struct DeveloperPortal {
    public struct Command: Decodable, Sendable {
        let endpoint: String
        let teamID: String?
        let adsid: String
        let token: String
        let headers: [String: String]
        let parameters: Data?
    }

    public struct Result: Encodable, Sendable {
        let status: Int
        var payload: Data?
        var resultCode: String?
        var resultMessage: String?
    }

    private static let base = "https://developerservices2.apple.com/services/QH65B2/"
    private static let clientID = "XABBG36SBA"
    private let send: (AppleNetwork.Request) async throws -> AppleNetwork.Reply

    public init(caBundle: URL, auditFile: URL) {
        self.init(send: { try await AppleNetwork.send($0, caBundle: caBundle, auditFile: auditFile) })
    }

    init(send: @escaping (AppleNetwork.Request) async throws -> AppleNetwork.Reply) {
        self.send = send
    }

    public func run(_ command: Command) async throws -> Result {
        var fields: [String: Any] = [
            "clientId": Self.clientID, "protocolVersion": "QH65B2", "requestId": UUID().uuidString
        ]
        if let teamID = command.teamID, !teamID.isEmpty { fields["teamId"] = teamID }
        if let parameters = command.parameters {
            guard let values = try? PropertyListSerialization.propertyList(from: parameters, format: nil) as? [String: Any] else {
                throw InvalidResponse()
            }
            fields.merge(values) { _, incoming in incoming }
        }
        let payload = try PropertyListSerialization.data(fromPropertyList: fields, format: .xml, options: 0)
        var headers = [
            "Content-Type": "text/x-xml-plist", "Accept": "text/x-xml-plist", "Accept-Language": "en-us",
            "User-Agent": "Xcode", "X-Apple-App-Info": "com.apple.gs.xcode.auth", "X-Xcode-Version": "11.2 (11B41)",
            "X-Apple-I-Identity-Id": command.adsid, "X-Apple-GS-Token": command.token,
            "X-Apple-I-Locale": command.headers["X-Apple-Locale"] ?? "en_US"
        ]
        headers.merge(command.headers) { _, incoming in incoming }
        let address = Self.base + command.endpoint + "?clientId=" + Self.clientID
        let reply = try await send(AppleNetwork.Request(url: address, method: "POST", headers: headers,
                                                        body: payload, timeout: 30))
        guard reply.status < 400 else { return Result(status: reply.status) }
        guard let values = try? PropertyListSerialization.propertyList(from: reply.body, format: nil) as? [String: Any] else {
            throw InvalidResponse()
        }
        if let code = values["resultCode"], (code as? NSNumber) != 0, (code as? String) != "0" {
            let description = [values["userString"], values["resultString"]].compactMap { $0 as? String }
                .first { !$0.isEmpty } ?? "unknown error"
            return Result(status: reply.status, resultCode: String(describing: code), resultMessage: description)
        }
        return Result(status: reply.status, payload: reply.body)
    }

    private struct InvalidResponse: LocalizedError {
        var errorDescription: String? { "[E_DEVELOPER] Dữ liệu provisioning của Apple không hợp lệ." }
    }
}
