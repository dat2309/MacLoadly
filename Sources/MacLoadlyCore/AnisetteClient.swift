import CryptoKit
import Foundation
import Security

protocol AnisetteSocket: Sendable {
    func send(_ text: String) async throws
    func receive(timeout: TimeInterval) async throws -> String
    func close()
}

public struct AnisetteClient {
    public struct State: Codable, Sendable {
        let identifier: Data
        var adi_pb: Data?

        private var uuid: UUID { identifier.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) } }
        var deviceID: String { uuid.uuidString.lowercased() }
        var mdLU: String { SHA256.hash(data: identifier).map { String(format: "%02x", $0) }.joined() }

        static func generate() throws -> Self {
            var bytes = Data(count: 16)
            let status = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }
            guard status == errSecSuccess else { throw ProtocolError.randomness }
            return State(identifier: bytes)
        }
    }

    public struct Headers: Encodable, Sendable {
        public let headers: [String: String]
        public let client_info: String
        public let user_agent: String
    }

    public struct Result: Encodable, Sendable {
        public let fetched: Headers?
        public let provisioned: State?
        public let error: String?
    }

    private struct Identity: Decodable {
        let client_info: String
        let user_agent: String
    }

    private let get: (AppleNetwork.Request) async throws -> AppleNetwork.Reply
    private let connect: () throws -> AnisetteSocket
    private static let endpoint = "https://" + AppleNetwork.anisetteHost

    public init(caBundle: URL, auditFile: URL) {
        self.init(request: { try await AppleNetwork.send($0, caBundle: caBundle, auditFile: auditFile) },
                  connect: { try AppleNetwork.provisioningSocket(caBundle: caBundle, auditFile: auditFile) })
    }

    init(request: @escaping (AppleNetwork.Request) async throws -> AppleNetwork.Reply,
         connect: @escaping () throws -> AnisetteSocket) {
        self.get = request
        self.connect = connect
    }

    public func fetch(cached: State?) async -> Result {
        var provisioned: State?
        do {
            if let cached, cached.identifier.count != 16 { throw ProtocolError.invalidState }
            let identity = try await clientIdentity()
            var state = try cached ?? State.generate()
            if state.adi_pb?.isEmpty != false {
                state = try await provision(state, identity: identity)
                provisioned = state
            }
            let result: Headers
            do {
                result = try await headers(state, identity: identity)
            } catch ProtocolError.needsProvisioning {
                state = try await provision(State.generate(), identity: identity)
                provisioned = state
                result = try await headers(state, identity: identity)
            }
            return Result(fetched: result, provisioned: provisioned, error: nil)
        } catch let error as ProtocolError {
            return Result(fetched: nil, provisioned: provisioned, error: error.localizedDescription)
        } catch let error as AppleNetwork.Failure {
            return Result(fetched: nil, provisioned: provisioned, error: error.message)
        } catch {
            return Result(fetched: nil, provisioned: provisioned, error: ProtocolError.unavailable.localizedDescription)
        }
    }

    private func clientIdentity() async throws -> Identity {
        let response = try await get(AppleNetwork.Request(
            url: Self.endpoint + "/v3/client_info", method: "GET", headers: ["User-Agent": "EmLoad"],
            body: nil, timeout: 20
        ))
        guard response.status == 200,
              let identity = try? JSONDecoder().decode(Identity.self, from: response.body),
              identity.client_info.utf8.allSatisfy({ $0 < 128 }),
              identity.client_info.range(of: #"\A<[^<>\r\n]{1,100}> <[^<>\r\n]{1,100}> <[^<>\r\n]{1,160}>\z"#, options: .regularExpression) != nil,
              !identity.user_agent.isEmpty, !identity.user_agent.contains("\r"), !identity.user_agent.contains("\n"),
              identity.user_agent.utf8.allSatisfy({ $0 < 128 }) else {
            throw ProtocolError.unavailable
        }
        // GrandSlam expects the legacy spelling in the OS field of X-MMe-Client-Info.
        // Keep the provider's version, build, model, client and user agent together.
        let clientInfo = identity.client_info.replacingOccurrences(
            of: #"\A(<[^<>]+> <)macOS;"#, with: "$1Mac OS X;", options: .regularExpression)
        return Identity(client_info: clientInfo, user_agent: identity.user_agent)
    }

    private func headers(_ state: State, identity: Identity) async throws -> Headers {
        guard let adi = state.adi_pb, !adi.isEmpty else { throw ProtocolError.invalidState }
        let response = try await get(AppleNetwork.Request(
            url: Self.endpoint + "/v3/get_headers", method: "POST",
            headers: ["User-Agent": "EmLoad", "Content-Type": "application/json"],
            body: JSONSerialization.data(withJSONObject: ["identifier": state.identifier.base64EncodedString(),
                                                            "adi_pb": adi.base64EncodedString()]), timeout: 20
        ))
        guard response.status == 200,
              let raw = try JSONSerialization.jsonObject(with: response.body) as? [String: Any] else {
            throw ProtocolError.unavailable
        }
        if raw["result"] as? String == "GetHeadersError", let message = raw["message"] as? String,
           message.contains("-45061") {
            throw ProtocolError.needsProvisioning
        }
        guard raw["result"] as? String == "Headers" else { throw ProtocolError.unavailable }
        return Headers(headers: [
            "X-Apple-I-Client-Time": ISO8601DateFormatter().string(from: Date()),
            "X-Apple-I-MD": try field("X-Apple-I-MD", in: raw),
            "X-Apple-I-MD-LU": state.mdLU,
            "X-Apple-I-MD-M": try field("X-Apple-I-MD-M", in: raw),
            "X-Apple-I-MD-RINFO": try field("X-Apple-I-MD-RINFO", in: raw),
            "X-Apple-I-SRL-NO": "0",
            "X-Mme-Device-Id": state.deviceID
        ], client_info: identity.client_info, user_agent: identity.user_agent)
    }

    private func provision(_ state: State, identity: Identity) async throws -> State {
        let socket = try connect()
        defer { socket.close() }
        let deadline = ProcessInfo.processInfo.systemUptime + 90
        var firstMessage = true
        while deadline > ProcessInfo.processInfo.systemUptime {
            let remaining = max(0.1, deadline - ProcessInfo.processInfo.systemUptime)
            let text = try await socket.receive(timeout: firstMessage ? min(20, remaining) : remaining)
            firstMessage = false
            guard let message = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else {
                throw ProtocolError.provisioning
            }
            switch message["result"] as? String {
            case "GiveIdentifier":
                try await send(["identifier": state.identifier.base64EncodedString()], through: socket)
            case "GiveStartProvisioningData":
                let reply = try await appleProvisioning("startMachineProvisioning", request: [:], state: state, identity: identity)
                try await send(["spim": field("spim", in: reply)], through: socket)
            case "GiveEndProvisioningData":
                let reply = try await appleProvisioning("finishMachineProvisioning", request: ["cpim": field("cpim", in: message)],
                                                        state: state, identity: identity)
                try await send(["ptm": field("ptm", in: reply), "tk": field("tk", in: reply)], through: socket)
            case "ProvisioningSuccess":
                let encoded = try field("adi_pb", in: message, limit: 87_384)
                guard let bytes = Data(base64Encoded: encoded), !bytes.isEmpty, bytes.count <= 65_536 else {
                    throw ProtocolError.invalidState
                }
                return State(identifier: state.identifier, adi_pb: bytes)
            default:
                throw ProtocolError.provisioning
            }
        }
        throw ProtocolError.provisioning
    }

    private func appleProvisioning(
        _ path: String, request: [String: String], state: State, identity: Identity
    ) async throws -> [String: Any] {
        let response = try await get(AppleNetwork.Request(
            url: "https://gsa.apple.com/grandslam/MidService/" + path, method: "POST",
            headers: ["Content-Type": "text/x-xml-plist", "Accept": "*/*", "User-Agent": identity.user_agent,
                      "X-MMe-Client-Info": identity.client_info, "X-Apple-I-MD-LU": state.mdLU,
                      "X-Mme-Device-Id": state.deviceID],
            body: PropertyListSerialization.data(fromPropertyList: ["Header": [String: String](), "Request": request],
                                                  format: .xml, options: 0), timeout: 20
        ))
        guard (200..<300).contains(response.status),
              let parsed = try PropertyListSerialization.propertyList(from: response.body, format: nil) as? [String: Any],
              let reply = parsed["Response"] as? [String: Any] else {
            throw ProtocolError.provisioning
        }
        if let code = (reply["Status"] as? [String: Any])?["ec"], (code as? NSNumber) != 0 {
            throw ProtocolError.provisioning
        }
        return reply
    }

    private func field(_ name: String, in values: [String: Any], limit: Int = 8_192) throws -> String {
        guard let value = values[name] as? String, !value.isEmpty, value.count <= limit,
              !value.contains("\r"), !value.contains("\n") else { throw ProtocolError.unavailable }
        return value
    }

    private func send(_ fields: [String: String], through socket: AnisetteSocket) async throws {
        let text = String(decoding: try JSONSerialization.data(withJSONObject: fields), as: UTF8.self)
        try AppleNetwork.validateAnisetteMessage(text)
        try await socket.send(text)
    }

    private enum ProtocolError: LocalizedError {
        case invalidState, randomness, provisioning, unavailable, needsProvisioning

        var errorDescription: String? {
            switch self {
            case .invalidState: return "Dữ liệu anisette không hợp lệ."
            case .randomness: return "Không tạo được định danh máy cho anisette."
            case .provisioning: return "Không hoàn tất provisioning với Apple và anisette."
            case .unavailable, .needsProvisioning: return "Dịch vụ anisette chưa trả dữ liệu hợp lệ."
            }
        }
    }
}
