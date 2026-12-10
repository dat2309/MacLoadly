import CryptoKit
import Foundation

public final class EngineVault {
    private var items: [String: Any]
    public private(set) var changed = false
    public var state: [String: Any] { ["version": 1, "items": items] }

    public init(_ state: [String: Any]) throws {
        guard state["version"] as? Int == 1, let items = state["items"] as? [String: Any] else {
            throw EngineFailure("Kho Keychain không hợp lệ. Dữ liệu hiện có được giữ lại.")
        }
        self.items = items
    }

    public static func accountSlug(_ email: String) -> String {
        String(SHA256.hash(data: Data(email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().utf8))
            .prefix(8).map { String(format: "%02x", $0) }.joined())
    }

    public func contains(_ path: String) -> Bool { items[path] != nil }

    func files(under folder: String) -> [String] {
        let prefix = folder + "/"
        return items.keys.filter { $0.hasPrefix(prefix) && !$0.dropFirst(prefix.count).contains("/") }
    }

    func modified(_ path: String) -> TimeInterval? { (items[path] as? [String: Any])?["modified"] as? Double }

    func read(_ path: String) throws -> Data? {
        guard let item = items[path] else { return nil }
        guard let item = item as? [String: Any], let encoded = item["data"] as? String,
              let data = Data(base64Encoded: encoded) else {
            throw EngineFailure("[E_KEYCHAIN_FORMAT] Không đọc được mục dữ liệu trong Keychain.")
        }
        return data
    }

    func json(_ path: String) throws -> [String: Any]? {
        guard let data = try read(path) else { return nil }
        guard let value = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw EngineFailure("[E_KEYCHAIN_FORMAT] Không đọc được mục dữ liệu trong Keychain.")
        }
        return value
    }

    func write(_ bytes: Data, to path: String) {
        items[path] = ["data": bytes.base64EncodedString(), "modified": Date().timeIntervalSince1970]
        changed = true
    }

    func writeJSON(_ value: [String: Any], to path: String) throws {
        write(try JSONSerialization.data(withJSONObject: value), to: path)
    }

    func remove(_ path: String) {
        if items.removeValue(forKey: path) != nil { changed = true }
    }
}

public struct EngineFailure: LocalizedError {
    public let message: String
    public var errorDescription: String? { message }
    public init(_ message: String) { self.message = message }
}
