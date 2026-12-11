import CryptoKit
import Foundation

public final class EngineVault {
    private var items: [String: (data: Data, modified: TimeInterval)] = [:]

    public init() {}

    public static func accountSlug(_ email: String) -> String {
        String(SHA256.hash(data: Data(email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().utf8))
            .prefix(8).map { String(format: "%02x", $0) }.joined())
    }

    public func contains(_ path: String) -> Bool { items[path] != nil }

    func files(under folder: String) -> [String] {
        let prefix = folder + "/"
        return items.keys.filter { $0.hasPrefix(prefix) && !$0.dropFirst(prefix.count).contains("/") }
    }

    func modified(_ path: String) -> TimeInterval? { items[path]?.modified }

    func read(_ path: String) throws -> Data? { items[path]?.data }

    func json(_ path: String) throws -> [String: Any]? {
        guard let data = try read(path) else { return nil }
        guard let value = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw EngineFailure("[E_SESSION_FORMAT] Không đọc được dữ liệu phiên trong bộ nhớ.")
        }
        return value
    }

    func write(_ bytes: Data, to path: String) {
        items[path] = (bytes, Date().timeIntervalSince1970)
    }

    func writeJSON(_ value: [String: Any], to path: String) throws {
        write(try JSONSerialization.data(withJSONObject: value), to: path)
    }

    func removeAll() { items.removeAll() }

    func remove(_ path: String) {
        items.removeValue(forKey: path)
    }
}

public struct EngineFailure: LocalizedError {
    public let message: String
    public var errorDescription: String? { message }
    public init(_ message: String) { self.message = message }
}
