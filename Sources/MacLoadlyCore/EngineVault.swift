import CryptoKit
import Darwin
import Security
import Foundation

public final class EngineVault {
    private struct Item: Codable, Equatable {
        let data: Data
        let modified: TimeInterval
    }

    private struct SealedVault: Codable {
        let version: Int
        let sealed: Data
    }

    private var items: [String: Item] = [:]
    private var persisted: [String: Item] = [:]
    private var key: SymmetricKey?
    private var lastFile: Data?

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
            throw EngineFailure("Không đọc được dữ liệu phiên trong bộ nhớ.")
        }
        return value
    }

    func write(_ bytes: Data, to path: String) {
        items[path] = Item(data: bytes, modified: Date().timeIntervalSince1970)
    }

    func writeJSON(_ value: [String: Any], to path: String) throws {
        write(try JSONSerialization.data(withJSONObject: value), to: path)
    }

    func removeAll() { items.removeAll() }

    func remove(_ path: String) {
        items.removeValue(forKey: path)
    }

    public func open(_ file: URL, keyFile: URL, useKeychain: Bool = false) throws {
        guard key == nil else { return }
        let encoded = try Self.readFile(file)
        var material: Data
        var startFresh = false
        if useKeychain {
            if let saved = try KeychainSessionKey.read() {
                guard saved.count == 32 else { throw Self.invalidFile }
                material = saved
            } else {
                // Only read from Keychain. If missing, start fresh so the user signs in again.
                material = Data(count: 32)
                let status = material.withUnsafeMutableBytes {
                    SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!)
                }
                guard status == errSecSuccess else { throw Self.invalidFile }
                try KeychainSessionKey.write(material)
                guard try KeychainSessionKey.read() == material else { throw Self.invalidFile }
                startFresh = true
            }
        } else if let savedKey = try Self.readFile(keyFile) {
            guard savedKey.count == 32 else { throw Self.invalidFile }
            material = savedKey
        } else {
            guard encoded == nil else {
                throw EngineFailure("Thiếu file khóa của phiên MacLoadly. File phiên hiện có được giữ lại.")
            }
            material = Data(count: 32)
            let status = material.withUnsafeMutableBytes {
                SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!)
            }
            guard status == errSecSuccess else { throw Self.invalidFile }
            try Self.writeFile(material, to: keyFile)
        }
        defer { material.resetBytes(in: 0..<32) }
        let newKey = SymmetricKey(data: material)
        if let encoded, !startFresh {
            guard let envelope = try? JSONDecoder().decode(SealedVault.self, from: encoded),
                  envelope.version == 2,
                  let box = try? AES.GCM.SealedBox(combined: envelope.sealed),
                  let plain = try? AES.GCM.open(box, using: newKey, authenticating: Self.context),
                  let saved = try? JSONDecoder().decode([String: Item].self, from: plain) else {
                throw Self.invalidFile
            }
            items = saved
            persisted = saved
        }
        lastFile = encoded
        key = newKey
    }

    public func withPersistence<T>(to file: URL, _ operation: () async throws -> T) async throws -> T {
        guard let key else { throw Self.invalidFile }
        guard try Self.readFile(file) == lastFile else { throw Self.changedFile }
        let before = items
        let result: Result<T, Error>
        do { result = .success(try await operation()) }
        catch { result = .failure(error) }
        let snapshot = self.snapshot
        if snapshot != persisted {
            do {
                let encoded = try Self.encode(snapshot, key: key)
                try Self.writeFile(encoded, to: file)
                persisted = snapshot
                lastFile = encoded
            } catch {
                items = before
                throw error
            }
        }
        return try result.get()
    }

    private var snapshot: [String: Item] {
        items.filter { $0.key != "session/pending.json" }
    }

    private static let context = Data("MacLoadly session vault v2".utf8)
    private static let invalidFile = EngineFailure("Không đọc hoặc ghi được file phiên mã hóa của MacLoadly.")
    private static let changedFile = EngineFailure("File phiên đã thay đổi. Hãy thoát và mở lại MacLoadly.")
    private static let fileLimit = 8 * 1_048_576

    private static func encode(_ items: [String: Item], key: SymmetricKey) throws -> Data {
        let box = try AES.GCM.seal(JSONEncoder().encode(items), using: key, authenticating: context)
        guard let sealed = box.combined else { throw invalidFile }
        let encoded = try JSONEncoder().encode(SealedVault(version: 2, sealed: sealed))
        guard encoded.count <= fileLimit else { throw invalidFile }
        return encoded
    }

    private static func readFile(_ file: URL) throws -> Data? {
        let fd = Darwin.open(file.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0 && errno == ENOENT { return nil }
        guard fd >= 0 else { throw invalidFile }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_uid == geteuid(), info.st_mode & 0o077 == 0,
              info.st_size > 0, info.st_size <= fileLimit,
              let data = try handle.read(upToCount: fileLimit + 1), data.count == info.st_size else { throw invalidFile }
        return data
    }

    private static func writeFile(_ data: Data, to file: URL) throws {
        var name = Array(file.deletingLastPathComponent().appendingPathComponent(".session-XXXXXX").path.utf8CString)
        let fd = mkstemp(&name)
        guard fd >= 0 else { throw invalidFile }
        defer { unlink(name) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        try handle.write(contentsOf: data)
        try handle.synchronize()
        try handle.close()
        guard rename(name, file.path) == 0 else { throw invalidFile }
    }
}

private enum KeychainSessionKey {
    private static let service = "vn.ntd.NTDLoadly.session.v2"
    private static let account = "vault-key"

    private static var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    static func read() throws -> Data? {
        var request = query
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var value: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &value)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = value as? Data else {
            throw EngineFailure("Không đọc được khóa phiên trong Keychain (mã \(status)).")
        }
        return data
    }

    static func write(_ data: Data) throws {
        let update = [kSecValueData as String: data] as CFDictionary
        let result = SecItemUpdate(query as CFDictionary, update)
        let status: OSStatus
        if result == errSecItemNotFound {
            var request = query
            request[kSecAttrSynchronizable as String] = false
            request[kSecAttrLabel as String] = "MacLoadly — Khóa phiên Apple"
            request[kSecValueData as String] = data
            status = SecItemAdd(request as CFDictionary, nil)
        } else {
            status = result
        }
        guard status == errSecSuccess else {
            throw EngineFailure("Không lưu được khóa phiên vào Keychain (mã \(status)).")
        }
    }
}

public struct EngineFailure: LocalizedError {
    public let message: String
    public var errorDescription: String? { message }
    public init(_ message: String) { self.message = message }
}
