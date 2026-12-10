import Foundation

enum LegacyCredentialMigration {
    private struct Source {
        let url: URL
        let key: String
        let bytes: Data
    }

    static func migrate(
        at root: URL = OperationLock.dataRoot,
        read: () throws -> [String: Any],
        write: ([String: Any]) throws -> Void
    ) throws {
        try OperationLock.withLock(at: root) {
            let sources = try legacySources(at: root)
            guard !sources.isEmpty else { return }

            var state = try read()
            guard var items = state["items"] as? [String: Any] else { throw MigrationError.unverified }
            for source in sources {
                if let item = items[source.key] {
                    guard bytes(in: item) == source.bytes else { throw MigrationError.conflict }
                } else {
                    items[source.key] = ["data": source.bytes.base64EncodedString(),
                                         "modified": Date().timeIntervalSince1970]
                }
            }
            state["items"] = items
            try write(state)

            guard let verified = try read()["items"] as? [String: Any] else { throw MigrationError.unverified }
            for source in sources {
                guard let entry = verified[source.key], bytes(in: entry) == source.bytes,
                      try Data(contentsOf: source.url) == source.bytes else { throw MigrationError.unverified }
            }
            for source in sources { try FileManager.default.removeItem(at: source.url) }
        }
    }

    private static func bytes(in entry: Any) -> Data? {
        guard let item = entry as? [String: Any], let value = item["data"] as? String else { return nil }
        return Data(base64Encoded: value)
    }

    static func count(at root: URL) throws -> Int { try legacySources(at: root).count }

    private static func legacySources(at root: URL) throws -> [Source] {
        let base = root.resolvingSymlinksInPath()
        let engine = base.appendingPathComponent("Engine/EmLoad", isDirectory: true).resolvingSymlinksInPath()
        guard engine.path.hasPrefix(base.path + "/") else { throw MigrationError.unverified }
        let sessions = engine.appendingPathComponent("session", isDirectory: true)
        let signing = engine.appendingPathComponent("signing", isDirectory: true)
        let legacy = try descendants(of: sessions).filter { $0.pathExtension == "json" }
            + descendants(of: signing).filter { ["certificate.json", "identity.p12"].contains($0.lastPathComponent) }
            + ["anisette/remote-v3.json", "anisette/anisette.bin"].map { engine.appendingPathComponent($0) }
        return try legacy.compactMap { url in
            guard FileManager.default.fileExists(atPath: url.path) else { return nil }
            let prefix = engine.path + "/"
            let resolved = url.resolvingSymlinksInPath()
            guard url.path.hasPrefix(prefix), resolved.path.hasPrefix(prefix) else {
                throw MigrationError.unverified
            }
            guard try resolved.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else { return nil }
            let relative = String(url.path.dropFirst(prefix.count))
            let key = ["signing/certificate.json", "signing/identity.p12"].contains(relative)
                ? "signing/default/" + url.lastPathComponent : relative
            return Source(url: url, key: key, bytes: try Data(contentsOf: url))
        }
    }

    private static func descendants(of folder: URL) throws -> [URL] {
        guard FileManager.default.fileExists(atPath: folder.path) else { return [] }
        guard let entries = FileManager.default.enumerator(atPath: folder.path) else {
            throw MigrationError.unverified
        }
        return entries.compactMap { ($0 as? String).map { folder.appendingPathComponent($0) } }
    }

    private enum MigrationError: LocalizedError {
        case conflict, unverified

        var errorDescription: String? {
            switch self {
            case .conflict: return "Dữ liệu cũ khác dữ liệu trong Keychain. Đã giữ lại cả hai."
            case .unverified: return "Không xác nhận được dữ liệu trong Keychain. Đã giữ lại các file cũ."
            }
        }
    }
}
