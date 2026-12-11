import Darwin
import Foundation

struct ManagedApp: Decodable, Identifiable, Sendable {
    var id: String
    var name: String?
    var bundle_id: String
    var udid: String
    var enabled: Bool
    var signed_only: Bool?
    var expires_at: String?
    var last_success: String?
    var last_error: String?
}

struct LibraryContents: Decodable, Sendable {
    let apps: [ManagedApp]
    let automatic: Bool
}

struct LibraryStore: Sendable {
    enum Change: Sendable {
        case setAutomatic(Bool)
        case setEnabled(id: String, enabled: Bool)
        case forget(id: String)
    }

    private let root: URL

    init(root: URL = OperationLock.dataRoot) {
        self.root = root
    }

    func apply(_ change: Change) throws -> LibraryContents {
        try OperationLock.withLock(at: root) {
            var state = try readLocked()
            var apps = state["apps"] as? [[String: Any]] ?? []
            switch change {
            case .setAutomatic(let enabled):
                state["automatic"] = enabled
            case .setEnabled(let id, let enabled):
                for (index, app) in apps.enumerated() where app["id"] as? String == id && app["signed_only"] as? Bool != true {
                    apps[index]["enabled"] = enabled
                }
            case .forget(let id):
                apps.removeAll { $0["id"] as? String == id }
            }
            state["apps"] = apps
            return try saveLocked(state)
        }
    }

    func readLocked() throws -> [String: Any] {
        let file = root.appendingPathComponent("library.json")
        let original = try read(file)
        _ = try decode(original)
        guard let state = try? JSONSerialization.jsonObject(with: original) as? [String: Any] else {
            throw StoreError.invalidLibrary
        }
        return state
    }

    @discardableResult
    func saveLocked(_ state: [String: Any]) throws -> LibraryContents {
        let data = try JSONSerialization.data(withJSONObject: state, options: [.prettyPrinted, .sortedKeys])
        let updated = try decode(data)
        try replace(root.appendingPathComponent("library.json"), with: data)
        return updated
    }

    private func read(_ file: URL) throws -> Data {
        do {
            return try Data(contentsOf: file)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return Data(#"{"apps":[],"automatic":true}"#.utf8)
        }
    }

    private func decode(_ data: Data) throws -> LibraryContents {
        guard let contents = try? JSONDecoder().decode(LibraryContents.self, from: data) else {
            throw StoreError.invalidLibrary
        }
        return contents
    }

    private func replace(_ file: URL, with data: Data) throws {
        var path = Array(root.appendingPathComponent(".library-XXXXXX").path.utf8CString)
        let descriptor = mkstemp(&path)
        guard descriptor >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { unlink(path) }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        try handle.write(contentsOf: data)
        try handle.synchronize()
        try handle.close()
        guard rename(path, file.path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    }

    private enum StoreError: LocalizedError {
        case invalidLibrary

        var errorDescription: String? {
            switch self {
            case .invalidLibrary: return "[E_LIBRARY_FORMAT] Không đọc được dữ liệu trong library.json."
            }
        }
    }
}

enum OperationLock {
    static let dataRoot = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
        .appendingPathComponent("Library/Application Support/NTDLoadly", isDirectory: true)

    static func withLock<T>(at root: URL = dataRoot, _ body: () throws -> T) throws -> T {
        let descriptor = try acquire(at: root)
        defer { close(descriptor) }
        return try body()
    }

    static func withAsyncLock<T>(at root: URL = dataRoot, _ body: () async throws -> T) async throws -> T {
        let descriptor = try acquire(at: root)
        defer { close(descriptor) }
        return try await body()
    }

    private static func acquire(at root: URL) throws -> Int32 {
        try FileManager.default.createDirectory(
            at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
        )
        // One transaction covers the library, in-memory session and installation.
        let descriptor = open(root.appendingPathComponent("operation.lock").path, O_CREAT | O_CLOEXEC | O_RDWR, 0o600)
        guard descriptor >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        guard flock(descriptor, LOCK_EX | LOCK_NB) == 0 else {
            let failure = errno
            close(descriptor)
            if failure == EWOULDBLOCK { throw Busy() }
            throw POSIXError(POSIXErrorCode(rawValue: failure) ?? .EIO)
        }
        return descriptor
    }

    private struct Busy: LocalizedError {
        var errorDescription: String? { "MacLoadly đang xử lý yêu cầu khác. Vui lòng thử lại." }
    }
}
