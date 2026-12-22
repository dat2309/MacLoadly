import Darwin
import Foundation
import MacLoadlyCore

struct ManagedApp: Decodable, Equatable, Identifiable, Sendable {
    private static let iconPrefix = "data:image/png;base64,"

    var id: String
    var name: String?
    var bundle_id: String
    var udid: String
    var enabled: Bool
    var signed_only: Bool?
    var expires_at: String?
    var last_success: String?
    var last_error: String?
    var last_error_code: Int?
    var device_name: String? = nil
    var team_id: String? = nil
    var signing_account: String? = nil
    var icon: String? = nil

    var needsAppleLogin: Bool {
        Self.isSessionError(code: last_error_code, message: last_error)
    }

    var needsSigningIdentity: Bool {
        Self.isSigningError(code: last_error_code, message: last_error)
    }

    static func isSigningError(code: Int?, message: String?) -> Bool {
        if let code {
            return code == AppleProvisioning.SigningIdentityRequired.code || code == AppleProvisioning.MissingSigningKey.code
        }
        return message?.hasPrefix("Apple đã có chứng chỉ Development đang dùng.") == true
    }

    static func isSessionError(code: Int?, message: String?) -> Bool {
        if let code { return code == AppleAccount.SessionExpired.code }
        // Older libraries only saved the localized developer error.
        return message?.hasPrefix("Apple từ chối yêu cầu developer (mã 1100).") == true
    }

    static func decodeIcon(_ icon: String?) -> Data? {
        guard let icon, icon.hasPrefix(Self.iconPrefix) else { return nil }
        return Data(base64Encoded: String(icon.dropFirst(Self.iconPrefix.count)))
    }

    static func encodedIcon(_ data: Data?) -> String? {
        data.map { iconPrefix + $0.base64EncodedString() }
    }

    static func knownDeviceName(_ name: String?) -> String? {
        guard let name = name?.trimmingCharacters(in: .whitespacesAndNewlines),
              !name.isEmpty, name != "iPhone / iPad" else { return nil }
        return name
    }

    func installationDevice(in connectedDevices: [Phone]) -> (phone: Phone?, name: String) {
        let key = RenewalPolicy.deviceKey(udid)
        let phone = connectedDevices.first { RenewalPolicy.deviceKey($0.udid) == key }
        let name = Self.knownDeviceName(phone?.name) ?? Self.knownDeviceName(device_name) ?? "Thiết bị"
        return (phone, name)
    }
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
            var removedIPAs = Set<String>()
            switch change {
            case .setAutomatic(let enabled):
                state["automatic"] = enabled
            case .setEnabled(let id, let enabled):
                for (index, app) in apps.enumerated() where app["id"] as? String == id && app["signed_only"] as? Bool != true {
                    apps[index]["enabled"] = enabled
                }
            case .forget(let id):
                for app in apps where app["id"] as? String == id {
                    if let path = app["source_ipa"] as? String, !path.isEmpty {
                        removedIPAs.insert(path)
                    }
                }
                apps.removeAll { $0["id"] as? String == id }
            }
            state["apps"] = apps
            let updated = try saveLocked(state)
            if !removedIPAs.isEmpty {
                pruneUnusedIPAs(removedIPAs, keeping: apps)
            }
            return updated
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

    enum Recovery {
        case login
        case signingIdentity(team: String)
    }

    func clearResolvedErrors(_ recovery: Recovery, for email: String, in state: inout [String: Any]) throws {
        guard var apps = state["apps"] as? [[String: Any]] else { return }
        let slug = EngineVault.accountSlug(email)
        var changed = false
        for index in apps.indices {
            let app = apps[index]
            guard app["signing_account"] as? String == slug else { continue }
            let code = app["last_error_code"] as? Int
            let message = app["last_error"] as? String
            switch recovery {
            case .login:
                guard ManagedApp.isSessionError(code: code, message: message) else { continue }
            case .signingIdentity(let team):
                guard app["team_id"] as? String == team,
                      ManagedApp.isSigningError(code: code, message: message) else { continue }
            }
            apps[index]["last_error"] = ""
            apps[index].removeValue(forKey: "last_error_code")
            apps[index]["retry_after"] = NSNull()
            apps[index]["failures"] = 0
            changed = true
        }
        if changed {
            var updated = state
            updated["apps"] = apps
            try saveLocked(updated)
            state = updated
        }
    }

    func rememberDeviceNames(_ names: [String: String], in state: inout [String: Any]) throws -> Bool {
        guard !names.isEmpty, var apps = state["apps"] as? [[String: Any]] else { return false }
        var changed = false
        for index in apps.indices {
            guard let udid = apps[index]["udid"] as? String,
                  let name = names[RenewalPolicy.deviceKey(udid)],
                  apps[index]["device_name"] as? String != name else { continue }
            apps[index]["device_name"] = name
            changed = true
        }
        guard changed else { return false }
        var updated = state
        updated["apps"] = apps
        try saveLocked(updated)
        state = updated
        return true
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

    private func pruneUnusedIPAs(_ candidates: Set<String>, keeping apps: [[String: Any]]) {
        let folder = root.appendingPathComponent("IPAs", isDirectory: true).resolvingSymlinksInPath().path + "/"
        let active = Set(apps.compactMap { ($0["source_ipa"] as? String).map { URL(fileURLWithPath: $0).resolvingSymlinksInPath().path } })
        for candidate in candidates {
            let resolved = URL(fileURLWithPath: candidate).resolvingSymlinksInPath().path
            guard resolved.hasPrefix(folder), !active.contains(resolved) else { continue }
            try? FileManager.default.removeItem(atPath: resolved)
        }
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
            case .invalidLibrary: return "Không đọc được dữ liệu trong library.json."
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
