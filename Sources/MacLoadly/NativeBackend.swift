import CryptoKit
import Foundation
import MacLoadlyCore

final class NativeBackend {
    private let root: URL
    private let store: LibraryStore
    private let account: AppleAccount
    private let provisioning: AppleProvisioning
    private let vault: EngineVault
    private let bonjour: [[String: Any]]
    private let transport: NativeDeviceTransport
    private let intermediate: URL
    private let caBundle: URL
    private var deviceSnapshot: NativeDeviceTransport.Scan?

    init(root: URL, resources: URL, vault: EngineVault, bonjour: [[String: Any]]) {
        self.root = root
        self.store = LibraryStore(root: root)
        self.vault = vault
        self.bonjour = bonjour
        transport = NativeDeviceTransport(vault: vault)
        caBundle = resources.appendingPathComponent("security/apple-ca.pem")
        intermediate = resources.appendingPathComponent("security/AppleWWDRCAG3.cer")
        account = AppleAccount(vault: vault, caBundle: caBundle, auditFile: root.appendingPathComponent("network-audit.jsonl"))
        provisioning = AppleProvisioning(account: account)
    }

    func run(_ fields: [String: Any]) async throws -> [String: Any] {
        let action = fields["action"] as? String ?? "status"
        if action == "devices" { return await devices() }
        var state = try store.readLocked()
        let legacy = try LegacyCredentialMigration.count(at: root)
        if legacy > 0 && ["login", "request_sms", "install", "import_xcode_identity", "refresh",
                           "list_certificates", "revoke_certificate"].contains(action) {
            throw EngineFailure("Có dữ liệu đăng nhập cũ chưa được bảo vệ. Chọn “Bảo vệ dữ liệu cũ” trước khi tiếp tục.")
        }
        switch action {
        case "status": break
        case "login":
            return try await account.login(email: fields["email"] as? String ?? "",
                                           password: fields["password"] as? String ?? "", code: fields["code"] as? String)
        case "request_sms":
            let phoneID = (fields["phone_id"] as? Int).flatMap { UInt32(exactly: $0) }
            return try await account.sendSMS(email: fields["email"] as? String ?? "", phoneID: phoneID)
        case "list_certificates", "revoke_certificate":
            let keys = ["email", "team", "serial", "fingerprint"]
            let selection = fields.filter { keys.contains($0.key) }.compactMapValues { $0 as? String }
            return try await account.certificates(selection: action == "revoke_certificate" ? selection : nil)
        case "logout":
            account.logout()
        case "import_xcode_identity":
            guard let path = fields["p12"] as? String, let password = fields["password"] as? String else {
                throw EngineFailure("[E_XCODE_P12] Chọn file .p12 và nhập mật khẩu.")
            }
            try await SigningIdentity.importFile(URL(fileURLWithPath: path), password: password, account: account)
        case "track_installed":
            try await trackInstalled(fields, in: &state)
        case "install_signed", "install":
            try await install(fields, signed: action == "install_signed", in: &state)
        case "tick", "refresh":
            if legacy == 0 { try await renew(&state, force: action == "refresh", selected: fields["id"] as? String) }
        case "doctor":
            return await diagnostics()
        default:
            throw EngineFailure("Thao tác MacLoadly không hợp lệ.")
        }
        return try await snapshot(state, legacy: legacy)
    }

    private func scanDevices() async -> NativeDeviceTransport.Scan {
        if let deviceSnapshot { return deviceSnapshot }
        let report = await transport.scan(bonjour: bonjour)
        deviceSnapshot = report
        return report
    }

    private func devices() async -> [String: Any] {
        let report = await scanDevices()
        return ["devices": report.devices.map {
            ["udid": $0.udid, "name": $0.name, "connection": $0.connection, "ready": $0.ready]
        }, "device_error": report.warning]
    }

    private func selectedDevice(_ udid: String) async throws -> NativeDeviceTransport.Device {
        let key = RenewalPolicy.deviceKey(udid)
        guard let device = await scanDevices().devices.first(where: { RenewalPolicy.deviceKey($0.udid) == key }) else {
            throw EngineFailure("[E_DEVICE_OFFLINE] iPhone đã ngắt kết nối. Bật Wi-Fi hoặc cắm cáp rồi quét lại.")
        }
        return device
    }

    private func snapshot(_ state: [String: Any], legacy: Int) async throws -> [String: Any] {
        var reply = state.merging(await devices()) { _, updated in updated }
        let email = try account.activeEmail()
        reply["account"] = ["signed_in": email != nil, "email": email ?? "",
                            "xcode_identity": SigningIdentity.hasImported(email: email, vault: vault)]
        reply["security"] = ["legacy_files": legacy, "anisette_provider": AppleNetwork.anisetteHost]
        return reply
    }

    private func trackInstalled(_ fields: [String: Any], in state: inout [String: Any]) async throws {
        let (source, udid) = try Self.selection(fields)
        let info = try IPAInspection.preview(source)
        let bundle = try Self.bundle(info.bundle_id)
        let device = try await selectedDevice(udid)
        guard try transport.isInstalled(bundle, on: device) else {
            throw EngineFailure("[E_TRACK_NOT_INSTALLED] Không tìm thấy app có Bundle ID này trên iPhone đã chọn.")
        }
        try recordSigned(udid: udid, bundle: bundle, name: info.display_name, expiry: nil, adopted: true, in: &state)
    }

    private func install(_ fields: [String: Any], signed: Bool, in state: inout [String: Any]) async throws {
        var phase = "READ_IPA"
        do {
            let (source, udid) = try Self.selection(fields)
            if signed {
                let folder = try Self.workFolder()
                defer { try? FileManager.default.removeItem(at: folder) }
                let staged = folder.appendingPathComponent("signed.ipa")
                try IPAStage.snapshot(from: source, to: staged)
                let info = try IPAInspection.signedInfo(staged, udid: udid)
                phase = "DEVICE"
                let device = try await selectedDevice(udid)
                phase = "INSTALL"
                try transport.install(staged, on: device)
                phase = "SAVE_RECORD"
                try recordSigned(udid: udid, bundle: info.bundle_id, name: info.display_name,
                                 expiry: info.expires_at, adopted: false, in: &state)
                return
            }
            phase = "CACHE_IPA"
            let cached = try IPAStage.cache(source, in: root.appendingPathComponent("IPAs", isDirectory: true))
            phase = "DEVICE"
            let device = try await selectedDevice(udid)
            let entry = try await provisionAndInstall(cached, on: device, oldRecord: nil) { phase = $0 }
            phase = "SAVE_RECORD"
            try upsert(entry, adopted: false, in: &state)
        } catch {
            let safe = Self.safe(error)
            if safe.hasPrefix("[E_ADD_") { throw error }
            let labels = ["READ_IPA": "đọc IPA", "CACHE_IPA": "sao chép IPA vào thư viện",
                          "DEVICE": "kiểm tra kết nối iPhone", "PROVISION": "xin chứng chỉ/profile từ Apple",
                          "SIGN": "ký IPA", "INSTALL": "cài IPA lên iPhone",
                          "SAVE_RECORD": "lưu thông tin app đã cài"]
            throw EngineFailure("[E_ADD_\(phase)] Lỗi khi \(labels[phase] ?? phase). " + safe)
        }
    }

    private func renew(_ state: inout [String: Any], force: Bool, selected: String?) async throws {
        var apps = state["apps"] as? [[String: Any]] ?? []
        let renewable = apps.indices.filter { apps[$0]["signed_only"] as? Bool != true }
        guard !renewable.isEmpty, force || state["automatic"] as? Bool == true else { return }
        let connected = await scanDevices().devices.filter(\.ready).map(\.udid)
        for index in renewable {
            var entry = apps[index]
            if let selected, !selected.isEmpty, entry["id"] as? String != selected { continue }
            let record = try JSONDecoder().decode(RenewalPolicy.Record.self, from: JSONSerialization.data(withJSONObject: entry))
            guard try RenewalPolicy.isEligible(record, connected: connected, force: force) else { continue }
            do {
                let (source, udid) = try Self.selection(["ipa": entry["source_ipa"] as Any, "udid": entry["udid"] as Any])
                let device = try await selectedDevice(udid)
                let latest = try await provisionAndInstall(source, on: device, oldRecord: entry) { _ in }
                entry.merge(latest.filter { $0.key != "id" && $0.key != "enabled" && $0.key != "last_success" }) { _, new in new }
                entry["last_success"] = Self.timestamp()
                entry["last_error"] = ""
                entry["retry_after"] = NSNull()
                entry["failures"] = 0
            } catch {
                let failures = min(max(entry["failures"] as? Int ?? 0, 0), Int.max - 1) + 1
                entry["last_error"] = Self.safe(error)
                entry["failures"] = failures
                entry["retry_after"] = RenewalPolicy.retryAfter(failures: failures)
            }
            apps[index] = entry
            state["apps"] = apps
            try store.saveLocked(state)
        }
    }

    private func provisionAndInstall(_ source: URL, on device: NativeDeviceTransport.Device, oldRecord: [String: Any]?,
                                     phase: (String) -> Void) async throws -> [String: Any] {
        phase("READ_IPA")
        let preview = try IPAInspection.preview(source)
        let original = try Self.bundle(preview.bundle_id)
        if preview.encrypted == true { throw EngineFailure("[E_IPA_ENCRYPTED] IPA bị mã hóa FairPlay, không thể ký lại.") }
        let platformByDevice = ["iphone": "ios", "ipad": "ios", "ipod": "ios", "appletv": "tvos",
                                "watch": "watchos", "realitydevice": "visionos"]
        if let platform = preview.platform, let kind = device.deviceClass?.lowercased(),
           let actual = platformByDevice[kind], actual != platform {
            throw EngineFailure("[E_IPA_PLATFORM] IPA được build cho nền tảng khác với thiết bị đã chọn.")
        }
        phase("DEVICE")
        try transport.prepare(device)
        let options = oldRecord?["options"] as? [String: Any] ?? [:]
        let displayName = options["display_name"] as? String
        let version = options["bundle_version"] as? String
        let name = displayName ?? preview.display_name ?? original
        let removeExtensions = options["remove_extensions"] as? Bool ?? true
        let removeUISupportedDevices = options["remove_uisd"] as? Bool ?? true
        let share = options["enable_file_sharing"] as? Bool ?? false
        let folder = try Self.workFolder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let output = folder.appendingPathComponent("signed.ipa")
        let issuer = try Data(contentsOf: intermediate)
        phase("PROVISION")
        var assets = try await provisioning.prepare(bundleID: original, explicitBundleID: oldRecord?["bundle_id"] as? String,
                                                     expectedTeam: oldRecord?["team_id"] as? String, udid: device.udid,
                                                     deviceName: device.name, appName: name)
        let expiryFormat = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
        let oldExpiry = oldRecord?["expires_at"] as? String
        try RenewalPolicy.checkExpiration(old: oldExpiry, new: expiryFormat.format(assets.expires))
        for attempt in 0...2 {
            phase("SIGN")
            try IPASigner.sign(source, to: output, assets: assets, intermediate: issuer,
                               options: .init(bundleID: assets.bundleID, displayName: displayName, bundleVersion: version,
                                              removeExtensions: removeExtensions, removeUISupportedDevices: removeUISupportedDevices,
                                              enableFileSharing: share, zipLevel: device.usesCoreDevice ? 1 : 6),
                               temporaryDirectory: folder)
            phase("INSTALL")
            do {
                try transport.install(output, on: device)
                break
            } catch let failure as DeviceInstallFailure where failure.isVerificationFailure && attempt < 2 {
                let old = assets
                phase("PROVISION")
                assets = try await provisioning.refreshProfile(old, udid: device.udid)
                try RenewalPolicy.checkExpiration(old: oldExpiry, new: expiryFormat.format(assets.expires))
                if !old.importedIdentity, let profileID = old.profileID,
                   profileID.caseInsensitiveCompare(assets.profileID ?? "") != .orderedSame {
                    transport.retireProfile(profileID, on: device)
                }
            }
        }
        let installed = Self.timestamp()
        var record: [String: Any] = [
            "id": Self.id(udid: device.udid, bundleID: assets.bundleID), "enabled": true,
            "status": "installed", "name": name, "bundle_id": assets.bundleID, "udid": device.udid,
            "team_id": assets.team, "source_ipa": source.resolvingSymlinksInPath().path,
            "installed_at": installed, "last_success": installed, "last_error": "",
            "expires_at": expiryFormat.format(assets.expires),
            "options": oldRecord?["options"] ?? [
                "bundle_id": assets.importedIdentity ? original as Any : NSNull(),
                "display_name": NSNull(), "bundle_version": NSNull(), "remove_extensions": removeExtensions,
                "remove_uisd": removeUISupportedDevices, "enable_file_sharing": share
            ]
        ]
        if let icon = preview.icon { record["icon"] = "data:image/png;base64," + icon.base64EncodedString() }
        return record
    }

    private func recordSigned(udid: String, bundle: String, name: String?, expiry: String?, adopted: Bool,
                              in state: inout [String: Any]) throws {
        let entry: [String: Any] = ["udid": udid, "bundle_id": bundle, "name": name as Any? ?? NSNull(),
                                    "enabled": false, "signed_only": true, "expires_at": expiry as Any? ?? NSNull(),
                                    "last_success": adopted ? NSNull() : Self.timestamp() as Any,
                                    "id": Self.id(udid: udid, bundleID: bundle)]
        try upsert(entry, adopted: adopted, in: &state)
    }

    private func upsert(_ entry: [String: Any], adopted: Bool, in state: inout [String: Any]) throws {
        var apps = state["apps"] as? [[String: Any]] ?? []
        let id = entry["id"] as? String
        let bundle = entry["bundle_id"] as? String
        let device = (entry["udid"] as? String).map(RenewalPolicy.deviceKey)
        func matches(_ existing: [String: Any]) -> Bool {
            existing["id"] as? String == id || (existing["bundle_id"] as? String == bundle
                && (existing["udid"] as? String).map(RenewalPolicy.deviceKey) == device)
        }
        let existing = apps.first(where: matches)
        if adopted, existing != nil { return }
        var updated = entry
        if let previousID = existing?["id"] { updated["id"] = previousID }
        apps.removeAll(where: matches)
        apps.append(updated)
        state["apps"] = apps
        try store.saveLocked(state)
    }

    private func diagnostics() async -> [String: Any] {
        let report = await scanDevices()
        let sign = IPASigner.available && FileManager.default.isReadableFile(atPath: intermediate.path)
        let ca = FileManager.default.isReadableFile(atPath: caBundle.path)
        return ["checks": [
            ["name": "Keychain", "status": "ok", "message": "Đọc được kho lưu trữ MacLoadly."],
            ["name": "Ký IPA", "status": sign ? "ok" : "error", "message": "Security.framework"],
            ["name": "Chứng chỉ TLS", "status": ca ? "ok" : "error", "message": "Chứng chỉ Apple đóng gói trong ứng dụng."],
            ["name": "Thiết bị", "status": report.devices.contains(where: \.ready) ? "ok" : "warn",
             "message": report.warning.isEmpty ? "Tìm thấy \(report.devices.count) thiết bị qua USB/Wi-Fi." : report.warning]
        ]]
    }

    private static func workFolder() throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("MacLoadly-sign-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        return folder
    }

    private static func id(udid: String, bundleID: String) -> String {
        SHA256.hash(data: Data((udid + ":" + bundleID).utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private static func timestamp() -> String {
        Date.ISO8601FormatStyle(includingFractionalSeconds: true).format(Date())
    }

    private static func selection(_ fields: [String: Any]) throws -> (URL, String) {
        guard let ipa = fields["ipa"] as? String, !ipa.isEmpty, let udid = fields["udid"] as? String, !udid.isEmpty else {
            throw EngineFailure("Chọn file IPA và iPhone trước khi tiếp tục.")
        }
        let url = URL(fileURLWithPath: ipa).resolvingSymlinksInPath()
        guard FileManager.default.isReadableFile(atPath: url.path) else {
            throw EngineFailure("[E_FILE_MISSING] Không đọc được file IPA đã chọn.")
        }
        return (url, udid)
    }

    private static func bundle(_ value: String?) throws -> String {
        guard let value, !value.isEmpty else { throw EngineFailure("[E_IPA_BUNDLE_ID] IPA thiếu Bundle ID hợp lệ.") }
        return value
    }

    private static func safe(_ error: Error) -> String {
        if let known = error as? LocalizedError, let message = known.errorDescription { return message }
        return "[E_OPERATION] Thao tác chưa hoàn tất. Dùng Chẩn đoán để kiểm tra từng thành phần."
    }
}
