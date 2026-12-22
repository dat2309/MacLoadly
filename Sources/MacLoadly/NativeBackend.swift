import CryptoKit
import Foundation
import MacLoadlyCore

struct OperationProgress: Equatable, Sendable {
    enum Stage: Equatable, Sendable {
        case queued
        case skippedOffline
        case preparingInstallation
        case cachingIPA
        case checkingDevice
        case readingIPA(IPAInspection.InspectionStep)
        case checkingCompatibility
        case preparingDevice
        case waitingForProvisioning
        case provisioning(AppleProvisioning.Step)
        case checkingNewExpiry
        case retiringPreviousProfile
        case signing(IPASigner.Step)
        case installing
        case openingInstallServices
        case coreDevice(CoreDeviceTransport.InstallStep)
        case transferring(Int)
        case confirmingInstall(DeviceInstallationStep, Int?)
        case cleaningStagedIPA
        case recordingInstallation
        case savingInstallation
        case saving
        case completed
        case failed

        var label: String { display.label }
        var percent: Int { display.percent }

        var installationErrorCode: String? {
            switch self {
            case .readingIPA, .checkingCompatibility: return "READ_IPA"
            case .preparingDevice: return "DEVICE"
            case .provisioning, .checkingNewExpiry, .retiringPreviousProfile: return "PROVISION"
            case .signing: return "SIGN"
            case .installing: return "INSTALL"
            default: return nil
            }
        }

        private var display: (label: String, percent: Int) {
            switch self {
            case .queued: return ("Đang chờ gia hạn", 0)
            case .skippedOffline: return ("Bỏ qua vì iPhone không phản hồi", 0)
            case .preparingInstallation: return ("Đang chuẩn bị ký và cài IPA…", 0)
            case .cachingIPA: return ("Đang sao chép IPA vào thư viện…", 5)
            case .checkingDevice: return ("Đang kiểm tra kết nối iPhone…", 0)
            case .readingIPA(let step): return Self.inspectionDisplay(step, from: 10, to: 17)
            case .checkingCompatibility: return ("Đang kiểm tra IPA có phù hợp với thiết bị…", 18)
            case .preparingDevice: return ("Đang chuẩn bị iPhone…", 20)
            case .waitingForProvisioning: return ("Đang chờ lấy hồ sơ ký từ Apple…", 25)
            case .provisioning(let step):
                switch step {
                case .selectingAccount: return ("Đang xác định tài khoản ký…", 30)
                case .checkingTeam: return ("Đang kiểm tra team với Apple…", 32)
                case .checkingCertificates: return ("Đang lấy danh sách chứng chỉ từ Apple…", 34)
                case .validatingSigningIdentity: return ("Đang đối chiếu khóa ký với chứng chỉ…", 35)
                case .checkingRegisteredDevice: return ("Đang kiểm tra iPhone đã đăng ký…", 38)
                case .registeringDevice: return ("Đang đăng ký iPhone với Apple…", 40)
                case .checkingAppID: return ("Đang tra cứu App ID…", 42)
                case .registeringAppID: return ("Đang đăng ký App ID…", 44)
                case .downloadingProfile: return ("Đang tải profile từ Apple…", 46)
                case .downloadingReplacementProfile: return ("Đang xin lại profile từ Apple…", 46)
                case .verifyingProfile: return ("Đang xác minh profile…", 48)
                case .matchingProfile: return ("Đang đối chiếu profile với iPhone và chứng chỉ…", 48)
                }
            case .checkingNewExpiry: return ("Đang đối chiếu thời hạn mới…", 49)
            case .retiringPreviousProfile: return ("Đang dọn profile cũ trên iPhone…", 49)
            case .signing(let step):
                switch step {
                case .checkingSignature: return ("Đang kiểm tra điều kiện ký IPA…", 50)
                case .readingSource(let inspection): return Self.inspectionDisplay(inspection, from: 50, to: 52)
                case .checkingProfile: return ("Đang kiểm tra profile và chứng chỉ trước khi ký…", 52)
                case .extractingIPA(let extraction): return Self.extractionDisplay(extraction, from: 53, to: 56)
                case .configuringBundle: return ("Đang cập nhật thông tin app…", 57)
                case .embeddingProfile: return ("Đang gắn profile vào app…", 58)
                case .preparingEntitlements: return ("Đang chuẩn bị các quyền ký của app…", 59)
                case .signingComponents: return ("Đang ký framework và các thành phần của app…", 60)
                case .signingComponent(let name, let completed):
                    return ("Đang ký \(name) · Đã ký \(completed) thành phần", 61)
                case .signedComponents(let completed):
                    return ("Đã ký \(completed) thành phần", 62)
                case .signingApp: return ("Đang ký app chính…", 64)
                case .packagingIPA: return ("Đang đóng gói IPA đã ký…", 66)
                case .packagingEntries(let completed, let total):
                    let percent = 66 + Int(2 * Double(completed) / Double(total))
                    return ("Đang nén IPA · \(completed)/\(total) mục", percent)
                case .finalizingIPA: return ("Đang lưu IPA đã ký…", 69)
                }
            case .installing: return ("Đang chuẩn bị cài lên iPhone…", 70)
            case .openingInstallServices: return ("Đang mở dịch vụ cài đặt trên iPhone…", 71)
            case .coreDevice(let step):
                switch step {
                case .preparingDevice: return ("Đang kiểm tra iPhone qua Xcode…", 70)
                case .extractingApp(let extraction): return Self.extractionDisplay(extraction, from: 72, to: 75)
                case .installingApp: return ("Xcode đang xử lý cài đặt…", 76)
                case .connectedToDevice: return ("Xcode đã thiết lập kết nối với iPhone…", 77)
                case .enablingDeveloperServices: return ("Xcode đang mở dịch vụ phát triển trên iPhone…", 79)
                case .waitingForDevice: return ("Đang chờ Xcode chuyển và cài app lên iPhone…", 83)
                case .checkingResult: return ("Đang kiểm tra kết quả cài từ Xcode…", 96)
                case .cleaningUp: return ("Đang dọn gói cài tạm trên Mac…", 97)
                }
            case .transferring(let transferred):
                return ("Đang gửi IPA lên iPhone · \(transferred)% tệp", 72)
            case .confirmingInstall(let step, let devicePercent):
                let (label, estimate) = Self.deviceInstallDisplay(step)
                return (devicePercent.map { "\(label) · \($0)% bước cài" } ?? label, estimate)
            case .cleaningStagedIPA: return ("Đang dọn IPA tạm trên iPhone…", 97)
            case .recordingInstallation: return ("Đang cập nhật bản ghi app đã cài…", 97)
            case .savingInstallation: return ("Đang lưu app vào danh sách…", 98)
            case .saving: return ("Đang lưu hạn mới…", 98)
            case .completed: return ("Đã gia hạn", 100)
            case .failed: return ("Gia hạn chưa hoàn tất", 0)
            }
        }

        private static func inspectionDisplay(
            _ step: IPAInspection.InspectionStep, from start: Int, to end: Int
        ) -> (label: String, percent: Int) {
            let detail: (label: String, weight: Int)
            switch step {
            case .scanningFiles(let count):
                detail = (count == 0 ? "Đang quét cấu trúc IPA…" : "Đang quét IPA · \(count) tệp", 0)
            case .readingAppInfo: detail = ("Đang đọc thông tin app trong IPA…", 2)
            case .locatingExecutableAndIcons: detail = ("Đang tìm tệp thực thi và icon trong IPA…", 3)
            case .checkingEncryption: detail = ("Đang kiểm tra mã hóa của tệp thực thi…", 4)
            case .readingIcon: detail = ("Đang đọc icon của app…", 5)
            case .preparingPreview: detail = ("Đang chuẩn bị thông tin gói IPA…", 7)
            }
            return (detail.label, start + (end - start) * detail.weight / 7)
        }

        private static func deviceInstallDisplay(_ step: DeviceInstallationStep) -> (String, Int) {
            switch step {
            case .starting: return ("iPhone đang chuẩn bị cài đặt…", 90)
            case .preparingStagingDirectory: return ("iPhone đang chuẩn bị thư mục cài đặt…", 90)
            case .extractingPackage: return ("iPhone đang giải nén gói cài…", 91)
            case .inspectingPackage: return ("iPhone đang kiểm tra gói cài…", 92)
            case .waitingForInstallLock: return ("iPhone đang chờ lượt cài đặt…", 92)
            case .checkingRequirements: return ("iPhone đang kiểm tra điều kiện cài app…", 92)
            case .verifyingApp: return ("iPhone đang xác minh chữ ký app…", 93)
            case .creatingContainer: return ("iPhone đang chuẩn bị vùng dữ liệu app…", 94)
            case .installingApp: return ("iPhone đang cài app…", 95)
            case .registeringApp: return ("iPhone đang đăng ký app đã cài…", 96)
            case .checkingInstalledApp: return ("iPhone đang kiểm tra app sau khi cài…", 96)
            case .applyingSandbox: return ("iPhone đang thiết lập vùng cách ly cho app…", 96)
            case .finishing: return ("iPhone đang hoàn tất cài đặt…", 97)
            }
        }

        private static func extractionDisplay(
            _ step: IPAInspection.ExtractionStep, from start: Int, to end: Int
        ) -> (label: String, percent: Int) {
            switch step {
            case .scanningArchive:
                return ("Đang đọc danh sách mục trong IPA…", start)
            case .extractingEntries(let completed, let total):
                let percent = start + Int(Double(end - start) * Double(completed) / Double(total))
                return ("Đang giải nén IPA · \(completed)/\(total) mục", percent)
            case .validatingFiles:
                return ("Đang kiểm tra các mục đã giải nén…", end)
            }
        }
    }

    let appID: String?
    let stage: Stage
    let percent: Int

    static func transferFraction(sent: Int64, total: Int64) -> Double {
        guard total > 0 else { return 0 }
        return Double(min(max(sent, 0), total)) / Double(total)
    }

    static func transferPercent(sent: Int64, total: Int64) -> Int {
        let start = Stage.transferring(0).percent
        let fraction = transferFraction(sent: sent, total: total)
        return start + Int(fraction * Double(Stage.confirmingInstall(.starting, nil).percent - start))
    }

    static func deviceInstallPercent(_ percent: Int) -> Int {
        let start = Stage.confirmingInstall(.starting, nil).percent
        let end = Stage.confirmingInstall(.finishing, nil).percent
        return start + (end - start) * min(max(percent, 0), 100) / 100
    }
}

private final class OperationProgressReporter: @unchecked Sendable {
    private let appID: String?
    private let publish: (@Sendable (OperationProgress) -> Void)?
    private let lock = NSLock()
    private var lastProgress: OperationProgress?
    private var lastErrorCode: String?

    init(appID: String? = nil, publish: (@Sendable (OperationProgress) -> Void)?) {
        self.appID = appID
        self.publish = publish
    }

    var hasProgress: Bool { publish != nil }
    var installationErrorCode: String? { lock.withLock { lastErrorCode } }

    func report(_ stage: OperationProgress.Stage, percent: Int? = nil) {
        lock.withLock {
            if let code = stage.installationErrorCode { lastErrorCode = code }
            guard let publish else { return }
            let update = OperationProgress(
                appID: appID, stage: stage, percent: max(lastProgress?.percent ?? 0, percent ?? stage.percent))
            guard update != lastProgress else { return }
            lastProgress = update
            publish(update)
        }
    }

    func reportInstallation(_ update: NativeDeviceTransport.InstallProgress) {
        switch update {
        case .openingInstallServices:
            report(.openingInstallServices)
        case .transferring(let sent, let total):
            let transferred = Int(100 * OperationProgress.transferFraction(sent: sent, total: total))
            report(.transferring(transferred), percent: OperationProgress.transferPercent(sent: sent, total: total))
        case .deviceInstall(let step, let percent):
            report(.confirmingInstall(step, percent), percent: percent.map(OperationProgress.deviceInstallPercent))
        case .cleaningStagedIPA:
            report(.cleaningStagedIPA)
        case .coreDevice(let step):
            report(.coreDevice(step))
        }
    }
}

actor NativeBackend {
    private static let deviceWork = DispatchQueue(label: "MacLoadly.device-work", qos: .utility, attributes: .concurrent)
    private static let parallelRenewalLimit = 3

    private let root: URL
    private let store: LibraryStore
    private let account: AppleAccount
    private let provisioning: AppleProvisioning
    private let bonjour: [[String: Any]]
    private let transport: NativeDeviceTransport
    private let intermediate: URL
    private let caBundle: URL
    private var deviceSnapshot: NativeDeviceTransport.Scan?
    private var vaultInUse = false
    private var vaultWaiters: [CheckedContinuation<Void, Never>] = []

    init(root: URL, resources: URL, vault: EngineVault, bonjour: [[String: Any]],
         transport: NativeDeviceTransport? = nil, account: AppleAccount? = nil, server: AnisetteServer? = nil) {
        self.root = root
        self.store = LibraryStore(root: root)
        self.bonjour = bonjour
        self.transport = transport ?? NativeDeviceTransport(vault: vault)
        let caBundle = resources.appendingPathComponent("security/apple-ca.pem")
        self.caBundle = caBundle
        intermediate = resources.appendingPathComponent("security/AppleWWDRCAG3.cer")
        let client = account ?? AppleAccount(vault: vault, caBundle: caBundle,
                                             auditFile: root.appendingPathComponent("network-audit.jsonl"), server: server)
        self.account = client
        provisioning = AppleProvisioning(account: client)
    }

    func run(_ fields: [String: Any], progress: (@Sendable (OperationProgress) -> Void)? = nil) async throws -> Data {
        try await JSONSerialization.data(withJSONObject: response(fields, progress: progress))
    }

    private func response(_ fields: [String: Any], progress: (@Sendable (OperationProgress) -> Void)?) async throws -> [String: Any] {
        let action = fields["action"] as? String ?? "status"
        if action == "devices" {
            let report = await scanDevices()
            var reply = deviceFields(report)
            if !report.devices.isEmpty, var state = try? store.readLocked(),
               rememberDeviceNames(from: report, in: &state) {
                reply["apps"] = state["apps"]
            }
            return reply
        }
        let phoneID = (fields["phone_id"] as? Int).flatMap { UInt32(exactly: $0) }
        var state = try store.readLocked()
        switch action {
        case "status": break
        case "login":
            let email = fields["email"] as? String ?? ""
            let previous = fields["reauthenticate"] as? Bool == true ? try account.activeEmail() : nil
            var result = try await account.login(email: email, password: fields["password"] as? String ?? "",
                                                 code: fields["code"] as? String, phoneID: phoneID)
            if result["login_status"] as? String == "authenticated" {
                do {
                    if let sync = try await provisioning.syncSigningIdentity(email: email) {
                        result["signing_message"] = sync.message
                        if sync.hasIdentity {
                            try? store.clearResolvedErrors(.signingIdentity(team: sync.team), for: email, in: &state)
                        }
                    }
                } catch {
                    result["signing_message"] = "Chưa kiểm tra được chứng chỉ sau khi đăng nhập. Bạn có thể kiểm tra trong Quản lý chứng chỉ."
                }
                if let previous { try account.select(email: previous) }
                try store.clearResolvedErrors(.login, for: email, in: &state)
            }
            return result
        case "request_sms":
            return try await account.sendSMS(email: fields["email"] as? String ?? "", phoneID: phoneID)
        case "local_identities":
            return try account.localIdentities()
        case "export_identity", "delete_identity":
            guard let email = fields["email"] as? String, let fingerprint = fields["fingerprint"] as? String,
                  action != "delete_identity" || fields["confirmed"] as? Bool == true else {
                throw EngineFailure("Chọn và xác nhận danh tính ký trước khi tiếp tục.")
            }
            try account.manageLocalIdentity(email: email, fingerprint: fingerprint, deleting: action == "delete_identity",
                                            destination: (fields["path"] as? String).map { URL(fileURLWithPath: $0) },
                                            password: fields["password"] as? String)
            return [:]
        case "restore_identity", "request_certificate":
            guard let email = fields["email"] as? String, let team = fields["team"] as? String,
                  fields["confirmed"] as? Bool == true else {
                throw EngineFailure("Xác nhận tài khoản và team trước khi tiếp tục.")
            }
            let message = try await provisioning.recoverSigningIdentity(email: email, team: team,
                                                                       requestNew: action == "request_certificate")
            try store.clearResolvedErrors(.signingIdentity(team: team), for: email, in: &state)
            var result = try await snapshot(state, devices: scanDevices())
            result["signing_message"] = message
            return result
        case "list_certificates", "revoke_certificate":
            let keys = ["email", "team", "serial", "fingerprint"]
            let selection = fields.filter { keys.contains($0.key) }.compactMapValues { $0 as? String }
            return try await account.certificates(selection: action == "revoke_certificate" ? selection : nil,
                                                  forceReload: fields["force_reload"] as? Bool == true)
        case "logout":
            try account.logout()
        case "select_account":
            try account.select(email: fields["email"] as? String ?? "")
        case "refresh_accounts":
            try await account.refreshSavedAccounts(onlyMissing: fields["only_missing"] as? Bool == true)
        case "import_xcode_identity":
            guard let path = fields["p12"] as? String, let password = fields["password"] as? String else {
                throw EngineFailure("Chọn file .p12 và nhập mật khẩu.")
            }
            let imported = try await SigningIdentity.importFile(URL(fileURLWithPath: path), password: password, account: account)
            try store.clearResolvedErrors(.signingIdentity(team: imported.team), for: imported.email, in: &state)
        case "track_installed":
            try await trackInstalled(fields, in: &state)
        case "install_signed", "install":
            try await install(fields, signed: action == "install_signed", in: &state, progress: progress)
        case "tick", "refresh":
            try await renew(&state, force: action == "refresh", selected: fields["id"] as? String, progress: progress)
        case "doctor":
            return await diagnostics()
        default:
            throw EngineFailure("Thao tác MacLoadly không hợp lệ.")
        }
        let report = await scanDevices()
        rememberDeviceNames(from: report, in: &state)
        return try snapshot(state, devices: report)
    }

    private func scanDevices() async -> NativeDeviceTransport.Scan {
        if let deviceSnapshot { return deviceSnapshot }
        let report = await transport.scan(bonjour: bonjour)
        deviceSnapshot = report
        return report
    }

    private func deviceFields(_ report: NativeDeviceTransport.Scan) -> [String: Any] {
        return ["devices": report.devices.map {
            ["udid": $0.udid, "name": $0.name, "connection": $0.connection, "ready": $0.ready]
        }, "device_error": report.warning]
    }

    @discardableResult
    private func rememberDeviceNames(from report: NativeDeviceTransport.Scan, in state: inout [String: Any]) -> Bool {
        var names: [String: String] = [:]
        for device in report.devices {
            names[RenewalPolicy.deviceKey(device.udid)] = ManagedApp.knownDeviceName(device.name)
        }
        return (try? store.rememberDeviceNames(names, in: &state)) ?? false
    }

    private func selectedDevice(_ udid: String) async throws -> NativeDeviceTransport.Device {
        let key = RenewalPolicy.deviceKey(udid)
        guard let device = await scanDevices().devices.first(where: { RenewalPolicy.deviceKey($0.udid) == key }) else {
            throw EngineFailure("iPhone đã ngắt kết nối. Bật Wi-Fi hoặc cắm cáp rồi quét lại.")
        }
        return device
    }

    private func snapshot(_ state: [String: Any], devices: NativeDeviceTransport.Scan) throws -> [String: Any] {
        var reply = state.merging(deviceFields(devices)) { _, updated in updated }
        let email = try account.activeEmail()
        reply["account"] = ["signed_in": email != nil, "email": email ?? ""]
        reply["accounts"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(account.savedAccounts()))
        reply["security"] = ["anisette_provider": account.preferredServer.rawValue]
        return reply
    }

    private func trackInstalled(_ fields: [String: Any], in state: inout [String: Any]) async throws {
        let (source, udid) = try Self.selection(fields)
        let info = try IPAInspection.preview(source)
        let bundle = try Self.bundle(info.bundle_id)
        let device = try await selectedDevice(udid)
        guard try transport.isInstalled(bundle, on: device) else {
            throw EngineFailure("Không tìm thấy app có Bundle ID này trên iPhone đã chọn.")
        }
        try recordSigned(device: device, bundle: bundle, name: info.display_name, expiry: nil,
                         teamID: nil, icon: info.icon, adopted: true, in: &state)
    }

    private func install(_ fields: [String: Any], signed: Bool, in state: inout [String: Any],
                         progress: (@Sendable (OperationProgress) -> Void)?) async throws {
        var phase = "READ_IPA"
        let reporter = OperationProgressReporter(publish: progress)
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
                try recordSigned(device: device, bundle: info.bundle_id, name: info.display_name,
                                 expiry: info.expires_at, teamID: info.team_id, icon: info.icon, adopted: false, in: &state)
                return
            }
            phase = "CACHE_IPA"
            reporter.report(.cachingIPA)
            let cached = try IPAStage.cache(source, in: root.appendingPathComponent("IPAs", isDirectory: true))
            phase = "DEVICE"
            reporter.report(.checkingDevice)
            let device = try await selectedDevice(udid)
            let entry = try await provisionAndInstall(cached, on: device, oldRecord: nil, reporter: reporter)
            phase = "SAVE_RECORD"
            reporter.report(.savingInstallation)
            try upsert(entry, adopted: false, in: &state)
        } catch {
            if error is IPAInputFailure || error is AppleProvisioning.MissingSigningKey { throw error }
            if phase == "DEVICE", let code = reporter.installationErrorCode { phase = code }
            let labels = ["READ_IPA": "đọc IPA", "CACHE_IPA": "sao chép IPA vào thư viện",
                          "DEVICE": "kiểm tra kết nối iPhone", "PROVISION": "xin chứng chỉ/profile từ Apple",
                          "SIGN": "ký IPA", "INSTALL": "cài IPA lên iPhone",
                          "SAVE_RECORD": "lưu thông tin app đã cài"]
            throw EngineFailure("Lỗi khi \(labels[phase] ?? phase). " + Self.safe(error))
        }
    }

    private struct RenewalJob: Sendable {
        let index: Int
        let entry: Data
        let device: NativeDeviceTransport.Device
        let reporter: OperationProgressReporter
    }

    private enum RenewalOutcome: Sendable {
        case skippedOffline
        case installed(Data)
        case failed(String, code: Int? = nil)
    }

    private func renew(_ state: inout [String: Any], force: Bool, selected: String?,
                       progress: (@Sendable (OperationProgress) -> Void)?) async throws {
        var apps = state["apps"] as? [[String: Any]] ?? []
        let renewable = apps.indices.filter { apps[$0]["signed_only"] as? Bool != true }
        guard !renewable.isEmpty, force || state["automatic"] as? Bool == true else { return }
        guard try account.activeEmail() != nil else {
            if force { throw EngineFailure("Đăng nhập Apple để tiếp tục gia hạn.") }
            return
        }
        let selectedID = selected.flatMap { $0.isEmpty ? nil : $0 }
        if let selectedID, renewable.contains(where: { apps[$0]["id"] as? String == selectedID }) {
            progress?(OperationProgress(appID: selectedID, stage: .checkingDevice, percent: OperationProgress.Stage.checkingDevice.percent))
        }
        let devices = await scanDevices().devices.filter(\.ready)
        let readyDevices = Dictionary(devices.map { (RenewalPolicy.deviceKey($0.udid), $0) },
                                      uniquingKeysWith: { first, _ in first })
        let connected = Array(readyDevices.keys)
        if force, let selectedID {
            guard let index = renewable.first(where: { apps[$0]["id"] as? String == selectedID }),
                  let udid = apps[index]["udid"] as? String else {
                throw EngineFailure("Không tìm thấy app có thể gia hạn trong thư viện.")
            }
            guard readyDevices[RenewalPolicy.deviceKey(udid)] != nil else { return }
        }

        func save(_ outcome: RenewalOutcome, at index: Int, reporter: OperationProgressReporter) throws {
            var entry = apps[index]
            let stage: OperationProgress.Stage
            switch outcome {
            case .skippedOffline:
                reporter.report(.skippedOffline)
                return
            case .installed(let data):
                let latest = try Self.renewalEntry(from: data)
                reporter.report(.saving)
                entry.merge(latest.filter { $0.key != "id" && $0.key != "enabled" && $0.key != "last_success" }) { _, new in new }
                entry["last_success"] = Self.timestamp()
                entry["last_error"] = ""
                entry.removeValue(forKey: "last_error_code")
                entry["retry_after"] = NSNull()
                entry["failures"] = 0
                stage = .completed
            case .failed(let message, let code):
                let failures = min(max(entry["failures"] as? Int ?? 0, 0), Int.max - 1) + 1
                entry["last_error"] = message
                entry["last_error_code"] = code
                entry["failures"] = failures
                entry["retry_after"] = RenewalPolicy.retryAfter(failures: failures)
                stage = .failed
            }
            apps[index] = entry
            state["apps"] = apps
            try store.saveLocked(state)
            reporter.report(stage)
        }

        let savedSigningAccounts = Set(account.savedAccounts().map { EngineVault.accountSlug($0.email) })
        var jobs: [RenewalJob] = []
        for index in renewable {
            var entry = apps[index]
            entry.removeValue(forKey: "icon")
            let id = entry["id"] as? String
            if let selectedID, id != selectedID { continue }
            if let signingAccount = entry["signing_account"] as? String,
               !savedSigningAccounts.contains(signingAccount) {
                if force, selectedID != nil {
                    throw EngineFailure("Thêm lại tài khoản Apple đã ký app này để gia hạn.")
                }
                continue
            }
            let reporter = OperationProgressReporter(appID: id, publish: id == nil ? nil : progress)
            do {
                let data = try JSONSerialization.data(withJSONObject: entry)
                let record = try JSONDecoder().decode(RenewalPolicy.Record.self, from: data)
                guard try RenewalPolicy.isEligible(record, connected: connected, force: force),
                      let udid = entry["udid"] as? String,
                      let device = readyDevices[RenewalPolicy.deviceKey(udid)] else { continue }
                jobs.append(RenewalJob(index: index, entry: data, device: device, reporter: reporter))
            } catch {
                try save(.failed(Self.safe(error)), at: index, reporter: reporter)
            }
        }
        if force && selectedID == nil {
            let queues = Dictionary(grouping: jobs) { RenewalPolicy.deviceKey($0.device.udid) }
                .values.sorted { $0[0].index < $1[0].index }
            for (index, queue) in queues.enumerated() {
                let waiting = queue.dropFirst(index < Self.parallelRenewalLimit ? 1 : 0)
                for job in waiting { job.reporter.report(.queued) }
            }
            try await runRenewalQueues(queues, operation: { job in
                return await self.renewApp(job)
            }) { job, outcome in
                try save(outcome, at: job.index, reporter: job.reporter)
            }
        } else {
            for job in jobs {
                let outcome = await renewApp(job)
                try save(outcome, at: job.index, reporter: job.reporter)
            }
        }
    }

    // Start at most three phones. Reuse a slot only after its active job finishes
    // and the parent saves the result, so no two jobs install on the same phone.
    private func runRenewalQueues<Job: Sendable, Outcome: Sendable>(
        _ queues: [[Job]], operation: @escaping @Sendable (Job) async -> Outcome,
        save: (Job, Outcome) throws -> Void
    ) async throws {
        let error = await withTaskGroup(of: (Int, Job, Outcome).self, returning: (any Error)?.self) { group in
            var remaining = queues.map { $0.makeIterator() }
            var pendingDevices = remaining.indices.makeIterator()
            var firstSaveError: (any Error)?

            func submit(_ deviceIndex: Int) -> Bool {
                guard let job = remaining[deviceIndex].next() else { return false }
                group.addTask { (deviceIndex, job, await operation(job)) }
                return true
            }

            for _ in 0..<Self.parallelRenewalLimit {
                guard let deviceIndex = pendingDevices.next() else { break }
                _ = submit(deviceIndex)
            }
            while let (deviceIndex, job, outcome) = await group.next() {
                do { try save(job, outcome) }
                catch { if firstSaveError == nil { firstSaveError = error } }
                if firstSaveError != nil || Task.isCancelled { continue }
                if !submit(deviceIndex), let next = pendingDevices.next() { _ = submit(next) }
            }
            return firstSaveError
        }
        if let error { throw error }
        try Task.checkCancellation()
    }

    private func renewApp(_ job: RenewalJob) async -> RenewalOutcome {
        do {
            try Task.checkCancellation()
            // Once a phone stops responding, skip the rest of its queue for this scan.
            let key = RenewalPolicy.deviceKey(job.device.udid)
            guard deviceSnapshot?.devices.contains(where: { RenewalPolicy.deviceKey($0.udid) == key }) == true
            else { return .skippedOffline }
            job.reporter.report(.checkingDevice)
            let installation = try await withVaultAccess { try transport.installation(for: job.device) }
            guard try await Self.offloadDeviceWork({ try installation.prepareForRenewal() }) else {
                deviceSnapshot?.removeDisconnectedDevice(udid: job.device.udid)
                return .skippedOffline
            }
            let entry = try Self.renewalEntry(from: job.entry)
            let (source, _) = try Self.selection(["ipa": entry["source_ipa"] as Any, "udid": entry["udid"] as Any])
            let latest = try await provisionAndInstall(source, on: job.device, oldRecord: entry,
                                                       preparedInstallation: installation, reporter: job.reporter)
            return .installed(try JSONSerialization.data(withJSONObject: latest))
        } catch is AppleAccount.SessionExpired {
            return .failed(AppleAccount.SessionExpired.message, code: AppleAccount.SessionExpired.code)
        } catch is AppleProvisioning.MissingSigningKey {
            return .failed(AppleProvisioning.MissingSigningKey.message, code: AppleProvisioning.MissingSigningKey.code)
        } catch {
            return .failed(Self.safe(error))
        }
    }

    private static func renewalEntry(from data: Data) throws -> [String: Any] {
        guard let entry = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw EngineFailure("Không đọc được bản ghi gia hạn.")
        }
        return entry
    }

    private func withVaultAccess<Value>(
        reporter: OperationProgressReporter? = nil, _ operation: () async throws -> Value
    ) async throws -> Value {
        // Apple provisioning and pairing both access the mutable session vault.
        if vaultInUse {
            reporter?.report(.waitingForProvisioning)
            await withCheckedContinuation { vaultWaiters.append($0) }
        } else {
            vaultInUse = true
        }
        defer {
            if vaultWaiters.isEmpty { vaultInUse = false }
            else { vaultWaiters.removeFirst().resume() }
        }
        try Task.checkCancellation()
        return try await operation()
    }

    private static func offloadDeviceWork<Value: Sendable>(
        _ work: @escaping @Sendable () throws -> Value
    ) async throws -> Value {
        try Task.checkCancellation()
        return try await withCheckedThrowingContinuation { continuation in
            deviceWork.async { continuation.resume(with: Result(catching: work)) }
        }
    }

    private func provisionAndInstall(_ source: URL, on device: NativeDeviceTransport.Device, oldRecord: [String: Any]?,
                                     preparedInstallation: NativeDeviceTransport.Installation? = nil,
                                     reporter: OperationProgressReporter) async throws -> [String: Any] {
        let preview = try await Self.offloadDeviceWork {
            try IPAInspection.preview(source) { reporter.report(.readingIPA($0)) }
        }
        reporter.report(.checkingCompatibility)
        let original = try Self.bundle(preview.bundle_id)
        if preview.encrypted == true { throw EngineFailure("IPA bị mã hóa FairPlay, không thể ký lại.") }
        let platformByDevice = ["iphone": "ios", "ipad": "ios", "ipod": "ios", "appletv": "tvos",
                                "watch": "watchos", "realitydevice": "visionos"]
        if let platform = preview.platform, let kind = device.deviceClass?.lowercased(),
           let actual = platformByDevice[kind], actual != platform {
            throw EngineFailure("IPA được build cho nền tảng khác với thiết bị đã chọn.")
        }
        let installation: NativeDeviceTransport.Installation
        if let preparedInstallation {
            installation = preparedInstallation
        } else {
            reporter.report(.preparingDevice)
            installation = try await withVaultAccess { try transport.installation(for: device) }
            try await Self.offloadDeviceWork { try installation.prepare() }
        }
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
        let bundleID = oldRecord?["bundle_id"] as? String
        let team = oldRecord?["team_id"] as? String
        let account = oldRecord?["signing_account"] as? String
        var assets = try await withVaultAccess(reporter: reporter) {
            try await provisioning.prepare(bundleID: original, explicitBundleID: bundleID,
                                           expectedTeam: team, expectedAccount: account, udid: device.udid,
                                           deviceName: device.name, appName: name) { reporter.report(.provisioning($0)) }
        }
        let expiryFormat = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
        let oldExpiry = oldRecord?["expires_at"] as? String
        reporter.report(.checkingNewExpiry)
        try RenewalPolicy.checkExpiration(old: oldExpiry, new: expiryFormat.format(assets.expires))
        for attempt in 0...2 {
            let current = assets
            try await Self.offloadDeviceWork {
                reporter.report(.signing(.checkingSignature))
                let signingProgress: ((IPASigner.Step) -> Void)? = reporter.hasProgress
                    ? { reporter.report(.signing($0)) } : nil
                try IPASigner.sign(source, to: output, assets: current, intermediate: issuer,
                                   options: .init(bundleID: current.bundleID, displayName: displayName, bundleVersion: version,
                                                  removeExtensions: removeExtensions, removeUISupportedDevices: removeUISupportedDevices,
                                                  enableFileSharing: share, zipLevel: device.usesCoreDevice ? 1 : 6),
                                   temporaryDirectory: folder, progress: signingProgress)
            }
            reporter.report(.installing)
            do {
                try await Self.offloadDeviceWork {
                    let installProgress: ((NativeDeviceTransport.InstallProgress) -> Void)? = reporter.hasProgress
                        ? { reporter.reportInstallation($0) } : nil
                    try installation.install(output, progress: installProgress)
                }
                break
            } catch let failure as DeviceInstallFailure where failure.isVerificationFailure && attempt < 2 {
                assets = try await withVaultAccess(reporter: reporter) {
                    try await provisioning.refreshProfile(current, udid: device.udid) { reporter.report(.provisioning($0)) }
                }
                reporter.report(.checkingNewExpiry)
                try RenewalPolicy.checkExpiration(old: oldExpiry, new: expiryFormat.format(assets.expires))
                if !current.importedIdentity, let profileID = current.profileID,
                   profileID.caseInsensitiveCompare(assets.profileID ?? "") != .orderedSame {
                    reporter.report(.retiringPreviousProfile)
                    try await Self.offloadDeviceWork { installation.retireProfile(profileID) }
                }
            }
        }
        reporter.report(.recordingInstallation)
        let installed = Self.timestamp()
        var record: [String: Any] = [
            "id": Self.id(udid: device.udid, bundleID: assets.bundleID), "enabled": true,
            "status": "installed", "name": name, "bundle_id": assets.bundleID, "udid": device.udid,
            "team_id": assets.team, "signing_account": EngineVault.accountSlug(assets.email),
            "source_ipa": source.resolvingSymlinksInPath().path,
            "installed_at": installed, "last_success": installed, "last_error": "",
            "expires_at": expiryFormat.format(assets.expires),
            "options": oldRecord?["options"] ?? [
                "bundle_id": assets.importedIdentity ? original as Any : NSNull(),
                "display_name": NSNull(), "bundle_version": NSNull(), "remove_extensions": removeExtensions,
                "remove_uisd": removeUISupportedDevices, "enable_file_sharing": share
            ]
        ]
        record["device_name"] = ManagedApp.knownDeviceName(device.name)
        record["icon"] = ManagedApp.encodedIcon(preview.icon)
        return record
    }

    private func recordSigned(device: NativeDeviceTransport.Device, bundle: String, name: String?, expiry: String?,
                              teamID: String?, icon: Data?, adopted: Bool, in state: inout [String: Any]) throws {
        var entry: [String: Any] = ["udid": device.udid, "bundle_id": bundle, "name": name as Any? ?? NSNull(),
                                    "team_id": teamID as Any? ?? NSNull(),
                                    "enabled": false, "signed_only": true, "expires_at": expiry as Any? ?? NSNull(),
                                    "last_success": adopted ? NSNull() : Self.timestamp() as Any,
                                    "id": Self.id(udid: device.udid, bundleID: bundle)]
        entry["device_name"] = ManagedApp.knownDeviceName(device.name)
        entry["icon"] = ManagedApp.encodedIcon(icon)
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
        if updated["device_name"] == nil { updated["device_name"] = existing?["device_name"] }
        if updated["icon"] == nil { updated["icon"] = existing?["icon"] }
        apps.removeAll(where: matches)
        apps.append(updated)
        state["apps"] = apps
        try store.saveLocked(state)
    }

    private func diagnostics() async -> [String: Any] {
        let report = await scanDevices()
        let sessionIssue: String?
        do {
            try account.validateStoredSession()
            sessionIssue = nil
        } catch {
            sessionIssue = error.localizedDescription
        }
        let signingIssue: String?
        if !IPASigner.available {
            signingIssue = "Security.framework trên máy này thiếu chức năng ký IPA cần thiết."
        } else if !FileManager.default.isReadableFile(atPath: intermediate.path) {
            signingIssue = "Không đọc được chứng chỉ Apple WWDR đi kèm MacLoadly."
        } else {
            signingIssue = nil
        }
        let ca = FileManager.default.isReadableFile(atPath: caBundle.path)
        let readyCount = report.devices.filter(\.ready).count
        let deviceMessage: String
        if !report.warning.isEmpty {
            deviceMessage = report.warning
        } else if readyCount > 0 {
            deviceMessage = "Có \(readyCount)/\(report.devices.count) thiết bị sẵn sàng qua USB/Wi-Fi."
        } else if report.devices.isEmpty {
            deviceMessage = "Chưa tìm thấy iPhone hoặc iPad qua USB/Wi-Fi."
        } else {
            deviceMessage = "Tìm thấy \(report.devices.count) thiết bị. Hãy mở khóa thiết bị và kiểm tra ghép đôi."
        }
        return ["checks": [
            ["name": "Phiên Apple", "status": sessionIssue == nil ? "ok" : "error",
             "message": sessionIssue ?? "Đọc được phiên Apple lưu trong kho mã hóa."],
            ["name": "Ký IPA", "status": signingIssue == nil ? "ok" : "error",
             "message": signingIssue ?? "Có chức năng ký IPA và chứng chỉ Apple WWDR."],
            ["name": "Chứng chỉ TLS", "status": ca ? "ok" : "error",
             "message": ca ? "Đọc được tệp chứng chỉ TLS đi kèm MacLoadly." : "Không đọc được tệp apple-ca.pem đi kèm MacLoadly."],
            ["name": "Thiết bị", "status": readyCount > 0 ? "ok" : "warn", "message": deviceMessage]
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
            throw EngineFailure("Không đọc được file IPA đã chọn.")
        }
        return (url, udid)
    }

    private static func bundle(_ value: String?) throws -> String {
        guard let value, !value.isEmpty else { throw EngineFailure("IPA thiếu Bundle ID hợp lệ.") }
        return value
    }

    private static func safe(_ error: Error) -> String {
        if let known = error as? LocalizedError, let message = known.errorDescription { return message }
        return "Thao tác chưa hoàn tất. Dùng Chẩn đoán để kiểm tra từng thành phần."
    }
}
