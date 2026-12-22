import AppKit
import ImageIO
import MacLoadlyCore
import OSLog
import Security
import ServiceManagement
import SwiftUI
import UniformTypeIdentifiers

struct Phone: Decodable, Equatable, Identifiable {
    var udid: String
    var name: String
    var connection: String
    var ready: Bool?
    var id: String { udid }
}
struct Account: Decodable, Equatable {
    var signed_in: Bool
    var email: String
}
struct TrustedPhone: Decodable, Identifiable {
    var id: Int
    var label: String
}
struct LoginReply: Decodable {
    var login_status: String
    var method: String?
    var phones: [TrustedPhone]?
    var destination: String?
    var signing_message: String?
}
struct SecurityStatus: Decodable, Equatable { var anisette_provider: String }
struct DeviceSnapshot: Decodable {
    var devices: [Phone]
    var device_error: String
    var apps: [ManagedApp]? = nil
}

struct DiagnosticReport: Codable {
    struct Check: Codable, Identifiable {
        enum Status: String, Codable {
            case ok, warn, error

            var appearance: (symbol: String, tint: Color, label: String) {
                switch self {
                case .ok: return ("checkmark.circle.fill", MacLoadlyTheme.success, "Đạt")
                case .warn:
                    return ("exclamationmark.triangle.fill", MacLoadlyTheme.warning, "Cảnh báo")
                case .error: return ("xmark.circle.fill", MacLoadlyTheme.danger, "Lỗi")
                }
            }
        }

        var id: String { name }
        let name: String
        let status: Status
        let message: String
    }

    let checks: [Check]
}

struct Library: Decodable, Equatable {
    var apps: [ManagedApp]
    var automatic: Bool
    var devices: [Phone]
    var account: Account
    var device_error: String
    var security: SecurityStatus
    var accounts: [AppleAccount.SavedAccount]? = nil

    func isMissingSigningAccount(for app: ManagedApp) -> Bool {
        guard app.signed_only != true else { return false }
        guard account.signed_in else { return true }
        guard let signingAccount = app.signing_account, let accounts else { return false }
        return !accounts.contains { EngineVault.accountSlug($0.email) == signingAccount }
    }
}
enum BackendError: LocalizedError {
    case message(String)
    var errorDescription: String? {
        if case .message(let value) = self { return value }
        return nil
    }
}

enum Backend {
    static let serverKey = "anisetteServer"
    // All requests sharing this vault are serialized by OperationLock.
    private static let vault = EngineVault()
    static let smokeDataRoot = FileManager.default.temporaryDirectory.appendingPathComponent(
        "MacLoadly-smoke-" + UUID().uuidString)
    static var isSmokeTest: Bool {
        CommandLine.arguments.contains("--security-smoke-test")
            || CommandLine.arguments.contains("--wifi-scan-smoke-test")
    }
    static func finishSmokeTest(_ code: Int32) -> Never {
        try? FileManager.default.removeItem(at: smokeDataRoot)
        exit(code)
    }
    static func checkBundleSignature() throws {
        var code: SecStaticCode?
        guard
            SecStaticCodeCreateWithPath(Bundle.main.bundleURL as CFURL, [], &code) == errSecSuccess,
            let code,
            SecStaticCodeCheckValidity(
                code,
                SecCSFlags(rawValue: UInt32(kSecCSStrictValidate | kSecCSCheckAllArchitectures)),
                nil) == errSecSuccess
        else {
            throw BackendError.message(
                "Bản app đã thay đổi hoặc chữ ký không hợp lệ. Dừng trước khi xử lý phiên Apple.")
        }
    }

    // This read-only check never opens the session vault or starts provisioning.
    static func checkAnisette(_ server: AnisetteServer) async throws -> Int {
        try checkBundleSignature()
        guard let resources = Bundle.main.resourceURL else {
            throw BackendError.message("Không tìm thấy thư mục Resources.")
        }
        let root = isSmokeTest ? smokeDataRoot : OperationLock.dataRoot
        let client = AnisetteClient(server: server, caBundle: resources.appendingPathComponent("security/apple-ca.pem"),
                                    auditFile: root.appendingPathComponent("network-audit.jsonl"))
        return try await client.checkClientInfo()
    }

    static func request(
        _ fields: [String: Any], progress: (@Sendable (OperationProgress) -> Void)? = nil
    ) async throws -> Data {
        return try await Task.detached(priority: .utility) {
            // Validate bundled resources before using session data. Ad hoc signing
            // detects modification; it is not developer identity/notarization.
            try checkBundleSignature()
            guard let resources = Bundle.main.resourceURL else {
                throw BackendError.message("Không tìm thấy thư mục Resources.")
            }
            let smoke = isSmokeTest
            let server = smoke ? nil : UserDefaults.standard.string(forKey: serverKey).flatMap(AnisetteServer.init(rawValue:))
            let root = smoke ? smokeDataRoot : OperationLock.dataRoot
            return try await OperationLock.withAsyncLock(at: root) {
                let coordinator = NativeBackend(
                    root: root, resources: resources, vault: vault,
                    bonjour: fields["bonjour"] as? [[String: Any]] ?? [], server: server)
                let file = root.appendingPathComponent("session-v2.enc")
                try vault.open(file, keyFile: root.appendingPathComponent("session.key"), useKeychain: true)
                return try await vault.withPersistence(to: file) {
                    try await coordinator.run(fields, progress: progress)
                }
            }
        }.value
    }

}

private final class RenewalProgressBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var latest: [String: OperationProgress] = [:]

    func store(_ update: OperationProgress) {
        guard let appID = update.appID else { return }
        lock.withLock { latest[appID] = update }
    }

    func take() -> [String: OperationProgress] {
        lock.withLock {
            let pending = latest
            latest = [:]
            return pending
        }
    }
}

@MainActor final class Model: ObservableObject {
    private static let checkIntervalKey = "renewalCheckIntervalMinutes"
    private static let diagnosticKey = "lastDiagnosticReport"
    private static let ipaPreviewReadyMessage = "Đã đọc IPA. Kiểm tra thông tin rồi bấm Ký và cài."
    private static let loginItemLogger = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "vn.ntd.NTDLoadly",
        category: "LoginItems")

    @Published var library: Library?
    @Published var busy = false
    @Published private(set) var isRenewingAll = false
    @Published private(set) var renewalProgress: [String: OperationProgress] = [:]
    @Published private var loadingAccountIDs: Set<String>?
    @Published var message = "Đang tải thư viện…"
    @Published var error: String?
    @Published var selectedPhone = ""
    @Published private(set) var selectedIPA: URL?
    @Published private(set) var ipaPreview: IPAPreview?
    @Published private(set) var isReadingIPA = false
    @Published private(set) var installProgress: OperationProgress?

    @Published private(set) var loginItemStatus = SMAppService.mainApp.status
    @Published private(set) var updatingLoginItem = false
    @Published private var loginItemError: String?
    @Published private(set) var checkIntervalMinutes: Int
    @Published private(set) var nextCheckDate: Date?
    @Published private(set) var diagnostic: DiagnosticReport?
    @Published private(set) var diagnosticFailure: DiagnosticReport.Check?
    @Published private(set) var diagnosing = false
    @Published var trustedPhones: [TrustedPhone] = []
    @Published var verificationMethod = ""
    @Published var verificationDestination = ""
    private var timer: Timer?
    private var lastCheckDate: Date?
    private let preferences: UserDefaults
    private var wakeObserver: NSObjectProtocol?
    let wifi = WifiBrowser()
    private var discoveryRefresh: Task<Void, Never>?
    private var backgroundWork: Task<Void, Never>?
    private var ipaPreviewTask: Task<Void, Never>?
    private var isChoosingFile = false

    var requiresSignIn: Bool { library?.account.signed_in == false }

    var isLoadingInitialAccount: Bool {
        library == nil && (error == nil || loadingAccountIDs != nil)
    }

    func isRefreshingAccount(_ email: String) -> Bool {
        loadingAccountIDs?.contains(email.lowercased()) == true
    }

    var loginEnabled: Bool { loginItemStatus == .enabled }

    var loginItemMessage: String? {
        loginItemError
            ?? (loginItemStatus == .requiresApproval
                ? "Cho phép MacLoadly trong Login Items để app mở khi bạn đăng nhập."
                : nil)
    }

    init(preferences: UserDefaults = .standard) {
        self.preferences = preferences
        let storedInterval = preferences.integer(forKey: Self.checkIntervalKey)
        checkIntervalMinutes = storedInterval > 0 ? storedInterval : 30
        if let savedReport = preferences.data(forKey: Self.diagnosticKey) {
            diagnostic = try? JSONDecoder().decode(DiagnosticReport.self, from: savedReport)
        }
        if CommandLine.arguments.contains("--security-smoke-test")
            || CommandLine.arguments.contains("--wifi-scan-smoke-test")
        {
            return
        }
        wifi.onUpdate = { [weak self] in
            guard let self else { return }
            self.objectWillChange.send()
            self.discoveryRefresh?.cancel()
            self.discoveryRefresh = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard !Task.isCancelled, let self else { return }
                while self.busy || self.backgroundWork != nil {
                    try? await Task.sleep(nanoseconds: 1_000_000_000)
                    if Task.isCancelled { return }
                }
                await self.perform("tick", quiet: true)
            }
        }
        wifi.start()
        scheduleCheckTimer()
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in await self?.perform("tick", quiet: true) }
        }
        Task { await perform("tick", quiet: true) }
    }

    func setCheckIntervalMinutes(_ value: Int) {
        let minutes = max(value, 1)
        guard minutes != checkIntervalMinutes else { return }
        preferences.set(minutes, forKey: Self.checkIntervalKey)
        checkIntervalMinutes = minutes
        if timer != nil { scheduleCheckTimer(after: lastCheckDate ?? Date()) }
    }

    private func scheduleCheckTimer(after checkDate: Date = Date()) {
        timer?.invalidate()
        let interval = TimeInterval(checkIntervalMinutes) * 60
        let fireDate = max(Date(), checkDate.addingTimeInterval(interval))
        let checkTimer = Timer(fire: fireDate, interval: interval, repeats: true) { [weak self] firedTimer in
            Task { @MainActor in
                guard let self, self.timer === firedTimer else { return }
                self.nextCheckDate = firedTimer.fireDate
                await self.backgroundWork?.value
                guard self.timer === firedTimer else { return }
                await self.perform("tick", quiet: true)
            }
        }
        timer = checkTimer
        RunLoop.main.add(checkTimer, forMode: .default)
        nextCheckDate = checkTimer.fireDate
    }

    func apply(_ data: Data, completedCheck: Bool = false) throws {
        let firstLoad = library == nil
        let snapshot = try JSONDecoder().decode(Library.self, from: data)
        if library != snapshot { library = snapshot }
        if firstLoad, let phone = snapshot.devices.first(where: { $0.ready != false }) {
            selectedPhone = phone.udid
        }
        updateSelectedPhone()

        if completedCheck {
            let checkedAt = Date()
            lastCheckDate = checkedAt
            if timer != nil { scheduleCheckTimer(after: checkedAt) }
        }
        let summary = librarySummary(snapshot)
        if message != summary { message = summary }
    }

    private func librarySummary(_ snapshot: Library) -> String {
        let failed = snapshot.apps.filter { app in
            guard !(app.last_error ?? "").isEmpty,
                  let phone = app.installationDevice(in: snapshot.devices).phone else { return false }
            return phone.ready != false
        }.count
        if failed > 0 {
            return "Có \(failed) app gia hạn lỗi — xem chi tiết bên dưới."
        } else if let lastCheckDate {
            return "Đã kiểm tra lúc \(lastCheckDate.formatted(date: .omitted, time: .shortened))"
        }
        return "Đã cập nhật trạng thái."
    }

    private func updateSelectedPhone() {
        if !selectedPhone.isEmpty,
            library?.devices.contains(where: { $0.udid == selectedPhone }) != true
        {
            selectedPhone = ""
        }
    }

    func beginInteractiveWork() async -> Bool {
        guard !busy, !Task.isCancelled else { return false }
        busy = true
        await backgroundWork?.value
        if Task.isCancelled {
            busy = false
            return false
        }
        return true
    }

    private func runWork(quiet: Bool, _ operation: @escaping @MainActor () async -> Void) async {
        if quiet {
            guard !busy, backgroundWork == nil, !Task.isCancelled else { return }
            let task = Task {
                await operation()
                backgroundWork = nil
            }
            backgroundWork = task
            await task.value
            return
        }
        guard await beginInteractiveWork() else { return }
        defer { busy = false }
        await operation()
    }

    func checkDevices(quiet: Bool = false) async {
        guard library != nil else { return }
        await runWork(quiet: quiet) { [self] in
            let snapshot: DeviceSnapshot
            do {
                let data = try await Backend.request([
                    "action": "devices", "bonjour": wifi.endpoints,
                ])
                snapshot = try JSONDecoder().decode(DeviceSnapshot.self, from: data)
            } catch {
                snapshot = DeviceSnapshot(devices: [], device_error: error.localizedDescription)
            }
            guard let previous = library else { return }
            var current = previous
            current.devices = snapshot.devices
            current.device_error = snapshot.device_error
            current.apps = snapshot.apps ?? current.apps
            guard previous != current else { return }
            if message == librarySummary(previous) { message = librarySummary(current) }
            library = current
            updateSelectedPhone()
        }
    }

    func renewAll() async {
        guard !busy, !isRenewingAll, !Task.isCancelled else { return }
        isRenewingAll = true
        defer { isRenewingAll = false }
        await perform("refresh")
    }

    func perform(_ action: String, fields: [String: Any] = [:], quiet: Bool = false) async {
        await runWork(quiet: quiet) { [self] in
            let reportsRenewal = !quiet && (action == "refresh" || action == "tick")
            let loadsAccounts =
                library == nil || action == "refresh_accounts" || action == "select_account"
            if loadsAccounts {
                let onlyMissing = fields["only_missing"] as? Bool == true
                let accounts = (library?.accounts ?? []).filter {
                    !onlyMissing || !$0.hasTeamDetails
                }
                loadingAccountIDs = Set(accounts.map(\.id))
            }
            defer {
                if loadsAccounts { loadingAccountIDs = nil }
                if reportsRenewal { renewalProgress.removeAll() }
            }
            if !quiet {
                if error != nil { error = nil }
                switch action {
                case "install": message = "Đang ký và cài IPA…"
                case "refresh": message = "Đang gia hạn…"
                default: message = "Đang kiểm tra…"
                }
            }
            do {
                var request = fields
                request["action"] = action
                request["bonjour"] = wifi.endpoints
                let data: Data
                if !quiet && action == "install" {
                    data = try await requestInstallation(request)
                } else if reportsRenewal {
                    data = try await requestRenewal(request)
                } else {
                    data = try await Backend.request(request)
                }
                let wasLoading = library == nil
                try apply(data, completedCheck: action == "tick")
                if (!quiet || wasLoading), error != nil { error = nil }
            } catch {
                let description = error.localizedDescription
                if self.error != description { self.error = description }
                let summary =
                    action == "install"
                    ? "Thêm IPA chưa hoàn tất. Chưa xác nhận cài thành công; không tự thử lại thao tác thêm IPA."
                    : "Chưa hoàn tất. Xem lỗi để xử lý trước khi thử lại."
                if message != summary { message = summary }
            }
        }
    }

    private func requestInstallation(_ fields: [String: Any]) async throws -> Data {
        let (updates, continuation) = AsyncStream<OperationProgress>.makeStream(bufferingPolicy: .bufferingNewest(1))
        let response = Task {
            defer { continuation.finish() }
            return try await Backend.request(fields) { progress in
                continuation.yield(progress)
            }
        }
        for await progress in updates { installProgress = progress }
        return try await response.value
    }

    private func requestRenewal(_ fields: [String: Any]) async throws -> Data {
        let (updates, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        let pending = RenewalProgressBuffer()
        let response = Task {
            defer { continuation.finish() }
            return try await Backend.request(fields) { progress in
                pending.store(progress)
                continuation.yield(())
            }
        }
        for await _ in updates {
            let batch = pending.take()
            if !batch.isEmpty { renewalProgress.merge(batch) { _, newest in newest } }
        }
        return try await response.value
    }

    func refreshAccountsOnAppearance() async {
        guard !Backend.isSmokeTest else { return }
        await backgroundWork?.value
        guard library?.accounts?.contains(where: { !$0.hasTeamDetails }) == true else { return }
        await perform("refresh_accounts", fields: ["only_missing": true], quiet: true)
    }

    func changeLibrary(_ change: LibraryStore.Change) async {
        guard library != nil, await beginInteractiveWork() else { return }
        error = nil
        defer { busy = false }
        do {
            let contents = try await Task.detached(priority: .utility) {
                try LibraryStore().apply(change)
            }.value
            library?.apps = contents.apps
            library?.automatic = contents.automatic
            message = "Đã lưu thay đổi trong thư viện."
        } catch {
            self.error = error.localizedDescription
            message = "Chưa lưu được thay đổi trong thư viện."
        }
    }

    func login(email: String, password: String, code: String, phoneID: Int? = nil,
               reauthenticate: Bool = false) async -> String?
    {
        guard await beginInteractiveWork() else { return nil }
        error = nil
        defer { busy = false }
        do {
            var fields: [String: Any] = [
                "action": "login", "email": email, "password": password, "code": code,
                "reauthenticate": reauthenticate,
                "bonjour": wifi.endpoints,
            ]
            if let phoneID { fields["phone_id"] = phoneID }
            let data = try await Backend.request(fields)
            let result = try JSONDecoder().decode(LoginReply.self, from: data)
            let status = result.login_status
            if let phones = result.phones { trustedPhones = phones }
            if let method = result.method { verificationMethod = method }
            if let destination = result.destination { verificationDestination = destination }
            if status == "authenticated" {
                try apply(await Backend.request(["action": "status", "bonjour": wifi.endpoints]))
                if let signingMessage = result.signing_message, !signingMessage.isEmpty {
                    message = signingMessage
                } else if reauthenticate {
                    message = "Đã đăng nhập lại. Bạn có thể thử gia hạn lại trong App đã quản lý."
                }
            }
            return status
        } catch {
            self.error = error.localizedDescription
            return nil
        }
    }

    func requestSMS(email: String, phoneID: Int) async -> String? {
        guard await beginInteractiveWork() else { return nil }
        error = nil
        defer { busy = false }
        do {
            let data = try await Backend.request([
                "action": "request_sms", "email": email, "phone_id": phoneID,
            ])
            let result = try JSONDecoder().decode(LoginReply.self, from: data)
            verificationMethod = result.method ?? "sms"
            verificationDestination = result.destination ?? ""
            return result.login_status
        } catch {
            self.error = error.localizedDescription
            return nil
        }
    }

    func addIPA() {
        chooseLocalFile(.ipa) { [weak self] url in
            self?.loadIPAPreview(url)
        }
    }

    fileprivate func chooseLocalFile(_ kind: LocalFilePicker.Kind, onSelection: @escaping (URL) -> Void) {
        guard !isChoosingFile else { return }
        isChoosingFile = true
        Task {
            defer { isChoosingFile = false }
            do {
                if let url = try await LocalFilePicker.select(kind) { onSelection(url) }
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    func clearIPASelection() {
        ipaPreviewTask?.cancel()
        ipaPreviewTask = nil
        isReadingIPA = false
        selectedIPA = nil
        ipaPreview = nil
        if message == Self.ipaPreviewReadyMessage {
            message = "Chưa chọn IPA."
        }
    }

    private func loadIPAPreview(_ url: URL) {
        clearIPASelection()
        error = nil
        isReadingIPA = true
        let reader = Task.detached(priority: .utility) {
            try IPAInspection.preview(url)
        }
        ipaPreviewTask = Task { [weak self] in
            let result = await withTaskCancellationHandler {
                await reader.result
            } onCancel: {
                reader.cancel()
            }
            guard !Task.isCancelled, let self else { return }
            self.ipaPreviewTask = nil
            self.isReadingIPA = false
            do {
                self.ipaPreview = try result.get()
                self.selectedIPA = url
                self.message = Self.ipaPreviewReadyMessage
            } catch {
                self.error = error.localizedDescription
                self.message = "Không đọc được IPA đã chọn."
            }
        }
    }

    func trackSelectedIPA() {
        guard let url = selectedIPA, !selectedPhone.isEmpty else { return }
        Task {
            await perform("track_installed", fields: ["ipa": url.path, "udid": selectedPhone])
            if error == nil { message = "Đã kiểm tra app trên iPhone và thêm vào danh sách." }
        }
    }

    func installSelectedIPA() { installSelectedIPA(useExistingSignature: false) }

    func installSelectedIPA(useExistingSignature: Bool) {
        let udid = selectedPhone
        guard let url = selectedIPA, ipaPreview?.canInstall == true, !udid.isEmpty else {
            return
        }
        Task {
            guard !busy, !Task.isCancelled else { return }
            if !useExistingSignature {
                let stage = OperationProgress.Stage.preparingInstallation
                installProgress = OperationProgress(appID: nil, stage: stage, percent: stage.percent)
            }
            defer { if !useExistingSignature { installProgress = nil } }
            await perform(
                useExistingSignature ? "install_signed" : "install",
                fields: ["ipa": url.path, "udid": udid])
            if error == nil {
                message =
                    useExistingSignature
                    ? "Đã cài bằng chữ ký có sẵn và lưu vào danh sách." : "Đã ký và cài IPA."
                clearIPASelection()
            }
        }
    }

    func updateLoginItemStatus() {
        let status = SMAppService.mainApp.status
        guard loginItemStatus != status else { return }
        loginItemStatus = status
        loginItemError = nil
    }

    func setLogin(_ enabled: Bool) {
        guard !updatingLoginItem else { return }
        updatingLoginItem = true
        loginItemError = nil
        Task {
            defer { updatingLoginItem = false }
            let service = SMAppService.mainApp
            updateLoginItemStatus()
            let wasInactive = loginItemStatus == .notRegistered || loginItemStatus == .notFound
            if enabled && loginItemStatus == .requiresApproval {
                SMAppService.openSystemSettingsLoginItems()
                return
            }
            guard enabled ? !loginEnabled : !wasInactive else { return }
            do {
                if enabled { try service.register() } else { try await service.unregister() }
            } catch {
                let failure = error as NSError
                Self.loginItemLogger.error(
                    "Service Management error: \(failure.domain, privacy: .public) \(failure.code)")
            }
            updateLoginItemStatus()
            if enabled && loginItemStatus == .requiresApproval {
                SMAppService.openSystemSettingsLoginItems()
            } else if enabled && !loginEnabled {
                loginItemError =
                    "macOS chưa cho phép đăng ký tự động. Trong Open at Login, bấm + và chọn MacLoadly.app."
            } else if !enabled && loginItemStatus != .notRegistered && loginItemStatus != .notFound
            {
                loginItemError =
                    "macOS chưa gỡ mục khởi động. Trong Open at Login, chọn MacLoadly rồi bấm nút trừ."
            }
        }
    }

    func diagnose() async {
        guard await beginInteractiveWork() else { return }
        diagnosing = true
        diagnosticFailure = nil
        defer {
            diagnosing = false
            busy = false
        }
        do {
            let data = try await Backend.request(["action": "doctor", "bonjour": wifi.endpoints])
            let report = try JSONDecoder().decode(DiagnosticReport.self, from: data)
            preferences.set(try JSONEncoder().encode(report), forKey: Self.diagnosticKey)
            diagnostic = report
        } catch {
            diagnosticFailure = .init(
                name: "Kiểm tra hệ thống", status: .error, message: error.localizedDescription)
        }
    }
}

private func cleanSavedErrorMessage(_ message: String) -> String {
    message.replacingOccurrences(
        of: #"^\s*(?:\[[A-Za-z0-9_-]+\][ \t]+)+|(?<!\S)\[E_[A-Z0-9_]+\](?:[ \t]+|$)"#,
        with: "", options: .regularExpression)
}

func readableDate(_ value: String?) -> String {
    guard let value else { return "Chưa xác định" }
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    guard let date = formatter.date(from: value) ?? ISO8601DateFormatter().date(from: value) else {
        return value
    }
    return date.formatted(date: .abbreviated, time: .shortened)
}

enum MacLoadlyTheme {
    static let background = LinearGradient(
        colors: [
            Color(red: 0.08, green: 0.18, blue: 0.23),
            Color(red: 0.07, green: 0.11, blue: 0.19),
            Color(red: 0.05, green: 0.07, blue: 0.13),
        ],
        startPoint: .topLeading, endPoint: .bottomTrailing
    )
    static let panel = Color.white.opacity(0.055)
    static let primary = Color(red: 0.12, green: 0.39, blue: 0.46)
    static let accent = Color(red: 0.43, green: 0.94, blue: 0.83)
    static let success = Color(red: 0.53, green: 0.90, blue: 0.71)
    static let warning = Color(red: 1, green: 0.82, blue: 0.48)
    static let danger = Color(red: 0.94, green: 0.67, blue: 0.68)
    static let buttonFont = Font.system(size: 12)
    static let checkboxSize: ControlSize = .small
    static let switchSize: ControlSize = .mini
}

struct MacLoadlyButtonStyle<Base: PrimitiveButtonStyle>: PrimitiveButtonStyle {
    let base: Base

    init(_ base: Base) { self.base = base }

    func makeBody(configuration: Configuration) -> some View {
        Button(role: configuration.role, action: configuration.trigger) {
            configuration.label.font(MacLoadlyTheme.buttonFont)
        }
        .buttonStyle(base)
    }
}

extension View {
    func macLoadlyPrimaryButtonStyle() -> some View {
        buttonStyle(MacLoadlyButtonStyle(.borderedProminent))
            .tint(MacLoadlyTheme.primary)
    }
}

struct AppleAccountLoadingIndicator: View {
    var showsLabel = true

    var body: some View {
        HStack(spacing: 6) {
            ProgressView().controlSize(.small)
            if showsLabel { Text("Đang tải tài khoản…").font(MacLoadlyTheme.buttonFont) }
        }
        .foregroundStyle(.secondary)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Đang tải dữ liệu tài khoản Apple")
        .help("Đang tải dữ liệu tài khoản Apple")
    }
}

struct ManagedAppExpiry {
    private static let hour: TimeInterval = 60 * 60
    private static let day: TimeInterval = 24 * hour
    private static let formatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .autoupdatingCurrent
        formatter.dateFormat = "HH:mm dd/MM/yyyy"
        return formatter
    }()

    private let date: Date
    private let remaining: TimeInterval

    init(_ date: Date, now: Date) {
        self.date = date
        remaining = date.timeIntervalSince(now)
    }

    var formattedDate: String { Self.formatter.string(from: date) }

    var remainingFraction: CGFloat {
        CGFloat(min(max(remaining / (7 * Self.day), 0), 1))
    }

    var remainingLabel: String {
        if remaining <= 0 { return "Đã hết hạn" }
        if remaining < Self.hour { return "Dưới 1 giờ" }

        let hours = Int(remaining.truncatingRemainder(dividingBy: Self.day) / Self.hour)
        if remaining < Self.day { return "\(hours) giờ" }

        let days = Int(remaining / Self.day)
        let dayLabel = "\(days) ngày"
        return hours > 0 ? "\(dayLabel) \(hours) giờ" : dayLabel
    }

    var tint: Color {
        if remaining > 4 * Self.day { return MacLoadlyTheme.success }
        if remaining >= 2 * Self.day { return MacLoadlyTheme.warning }
        return MacLoadlyTheme.danger
    }
}

struct ManagedAppExpiryBadge: View {
    let expiry: ManagedAppExpiry

    var body: some View {
        let tint = expiry.tint
        Text(expiry.remainingLabel)
            .font(.caption.weight(.semibold))
            .monospacedDigit()
            .foregroundStyle(tint)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .fixedSize()
            .background {
                GeometryReader { geometry in
                    ZStack(alignment: .leading) {
                        tint.opacity(0.07)
                        tint.opacity(0.22).frame(
                            width: geometry.size.width * expiry.remainingFraction)
                    }
                    .clipShape(Capsule())
                }
            }
            .overlay { Capsule().strokeBorder(tint.opacity(0.28)) }
            .accessibilityLabel(
                expiry.remainingFraction > 0
                    ? "Còn lại \(expiry.remainingLabel.lowercased())" : expiry.remainingLabel)
    }
}

struct MacLoadlySheet<Content: View, Footer: View>: View {
    let title: String
    let systemImage: String
    @ViewBuilder let content: Content
    @ViewBuilder let footer: Footer

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Image(systemName: systemImage)
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(MacLoadlyTheme.accent)
                    .frame(width: 38, height: 38)
                    .background(
                        MacLoadlyTheme.accent.opacity(0.12), in: RoundedRectangle(cornerRadius: 10)
                    )
                    .accessibilityHidden(true)
                Text(title)
                    .font(.title2.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 24)
            .padding(.vertical, 16)
            Divider()
            content
                .frame(maxWidth: .infinity, alignment: .topLeading)
                .padding(.horizontal, 24)
                .padding(.vertical, 18)
            Divider()
            footer
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 24)
                .padding(.vertical, 12)
        }
        .labelStyle(.titleAndIcon)
        .buttonStyle(MacLoadlyButtonStyle(.automatic))
        .background { MacLoadlyTheme.background }
    }
}

struct ContentView: View {
    private enum Section: CaseIterable {
        case install, managedApps, appleAccount, settings

        var title: String {
            switch self {
            case .install: return "Cài IPA"
            case .managedApps: return "App đã quản lý"
            case .appleAccount: return "Tài khoản Apple"
            case .settings: return "Cài đặt"
            }
        }

        var icon: String {
            switch self {
            case .install: return "shippingbox"
            case .managedApps: return "square.stack"
            case .appleAccount: return "person.crop.circle"
            case .settings: return "gearshape"
            }
        }
    }

    @EnvironmentObject var model: Model
    private struct LoginPrompt: Identifiable {
        let id = UUID()
        var email: String?
    }
    @State private var loginSheet: LoginPrompt?
    @State private var identitySheet = false
    @State private var certificateSheet = false
    @State private var identityURL: URL?
    @State private var identityPassword = ""

    @State private var removeTarget: ManagedApp?
    @State private var confirmingRemoval = false
    @State private var confirmingLogout = false

    @State private var section: Section = .install
    @State private var checkIntervalDraft = ""

    private var activePhone: Phone? {
        model.library?.devices.first { $0.udid == model.selectedPhone }
    }

    private var installReady: Bool {
        !model.busy && activePhone != nil && activePhone?.ready != false
    }

    private var savedAccounts: [AppleAccount.SavedAccount] { model.library?.accounts ?? [] }

    var body: some View {
        Group {
            if model.requiresSignIn {
                ScrollView {
                    LoginView(isRequired: true)
                        .padding(.vertical, 24)
                        .frame(maxWidth: .infinity)
                }
            } else if model.library != nil {
                dashboard
            } else {
                initialAccountView
            }
        }
        .buttonStyle(MacLoadlyButtonStyle(.automatic))
        .frame(minWidth: 720, minHeight: 560)
        .background { MacLoadlyTheme.background.ignoresSafeArea() }
        .toolbarBackground(.hidden, for: .windowToolbar)
        .preferredColorScheme(.dark)
    }

    private var initialAccountView: some View {
        VStack(spacing: 12) {
            if model.isLoadingInitialAccount {
                AppleAccountLoadingIndicator()
            } else if let error = model.error {
                Label(error, systemImage: "exclamationmark.circle")
                    .foregroundStyle(MacLoadlyTheme.danger)
                    .textSelection(.enabled)
                Button("Thử lại") { Task { await model.perform("status") } }
                    .macLoadlyPrimaryButtonStyle()
                    .disabled(model.busy)
            }
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var dashboard: some View {
        HStack(spacing: 0) {
            if #available(macOS 14.0, *) {
                sidebar.focusEffectDisabled()
            } else {
                sidebar
            }
            Divider()
            VStack(spacing: 0) {
                header
                ScrollView {
                    sectionContent
                        .frame(maxWidth: 920, alignment: .leading)
                        .padding(.horizontal, 28)
                        .padding(.vertical, 24)
                        .frame(maxWidth: .infinity)
                }
                .id(section)
                if let error = model.error {
                    Label(error, systemImage: "exclamationmark.circle.fill")
                        .font(.callout)
                        .foregroundStyle(MacLoadlyTheme.danger)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 28)
                        .padding(.vertical, 12)
                        .overlay(alignment: .top) { Divider() }
                }
            }
            .frame(maxWidth: .infinity)
        }
        .task {
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(30)) } catch { break }
                await model.checkDevices(quiet: true)
            }
        }
        .sheet(isPresented: $certificateSheet) { CertificateView().environmentObject(model) }
        .sheet(
            isPresented: $identitySheet,
            onDismiss: {
                identityPassword = ""
                identityURL = nil
            }
        ) {
            identityImport
        }
        .sheet(item: $loginSheet) { prompt in
            LoginView(reauthenticationEmail: prompt.email).environmentObject(model)
        }
        .alert("Đăng xuất khỏi MacLoadly?", isPresented: $confirmingLogout) {
            Button("Hủy", role: .cancel) {}
            Button("Đăng xuất", role: .destructive) {
                Task { await model.perform("logout") }
            }
        } message: {
            Text("MacLoadly sẽ xóa phiên Apple và giữ khóa ký trong Keychain trên máy Mac này. Đăng nhập lại để tiếp tục gia hạn.")
        }

        .alert("Ngừng quản lý ứng dụng?", isPresented: $confirmingRemoval, presenting: removeTarget)
        { app in
            Button("Đóng", role: .cancel) { removeTarget = nil }
                .keyboardShortcut(.defaultAction)
            Button("Xác nhận", role: .destructive) {
                removeTarget = nil
                Task { await model.changeLibrary(.forget(id: app.id)) }
            }
            .disabled(model.busy)
        } message: { app in
            Text(
                "MacLoadly sẽ ngừng quản lý \(app.name ?? "ứng dụng"). App và dữ liệu trên iPhone vẫn được giữ lại."
            )
        }
    }

    private var identityImport: some View {
        MacLoadlySheet(title: "Nhập danh tính ký Xcode", systemImage: "key") {
            VStack(alignment: .leading, spacing: 14) {
                if let identityURL {
                    Label(identityURL.lastPathComponent, systemImage: "doc.text")
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(identityURL.lastPathComponent)
                }
                SecureField("Mật khẩu file .p12", text: $identityPassword)
                    .textFieldStyle(.roundedBorder)
                    .disabled(model.busy)
                if let error = model.error {
                    Label(error, systemImage: "exclamationmark.circle")
                        .foregroundStyle(MacLoadlyTheme.danger)
                        .textSelection(.enabled)
                }
            }
        } footer: {
            HStack {
                Button {
                    identitySheet = false
                } label: {
                    Label("Đóng", systemImage: "xmark")
                }
                .disabled(model.busy)
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                Button {
                    guard let url = identityURL else { return }
                    Task {
                        await model.perform(
                            "import_xcode_identity",
                            fields: ["p12": url.path, "password": identityPassword])
                        identityPassword = ""
                        if model.error == nil { identitySheet = false }
                    }
                } label: {
                    Label("Nhập", systemImage: "square.and.arrow.down")
                }
                .macLoadlyPrimaryButtonStyle()
                .disabled(model.busy)
            }
        }
        .frame(width: 460)
        .interactiveDismissDisabled(model.busy)
    }

    private var diagnosticsSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Button {
                    Task { await model.diagnose() }
                } label: {
                    Label("Chẩn đoán", systemImage: "stethoscope")
                }
                .disabled(model.busy)
                if model.diagnosing {
                    ProgressView().controlSize(.small)
                    Text("Đang chẩn đoán…").font(.caption).foregroundStyle(.secondary)
                }
            }
            if let failure = model.diagnosticFailure {
                diagnosticRow(failure)
            }
            if let report = model.diagnostic {
                ForEach(report.checks) { check in
                    diagnosticRow(check)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func diagnosticRow(_ check: DiagnosticReport.Check) -> some View {
        let status = check.status.appearance
        return HStack(alignment: .top, spacing: 10) {
            Image(systemName: status.symbol)
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(status.tint)
                .frame(width: 20)
                .accessibilityLabel(status.label)
            VStack(alignment: .leading, spacing: 4) {
                Text(check.name).font(.headline)
                Text(cleanSavedErrorMessage(check.message))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(MacLoadlyTheme.panel, in: RoundedRectangle(cornerRadius: 10))
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 20) {
            Image(nsImage: NSApplication.shared.applicationIconImage)
                .resizable()
                .scaledToFit()
                .frame(width: 50, height: 50)
                .frame(maxWidth: .infinity)
                .accessibilityHidden(true)

            VStack(spacing: 4) {
                ForEach(Section.allCases, id: \.self) { item in
                    let selected = section == item
                    Button {
                        if item == .settings, !selected {
                            checkIntervalDraft = String(model.checkIntervalMinutes)
                        }
                        section = item
                    } label: {
                        HStack(spacing: 9) {
                            Image(systemName: item.icon)
                                .foregroundStyle(selected ? MacLoadlyTheme.accent : Color.secondary)
                                .frame(width: 19)
                                .accessibilityHidden(true)
                            Text(item.title).font(
                                MacLoadlyTheme.buttonFont.weight(selected ? .semibold : .medium))
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 10)
                        .background(
                            selected ? MacLoadlyTheme.accent.opacity(0.12) : Color.clear,
                            in: RoundedRectangle(cornerRadius: 9)
                        )
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(MacLoadlyButtonStyle(.plain))
                    .accessibilityAddTraits(selected ? .isSelected : [])
                }
            }
            Spacer(minLength: 0)
            sidebarStatus
        }
        .padding(.horizontal, 14)
        .padding(.top, 22)
        .padding(.bottom, 14)
        .frame(width: 190)
        .frame(maxHeight: .infinity, alignment: .topLeading)
        .background(.black.opacity(0.13))
    }

    private var sidebarStatus: some View {
        HStack(spacing: 4) {
            Text(model.message)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .layoutPriority(1)
                .help(model.message)
            Spacer(minLength: 0)
            Button {
                Task { await model.perform("status") }
            } label: {
                Group {
                    if model.busy {
                        ProgressView().controlSize(.mini)
                    } else {
                        Image(systemName: "arrow.clockwise")
                            .foregroundStyle(MacLoadlyTheme.primary)
                    }
                }
                .frame(width: 22, height: 22)
            }
            .buttonStyle(MacLoadlyButtonStyle(.borderless))
            .accessibilityLabel("Kiểm tra")
            .help("Kiểm tra")
            .disabled(model.busy)
        }
        .padding(.horizontal, 8)
    }

    private var header: some View {
        HStack {
            Text(section.title)
                .font(.system(size: 25, weight: .semibold))
                .accessibilityAddTraits(.isHeader)
            Spacer()
            if section == .managedApps {
                TimelineView(.periodic(from: .now, by: 60)) { context in
                    let library = model.library
                    let devices = library?.devices ?? []
                    let readyIDs = Set(
                        devices.filter { $0.ready != false }.map { RenewalPolicy.deviceKey($0.udid) })
                    let hasEligibleApp = library.map { library in
                        library.apps.contains { app in
                            app.signed_only != true
                                && !library.isMissingSigningAccount(for: app)
                                && readyIDs.contains(RenewalPolicy.deviceKey(app.udid))
                                && RenewalPolicy.permitsManualRenewal(
                                    expiration: try? RenewalPolicy.date(app.expires_at), now: context.date)
                        }
                    } ?? false
                    HStack(spacing: 8) {
                        if model.isRenewingAll {
                            ProgressView()
                                .controlSize(.mini)
                                .accessibilityLabel("Đang gia hạn tất cả")
                        }
                        Button("Gia hạn tất cả") { Task { await model.renewAll() } }
                            .disabled(model.busy || model.isRenewingAll || !hasEligibleApp)
                    }
                }
            } else if section == .install, let account = model.library?.account {
                if model.isRefreshingAccount(account.email) {
                    AppleAccountLoadingIndicator(showsLabel: false)
                }
                Menu {
                    ForEach(savedAccounts) { saved in
                        Button {
                            Task {
                                await model.perform(
                                    "select_account", fields: ["email": saved.email])
                            }
                        } label: {
                            if saved.email == account.email {
                                Label(saved.email, systemImage: "checkmark")
                            } else {
                                Text(verbatim: saved.email)
                            }
                        }
                        .disabled(saved.email == account.email)
                    }
                    Divider()
                    Button {
                        loginSheet = LoginPrompt()
                    } label: {
                        Label("Thêm tài khoản", systemImage: "person.badge.plus")
                    }
                } label: {
                    Label(account.email, systemImage: "person.crop.circle")
                        .font(MacLoadlyTheme.buttonFont)
                        .lineLimit(1).truncationMode(.middle)
                }
                .help("Tài khoản dùng để ký IPA mới")
                .disabled(model.busy)
            }
        }
        .padding(.horizontal, 28).padding(.vertical, 16)
        .overlay(alignment: .bottom) { Divider() }
    }

    @ViewBuilder private var sectionContent: some View {
        switch section {
        case .install:
            VStack(spacing: 16) {
                deviceCard
                ipaCard
            }
        case .managedApps: managedApps
        case .appleAccount: appleAccount
        case .settings: settings
        }
    }

    private var appleAccount: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 8) {
                Spacer()
                Group {
                    if !savedAccounts.isEmpty {
                        Button {
                            Task { await model.perform("refresh_accounts") }
                        } label: {
                            Label("Tải lại", systemImage: "arrow.clockwise")
                        }
                        .help("Cập nhật loại team và thiết bị đã đăng ký với Apple")
                    }
                    Button {
                        loginSheet = LoginPrompt()
                    } label: {
                        Label("Thêm tài khoản", systemImage: "person.badge.plus")
                    }
                    .macLoadlyPrimaryButtonStyle()
                }
                .disabled(model.busy)
            }

            ForEach(savedAccounts) { saved in
                appleAccountCard(saved)
            }

            VStack(alignment: .leading, spacing: 12) {
                Text("Chứng chỉ ký").font(.headline)
                Label("Đăng xuất vẫn giữ khóa ký trong Keychain trên Mac này.", systemImage: "key")
                    .font(.subheadline).foregroundStyle(.secondary)
                Text("Mở Quản lý chứng chỉ để khôi phục khóa cũ, sao lưu .p12 hoặc xin chứng chỉ mới.")
                    .font(.caption).foregroundStyle(.secondary)
                HStack(spacing: 8) {
                    Button("Nhập chứng chỉ Xcode…", action: chooseIdentity)
                    Button("Quản lý chứng chỉ…") { certificateSheet = true }
                }.disabled(model.busy)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
            .background(MacLoadlyTheme.panel, in: RoundedRectangle(cornerRadius: 14))
        }
        .task(id: model.library?.accounts?.map(\.id)) {
            await model.refreshAccountsOnAppearance()
        }
    }

    private func appleAccountCard(_ saved: AppleAccount.SavedAccount) -> some View {
        let active = model.library?.account.email == saved.email
        let quotas = (saved.registeredDevices ?? []).compactMap { item -> String? in
            guard let limit = item.limit else { return nil }
            let fraction = "\(item.count)/\(limit)"
            return item.family.map { "\($0) \(fraction)" } ?? fraction
        }
        let team = [appleTeamType(saved.teamKind), saved.teamID.map { "Team \($0)" }].compactMap {
            $0
        }

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Label(saved.email, systemImage: "person.crop.circle")
                    .font(.headline)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                    .help(saved.email)
                if active {
                    Label("Đang dùng", systemImage: "checkmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(MacLoadlyTheme.success)
                        .fixedSize()
                }
                if model.isRefreshingAccount(saved.email) {
                    AppleAccountLoadingIndicator(showsLabel: false)
                }
                Spacer()
                Button("Đăng nhập lại") { loginSheet = LoginPrompt(email: saved.email) }
                    .disabled(model.busy)
                if active {
                    Button {
                        confirmingLogout = true
                    } label: {
                        Label("Đăng xuất", systemImage: "rectangle.portrait.and.arrow.right")
                            .foregroundStyle(MacLoadlyTheme.danger)
                    }
                    .disabled(model.busy)
                } else {
                    Button {
                        Task {
                            await model.perform("select_account", fields: ["email": saved.email])
                        }
                    } label: {
                        Label("Chuyển", systemImage: "arrow.left.arrow.right")
                    }
                    .disabled(model.busy)
                }
            }
            Text(verbatim: (team + quotas).joined(separator: " · "))
                .font(.subheadline).foregroundStyle(.secondary)
                .monospacedDigit()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(MacLoadlyTheme.panel, in: RoundedRectangle(cornerRadius: 14))
    }

    private func appleTeamType(_ kind: AppleAccount.TeamKind?) -> String {
        switch kind {
        case .personal: return "Personal Team"
        case .developer: return "Apple Developer"
        case .unknown, nil: return "Chưa rõ loại team"
        }
    }

    private var settings: some View {
        VStack(alignment: .leading, spacing: 16) {
            AnisettePicker()
                .disabled(model.busy)
                .padding(16)
                .background(MacLoadlyTheme.panel, in: RoundedRectangle(cornerRadius: 14))
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text("Tự gia hạn khi iPhone kết nối")
                    Spacer()
                    Toggle(
                        "Tự gia hạn khi iPhone kết nối",
                        isOn: Binding(
                            get: { model.library?.automatic ?? true },
                            set: { enabled in
                                Task { await model.changeLibrary(.setAutomatic(enabled)) }
                            }
                        )
                    )
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(MacLoadlyTheme.switchSize)
                    .tint(MacLoadlyTheme.primary)
                    .disabled(model.busy || model.library == nil)
                }
                Divider()
                HStack {
                    Text("Kiểm tra gia hạn mỗi")
                    Spacer()
                    HStack(spacing: 6) {
                        TextField("Số phút", text: $checkIntervalDraft)
                            .multilineTextAlignment(.trailing)
                            .frame(width: 52)
                        Text("phút")
                        if let minutes = Int(
                            checkIntervalDraft.trimmingCharacters(in: .whitespacesAndNewlines)),
                            minutes > 0, minutes != model.checkIntervalMinutes
                        {
                            Button("Áp dụng") {
                                model.setCheckIntervalMinutes(minutes)
                                checkIntervalDraft = String(model.checkIntervalMinutes)
                            }
                        }
                    }
                }
                Text("MacLoadly cũng kiểm tra khi mở app và khi Mac thức dậy.")
                    .font(.caption).foregroundStyle(.secondary)
                Divider()
                HStack {
                    Text("Bật bảng điều khiển khi khởi động")
                    Spacer()
                    Toggle(
                        "Bật bảng điều khiển khi khởi động",
                        isOn: Binding(get: { model.loginEnabled }, set: model.setLogin)
                    )
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(MacLoadlyTheme.switchSize)
                    .tint(MacLoadlyTheme.primary)
                    .disabled(model.updatingLoginItem)
                }
                if let message = model.loginItemMessage {
                    Label(message, systemImage: "exclamationmark.circle")
                        .font(.caption).foregroundStyle(MacLoadlyTheme.warning)
                    Button {
                        SMAppService.openSystemSettingsLoginItems()
                    } label: {
                        Label("Mở Login Items", systemImage: "gearshape")
                    }
                }
            }
            .padding(16)
            .background(MacLoadlyTheme.panel, in: RoundedRectangle(cornerRadius: 14))
            diagnosticsSection
        }
        .onAppear { model.updateLoginItemStatus() }
        .onReceive(
            NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)
        ) { _ in
            model.updateLoginItemStatus()
        }
    }

    private var deviceCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Thiết bị", systemImage: "iphone").font(.headline)
                Spacer()
                Button {
                    Task { await model.checkDevices() }
                } label: {
                    Label("Quét lại", systemImage: "arrow.clockwise")
                }
                .disabled(model.busy || model.library == nil)
            }
            Picker("iPhone hoặc iPad", selection: $model.selectedPhone) {
                Text("Chọn iPhone / iPad").tag("")
                ForEach(model.library?.devices ?? []) { phone in
                    Text("\(phone.name) · \(phone.connection) · …\(phone.udid.suffix(6))").tag(
                        phone.udid)
                }
            }.labelsHidden()
            if let issue = model.library?.device_error, !issue.isEmpty {
                Label(issue, systemImage: "exclamationmark.circle").font(.caption).foregroundStyle(
                    MacLoadlyTheme.warning
                )
                .textSelection(.enabled)
            } else if let activePhone {
                Label(
                    activePhone.ready == false ? "Chưa xác thực ghép đôi" : "Đã kết nối",
                    systemImage: activePhone.ready == false
                        ? "exclamationmark.circle" : "checkmark.circle.fill"
                )
                .font(.caption).foregroundStyle(
                    activePhone.ready == false ? MacLoadlyTheme.warning : MacLoadlyTheme.success)
            } else if model.library?.devices.isEmpty != false {
                Text("Bật Wi-Fi trên iPhone hoặc kết nối cáp USB.").font(.caption).foregroundStyle(
                    .secondary)
            }
        }.padding(16).background(MacLoadlyTheme.panel, in: RoundedRectangle(cornerRadius: 14))
    }

    private var ipaCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("Gói IPA", systemImage: "shippingbox").font(.headline)
                Spacer()
                if model.ipaPreview != nil || model.isReadingIPA {
                    Button("Đổi IPA…", action: model.addIPA).disabled(model.busy)
                }
            }
            if let preview = model.ipaPreview, let url = model.selectedIPA {
                HStack(alignment: .top, spacing: 14) {
                    VStack(spacing: 5) {
                        IPAIcon(source: .preview(preview.icon), size: 56, cornerRadius: 12, placeholderSize: 32)
                            .equatable()
                        Button(action: model.clearIPASelection) {
                            Label("Bỏ chọn", systemImage: "xmark.circle")
                                .foregroundStyle(MacLoadlyTheme.danger)
                        }
                        .buttonStyle(MacLoadlyButtonStyle(.borderless))
                        .help("Bỏ chọn IPA")
                        .disabled(model.busy)
                    }
                    VStack(alignment: .leading, spacing: 5) {
                        Text(preview.display_name ?? url.deletingPathExtension().lastPathComponent)
                            .font(.title3.bold())
                        Text("\(url.lastPathComponent) · v\(preview.version ?? "?")").font(
                            .subheadline
                        ).foregroundStyle(.secondary)
                        Text(preview.bundle_id ?? "Thiếu Bundle ID").font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }.textSelection(.enabled)
                    Spacer()
                }
                if !preview.canInstall {
                    Label(
                        preview.encrypted == true
                            ? "IPA bị mã hóa FairPlay."
                            : "IPA thiếu Bundle ID hoặc không dành cho iOS.",
                        systemImage: "exclamationmark.triangle"
                    ).font(.callout).foregroundStyle(MacLoadlyTheme.warning)
                }
                if model.error == AppleProvisioning.MissingSigningKey.message {
                    HStack {
                        Button("Quản lý chứng chỉ…") { certificateSheet = true }
                        Button("Nhập .p12…", action: chooseIdentity)
                    }.disabled(model.busy)
                }
                if let progress = model.installProgress {
                    operationProgressBar(progress, label: "Tiến độ ký và cài IPA ước tính")
                }
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) { ipaActions(preview) }.fixedSize(
                        horizontal: true, vertical: false)
                    VStack(alignment: .trailing, spacing: 8) { ipaActions(preview) }
                }
                .frame(maxWidth: .infinity, alignment: .trailing)
            } else if model.isReadingIPA {
                HStack {
                    ProgressView().controlSize(.small)
                    Text("Đang đọc thông tin IPA…")
                    Spacer()
                    Button("Bỏ chọn", action: model.clearIPASelection)
                }
            } else {
                HStack {
                    Text("Chọn file IPA từ Mac để xem thông tin và cài lên iPhone.")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Chọn IPA…", action: model.addIPA)
                        .macLoadlyPrimaryButtonStyle()
                        .disabled(model.busy)
                }.padding(.vertical, 8)
            }
        }.padding(16).background(MacLoadlyTheme.panel, in: RoundedRectangle(cornerRadius: 14))
    }

    @ViewBuilder private func ipaActions(_ preview: IPAPreview) -> some View {
        if preview.has_embedded_provision == true {
            Button("Theo dõi app đã cài", action: model.trackSelectedIPA)
                .disabled(!installReady || !preview.canInstall)
            Button("Cài bằng chữ ký có sẵn") {
                model.installSelectedIPA(useExistingSignature: true)
            }
            .disabled(!installReady || !preview.canInstall)
        }
        Button("Ký và cài", action: model.installSelectedIPA)
        .macLoadlyPrimaryButtonStyle()
        .disabled(!installReady || !preview.canInstall)
    }

    private func operationProgressBar(_ progress: OperationProgress, label: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text(progress.stage.label).foregroundStyle(.secondary)
                Spacer()
                Text("\(progress.percent)%").monospacedDigit()
            }
            .font(.caption.weight(.medium))
            ProgressView(value: Double(progress.percent), total: 100)
                .progressViewStyle(.linear)
                .tint(MacLoadlyTheme.accent)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(label))
        .accessibilityValue("\(progress.stage.label) \(progress.percent)%")
    }

    private var managedApps: some View {
        let appsByTeam = Dictionary(grouping: model.library?.apps ?? []) { app -> String? in
            guard let team = app.team_id?.trimmingCharacters(in: .whitespacesAndNewlines),
                !team.isEmpty
            else { return nil }
            return team.uppercased()
        }
        let knownTeams = appsByTeam.keys.compactMap { $0 }.sorted().map(Optional.some)
        let teams = appsByTeam[nil] == nil ? knownTeams : knownTeams + [nil]

        return TimelineView(.periodic(from: .now, by: 60)) { context in
            VStack(alignment: .leading, spacing: 20) {
                if teams.isEmpty {
                    Text("App đã cài qua MacLoadly sẽ xuất hiện tại đây.")
                        .font(.subheadline).foregroundStyle(.secondary).padding(.vertical, 12)
                }
                ForEach(teams, id: \.self) { team in
                    VStack(alignment: .leading, spacing: 10) {
                        Text(team.map { "Team \($0)" } ?? "Chưa rõ team")
                            .font(.headline).foregroundStyle(.secondary)
                            .accessibilityAddTraits(.isHeader)
                        ForEach(appsByTeam[team] ?? []) { app in
                            managedAppCard(app, now: context.date)
                        }
                    }
                }
            }
        }
    }

    private func managedAppCard(_ app: ManagedApp, now: Date) -> some View {
        let expiration = try? RenewalPolicy.date(app.expires_at)
        let expiry = expiration.map { ManagedAppExpiry($0, now: now) }
        let isWithinRenewalWindow = RenewalPolicy.permitsManualRenewal(expiration: expiration, now: now)
        let isMissingSigningAccount = model.library?.isMissingSigningAccount(for: app) == true
        let signingAccountHelp = "Đăng nhập lại tài khoản Apple đã ký app này."
        let renewalHelp = isWithinRenewalWindow
            ? "Gia hạn ứng dụng" : "Có thể gia hạn thủ công khi app còn tối đa 7 ngày."
        let renewal = model.renewalProgress[app.id]
        let isQueued = renewal?.stage == .queued
        let (device, deviceName) = app.installationDevice(in: model.library?.devices ?? [])
        let isDeviceReady = device != nil && device?.ready != false
        let status: (title: String, icon: String, color: Color)
        switch device {
        case _ where isMissingSigningAccount:
            status = ("Tài khoản ký đã đăng xuất", "exclamationmark.triangle.fill", MacLoadlyTheme.warning)
        case nil:
            status = ("Không có kết nối", "exclamationmark.triangle.fill", MacLoadlyTheme.warning)
        case _ where !isDeviceReady:
            status = ("Chưa sẵn sàng", "exclamationmark.triangle.fill", MacLoadlyTheme.warning)
        case _ where app.needsAppleLogin:
            status = ("Cần đăng nhập lại", "person.crop.circle.badge.exclamationmark", MacLoadlyTheme.warning)
        case _ where app.needsSigningIdentity:
            status = ("Cần khóa ký", "key", MacLoadlyTheme.warning)
        default:
            status = ("Sẵn sàng", "checkmark.circle.fill", MacLoadlyTheme.success)
        }

        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                HStack(spacing: 6) {
                    IPAIcon(source: .managed(app.icon), size: 20, cornerRadius: 5, placeholderSize: 15)
                        .equatable()
                    Text(app.name ?? "Ứng dụng").font(.headline).lineLimit(1)
                    Label(status.title, systemImage: status.icon)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(status.color)
                        .fixedSize()
                        .padding(.leading, 4)
                        .help(isMissingSigningAccount ? signingAccountHelp : status.title)
                }
                Spacer()
                if app.signed_only == true {
                    Text("Chỉ theo dõi").font(.caption).foregroundStyle(.secondary)
                } else {
                    Toggle(
                        "Tự gia hạn",
                        isOn: Binding(
                            get: { app.enabled },
                            set: { enabled in
                                Task {
                                    await model.changeLibrary(
                                        .setEnabled(id: app.id, enabled: enabled))
                                }
                            })
                    )
                    .toggleStyle(.checkbox)
                    .controlSize(MacLoadlyTheme.checkboxSize)
                    .tint(MacLoadlyTheme.primary)
                }
            }
            Text(verbatim: "\(deviceName) · \(app.udid)")
                .font(.caption)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
            if renewal?.stage == .skippedOffline {
                Text(OperationProgress.Stage.skippedOffline.label).font(.caption).foregroundStyle(.secondary)
            } else if let progress = renewal, !isQueued {
                operationProgressBar(progress, label: "Tiến độ gia hạn ước tính")
            } else if app.needsAppleLogin, !isMissingSigningAccount {
                Text(AppleAccount.SessionExpired.message)
                    .font(.caption).foregroundStyle(MacLoadlyTheme.warning)
                if let saved = savedAccounts.first(where: { EngineVault.accountSlug($0.email) == app.signing_account }) {
                    Button("Đăng nhập lại") { loginSheet = LoginPrompt(email: saved.email) }
                        .help(saved.email)
                }
            } else if app.needsSigningIdentity, !isMissingSigningAccount {
                Text(app.last_error_code == AppleProvisioning.MissingSigningKey.code
                     ? AppleProvisioning.MissingSigningKey.message : AppleProvisioning.SigningIdentityRequired.message)
                    .font(.caption).foregroundStyle(MacLoadlyTheme.warning)
                if let active = model.library?.account.email, EngineVault.accountSlug(active) == app.signing_account {
                    HStack {
                        Button("Nhập .p12…", action: chooseIdentity)
                        Button("Quản lý chứng chỉ…") { certificateSheet = true }
                    }
                } else {
                    Button("Chọn tài khoản đã ký app") { section = .appleAccount }
                }
            } else if isDeviceReady, !isMissingSigningAccount, let error = app.last_error, !error.isEmpty {
                Text("Lỗi lần gia hạn trước — \(cleanSavedErrorMessage(error))")
                    .font(.caption).foregroundStyle(MacLoadlyTheme.danger).textSelection(.enabled)
            }
            let expiryStatus = Group {
                if let expiry {
                    HStack(spacing: 8) {
                        Text("Hết hạn \(expiry.formattedDate)")
                            .font(.caption)
                            .monospacedDigit()
                        ManagedAppExpiryBadge(expiry: expiry)
                    }
                } else {
                    Text(app.signed_only == true ? "Đã xác nhận app có trên iPhone" : "Chưa rõ hạn")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            let actions = HStack(spacing: 8) {
                Button(role: .destructive) {
                    removeTarget = app
                    confirmingRemoval = true
                } label: {
                    Label("Ngừng quản lý", systemImage: "minus.circle")
                        .foregroundStyle(MacLoadlyTheme.danger)
                }
                if isQueued {
                    Text(OperationProgress.Stage.queued.label)
                        .font(MacLoadlyTheme.buttonFont)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: true, vertical: false)
                } else if app.signed_only != true {
                    Button {
                        Task { await model.perform("refresh", fields: ["id": app.id]) }
                    } label: {
                        Label("Gia hạn", systemImage: "arrow.clockwise")
                    }
                    .disabled(isMissingSigningAccount || !isDeviceReady || !isWithinRenewalWindow)
                    .help(isMissingSigningAccount ? signingAccountHelp : renewalHelp)
                }
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    expiryStatus.fixedSize(horizontal: true, vertical: false)
                    Spacer(minLength: 0)
                    actions
                }
                VStack(alignment: .leading, spacing: 8) {
                    expiryStatus
                    actions.frame(maxWidth: .infinity, alignment: .trailing)
                }
            }
        }
        .padding(14)
        .background(MacLoadlyTheme.panel, in: RoundedRectangle(cornerRadius: 12))
        .disabled(model.busy)
    }

    private func chooseIdentity() {
        model.chooseLocalFile(.p12) { url in
            identityURL = url
            identityPassword = ""
            identitySheet = true
        }
    }

}

private enum LocalFilePicker {
    enum Kind: String, Sendable { case ipa, p12 }

    static let argument = "--select-local-file"

    static func select(_ kind: Kind, cancelForSmokeTest: Bool = false) async throws -> URL? {
        guard let executable = Bundle.main.executableURL else { throw pickerError }
        return try await Task.detached(priority: .userInitiated) {
            let output = Pipe()
            let process = Process()
            process.executableURL = executable
            process.arguments = [argument, kind.rawValue] + (cancelForSmokeTest ? ["--cancel-for-smoke-test"] : [])
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = output
            do {
                try process.run()
                let result = output.fileHandleForReading.readDataToEndOfFile()
                process.waitUntilExit()
                guard process.terminationStatus == 0 else { throw pickerError }
                return result.isEmpty ? nil : try JSONDecoder().decode(URL.self, from: result)
            } catch {
                throw pickerError
            }
        }.value
    }

    @MainActor static func run(_ kind: Kind, cancelForSmokeTest: Bool) -> Never {
        let parent = getppid()
        guard parent > 1 else { exit(1) }
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let monitor = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in
            if getppid() != parent { exit(0) }
        }
        RunLoop.main.add(monitor, forMode: .common)
        Task { @MainActor in
            let panel = NSOpenPanel()
            panel.isRestorable = false
            panel.allowedContentTypes = [UTType(filenameExtension: kind.rawValue) ?? .data]
            panel.canChooseDirectories = false
            panel.allowsMultipleSelection = false
            panel.begin { response in
                guard response == .OK else { exit(0) }
                guard let url = panel.url, let data = try? JSONEncoder().encode(url) else { exit(1) }
                do {
                    try FileHandle.standardOutput.write(contentsOf: data)
                    exit(0)
                } catch {
                    exit(1)
                }
            }
            app.activate(ignoringOtherApps: true)
            if cancelForSmokeTest {
                try? await Task.sleep(for: .milliseconds(500))
                panel.cancel(nil)
            }
        }
        app.run()
        exit(1)
    }

    private static var pickerError: BackendError { .message("Không mở được hộp chọn file.") }
}

struct IPAIcon: View, Equatable {
    enum Source: Equatable {
        case preview(Data?)
        case managed(String?)

        var data: Data? {
            switch self {
            case .preview(let data): return data
            case .managed(let icon): return ManagedApp.decodeIcon(icon)
            }
        }
    }

    let source: Source
    let size: CGFloat
    let cornerRadius: CGFloat
    let placeholderSize: CGFloat

    var body: some View {
        Group {
            if let image {
                image.resizable().scaledToFit()
            } else {
                Image(systemName: "app.dashed").font(.system(size: placeholderSize))
                    .foregroundStyle(.secondary)
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: cornerRadius))
        .accessibilityHidden(true)
    }

    private var image: Image? {
        guard let data = source.data else { return nil }
        let scale: CGFloat = 2
        if let imageSource = CGImageSourceCreateWithData(data as CFData, [
            kCGImageSourceShouldCache: false
        ] as CFDictionary),
            let thumbnail = CGImageSourceCreateThumbnailAtIndex(imageSource, 0, [
                kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceCreateThumbnailWithTransform: true,
                kCGImageSourceThumbnailMaxPixelSize: Int(size * scale),
                kCGImageSourceShouldCacheImmediately: true
            ] as CFDictionary)
        {
            return Image(decorative: thumbnail, scale: scale)
        }
        return NSImage(data: data).map { Image(nsImage: $0) }
    }
}

struct DevelopmentCertificate: Decodable, Identifiable {
    let serial: String
    let name: String
    let expires: String
    let fingerprint: String
    var id: String { serial + fingerprint }
}

struct CertificateList: Decodable {
    let email: String
    let team: String
    let certificates: [DevelopmentCertificate]
}

private struct LocalSigningList: Decodable {
    struct Identity: Decodable, Identifiable {
        let serial: String
        let team: String
        let fingerprint: String
        let expires: String
        let imported: Bool
        var id: String { fingerprint }
    }
    let email: String
    let identities: [Identity]
}

struct CertificateView: View {
    @EnvironmentObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var listing: CertificateList?
    @State private var local: LocalSigningList?
    @State private var localError: String?
    @State private var deleting: LocalSigningList.Identity?
    @State private var exporting: LocalSigningList.Identity?
    @State private var recovery: Recovery?

    private enum Recovery: String, Identifiable {
        case restore = "restore_identity", issue = "request_certificate"
        var id: String { rawValue }
        var title: String { self == .restore ? "Khôi phục từ Keychain cũ" : "Xin chứng chỉ mới" }
    }
    @State private var selected: DevelopmentCertificate?
    @State private var confirming = false
    @State private var issue: String?
    @State private var result: String?

    var body: some View {
        MacLoadlySheet(title: "Chứng chỉ phát triển", systemImage: "checkmark.seal") {
            if listing == nil && issue == nil && local == nil && localError == nil {
                VStack(spacing: 10) {
                    ProgressView().controlSize(.small)
                    Text("Đang tải chứng chỉ…")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                certificateDetails
            }
        } footer: {
            HStack {
                Button {
                    dismiss()
                } label: {
                    Label("Đóng", systemImage: "xmark")
                }
                .disabled(model.busy)
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                Button {
                    Task { await request(forceReload: true) }
                } label: {
                    Label("Tải lại", systemImage: "arrow.clockwise")
                }
                .disabled(model.busy)
            }
        }
        .frame(width: 620, height: 500)
        .task { await request(forceReload: true) }
        .interactiveDismissDisabled(model.busy)
        .sheet(item: $exporting) { identity in
            if let local {
                IdentityExportView(email: local.email, identity: identity)
            }
        }
        .alert("Xóa khóa ký trên Mac?", isPresented: Binding(
            get: { deleting != nil }, set: { if !$0 { deleting = nil } }), presenting: deleting
        ) { identity in
            Button("Hủy", role: .cancel) {}
            Button("Xóa khóa", role: .destructive) { Task { await deleteLocal(identity) } }
        } message: { identity in
            Text("Xóa bản sao của MacLoadly cho sê-ri \(identity.serial) trong Keychain. Chứng chỉ trên Apple và kho cũ vẫn còn. Hãy xuất .p12 trước nếu cần giữ khóa.")
        }
        .alert((recovery?.title ?? "") + "?", isPresented: Binding(
            get: { recovery != nil }, set: { if !$0 { recovery = nil } }), presenting: recovery
        ) { action in
            Button("Hủy", role: .cancel) {}
            Button(action.title) { Task { await recover(action) } }
        } message: { action in
            if let listing {
                let message = action == .restore
                    ? "Chỉ lấy khóa khớp với chứng chỉ còn hiệu lực trên Apple. Kho cũ được giữ nguyên."
                    : "MacLoadly kiểm tra lại khóa đã lưu trước khi gửi yêu cầu. Apple có thể từ chối nếu đã đạt giới hạn. Không chứng chỉ nào bị thu hồi."
                Text("\(listing.email) · Team \(listing.team)\n\(message)")
            }
        }
        .alert("Thu hồi chứng chỉ này?", isPresented: $confirming, presenting: selected) { cert in
            Button("Hủy", role: .cancel) { selected = nil }
            Button("Thu hồi chứng chỉ", role: .destructive) {
                Task { await request(revoking: cert) }
            }
        } message: { cert in
            Text(
                "\(cert.name) · Sê-ri \(cert.serial)\nCác app đã ký bằng chứng chỉ này có thể ngừng chạy. Apple không thể hoàn tác việc thu hồi."
            )
        }
    }

    private var certificateDetails: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 10) {
                if let issue {
                    Label(issue, systemImage: "exclamationmark.circle")
                        .foregroundStyle(MacLoadlyTheme.danger)
                        .textSelection(.enabled)
                }
                if let result {
                    Label(result, systemImage: "info.circle").foregroundStyle(.secondary)
                }
                if let localError {
                    Text(localError).foregroundStyle(MacLoadlyTheme.danger)
                }
                if let local {
                    Label("Keychain trên Mac · " + local.email, systemImage: "key").font(.headline)
                    if local.identities.isEmpty {
                        Text("Chưa có chứng chỉ kèm khóa riêng cho tài khoản này.").foregroundStyle(.secondary)
                    }
                    ForEach(local.identities) { identity in
                        localRow(identity)
                    }
                    Divider().padding(.vertical, 4)
                }
                if let listing {
                    Label(
                        "Apple · \(listing.email) · Team \(listing.team)", systemImage: "person.crop.circle"
                    )
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    HStack {
                        Button("Khôi phục từ Keychain cũ…") { recovery = .restore }
                            .macLoadlyPrimaryButtonStyle()
                        Button("Xin chứng chỉ mới…") { recovery = .issue }
                    }.disabled(model.busy || local == nil)
                    if listing.certificates.isEmpty {
                        Label("Apple không trả về chứng chỉ có thể chọn.", systemImage: "tray")
                    }
                    ForEach(listing.certificates) { certificate in
                        certificateRow(certificate)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func localRow(_ identity: LocalSigningList.Identity) -> some View {
        let matches = listing?.certificates.contains { $0.fingerprint == identity.fingerprint }
        return HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                Text(identity.imported ? "Danh tính Xcode" : "Apple Development").font(.headline)
                Text("Sê-ri " + identity.serial).font(.caption.monospaced())
                Text("Hết hạn " + readableDate(identity.expires)).font(.caption)
                if !identity.team.isEmpty { Text("Team " + identity.team).font(.caption) }
                if let matches {
                    Text(matches ? "Apple có liệt kê chứng chỉ" : "Team đang chọn chưa liệt kê chứng chỉ")
                        .foregroundStyle(matches ? MacLoadlyTheme.success : MacLoadlyTheme.warning)
                        .font(.caption)
                }
            }.textSelection(.enabled)
            Spacer()
            Button("Xuất .p12…") { exporting = identity }
            Button("Xóa khóa…", role: .destructive) { deleting = identity }
        }
        .disabled(model.busy)
        .padding(14)
        .background(MacLoadlyTheme.panel, in: RoundedRectangle(cornerRadius: 12))
    }

    @MainActor private func loadLocal() async {
        localError = nil
        do {
            let data = try await Backend.request(["action": "local_identities"])
            local = try JSONDecoder().decode(LocalSigningList.self, from: data)
        } catch {
            local = nil
            localError = error.localizedDescription
        }
    }

    @MainActor private func deleteLocal(_ identity: LocalSigningList.Identity) async {
        guard let local, await model.beginInteractiveWork() else { return }
        defer { model.busy = false }
        issue = nil
        result = nil
        do {
            _ = try await Backend.request(["action": "delete_identity", "email": local.email,
                                           "fingerprint": identity.fingerprint, "confirmed": true])
            await loadLocal()
            result = "Đã xóa bản sao khóa của MacLoadly trên Mac."
        } catch { issue = error.localizedDescription }
    }

    @MainActor private func recover(_ action: Recovery) async {
        guard let listing, await model.beginInteractiveWork() else { return }
        defer { model.busy = false }
        issue = nil
        result = nil
        do {
            let data = try await Backend.request(["action": action.rawValue, "email": listing.email,
                                                  "team": listing.team, "confirmed": true])
            try model.apply(data)
            model.error = nil
            result = (try JSONSerialization.jsonObject(with: data) as? [String: Any])?["signing_message"] as? String
            await loadLocal()
            self.listing = nil
            let refreshed = try await Backend.request(["action": "list_certificates", "force_reload": true])
            self.listing = try JSONDecoder().decode(CertificateList.self, from: refreshed)
        } catch { issue = error.localizedDescription }
    }

    private func certificateRow(_ certificate: DevelopmentCertificate) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "checkmark.seal")
                .foregroundStyle(MacLoadlyTheme.accent)
                .padding(.top, 2)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(certificate.name).font(.headline)
                Text("Sê-ri \(certificate.serial)").font(.system(.caption, design: .monospaced))
                Text("Hết hạn \(readableDate(certificate.expires))").font(.caption)
            }.textSelection(.enabled)
            Spacer(minLength: 8)
            Button(role: .destructive) {
                selected = certificate
                confirming = true
            } label: {
                Label("Thu hồi…", systemImage: "trash")
            }
            .disabled(model.busy)
        }
        .padding(14)
        .background(MacLoadlyTheme.panel, in: RoundedRectangle(cornerRadius: 12))
    }

    @MainActor private func request(
        forceReload: Bool = false, revoking certificate: DevelopmentCertificate? = nil
    ) async {
        guard await model.beginInteractiveWork() else { return }
        defer {
            model.busy = false
            selected = nil
        }
        issue = nil
        result = nil
        if certificate == nil {
            listing = nil
            await loadLocal()
        }
        var fields: [String: Any] = ["action": "list_certificates", "force_reload": forceReload]
        if let certificate {
            guard let listing else { return }
            fields = [
                "action": "revoke_certificate", "email": listing.email, "team": listing.team,
                "serial": certificate.serial, "fingerprint": certificate.fingerprint,
            ]
        }
        do {
            let data = try await Backend.request(fields)
            listing = try JSONDecoder().decode(CertificateList.self, from: data)
            if certificate != nil { result = "Apple đã xác nhận thu hồi chứng chỉ." }
        } catch {
            issue = error.localizedDescription
            if certificate != nil {
                listing = nil
                result = "Hãy tải lại danh sách để xác nhận trạng thái trước khi thử lại."
            }
        }
    }
}

private struct IdentityExportView: View {
    let email: String
    let identity: LocalSigningList.Identity
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var repeated = ""
    @State private var saving = false
    @State private var issue: String?

    var body: some View {
        MacLoadlySheet(title: "Xuất bản sao .p12", systemImage: "square.and.arrow.up") {
            VStack(alignment: .leading, spacing: 12) {
                Text("Sê-ri " + identity.serial).font(.caption.monospaced())
                Text("Bản sao chứa khóa riêng. Đặt mật khẩu và giữ file ở nơi an toàn.")
                SecureField("Mật khẩu file .p12", text: $password)
                SecureField("Nhập lại mật khẩu", text: $repeated)
                if let issue { Text(issue).foregroundStyle(MacLoadlyTheme.danger) }
            }.disabled(saving)
        } footer: {
            HStack {
                Button("Hủy", role: .cancel) { dismiss() }.disabled(saving)
                Spacer()
                Button("Chọn nơi lưu…") { Task { await save() } }
                    .macLoadlyPrimaryButtonStyle()
                    .disabled(saving || password.isEmpty || password != repeated)
            }
        }
        .frame(width: 420)
        .interactiveDismissDisabled(saving)
    }

    @MainActor private func save() async {
        guard !saving else { return }
        saving = true
        defer { saving = false }
        let panel = NSSavePanel()
        panel.isRestorable = false
        panel.allowedContentTypes = [UTType(filenameExtension: "p12") ?? .data]
        panel.nameFieldStringValue = "MacLoadly.p12"
        guard await panel.begin() == .OK, let url = panel.url else { return }
        do {
            _ = try await Backend.request(["action": "export_identity", "email": email,
                                           "fingerprint": identity.fingerprint, "path": url.path, "password": password])
            password = ""
            repeated = ""
            dismiss()
        } catch { issue = error.localizedDescription }
    }
}

private struct AnisettePicker: View {
    @AppStorage(Backend.serverKey) private var selection = "automatic"
    @State private var showingChecks = false
    var onChange: () -> Void = {}

    private var servers: [AnisetteServer] {
        AnisetteServer(rawValue: selection).map { [$0] } ?? AnisetteServer.allCases
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label("Máy chủ anisette", systemImage: "server.rack")
                Spacer()
                Picker("Máy chủ anisette", selection: Binding(get: { selection }, set: { value in
                    selection = value
                    onChange()
                })) {
                    Text("Tự động").tag("automatic")
                    ForEach(AnisetteServer.allCases, id: \.self) { server in
                        Text(server.name).tag(server.rawValue)
                    }
                }
                .labelsHidden()
                .frame(width: 168)
                Button("Kiểm tra") { showingChecks = true }
                    .popover(isPresented: $showingChecks) {
                        VStack(alignment: .leading, spacing: 12) {
                            Text("Kết nối anisette").font(.headline)
                            ForEach(servers, id: \.self) { server in
                                AnisetteCheckRow(server: server)
                            }
                            Divider()
                            Text("Thời gian phản hồi của /v3/client_info. Phép đo này chưa xác nhận được khả năng đăng nhập Apple.")
                                .font(.caption).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(16).frame(width: 338)
                    }
            }
            Group {
                if let server = AnisetteServer(rawValue: selection) {
                    Text("Chỉ dùng \(server.rawValue) để đăng nhập, ký và gia hạn.")
                } else {
                    Text("Tự chuyển khi gặp lỗi giữa các máy chủ \(servers.map(\.rawValue).joined(separator: ", ")).")
                }
            }
            .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct AnisetteCheckRow: View {
    let server: AnisetteServer
    @State private var milliseconds: Int?
    @State private var failure: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(server.name)
                Spacer()
                if let milliseconds {
                    Label("\(milliseconds) ms", systemImage: "checkmark.circle.fill")
                        .monospacedDigit().foregroundStyle(MacLoadlyTheme.success)
                } else if failure == nil {
                    ProgressView().controlSize(.small)
                }
            }
            if let failure {
                Text(failure).font(.caption).foregroundStyle(MacLoadlyTheme.warning)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .task {
            milliseconds = nil
            failure = nil
            do { milliseconds = try await Backend.checkAnisette(server) }
            catch { if !Task.isCancelled { failure = error.localizedDescription } }
        }
    }
}

struct LoginView: View {
    var isRequired = false
    var reauthenticationEmail: String?
    @EnvironmentObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var enteredEmail = ""
    private var email: String { reauthenticationEmail ?? enteredEmail }
    @State private var password = ""
    @State private var code = ""
    @State private var needsCode = false
    @State private var choosingPhone = false
    @State private var selectedPhoneID = -1
    @State private var acknowledged = false
    @State private var smsResendAvailableAt = Date.distantPast

    private var awaitingCode: Bool { needsCode || choosingPhone }

    var body: some View {
        MacLoadlySheet(title: "Đăng nhập Apple", systemImage: "person.crop.circle") {
            loginForm
        } footer: {
            loginActions
        }
        .textFieldStyle(.roundedBorder)
        .frame(width: 500)
        .interactiveDismissDisabled(model.busy)
        .onDisappear {
            password = ""
            code = ""
        }
    }

    private var loginForm: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(
                "Phiên Apple và khóa ký được lưu trong kho mã hóa. Mật khẩu Apple và mã 2FA chỉ dùng trong lúc xác thực."
            )
            .font(.callout).foregroundStyle(.secondary)
            AnisettePicker { acknowledged = false }
                .disabled(model.busy || awaitingCode)
            Text("Máy chủ anisette nhận định danh máy và dữ liệu provisioning riêng. Chỉ Apple nhận email, mật khẩu, mã 2FA và token đăng nhập.")
            .font(.caption).foregroundStyle(.secondary)
            if let reauthenticationEmail {
                Label(reauthenticationEmail, systemImage: "person.crop.circle")
            } else {
                TextField("Email Apple", text: $enteredEmail).disabled(model.busy || awaitingCode)
            }
            SecureField("Mật khẩu Apple", text: $password).disabled(model.busy || awaitingCode)
            Toggle("Tôi đã đọc thông tin kết nối bên trên", isOn: $acknowledged)
                .controlSize(MacLoadlyTheme.checkboxSize)
                .tint(MacLoadlyTheme.primary)
            if choosingPhone {
                Text("Nếu Apple đã gửi mã qua SMS, chọn số đã nhận rồi nhập mã bên dưới.").font(
                    .caption)
                Picker("Số điện thoại tin cậy", selection: $selectedPhoneID) {
                    ForEach(model.trustedPhones) { phone in Text(phone.label).tag(phone.id) }
                }.disabled(model.busy)
            }
            if needsCode {
                if model.verificationMethod == "sms" {
                    Text("Nhập mã Apple gửi qua SMS tới \(model.verificationDestination).").font(
                        .caption)
                } else {
                    Text("Nhập mã từ thiết bị Apple tin cậy.").font(.caption)
                    Text(
                        "Nếu không có thông báo, trên Mac đã đăng nhập cùng Apple Account: System Settings → [tên bạn] → Sign-In & Security → Two-Factor Authentication → Get a Verification Code."
                    )
                    .font(.caption).foregroundStyle(.secondary)
                }
            }
            if awaitingCode {
                TextField("Mã xác thực", text: $code).disabled(model.busy)
            }
            if choosingPhone || (needsCode && model.verificationMethod == "sms") {
                smsResendButton
            }
            if let error = model.error {
                Label(error, systemImage: "exclamationmark.circle")
                    .foregroundStyle(MacLoadlyTheme.danger).textSelection(.enabled)
            }
        }
    }

    private var loginActions: some View {
        HStack {
            if !isRequired {
                Button {
                    password = ""
                    code = ""
                    dismiss()
                } label: {
                    Label("Đóng", systemImage: "xmark")
                }
                .disabled(model.busy)
            } else if awaitingCode {
                Button("Đổi tài khoản") {
                    password = ""
                    code = ""
                    needsCode = false
                    choosingPhone = false
                    selectedPhoneID = -1
                    smsResendAvailableAt = .distantPast
                    model.error = nil
                }
                .disabled(model.busy)
            }
            Spacer()
            if model.busy { ProgressView().controlSize(.small) }
            Button {
                Task {
                    let phoneID = choosingPhone ? selectedPhoneID : nil
                    let status = await model.login(
                        email: email, password: password, code: code, phoneID: phoneID,
                        reauthenticate: reauthenticationEmail != nil)
                    if status == "choose_sms" {
                        smsResendAvailableAt = Date().addingTimeInterval(
                            SecondFactor.initialSMSResendDelay)
                        choosingPhone = true
                        selectedPhoneID = model.trustedPhones.first?.id ?? -1
                    }
                    if status == "2fa_required" {
                        needsCode = true
                        choosingPhone = false
                    }
                    if status == "authenticated" {
                        password = ""
                        code = ""
                        if !isRequired { dismiss() }
                    }
                }
            } label: {
                Label(
                    awaitingCode ? "Xác nhận" : "Đăng nhập",
                    systemImage: awaitingCode ? "checkmark" : "arrow.right.circle")
            }
            .keyboardShortcut(.defaultAction)
            .macLoadlyPrimaryButtonStyle()
            .disabled(
                !acknowledged || model.busy || email.isEmpty || password.isEmpty
                    || (awaitingCode && code.isEmpty) || (choosingPhone && selectedPhoneID < 0))
        }
    }

    private var smsResendButton: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let seconds = max(0, Int(ceil(smsResendAvailableAt.timeIntervalSince(context.date))))
            Button {
                let now = Date()
                guard now >= smsResendAvailableAt else { return }
                smsResendAvailableAt = now.addingTimeInterval(SecondFactor.smsResendDelay)
                Task {
                    guard
                        await model.requestSMS(email: email, phoneID: selectedPhoneID)
                            == "2fa_required"
                    else { return }
                    code = ""
                    needsCode = true
                    choosingPhone = false
                }
            } label: {
                Label(
                    seconds > 0 ? "Gửi lại mã (\(seconds) giây)" : "Gửi lại mã",
                    systemImage: "arrow.clockwise")
            }
            .monospacedDigit()
            .disabled(seconds > 0 || !acknowledged || model.busy || selectedPhoneID < 0)
        }
    }
}

@MainActor final class AppDelegate: NSObject, NSApplicationDelegate {
    private(set) lazy var model = Model()
    var openMainWindow: (() -> Void)?
    private var statusItem: NSStatusItem?
    private let dashboardPopover = NSPopover()

    func applicationDidFinishLaunching(_ notification: Notification) {
        guard !Backend.isSmokeTest else { return }

        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        guard let button = item.button else { return }
        statusItem = item
        let icon = NSImage(
            systemSymbolName: MenuBarDashboard.symbolName, accessibilityDescription: "MacLoadly")
        icon?.isTemplate = true
        button.image = icon
        button.toolTip = "MacLoadly"
        button.target = self
        button.action = #selector(toggleDashboard(_:))

        dashboardPopover.behavior = .transient
        dashboardPopover.animates = false
        let dashboard = MenuBarDashboard(
            model: model,
            openMainWindow: { [weak self] in
                self?.showMainWindow()
            }, quit: { NSApp.terminate(nil) })
        dashboardPopover.contentViewController = NSHostingController(rootView: dashboard)
    }

    @objc private func toggleDashboard(_ button: NSStatusBarButton) {
        guard model.library?.account.signed_in == true else {
            showMainWindow()
            return
        }
        if dashboardPopover.isShown {
            let window = dashboardPopover.contentViewController?.view.window
            let isVisible = window?.isVisible == true && window?.isOnActiveSpace == true
            dashboardPopover.close()
            if isVisible { return }
        }
        guard button.window != nil, let view = dashboardPopover.contentViewController?.view else {
            showMainWindow()
            return
        }
        // The hosting view can still have a zero-sized frame on its first open.
        dashboardPopover.contentSize = view.fittingSize
        dashboardPopover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        guard dashboardPopover.isShown else {
            showMainWindow()
            return
        }
        Task {
            await model.checkDevices(quiet: true)
            if dashboardPopover.isShown {
                dashboardPopover.contentSize = view.fittingSize
            }
        }
    }

    private func showMainWindow() {
        dashboardPopover.close()
        NSApp.activate(ignoringOtherApps: true)
        if let openMainWindow {
            openMainWindow()
        } else {
            NSApp.windows.first(where: { $0.canBecomeMain })?.makeKeyAndOrderFront(nil)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool)
        -> Bool
    {
        if !flag { showMainWindow() }
        return true
    }
}

@main private enum MacLoadlyEntryPoint {
    @MainActor static func main() {
        let arguments = CommandLine.arguments
        if arguments.dropFirst().first == LocalFilePicker.argument {
            guard arguments.count >= 3, let kind = LocalFilePicker.Kind(rawValue: arguments[2]) else { exit(1) }
            LocalFilePicker.run(kind, cancelForSmokeTest: arguments.contains("--cancel-for-smoke-test"))
        }
        if arguments.contains("--file-picker-smoke-test") {
            Task {
                do {
                    guard try await LocalFilePicker.select(.ipa, cancelForSmokeTest: true) == nil else { exit(1) }
                    print("File picker cancellation and helper exit passed")
                    exit(0)
                } catch {
                    print(error.localizedDescription)
                    exit(1)
                }
            }
            dispatchMain()
        }
        MacLoadlyApp.main()
    }
}

struct MacLoadlyApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @Environment(\.openWindow) private var openWindow
    init() {
        if CommandLine.arguments.contains("--wifi-scan-smoke-test") {
            Task { @MainActor in
                let testModel = Model()
                for attempt in 1...2 {
                    testModel.wifi.start()
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                    await testModel.perform("status")
                    if let error = testModel.error {
                        print("Wi-Fi scan test failed: \(error)")
                        Backend.finishSmokeTest(1)
                    }
                    print("GUI Wi-Fi scan \(attempt): Swift discovery OK with a temporary session")
                }
                Backend.finishSmokeTest(0)
            }
        }
        if CommandLine.arguments.contains("--security-smoke-test") {
            Task {
                do {
                    let data = try await Backend.request(["action": "status"])
                    let status = try JSONDecoder().decode(Library.self, from: data)
                    guard !status.account.signed_in,
                        status.security.anisette_provider == AnisetteServer.stikStore.rawValue
                    else {
                        throw BackendError.message("Kết quả smoke test không hợp lệ.")
                    }
                    print("Signed app and Swift backend smoke test passed")
                    Backend.finishSmokeTest(0)
                } catch {
                    print("Security smoke test failed: \(error.localizedDescription)")
                    Backend.finishSmokeTest(1)
                }
            }
        }
    }
    var body: some Scene {
        Window("MacLoadly", id: "main") {
            ContentView()
                .environmentObject(delegate.model)
                .disabled(Backend.isSmokeTest)
                .onAppear {
                    delegate.openMainWindow = { [openWindow] in openWindow(id: "main") }
                }
                .onDisappear {
                    if delegate.model.isReadingIPA { delegate.model.clearIPASelection() }
                }
        }
    }
}
