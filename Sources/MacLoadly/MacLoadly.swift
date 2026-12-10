import AppKit
import SwiftUI
import ServiceManagement
import UniformTypeIdentifiers
import Security

struct Phone: Decodable, Identifiable {
    var udid: String
    var name: String
    var connection: String
    var ready: Bool?
    var id: String { udid }
}
struct ManagedApp: Decodable, Identifiable {
    var id: String
    var name: String?
    var bundle_id: String
    var udid: String
    var enabled: Bool
    var expires_at: String?
    var last_success: String?
    var last_error: String?
}
struct Account: Decodable { var signed_in: Bool; var email: String }
struct SecurityStatus: Decodable { var legacy_files: Int; var anisette_provider: String }
struct Library: Decodable {
    var apps: [ManagedApp]
    var automatic: Bool
    var devices: [Phone]
    var account: Account
    var device_error: String
    var security: SecurityStatus
}
struct Envelope: Decodable {
    var ok: Bool
    var error: String?
}
enum BackendError: LocalizedError {
    case message(String)
    var errorDescription: String? { if case let .message(value) = self { return value }; return nil }
}

enum Backend {
    static let smokeDataRoot = FileManager.default.temporaryDirectory.appendingPathComponent("MacLoadly-smoke-" + UUID().uuidString)
    static var isSmokeTest: Bool {
        CommandLine.arguments.contains("--security-smoke-test") || CommandLine.arguments.contains("--wifi-scan-smoke-test")
    }
    static func finishSmokeTest(_ code: Int32) -> Never {
        try? FileManager.default.removeItem(at: smokeDataRoot)
        exit(code)
    }
    static func request(_ request: [String: Any]) async throws -> Data {
        return try await Task.detached(priority: .utility) {
            // Validate bundled resources before loading credentials. Ad hoc signing
            // detects modification; it is not developer identity/notarization.
            var code: SecStaticCode?
            guard SecStaticCodeCreateWithPath(Bundle.main.bundleURL as CFURL, [], &code) == errSecSuccess,
                  let code, SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: UInt32(kSecCSStrictValidate | kSecCSCheckAllArchitectures)), nil) == errSecSuccess else {
                throw BackendError.message("Bản app đã thay đổi hoặc chữ ký không hợp lệ. Dừng trước khi đọc Keychain.")
            }
            guard let resources = Bundle.main.resourceURL else {
                throw BackendError.message("Không tìm thấy thư mục Resources.")
            }
            let configURL = resources.appendingPathComponent("runtime.json")
            guard let config = try JSONSerialization.jsonObject(with: Data(contentsOf: configURL)) as? [String: String],
                  config["mode"] == "bundled", let python = config["python"] else {
                throw BackendError.message("Thiếu runtime đóng gói trong app. Cài lại bản MacLoadly đầy đủ.")
            }
            let pythonURL = resources.appendingPathComponent(python).standardizedFileURL.resolvingSymlinksInPath()
            guard pythonURL.path.hasPrefix(Bundle.main.bundleURL.resolvingSymlinksInPath().path + "/") else {
                throw BackendError.message("Đã chặn runtime nằm ngoài gói ứng dụng.")
            }
            guard FileManager.default.isExecutableFile(atPath: pythonURL.path) else {
                throw BackendError.message("[E_RUNTIME_MISSING] Thiếu worker trong bản app đang mở. Thoát MacLoadly rồi cài lại toàn bộ MacLoadly.app từ DMG mới.")
            }
            let process = Process()
            process.executableURL = pythonURL
            process.arguments = ["-I", "-B", resources.appendingPathComponent("backend/bridge.py").path]
            var environment: [String: String] = ["HOME": NSHomeDirectory()]
            environment["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
            environment["PYTHONUNBUFFERED"] = "1"
            environment["EMLOAD_ZSIGN"] = resources.appendingPathComponent("bin/zsign").path
            process.environment = environment
            let smokeTest = isSmokeTest
            if smokeTest {
                try FileManager.default.createDirectory(at: smokeDataRoot, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                environment["NTDLOADLY_DATA_DIR"] = smokeDataRoot.path
                process.environment = environment
            }
            let vault: [String: Any] = smokeTest ? ["version": 1, "items": [String: Any]()] : try CredentialVault.read()
            let input = try JSONSerialization.data(withJSONObject: ["request": request, "vault": vault])
            let stdin = Pipe(), stdout = Pipe()
            process.standardInput = stdin
            process.standardOutput = stdout
            // Engine errors are returned as JSON. Never persist raw auth stderr.
            process.standardError = FileHandle.nullDevice
            do { try process.run() }
            catch {
                let failure = error as NSError
                throw BackendError.message("[E_RUNTIME_LAUNCH_\(failure.code)] Không khởi chạy được worker MacLoadlyEngine. Thoát app và mở lại bản đầy đủ từ Applications hoặc DMG mới.")
            }
            // A request can include Apple credentials; send via pipe, never argv.
            try stdin.fileHandleForWriting.write(contentsOf: input)
            try stdin.fileHandleForWriting.close()
            let deadline = DispatchWorkItem { if process.isRunning { process.terminate() } }
            DispatchQueue.global().asyncAfter(deadline: .now() + 1200, execute: deadline)
            let data = stdout.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            deadline.cancel()
            guard !data.isEmpty else { throw BackendError.message("Engine không phản hồi hoặc đã hết thời gian chờ.") }
            guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw BackendError.message("Phản hồi engine không hợp lệ.")
            }
            // Never forward vault material to UI, diagnostics or error strings.
            if let updatedVault = root["vault"] as? [String: Any], !smokeTest { try CredentialVault.write(updatedVault) }
            let envelope = try JSONDecoder().decode(Envelope.self, from: data)
            guard envelope.ok else { throw BackendError.message(envelope.error ?? "Engine thất bại.") }
            if request["action"] as? String == "migrate" {
                return try await Backend.request(["action": "finish-migration"])
            }
            guard let value = root["data"] else {
                throw BackendError.message("Phản hồi engine không hợp lệ.")
            }
            return try JSONSerialization.data(withJSONObject: value)
        }.value
    }
}

@MainActor final class Model: ObservableObject {
    @Published var library: Library?
    @Published var busy = false
    @Published var message = "Đang tải thư viện…"
    @Published var error: String?
    @Published var selectedPhone = ""
    @Published var loginEnabled = SMAppService.mainApp.status == .enabled
    @Published var diagnostic = ""
    private var timer: Timer?
    private var wakeObserver: NSObjectProtocol?
    let wifi = WifiBrowser()
    private var discoveryRefresh: Task<Void, Never>?

    init() {
        if CommandLine.arguments.contains("--security-smoke-test") || CommandLine.arguments.contains("--wifi-scan-smoke-test") { return }
        wifi.onUpdate = { [weak self] in
            guard let self else { return }
            self.objectWillChange.send()
            self.discoveryRefresh?.cancel()
            self.discoveryRefresh = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard !Task.isCancelled, let self else { return }
                while self.busy {
                    try? await Task.sleep(nanoseconds: 1_000_000_000)
                    if Task.isCancelled { return }
                }
                await self.perform("tick", quiet: true)
            }
        }
        wifi.start()
        timer = Timer.scheduledTimer(withTimeInterval: 300, repeats: true) { [weak self] _ in
            Task { @MainActor in await self?.perform("tick", quiet: true) }
        }
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in await self?.perform("tick", quiet: true) }
        }
        Task { await perform("tick", quiet: true) }
    }

    func apply(_ data: Data) throws {
        library = try JSONDecoder().decode(Library.self, from: data)
        if !(library?.devices.contains(where: { $0.udid == selectedPhone }) ?? false) {
            selectedPhone = library?.devices.first(where: { $0.ready != false })?.udid ?? library?.devices.first?.udid ?? ""
        }
        let failed = library?.apps.filter { !($0.last_error ?? "").isEmpty }.count ?? 0
        message = failed > 0 ? "Có \(failed) app gia hạn lỗi — xem chi tiết bên dưới." : "Đã kiểm tra lúc \(Date().formatted(date: .omitted, time: .shortened))"
    }

    func perform(_ action: String, fields: [String: Any] = [:], quiet: Bool = false) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        if !quiet { error = nil }
        message = action == "install" ? "Đang ký và cài IPA…" : "Đang kiểm tra…"
        do {
            var request = fields
            request["action"] = action
            request["bonjour"] = wifi.endpoints
            let data = try await Backend.request(request)
            try apply(data)
            error = nil
        } catch {
            self.error = error.localizedDescription
            message = "Chưa hoàn tất. MacLoadly sẽ thử lại khi có thể."
        }
    }

    func login(email: String, password: String, code: String) async -> String? {
        guard !busy else { return nil }
        busy = true
        error = nil
        defer { busy = false }
        do {
            let data = try await Backend.request(["action": "login", "email": email, "password": password, "code": code, "bonjour": wifi.endpoints])
            let result = try JSONSerialization.jsonObject(with: data) as? [String: String]
            let status = result?["login_status"]
            if status == "authenticated" {
                try apply(await Backend.request(["action": "status", "bonjour": wifi.endpoints]))
            }
            return status
        } catch { self.error = error.localizedDescription; return nil }
    }

    func addIPA() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "ipa") ?? .data]
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url, !selectedPhone.isEmpty else { return }
        Task { await perform("install", fields: ["ipa": url.path, "udid": selectedPhone]) }
    }

    func setLogin(_ enabled: Bool) {
        Task {
            do {
                if enabled { try SMAppService.mainApp.register() }
                else { try await SMAppService.mainApp.unregister() }
                loginEnabled = SMAppService.mainApp.status == .enabled
                if enabled && !loginEnabled {
                    SMAppService.openSystemSettingsLoginItems()
                    error = "Hãy cho phép MacLoadly trong Login Items của macOS."
                }
            } catch { self.error = error.localizedDescription }
        }
    }

    func diagnose() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let data = try await Backend.request(["action": "doctor", "bonjour": wifi.endpoints])
            let object = try JSONSerialization.jsonObject(with: data)
            let pretty = try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])
            diagnostic = String(decoding: pretty, as: UTF8.self)
        } catch { self.error = error.localizedDescription }
    }
}

func readableDate(_ value: String?) -> String {
    guard let value else { return "Chưa xác định" }
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    guard let date = formatter.date(from: value) ?? ISO8601DateFormatter().date(from: value) else { return value }
    return date.formatted(date: .abbreviated, time: .shortened)
}

struct ContentView: View {
    @EnvironmentObject var model: Model
    @State private var loginSheet = false
    @State private var removeTarget: ManagedApp?

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            HStack(spacing: 14) {
                Image(systemName: "iphone.and.arrow.forward").font(.system(size: 38)).foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 4) {
                    Text("MacLoadly").font(.largeTitle.bold())
                    Text("Cài IPA và tự gia hạn app iPhone từ Mac").foregroundStyle(.secondary)
                }
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                Button("Kiểm tra") { Task { await model.perform("status") } }.disabled(model.busy)
            }
            HStack {
                Label(model.library?.account.email.isEmpty == false ? model.library!.account.email : "Chưa đăng nhập Apple", systemImage: "person.crop.circle")
                Spacer()
                if model.library?.account.signed_in == true {
                    Button("Đăng xuất") { Task { await model.perform("logout") } }
                } else { Button("Đăng nhập") { loginSheet = true } }
            }.disabled(model.busy)
            if (model.library?.security.legacy_files ?? 0) > 0 {
                HStack {
                    Text("Phát hiện dữ liệu đăng nhập cũ cần chuyển sang Keychain.").foregroundStyle(.orange)
                    Button("Bảo vệ dữ liệu cũ") { Task { await model.perform("migrate") } }.disabled(model.busy)
                }
            }

            GroupBox {
                VStack(alignment: .leading, spacing: 12) {
                    Toggle("Tự gia hạn mỗi 24 giờ khi iPhone kết nối", isOn: Binding(
                        get: { model.library?.automatic ?? true },
                        set: { value in Task { await model.perform("automatic", fields: ["enabled": value]) } }
                    )).disabled(model.busy || model.library == nil)
                    Toggle("Mở MacLoadly khi đăng nhập Mac", isOn: Binding(get: { model.loginEnabled }, set: model.setLogin))
                    Text("Kiểm tra mỗi 5 phút và khi Mac thức dậy. Đóng cửa sổ vẫn tiếp tục chạy ở menu bar.")
                        .font(.caption).foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, alignment: .leading).padding(6)
            }

            HStack {
                Picker("Thiết bị", selection: $model.selectedPhone) {
                    Text("Chọn iPhone / iPad").tag("")
                    ForEach(model.library?.devices ?? []) { phone in
                        Text("\(phone.name) • \(phone.connection)\(phone.ready == false ? " · chưa xác thực ghép đôi" : "") • \(phone.udid.suffix(6))").tag(phone.udid)
                    }
                }
                Button("Quét Wi-Fi") { model.wifi.start(); Task { await model.perform("status") } }.disabled(model.busy)
                Button("Thêm IPA…", action: model.addIPA)
                    .disabled(model.busy || model.selectedPhone.isEmpty || model.library?.account.signed_in != true || model.library?.devices.first(where: { $0.udid == model.selectedPhone })?.ready == false)
                Button("Gia hạn ngay") { Task { await model.perform("refresh") } }
                    .disabled(model.busy || model.library?.apps.isEmpty != false)
            }
            Text(model.library?.devices.contains(where: { $0.connection.contains("CoreDevice") }) == true
                 ? "Đã tìm thấy iPhone qua Xcode/CoreDevice; không cần mở giao diện Xcode."
                 : model.wifi.message).font(.caption).foregroundStyle(.secondary)
            Text("Nếu macOS hỏi Local Network, chọn Allow. Có thể kiểm tra tại System Settings → Privacy & Security → Local Network → MacLoadly.")
                .font(.caption).foregroundStyle(.secondary)
            ScrollView {
                LazyVStack(spacing: 12) {
                    if model.library?.apps.isEmpty != false {
                        VStack(spacing: 12) {
                            Image(systemName: "square.stack.3d.up").font(.system(size: 40)).foregroundStyle(.secondary)
                            Text("Chưa có app được quản lý").font(.headline)
                            Text("Nếu iPhone đã ghép đôi với Mac, cho phép Local Network và bấm Quét Wi-Fi.\nThiết lập lần đầu bằng cáp: chọn Trust và bật “Show this iPhone when on Wi-Fi” trong Finder.")
                                .multilineTextAlignment(.center).foregroundStyle(.secondary)
                        }.frame(maxWidth: .infinity).padding(30)
                    }
                    ForEach(model.library?.apps ?? []) { app in
                        GroupBox {
                            VStack(alignment: .leading, spacing: 7) {
                                HStack {
                                    Text(app.name ?? app.bundle_id).font(.headline)
                                    Spacer()
                                    Toggle("Tự gia hạn", isOn: Binding(get: { app.enabled }, set: { enabled in
                                        Task { await model.perform("toggle", fields: ["id": app.id, "enabled": enabled]) }
                                    })).toggleStyle(.checkbox)
                                    Button("Gia hạn") { Task { await model.perform("refresh", fields: ["id": app.id]) } }
                                    Button(role: .destructive) { removeTarget = app } label: { Image(systemName: "trash") }
                                        .help("Ngừng quản lý, không gỡ app trên iPhone")
                                }
                                Text(app.bundle_id).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                                Text("iPhone: …\(app.udid.suffix(8))  ·  Hết hạn: \(readableDate(app.expires_at))").font(.caption)
                                Text("Cài / gia hạn thành công: \(readableDate(app.last_success))").font(.caption).foregroundStyle(.secondary)
                                if let error = app.last_error, !error.isEmpty {
                                    Text(error).font(.caption).foregroundStyle(.red).textSelection(.enabled)
                                }
                            }.padding(6)
                        }.disabled(model.busy)
                    }
                }
            }
            if let error = model.error {
                Text(error).foregroundStyle(.red).font(.callout).textSelection(.enabled)
            }
            if let issue = model.library?.device_error, !issue.isEmpty {
                Text(issue).font(.caption).foregroundStyle(.orange)
            }
            HStack {
                Text(model.message).font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("Chẩn đoán") { Task { await model.diagnose() } }.disabled(model.busy)
            }
        }
        .padding(24).frame(minWidth: 780, minHeight: 650)
        .sheet(isPresented: $loginSheet) { LoginView().environmentObject(model) }
        .sheet(isPresented: Binding(get: { !model.diagnostic.isEmpty }, set: { if !$0 { model.diagnostic = "" } })) {
            VStack {
                ScrollView { Text(model.diagnostic).font(.system(.caption, design: .monospaced)).textSelection(.enabled).padding() }
                Button("Đóng") { model.diagnostic = "" }.padding()
            }.frame(width: 680, height: 460)
        }
        .confirmationDialog("Ngừng quản lý \(removeTarget?.name ?? "app")?", isPresented: Binding(get: { removeTarget != nil }, set: { if !$0 { removeTarget = nil } })) {
            Button("Ngừng quản lý", role: .destructive) {
                if let app = removeTarget { Task { await model.perform("forget", fields: ["id": app.id]) } }
                removeTarget = nil
            }
        } message: { Text("App và dữ liệu trên iPhone vẫn được giữ lại.") }
    }
}

struct LoginView: View {
    @EnvironmentObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var email = ""
    @State private var password = ""
    @State private var code = ""
    @State private var needsCode = false
    @State private var acknowledged = false
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Đăng nhập Apple").font(.title2.bold())
            Text("Mật khẩu không được lưu. Phiên Apple, dữ liệu 2FA và khóa ký được lưu trong Keychain trên Mac.")
                .font(.callout).foregroundStyle(.secondary)
            Text("Xác thực cần Apple và mac-ani.jkcoxson.com để tạo dữ liệu anisette. Dịch vụ anisette nhận định danh máy và dữ liệu provisioning; không nhận email, mật khẩu hay token đăng nhập Apple trong luồng đã rà soát.")
                .font(.caption).foregroundStyle(.secondary)
            Toggle("Tôi đã đọc thông tin kết nối bên trên", isOn: $acknowledged)
            TextField("Email Apple", text: $email)
            SecureField("Mật khẩu Apple", text: $password)
            if needsCode {
                Text("Nhập mã Apple gửi đến thiết bị tin cậy. Engine hiện chưa hỗ trợ xác thực qua SMS.").font(.caption)
                TextField("Mã xác thực", text: $code)
            }
            if let error = model.error { Text(error).foregroundStyle(.red).textSelection(.enabled) }
            HStack {
                Button("Đóng") { password = ""; code = ""; dismiss() }.disabled(model.busy)
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                Button(needsCode ? "Xác nhận" : "Đăng nhập") {
                    Task {
                        let status = await model.login(email: email, password: password, code: code)
                        if status == "2fa_required" { needsCode = true }
                        if status == "authenticated" { password = ""; code = ""; dismiss() }
                    }
                }.keyboardShortcut(.defaultAction).disabled(!acknowledged || model.busy || email.isEmpty || password.isEmpty || (needsCode && code.isEmpty))
            }
        }.textFieldStyle(.roundedBorder).padding(24).frame(width: 500)
            .interactiveDismissDisabled(model.busy)
            .onDisappear { password = ""; code = "" }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { sender.windows.first(where: { $0.canBecomeMain })?.makeKeyAndOrderFront(nil) }
        return true
    }
}

@main struct MacLoadlyApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var model = Model()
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
                        print("Wi-Fi scan worker test failed: \(error)")
                        Backend.finishSmokeTest(1)
                    }
                    print("GUI Wi-Fi scan \(attempt): worker request OK; empty synthetic vault only")
                }
                Backend.finishSmokeTest(0)
            }
        }
        if CommandLine.arguments.contains("--security-smoke-test") {
            Task {
                do {
                    let data = try await Backend.request(["action": "status"])
                    let status = try JSONDecoder().decode(Library.self, from: data)
                    guard !status.account.signed_in, status.security.anisette_provider == "mac-ani.jkcoxson.com" else {
                        throw BackendError.message("Kết quả smoke test không hợp lệ.")
                    }
                    print("Signed app → isolated Python → hardened engine round-trip OK; synthetic empty vault only")
                    Backend.finishSmokeTest(0)
                } catch {
                    print("Security smoke test failed: \(error.localizedDescription)")
                    Backend.finishSmokeTest(1)
                }
            }
        }
    }
    var body: some Scene {
        Window("MacLoadly", id: "main") { ContentView().environmentObject(model).disabled(Backend.isSmokeTest) }
        MenuBarExtra("MacLoadly", systemImage: "arrow.triangle.2.circlepath") {
            Text(model.busy ? "Đang xử lý…" : model.message)
            Button("Mở MacLoadly") { openWindow(id: "main"); NSApp.activate(ignoringOtherApps: true) }
            Button("Kiểm tra và gia hạn") { Task { await model.perform("tick") } }.disabled(model.busy)
            Divider()
            Button("Thoát MacLoadly") { NSApp.terminate(nil) }.keyboardShortcut("q")
        }
    }
}
