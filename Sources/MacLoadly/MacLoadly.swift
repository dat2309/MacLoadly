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
    var signed_only: Bool?
    var expires_at: String?
    var last_success: String?
    var last_error: String?
}
struct IPAPreview: Decodable {
    var display_name: String?
    var bundle_id: String?
    var version: String?
    var minimum_os: String?
    var platform: String?
    var encrypted: Bool?
    var icon: String?
    var has_embedded_provision: Bool?
    var image: NSImage? {
        guard let icon, icon.hasPrefix("data:image/png;base64,"),
              let data = Data(base64Encoded: String(icon.dropFirst("data:image/png;base64,".count))) else { return nil }
        return NSImage(data: data)
    }
    var canInstall: Bool { encrypted != true && (platform == "ios" || platform == nil) && !(bundle_id ?? "").isEmpty }
}
struct Account: Decodable { var signed_in: Bool; var email: String; var xcode_identity: Bool? }
struct TrustedPhone: Decodable, Identifiable { var id: Int; var label: String }
struct LoginReply: Decodable {
    var login_status: String
    var method: String?
    var phones: [TrustedPhone]?
    var destination: String?
}
struct SecurityStatus: Decodable { var legacy_files: Int; var anisette_provider: String }
struct DeviceSnapshot: Decodable {
    var devices: [Phone]
    var device_error: String
}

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
            let usesKeychain = !smokeTest && (request["action"] as? String) != "inspect_ipa"
            let vault: [String: Any] = !usesKeychain ? ["version": 1, "items": [String: Any]()] : try CredentialVault.read()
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
            if let updatedVault = root["vault"] as? [String: Any], usesKeychain { try CredentialVault.write(updatedVault) }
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
    @Published var selectedIPA: URL?
    @Published var ipaPreview: IPAPreview?

    @Published var loginEnabled = SMAppService.mainApp.status == .enabled
    @Published var diagnostic = ""
    @Published var trustedPhones: [TrustedPhone] = []
    @Published var verificationMethod = ""
    @Published var verificationDestination = ""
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
        let firstLoad = library == nil
        library = try JSONDecoder().decode(Library.self, from: data)
        if firstLoad { selectedPhone = library?.devices.first(where: { $0.ready != false })?.udid ?? "" }
        updateSelectedPhone()

        let failed = library?.apps.filter { !($0.last_error ?? "").isEmpty }.count ?? 0
        message = failed > 0 ? "Có \(failed) app gia hạn lỗi — xem chi tiết bên dưới." : "Đã kiểm tra lúc \(Date().formatted(date: .omitted, time: .shortened))"
    }

    private func updateSelectedPhone() {
        if !(library?.devices.contains(where: { $0.udid == selectedPhone }) ?? false) {
            selectedPhone = ""
        }
    }

    func checkDevices() async {
        guard !busy, library != nil else { return }
        busy = true
        defer { busy = false }
        do {
            let data = try await Backend.request(["action": "devices", "bonjour": wifi.endpoints])
            let result = try JSONDecoder().decode(DeviceSnapshot.self, from: data)
            library?.devices = result.devices
            library?.device_error = result.device_error
            updateSelectedPhone()
        } catch {
            library?.devices = []
            library?.device_error = error.localizedDescription
            updateSelectedPhone()
        }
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
            message = action == "install" ? "Thêm IPA chưa hoàn tất. Chưa xác nhận cài thành công; không tự thử lại thao tác thêm IPA." : "Chưa hoàn tất. Xem lỗi để xử lý trước khi thử lại."
        }
    }

    func login(email: String, password: String, code: String) async -> String? {
        guard !busy else { return nil }
        busy = true
        error = nil
        defer { busy = false }
        do {
            let data = try await Backend.request(["action": "login", "email": email, "password": password, "code": code, "bonjour": wifi.endpoints])
            let result = try JSONDecoder().decode(LoginReply.self, from: data)
            let status = result.login_status
            if let phones = result.phones { trustedPhones = phones }
            if let method = result.method { verificationMethod = method }
            if let destination = result.destination { verificationDestination = destination }
            if status == "authenticated" {
                try apply(await Backend.request(["action": "status", "bonjour": wifi.endpoints]))
            }
            return status
        } catch { self.error = error.localizedDescription; return nil }
    }

    func requestSMS(email: String, phoneID: Int) async -> String? {
        guard !busy else { return nil }
        busy = true
        error = nil
        defer { busy = false }
        do {
            let data = try await Backend.request(["action": "request_sms", "email": email, "phone_id": phoneID])
            let result = try JSONDecoder().decode(LoginReply.self, from: data)
            verificationMethod = result.method ?? "sms"
            verificationDestination = result.destination ?? ""
            return result.login_status
        } catch { self.error = error.localizedDescription; return nil }
    }

    func addIPA() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "ipa") ?? .data]
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        selectedIPA = nil
        ipaPreview = nil
        Task {
            guard !busy else { return }
            busy = true
            error = nil
            message = "Đang đọc thông tin IPA…"
            defer { busy = false }
            do {
                let data = try await Backend.request(["action": "inspect_ipa", "ipa": url.path])
                ipaPreview = try JSONDecoder().decode(IPAPreview.self, from: data)
                selectedIPA = url
                message = "Đã đọc IPA. Kiểm tra thông tin rồi bấm Ký và cài."
            } catch {
                self.error = error.localizedDescription
                message = "Không đọc được IPA đã chọn."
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
        guard let url = selectedIPA, ipaPreview?.canInstall == true, !selectedPhone.isEmpty else { return }
        Task {
            await perform(useExistingSignature ? "install_signed" : "install", fields: ["ipa": url.path, "udid": selectedPhone])
            if error == nil { message = useExistingSignature ? "Đã cài bằng chữ ký có sẵn và lưu vào danh sách." : "Đã ký và cài IPA." }
            if error == nil { selectedIPA = nil; ipaPreview = nil }
        }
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
    @State private var identitySheet = false
    @State private var certificateSheet = false
    @State private var identityURL: URL?
    @State private var identityPassword = ""

    @State private var removeTarget: ManagedApp?

    @State private var showSettings = false

    private var activePhone: Phone? {
        model.library?.devices.first { $0.udid == model.selectedPhone }
    }

    private var installReady: Bool {
        !model.busy && activePhone != nil && activePhone?.ready != false
    }

    private var signedIn: Bool { model.library?.account.signed_in == true }

    var body: some View {
        VStack(spacing: 0) {
            header
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    if (model.library?.security.legacy_files ?? 0) > 0 {
                        HStack {
                            Label("Có dữ liệu đăng nhập cũ cần chuyển sang Keychain", systemImage: "exclamationmark.shield")
                            Spacer()
                            Button("Bảo vệ dữ liệu cũ") { Task { await model.perform("migrate") } }.disabled(model.busy)
                        }.padding(14).background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 12))
                    }
                    deviceCard
                    ipaCard
                    managedApps
                }
                .frame(maxWidth: 920)
                .padding(.horizontal, 28).padding(.vertical, 24)
                .frame(maxWidth: .infinity)
            }
            footer
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .frame(minWidth: 720, minHeight: 560)
        .task {
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(30)) } catch { break }
                await model.checkDevices()
            }
        }
        .sheet(isPresented: $certificateSheet) { CertificateView().environmentObject(model) }
        .sheet(isPresented: $identitySheet, onDismiss: { identityPassword = ""; identityURL = nil }) {
            VStack(alignment: .leading, spacing: 14) {
                Text("Nhập danh tính ký Xcode").font(.headline)
                Text(identityURL?.lastPathComponent ?? "").foregroundStyle(.secondary)
                SecureField("Mật khẩu file .p12", text: $identityPassword)
                    .disabled(model.busy)
                if let error = model.error {
                    Text(error).foregroundStyle(.red).textSelection(.enabled)
                }
                HStack {
                    Button("Đóng") { identitySheet = false }.disabled(model.busy)
                    Spacer()
                    Button("Nhập") {
                        guard let url = identityURL else { return }
                        Task {
                            await model.perform("import_xcode_identity", fields: ["p12": url.path, "password": identityPassword])
                            identityPassword = ""
                            if model.error == nil { identitySheet = false }
                        }
                    }.buttonStyle(.borderedProminent).disabled(model.busy)
                }
            }.padding(24).frame(width: 460).interactiveDismissDisabled(model.busy)
        }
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
    private var header: some View {
        HStack(spacing: 14) {
            Image(systemName: "iphone.and.arrow.forward")
                .font(.system(size: 24, weight: .semibold)).foregroundStyle(.white)
                .frame(width: 48, height: 48)
                .background(LinearGradient(colors: [.blue, .indigo], startPoint: .topLeading, endPoint: .bottomTrailing),
                            in: RoundedRectangle(cornerRadius: 13))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text("MacLoadly").font(.system(size: 25, weight: .semibold))
                Text("Cài đặt và gia hạn app iPhone").font(.subheadline).foregroundStyle(.secondary)
            }
            Spacer()
            if signedIn {
                Menu {
                    Button("Nhập chứng chỉ Xcode…", action: chooseIdentity)
                    Button("Quản lý chứng chỉ…") { certificateSheet = true }
                    Divider()
                    Button("Đăng xuất") { Task { await model.perform("logout") } }
                } label: {
                    Label(model.library?.account.email ?? "Apple Account", systemImage: "person.crop.circle")
                        .lineLimit(1)
                }
                .frame(maxWidth: 260).disabled(model.busy)
            } else {
                Button("Đăng nhập Apple") { loginSheet = true }.disabled(model.busy)
            }
            Button { showSettings.toggle() } label: { Image(systemName: "gearshape") }
                .accessibilityLabel("Cài đặt")
                .popover(isPresented: $showSettings) { settings }
        }
        .padding(.horizontal, 28).padding(.vertical, 16)
        .background(.regularMaterial)
    }

    private var settings: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Cài đặt").font(.headline)
            Toggle("Tự gia hạn khi iPhone kết nối", isOn: Binding(
                get: { model.library?.automatic ?? true },
                set: { enabled in Task { await model.perform("automatic", fields: ["enabled": enabled]) } }
            )).disabled(model.busy || model.library == nil)
            Toggle("Mở MacLoadly khi đăng nhập Mac", isOn: Binding(get: { model.loginEnabled }, set: model.setLogin))
            Text("MacLoadly kiểm tra app đến hạn mỗi 5 phút và khi Mac thức dậy.")
                .font(.caption).foregroundStyle(.secondary)
            Divider()
            Button("Chẩn đoán…") {
                showSettings = false
                Task { await model.diagnose() }
            }.disabled(model.busy)
        }.padding(18).frame(width: 320)
    }

    private var deviceCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Thiết bị", systemImage: "iphone").font(.headline)
                Spacer()
                Button {
                    Task { await model.checkDevices() }
                } label: { Label("Quét lại", systemImage: "arrow.clockwise") }
                .disabled(model.busy || model.library == nil)
            }
            Picker("iPhone hoặc iPad", selection: $model.selectedPhone) {
                Text("Chọn iPhone / iPad").tag("")
                ForEach(model.library?.devices ?? []) { phone in
                    Text("\(phone.name) · \(phone.connection) · …\(phone.udid.suffix(6))").tag(phone.udid)
                }
            }.labelsHidden()
            if let issue = model.library?.device_error, !issue.isEmpty {
                Label(issue, systemImage: "exclamationmark.circle").font(.caption).foregroundStyle(.orange)
                    .textSelection(.enabled)
            } else if let activePhone {
                Label(activePhone.ready == false ? "Chưa xác thực ghép đôi" : "Đã kết nối",
                      systemImage: activePhone.ready == false ? "exclamationmark.circle" : "checkmark.circle.fill")
                    .font(.caption).foregroundStyle(activePhone.ready == false ? Color.orange : Color.green)
            } else if model.library?.devices.isEmpty != false {
                Text("Bật Wi-Fi trên iPhone hoặc kết nối cáp USB.").font(.caption).foregroundStyle(.secondary)
            }
        }.padding(16).background(panel, in: RoundedRectangle(cornerRadius: 14))
    }

    private var ipaCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("Cài đặt IPA", systemImage: "shippingbox").font(.headline)
                Spacer()
                if model.ipaPreview != nil {
                    Button("Đổi IPA…", action: model.addIPA).disabled(model.busy)
                }
            }
            if let preview = model.ipaPreview, let url = model.selectedIPA {
                HStack(spacing: 14) {
                    if let image = preview.image {
                        Image(nsImage: image).resizable().scaledToFit()
                            .frame(width: 56, height: 56).clipShape(RoundedRectangle(cornerRadius: 12))
                    } else {
                        Image(systemName: "app.dashed").font(.system(size: 32))
                            .frame(width: 56, height: 56).foregroundStyle(.secondary)
                    }
                    VStack(alignment: .leading, spacing: 5) {
                        Text(preview.display_name ?? url.deletingPathExtension().lastPathComponent).font(.title3.bold())
                        Text("\(url.lastPathComponent) · v\(preview.version ?? "?")").font(.subheadline).foregroundStyle(.secondary)
                        Text(preview.bundle_id ?? "Thiếu Bundle ID").font(.caption.monospaced()).foregroundStyle(.secondary)
                    }.textSelection(.enabled)
                    Spacer()
                }
                if !preview.canInstall {
                    Label(preview.encrypted == true ? "IPA bị mã hóa FairPlay." : "IPA thiếu Bundle ID hoặc không dành cho iOS.",
                          systemImage: "exclamationmark.triangle").font(.callout).foregroundStyle(.orange)
                }
                HStack(spacing: 10) {
                    Spacer()
                    if preview.has_embedded_provision == true {
                        Button("Theo dõi app đã cài", action: model.trackSelectedIPA)
                            .disabled(!installReady || !preview.canInstall)
                        Button("Cài bằng chữ ký có sẵn") { model.installSelectedIPA(useExistingSignature: true) }
                            .disabled(!installReady || !preview.canInstall)
                    }
                    if signedIn {
                        Button(model.library?.account.xcode_identity == true ? "Ký bằng Xcode và cài" : "Ký và cài", action: model.installSelectedIPA)
                            .buttonStyle(.borderedProminent).disabled(!installReady || !preview.canInstall)
                    } else {
                        Button("Đăng nhập để ký") { loginSheet = true }
                            .disabled(model.busy || !preview.canInstall)
                    }
                }
            } else {
                HStack {
                    Text("Chọn file IPA từ Mac để xem thông tin và cài lên iPhone.")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Chọn IPA…", action: model.addIPA)
                        .buttonStyle(.borderedProminent).disabled(model.busy)
                }.padding(.vertical, 8)
            }
        }.padding(16).background(panel, in: RoundedRectangle(cornerRadius: 14))
    }

    private var managedApps: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("App đã quản lý", systemImage: "square.stack").font(.headline)
                Spacer()
                Button("Gia hạn tất cả") { Task { await model.perform("refresh") } }
                    .disabled(model.busy || model.library?.apps.contains(where: { $0.signed_only != true }) != true)
            }
            if model.library?.apps.isEmpty != false {
                Text("App đã cài qua MacLoadly sẽ xuất hiện tại đây.")
                    .font(.subheadline).foregroundStyle(.secondary).padding(.vertical, 12)
            }
            ForEach(model.library?.apps ?? []) { app in
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text(app.name ?? app.bundle_id).font(.headline)
                        Spacer()
                        if app.signed_only == true {
                            Text("Chỉ theo dõi").font(.caption).foregroundStyle(.secondary)
                        } else {
                            Toggle("Tự gia hạn", isOn: Binding(get: { app.enabled }, set: { enabled in
                                Task { await model.perform("toggle", fields: ["id": app.id, "enabled": enabled]) }
                            })).toggleStyle(.checkbox)
                            Button("Gia hạn") { Task { await model.perform("refresh", fields: ["id": app.id]) } }
                        }
                        Button(role: .destructive) { removeTarget = app } label: { Image(systemName: "ellipsis.circle") }
                            .help("Ngừng quản lý app")
                            .accessibilityLabel("Ngừng quản lý app")
                    }
                    Text("\(app.bundle_id) · iPhone …\(app.udid.suffix(8))").font(.caption).foregroundStyle(.secondary)
                    if app.signed_only == true {
                        if let expiry = app.expires_at {
                            Text("Profile hết hạn \(readableDate(expiry))").font(.caption)
                        } else {
                            Text("Đã xác nhận app có trên iPhone").font(.caption).foregroundStyle(.secondary)
                        }
                    } else {
                        Text("Hết hạn \(readableDate(app.expires_at)) · Lần cuối \(readableDate(app.last_success))").font(.caption)
                    }
                    if let error = app.last_error, !error.isEmpty {
                        Text(error).font(.caption).foregroundStyle(.red).textSelection(.enabled)
                    }
                }.padding(14).background(panel, in: RoundedRectangle(cornerRadius: 12)).disabled(model.busy)
            }
        }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 7) {
            if let error = model.error {
                Label(error, systemImage: "exclamationmark.circle.fill")
                    .font(.callout).foregroundStyle(.red).textSelection(.enabled)
            }
            HStack(spacing: 8) {
                if model.busy { ProgressView().controlSize(.small) }
                Text(model.message).font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("Kiểm tra") { Task { await model.perform("status") } }.disabled(model.busy)
            }
        }.padding(.horizontal, 28).padding(.vertical, 12).background(.regularMaterial)
    }

    private var panel: Color { Color(nsColor: .controlBackgroundColor) }

    private func chooseIdentity() {
        let picker = NSOpenPanel()
        picker.allowedContentTypes = [UTType(filenameExtension: "p12") ?? .data]
        if picker.runModal() == .OK, let url = picker.url {
            identityURL = url
            identityPassword = ""
            identitySheet = true
        }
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

struct CertificateView: View {
    @EnvironmentObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var listing: CertificateList?
    @State private var selected: DevelopmentCertificate?
    @State private var confirming = false
    @State private var issue: String?
    @State private var result: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Chứng chỉ phát triển").font(.title2.bold())
            if let listing {
                Text("\(listing.email) · Team \(listing.team)").foregroundStyle(.secondary)
                if listing.certificates.isEmpty {
                    Text("Apple không trả về chứng chỉ có thể chọn.")
                }
                List(listing.certificates) { certificate in
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(certificate.name).font(.headline)
                            Text("Sê-ri \(certificate.serial)")
                            Text("Hết hạn \(readableDate(certificate.expires))")
                        }.textSelection(.enabled)
                        Spacer()
                        Button("Thu hồi…", role: .destructive) {
                            selected = certificate
                            confirming = true
                        }.disabled(model.busy)
                    }.padding(.vertical, 4)
                }
            }
            if let issue { Text(issue).foregroundStyle(.red).textSelection(.enabled) }
            if let result { Text(result).foregroundStyle(.secondary) }
            HStack {
                Button("Đóng") { dismiss() }.disabled(model.busy)
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                Button("Tải lại") { Task { await request() } }.disabled(model.busy)
            }
        }
        .padding(24).frame(width: 580, height: 400)
        .task { await request() }
        .interactiveDismissDisabled(model.busy)
        .alert("Thu hồi chứng chỉ này?", isPresented: $confirming, presenting: selected) { cert in
            Button("Hủy", role: .cancel) { selected = nil }
            Button("Thu hồi chứng chỉ", role: .destructive) {
                Task { await request(revoking: cert) }
            }
        } message: { cert in
            Text("\(cert.name) · Sê-ri \(cert.serial)\nCác app đã ký bằng chứng chỉ này có thể ngừng chạy. Apple không thể hoàn tác việc thu hồi.")
        }
    }

    @MainActor private func request(revoking certificate: DevelopmentCertificate? = nil) async {
        guard !model.busy else { return }
        model.busy = true
        defer { model.busy = false; selected = nil }
        issue = nil
        result = nil
        var fields: [String: Any] = ["action": "list_certificates"]
        if let certificate, let listing {
            fields = ["action": "revoke_certificate", "email": listing.email, "team": listing.team,
                      "serial": certificate.serial, "fingerprint": certificate.fingerprint]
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

struct LoginView: View {
    @EnvironmentObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var email = ""
    @State private var password = ""
    @State private var code = ""
    @State private var needsCode = false
    @State private var choosingPhone = false
    @State private var selectedPhoneID = -1
    @State private var acknowledged = false
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Đăng nhập Apple").font(.title2.bold())
            Text("Mật khẩu không được lưu. Phiên Apple, dữ liệu 2FA và khóa ký được lưu trong Keychain trên Mac.")
                .font(.callout).foregroundStyle(.secondary)
            Text("Xác thực cần Apple và mac-ani.jkcoxson.com để tạo dữ liệu anisette. Dịch vụ anisette nhận định danh máy và dữ liệu provisioning; không nhận email, mật khẩu hay token đăng nhập Apple trong luồng đã rà soát.")
                .font(.caption).foregroundStyle(.secondary)
            Toggle("Tôi đã đọc thông tin kết nối bên trên", isOn: $acknowledged)
            TextField("Email Apple", text: $email).disabled(model.busy || needsCode || choosingPhone)
            SecureField("Mật khẩu Apple", text: $password).disabled(model.busy || needsCode || choosingPhone)
            if choosingPhone {
                Text("Chọn số điện thoại tin cậy. Chưa yêu cầu gửi mã SMS.").font(.caption)
                Picker("Nhận SMS tại", selection: $selectedPhoneID) {
                    ForEach(model.trustedPhones) { phone in Text(phone.label).tag(phone.id) }
                }.disabled(model.busy)
            }
            if needsCode {
                if model.verificationMethod == "sms" {
                    Text("Apple đã chấp nhận yêu cầu SMS tới \(model.verificationDestination). Nhập mã trong tin nhắn; không dùng mã tạo thủ công cho nhánh SMS.").font(.caption)
                    Button("Gửi lại SMS (cách ít nhất 60 giây)") {
                        Task {
                            if await model.requestSMS(email: email, phoneID: selectedPhoneID) == "2fa_required" { code = "" }
                        }
                    }.disabled(model.busy)
                } else {
                    Text("Nhập mã từ thiết bị Apple tin cậy.").font(.caption)
                    Text("Nếu không có thông báo, trên Mac đã đăng nhập cùng Apple Account: System Settings → [tên bạn] → Sign-In & Security → Two-Factor Authentication → Get a Verification Code.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                TextField("Mã xác thực", text: $code)
            }
            if let error = model.error { Text(error).foregroundStyle(.red).textSelection(.enabled) }
            HStack {
                Button("Đóng") { password = ""; code = ""; dismiss() }.disabled(model.busy)
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                Button(needsCode ? "Xác nhận" : (choosingPhone ? "Gửi mã SMS" : "Đăng nhập")) {
                    Task {
                        let status = choosingPhone
                            ? await model.requestSMS(email: email, phoneID: selectedPhoneID)
                            : await model.login(email: email, password: password, code: code)
                        if status == "choose_sms" {
                            choosingPhone = true
                            selectedPhoneID = model.trustedPhones.first?.id ?? -1
                        }
                        if status == "2fa_required" { needsCode = true; choosingPhone = false }
                        if status == "authenticated" { password = ""; code = ""; dismiss() }
                    }
                }.keyboardShortcut(.defaultAction).disabled(!acknowledged || model.busy || email.isEmpty || password.isEmpty || (needsCode && code.isEmpty) || (choosingPhone && selectedPhoneID < 0))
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
