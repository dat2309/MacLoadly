import SwiftUI

struct MenuBarDashboard: View {
    static let symbolName = "iphone.and.arrow.forward"

    @ObservedObject var model: Model
    let openMainWindow: () -> Void
    let quit: () -> Void

    private let mint = MacLoadlyTheme.accent
    private let blue = Color(red: 0.64, green: 0.75, blue: 1)
    private let muted = Color(red: 0.70, green: 0.77, blue: 0.84)

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            // header
            HStack(spacing: 10) {
                metric(
                    "Thiết bị", icon: "iphone", tint: mint, value: deviceCount, detail: deviceDetail
                )
                metric(
                    "App theo dõi", icon: "square.stack", tint: blue, value: appCount,
                    detail: appDetail)
            }
            accountAndRenewal
            activity
            Button {
                Task { await model.perform("tick") }
            } label: {
                Label("Kiểm tra và gia hạn", systemImage: "arrow.clockwise")
                    .frame(maxWidth: .infinity)
            }
            .macLoadlyPrimaryButtonStyle()
            .controlSize(.large)
            .disabled(model.busy)
            footer
        }
        .buttonStyle(MacLoadlyButtonStyle(.automatic))
        .padding(18)
        .frame(width: 360)
        .foregroundStyle(.white)
        .background { MacLoadlyTheme.background }
        .environment(\.colorScheme, .dark)
    }

    // private var header: some View {
    //     HStack(spacing: 12) {
    //         Image(systemName: Self.symbolName)
    //             .font(.system(size: 21, weight: .medium))
    //             .foregroundStyle(mint)
    //             .frame(width: 42, height: 42)
    //             .background(mint.opacity(0.12), in: RoundedRectangle(cornerRadius: 12))
    //             .accessibilityHidden(true)
    //         Text("MacLoadly")
    //             .font(.title2.weight(.semibold))
    //             .accessibilityAddTraits(.isHeader)
    //     }
    // }

    private func metric(_ title: String, icon: String, tint: Color, value: String, detail: String)
        -> some View
    {
        VStack(alignment: .leading, spacing: 6) {
            Label(title, systemImage: icon)
                .font(.caption.weight(.semibold))
                .foregroundStyle(tint)
            Text(value)
                .font(.system(size: 28, weight: .semibold, design: .rounded).monospacedDigit())
            Text(detail)
                .font(.caption)
                .foregroundStyle(muted)
                .lineLimit(1)
                .help(detail)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 14))
        .accessibilityElement(children: .combine)
    }

    private var readyDevices: [Phone] {
        model.library?.devices.filter { $0.ready != false } ?? []
    }

    private var deviceCount: String {
        model.library == nil ? "—" : readyDevices.count.formatted()
    }

    private var deviceDetail: String {
        guard let library = model.library else { return "Đang tải" }
        if readyDevices.count == 1, let device = readyDevices.first { return device.name }
        if !readyDevices.isEmpty { return "Đã kết nối" }
        return library.devices.isEmpty ? "Chưa kết nối" : "Chưa sẵn sàng"
    }

    private var appCount: String {
        model.library?.apps.count.formatted() ?? "—"
    }

    private var appDetail: String {
        guard let library = model.library else { return "Đang tải" }
        guard !library.apps.isEmpty else { return "Chưa có app" }
        let renewals = library.apps.filter { $0.enabled && $0.signed_only != true }.count
        return "\(renewals.formatted()) bật gia hạn"
    }

    private var accountAndRenewal: some View {
        VStack(spacing: 9) {
            HStack {
                Label("Tài khoản Apple", systemImage: "person.crop.circle")
                    .layoutPriority(1)
                Spacer()
                if let account = model.library?.account, account.signed_in {
                    if model.isRefreshingAccount(account.email) {
                        AppleAccountLoadingIndicator(showsLabel: false)
                    }
                    Text(verbatim: account.email)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .foregroundStyle(MacLoadlyTheme.success)
                        .help(account.email)
                } else if model.library != nil {
                    Text("Chưa đăng nhập").foregroundStyle(MacLoadlyTheme.warning)
                } else if model.isLoadingInitialAccount {
                    AppleAccountLoadingIndicator()
                } else {
                    Text("Chưa tải được tài khoản").foregroundStyle(MacLoadlyTheme.warning)
                }
            }
            Divider().overlay(.white.opacity(0.06))
            HStack {
                Label("Tự gia hạn", systemImage: "arrow.triangle.2.circlepath")
                Spacer()
                if model.library != nil {
                    Toggle(
                        "Tự gia hạn",
                        isOn: Binding(
                            get: { model.library?.automatic ?? false },
                            set: { enabled in
                                Task { await model.changeLibrary(.setAutomatic(enabled)) }
                            }
                        )
                    )
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(MacLoadlyTheme.switchSize)
                    .tint(MacLoadlyTheme.primary)
                    .disabled(model.busy)
                } else {
                    Text("—").foregroundStyle(muted)
                }
            }
            .frame(minHeight: 22)
        }
        .font(.subheadline)
        .padding(12)
        .background(MacLoadlyTheme.panel, in: RoundedRectangle(cornerRadius: 14))
    }

    private var activity: some View {
        let progress = model.renewalProgress.map { "\($0.stage.label) · \($0.percent)%" }
        let status = model.busy ? (progress ?? "Đang xử lý…") : (model.error ?? model.message)
        return HStack(alignment: .top, spacing: 8) {
            if model.busy {
                ProgressView().controlSize(.mini)
            } else {
                Image(systemName: model.error == nil ? "clock" : "exclamationmark.circle")
                    .accessibilityHidden(true)
            }
            Text(status)
                .lineLimit(3, reservesSpace: true)
                .help(status)
        }
        .font(.caption)
        .foregroundStyle(model.error != nil && !model.busy ? MacLoadlyTheme.danger : muted)
    }

    private var footer: some View {
        HStack {
            Button(action: openMainWindow) {
                Label("Mở bảng điều khiển", systemImage: "macwindow")
            }
            Spacer()
            Button(action: quit) {
                Label("Thoát", systemImage: "power")
            }
            .keyboardShortcut("q")
        }
        .fontWeight(.medium)
        .buttonStyle(MacLoadlyButtonStyle(.borderless))
        .foregroundStyle(muted)
    }
}
