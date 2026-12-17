import MacLoadlyCore
import SwiftUI

struct MenuBarDashboard: View {
    static let symbolName = "iphone.and.arrow.forward"

    @ObservedObject var model: Model
    let openMainWindow: () -> Void
    let quit: () -> Void

    private let mint = MacLoadlyTheme.accent
    private let muted = Color(red: 0.70, green: 0.77, blue: 0.84)

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let account = model.library?.account, account.signed_in {
                metric("Thiết bị đang kết nối - \(connectedDevices.count.formatted())", icon: "iphone") {
                    Divider().overlay(.white.opacity(0.06))
                    deviceDetails
                }
                accountMetric(account)
                appMetric
                VStack(alignment: .leading, spacing: 12) {
                    activity
                    Button {
                        Task { await model.perform("tick") }
                    } label: {
                        Label("Kiểm tra", systemImage: "arrow.clockwise")
                            .frame(maxWidth: .infinity)
                    }
                    .macLoadlyPrimaryButtonStyle()
                    .controlSize(.large)
                    .disabled(model.busy)
                }
            } else if model.isLoadingInitialAccount {
                AppleAccountLoadingIndicator()
            } else if model.library == nil {
                activity
            }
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

    private func metric<Detail: View>(
        _ title: String, icon: String, @ViewBuilder detail: () -> Detail
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(title, systemImage: icon)
                .font(.caption.weight(.semibold))
                .foregroundStyle(mint)
            detail()
                .font(.caption)
                .foregroundStyle(muted)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 14))
    }

    private var connectedDevices: [Phone] {
        model.library?.devices ?? []
    }

    @ViewBuilder private var deviceDetails: some View {
        let devices = connectedDevices
        if devices.isEmpty {
            Text("Chưa kết nối")
        } else {
            metricRows(devices, id: \.id) { device in
                HStack(spacing: 0) {
                    Text(verbatim: device.name).lineLimit(1)
                    Text(verbatim: " - \(device.udid)")
                        .monospaced()
                        .fixedSize(horizontal: true, vertical: false)
                }
                .foregroundStyle(device.ready == false ? MacLoadlyTheme.warning : muted)
                .help("\(device.name) - \(device.udid)")
            }
        }
    }

    private func accountMetric(_ activeAccount: Account) -> some View {
        let savedEmails = model.library?.accounts?.map(\.email) ?? []
        let emails = savedEmails.isEmpty ? [activeAccount.email] : savedEmails

        return metric("Tài khoản Apple - \(emails.count.formatted())", icon: "person.crop.circle") {
            Divider().overlay(.white.opacity(0.06))
            metricRows(emails, id: \.self) { email in
                HStack(spacing: 8) {
                    Text(verbatim: email)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(email)
                    if model.isRefreshingAccount(email) {
                        AppleAccountLoadingIndicator(showsLabel: false)
                    }
                    Spacer(minLength: 0)
                    if email.caseInsensitiveCompare(activeAccount.email) == .orderedSame {
                        Text("Đang dùng")
                            .foregroundStyle(MacLoadlyTheme.success)
                            .fixedSize()
                    }
                }
            }
        }
    }

    private func metricRows<Item, ID: Hashable, Row: View>(
        _ items: [Item], id: KeyPath<Item, ID>, rowHeight: CGFloat = 20,
        @ViewBuilder row: @escaping (Item) -> Row
    ) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                ForEach(items, id: id) { item in
                    row(item)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .frame(height: rowHeight)
                        .accessibilityElement(children: .combine)
                }
            }
        }
        .frame(height: CGFloat(min(items.count, 4)) * rowHeight)
    }

    private var appMetric: some View {
        let apps = model.library?.apps ?? []
        return metric("App theo dõi - \(apps.count.formatted())", icon: "square.stack") {
            Divider().overlay(.white.opacity(0.06))
            if apps.isEmpty {
                Text("Chưa có app")
            } else {
                TimelineView(.periodic(from: .now, by: 60)) { context in
                    metricRows(apps, id: \.id, rowHeight: 24) { app in
                        appRow(app, now: context.date)
                    }
                }
            }
        }
    }

    private func appRow(_ app: ManagedApp, now: Date) -> some View {
        let deviceName = app.installationDevice(in: connectedDevices).name
        let expiry = (try? RenewalPolicy.date(app.expires_at)).map { ManagedAppExpiry($0, now: now) }
        let remaining = expiry?.remainingLabel ?? "Chưa rõ hạn"
        let appName = app.name ?? app.bundle_id

        return HStack(spacing: 6) {
            IPAIcon(source: .managed(app.icon), size: 16, cornerRadius: 4, placeholderSize: 13)
                .equatable()
            Text(verbatim: "- \(deviceName)")
                .lineLimit(1)
            Spacer(minLength: 2)
            if let expiry {
                ManagedAppExpiryBadge(expiry: expiry)
            } else {
                Text(remaining).fixedSize()
            }
        }
        .help("\(appName) - \(deviceName)")
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(appName), \(deviceName), \(remaining)")
    }

    private var activity: some View {
        let active = model.renewalProgress.values.filter {
            $0.stage != .queued && $0.stage != .completed && $0.stage != .failed && $0.stage != .skippedOffline
        }
        let progress = active.count > 1
            ? "Đang gia hạn \(active.count) app…"
            : active.first.map { "\($0.stage.label) · \($0.percent)%" }
        let status = model.busy ? (progress ?? "Đang xử lý…") : (model.error ?? model.message)
        return HStack(alignment: .top, spacing: 8) {
            if model.busy {
                ProgressView().controlSize(.mini)
            } else {
                Image(systemName: model.error == nil ? "clock" : "exclamationmark.circle")
                    .accessibilityHidden(true)
            }
            Text(status)
                .lineLimit(3)
                .help(status)
            if !model.busy, model.error == nil, model.library?.account.signed_in == true,
               let nextCheck = model.nextCheckDate {
                Spacer(minLength: 0)
                Text("Lần kiểm tra tiếp theo \(nextCheck.formatted(date: .omitted, time: .shortened))")
                    .monospacedDigit()
                    .fixedSize()
                    .help("Lần kiểm tra định kỳ tiếp theo \(nextCheck.formatted(date: .abbreviated, time: .shortened))")
            }
        }
        .font(.caption)
        .foregroundStyle(model.error != nil && !model.busy ? MacLoadlyTheme.danger : muted)
    }

    private var footer: some View {
        HStack {
            Button(action: openMainWindow) {
                if model.requiresSignIn {
                    Label("Đăng nhập Apple", systemImage: "person.crop.circle")
                } else {
                    Label("Mở bảng điều khiển", systemImage: "macwindow")
                }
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
