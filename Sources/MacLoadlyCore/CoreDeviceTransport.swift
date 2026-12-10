import Darwin
import Foundation

public struct CoreDevice: Codable, Sendable {
    public let identifier: String
    public let udid: String
    public let name: String
    public let connectionType: String
    public let paired: Bool
    public let deviceClass: String
    public let productType: String?
    public let osVersion: String?
}

public struct CoreDeviceTransport: Sendable {
    private static let connectFeature = "com.apple.coredevice.feature.connectdevice"
    private static let installFeature = "com.apple.coredevice.feature.installapp"

    private let command: @Sendable ([String], TimeInterval) throws -> Data

    public init() {
        command = { arguments, timeout in
            try Self.runDevicectl(arguments, timeout: timeout)
        }
    }

    init(command: @escaping @Sendable ([String], TimeInterval) throws -> Data) {
        self.command = command
    }

    public func scan() async -> [CoreDevice] {
        guard let listed: Devices = try? result(["list", "devices"], timeout: 5) else { return [] }
        var devices = listed.devices.compactMap(\.activeDevice)
        var known = Set(devices.map { RenewalPolicy.deviceKey($0.udid) })
        let candidates = listed.devices.filter { device in
            guard device.connection?.pairingState == "paired",
                  device.connection?.transport != nil,
                  device.supports(Self.connectFeature),
                  let udid = device.udid, device.identifier?.range(
                    of: #"^[0-9A-Fa-f-]{36}$"#, options: .regularExpression
                  ) != nil else { return false }
            return !known.contains(RenewalPolicy.deviceKey(udid))
        }.prefix(4)

        let probes = await withTaskGroup(of: (Int, CoreDevice?).self, returning: [(Int, CoreDevice?)].self) { group in
            for (index, candidate) in candidates.enumerated() {
                group.addTask {
                    guard let identifier = candidate.identifier, let udid = candidate.udid,
                          let details = try? self.details(identifier, timeout: 6),
                          let device = details.activeDevice, device.paired,
                          RenewalPolicy.deviceKey(udid) == RenewalPolicy.deviceKey(device.udid) else { return (index, nil) }
                    return (index, device)
                }
            }
            var completed: [(Int, CoreDevice?)] = []
            for await probe in group { completed.append(probe) }
            return completed.sorted { $0.0 < $1.0 }
        }
        for (_, device) in probes {
            if let device, known.insert(RenewalPolicy.deviceKey(device.udid)).inserted { devices.append(device) }
        }
        return devices
    }

    public func prepare(identifier: String, udid: String) throws -> CoreDevice {
        let report = try details(identifier, timeout: 20)
        guard let actual = report.udid, RenewalPolicy.deviceKey(actual) == RenewalPolicy.deviceKey(udid),
              report.connection?.pairingState == "paired" else { throw TransportError.identity }
        guard let device = report.activeDevice else { throw TransportError.offline }
        guard report.supports(Self.installFeature) else { throw TransportError.installUnavailable }
        return device
    }

    public func isInstalled(identifier: String, bundleID: String) throws -> Bool {
        let result: Apps = try result(
            ["device", "info", "apps", "--device", identifier, "--bundle-id", bundleID, "--include-all-apps"],
            timeout: 15
        )
        return result.apps.contains { $0.bundleIdentifier == bundleID }
    }

    public func install(ipa: URL, identifier: String, udid: String) throws {
        let device = try prepare(identifier: identifier, udid: udid)
        let folder = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: folder) }
        let app = try IPAInspection.extractApp(from: ipa, to: folder)
        let _: Report<EmptyResult> = try response(
            ["device", "install", "app", "--device", device.identifier, app.path], timeout: 180
        )
    }

    private func details(_ identifier: String, timeout: TimeInterval) throws -> DeviceReport {
        try result(["device", "info", "details", "--device", identifier], timeout: timeout)
    }

    private func result<T: Decodable>(_ arguments: [String], timeout: TimeInterval) throws -> T {
        let report: Report<T> = try response(arguments, timeout: timeout)
        guard let value = report.result else { throw TransportError.command }
        return value
    }

    private func response<T: Decodable>(_ arguments: [String], timeout: TimeInterval) throws -> Report<T> {
        let data = try command(arguments, timeout)
        guard let report = try? JSONDecoder().decode(Report<T>.self, from: data),
              report.info.outcome == "success" else {
            throw TransportError.command
        }
        return report
    }

    private static func runDevicectl(_ arguments: [String], timeout: TimeInterval) throws -> Data {
        let folder = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: folder) }
        let selection = folder.appendingPathComponent("xcode-select.txt")
        guard FileManager.default.createFile(atPath: selection.path, contents: nil),
              let selected = try? FileHandle(forWritingTo: selection) else { throw TransportError.command }
        defer { try? selected.close() }
        do {
            try run("/usr/bin/xcode-select", ["-p"], timeout: 3, output: selected)
            let path = try String(contentsOf: selection, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
            guard FileManager.default.isExecutableFile(atPath: path + "/usr/bin/devicectl") else {
                throw TransportError.xcodeUnavailable
            }
        } catch {
            throw TransportError.xcodeUnavailable
        }
        let output = folder.appendingPathComponent("result.json")
        do {
            try run(
                "/usr/bin/xcrun",
                ["devicectl"] + arguments + ["--timeout", String(Int(timeout)), "--json-output", output.path],
                timeout: timeout + 5
            )
            return try Data(contentsOf: output)
        } catch {
            throw TransportError.command
        }
    }

    private static func run(
        _ executable: String, _ arguments: [String], timeout: TimeInterval, output: FileHandle = .nullDevice
    ) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.environment = ["HOME": NSHomeDirectory(), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        try process.run()
        if exited.wait(timeout: .now() + timeout) == .timedOut {
            if process.isRunning { process.terminate() }
            if exited.wait(timeout: .now() + 2) == .timedOut, process.isRunning {
                kill(process.processIdentifier, SIGKILL)
            }
            throw TransportError.command
        }
        guard process.terminationStatus == 0 else { throw TransportError.command }
    }
}

private func temporaryDirectory() throws -> URL {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("MacLoadly-core-" + UUID().uuidString)
    try FileManager.default.createDirectory(
        at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]
    )
    return directory
}

private struct Report<T: Decodable>: Decodable {
    struct Info: Decodable { let outcome: String? }
    let info: Info
    let result: T?
}

private struct EmptyResult: Decodable {}
private struct Devices: Decodable { let devices: [DeviceReport] }
private struct Apps: Decodable {
    struct App: Decodable { let bundleIdentifier: String? }
    let apps: [App]
}

private struct DeviceReport: Decodable, Sendable {
    struct Hardware: Decodable, Sendable {
        let platform: String?
        let udid: String?
        let deviceType: String?
        let productType: String?
    }
    struct Connection: Decodable, Sendable {
        let tunnelState: String?
        let transportType: String?
        let pairingState: String?

        var transport: String? {
            switch transportType {
            case "localNetwork": return "Network"
            case "wired": return "USB"
            default: return nil
            }
        }
    }
    struct Properties: Decodable, Sendable { let name: String?; let osVersionNumber: String? }
    struct Capability: Decodable, Sendable { let featureIdentifier: String? }

    let identifier: String?
    let hardwareProperties: Hardware?
    let connectionProperties: Connection?
    let deviceProperties: Properties?
    let capabilities: [Capability]?

    var connection: Connection? { connectionProperties }

    var udid: String? {
        guard hardwareProperties?.platform == "iOS", let udid = hardwareProperties?.udid,
              udid.range(of: #"^[0-9A-Fa-f-]{16,40}$"#, options: .regularExpression) != nil else { return nil }
        return udid
    }

    var activeDevice: CoreDevice? {
        guard let identifier, !identifier.isEmpty, let udid, connection?.tunnelState == "connected",
              let transport = connection?.transport else { return nil }
        let name = deviceProperties?.name ?? ""
        return CoreDevice(
            identifier: identifier, udid: udid, name: name.isEmpty ? "iPhone / iPad" : name,
            connectionType: transport, paired: connection?.pairingState == "paired",
            deviceClass: hardwareProperties?.deviceType ?? "iPhone",
            productType: hardwareProperties?.productType, osVersion: deviceProperties?.osVersionNumber
        )
    }

    func supports(_ feature: String) -> Bool {
        capabilities?.contains { $0.featureIdentifier == feature } == true
    }
}

private enum TransportError: LocalizedError {
    case command, xcodeUnavailable, identity, offline, installUnavailable

    var errorDescription: String? {
        switch self {
        case .command:
            return "[E_COREDEVICE] CoreDevice chưa hoàn tất yêu cầu. Kiểm tra kết nối iPhone, Developer Mode và phiên bản iOS được Xcode hỗ trợ."
        case .xcodeUnavailable:
            return "Nguồn CoreDevice cần Xcode đã cài trên Mac."
        case .identity:
            return "CoreDevice không xác nhận đúng iPhone đã ghép đôi."
        case .offline:
            return "[E_DEVICE_OFFLINE] iPhone đã ngắt kết nối. Bật Wi-Fi hoặc cắm cáp rồi quét lại."
        case .installUnavailable:
            return "Dịch vụ cài app qua Xcode chưa sẵn sàng. Kiểm tra Developer Mode và hỗ trợ iOS/DDI trong Xcode."
        }
    }
}
