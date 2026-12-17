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
    public enum InstallStep: Equatable, Sendable {
        case preparingDevice
        case extractingApp(IPAInspection.ExtractionStep)
        case installingApp
        case connectedToDevice
        case enablingDeveloperServices
        case waitingForDevice
        case checkingResult
        case cleaningUp

        init?(outputLine: String) {
            let line = outputLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.hasSuffix("Acquired tunnel connection to device.") {
                self = .connectedToDevice
            } else if line.hasSuffix("Enabling developer disk image services.") {
                self = .enablingDeveloperServices
            } else if line.hasSuffix("Acquired usage assertion.") {
                self = .waitingForDevice
            } else {
                return nil
            }
        }
    }

    private static let connectFeature = "com.apple.coredevice.feature.connectdevice"
    private static let installFeature = "com.apple.coredevice.feature.installapp"

    private let command: @Sendable ([String], TimeInterval, ((InstallStep) -> Void)?) throws -> Data

    public init() {
        command = { arguments, timeout, progress in
            try Self.runDevicectl(arguments, timeout: timeout, progress: progress)
        }
    }

    init(command: @escaping @Sendable ([String], TimeInterval) throws -> Data) {
        self.command = { arguments, timeout, _ in try command(arguments, timeout) }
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

    func prepareForRenewal(identifier: String, udid: String) throws -> Bool {
        // A listed tunnel can outlive the phone's connection. Only treat a failed
        // details request as a missed probe, never a failed install command.
        do {
            _ = try prepare(identifier: identifier, udid: udid)
            return true
        } catch TransportError.offline, TransportError.requestFailed {
            return false
        }
    }

    public func isInstalled(identifier: String, bundleID: String) throws -> Bool {
        let result: Apps = try result(
            ["device", "info", "apps", "--device", identifier, "--bundle-id", bundleID, "--include-all-apps"],
            timeout: 15
        )
        return result.apps.contains { $0.bundleIdentifier == bundleID }
    }

    public func install(ipa: URL, identifier: String, udid: String,
                        progress: ((InstallStep) -> Void)? = nil) throws {
        progress?(.preparingDevice)
        let device = try prepare(identifier: identifier, udid: udid)
        let folder = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: folder) }
        let app = try IPAInspection.extractApp(from: ipa, to: folder) { progress?(.extractingApp($0)) }
        progress?(.installingApp)
        let _: Report<EmptyResult> = try response(
            ["device", "install", "app", "--device", device.identifier, app.path], timeout: 180, progress: progress
        )
        progress?(.cleaningUp)
    }

    private func details(_ identifier: String, timeout: TimeInterval) throws -> DeviceReport {
        try result(["device", "info", "details", "--device", identifier], timeout: timeout)
    }

    private func result<T: Decodable>(_ arguments: [String], timeout: TimeInterval) throws -> T {
        let report: Report<T> = try response(arguments, timeout: timeout)
        guard let value = report.result else { throw TransportError.command }
        return value
    }

    private func response<T: Decodable>(_ arguments: [String], timeout: TimeInterval,
                                        progress: ((InstallStep) -> Void)? = nil) throws -> Report<T> {
        let data = try command(arguments, timeout, progress)
        progress?(.checkingResult)
        guard let report = try? JSONDecoder().decode(Report<T>.self, from: data) else {
            throw TransportError.command
        }
        guard report.info.outcome == "success" else { throw TransportError.requestFailed }
        return report
    }

    private struct InstallOutput {
        let reader: FileHandle
        let writer: FileHandle
        let progress: (InstallStep) -> Void
        private var lines = CommandOutputLines()

        init?(folder: URL, progress: ((InstallStep) -> Void)?) {
            guard let progress else { return nil }
            let file = folder.appendingPathComponent("install-output.log")
            guard FileManager.default.createFile(atPath: file.path, contents: nil, attributes: [.posixPermissions: 0o600]),
                  let reader = try? FileHandle(forReadingFrom: file),
                  let writer = try? FileHandle(forWritingTo: file) else { return nil }
            self.reader = reader
            self.writer = writer
            self.progress = progress
        }

        mutating func reportAvailable() {
            guard let bytes = try? reader.read(upToCount: 16 * 1024), !bytes.isEmpty else { return }
            let report = progress
            lines.consume(bytes) { line in
                if let step = InstallStep(outputLine: line) {
                    report(step)
                }
            }
        }
    }

    private static func runDevicectl(_ arguments: [String], timeout: TimeInterval,
                                     progress: ((InstallStep) -> Void)?) throws -> Data {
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
        let installOutput = InstallOutput(folder: folder, progress: progress)
        do {
            try run(
                "/usr/bin/xcrun",
                ["devicectl"] + arguments + ["--timeout", String(Int(timeout)), "--json-output", output.path],
                timeout: timeout + 5, output: installOutput?.writer ?? .nullDevice, installOutput: installOutput
            )
            return try Data(contentsOf: output)
        } catch let error as TransportError {
            throw error
        } catch {
            throw TransportError.command
        }
    }

    private static func run(
        _ executable: String, _ arguments: [String], timeout: TimeInterval, output: FileHandle = .nullDevice,
        installOutput: InstallOutput? = nil
    ) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.environment = ["HOME": NSHomeDirectory(), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = installOutput?.writer ?? .nullDevice
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        try process.run()
        let deadline = DispatchTime.now() + timeout
        let result: DispatchTimeoutResult
        if var installOutput {
            var wait: DispatchTimeoutResult
            repeat {
                wait = exited.wait(timeout: min(deadline, .now() + .milliseconds(150)))
                installOutput.reportAvailable()
            } while wait == .timedOut && DispatchTime.now() < deadline
            result = wait
        } else {
            result = exited.wait(timeout: deadline)
        }
        if result == .timedOut {
            if process.isRunning { process.terminate() }
            if exited.wait(timeout: .now() + 2) == .timedOut, process.isRunning {
                kill(process.processIdentifier, SIGKILL)
            }
            throw TransportError.requestFailed
        }
        guard process.terminationStatus == 0 else { throw TransportError.requestFailed }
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
    case command, requestFailed, xcodeUnavailable, identity, offline, installUnavailable

    var errorDescription: String? {
        switch self {
        case .command, .requestFailed:
            return "CoreDevice chưa hoàn tất yêu cầu. Kiểm tra kết nối iPhone, Developer Mode và phiên bản iOS được Xcode hỗ trợ."
        case .xcodeUnavailable:
            return "Nguồn CoreDevice cần Xcode đã cài trên Mac."
        case .identity:
            return "CoreDevice không xác nhận đúng iPhone đã ghép đôi."
        case .offline:
            return "iPhone đã ngắt kết nối. Bật Wi-Fi hoặc cắm cáp rồi quét lại."
        case .installUnavailable:
            return "Dịch vụ cài app qua Xcode chưa sẵn sàng. Kiểm tra Developer Mode và hỗ trợ iOS/DDI trong Xcode."
        }
    }
}
