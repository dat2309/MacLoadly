import Darwin
import Foundation

public struct DeviceInstallFailure: LocalizedError {
    public let isVerificationFailure: Bool
    public let errorDescription: String?

    init(response: [String: Any]) {
        let code = response["Error"] as? String ?? ""
        let detail = (response["ErrorDescription"] as? String ?? "").lowercased()
        let markers = ["could not be verified", "couldn't be verified", "failed to verify", "verification failed", "does not verify", "integrity"]
        isVerificationFailure = code == "ApplicationVerificationFailed" || markers.contains { detail.contains($0) }
        if detail.contains("maximum number of installed apps using a free developer profile") {
            errorDescription = "[E_INSTALL_LIMIT] iPhone đã đạt giới hạn app cài bằng tài khoản Apple miễn phí."
        } else if isVerificationFailure {
            errorDescription = "[E_INSTALL_VERIFY] iPhone từ chối xác minh chữ ký hoặc provisioning profile của IPA."
        } else if detail.contains("unarchive journal entry data") {
            errorDescription = "[E_INSTALL_JOURNAL] iPhone chưa đọc được bản ghi của app hiện có. Dữ liệu app được giữ lại."
        } else {
            let reportedCode = code.range(of: #"^[a-zA-Z0-9]{1,80}$"#, options: .regularExpression) == nil ? "" : " (\(code))"
            errorDescription = "[E_DEVICE_INSTALL] iPhone từ chối cài IPA\(reportedCode)."
        }
    }
}

public enum DeviceInstallationStep: Equatable, Sendable {
    case starting
    case preparingStagingDirectory
    case extractingPackage
    case inspectingPackage
    case waitingForInstallLock
    case checkingRequirements
    case verifyingApp
    case creatingContainer
    case installingApp
    case registeringApp
    case checkingInstalledApp
    case applyingSandbox
    case finishing

    fileprivate init?(status: String?) {
        switch status {
        case "CreatingStagingDirectory": self = .preparingStagingDirectory
        case "ExtractingPackage": self = .extractingPackage
        case "InspectingPackage": self = .inspectingPackage
        case "TakingInstallLock": self = .waitingForInstallLock
        case "PreflightingApplication": self = .checkingRequirements
        case "VerifyingApplication": self = .verifyingApp
        case "CreatingContainer": self = .creatingContainer
        case "InstallingApplication": self = .installingApp
        case "RegisteringApplication": self = .registeringApp
        case "PostflightingApplication": self = .checkingInstalledApp
        case "SandboxingApplication": self = .applyingSandbox
        case "GeneratingApplicationMap": self = .finishing
        default: return nil
        }
    }
}

enum InstallationProxy {
    static func contains(_ bundleID: String, on socket: DeviceSocket) throws -> Bool {
        try socket.sendPlist(["Command": "Lookup", "ClientOptions": ["BundleIDs": [bundleID]]])
        var exists = false
        for _ in 0..<1024 {
            let response = try socket.receivePlist()
            if response["Error"] != nil { throw DeviceInstallFailure(response: response) }
            if (response["LookupResult"] as? [String: Any])?[bundleID] != nil { exists = true }
            if response["Status"] as? String == "Complete" { return exists }
        }
        throw DeviceConnectionError.protocolError
    }

    static func install(_ remotePath: String, on socket: DeviceSocket,
                        progress: ((DeviceInstallationStep, Int?) -> Void)? = nil) throws {
        try socket.setTimeout(180)
        try socket.sendPlist(["Command": "Install", "ClientOptions": [String: Any](), "PackagePath": remotePath])
        var step = DeviceInstallationStep.starting
        for _ in 0..<4096 {
            let response = try socket.receivePlist()
            if response["Error"] != nil { throw DeviceInstallFailure(response: response) }
            let status = response["Status"] as? String
            if status == "Complete" { return }
            if let progress {
                let next = DeviceInstallationStep(status: status)
                let percent = (response["PercentComplete"] as? Int).flatMap { (0...100).contains($0) ? $0 : nil }
                if let next { step = next }
                if next != nil || percent != nil { progress(step, percent) }
            }
        }
        throw DeviceConnectionError.protocolError
    }
}

final class AFC {
    private let socket: DeviceSocket
    private var packetNumber: UInt64 = 0
    private static let magic = Data("CFA6LPAA".utf8)
    static let staging = "/PublicStaging/MacLoadly"

    init(_ socket: DeviceSocket) { self.socket = socket }

    func stage(_ source: URL, at remote: String, progress: ((Int64, Int64) -> Void)? = nil) throws {
        try socket.setTimeout(45)
        do { _ = try packet(.mkdir, path(Self.staging)) }
        catch let error as Failure where error.code == 16 {}
        let opened = try packet(.open, Data(integer: UInt64(3).littleEndian) + path(remote))
        guard opened.count == 8 else { throw DeviceConnectionError.protocolError }
        let input = try FileHandle(forReadingFrom: source)
        defer { try? input.close() }
        var completed = false
        defer { if !completed { _ = try? packet(.close, opened) } }
        var fileInfo = stat()
        let totalBytes = progress != nil && fstat(input.fileDescriptor, &fileInfo) == 0 ? fileInfo.st_size : 0
        var sentBytes: Int64 = 0
        if totalBytes > 0 { progress?(sentBytes, totalBytes) }
        while let bytes = try input.read(upToCount: 1024 * 1024), !bytes.isEmpty {
            _ = try packet(.write, opened, following: bytes)
            if totalBytes > 0 {
                sentBytes += Int64(bytes.count)
                progress?(sentBytes, totalBytes)
            }
        }
        _ = try packet(.close, opened)
        completed = true
    }

    func cleanup(_ remote: String) { _ = try? packet(.remove, path(remote)) }

    private enum Operation: UInt64 {
        case remove = 0x08, mkdir = 0x09, open = 0x0d, write = 0x10, close = 0x14
    }

    private struct Failure: LocalizedError {
        let code: UInt64
        var errorDescription: String? { DeviceConnectionError.upload.errorDescription }
    }

    private func packet(_ operation: Operation, _ arguments: Data, following: Data = Data()) throws -> Data {
        packetNumber += 1
        let messageLength = UInt64(40 + arguments.count)
        let header = [messageLength + UInt64(following.count), messageLength, packetNumber, operation.rawValue]
            .reduce(into: Self.magic) { $0.append(Data(integer: $1.littleEndian)) }
        try socket.write(header + arguments)
        if !following.isEmpty { try socket.write(following) }
        let reply = try socket.read(40)
        let length = reply.littleEndian(UInt64.self, at: 8)
        let number = reply.littleEndian(UInt64.self, at: 24)
        let operationCode = reply.littleEndian(UInt64.self, at: 32)
        guard reply.starts(with: Self.magic), (40...(8 * 1024 * 1024)).contains(length),
              number == packetNumber else { throw DeviceConnectionError.protocolError }
        let payload = try socket.read(Int(length) - 40)
        if operationCode == 1, payload.count == 8 {
            let code = payload.littleEndian(UInt64.self)
            if code != 0 { throw Failure(code: code) }
            return Data()
        }
        if operation == .open, operationCode == 0x0e { return payload }
        throw DeviceConnectionError.protocolError
    }

    private func path(_ value: String) -> Data { Data(value.utf8) + Data([0]) }
}
