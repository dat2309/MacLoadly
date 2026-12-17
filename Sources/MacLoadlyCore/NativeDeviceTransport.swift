import Foundation

public final class NativeDeviceTransport {
    public enum InstallProgress {
        case openingInstallServices
        case transferring(sentBytes: Int64, totalBytes: Int64)
        case deviceInstall(DeviceInstallationStep, percent: Int?)
        case cleaningStagedIPA
        case coreDevice(CoreDeviceTransport.InstallStep)
    }

    public struct Device: Sendable {
        public let udid: String
        public let name: String
        public let connection: String
        public let ready: Bool
        public let deviceClass: String?
        public var usesCoreDevice: Bool { core != nil }
        let usb: Bool
        let endpoint: Endpoint?
        let core: CoreDevice?
    }

    struct Endpoint: Sendable {
        let mux: USBMux
        let device: USBMux.Device?
        let host: String?

        func connect(port: UInt16, timeout: Int = 5) throws -> DeviceSocket {
            if let device { return try mux.connect(to: device, port: port, timeout: timeout) }
            guard let host else { throw DeviceConnectionError.offline }
            return try DeviceSocket.lan(host, port: port, timeout: timeout)
        }
    }

    public struct Scan {
        public private(set) var devices: [Device]
        public let warning: String

        public mutating func removeDisconnectedDevice(udid: String) {
            let key = RenewalPolicy.deviceKey(udid)
            devices.removeAll { RenewalPolicy.deviceKey($0.udid) == key }
        }
    }

    private let mux: USBMux
    private let core: CoreDeviceTransport
    private let vault: EngineVault

    public convenience init(vault: EngineVault) {
        self.init(vault: vault, mux: USBMux(), core: CoreDeviceTransport())
    }

    init(vault: EngineVault, mux: USBMux, core: CoreDeviceTransport) {
        self.vault = vault
        self.mux = mux
        self.core = core
    }

    public func scan(bonjour: [[String: Any]]) async -> Scan {
        async let xcode = core.scan()
        let mux = self.mux
        let muxDevices = try? mux.devices()
        var endpoints = (muxDevices ?? []).map { Endpoint(mux: mux, device: $0, host: nil) }
        let hints = bonjour.filter { $0["port"] as? Int == 62078 }.flatMap { $0["addresses"] as? [String] ?? [] }
        var distinct = Set<String>()
        endpoints += hints.filter { DeviceSocket.isLocal($0) && distinct.insert($0).inserted }.prefix(12)
            .map { Endpoint(mux: mux, device: nil, host: $0) }

        // Probe endpoints concurrently. Access and persist the vault serially
        // between the read-only identity probes and the paired handshake.
        let identities = await withTaskGroup(of: Probe?.self, returning: [Probe].self) { group in
            for (index, endpoint) in endpoints.enumerated() {
                group.addTask { Self.probe(endpoint, index: index) }
            }
            var values: [Probe] = []
            for await result in group {
                if let result { values.append(result) }
            }
            return values.sorted { $0.index < $1.index }
        }
        let pairs = Dictionary(identities.map { ($0.udid, try? pairing(for: $0.udid)) }, uniquingKeysWith: { first, _ in first })
        let native = await withTaskGroup(of: (Int, Device).self, returning: [Device].self) { group in
            for probe in identities {
                let pair = pairs[probe.udid] ?? nil
                group.addTask {
                    let session = try? LockdownSession(endpoint: probe.endpoint, udid: probe.udid, pair: pair)
                    let values = session.flatMap { try? $0.values() } ?? [:]
                    let usb = probe.endpoint.device?.usb == true
                    return (probe.index, Device(udid: probe.udid, name: values["DeviceName"] as? String ?? probe.name,
                                                connection: usb ? "USB" : "Wi-Fi", ready: session != nil,
                                                deviceClass: values["DeviceClass"] as? String ?? probe.deviceClass,
                                                usb: usb, endpoint: probe.endpoint, core: nil))
                }
            }
            var values: [(Int, Device)] = []
            for await value in group { values.append(value) }
            return values.sorted { $0.0 < $1.0 }.map(\.1)
        }
        let coreDevices = await xcode.map {
            Device(udid: $0.udid, name: $0.name,
                   connection: ($0.connectionType == "Network" ? "Wi-Fi" : $0.connectionType) + " · Xcode/CoreDevice",
                   ready: $0.paired, deviceClass: $0.deviceClass, usb: $0.connectionType == "USB", endpoint: nil, core: $0)
        }
        var devices: [Device] = []
        for candidate in native + coreDevices {
            let key = RenewalPolicy.deviceKey(candidate.udid)
            if let index = devices.firstIndex(where: { RenewalPolicy.deviceKey($0.udid) == key }) {
                let existing = devices[index]
                if (candidate.ready && !existing.ready) || (candidate.usb && !existing.usb && candidate.ready == existing.ready) {
                    devices[index] = candidate
                }
            } else {
                devices.append(candidate)
            }
        }
        let warning = devices.isEmpty && muxDevices == nil
            ? "Dịch vụ USB chưa phản hồi. Kiểm tra quyền Local Network và mở khóa iPhone để dùng Wi-Fi." : ""
        return Scan(devices: devices, warning: warning)
    }

    public func prepare(_ device: Device) throws {
        try installation(for: device).prepare()
    }

    public func isInstalled(_ bundleID: String, on device: Device) throws -> Bool {
        if let selected = device.core {
            _ = try core.prepare(identifier: selected.identifier, udid: device.udid)
            return try core.isInstalled(identifier: selected.identifier, bundleID: bundleID)
        }
        let lockdown = try session(device)
        defer { withExtendedLifetime(lockdown) {} }
        return try InstallationProxy.contains(bundleID, on: lockdown.service("com.apple.mobile.installation_proxy"))
    }

    public func install(_ ipa: URL, on device: Device, progress: ((InstallProgress) -> Void)? = nil) throws {
        try installation(for: device).install(ipa, progress: progress)
    }

    public func retireProfile(_ profileID: String, on device: Device) {
        (try? installation(for: device))?.retireProfile(profileID)
    }

    // Resolve pairing on the backend before handing the installation to a worker.
    public func installation(for device: Device) throws -> Installation {
        let pair = device.endpoint != nil ? try pairing(for: device.udid) : nil
        return Installation(device: device, core: core, pair: pair)
    }

    public struct Installation: Sendable {
        fileprivate let device: Device
        fileprivate let core: CoreDeviceTransport
        fileprivate let pair: DevicePairing?

        public func prepare() throws {
            if let selected = device.core {
                _ = try core.prepare(identifier: selected.identifier, udid: device.udid)
            } else {
                _ = try session()
            }
        }

        public func prepareForRenewal() throws -> Bool {
            guard device.ready else { return false }
            if let selected = device.core {
                return try core.prepareForRenewal(identifier: selected.identifier, udid: device.udid)
            }
            do {
                _ = try session()
                return true
            } catch DeviceConnectionError.offline, DeviceConnectionError.timeout {
                return false
            }
        }

        public func install(_ ipa: URL, progress: ((InstallProgress) -> Void)? = nil) throws {
            if let selected = device.core {
                let coreProgress: ((CoreDeviceTransport.InstallStep) -> Void)? = progress.map { report in
                    { step in report(.coreDevice(step)) }
                }
                try core.install(ipa: ipa, identifier: selected.identifier, udid: device.udid, progress: coreProgress)
                return
            }
            let session = try session()
            defer { withExtendedLifetime(session) {} }
            progress?(.openingInstallServices)
            let proxy = try session.service("com.apple.mobile.installation_proxy")
            let afc = try AFC(session.service("com.apple.afc"))
            let remote = AFC.staging + "/" + UUID().uuidString.lowercased() + ".ipa"
            defer { afc.cleanup(remote) }
            let transferProgress: ((Int64, Int64) -> Void)? = progress.map { report in
                { sent, total in report(.transferring(sentBytes: sent, totalBytes: total)) }
            }
            try afc.stage(ipa, at: remote, progress: transferProgress)
            progress?(.deviceInstall(.starting, percent: nil))
            let deviceProgress: ((DeviceInstallationStep, Int?) -> Void)? = progress.map { report in
                { step, percent in report(.deviceInstall(step, percent: percent)) }
            }
            try InstallationProxy.install(remote, on: proxy, progress: deviceProgress)
            progress?(.cleaningStagedIPA)
        }

        public func retireProfile(_ profileID: String) {
            guard UUID(uuidString: profileID) != nil,
                  let lockdown = try? session(),
                  let service = try? lockdown.service("com.apple.misagent") else { return }
            defer { withExtendedLifetime(lockdown) {} }
            _ = try? service.exchange(["MessageType": "Remove", "ProfileID": profileID, "ProfileType": "Provisioning"])
        }

        private func session() throws -> LockdownSession {
            guard let endpoint = device.endpoint else { throw DeviceConnectionError.offline }
            return try LockdownSession(endpoint: endpoint, udid: device.udid, pair: pair)
        }
    }

    private func session(_ device: Device) throws -> LockdownSession {
        guard let endpoint = device.endpoint else { throw DeviceConnectionError.offline }
        return try LockdownSession(endpoint: endpoint, udid: device.udid, pair: pairing(for: device.udid))
    }

    private func pairing(for udid: String) throws -> DevicePairing? {
        guard USBMux.validUDID(udid) else { throw DeviceConnectionError.identity }
        let path = "devices/\(RenewalPolicy.deviceKey(udid)).plist"
        // System pairing takes precedence after the user re-pairs in Finder.
        let system = URL(fileURLWithPath: "/var/db/lockdown", isDirectory: true).appendingPathComponent(udid + ".plist")
        let local = try? Data(contentsOf: system)
        let cached = try vault.read(path)
        let muxRecord = local == nil ? (try? mux.pairRecord(udid)) : nil
        for source in [local, muxRecord, cached] {
            guard let source, let record = DevicePairing(data: source) else { continue }
            if source != cached { vault.write(source, to: path) }
            return record
        }
        return nil
    }

    private struct Probe: Sendable {
        let index: Int
        let endpoint: Endpoint
        let udid: String
        let name: String
        let deviceClass: String?
    }

    private static func probe(_ endpoint: Endpoint, index: Int) -> Probe? {
        let values: [String: Any]
        if let socket = try? endpoint.connect(port: 62078, timeout: 3),
           let result = try? LockdownSession.query(socket, "GetValue"),
           let details = result["Value"] as? [String: Any] {
            values = details
        } else if endpoint.device?.usb == true {
            values = [:]
        } else {
            return nil
        }
        guard let udid = values["UniqueDeviceID"] as? String ?? endpoint.device?.udid, USBMux.validUDID(udid) else { return nil }
        if let expected = endpoint.device?.udid, RenewalPolicy.deviceKey(expected) != RenewalPolicy.deviceKey(udid) { return nil }
        return Probe(index: index, endpoint: endpoint, udid: udid, name: values["DeviceName"] as? String ?? "iPhone / iPad",
                     deviceClass: values["DeviceClass"] as? String)
    }
}

private final class LockdownSession {
    private let endpoint: NativeDeviceTransport.Endpoint
    private let channel: DeviceSocket
    private let pair: DevicePairing
    private var sessionID: String?

    init(endpoint: NativeDeviceTransport.Endpoint, udid: String, pair: DevicePairing?) throws {
        guard let pair else { throw DeviceConnectionError.pairing }
        self.endpoint = endpoint
        self.pair = pair
        channel = try endpoint.connect(port: 62078)
        let check = try Self.query(channel, "GetValue", fields: ["Key": "UniqueDeviceID"])
        guard let actual = check["Value"] as? String, RenewalPolicy.deviceKey(actual) == RenewalPolicy.deviceKey(udid) else {
            throw DeviceConnectionError.identity
        }
        let buid = pair.systemBUID ?? (try? endpoint.mux.systemBUID()) ?? ""
        let reply = try Self.query(channel, "StartSession", fields: ["HostID": pair.hostID, "SystemBUID": buid])
        guard let id = reply["SessionID"] as? String, !id.isEmpty else { throw DeviceConnectionError.pairing }
        if reply["EnableSessionSSL"] as? Bool == true {
            try channel.startTLS(pair)
        } else if endpoint.host != nil || endpoint.device?.usb == false {
            throw DeviceConnectionError.tls
        }
        sessionID = id
    }

    deinit {
        if let sessionID {
            try? channel.setTimeout(1)
            _ = try? Self.query(channel, "StopSession", fields: ["SessionID": sessionID])
        }
    }

    func values() throws -> [String: Any] {
        try Self.query(channel, "GetValue")["Value"] as? [String: Any] ?? [:]
    }

    func service(_ name: String) throws -> DeviceSocket {
        let reply = try Self.query(channel, "StartService", fields: ["Service": name])
        guard let port = reply["Port"] as? UInt16, port > 0 else { throw DeviceConnectionError.service }
        let socket = try endpoint.connect(port: port)
        if reply["EnableServiceSSL"] as? Bool == true { try socket.startTLS(pair) }
        return socket
    }

    static func query(_ channel: DeviceSocket, _ request: String, fields: [String: Any] = [:]) throws -> [String: Any] {
        let message = fields.merging(["Label": "MacLoadly", "Request": request]) { _, command in command }
        let reply = try channel.exchange(message)
        if reply["Error"] != nil {
            throw request == "StartSession" ? DeviceConnectionError.pairing : DeviceConnectionError.service
        }
        return reply
    }
}
