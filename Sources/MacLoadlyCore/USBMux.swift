import Foundation

struct USBMux: Sendable {
    struct Device: Sendable {
        let id: UInt32
        let udid: String
        let usb: Bool
    }

    let socketPath: String
    init(socketPath: String = "/var/run/usbmuxd") { self.socketPath = socketPath }

    func devices() throws -> [Device] {
        let response = try request(["MessageType": "ListDevices"])
        guard let devices = response["DeviceList"] as? [[String: Any]] else { throw DeviceConnectionError.protocolError }
        return devices.compactMap { row in
            guard let id = row["DeviceID"] as? UInt32, let properties = row["Properties"] as? [String: Any],
                  let udid = properties["SerialNumber"] as? String, Self.validUDID(udid),
                  let transport = properties["ConnectionType"] as? String, ["USB", "Network"].contains(transport) else {
                return nil
            }
            return Device(id: id, udid: udid, usb: transport == "USB")
        }
    }

    func connect(to device: Device, port: UInt16, timeout: Int) throws -> DeviceSocket {
        let socket = try DeviceSocket.unix(socketPath, timeout: timeout)
        let response = try exchange(["MessageType": "Connect", "DeviceID": device.id, "PortNumber": port.bigEndian], on: socket)
        guard response["Number"] as? Int == 0 else { throw DeviceConnectionError.offline }
        return socket
    }

    func pairRecord(_ udid: String) throws -> Data? {
        try request(["MessageType": "ReadPairRecord", "PairRecordID": udid])["PairRecordData"] as? Data
    }

    func systemBUID() throws -> String? {
        try request(["MessageType": "ReadBUID"])["BUID"] as? String
    }

    private func request(_ fields: [String: Any]) throws -> [String: Any] {
        try exchange(fields, on: DeviceSocket.unix(socketPath))
    }

    private func exchange(_ fields: [String: Any], on socket: DeviceSocket) throws -> [String: Any] {
        let request = fields.merging(["ClientVersionString": "MacLoadly", "ProgName": "MacLoadly",
                                      "kLibUSBMuxVersion": 3]) { _, ours in ours }
        let body = try PropertyListSerialization.data(fromPropertyList: request, format: .xml, options: 0)
        let header = [UInt32(body.count + 16), 1, 8, 1].reduce(into: Data()) {
            $0.append(Data(integer: $1.littleEndian))
        }
        try socket.write(header + body)
        let response = try socket.read(16)
        let length = Int(response.littleEndian(UInt32.self))
        guard (16...(8 * 1024 * 1024)).contains(length),
              response.littleEndian(UInt32.self, at: 8) == 8, response.littleEndian(UInt32.self, at: 12) == 1 else {
            throw DeviceConnectionError.protocolError
        }
        return try AppleAccount.dictionary(socket.read(length - 16))
    }

    static func validUDID(_ value: String) -> Bool {
        value.utf8.count <= 64 && value.range(of: #"^[a-fA-F0-9]+(?:-[a-fA-F0-9]+)*$"#, options: .regularExpression) != nil
    }
}
