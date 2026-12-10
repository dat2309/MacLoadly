import Darwin
import Foundation
import Security

enum DeviceConnectionError: LocalizedError {
    case offline, timeout, protocolError, identity, pairing, tls, service, upload

    var errorDescription: String? {
        switch self {
        case .offline: return "[E_DEVICE_OFFLINE] iPhone không còn kết nối. Cắm lại cáp hoặc quét lại Wi-Fi."
        case .timeout: return "[E_DEVICE_TIMEOUT] iPhone chưa phản hồi. Mở khóa máy và kiểm tra kết nối."
        case .protocolError: return "[E_DEVICE_PROTOCOL] Phản hồi từ dịch vụ thiết bị không đúng định dạng."
        case .identity: return "[E_DEVICE_ID] Thiết bị trên kết nối hiện tại có định danh khác iPhone đã chọn."
        case .pairing: return "[E_DEVICE_PAIR] Cắm cáp, mở khóa iPhone và chọn Trust trong Finder trước khi tiếp tục."
        case .tls: return "[E_DEVICE_TLS] Không xác minh được kênh bảo mật của iPhone đã ghép đôi."
        case .service: return "[E_DEVICE_SERVICE] iPhone chưa cho phép mở dịch vụ. Mở khóa máy và kiểm tra Developer Mode."
        case .upload: return "[E_DEVICE_UPLOAD] Không chép được IPA sang iPhone. Kiểm tra dung lượng và kết nối."
        }
    }
}

struct DevicePairing {
    let hostID: String
    let systemBUID: String?
    let certificate: Data?
    let privateKey: Data?
    let deviceCertificate: Data?

    init?(data: Data) {
        guard data.count <= 1_048_576,
              let values = try? AppleAccount.dictionary(data),
              let hostID = values["HostID"] as? String, !hostID.isEmpty else { return nil }
        self.hostID = hostID
        systemBUID = values["SystemBUID"] as? String
        certificate = values["HostCertificate"] as? Data
        privateKey = values["HostPrivateKey"] as? Data
        deviceCertificate = values["DeviceCertificate"] as? Data
    }
}

final class DeviceSocket {
    private let fd: Int32
    private var tls: SSLContext?
    private static let maximumFrame = 32 * 1024 * 1024

    private init(_ fd: Int32) { self.fd = fd }
    deinit { close(fd) }

    static func unix(_ path: String, timeout: Int = 5) throws -> DeviceSocket {
        let name = Array(path.utf8CString)
        var address = sockaddr_un()
        guard name.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw DeviceConnectionError.offline }
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { target in
            name.withUnsafeBytes { target.copyBytes(from: $0) }
        }
        let length = socklen_t(address.sun_len)
        return try withUnsafePointer(to: &address) {
            try $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                try connect($0, length: length, timeout: timeout)
            }
        }
    }

    static func lan(_ host: String, port: UInt16, timeout: Int = 5) throws -> DeviceSocket {
        guard isLocal(host), port != 0 else { throw DeviceConnectionError.offline }
        var hints = addrinfo()
        hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV
        hints.ai_socktype = SOCK_STREAM
        var found: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &found) == 0, let found,
              let address = found.pointee.ai_addr else { throw DeviceConnectionError.offline }
        defer { freeaddrinfo(found) }
        return try connect(address, length: found.pointee.ai_addrlen, timeout: timeout)
    }

    static func isLocal(_ host: String) -> Bool {
        guard host.utf8.count <= 128, !host.utf8.contains(0) else { return false }
        let address = String(host.split(separator: "%", maxSplits: 1).first ?? "")
        var ipv4 = in_addr()
        if inet_pton(AF_INET, address, &ipv4) == 1 {
            let value = UInt32(bigEndian: ipv4.s_addr)
            let first = value >> 24
            let second = value >> 16 & 0xff
            return first == 10 || (first == 172 && (16...31).contains(second))
                || (first == 192 && second == 168) || (first == 169 && second == 254)
        }
        var ipv6 = in6_addr()
        guard inet_pton(AF_INET6, address, &ipv6) == 1 else { return false }
        return withUnsafeBytes(of: &ipv6) {
            ($0[0] & 0xfe) == 0xfc || ($0[0] == 0xfe && ($0[1] & 0xc0) == 0x80)
        }
    }

    private static func connect(_ address: UnsafePointer<sockaddr>, length: socklen_t, timeout: Int) throws -> DeviceSocket {
        let fd = socket(Int32(address.pointee.sa_family), SOCK_STREAM, 0)
        guard fd >= 0 else { throw DeviceConnectionError.offline }
        let opened = DeviceSocket(fd)
        var yes: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout.size(ofValue: yes)))
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
            throw DeviceConnectionError.offline
        }
        if Darwin.connect(fd, address, length) != 0 {
            guard errno == EINPROGRESS else { throw DeviceConnectionError.offline }
            var pending = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let ready = poll(&pending, 1, Int32(timeout * 1000))
            guard ready != 0 else { throw DeviceConnectionError.timeout }
            var result: Int32 = 0
            var size = socklen_t(MemoryLayout.size(ofValue: result))
            guard ready > 0, getsockopt(fd, SOL_SOCKET, SO_ERROR, &result, &size) == 0, result == 0 else {
                throw DeviceConnectionError.offline
            }
        }
        guard fcntl(fd, F_SETFL, 0) == 0 else { throw DeviceConnectionError.offline }
        try opened.setTimeout(timeout)
        return opened
    }

    func setTimeout(_ seconds: Int) throws {
        var timeout = timeval(tv_sec: seconds, tv_usec: 0)
        let size = socklen_t(MemoryLayout.size(ofValue: timeout))
        guard setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, size) == 0,
              setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, size) == 0 else {
            throw DeviceConnectionError.offline
        }
    }

    func startTLS(_ pair: DevicePairing) throws {
        guard let host = pair.certificate.flatMap(SigningKey.certificate), let key = pair.privateKey,
              let peer = pair.deviceCertificate.flatMap(SigningKey.certificate),
              let identity = SecIdentityCreate(nil, host, try SigningKey.privateKey(key)),
              let connection = UnsafeRawPointer(bitPattern: Int(fd) + 1),
              let context = SSLCreateContext(nil, .clientSide, .streamType),
              SSLSetConnection(context, connection) == errSecSuccess,
              SSLSetIOFuncs(context, Self.tlsRead, Self.tlsWrite) == errSecSuccess,
              SSLSetProtocolVersionMin(context, .tlsProtocol12) == errSecSuccess,
              SSLSetSessionOption(context, .breakOnServerAuth, true) == errSecSuccess,
              SSLSetCertificate(context, [identity] as CFArray) == errSecSuccess else {
            throw DeviceConnectionError.tls
        }
        var status = SSLHandshake(context)
        if status == errSSLPeerAuthCompleted {
            var trust: SecTrust?
            guard SSLCopyPeerTrust(context, &trust) == errSecSuccess, let trust,
                  SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
                  let cert = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first,
                  SecCertificateCopyData(cert) as Data == SecCertificateCopyData(peer) as Data else {
                throw DeviceConnectionError.identity
            }
            status = SSLHandshake(context)
        } else {
            // An unverified session must not carry device messages.
            throw DeviceConnectionError.tls
        }
        guard status == errSecSuccess else { throw DeviceConnectionError.tls }
        tls = context
    }

    private static let tlsRead: SSLReadFunc = { connection, bytes, length in
        let fd = Int32(Int(bitPattern: connection) - 1)
        let requested = length.pointee
        var offset = 0
        defer { length.pointee = offset }
        while offset < requested {
            let result = recv(fd, bytes.advanced(by: offset), requested - offset, 0)
            if result > 0 { offset += result }
            else if result == 0 { return errSSLClosedGraceful }
            else if errno != EINTR { return errSSLClosedAbort }
        }
        return errSecSuccess
    }

    private static let tlsWrite: SSLWriteFunc = { connection, bytes, length in
        let fd = Int32(Int(bitPattern: connection) - 1)
        let requested = length.pointee
        var offset = 0
        defer { length.pointee = offset }
        while offset < requested {
            let result = send(fd, bytes.advanced(by: offset), requested - offset, 0)
            if result > 0 { offset += result }
            else if result == 0 || errno != EINTR { return errSSLClosedAbort }
        }
        return errSecSuccess
    }

    func read(_ count: Int) throws -> Data {
        guard (0...Self.maximumFrame).contains(count) else { throw DeviceConnectionError.protocolError }
        var result = Data(count: count)
        try result.withUnsafeMutableBytes { bytes in
            guard let base = bytes.baseAddress else { return }
            var offset = 0
            while offset < count {
                let destination = base.advanced(by: offset)
                if let tls {
                    var received = 0
                    let status = SSLRead(tls, destination, count - offset, &received)
                    guard (status == errSecSuccess || status == errSSLWouldBlock), received > 0 else {
                        throw DeviceConnectionError.offline
                    }
                    offset += received
                } else {
                    let received = recv(fd, destination, count - offset, 0)
                    if received < 0 && errno == EINTR { continue }
                    guard received > 0 else { throw Self.socketError(received) }
                    offset += received
                }
            }
        }
        return result
    }

    func write(_ data: Data) throws {
        try data.withUnsafeBytes { bytes in
            guard let base = bytes.baseAddress else { return }
            var offset = 0
            while offset < bytes.count {
                let source = base.advanced(by: offset)
                if let tls {
                    var written = 0
                    let status = SSLWrite(tls, source, bytes.count - offset, &written)
                    guard (status == errSecSuccess || status == errSSLWouldBlock), written > 0 else {
                        throw DeviceConnectionError.offline
                    }
                    offset += written
                } else {
                    let written = send(fd, source, bytes.count - offset, 0)
                    if written < 0 && errno == EINTR { continue }
                    guard written > 0 else { throw Self.socketError(written) }
                    offset += written
                }
            }
        }
    }

    func sendPlist(_ fields: [String: Any]) throws {
        let payload = try PropertyListSerialization.data(fromPropertyList: fields, format: .xml, options: 0)
        guard payload.count <= Self.maximumFrame else { throw DeviceConnectionError.protocolError }
        try write(Data(integer: UInt32(payload.count).bigEndian) + payload)
    }

    func receivePlist() throws -> [String: Any] {
        let length = try read(4).withUnsafeBytes { Int(UInt32(bigEndian: $0.loadUnaligned(as: UInt32.self))) }
        return try AppleAccount.dictionary(read(length))
    }

    func exchange(_ fields: [String: Any]) throws -> [String: Any] {
        try sendPlist(fields)
        return try receivePlist()
    }

    private static func socketError(_ result: Int) -> DeviceConnectionError {
        result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ETIMEDOUT) ? .timeout : .offline
    }
}

extension Data {
    init<T: FixedWidthInteger>(integer: T) {
        var value = integer
        self = Swift.withUnsafeBytes(of: &value) { Data($0) }
    }

    func littleEndian<T: FixedWidthInteger>(_ type: T.Type, at offset: Int = 0) -> T {
        withUnsafeBytes { T(littleEndian: $0.loadUnaligned(fromByteOffset: offset, as: type)) }
    }
}
