import Foundation
import Darwin

// Native browsing prompts macOS for Local Network permission under MacLoadly's
// identity and supplies resolved local addresses to the device transport.
final class WifiBrowser: NSObject, NetServiceBrowserDelegate, NetServiceDelegate {
    private var browser = NetServiceBrowser()
    private var services: [String: NetService] = [:]
    private var resolved: [String: [String: Any]] = [:]
    var onUpdate: (() -> Void)?
    var message = "Đang dò iPhone qua Wi-Fi…"
    var endpoints: [[String: Any]] { Array(resolved.values) }

    func start() {
        browser.stop()
        for service in services.values { service.stop() }
        services.removeAll()
        resolved.removeAll()
        message = "Đang dò iPhone qua Wi-Fi…"
        browser = NetServiceBrowser()
        browser.delegate = self
        browser.searchForServices(ofType: "_apple-mobdev2._tcp.", inDomain: "local.")
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        services[service.name] = service
        service.delegate = self
        service.resolve(withTimeout: 4)
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didRemove service: NetService, moreComing: Bool) {
        services.removeValue(forKey: service.name)?.stop()
        resolved.removeValue(forKey: service.name)
        update()
    }

    func netServiceDidResolveAddress(_ sender: NetService) {
        var hosts: [String] = []
        for data in sender.addresses ?? [] {
            let host: String? = data.withUnsafeBytes { bytes in
                guard let pointer = bytes.baseAddress, data.count >= MemoryLayout<sockaddr>.size else { return nil }
                let address = pointer.assumingMemoryBound(to: sockaddr.self)
                guard address.pointee.sa_family == sa_family_t(AF_INET) || address.pointee.sa_family == sa_family_t(AF_INET6) else { return nil }
                var value = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                guard getnameinfo(address, socklen_t(data.count), &value, socklen_t(value.count), nil, 0, NI_NUMERICHOST) == 0 else { return nil }
                return String(cString: value)
            }
            if let host { hosts.append(host) }
        }
        if sender.port == 62078 && !hosts.isEmpty {
            resolved[sender.name] = ["port": sender.port, "addresses": hosts]
        }
        update()
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didNotSearch errorDict: [String: NSNumber]) {
        message = "Không dò được Wi-Fi. Kiểm tra quyền Local Network cho MacLoadly trong System Settings."
        onUpdate?()
    }

    private func update() {
        message = resolved.isEmpty ? "Đang dò Wi-Fi. Nếu chưa thấy iPhone, mở khóa máy và kiểm tra quyền Local Network." : "Đã thấy \(resolved.count) dịch vụ iPhone qua Wi-Fi."
        onUpdate?()
    }
}
