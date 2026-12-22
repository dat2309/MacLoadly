import CryptoKit
import Foundation
import Security

// One local Keychain item per Apple account. No session tokens, password or 2FA data.
// The app owns these copies, so deleting one never deletes an identity used by Xcode.
protocol SigningStore {
    func read(_ slug: String) throws -> Data?
    func write(_ data: Data?, for slug: String) throws
    func legacy() throws -> Data?
}

struct KeychainSigningStore: SigningStore {
    private let service = "vn.ntd.NTDLoadly.signing.v2"

    private func query(_ service: String, _ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    private func read(service: String, account: String) throws -> Data? {
        var request = query(service, account)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var value: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &value)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = value as? Data else { throw failure(status) }
        return data
    }

    func read(_ slug: String) throws -> Data? { try read(service: service, account: slug) }
    func legacy() throws -> Data? { try read(service: "vn.ntd.NTDLoadly.secrets.v1", account: "engine-vault") }

    func write(_ data: Data?, for slug: String) throws {
        var request = query(service, slug)
        let status: OSStatus
        if let data {
            let update = [kSecValueData as String: data] as CFDictionary
            let result = SecItemUpdate(request as CFDictionary, update)
            if result == errSecItemNotFound {
                request[kSecAttrSynchronizable as String] = false
                request[kSecAttrLabel as String] = "MacLoadly — Khóa ký (\(slug))"
                request[kSecValueData as String] = data
                status = SecItemAdd(request as CFDictionary, nil)
            } else { status = result }
        } else {
            status = SecItemDelete(request as CFDictionary)
        }
        guard status == errSecSuccess else { throw failure(status) }
    }

    private func failure(_ status: OSStatus) -> EngineFailure {
        EngineFailure("Không truy cập được khóa ký trong Keychain (mã \(status)). Mở khóa Keychain và cho phép MacLoadly truy cập rồi thử lại.")
    }
}

struct SigningRecords: Codable {
    struct Record: Codable {
        let team: String
        let serial: String
        let imported: Bool
        let material: SigningIdentity.Material

        var fingerprint: String {
            SHA256.hash(data: material.cert_der).map { String(format: "%02x", $0) }.joined()
        }

        func matches(team: String, rows: [[String: Any]]) -> Bool {
            guard self.team == team || self.team.isEmpty,
                  let cert = SigningKey.certificate(material.cert_der),
                  let start = CertificateReview.beginning(cert), start <= Date(),
                  let end = CertificateReview.expiration(cert), end > Date(),
                  rows.contains(where: { $0["serialNumber"] as? String == serial &&
                      CertificateReview.certificateData($0) == material.cert_der }) else { return false }
            return (try? material.identity()) != nil
        }

        var summary: [String: Any] {
            let date = SigningKey.certificate(material.cert_der).flatMap(CertificateReview.expiration)
            return ["serial": serial, "team": team, "fingerprint": fingerprint, "imported": imported,
                    "expires": date.map { ISO8601DateFormatter().string(from: $0) } ?? ""]
        }
    }

    struct Pending: Codable {
        let request: String
        let pem: Data
    }

    var identities: [Record] = []
    var pending: [String: Pending] = [:]

    mutating func insert(_ record: Record) {
        identities.removeAll { $0.material.cert_der == record.material.cert_der }
        identities.insert(record, at: 0)
    }

    func save(slug: String, store: SigningStore) throws {
        let bytes = identities.isEmpty && pending.isEmpty ? nil : try JSONEncoder().encode(self)
        try store.write(bytes, for: slug)
        guard try store.read(slug) == bytes else {
            throw EngineFailure("Không xác nhận được dữ liệu vừa lưu trong Keychain.")
        }
    }

    static func load(slug: String, vault: EngineVault, store: SigningStore) throws -> Self {
        var result = try store.read(slug).map { try JSONDecoder().decode(Self.self, from: $0) } ?? Self()
        // v2 session files predate separate signing storage. Only retire a copy after read-back.
        let cachedPath = "signing/\(slug)/certificate.json"
        let importedPath = SigningIdentity.path(slug)
        let oldPaths = [cachedPath, importedPath].filter(vault.contains)
        for path in oldPaths {
            guard let data = try vault.read(path) else { continue }
            let item = try JSONDecoder().decode(PreviousRecord.self, from: data)
            let material = SigningIdentity.Material(key_pem: item.key_pem, cert_der: item.cert_der)
            _ = try material.identity()
            // Old generated certificates have no team field. Require the exact DER from the
            // live team listing before use, even for those entries.
            result.insert(Record(team: item.team ?? "", serial: item.serial, imported: path == importedPath, material: material))
        }
        if !oldPaths.isEmpty {
            try result.save(slug: slug, store: store)
            for path in oldPaths { vault.remove(path) }
        }
        return result
    }

    private struct PreviousRecord: Decodable {
        let team: String?
        let serial: String
        let key_pem: Data
        let cert_der: Data
    }

    // Only invoked by the explicit restore action. Never import Apple sessions from the v1 vault.
    mutating func restoreLegacy(_ data: Data, slug: String, team: String, rows: [[String: Any]]) throws -> Int {
        guard let value = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              value["version"] as? Int == 1, let items = value["items"] as? [String: Any] else {
            throw EngineFailure("Không đọc được kho Keychain cũ của MacLoadly.")
        }
        var restored = Set<Data>()
        for name in ["identity.p12", "certificate.json", "xcode-certificate.json"] {
            guard let item = items["signing/\(slug)/\(name)"] as? [String: Any],
                  let encoded = item["data"] as? String, let bytes = Data(base64Encoded: encoded) else { continue }
            let material: SigningIdentity.Material?
            if name == "identity.p12" {
                // The original engine used its machine name for this internal archive.
                material = try? SigningIdentity.decodePKCS12(bytes, password: "EmLoad")
            } else {
                material = try? JSONDecoder().decode(SigningIdentity.Material.self, from: bytes)
            }
            guard let material,
                  let row = rows.first(where: { CertificateReview.certificateData($0) == material.cert_der }),
                  let serial = row["serialNumber"] as? String, !serial.isEmpty else { continue }
            let record = Record(team: team, serial: serial, imported: name == "xcode-certificate.json", material: material)
            guard record.matches(team: team, rows: rows) else { continue }
            restored.insert(material.cert_der)
            if !record.imported, identities.contains(where: { $0.imported && $0.matches(team: team, rows: [row]) }) {
                continue
            }
            insert(record)
        }
        guard !restored.isEmpty else {
            throw EngineFailure("Kho cũ không có khóa khớp với chứng chỉ còn hiệu lực mà Apple liệt kê cho tài khoản và team này.")
        }
        return restored.count
    }
}

extension AppleAccount {
    func signingRecords(email: String) throws -> SigningRecords {
        try SigningRecords.load(slug: EngineVault.accountSlug(email), vault: vault, store: signingStore)
    }

    public func localIdentities() throws -> [String: Any] {
        guard let email = try activeEmail() else { throw AppleAccount.SessionExpired() }
        let stored = try signingRecords(email: email)
        return ["email": email, "identities": stored.identities.map { $0.summary }]
    }

    public func manageLocalIdentity(email: String, fingerprint: String, deleting: Bool,
                                    destination: URL? = nil, password: String? = nil) throws {
        guard try activeEmail() == email else { throw EngineFailure("Tài khoản đã thay đổi. Tải lại danh sách.") }
        var stored = try signingRecords(email: email)
        let matches = stored.identities.indices.filter { stored.identities[$0].fingerprint == fingerprint }
        guard matches.count == 1, let index = matches.first else {
            throw EngineFailure("Chứng chỉ đã thay đổi. Tải lại danh sách.")
        }
        if deleting {
            stored.identities.remove(at: index)
            try stored.save(slug: EngineVault.accountSlug(email), store: signingStore)
        } else {
            guard let destination, destination.isFileURL, destination.pathExtension.lowercased() == "p12",
                  let password else { throw EngineFailure("Chọn nơi lưu file .p12 và đặt mật khẩu.") }
            let bytes = try stored.identities[index].material.export(password: password)
            let descriptor = open(destination.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
            guard descriptor >= 0 else { throw EngineFailure("Không tạo được file .p12. Hãy chọn tên file chưa tồn tại.") }
            let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
            do {
                try handle.write(contentsOf: bytes)
                try handle.close()
            } catch {
                try? handle.close()
                throw EngineFailure("Không ghi được bản sao .p12 đầy đủ.")
            }
        }
    }
}
