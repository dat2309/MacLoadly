import Foundation
import Security

enum CredentialVault {
    private static let service = "vn.ntd.NTDLoadly.secrets.v1"
    private static let account = "engine-vault"

    private static func query(_ keychain: SecKeychain? = nil) -> [String: Any] {
        var value: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                  kSecAttrService as String: service,
                                  kSecAttrAccount as String: account]
        if let keychain { value[kSecMatchSearchList as String] = [keychain] }
        return value
    }

    static func read(_ keychain: SecKeychain? = nil) throws -> [String: Any] {
        var request = query(keychain)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &result)
        if status == errSecItemNotFound { return ["version": 1, "items": [String: Any]()] }
        guard status == errSecSuccess, let data = result as? Data,
              let value = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              value["version"] as? Int == 1, value["items"] is [String: Any] else {
            throw NSError(domain: "MacLoadly", code: Int(status), userInfo: [NSLocalizedDescriptionKey:
                "Không đọc được Keychain (mã \(status)). Mở khóa Keychain hoặc cấp quyền cho MacLoadly; không lưu token ra file thay thế."])
        }
        return value
    }

    static func write(_ value: [String: Any], _ keychain: SecKeychain? = nil) throws {
        guard value["version"] as? Int == 1, value["items"] is [String: Any] else {
            throw NSError(domain: "MacLoadly", code: -1, userInfo: [NSLocalizedDescriptionKey: "Dữ liệu kho phiên không hợp lệ."])
        }
        let data = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
        let request = query(keychain)
        var status = SecItemUpdate(request as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var item = request
            item.removeValue(forKey: kSecMatchSearchList as String)
            if let keychain { item[kSecUseKeychain as String] = keychain }
            item[kSecAttrSynchronizable as String] = false
            item[kSecValueData as String] = data
            item[kSecAttrLabel as String] = "MacLoadly — Apple session and signing keys"
            status = SecItemAdd(item as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            throw NSError(domain: "MacLoadly", code: Int(status), userInfo: [NSLocalizedDescriptionKey:
                "Không lưu được Keychain (mã \(status)). Thao tác chưa được ghi nhận; không lưu token ra file thay thế."])
        }
        let checked = try JSONSerialization.data(withJSONObject: read(keychain), options: [.sortedKeys])
        guard checked == data else {
            throw NSError(domain: "MacLoadly", code: -2, userInfo: [NSLocalizedDescriptionKey: "Không xác nhận được dữ liệu vừa lưu vào Keychain."])
        }
    }
}
