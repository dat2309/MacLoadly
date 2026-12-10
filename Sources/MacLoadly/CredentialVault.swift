import Foundation
import Security

enum CredentialVault {
    private static let service = "vn.ntd.NTDLoadly.secrets.v1"
    private static let account = "engine-vault"

    private static func failure(_ status: OSStatus, operation: String) -> NSError {
        let message: String
        switch status {
        case errSecUserCanceled:
            message = "[E_KEYCHAIN_CANCELLED] Yêu cầu truy cập Keychain đã bị hủy hoặc từ chối. Mở lại MacLoadly và chọn Allow trong hộp thoại macOS cho đúng ứng dụng. Nếu được hỏi, nhập mật khẩu keychain login (thường là mật khẩu đăng nhập Mac), không phải mật khẩu iCloud."
        case errSecInteractionNotAllowed:
            message = "[E_KEYCHAIN_INTERACTION] macOS chưa cho phép hiện hộp thoại Keychain. Mở khóa phiên Mac, mở cửa sổ MacLoadly và thử lại; kiểm tra keychain login đã được mở khóa."
        case errSecAuthFailed:
            message = "[E_KEYCHAIN_AUTH] Không xác thực được quyền Keychain. Kiểm tra mật khẩu keychain login và quyền của đúng bản MacLoadly đang mở. Đây không phải kết quả xác thực tài khoản iCloud."
        default:
            message = "Không \(operation) được Keychain (mã \(status)). Kiểm tra quyền cho MacLoadly; không lưu token ra file thay thế."
        }
        return NSError(domain: "MacLoadly", code: Int(status), userInfo: [NSLocalizedDescriptionKey: message])
    }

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
        guard status == errSecSuccess else { throw failure(status, operation: "đọc") }
        guard let data = result as? Data,
              let value = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              value["version"] as? Int == 1, value["items"] is [String: Any] else {
            throw NSError(domain: "MacLoadly", code: -3, userInfo: [NSLocalizedDescriptionKey:
                "[E_KEYCHAIN_FORMAT] Dữ liệu kho phiên không hợp lệ. Đã giữ nguyên dữ liệu, không tự xóa hoặc ghi đè Keychain."])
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
            throw failure(status, operation: "lưu")
        }
        let checked = try JSONSerialization.data(withJSONObject: read(keychain), options: [.sortedKeys])
        guard checked == data else {
            throw NSError(domain: "MacLoadly", code: -2, userInfo: [NSLocalizedDescriptionKey: "Không xác nhận được dữ liệu vừa lưu vào Keychain."])
        }
    }
}
