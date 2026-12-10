// Test only: never built into the product. Uses a separate temporary keychain.
import Foundation
import Security

do {
    guard CommandLine.arguments.count == 2 else { exit(2) }
    let path = CommandLine.arguments[1]
    guard !FileManager.default.fileExists(atPath: path) else { exit(2) }
    let password = UUID().uuidString
    var keychain: SecKeychain?
    let status = password.withCString { pointer in
        SecKeychainCreate(path, UInt32(password.utf8.count), pointer, false, nil, &keychain)
    }
    guard status == errSecSuccess, let keychain else { throw NSError(domain: "test", code: Int(status)) }
    defer { SecKeychainDelete(keychain) }
    let sample: [String: Any] = ["version": 1, "items": ["sentinel": "synthetic-only"]]
    try CredentialVault.write(sample, keychain)
    let restored = try CredentialVault.read(keychain)
    guard let items = restored["items"] as? [String: String], items["sentinel"] == "synthetic-only" else { exit(1) }
    try CredentialVault.write(["version": 1, "items": [String: String]()], keychain)
    guard let empty = try CredentialVault.read(keychain)["items"] as? [String: String], empty.isEmpty else { exit(1) }
    print("Keychain isolated write/read/update OK")
} catch {
    // OSStatus only, no credentials or token values.
    print("Keychain isolated self-test failed: \((error as NSError).code)")
    exit(1)
}
