import Darwin
import Foundation
import Security

public struct SigningIdentity: Codable {
    let team: String
    let serial: String
    let key_pem: Data
    let cert_der: Data

    @available(*, deprecated, message: "Only reports unmigrated session data. Use AppleAccount.localIdentities() for Keychain records.")
    public static func hasImported(email: String?, vault: EngineVault) -> Bool {
        guard let email, !email.isEmpty else { return false }
        return vault.contains(path(EngineVault.accountSlug(email)))
    }

    static func path(_ account: String) -> String { "signing/\(account)/xcode-certificate.json" }

    public static func decodePKCS12(_ data: Data, password: String) throws -> Material {
        guard data.count <= 1_048_576 else { throw EngineFailure("File .p12 vượt quá giới hạn 1 MB.") }
        guard !password.utf8.contains(0) else { throw invalidPKCS12 }
        let crypto = try PKCS12Codec()
        let material = try crypto.decode(data, password: password)
        guard let certificate = SecCertificateCreateWithData(nil, material.cert_der as CFData),
              let start = CertificateReview.beginning(certificate), let end = CertificateReview.expiration(certificate),
              start <= Date(), end > Date() else {
            throw EngineFailure("File cần chứng chỉ còn hạn và khóa riêng tương ứng.")
        }
        return material
    }

    public struct Material: Codable, Sendable {
        let key_pem: Data
        let cert_der: Data

        func identity() throws -> SecIdentity {
            let key = try SigningKey.privateKey(key_pem)
            guard let cert = SigningKey.certificate(cert_der), SigningKey.matches(key, cert),
                  let identity = SecIdentityCreate(nil, cert, key) else {
                throw EngineFailure("Khóa riêng không khớp với chứng chỉ.")
            }
            return identity
        }

        func export(password: String) throws -> Data {
            guard !password.isEmpty, !password.utf8.contains(0) else {
                throw EngineFailure("Đặt mật khẩu để bảo vệ file .p12.")
            }
            _ = try identity()
            return try PKCS12Codec().encode(self, password: password)
        }
    }

    static let invalidPKCS12 = EngineFailure("Không mở được .p12. Kiểm tra mật khẩu và file xuất từ Xcode.")

    @discardableResult
    public static func importFile(_ url: URL, password: String, account: AppleAccount) async throws -> (email: String, team: String) {
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        let material = try decodePKCS12(file.read(upToCount: 1_048_577) ?? Data(), password: password)
        guard let email = try account.activeEmail() else {
            throw EngineFailure("Đăng nhập Apple trước khi nhập chứng chỉ.")
        }
        guard let team = try await account.firstTeam(email: email) else { throw wrongTeam }
        let records = try await account.listCertificates(team: team, email: email)
        guard let row = records.first(where: { CertificateReview.certificateData($0) == material.cert_der
            && ($0["serialNumber"] as? String)?.isEmpty == false }), let serial = row["serialNumber"] as? String else {
            throw wrongTeam
        }
        _ = try material.identity()
        var saved = try account.signingRecords(email: email)
        saved.insert(.init(team: team, serial: serial, imported: true, material: material))
        try saved.save(slug: EngineVault.accountSlug(email), store: account.signingStore)
        return (email, team)
    }

    public func validate(team expectedTeam: String, certificates: Data, now: Date = Date()) throws {
        guard team == expectedTeam, let certificate = SecCertificateCreateWithData(nil, cert_der as CFData),
              let expiry = CertificateReview.expiration(certificate), expiry > now else {
            throw EngineFailure("Chứng chỉ Xcode đã hết hạn hoặc thuộc team khác. Nhập lại danh tính ký phù hợp.")
        }
        guard let records = try PropertyListSerialization.propertyList(from: certificates, format: nil) as? [[String: Any]],
              records.contains(where: { $0["serialNumber"] as? String == serial
                  && CertificateReview.certificateData($0) == cert_der }) else {
            throw EngineFailure("Chứng chỉ Xcode không còn được Apple liệt kê. Nhập lại danh tính ký hợp lệ.")
        }
    }

    public func validate(profile: URL) throws {
        let payload = try IPAInspection.verifiedProfile(Data(contentsOf: profile))
        guard (payload["DeveloperCertificates"] as? [Data])?.contains(cert_der) == true else {
            throw EngineFailure("Profile Apple trả về không chứa chứng chỉ Xcode đã nhập.")
        }
    }

    private static let wrongTeam = EngineFailure("Apple không liệt kê chứng chỉ này trong team mà MacLoadly đang dùng.")
}

private struct PKCS12Codec {
    private typealias Decode = @convention(c) (UnsafeMutablePointer<OpaquePointer?>?, UnsafeMutablePointer<UnsafePointer<UInt8>?>?, Int) -> OpaquePointer?
    private typealias Parse = @convention(c) (OpaquePointer, UnsafePointer<CChar>, UnsafeMutablePointer<OpaquePointer?>,
                                            UnsafeMutablePointer<OpaquePointer?>, UnsafeMutablePointer<OpaquePointer?>?) -> Int32
    private typealias Encode = @convention(c) (OpaquePointer, UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?) -> Int32
    private typealias Convert = @convention(c) (OpaquePointer) -> OpaquePointer?
    private typealias Free = @convention(c) (OpaquePointer) -> Void
    private typealias Check = @convention(c) (OpaquePointer, OpaquePointer) -> Int32

    private let handle: UnsafeMutableRawPointer

    init() throws {
        let names = ["46", "44", "35"]
        guard let loaded = names.lazy.compactMap({ dlopen("/usr/lib/libcrypto.\($0).dylib", RTLD_NOW | RTLD_LOCAL) }).first else {
            throw EngineFailure("macOS thiếu thư viện đọc PKCS#12.")
        }
        handle = loaded
    }

    // SecItemExport requires a Keychain-backed key on some macOS versions. Use the same
    // in-memory codec as import so a backup never installs the identity into Xcode's keychain.
    func encode(_ material: SigningIdentity.Material, password: String) throws -> Data {
        defer { dlclose(handle) }
        typealias MakeBIO = @convention(c) (UnsafeRawPointer?, Int32) -> OpaquePointer?
        typealias FreeBIO = @convention(c) (OpaquePointer) -> Int32
        typealias ReadKey = @convention(c) (OpaquePointer, OpaquePointer?, OpaquePointer?, OpaquePointer?) -> OpaquePointer?
        typealias Create = @convention(c) (UnsafePointer<CChar>, UnsafePointer<CChar>?, OpaquePointer,
            OpaquePointer, OpaquePointer?, Int32, Int32, Int32, Int32, Int32) -> OpaquePointer?
        typealias Lookup = @convention(c) (UnsafePointer<CChar>) -> Int32
        let makeBIO = try symbol("BIO_new_mem_buf", MakeBIO.self)
        let freeBIO = try symbol("BIO_free", FreeBIO.self)
        let readKey = try symbol("PEM_read_bio_PrivateKey", ReadKey.self)
        let freeKey = try symbol("EVP_PKEY_free", Free.self)
        let decodeCert = try symbol("d2i_X509", Decode.self)
        let freeCert = try symbol("X509_free", Free.self)
        let create = try symbol("PKCS12_create", Create.self)
        let free = try symbol("PKCS12_free", Free.self)
        let encode = try symbol("i2d_PKCS12", Encode.self)
        let lookup = try symbol("OBJ_txt2nid", Lookup.self)
        let failure = EngineFailure("Không tạo được bản sao .p12.")
        let key = material.key_pem.withUnsafeBytes { buffer -> OpaquePointer? in
            guard let count = Int32(exactly: buffer.count), let bio = makeBIO(buffer.baseAddress, count) else { return nil }
            defer { _ = freeBIO(bio) }
            return readKey(bio, nil, nil, nil)
        }
        guard let key else { throw failure }
        defer { freeKey(key) }
        let cert = material.cert_der.withUnsafeBytes { buffer in
            var pointer = buffer.bindMemory(to: UInt8.self).baseAddress
            return decodeCert(nil, &pointer, buffer.count)
        }
        guard let cert else { throw failure }
        defer { freeCert(cert) }
        let cipher = lookup("AES-256-CBC")
        guard cipher > 0, let container = password.withCString({
            create($0, nil, key, cert, nil, cipher, cipher, 100_000, 100_000, 0)
        }) else { throw failure }
        defer { free(container) }
        return try serialize(container, with: encode)
    }

    func decode(_ input: Data, password: String) throws -> SigningIdentity.Material {
        defer { dlclose(handle) }
        let decode = try symbol("d2i_PKCS12", Decode.self)
        let parse = try symbol("PKCS12_parse", Parse.self)
        let freeContainer = try symbol("PKCS12_free", Free.self)
        let freeKey = try symbol("EVP_PKEY_free", Free.self)
        let freeCertificate = try symbol("X509_free", Free.self)
        let convert = try symbol("EVP_PKEY2PKCS8", Convert.self)
        let freePKCS8 = try symbol("PKCS8_PRIV_KEY_INFO_free", Free.self)
        let encodeKey = try symbol("i2d_PKCS8_PRIV_KEY_INFO", Encode.self)
        let encodeCertificate = try symbol("i2d_X509", Encode.self)
        let checkKey = try symbol("X509_check_private_key", Check.self)

        let container = input.withUnsafeBytes { buffer in
            var pointer = buffer.bindMemory(to: UInt8.self).baseAddress
            return decode(nil, &pointer, buffer.count)
        }
        guard let container else { throw SigningIdentity.invalidPKCS12 }
        defer { freeContainer(container) }
        var key: OpaquePointer?
        var certificate: OpaquePointer?
        defer {
            if let key { freeKey(key) }
            if let certificate { freeCertificate(certificate) }
        }
        let parsed = password.withCString { parse(container, $0, &key, &certificate, nil) }
        guard parsed == 1, let key, let certificate, checkKey(certificate, key) == 1,
              let pkcs8 = convert(key) else { throw SigningIdentity.invalidPKCS12 }
        defer { freePKCS8(pkcs8) }
        let encoded = try serialize(pkcs8, with: encodeKey)
        let pem = "-----BEGIN PRIVATE KEY-----\n" +
            encoded.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]) +
            "\n-----END PRIVATE KEY-----\n"
        return .init(key_pem: Data(pem.utf8), cert_der: try serialize(certificate, with: encodeCertificate))
    }

    private func serialize(_ object: OpaquePointer, with encode: Encode) throws -> Data {
        let size = encode(object, nil)
        guard size > 0, size <= 1_048_576 else { throw SigningIdentity.invalidPKCS12 }
        var output = Data(count: Int(size))
        let written = output.withUnsafeMutableBytes { buffer in
            var pointer = buffer.bindMemory(to: UInt8.self).baseAddress
            return encode(object, &pointer)
        }
        guard written == size else { throw SigningIdentity.invalidPKCS12 }
        return output
    }

    private func symbol<T>(_ name: String, _ type: T.Type) throws -> T {
        guard let address = dlsym(handle, name) else { throw SigningIdentity.invalidPKCS12 }
        return unsafeBitCast(address, to: type)
    }
}
