import Foundation
import Security

enum SigningKey {
    static func privateKey(_ pem: Data) throws -> SecKey {
        // RSA keys exported by previous versions may use either PKCS#1 or PKCS#8.
        if let bytes = der(pem, label: "RSA PRIVATE KEY"), let key = create(bytes, type: kSecAttrKeyTypeRSA) {
            return key
        }
        if let bytes = der(pem, label: "PRIVATE KEY"),
           let fields = DER.children(bytes, tag: 0x30), fields.count == 3,
           fields[2].tag == 0x04 {
            if fields[1].value.starts(with: rsaOID), let key = create(fields[2].value, type: kSecAttrKeyTypeRSA) {
                return key
            }
            if fields[1].value.starts(with: ecOID), let key = ellipticCurveKey(fields[2].value) { return key }
        }
        if let bytes = der(pem, label: "EC PRIVATE KEY"), let key = ellipticCurveKey(bytes) { return key }
        var format = SecExternalFormat.formatUnknown
        var type = SecExternalItemType.itemTypePrivateKey
        var items: CFArray?
        if SecItemImport(pem as CFData, nil, &format, &type, [], nil, nil, &items) == errSecSuccess,
           let key = (items as? [SecKey])?.first { return key }
        throw EngineFailure("[E_SIGN_KEY] Không đọc được khóa riêng đã lưu.")
    }

    static func certificate(_ bytes: Data) -> SecCertificate? {
        let payload = der(bytes, label: "CERTIFICATE") ?? bytes
        return SecCertificateCreateWithData(nil, payload as CFData)
    }

    static func matches(_ key: SecKey, _ certificate: SecCertificate) -> Bool {
        guard let publicKey = SecKeyCopyPublicKey(key), let certificateKey = SecCertificateCopyKey(certificate),
              let a = SecKeyCopyExternalRepresentation(publicKey, nil),
              let b = SecKeyCopyExternalRepresentation(certificateKey, nil) else { return false }
        return a as Data == b as Data
    }

    static func newRequest(commonName: String) throws -> (request: String, key: SecKey, pem: Data) {
        let attributes = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048,
                          kSecAttrIsPermanent: false] as CFDictionary
        guard let key = SecKeyCreateRandomKey(attributes, nil), let publicKey = SecKeyCopyPublicKey(key),
              let privateData = SecKeyCopyExternalRepresentation(key, nil),
              let publicData = SecKeyCopyExternalRepresentation(publicKey, nil) else { throw requestError }
        let name = DER.wrap(0x30, DER.wrap(0x31, DER.wrap(0x30, Data([0x06, 0x03, 0x55, 0x04, 0x03])
            + DER.wrap(0x0c, Data(commonName.utf8)))))
        let subjectKey = DER.wrap(0x30, DER.wrap(0x30, rsaOID + Data([0x05, 0x00]))
            + DER.wrap(0x03, Data([0]) + (publicData as Data)))
        let body = DER.wrap(0x30, Data([0x02, 0x01, 0x00]) + name + subjectKey + Data([0xa0, 0x00]))
        let sha256RSA = Data([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00])
        guard let signature = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, body as CFData, nil) else {
            throw requestError
        }
        let request = DER.wrap(0x30, body + DER.wrap(0x30, sha256RSA) + DER.wrap(0x03, Data([0]) + (signature as Data)))
        return (pem(request, label: "CERTIFICATE REQUEST"), key, Data(pem(privateData as Data, label: "RSA PRIVATE KEY").utf8))
    }

    private static func ellipticCurveKey(_ bytes: Data) -> SecKey? {
        guard let fields = DER.children(bytes, tag: 0x30), fields.count >= 3, fields[1].tag == 0x04,
              let point = fields.first(where: { $0.tag == 0xa1 }),
              let bits = DER.children(point.value)?.first, bits.tag == 0x03, bits.value.first == 0,
              bits.value.dropFirst().first == 4 else { return nil }
        return create(Data(bits.value.dropFirst()) + fields[1].value, type: kSecAttrKeyTypeECSECPrimeRandom)
    }

    private static func create(_ bytes: Data, type: CFString) -> SecKey? {
        SecKeyCreateWithData(bytes as CFData, [kSecAttrKeyType: type, kSecAttrKeyClass: kSecAttrKeyClassPrivate] as CFDictionary, nil)
    }

    private static func der(_ pem: Data, label: String) -> Data? {
        guard let value = String(data: pem, encoding: .utf8),
              let start = value.range(of: "-----BEGIN \(label)-----"),
              let end = value.range(of: "-----END \(label)-----", range: start.upperBound..<value.endIndex) else { return nil }
        return Data(base64Encoded: String(value[start.upperBound..<end.lowerBound]), options: .ignoreUnknownCharacters)
    }

    private static func pem(_ bytes: Data, label: String) -> String {
        "-----BEGIN \(label)-----\n" +
            bytes.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]) +
            "\n-----END \(label)-----\n"
    }

    private static let rsaOID = Data([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])
    private static let ecOID = Data([0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01])
    private static let requestError = EngineFailure("[E_CERT_KEY] Không tạo được yêu cầu chứng chỉ.")
}

private enum DER {
    struct Field { let tag: UInt8; let value: Data }

    static func wrap(_ tag: UInt8, _ value: Data) -> Data {
        if value.count < 128 { return Data([tag, UInt8(value.count)]) + value }
        var count = value.count
        var bytes = [UInt8]()
        while count > 0 {
            bytes.append(UInt8(truncatingIfNeeded: count))
            count >>= 8
        }
        return Data([tag, 0x80 | UInt8(bytes.count)]) + Data(bytes.reversed()) + value
    }

    static func children(_ data: Data, tag: UInt8? = nil) -> [Field]? {
        var bytes = data[...]
        if let tag {
            guard let field = take(&bytes), field.tag == tag, bytes.isEmpty else { return nil }
            bytes = field.value[...]
        }
        var fields = [Field]()
        while !bytes.isEmpty {
            guard let field = take(&bytes) else { return nil }
            fields.append(field)
        }
        return fields
    }

    private static func take(_ bytes: inout Data.SubSequence) -> Field? {
        guard let tag = bytes.popFirst(), let length = bytes.popFirst() else { return nil }
        var count = Int(length)
        if count >= 128 {
            let size = count & 0x7f
            guard (1...4).contains(size), bytes.count >= size else { return nil }
            count = bytes.prefix(size).reduce(0) { ($0 << 8) + Int($1) }
            bytes = bytes.dropFirst(size)
        }
        guard bytes.count >= count else { return nil }
        let value = Data(bytes.prefix(count))
        bytes = bytes.dropFirst(count)
        return Field(tag: tag, value: value)
    }
}
