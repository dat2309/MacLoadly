import Darwin
import Foundation
import Security

struct CodeSignature {
    private typealias Signature = @convention(block) (CFData, UInt32, CFString) -> Unmanaged<CFData>?
    private typealias AddSignature = @convention(c) (UnsafeMutableRawPointer, SecStaticCode, UInt32, Signature,
                                                     UnsafeMutablePointer<Unmanaged<CFError>?>?) -> OSStatus
    private typealias Create = @convention(c) (CFDictionary, UInt32, UnsafeMutablePointer<UnsafeMutableRawPointer?>,
                                               UnsafeMutablePointer<Unmanaged<CFError>?>?) -> OSStatus
    private typealias AddChain = @convention(c) (UnsafeMutableRawPointer, CFArray,
                                                 UnsafeMutablePointer<Unmanaged<CFError>?>?) -> OSStatus
    private typealias CreateWithChain = @convention(c) (CFDictionary, CFArray, UInt32,
                                                         UnsafeMutablePointer<UnsafeMutableRawPointer?>,
                                                         UnsafeMutablePointer<Unmanaged<CFError>?>?) -> OSStatus

    let certificate: SecCertificate
    private let key: SecKey
    private let chain: CFArray

    init(pkcs12: Data, password: String, intermediate: Data?) throws {
        guard pkcs12.count <= 1_048_576 else { throw SigningIdentity.invalidPKCS12 }
        let privateKey: SecKey
        let leaf: SecCertificate
        var certificates = [SecCertificate]()
        if #available(macOS 15.0, *) {
            let options = [kSecImportExportPassphrase as String: password, kSecImportToMemoryOnly as String: true] as CFDictionary
            var items: CFArray?
            guard SecPKCS12Import(pkcs12 as CFData, options, &items) == errSecSuccess,
                  let imported = (items as? [[String: Any]])?.first,
                  let value = imported[kSecImportItemIdentity as String],
                  CFGetTypeID(value as CFTypeRef) == SecIdentityGetTypeID() else { throw SigningIdentity.invalidPKCS12 }
            let identity = value as! SecIdentity
            var importedKey: SecKey?
            var importedCertificate: SecCertificate?
            guard SecIdentityCopyPrivateKey(identity, &importedKey) == errSecSuccess, let importedKey,
                  SecIdentityCopyCertificate(identity, &importedCertificate) == errSecSuccess, let importedCertificate else {
                throw SigningIdentity.invalidPKCS12
            }
            privateKey = importedKey
            leaf = importedCertificate
            certificates = imported[kSecImportItemCertChain as String] as? [SecCertificate] ?? []
        } else {
            let material = try SigningIdentity.decodePKCS12(pkcs12, password: password)
            guard let decoded = SigningKey.certificate(material.cert_der) else {
                throw SigningIdentity.invalidPKCS12
            }
            privateKey = try SigningKey.privateKey(material.key_pem)
            leaf = decoded
        }
        try self.init(key: privateKey, certificate: leaf, certificates: certificates, intermediate: intermediate)
    }

    init(material: SigningIdentity.Material, intermediate: Data?) throws {
        let identity = try material.identity()
        var key: SecKey?
        var certificate: SecCertificate?
        guard SecIdentityCopyPrivateKey(identity, &key) == errSecSuccess, let key,
              SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess, let certificate else {
            throw EngineFailure("Không mở được danh tính ký.")
        }
        try self.init(key: key, certificate: certificate, certificates: [], intermediate: intermediate)
    }

    private init(key: SecKey, certificate: SecCertificate, certificates: [SecCertificate], intermediate: Data?) throws {
        guard SigningKey.matches(key, certificate) else {
            throw EngineFailure("Khóa riêng không khớp với chứng chỉ.")
        }
        self.key = key
        self.certificate = certificate
        var candidates = [certificate] + certificates
        if let intermediate, let issuer = SecCertificateCreateWithData(nil, intermediate as CFData) {
            candidates.append(issuer)
        }
        var trust: SecTrust?
        if SecTrustCreateWithCertificates(candidates as CFArray, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
           let trust, SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
           SecTrustEvaluateWithError(trust, nil), let verified = SecTrustCopyCertificateChain(trust) {
            chain = verified
        } else {
            // Static signing also supports fixture identities whose trust is
            // evaluated separately from the cryptographic signature.
            let leaf = SecCertificateCopyData(certificate) as Data
            chain = ([certificate] + certificates.filter { SecCertificateCopyData($0) as Data != leaf }) as CFArray
        }
    }

    func sign(_ file: URL, team: String, entitlements: [String: Any]? = nil) throws {
        guard let handle = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW | RTLD_LOCAL) else {
            throw Self.unavailable
        }
        defer { dlclose(handle) }
        guard let make = dlsym(handle, "SecCodeSignerRemoteCreate"),
              let add = dlsym(handle, "SecCodeSignerRemoteAddSignature") else { throw Self.unavailable }
        var options: [String: Any] = ["timestamp-required": false, "teamidentifier": team]
        if let entitlements {
            let xml = try PropertyListSerialization.data(fromPropertyList: entitlements, format: .xml, options: 0)
            var blob = Data([0xfa, 0xde, 0x71, 0x71])
            var length = UInt32(xml.count + 8).bigEndian
            withUnsafeBytes(of: &length) { blob.append(contentsOf: $0) }
            blob.append(xml)
            options["entitlements"] = blob
        }
        let flags: UInt32 = 1 << 9  // Generate the DER counterpart to the XML entitlement slot.
        var signer: UnsafeMutableRawPointer?
        defer { if let signer { Unmanaged<AnyObject>.fromOpaque(signer).release() } }
        // Newer Security.framework exposes chain insertion as a separate call.
        if let append = dlsym(handle, "SecCodeSignerRemoteAddCertificateChain") {
            try Self.check(unsafeBitCast(make, to: Create.self)(options as CFDictionary, flags, &signer, nil))
            guard let signer else { throw Self.unavailable }
            try Self.check(unsafeBitCast(append, to: AddChain.self)(signer, chain, nil))
        } else {
            try Self.check(unsafeBitCast(make, to: CreateWithChain.self)(options as CFDictionary, chain, flags, &signer, nil))
        }
        var code: SecStaticCode?
        try Self.check(SecStaticCodeCreateWithPath(file as CFURL, [], &code))
        guard let signer, let code else { throw Self.unavailable }
        let sign: Signature = { digest, _, algorithm in
            SecKeyCreateSignature(key, SecKeyAlgorithm(rawValue: algorithm), digest, nil).map(Unmanaged.passRetained)
        }
        try Self.check(unsafeBitCast(add, to: AddSignature.self)(signer, code, 0, sign, nil))
    }

    private static let unavailable = EngineFailure("macOS chưa cung cấp API ký cần thiết.")

    private static func check(_ status: OSStatus) throws {
        guard status == errSecSuccess else {
            throw EngineFailure("macOS không ký được mã của IPA (mã \(status)).")
        }
    }
}
