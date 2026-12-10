import CommonCrypto
import CryptoKit
import Darwin
import Foundation
import Security

// RFC 5054, 2048-bit group with SHA-256 and Apple's password preprocessing.
struct SecureRemotePassword {
    private static let groupHex = """
    AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A3
    7329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50E8
    083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B855F
    97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773BCA9
    7B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F8774854
    4523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6AF
    874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB694
    B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73
    """

    struct Proof {
        let client: Data
        private let server: Data
        private let key: Data

        fileprivate init(client: Data, server: Data, key: Data) {
            self.client = client
            self.server = server
            self.key = key
        }

        func verify(_ received: Data) throws -> Data {
            guard received.count == server.count else { throw SRPError.serverProof }
            var difference: UInt8 = 0
            for (left, right) in zip(received, server) { difference |= left ^ right }
            guard difference == 0 else { throw SRPError.serverProof }
            return key
        }
    }

    private let math: BigNumberLibrary
    private let modulus: BigNumber
    private let generator: BigNumber
    private let secret: BigNumber
    private let group: Data
    private let username: String
    let publicKey: Data

    init(username: String, testSecret: Data? = nil) throws {
        let groupDigits = Array(Self.groupHex.filter { !$0.isWhitespace })
        var modulusBytes = Data()
        for offset in stride(from: 0, to: groupDigits.count, by: 2) {
            modulusBytes.append(UInt8(String(groupDigits[offset..<offset + 2]), radix: 16)!)
        }
        let library = try BigNumberLibrary()
        let modulus = try library.number(modulusBytes)
        let generator = try library.number(Data([2]))
        var random = testSecret ?? Data(count: modulusBytes.count)
        if testSecret == nil {
            let generated = random.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }
            guard generated == errSecSuccess else { throw SRPError.randomness }
            random[0] |= 0x80
        }
        let clearRange = 0..<random.count
        defer { random.resetBytes(in: clearRange) }
        guard random.count == modulusBytes.count, random.contains(where: { $0 != 0 }) else { throw SRPError.challenge }
        let secret = try library.number(random)
        let ephemeral = try library.power(generator, secret, modulo: modulus)
        self.username = username
        math = library
        group = modulusBytes
        self.modulus = modulus
        self.generator = generator
        self.secret = secret
        publicKey = try ephemeral.bytes()
    }

    func respond(salt: Data, serverPublic: Data, password: String, rounds: UInt32, format: String) throws -> Proof {
        // The legacy engine hashes the integer encodings without leading zeroes
        // for M1/M2, and pads both ephemeral keys to the group width for u.
        let serverBytes = Data(serverPublic.drop(while: { $0 == 0 }))
        guard !serverBytes.isEmpty, serverBytes.count <= group.count else { throw SRPError.challenge }
        let server = try math.number(serverBytes)
        let zero = try math.number(Data([0]))
        let serverRemainder = try math.modularSubtract(server, zero, modulo: modulus)
        guard !serverRemainder.isZero else { throw SRPError.challenge }
        let scrambling = try math.number(hash(padded(publicKey) + padded(serverBytes)))
        guard !scrambling.isZero else { throw SRPError.challenge }

        var derived = try Self.derive(password: password, salt: salt, rounds: rounds, format: format)
        let clearRange = 0..<derived.count
        defer { derived.resetBytes(in: clearRange) }
        let x = try math.number(hash(salt + hash(Data([0x3A]) + derived)))
        let v = try math.power(generator, x, modulo: modulus)
        let paddedGenerator = padded(Data([2]))
        let k = try math.number(hash(group + paddedGenerator))
        let product = try math.modularMultiply(k, v, modulo: modulus)
        let base = try math.modularSubtract(server, product, modulo: modulus)
        guard !base.isZero else { throw SRPError.challenge }
        let exponent = try math.add(secret, math.multiply(scrambling, x))
        let shared = try math.power(base, exponent, modulo: modulus)
        let sessionKey = hash(try shared.bytes())
        let groupProof = Data(zip(hash(group), hash(paddedGenerator)).map { $0 ^ $1 })
        let client = hash(groupProof + hash(Data(username.utf8)) + salt + publicKey + serverBytes + sessionKey)
        let proof = hash(publicKey + client + sessionKey)
        return Proof(client: client, server: proof, key: sessionKey)
    }

    static func derive(password: String, salt: Data, rounds: UInt32, format: String) throws -> Data {
        guard rounds > 0, !salt.isEmpty else { throw SRPError.challenge }
        var input = hash(Data(password.utf8))
        switch format {
        case "s2k": break
        case "s2k_fo": input = Data(input.map { String(format: "%02x", $0) }.joined().utf8)
        default: throw SRPError.unsupported
        }
        let clearRange = 0..<input.count
        defer { input.resetBytes(in: clearRange) }
        var key = Data(count: 32)
        let status = input.withUnsafeBytes { passwordBytes in
            salt.withUnsafeBytes { saltBytes in
                key.withUnsafeMutableBytes { output in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBytes.baseAddress!.assumingMemoryBound(to: CChar.self), passwordBytes.count,
                        saltBytes.baseAddress!.assumingMemoryBound(to: UInt8.self), saltBytes.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), rounds,
                        output.baseAddress!.assumingMemoryBound(to: UInt8.self), output.count
                    )
                }
            }
        }
        guard status == kCCSuccess else { throw SRPError.challenge }
        return key
    }

    private func padded(_ value: Data) -> Data { Data(repeating: 0, count: group.count - value.count) + value }
}

private func hash(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

private final class BigNumber {
    let pointer: OpaquePointer
    let library: BigNumberLibrary

    init(_ pointer: OpaquePointer, library: BigNumberLibrary) {
        self.pointer = pointer
        self.library = library
    }

    deinit { library.clear(pointer) }

    var isZero: Bool { library.bits(pointer) == 0 }

    func bytes() throws -> Data {
        let count = Int((library.bits(pointer) + 7) / 8)
        guard count > 0 else { return Data() }
        var result = Data(count: count)
        let written = result.withUnsafeMutableBytes {
            library.export(pointer, $0.baseAddress!.assumingMemoryBound(to: UInt8.self))
        }
        guard written == count else { throw SRPError.arithmetic }
        return result
    }
}

// Use the fixed, versioned system LibreSSL ABI, including its constant-time
// modular exponentiation. No executable arguments or files contain SRP secrets.
private final class BigNumberLibrary {
    typealias Allocate = @convention(c) () -> OpaquePointer?
    typealias Release = @convention(c) (OpaquePointer) -> Void
    typealias Import = @convention(c) (UnsafePointer<UInt8>, Int32, OpaquePointer?) -> OpaquePointer?
    typealias Export = @convention(c) (OpaquePointer, UnsafeMutablePointer<UInt8>) -> Int32
    typealias Bits = @convention(c) (OpaquePointer) -> Int32
    typealias Power = @convention(c) (OpaquePointer, OpaquePointer, OpaquePointer, OpaquePointer, OpaquePointer, OpaquePointer?) -> Int32
    typealias ModularOperation = @convention(c) (OpaquePointer, OpaquePointer, OpaquePointer, OpaquePointer, OpaquePointer) -> Int32
    typealias Product = @convention(c) (OpaquePointer, OpaquePointer, OpaquePointer, OpaquePointer) -> Int32
    typealias Sum = @convention(c) (OpaquePointer, OpaquePointer, OpaquePointer) -> Int32

    private let handle: UnsafeMutableRawPointer
    private let context: OpaquePointer
    let clear: Release
    let export: Export
    let bits: Bits
    private let allocate: Allocate
    private let releaseContext: Release
    private let importNumber: Import
    private let exponentiate: Power
    private let modMultiply: ModularOperation
    private let modSubtract: ModularOperation
    private let product: Product
    private let sum: Sum

    init() throws {
        let paths = ["/usr/lib/libcrypto.46.dylib", "/usr/lib/libcrypto.44.dylib", "/usr/lib/libcrypto.35.dylib"]
        guard let opened = paths.lazy.compactMap({ dlopen($0, RTLD_NOW | RTLD_LOCAL) }).first else {
            throw SRPError.library
        }
        var loaded = false
        defer { if !loaded { dlclose(opened) } }
        func symbol<T>(_ name: String, _ type: T.Type) throws -> T {
            guard let pointer = dlsym(opened, name) else { throw SRPError.library }
            return unsafeBitCast(pointer, to: type)
        }
        allocate = try symbol("BN_new", Allocate.self)
        clear = try symbol("BN_clear_free", Release.self)
        export = try symbol("BN_bn2bin", Export.self)
        bits = try symbol("BN_num_bits", Bits.self)
        importNumber = try symbol("BN_bin2bn", Import.self)
        exponentiate = try symbol("BN_mod_exp_mont_consttime", Power.self)
        modMultiply = try symbol("BN_mod_mul", ModularOperation.self)
        modSubtract = try symbol("BN_mod_sub", ModularOperation.self)
        product = try symbol("BN_mul", Product.self)
        sum = try symbol("BN_add", Sum.self)
        releaseContext = try symbol("BN_CTX_free", Release.self)
        let makeContext = try symbol("BN_CTX_new", Allocate.self)
        guard let context = makeContext() else { throw SRPError.arithmetic }
        self.context = context
        handle = opened
        loaded = true
    }

    deinit {
        releaseContext(context)
        dlclose(handle)
    }

    func number(_ bytes: Data) throws -> BigNumber {
        guard !bytes.isEmpty, bytes.count <= Int(Int32.max), let pointer = bytes.withUnsafeBytes({
            importNumber($0.baseAddress!.assumingMemoryBound(to: UInt8.self), Int32($0.count), nil)
        }) else { throw SRPError.arithmetic }
        return BigNumber(pointer, library: self)
    }

    func power(_ base: BigNumber, _ exponent: BigNumber, modulo: BigNumber) throws -> BigNumber {
        try calculate { exponentiate($0, base.pointer, exponent.pointer, modulo.pointer, context, nil) }
    }

    func modularMultiply(_ first: BigNumber, _ second: BigNumber, modulo: BigNumber) throws -> BigNumber {
        try calculate { modMultiply($0, first.pointer, second.pointer, modulo.pointer, context) }
    }

    func modularSubtract(_ first: BigNumber, _ second: BigNumber, modulo: BigNumber) throws -> BigNumber {
        try calculate { modSubtract($0, first.pointer, second.pointer, modulo.pointer, context) }
    }

    func multiply(_ first: BigNumber, _ second: BigNumber) throws -> BigNumber {
        try calculate { product($0, first.pointer, second.pointer, context) }
    }

    func add(_ first: BigNumber, _ second: BigNumber) throws -> BigNumber {
        try calculate { sum($0, first.pointer, second.pointer) }
    }

    private func calculate(_ operation: (OpaquePointer) -> Int32) throws -> BigNumber {
        guard let raw = allocate() else { throw SRPError.arithmetic }
        let result = BigNumber(raw, library: self)
        guard operation(raw) == 1 else { throw SRPError.arithmetic }
        return result
    }
}

private enum SRPError: LocalizedError {
    case library, randomness, arithmetic, unsupported, challenge, serverProof

    var errorDescription: String? {
        switch self {
        case .library: return "[E_APPLE_SRP] Không mở được thư viện mã hóa hệ thống."
        case .randomness, .arithmetic: return "[E_APPLE_SRP] Không tính được khóa phiên Apple."
        case .unsupported: return "[E_APPLE_SRP] Apple yêu cầu giao thức SRP chưa được hỗ trợ."
        case .challenge: return "[E_APPLE_SRP] Thử thách SRP từ Apple không hợp lệ."
        case .serverProof: return "[E_APPLE_SRP] Không xác minh được bằng chứng phiên của máy chủ Apple."
        }
    }
}
