import Foundation
import Security

public final class AppleProvisioning {
    public enum Step: Equatable, Sendable {
        case selectingAccount
        case checkingTeam
        case checkingCertificates
        case validatingSigningIdentity
        case generatingSigningKey
        case requestingCertificate
        case checkingIssuedCertificate
        case checkingRegisteredDevice
        case registeringDevice
        case checkingAppID
        case registeringAppID
        case downloadingProfile
        case downloadingReplacementProfile
        case verifyingProfile
        case matchingProfile
    }

    public struct Assets {
        public let team: String
        public let bundleID: String
        public let expires: Date
        public let profileID: String?
        public let importedIdentity: Bool
        let profile: Data
        let material: SigningIdentity.Material
        public let email: String
        fileprivate let appID: String
    }

    private struct CachedCertificate: Codable {
        let serial: String
        let key_pem: Data
        let cert_der: Data
        var material: SigningIdentity.Material { .init(key_pem: key_pem, cert_der: cert_der) }
    }

    static let machineName = "MacLoad"
    private let account: AppleAccount
    private var teams: [String: String] = [:]

    public init(account: AppleAccount) { self.account = account }

    public func prepare(bundleID: String, explicitBundleID: String? = nil, expectedTeam: String? = nil,
                        expectedAccount: String? = nil, udid: String, deviceName: String, appName: String,
                        progress: (Step) -> Void = { _ in }) async throws -> Assets {
        progress(.selectingAccount)
        let knownEmail: String?
        if let expectedAccount {
            guard let email = account.email(forSigningAccount: expectedAccount) else {
                throw EngineFailure("[E_AUTH_REQUIRED] Thêm lại tài khoản Apple đã ký app này để gia hạn.")
            }
            knownEmail = email
        } else {
            knownEmail = expectedTeam.flatMap(account.accountForTeam)
        }
        guard let email = try knownEmail ?? account.activeEmail() else {
            throw EngineFailure("[E_AUTH_REQUIRED] Đăng nhập Apple trước khi ký IPA.")
        }
        let team: String
        if let saved = teams[email], expectedTeam == nil || saved == expectedTeam { team = saved }
        else {
            progress(.checkingTeam)
            guard let first = try await account.signingTeam(email: email, expectedTeam: expectedTeam)?["teamId"] as? String else {
                if expectedTeam != nil {
                    throw EngineFailure("[E_REFRESH_TEAM] Tài khoản Apple này không còn quyền truy cập team đã ký app.")
                }
                throw EngineFailure("[E_CERT_TEAM] Không tìm thấy team phát triển của Apple.")
            }
            if expectedTeam == nil { teams[email] = first }
            team = first
        }
        if expectedTeam == nil { try account.rememberTeam(team, email: email) }
        let imported = SigningIdentity.hasImported(email: email, vault: account.vault)
        let actualID = explicitBundleID ?? ((imported || bundleID.lowercased().hasSuffix("." + team.lowercased()))
            ? bundleID : bundleID + "." + team)
        let material = try await certificate(team: team, email: email, progress: progress)
        try await registerDevice(udid, name: deviceName, team: team, email: email, progress: progress)
        let appID = try await registerApp(actualID, name: appName, team: team, email: email, progress: progress)
        return try await download(team: team, email: email, bundleID: actualID, appID: appID,
                                  udid: udid, material: material, imported: imported, progress: progress)
    }

    public func refreshProfile(_ previous: Assets, udid: String, progress: (Step) -> Void = { _ in }) async throws -> Assets {
        try await download(team: previous.team, email: previous.email, bundleID: previous.bundleID, appID: previous.appID,
                           udid: udid, material: previous.material, imported: previous.importedIdentity,
                           replacingProfile: true, progress: progress)
    }

    private func certificate(team: String, email: String, progress: (Step) -> Void) async throws -> SigningIdentity.Material {
        let vault = account.vault
        let slug = EngineVault.accountSlug(email)
        let cache = "signing/\(slug)/certificate.json"
        progress(.checkingCertificates)
        let server = try await account.listCertificates(team: team, email: email)
        if let imported = try vault.read(SigningIdentity.path(slug)) {
            progress(.validatingSigningIdentity)
            let identity = try JSONDecoder().decode(SigningIdentity.self, from: imported)
            try identity.validate(team: team, certificates: AppleAccount.plist(server))
            return .init(key_pem: identity.key_pem, cert_der: identity.cert_der)
        }
        if let data = try vault.read(cache) {
            progress(.validatingSigningIdentity)
            let record = try JSONDecoder().decode(CachedCertificate.self, from: data)
            if server.contains(where: { row in
                row["serialNumber"] as? String == record.serial
                    && CertificateReview.certificateData(row).map { $0 == record.cert_der } != false
            }),
               let cert = SigningKey.certificate(record.cert_der), let expiry = CertificateReview.expiration(cert), expiry > Date(),
               SigningKey.matches(try SigningKey.privateKey(record.key_pem), cert) {
                return record.material
            }
        }
        progress(.generatingSigningKey)
        let generated = try SigningKey.newRequest(commonName: Self.machineName)
        let requestID = UUID().uuidString
        do {
            progress(.requestingCertificate)
            account.invalidateCertificateList(email: email)
            try await submitCSR(generated.request, machineID: requestID, team: team, email: email)
        } catch let rejection as DeveloperRejection where rejection.code == 7460 ||
            rejection.reason.localizedCaseInsensitiveContains("already have a current") {
            throw EngineFailure("[E_CERT_LIMIT] Apple đã có chứng chỉ Development đang dùng. Nhập file .p12 của chứng chỉ vào phiên MacLoadly để ký tiếp.")
        }
        progress(.checkingIssuedCertificate)
        let updated = try await account.listCertificates(team: team, email: email)
        for row in updated {
            guard let der = CertificateReview.certificateData(row), let certificate = SigningKey.certificate(der),
                  let serial = row["serialNumber"] as? String, SigningKey.matches(generated.key, certificate) else { continue }
            let saved = CachedCertificate(serial: serial, key_pem: generated.pem, cert_der: der)
            vault.write(try JSONEncoder().encode(saved), to: cache)
            return saved.material
        }
        throw EngineFailure("[E_CERT_ISSUE] Apple chưa trả về chứng chỉ khớp với khóa MacLoadly vừa tạo.")
    }

    private func submitCSR(_ request: String, machineID: String, team: String, email: String) async throws {
        _ = try await account.request("ios/submitDevelopmentCSR.action", team: team,
                                      parameters: ["csrContent": request, "machineId": machineID, "machineName": Self.machineName],
                                      email: email)
    }

    private func registerDevice(_ udid: String, name: String, team: String, email: String,
                                progress: (Step) -> Void) async throws {
        let target = RenewalPolicy.deviceKey(udid)
        progress(.checkingRegisteredDevice)
        let reply = try await account.request("ios/listDevices.action", team: team, email: email)
        if (reply["devices"] as? [[String: Any]])?.contains(where: {
            ($0["deviceNumber"] as? String).map(RenewalPolicy.deviceKey) == target
        }) == true { return }
        do {
            progress(.registeringDevice)
            _ = try await account.request("ios/addDevice.action", team: team,
                                          parameters: ["deviceNumber": udid, "name": Self.portalName(name)], email: email)
        } catch let rejection as DeveloperRejection where rejection.reason.localizedCaseInsensitiveContains("already exist") {}
    }

    private func registerApp(_ bundle: String, name: String, team: String, email: String,
                             progress: (Step) -> Void) async throws -> String {
        func list() async throws -> [String: Any]? {
            progress(.checkingAppID)
            let reply = try await account.request("ios/listAppIds.action", team: team, email: email)
            return (reply["appIds"] as? [[String: Any]])?.first { $0["identifier"] as? String == bundle }
        }
        let app: [String: Any]
        if let registered = try await list() { app = registered }
        else {
            do {
                progress(.registeringAppID)
                let reply = try await account.request("ios/addAppId.action", team: team,
                                                      parameters: ["identifier": bundle, "name": Self.portalName(name)], email: email)
                app = reply["appId"] as? [String: Any] ?? [:]
            } catch let rejection as DeveloperRejection {
                guard let existing = try await list() else { throw rejection }
                app = existing
            }
        }
        for field in ["appIdId", "appIdPlatform", "identifier"] {
            if let identifier = app[field] as? String, !identifier.isEmpty { return identifier }
        }
        throw EngineFailure("[E_APP_ID] Apple chưa trả về App ID hợp lệ.")
    }

    private func download(team: String, email: String, bundleID: String, appID: String,
                          udid: String, material: SigningIdentity.Material, imported: Bool,
                          replacingProfile: Bool = false, progress: (Step) -> Void) async throws -> Assets {
        progress(replacingProfile ? .downloadingReplacementProfile : .downloadingProfile)
        let response = try await account.request("ios/downloadTeamProvisioningProfile.action", team: team,
                                                  parameters: ["appIdId": appID], email: email)
        guard let profile = (response["provisioningProfile"] as? [String: Any])?["encodedProfile"] as? Data else {
            throw EngineFailure("[E_SIGN_PROFILE] Apple chưa trả về provisioning profile.")
        }
        progress(.verifyingProfile)
        let decoded = try IPAInspection.verifiedProfile(profile)
        progress(.matchingProfile)
        guard let expiry = decoded["ExpirationDate"] as? Date, expiry > Date(),
              (decoded["TeamIdentifier"] as? [String])?.contains(team) == true,
              (decoded["DeveloperCertificates"] as? [Data])?.contains(material.cert_der) == true,
              (decoded["ProvisionedDevices"] as? [String])?.contains(where: {
                  RenewalPolicy.deviceKey($0) == RenewalPolicy.deviceKey(udid)
              }) == true else {
            throw EngineFailure("[E_SIGN_PROFILE] Provisioning profile không khớp thiết bị, team hoặc chứng chỉ ký.")
        }
        return Assets(team: team, bundleID: bundleID, expires: expiry, profileID: decoded["UUID"] as? String,
                      importedIdentity: imported, profile: profile, material: material, email: email, appID: appID)
    }

    private static func portalName(_ name: String) -> String {
        let cleaned = name.filter { $0.isLetter || $0.isNumber || $0 == " " }.trimmingCharacters(in: .whitespaces)
        return cleaned.isEmpty ? machineName : cleaned
    }
}
