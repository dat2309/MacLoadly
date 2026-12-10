import Foundation
import Security

public final class AppleProvisioning {
    public struct Assets {
        public let team: String
        public let bundleID: String
        public let expires: Date
        public let profileID: String?
        public let importedIdentity: Bool
        let profile: Data
        let material: SigningIdentity.Material
        fileprivate let email: String
        fileprivate let appID: String
    }

    private struct CachedCertificate: Codable {
        let serial: String
        let key_pem: Data
        let cert_der: Data
        var material: SigningIdentity.Material { .init(key_pem: key_pem, cert_der: cert_der) }
    }

    private static let machineName = "EmLoad" // Keep the original machine slot and certificate ownership rules.
    private let account: AppleAccount
    private var teams: [String: String] = [:]

    public init(account: AppleAccount) { self.account = account }

    public func prepare(bundleID: String, explicitBundleID: String? = nil, expectedTeam: String? = nil,
                        udid: String, deviceName: String, appName: String) async throws -> Assets {
        let knownEmail = expectedTeam.flatMap(account.accountForTeam)
        guard let email = try knownEmail ?? account.activeEmail() else {
            throw EngineFailure("[E_AUTH_REQUIRED] Đăng nhập Apple trước khi ký IPA.")
        }
        let team: String
        if let saved = teams[email] { team = saved }
        else {
            guard let first = try await account.firstTeam(email: email), !first.isEmpty else {
                throw EngineFailure("[E_CERT_TEAM] Không tìm thấy team phát triển của Apple.")
            }
            teams[email] = first
            team = first
        }
        guard expectedTeam == nil || team == expectedTeam else {
            throw EngineFailure("[E_REFRESH_TEAM] Đăng nhập Apple ID đã ký app trước đây để gia hạn đúng team.")
        }
        try account.rememberTeam(team, email: email)
        let imported = SigningIdentity.hasImported(email: email, vault: account.vault)
        let actualID = explicitBundleID ?? ((imported || bundleID.lowercased().hasSuffix("." + team.lowercased()))
            ? bundleID : bundleID + "." + team)
        let material = try await certificate(team: team, email: email)
        try await registerDevice(udid, name: deviceName, team: team, email: email)
        let appID = try await registerApp(actualID, name: appName, team: team, email: email)
        return try await download(team: team, email: email, bundleID: actualID, appID: appID,
                                  udid: udid, material: material, imported: imported)
    }

    public func refreshProfile(_ previous: Assets, udid: String) async throws -> Assets {
        try await download(team: previous.team, email: previous.email, bundleID: previous.bundleID, appID: previous.appID,
                           udid: udid, material: previous.material, imported: previous.importedIdentity)
    }

    private func certificate(team: String, email: String) async throws -> SigningIdentity.Material {
        let vault = account.vault
        let slug = EngineVault.accountSlug(email)
        let cache = "signing/\(slug)/certificate.json"
        let server = try await account.listCertificates(team: team, email: email)
        if let imported = try vault.read(SigningIdentity.path(slug)) {
            let identity = try JSONDecoder().decode(SigningIdentity.self, from: imported)
            try identity.validate(team: team, certificates: AppleAccount.plist(server))
            return .init(key_pem: identity.key_pem, cert_der: identity.cert_der)
        }
        if let data = try vault.read(cache) {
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
        if let old = try vault.read("signing/\(slug)/identity.p12"),
           let recovered = try? SigningIdentity.decodePKCS12(old, password: Self.machineName),
           let row = server.first(where: { CertificateReview.certificateData($0) == recovered.cert_der }),
           let serial = row["serialNumber"] as? String {
            vault.write(try JSONEncoder().encode(CachedCertificate(serial: serial, key_pem: recovered.key_pem,
                                                                   cert_der: recovered.cert_der)), to: cache)
            return recovered
        }
        let generated = try SigningKey.newRequest()
        let requestID = UUID().uuidString
        do {
            try await submitCSR(generated.request, machineID: requestID, team: team, email: email)
        } catch let rejection as DeveloperRejection where rejection.code == 7460 ||
            rejection.reason.localizedCaseInsensitiveContains("already have a current") {
            // Apple can take a moment to retire a slot. Only the original
            // engine-owned machine name participates in this recovery.
            let current = try await account.listCertificates(team: team, email: email)
            for row in current where row["machineName"] as? String == Self.machineName {
                guard let serial = row["serialNumber"] as? String, !serial.isEmpty else { continue }
                _ = try await account.request("ios/revokeDevelopmentCert.action", team: team,
                                              parameters: ["serialNumber": serial], email: email)
            }
            try await Task.sleep(nanoseconds: 2_000_000_000)
            try await submitCSR(generated.request, machineID: requestID, team: team, email: email)
        }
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

    private func registerDevice(_ udid: String, name: String, team: String, email: String) async throws {
        let target = RenewalPolicy.deviceKey(udid)
        let reply = try await account.request("ios/listDevices.action", team: team, email: email)
        if (reply["devices"] as? [[String: Any]])?.contains(where: {
            ($0["deviceNumber"] as? String).map(RenewalPolicy.deviceKey) == target
        }) == true { return }
        do {
            _ = try await account.request("ios/addDevice.action", team: team,
                                          parameters: ["deviceNumber": udid, "name": Self.portalName(name)], email: email)
        } catch let rejection as DeveloperRejection where rejection.reason.localizedCaseInsensitiveContains("already exist") {}
    }

    private func registerApp(_ bundle: String, name: String, team: String, email: String) async throws -> String {
        func list() async throws -> [String: Any]? {
            let reply = try await account.request("ios/listAppIds.action", team: team, email: email)
            return (reply["appIds"] as? [[String: Any]])?.first { $0["identifier"] as? String == bundle }
        }
        let app: [String: Any]
        if let registered = try await list() { app = registered }
        else {
            do {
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
                          udid: String, material: SigningIdentity.Material, imported: Bool) async throws -> Assets {
        let response = try await account.request("ios/downloadTeamProvisioningProfile.action", team: team,
                                                  parameters: ["appIdId": appID], email: email)
        guard let profile = (response["provisioningProfile"] as? [String: Any])?["encodedProfile"] as? Data else {
            throw EngineFailure("[E_SIGN_PROFILE] Apple chưa trả về provisioning profile.")
        }
        let decoded = try IPAInspection.verifiedProfile(profile)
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
