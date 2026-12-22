import Foundation
import Security

public final class AppleProvisioning {
    public struct MissingSigningKey: LocalizedError {
        // Local library status. No certificate request has been sent to Apple.
        public static let code = -7460
        public static let message = "Chưa có khóa ký phù hợp. Mở Tài khoản Apple → Quản lý chứng chỉ để khôi phục khóa hoặc xin chứng chỉ mới. Bạn cũng có thể nhập .p12."
        public var errorDescription: String? { Self.message }
    }

    public struct SigningIdentityRequired: LocalizedError {
        public static let code = 7460
        public static let message = "Apple từ chối cấp thêm chứng chỉ (mã 7460). Thử khôi phục từ Keychain cũ hoặc nhập file .p12 chứa khóa riêng."
        public var errorDescription: String? { Self.message }
    }

    public enum Step: Equatable, Sendable {
        case selectingAccount
        case checkingTeam
        case checkingCertificates
        case validatingSigningIdentity
        case checkingRegisteredDevice
        case registeringDevice
        case checkingAppID
        case registeringAppID
        case downloadingProfile
        case downloadingReplacementProfile
        case verifyingProfile
        case matchingProfile
    }

    public struct Assets: Sendable {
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
                throw EngineFailure("Thêm lại tài khoản Apple đã ký app này để gia hạn.")
            }
            knownEmail = email
        } else {
            knownEmail = expectedTeam.flatMap(account.accountForTeam)
        }
        guard let email = try knownEmail ?? account.activeEmail() else {
            throw EngineFailure("Đăng nhập Apple trước khi ký IPA.")
        }
        let team: String
        if let saved = teams[email], expectedTeam == nil || saved == expectedTeam { team = saved }
        else {
            progress(.checkingTeam)
            guard let first = try await account.signingTeam(email: email, expectedTeam: expectedTeam)?["teamId"] as? String else {
                if expectedTeam != nil {
                    throw EngineFailure("Tài khoản Apple này không còn quyền truy cập team đã ký app.")
                }
                throw EngineFailure("Không tìm thấy team phát triển của Apple.")
            }
            if expectedTeam == nil { teams[email] = first }
            team = first
        }
        if expectedTeam == nil { try account.rememberTeam(team, email: email) }
        progress(.checkingCertificates)
        let rows = try await account.listCertificates(team: team, email: email)
        progress(.validatingSigningIdentity)
        guard let record = try existingCertificate(team: team, email: email, rows: rows) else {
            throw MissingSigningKey()
        }
        let imported = record.imported
        let actualID = explicitBundleID ?? ((imported || bundleID.lowercased().hasSuffix("." + team.lowercased()))
            ? bundleID : bundleID + "." + team)
        try await registerDevice(udid, name: deviceName, team: team, email: email, progress: progress)
        let appID = try await registerApp(actualID, name: appName, team: team, email: email, progress: progress)
        return try await download(team: team, email: email, bundleID: actualID, appID: appID,
                                  udid: udid, material: record.material, imported: imported, progress: progress)
    }

    public func refreshProfile(_ previous: Assets, udid: String, progress: (Step) -> Void = { _ in }) async throws -> Assets {
        try await download(team: previous.team, email: previous.email, bundleID: previous.bundleID, appID: previous.appID,
                           udid: udid, material: previous.material, imported: previous.importedIdentity,
                           replacingProfile: true, progress: progress)
    }

    // Called after login to reconcile Apple's live certificates with Keychain (never requests a new cert).
    public func syncSigningIdentity(email: String) async throws -> (team: String, hasIdentity: Bool, message: String)? {
        guard let team = try await account.firstTeam(email: email), !team.isEmpty else { return nil }
        try account.rememberTeam(team, email: email)
        let rows = try await account.listCertificates(team: team, email: email)
        if try existingCertificate(team: team, email: email, rows: rows) != nil {
            return (team, true, "Đã xác minh chứng chỉ ký trong Keychain cho team \(team).")
        }
        if let legacy = try account.signingStore.legacy() {
            var records = try account.signingRecords(email: email)
            if let count = try? records.restoreLegacy(legacy, slug: EngineVault.accountSlug(email), team: team, rows: rows),
               count > 0 {
                try records.save(slug: EngineVault.accountSlug(email), store: account.signingStore)
                return (team, true, "Đã khôi phục \(count) chứng chỉ từ Keychain cũ và xác minh với Apple.")
            }
        }
        return (team, false, "Đã đăng nhập team \(team), nhưng chưa có khóa ký phù hợp trong Keychain. Mở Quản lý chứng chỉ để khôi phục, nhập .p12 hoặc xin chứng chỉ mới.")
    }

    // Signing and unattended renewal only reuse identities, including a CSR whose response was lost.
    func existingCertificate(team: String, email: String, rows: [[String: Any]]) throws -> SigningRecords.Record? {
        var records = try account.signingRecords(email: email)
        if let pending = records.pending[team] {
            let key = try SigningKey.privateKey(pending.pem)
            for row in rows {
                guard let der = CertificateReview.certificateData(row), let cert = SigningKey.certificate(der),
                      let serial = row["serialNumber"] as? String, !serial.isEmpty,
                      SigningKey.matches(key, cert) else { continue }
                let record = SigningRecords.Record(team: team, serial: serial, imported: false,
                                                   material: .init(key_pem: pending.pem, cert_der: der))
                guard record.matches(team: team, rows: rows) else { continue }
                records.insert(record)
                records.pending.removeValue(forKey: team)
                try records.save(slug: EngineVault.accountSlug(email), store: account.signingStore)
                return record
            }
        }
        return records.identities.first { $0.matches(team: team, rows: rows) }
    }

    public func recoverSigningIdentity(email: String, team: String, requestNew: Bool) async throws -> String {
        guard try account.activeEmail() == email, !team.isEmpty, try await account.firstTeam(email: email) == team else {
            throw EngineFailure("Tài khoản hoặc team đã thay đổi. Hãy tải lại danh sách.")
        }
        let slug = EngineVault.accountSlug(email)
        let rows = try await account.listCertificates(team: team, email: email)
        if !requestNew {
            guard let data = try account.signingStore.legacy() else {
                throw EngineFailure("Không tìm thấy kho Keychain cũ của MacLoadly.")
            }
            var records = try account.signingRecords(email: email)
            let count = try records.restoreLegacy(data, slug: slug, team: team, rows: rows)
            try records.save(slug: slug, store: account.signingStore)
            return "Đã khôi phục \(count) chứng chỉ từ kho cũ và xác minh với Apple."
        }
        if try existingCertificate(team: team, email: email, rows: rows) != nil {
            return "Đã có khóa khớp với chứng chỉ của Apple. Bạn có thể ký lại ngay."
        }
        var records = try account.signingRecords(email: email)
        let pending: SigningRecords.Pending
        if let previous = records.pending[team] {
            pending = previous
        } else {
            let generated = try SigningKey.newRequest(commonName: Self.machineName)
            pending = SigningRecords.Pending(request: generated.request, pem: generated.pem)
            records.pending[team] = pending
            // Persist before submitting. A transport failure does not tell us if Apple issued the cert.
            try records.save(slug: slug, store: account.signingStore)
        }
        try Task.checkCancellation()
        account.invalidateCertificateList(email: email)
        do {
            try await submitCSR(pending.request, machineID: UUID().uuidString, team: team, email: email)
        } catch let rejection as DeveloperRejection where rejection.code == SigningIdentityRequired.code ||
            rejection.reason.localizedCaseInsensitiveContains("already have a current") {
            throw SigningIdentityRequired()
        }
        let updated = try await account.listCertificates(team: team, email: email)
        guard try existingCertificate(team: team, email: email, rows: updated) != nil else {
            throw EngineFailure("Đã lưu khóa trong Keychain. Apple chưa trả về chứng chỉ khớp. Hãy thử ký lại sau.")
        }
        return "Đã lưu chứng chỉ mới và khóa riêng trong Keychain."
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
        throw EngineFailure("Apple chưa trả về App ID hợp lệ.")
    }

    private func download(team: String, email: String, bundleID: String, appID: String,
                          udid: String, material: SigningIdentity.Material, imported: Bool,
                          replacingProfile: Bool = false, progress: (Step) -> Void) async throws -> Assets {
        progress(replacingProfile ? .downloadingReplacementProfile : .downloadingProfile)
        let response = try await account.request("ios/downloadTeamProvisioningProfile.action", team: team,
                                                  parameters: ["appIdId": appID], email: email)
        guard let profile = (response["provisioningProfile"] as? [String: Any])?["encodedProfile"] as? Data else {
            throw EngineFailure("Apple chưa trả về provisioning profile.")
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
            throw EngineFailure("Provisioning profile không khớp thiết bị, team hoặc chứng chỉ ký.")
        }
        return Assets(team: team, bundleID: bundleID, expires: expiry, profileID: decoded["UUID"] as? String,
                      importedIdentity: imported, profile: profile, material: material, email: email, appID: appID)
    }

    private static func portalName(_ name: String) -> String {
        let cleaned = name.filter { $0.isLetter || $0.isNumber || $0 == " " }.trimmingCharacters(in: .whitespaces)
        return cleaned.isEmpty ? machineName : cleaned
    }
}
