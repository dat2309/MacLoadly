import Foundation
import XCTest
@testable import MacLoadly
@testable import MacLoadlyCore

final class RenewalSessionTests: XCTestCase {
    private let signer = "signer@example.invalid"
    private let other = "other@example.invalid"

    private final class TestStore: SigningStore {
        var items: [String: Data] = [:]
        var v1: Data?
        var failWrites = false
        func read(_ slug: String) -> Data? { items[slug] }
        func write(_ data: Data?, for slug: String) throws {
            if failWrites { throw EngineFailure("Simulated Keychain failure") }
            items[slug] = data
        }
        func legacy() -> Data? { v1 }
    }

    private func makeAccount(vault: EngineVault, signingStore: SigningStore = TestStore(), developer: @escaping (DeveloperPortal.Command) async throws -> DeveloperPortal.Result) throws -> AppleAccount {
        for (email, token) in [(signer, "expired"), (other, "valid")] {
            try vault.writeJSON(["email": email, "adsid": "123", "auth_token": token, "team_id": "TEAM"],
                                to: "session/accounts/\(EngineVault.accountSlug(email)).json")
        }
        return AppleAccount(vault: vault, signingStore: signingStore, fetchAnisette: { _, _ in
            .init(fetched: .init(headers: [:], client_info: "test", user_agent: "test"), provisioned: nil, error: nil)
        }, authenticate: { command in
            switch command.operation {
            case .authenticate:
                if command.password == "wrong" { throw EngineFailure("Invalid password") }
                return .init(payload: try AppleAccount.plist(["adsid": "123"]))
            case .appToken: return .init(payload: try AppleAccount.plist(["token": "fresh"]))
            }
        }, verify: { _ in XCTFail("Unexpected verification"); return .init() }, developer: developer)
    }

    func testExpiredSessionIsRejectedOnceAcrossAppsAndOtherAccountStillWorks() async throws {
        var tokens: [String] = []
        let portal = DeveloperPortal { request in
            let token = try XCTUnwrap(request.headers["X-Apple-GS-Token"])
            tokens.append(token)
            let body: [String: Any] = token == "expired"
                ? ["resultCode": 1100, "userString": "Sensitive server detail"]
                : ["resultCode": 0, "teams": [["teamId": "TEAM"]]]
            return .init(status: 200, headers: [:], body: try AppleAccount.plist(body))
        }
        let account = try makeAccount(vault: EngineVault(), developer: portal.run)
        let provisioning = AppleProvisioning(account: account)
        for index in 0..<4 {
            do {
                _ = try await provisioning.prepare(bundleID: "test.app\(index)", expectedTeam: "TEAM",
                                                   expectedAccount: EngineVault.accountSlug(signer),
                                                   udid: "phone", deviceName: "test", appName: "test")
                XCTFail("Expected an expired session")
            } catch let error as AppleAccount.SessionExpired {
                XCTAssertTrue(error.localizedDescription.contains("Đăng nhập lại"))
                XCTAssertFalse(error.localizedDescription.contains("Sensitive"))
            }
        }
        let otherTeam = try await account.firstTeam(email: other)
        XCTAssertEqual(otherTeam, "TEAM")
        _ = try await account.login(email: signer, password: "test")
        let team = try await account.firstTeam(email: signer)
        XCTAssertEqual(team, "TEAM")
        XCTAssertEqual(tokens, ["expired", "valid", "fresh"])
    }

    func testOtherDeveloperRejectionsKeepTheirCode() async throws {
        let account = try makeAccount(vault: EngineVault()) { _ in
            .init(status: 200, resultCode: "7460", resultMessage: "certificate")
        }
        do {
            _ = try await account.firstTeam(email: signer)
            XCTFail("Expected a developer rejection")
        } catch let error as DeveloperRejection {
            XCTAssertEqual(error.code, 7460)
        }
    }

    func testBatchNeverRequestsCertificatesAndExplicitRecoveryHandlesLimit() async throws {
        var submissions: [String] = []
        let store = TestStore()
        let vault = EngineVault()
        let account = try makeAccount(vault: vault, signingStore: store) { command in
            switch command.endpoint {
            case "listTeams.action":
                return .init(status: 200, payload: try AppleAccount.plist(["teams": [["teamId": "TEAM"]]]))
            case "ios/listAllDevelopmentCerts.action":
                return .init(status: 200, payload: try AppleAccount.plist(["certificates": []]))
            case "ios/submitDevelopmentCSR.action":
                submissions.append(command.token)
                return .init(status: 200, resultCode: "7460")
            default:
                XCTFail("Unexpected operation \(command.endpoint)")
                return .init(status: 500)
            }
        }
        let provisioning = AppleProvisioning(account: account)
        for email in [signer, signer, other] {
            do {
                _ = try await provisioning.prepare(bundleID: "test.app", expectedTeam: "TEAM",
                                                   expectedAccount: EngineVault.accountSlug(email),
                                                   udid: "phone", deviceName: "test", appName: "test")
                XCTFail("Expected a missing signing key")
            } catch is AppleProvisioning.MissingSigningKey {}
        }
        XCTAssertTrue(submissions.isEmpty)
        XCTAssertTrue(store.items.isEmpty)
        try account.select(email: signer)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let backend = NativeBackend(root: root, resources: root, vault: vault, bonjour: [], account: account)
        var fields: [String: Any] = ["action": "request_certificate", "team": "TEAM", "email": signer]
        do {
            _ = try await backend.run(fields)
            XCTFail("Missing confirmation")
        } catch is EngineFailure {}
        XCTAssertTrue(submissions.isEmpty)
        fields["confirmed"] = true
        store.failWrites = true
        do {
            _ = try await backend.run(fields)
            XCTFail("Key must persist before submission")
        } catch is EngineFailure {}
        XCTAssertTrue(submissions.isEmpty)
        store.failWrites = false
        do {
            _ = try await backend.run(fields)
            XCTFail("Expected a certificate limit")
        } catch is AppleProvisioning.SigningIdentityRequired {}
        XCTAssertEqual(submissions, ["expired"])
    }

    private func fixture(_ pem: Data) throws -> SigningIdentity.Material {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        process.arguments = ["req", "-x509", "-new", "-key", "/dev/stdin", "-subj", "/CN=Mock Signing/OU=TEAM",
                             "-days", "2", "-outform", "DER"]
        let input = Pipe()
        let output = Pipe()
        process.standardInput = input
        process.standardOutput = output
        try process.run()
        try input.fileHandleForWriting.write(contentsOf: pem)
        try input.fileHandleForWriting.close()
        let der = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0)
        return .init(key_pem: pem, cert_der: der)
    }

    func testRestoreDeduplicatesLiveCertificateAndSurvivesLogout() async throws {
        let store = TestStore()
        let slug = EngineVault.accountSlug(signer)
        let material = try fixture(SigningKey.newRequest(commonName: "test").pem)
        let p12 = try material.export(password: "EmLoad")
        let original = try AppleAccount.plist(["certificates": [["serialNumber": "42", "certContent": material.cert_der]]])
        let legacy: [String: Any] = ["version": 1, "items": [
            "signing/\(slug)/certificate.json": ["data": try JSONEncoder().encode(material).base64EncodedString()],
            "signing/\(slug)/identity.p12": ["data": p12.base64EncodedString()],
            "session/accounts/\(slug).json": ["data": Data("never copy".utf8).base64EncodedString()]]]
        store.v1 = try JSONSerialization.data(withJSONObject: legacy)
        let source = store.v1
        var listed = false
        let account = try makeAccount(vault: EngineVault(), signingStore: store) { command in
            switch command.endpoint {
            case "listTeams.action":
                return .init(status: 200, payload: try AppleAccount.plist(["teams": [["teamId": "TEAM"]]]))
            case "ios/listAllDevelopmentCerts.action":
                return .init(status: 200, payload: try listed ? original : AppleAccount.plist(["certificates": []]))
            default:
                XCTFail("Unexpected operation \(command.endpoint)")
                return .init(status: 500)
            }
        }
        try account.select(email: signer)
        let provisioning = AppleProvisioning(account: account)
        do {
            _ = try await provisioning.recoverSigningIdentity(email: signer, team: "TEAM", requestNew: false)
            XCTFail("Unlisted identity must not be restored")
        } catch is EngineFailure {}
        XCTAssertTrue(store.items.isEmpty)
        listed = true
        _ = try await provisioning.recoverSigningIdentity(email: signer, team: "TEAM", requestNew: false)
        _ = try await provisioning.recoverSigningIdentity(email: signer, team: "TEAM", requestNew: true)
        XCTAssertEqual(store.v1, source)
        let records = try account.signingRecords(email: signer)
        XCTAssertEqual(records.identities.count, 1)
        XCTAssertTrue(try account.signingRecords(email: other).identities.isEmpty)
        let record = try XCTUnwrap(records.identities.first)
        let rows: [[String: Any]] = [["serialNumber": "42", "certContent": material.cert_der]]
        XCTAssertFalse(record.matches(team: "OTHER", rows: rows))
        XCTAssertFalse(record.matches(team: "TEAM", rows: [["serialNumber": "42", "certContent": Data()]]))
        XCTAssertTrue(record.matches(team: "TEAM", rows: rows))
        let path = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".p12")
        defer { try? FileManager.default.removeItem(at: path) }
        try account.manageLocalIdentity(email: signer, fingerprint: record.fingerprint, deleting: false,
                                        destination: path, password: "backup")
        let exported = try Data(contentsOf: path)
        XCTAssertEqual(try SigningIdentity.decodePKCS12(exported, password: "backup").cert_der, material.cert_der)
        XCTAssertThrowsError(try SigningIdentity.decodePKCS12(exported, password: "wrong"))
        XCTAssertThrowsError(try account.manageLocalIdentity(email: signer, fingerprint: record.fingerprint,
                                                            deleting: false, destination: path, password: "again"))
        try account.logout()
        try account.logout()
        XCTAssertNil(try account.activeEmail())
        let reopened = try makeAccount(vault: EngineVault(), signingStore: store) { _ in
            XCTFail("Local operations should not contact Apple")
            return .init(status: 500)
        }
        try reopened.select(email: signer)
        XCTAssertEqual(try reopened.signingRecords(email: signer).identities.first?.fingerprint, record.fingerprint)
        XCTAssertThrowsError(try reopened.manageLocalIdentity(email: other, fingerprint: record.fingerprint, deleting: true))
        try reopened.manageLocalIdentity(email: signer, fingerprint: record.fingerprint, deleting: true)
        XCTAssertTrue(store.items.isEmpty)
        XCTAssertEqual(store.v1, source)
        _ = try await account.login(email: signer, password: "test")
        _ = try await SigningIdentity.importFile(path, password: "backup", account: account)
        let imported = try XCTUnwrap(account.signingRecords(email: signer).identities.first)
        XCTAssertTrue(imported.imported)
        XCTAssertTrue(imported.matches(team: "TEAM", rows: rows))
        XCTAssertEqual(try SigningIdentity.decodePKCS12(imported.material.export(password: "new-pass"),
                                                        password: "new-pass").cert_der, material.cert_der)
    }

    func testPendingKeyRecoveredAfterSubmissionTimeout() async throws {
        let store = TestStore()
        var attempts = 0
        let account = try makeAccount(vault: EngineVault(), signingStore: store) { command in
            switch command.endpoint {
            case "listTeams.action":
                return .init(status: 200, payload: try AppleAccount.plist(["teams": [["teamId": "TEAM"]]]))
            case "ios/listAllDevelopmentCerts.action":
                return .init(status: 200, payload: try AppleAccount.plist(["certificates": []]))
            case "ios/submitDevelopmentCSR.action":
                attempts += 1
                XCTAssertFalse(store.items.isEmpty)
                throw URLError(.timedOut)
            default:
                XCTFail("Unexpected request")
                return .init(status: 500)
            }
        }
        try account.select(email: signer)
        do {
            _ = try await AppleProvisioning(account: account).recoverSigningIdentity(email: signer, team: "TEAM", requestNew: true)
            XCTFail("Expected a timeout")
        } catch is URLError {}
        let pending = try XCTUnwrap(account.signingRecords(email: signer).pending["TEAM"])
        let material = try fixture(pending.pem)
        let rows: [[String: Any]] = [["serialNumber": "123", "certContent": material.cert_der]]
        let saved = try AppleProvisioning(account: account).existingCertificate(team: "TEAM", email: signer, rows: rows)
        XCTAssertEqual(saved?.material.cert_der, material.cert_der)
        XCTAssertTrue(try account.signingRecords(email: signer).pending.isEmpty)
        XCTAssertEqual(attempts, 1)
    }

    func testSessionMigrationBeforeLogoutKeepsOriginalOnWriteFailure() throws {
        let vault = EngineVault()
        let store = TestStore()
        let account = try makeAccount(vault: vault, signingStore: store) { _ in
            XCTFail("Unexpected network request")
            return .init(status: 500)
        }
        try account.select(email: signer)
        let material = try fixture(SigningKey.newRequest(commonName: "test").pem)
        let path = SigningIdentity.path(EngineVault.accountSlug(signer))
        let identity = SigningIdentity(team: "TEAM", serial: "42", key_pem: material.key_pem, cert_der: material.cert_der)
        let data = try JSONEncoder().encode(identity)
        vault.write(data, to: path)
        store.failWrites = true
        XCTAssertThrowsError(try account.logout())
        XCTAssertEqual(try vault.read(path), data)
        store.failWrites = false
        try account.logout()
        XCTAssertNil(try vault.read(path))
        XCTAssertEqual(try account.signingRecords(email: signer).identities.first?.imported, true)
    }

    func testIdentityImportOnlyClearsSigningFailuresForMatchingTeamAndAccount() throws {
        XCTAssertTrue(ManagedApp.isSigningError(code: AppleProvisioning.MissingSigningKey.code, message: nil))
        XCTAssertNotEqual(AppleProvisioning.MissingSigningKey.code, AppleProvisioning.SigningIdentityRequired.code)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = LibraryStore(root: root)
        let apps: [[String: Any]] = (0..<5).map { index in
            var app: [String: Any] = [
                "id": "\(index)", "bundle_id": "test.\(index)", "udid": "phone", "enabled": true,
                "signing_account": EngineVault.accountSlug(index == 2 ? other : signer),
                "team_id": index == 3 ? "OTHER" : "TEAM", "last_success": "2026-12-20",
                "last_error": "Apple đã có chứng chỉ Development đang dùng. Nhập file .p12 của chứng chỉ vào phiên MacLoadly để ký tiếp.",
                "failures": 2, "retry_after": "2026-12-22"
            ]
            if index == 1 { app["last_error_code"] = 7460; app["last_error"] = "signing" }
            if index == 4 { app["last_error_code"] = 1100; app["last_error"] = "session" }
            return app
        }
        var state: [String: Any] = ["automatic": true, "apps": apps]
        let contents = try store.saveLocked(state)
        XCTAssertEqual(contents.apps.map(\.needsSigningIdentity), [true, true, true, true, false])
        try store.clearResolvedErrors(.signingIdentity(team: "TEAM"), for: signer, in: &state)
        let updated = try XCTUnwrap(store.readLocked()["apps"] as? [[String: Any]])
        XCTAssertEqual(state["apps"] as? NSArray, updated as NSArray)
        for index in 0..<2 {
            XCTAssertEqual(updated[index]["last_success"] as? String, "2026-12-20")
            XCTAssertEqual(updated[index]["last_error"] as? String, "")
            XCTAssertNil(updated[index]["last_error_code"])
            XCTAssertEqual(updated[index]["failures"] as? Int, 0)
            XCTAssertTrue(updated[index]["retry_after"] is NSNull)
        }
        XCTAssertEqual(Array(updated.dropFirst(2)) as NSArray, Array(apps.dropFirst(2)) as NSArray)
    }

    func testReauthenticationClearsOnlyMatchingSessionFailuresAndPreservesSigningData() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let vault = EngineVault()
        let account = try makeAccount(vault: vault) { _ in XCTFail("Unexpected developer request"); return .init(status: 500) }
        try account.select(email: other)
        let keyPath = "signing/\(EngineVault.accountSlug(signer))/certificate.json"
        vault.write(Data("signing material".utf8), to: keyPath)
        let store = LibraryStore(root: root)
        let apps: [[String: Any]] = (0..<4).map { index in
            var app: [String: Any] = [
                "id": "\(index)", "bundle_id": "test.\(index)", "udid": "phone", "enabled": true,
                "signing_account": EngineVault.accountSlug(index == 2 ? other : signer),
                "last_success": "2026-01-01", "expires_at": "2026-01-08",
                "last_error": "Apple từ chối yêu cầu developer (mã 1100). Kiểm tra quyền của tài khoản và giới hạn thiết bị, App ID hoặc chứng chỉ.",
                "failures": 3, "retry_after": "2026-01-09"
            ]
            if index == 1 { app["last_error_code"] = 1100; app["last_error"] = "session" }
            if index == 3 { app["last_error"] = "Apple từ chối yêu cầu developer (mã 7460)." }
            return app
        }
        let contents = try store.saveLocked(["automatic": true, "apps": apps])
        XCTAssertEqual(contents.apps.map(\.needsAppleLogin), [true, true, true, false])
        let backend = NativeBackend(root: root, resources: root, vault: vault, bonjour: [], account: account)
        var fields: [String: Any] = ["action": "login", "email": signer, "password": "wrong", "reauthenticate": true]
        do {
            _ = try await backend.run(fields)
            XCTFail("Expected authentication failure")
        } catch is EngineFailure {}
        XCTAssertEqual(try store.readLocked()["apps"] as? NSArray, apps as NSArray)
        fields["password"] = "test"
        _ = try await backend.run(fields)
        XCTAssertEqual(try account.activeEmail(), other)
        XCTAssertEqual(try vault.read(keyPath), Data("signing material".utf8))
        let updated = try XCTUnwrap(store.readLocked()["apps"] as? [[String: Any]])
        for index in apps.indices {
            var expected = apps[index]
            if index < 2 {
                expected.removeValue(forKey: "last_error_code")
                expected["last_error"] = ""
                expected["failures"] = 0
                expected["retry_after"] = NSNull()
            }
            XCTAssertEqual(updated[index] as NSDictionary, expected as NSDictionary)
        }
    }
}
