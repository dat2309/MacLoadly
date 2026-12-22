import Foundation

public final class AppleAccount {
    public struct SessionExpired: LocalizedError {
        public static let code = 1100
        public static let message = "Phiên Apple đã hết hạn hoặc không còn hợp lệ (mã 1100). Đăng nhập lại tài khoản đã ký app rồi thử lại."
        public var errorDescription: String? { Self.message }
    }

    public struct SavedAccount: Codable, Equatable, Identifiable, Sendable {
        public var id: String { email.lowercased() }
        public var hasTeamDetails: Bool { teamKind != nil }
        public let email: String
        public let teamID: String?
        public let teamKind: TeamKind?
        public let registeredDevices: [DeviceUsage]?
    }

    public enum TeamKind: String, Codable, Sendable {
        case personal, developer, unknown
    }

    public struct DeviceUsage: Codable, Equatable, Identifiable, Sendable {
        public var id: String { family ?? "" }
        public let family: String?
        public let count: Int
        public let limit: Int?
    }

    private static let pendingPath = "session/pending.json"
    private static let activePath = "session/active.json"
    private static let accountsPath = "session/accounts"
    private static let preferredPath = "anisette/preferred.json"
    private let server: AnisetteServer?

    public var preferredServer: AnisetteServer {
        if let server { return server }
        if let host = (try? vault.json(Self.preferredPath))?["host"] as? String,
           let saved = AnisetteServer(rawValue: host) { return saved }
        return .stikStore
    }

    let vault: EngineVault
    let signingStore: SigningStore
    private let fetchAnisette: (AnisetteServer, AnisetteClient.State?) async -> AnisetteClient.Result
    private let authenticate: (GrandSlamAuth.Command) async throws -> GrandSlamAuth.Result
    private let verify: (SecondFactor.Command) async -> SecondFactor.Result
    private let developer: (DeveloperPortal.Command) async throws -> DeveloperPortal.Result
    // One account client per backend operation, shared by all devices in a renewal batch.
    private var rejectedSessions: Set<String> = []

    public convenience init(vault: EngineVault, caBundle: URL, auditFile: URL, server: AnisetteServer? = nil) {
        let grandSlam = GrandSlamAuth(caBundle: caBundle, auditFile: auditFile)
        let secondFactor = SecondFactor(caBundle: caBundle, auditFile: auditFile)
        let portal = DeveloperPortal(caBundle: caBundle, auditFile: auditFile)
        self.init(vault: vault, server: server, fetchAnisette: { server, cached in
            await AnisetteClient(server: server, caBundle: caBundle, auditFile: auditFile).fetch(cached: cached)
        }, authenticate: grandSlam.run, verify: { await secondFactor.run($0) }, developer: portal.run)
    }

    init(vault: EngineVault, server: AnisetteServer? = nil, signingStore: SigningStore = KeychainSigningStore(),
         fetchAnisette: @escaping (AnisetteServer, AnisetteClient.State?) async -> AnisetteClient.Result,
         authenticate: @escaping (GrandSlamAuth.Command) async throws -> GrandSlamAuth.Result,
         verify: @escaping (SecondFactor.Command) async -> SecondFactor.Result,
         developer: @escaping (DeveloperPortal.Command) async throws -> DeveloperPortal.Result) {
        self.vault = vault
        self.signingStore = signingStore
        self.server = server
        self.fetchAnisette = fetchAnisette
        self.authenticate = authenticate
        self.verify = verify
        self.developer = developer
    }

    public func activeEmail() throws -> String? {
        if let email = (try? vault.json(Self.activePath))?["email"] as? String,
           vault.contains(Self.accountPath(email)) { return email }
        let accounts = knownAccounts()
        guard let email = accounts.first?["email"] as? String else { return nil }
        try select(email: email)
        return email
    }

    public func select(email: String) throws {
        let path = Self.accountPath(email)
        guard let stored = try vault.json(path), let email = stored["email"] as? String else {
            throw EngineFailure("Tài khoản này chưa đăng nhập trong MacLoadly.")
        }
        try vault.writeJSON(["email": email], to: Self.activePath)
    }

    public func logout() throws {
        guard let email = try activeEmail() else { return }
        let slug = EngineVault.accountSlug(email)
        if vault.contains(SigningIdentity.path(slug)) || vault.contains("signing/\(slug)/certificate.json") {
            _ = try signingRecords(email: email)
        }
        if knownAccounts().count == 1 {
            vault.removeAll()
            return
        }
        vault.remove(Self.accountPath(email))
        let folder = "signing/\(EngineVault.accountSlug(email))"
        for path in vault.files(under: folder) { vault.remove(path) }
        vault.remove(Self.pendingPath)
        vault.remove(Self.activePath)
        _ = try activeEmail()
    }

    public func savedAccounts() -> [SavedAccount] {
        knownAccounts().compactMap { state in
            guard let email = state["email"] as? String else { return nil }
            let details = (state["team_details"] as? [String: Any]).flatMap { details in
                (try? JSONSerialization.data(withJSONObject: details)).flatMap {
                    try? JSONDecoder().decode(SavedAccount.self, from: $0)
                }
            }
            let teamID = state["team_id"] as? String
            let matches = details?.teamID == teamID
            return SavedAccount(email: email, teamID: teamID, teamKind: matches ? details?.teamKind : nil,
                                registeredDevices: matches ? details?.registeredDevices : nil)
        }
    }

    public func refreshSavedAccounts(onlyMissing: Bool = false) async throws {
        for saved in savedAccounts() where !onlyMissing || !saved.hasTeamDetails {
            let email = saved.email
            guard var state = try vault.json(Self.accountPath(email)) else { continue }
            var details = SavedAccount(email: email, teamID: saved.teamID, teamKind: saved.teamKind,
                                       registeredDevices: nil)
            if let team = try? await signingTeam(email: email), let id = team["teamId"] as? String {
                let kind = Self.teamKind(team)
                let reply = try? await request("ios/listDevices.action", team: id, email: email)
                let usage = (reply?["devices"] as? [[String: Any]]).flatMap { Self.deviceUsage($0, kind: kind) }
                details = SavedAccount(email: email, teamID: id, teamKind: kind, registeredDevices: usage)
                state["team_id"] = id
            }
            state["team_details"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(details))
            try vault.writeJSON(state, to: Self.accountPath(email))
        }
    }

    public func login(email: String, password: String, code: String? = nil, phoneID: UInt32? = nil) async throws -> [String: Any] {
        let email = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard email.contains("@"), !password.isEmpty, password.unicodeScalars.count <= 8192 else {
            throw EngineFailure("Email hoặc mật khẩu chưa hợp lệ.")
        }
        if let code, !code.isEmpty {
            let code = code.trimmingCharacters(in: .whitespacesAndNewlines)
            let pending = try loadPending()
            let checked = try await verification(.checkCode, pending: pending, email: email, phoneID: phoneID, code: code)
            let headers = checked.needsVerification == true ? try await headers(using: pending?.server).fields : nil
            _ = try await verification(.verifyCode, pending: pending, email: email, phoneID: phoneID, code: code, headers: headers)
            return try await signIn(email: email, password: password, verified: true, pinned: pending?.server)
        }
        vault.remove(Self.pendingPath)
        return try await signIn(email: email, password: password, verified: false)
    }

    public func sendSMS(email: String, phoneID: UInt32?) async throws -> [String: Any] {
        let email = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let reserved = try await verification(.reserveSMS, pending: loadPending(), email: email, phoneID: phoneID)
        let reply = try await verification(.sendSMS, pending: reserved.pending, email: email,
                                           phoneID: phoneID, headers: headers(using: reserved.pending?.server).fields)
        return try Self.loginResponse(reply)
    }

    public func certificates(selection: [String: String]? = nil, forceReload: Bool = false) async throws -> [String: Any] {
        guard let email = try activeEmail() else {
            throw EngineFailure("Không tìm thấy tài khoản hoặc team phát triển.")
        }
        let cachePath = Self.certificateListPath(email)
        let savedTeam = try vault.json(Self.accountPath(email))?["team_id"] as? String
        if selection == nil, !forceReload, var cached = try? vault.json(cachePath),
           (cached["email"] as? String)?.caseInsensitiveCompare(email) == .orderedSame,
           let cachedTeam = cached["team"] as? String, savedTeam == nil || cachedTeam == savedTeam,
           cached["certificates"] is [[String: Any]] {
            cached["email"] = email
            return cached
        }
        // A failed revoke response can leave the result unknown until the next live listing.
        if selection != nil { vault.remove(cachePath) }
        guard let team = try await firstTeam(email: email) else {
            throw EngineFailure("Không tìm thấy tài khoản hoặc team phát triển.")
        }
        let records = try await listCertificates(team: team, email: email)
        let checked = selection.map {
            CertificateReview.Selection(email: $0["email"], team: $0["team"], serial: $0["serial"],
                                        fingerprint: $0["fingerprint"])
        }
        let result = try CertificateReview.review(.init(email: email, team: team, records: Self.plist(records),
                                                        selection: checked))
        if let serial = result.revokeSerial {
            _ = try await request("ios/revokeDevelopmentCert.action", team: team,
                                  parameters: ["serialNumber": serial], email: email)
        }
        var value = try JSONSerialization.jsonObject(with: JSONEncoder().encode(result)) as? [String: Any] ?? [:]
        value.removeValue(forKey: "revokeSerial")
        try rememberTeam(team, email: email)
        try vault.writeJSON(value, to: cachePath)
        return value
    }

    func firstTeam(email: String) async throws -> String? {
        try await signingTeam(email: email)?["teamId"] as? String
    }

    func signingTeam(email: String, expectedTeam: String? = nil) async throws -> [String: Any]? {
        let result = try await request("listTeams.action", email: email)
        let teams = (result["teams"] as? [[String: Any]] ?? []).filter {
            ($0["teamId"] as? String)?.isEmpty == false
        }
        if let expectedTeam {
            return teams.first { $0["teamId"] as? String == expectedTeam }
        }
        let saved = try vault.json(Self.accountPath(email))?["team_id"] as? String
        return teams.first { $0["teamId"] as? String == saved } ?? teams.first
    }

    func accountForTeam(_ team: String) -> String? {
        knownAccounts().first { $0["team_id"] as? String == team }?["email"] as? String
    }

    func email(forSigningAccount slug: String) -> String? {
        savedAccounts().first { EngineVault.accountSlug($0.email) == slug }?.email
    }

    func rememberTeam(_ team: String, email: String) throws {
        let path = Self.accountPath(email)
        guard var state = try vault.json(path), state["team_id"] as? String != team else { return }
        state["team_id"] = team
        try vault.writeJSON(state, to: path)
    }

    func listCertificates(team: String, email: String) async throws -> [[String: Any]] {
        let result = try await request("ios/listAllDevelopmentCerts.action", team: team, email: email)
        guard let records = result["certificates"] as? [[String: Any]] else {
            throw EngineFailure("Apple chưa trả về danh sách chứng chỉ hợp lệ. Hãy tải lại.")
        }
        return records
    }

    func invalidateCertificateList(email: String) {
        vault.remove(Self.certificateListPath(email))
    }

    private static func certificateListPath(_ email: String) -> String {
        "signing/\(EngineVault.accountSlug(email))/certificate-list.json"
    }

    public func validateStoredSession() throws {
        guard let email = try activeEmail() else {
            throw EngineFailure("Chưa đăng nhập Apple trong MacLoadly.")
        }
        _ = try developerCredentials(email: email)
    }

    private func developerCredentials(email: String) throws -> (adsid: String, token: String) {
        guard !rejectedSessions.contains(Self.accountPath(email)) else { throw SessionExpired() }
        guard let account = try vault.json(Self.accountPath(email)), let adsid = Self.identifier(account["adsid"]), !adsid.isEmpty,
              let token = account["auth_token"] as? String, !token.isEmpty else {
            throw EngineFailure("Phiên Apple thiếu thông tin xác thực. Đăng nhập lại trong MacLoadly.")
        }
        return (adsid, token)
    }

    func request(_ action: String, team: String? = nil, parameters: [String: Any]? = nil,
                 email: String) async throws -> [String: Any] {
        let credentials = try developerCredentials(email: email)
        let result = try await developer(.init(endpoint: action, teamID: team, adsid: credentials.adsid, token: credentials.token,
                                               headers: headers().fields, parameters: parameters.map(Self.plist)))
        if result.status >= 400 {
            throw EngineFailure("Dịch vụ trả lỗi HTTP \(result.status).")
        }
        if let code = result.resultCode {
            if Int(code) == SessionExpired.code {
                rejectedSessions.insert(Self.accountPath(email))
                throw SessionExpired()
            }
            throw DeveloperRejection(code: Int(code), reason: result.resultMessage ?? "")
        }
        guard let payload = result.payload else { throw Self.invalidSession }
        return try Self.dictionary(payload)
    }

    private func signIn(email: String, password: String, verified: Bool, pinned: AnisetteServer? = nil) async throws -> [String: Any] {
        func start(_ wire: LoginHeaders) async throws -> GrandSlamAuth.Result {
            try await authenticate(.init(operation: .authenticate, email: email, password: password,
                                         context: nil, headers: wire.fields, userAgent: wire.agent))
        }
        var wire = try await headers(using: pinned)
        let reply: GrandSlamAuth.Result
        do {
            reply = try await start(wire)
        } catch let failure as GrandSlamAuth.ServiceUnavailable where failure.step == .start {
            // Only restart before a password proof is sent. Never replay a proof, a code or a token request.
            let delay = failure.retryAfter ?? 3
            guard delay <= 5 else { throw failure }
            try await Task.sleep(for: .seconds(max(1, delay)))
            try Task.checkCancellation()
            wire = try await headers(using: pinned, excluding: wire.server)
            reply = try await start(wire)
        }
        let session = try Self.dictionary(reply.payload)
        if let challenge = reply.challenge {
            if verified {
                vault.remove(Self.pendingPath)
                throw EngineFailure("Apple đã nhận mã nhưng vẫn yêu cầu xác thực.")
            }
            let supported = ["trustedDeviceSecondaryAuth", "secondaryAuth"].contains(challenge)
            let pending = SecondFactor.Pending(email: email, adsid: Self.identifier(session["adsid"]) ?? "",
                                               idms: session["GsIdmsToken"] as? String ?? "",
                                               created_at: Date().timeIntervalSince1970, server: wire.server)
            if supported, pending.adsid.isEmpty || pending.idms.isEmpty { throw Self.invalidSession }
            let challengeHeaders = supported ? try await headers(using: wire.server).fields : nil
            let result = try await verification(.begin, pending: pending, challenge: challenge, headers: challengeHeaders)
            return try Self.loginResponse(result)
        }
        let token = try await authenticate(.init(operation: .appToken, email: nil, password: nil,
                                                 context: reply.payload, headers: wire.fields, userAgent: wire.agent))
        let details = try Self.dictionary(token.payload)
        guard let authToken = details["token"] as? String, !authToken.isEmpty,
              let adsid = Self.identifier(session["adsid"]) else { throw Self.invalidSession }
        let path = Self.accountPath(email)
        var stored: [String: Any] = ["email": email, "adsid": adsid, "auth_token": authToken]
        let previous = try? vault.json(path)
        stored["team_id"] = previous?["team_id"]
        stored["team_details"] = previous?["team_details"]
        stored["GsIdmsToken"] = session["GsIdmsToken"] as? String
        stored["auth_token_expiry"] = details["expiry"] as? NSNumber
        try vault.writeJSON(stored, to: path)
        rejectedSessions.remove(path)
        try vault.writeJSON(["email": email], to: Self.activePath)
        vault.remove(Self.pendingPath)
        return ["login_status": "authenticated"]
    }

    private func loadPending() throws -> SecondFactor.Pending? {
        guard var data = try vault.json(Self.pendingPath) else { return nil }
        data["created_at"] = data["created_at"] ?? vault.modified(Self.pendingPath)
        data["adsid"] = Self.identifier(data["adsid"])
        data["idms"] = Self.identifier(data["idms"])
        return try JSONDecoder().decode(SecondFactor.Pending.self, from: JSONSerialization.data(withJSONObject: data))
    }

    private func verification(_ action: SecondFactor.Command.Action, pending: SecondFactor.Pending? = nil,
                              email: String? = nil, challenge: String? = nil, phoneID: UInt32? = nil,
                              code: String? = nil, headers: [String: String]? = nil) async throws -> SecondFactor.Result {
        let result = await verify(.init(action: action, pending: pending, email: email, challenge: challenge,
                                        phoneID: phoneID, code: code, headers: headers))
        if result.clearPending == true { vault.remove(Self.pendingPath) }
        if let error = result.error { throw EngineFailure(error) }
        if let pending = result.pending { vault.write(try JSONEncoder().encode(pending), to: Self.pendingPath) }
        return result
    }

    private typealias LoginHeaders = (fields: [String: String], agent: String, server: AnisetteServer)

    private func headers(using pinned: AnisetteServer? = nil, excluding previous: AnisetteServer? = nil) async throws -> LoginHeaders {
        let first = preferredServer
        let candidates: [AnisetteServer]
        if let fixed = pinned ?? server {
            candidates = [fixed]
        } else {
            candidates = ([first] + AnisetteServer.allCases.filter { $0 != first }).filter { $0 != previous }
        }
        var failures: [String] = []
        for candidate in candidates {
            try Task.checkCancellation()
            let cache = try vault.read(candidate.cachePath).flatMap { data -> AnisetteClient.State? in
                let state = try JSONDecoder().decode(AnisetteClient.State.self, from: data)
                return state.belongs(to: candidate) ? state : nil
            }
            let result = await fetchAnisette(candidate, cache)
            try Task.checkCancellation()
            if var provisioned = result.provisioned {
                provisioned.server = candidate.endpoint
                vault.write(try JSONEncoder().encode(provisioned), to: candidate.cachePath)
            }
            if let signed = result.fetched {
                if server == nil, pinned == nil, candidate != first {
                    try vault.writeJSON(["host": candidate.rawValue], to: Self.preferredPath)
                }
                return loginHeaders(signed, server: candidate)
            }
            let message = result.error ?? "Không tạo được dữ liệu anisette."
            failures.append("\(candidate.name): \(message)")
            if !result.canTryAnotherServer { break }
        }
        throw EngineFailure(failures.joined(separator: "\n"))
    }

    private func loginHeaders(_ signed: AnisetteClient.Headers, server: AnisetteServer) -> LoginHeaders {
        var fields = signed.headers
        let zone = TimeZone.current
        let name = zone.abbreviation() ?? ""
        let offset = zone.secondsFromGMT()
        let offsetLabel = String(format: "GMT%@%02d:%02d", offset < 0 ? "-" : "+", abs(offset) / 3600, abs(offset) / 60 % 60)
        fields["X-Apple-I-TimeZone"] = !name.isEmpty && name.utf8.allSatisfy { $0 < 128 } ? name : offsetLabel
        let locale = Locale.current
        let tag = [locale.language.languageCode?.identifier, locale.region?.identifier].compactMap { $0 }.joined(separator: "_")
        fields["X-Apple-Locale"] = tag.range(of: #"^[a-z]{2,3}_[A-Z]{2}$"#, options: .regularExpression) == nil ? "en_US" : tag
        fields["X-MMe-Client-Info"] = signed.client_info
        return (fields, signed.user_agent, server)
    }

    private func knownAccounts() -> [[String: Any]] {
        vault.files(under: Self.accountsPath).filter { $0.hasSuffix(".json") }
            .compactMap { try? vault.json($0) }.filter { $0["email"] is String }
            .sorted { ($0["email"] as? String ?? "").lowercased() < ($1["email"] as? String ?? "").lowercased() }
    }

    static func teamKind(_ team: [String: Any]) -> TeamKind {
        let memberships = team["memberships"] as? [[String: Any]] ?? []
        let names = memberships.compactMap { ($0["name"] as? String)?.lowercased() }
        if names.contains(where: { $0.contains("developer program") && !$0.contains("free") }) {
            return .developer
        }
        if memberships.count == 1, names.contains(where: { $0.contains("free provisioning") }) {
            return .personal
        }
        if team["type"] as? String == "Company/Organization" { return .developer }
        let member = team["currentTeamMember"] as? [String: Any]
        if memberships.isEmpty, member?["roles"] as? [String] == ["XCODE_FREE_USER"] { return .personal }
        return .unknown
    }

    static func deviceUsage(_ devices: [[String: Any]], kind: TeamKind) -> [DeviceUsage]? {
        var families: [String: String] = [:]
        for device in devices {
            guard let id = (device["deviceNumber"] as? String).map(RenewalPolicy.deviceKey), !id.isEmpty else { return nil }
            if kind == .personal, (device["status"] as? String)?.lowercased() == "expired" { continue }
            let family = (device["deviceClass"] as? String)?.lowercased() ?? ""
            if families[id] == nil || !family.isEmpty { families[id] = family }
        }
        switch kind {
        case .personal:
            return [DeviceUsage(family: nil, count: families.count, limit: 3)]
        case .developer where !families.values.contains(""):
            return ["iPhone", "iPad"].map { family in
                DeviceUsage(family: family, count: families.values.filter { $0 == family.lowercased() }.count, limit: 100)
            }
        default:
            return [DeviceUsage(family: nil, count: families.count, limit: nil)]
        }
    }

    private static func accountPath(_ email: String) -> String {
        "\(accountsPath)/\(EngineVault.accountSlug(email)).json"
    }

    private static func identifier(_ value: Any?) -> String? {
        (value as? String) ?? (value as? NSNumber)?.stringValue
    }

    private static func loginResponse(_ result: SecondFactor.Result) throws -> [String: Any] {
        guard let status = result.status else { throw invalidSession }
        var reply: [String: Any] = ["login_status": status]
        reply["method"] = result.method
        reply["destination"] = result.destination
        reply["phones"] = result.phones?.map { ["id": $0.id, "label": $0.label] }
        return reply
    }

    private static let invalidSession = EngineFailure("Dữ liệu phiên Apple không hợp lệ.")

    static func plist(_ value: Any) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: value, format: .binary, options: 0)
    }

    static func dictionary(_ data: Data) throws -> [String: Any] {
        guard let value = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw invalidSession
        }
        return value
    }
}

struct DeveloperRejection: LocalizedError {
    let code: Int?
    let reason: String
    var errorDescription: String? {
        let suffix = code.map { " (mã \($0))" } ?? ""
        return "Apple từ chối yêu cầu developer\(suffix). Kiểm tra quyền của tài khoản và giới hạn thiết bị, App ID hoặc chứng chỉ."
    }
}
