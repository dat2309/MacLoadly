import Foundation
import XCTest
@testable import MacLoadlyCore

final class AnisetteServerTests: XCTestCase {
    private let email = "test@example.invalid"

    func testConnectionCheckOnlyRequestsPublicClientInfo() async throws {
        for server in AnisetteServer.allCases {
            var requests = 0
            let client = AnisetteClient(server: server, request: { request in
                requests += 1
                XCTAssertEqual(request.url, server.endpoint + "/v3/client_info")
                XCTAssertEqual(request.method, "GET")
                XCTAssertNil(request.body)
                XCTAssertEqual(request.headers, ["User-Agent": "EmLoad"])
                let identity = ["client_info": "<Mac> <macOS;27;1> <agent>", "user_agent": "test"]
                return .init(status: 200, headers: [:], body: try JSONEncoder().encode(identity))
            }, connect: { XCTFail("Unexpected provisioning"); throw CancellationError() })
            let milliseconds = try await client.checkClientInfo()
            XCTAssertGreaterThanOrEqual(milliseconds, 0)
            XCTAssertEqual(requests, 1)
        }
    }

    private func success(_ server: AnisetteServer, state: AnisetteClient.State? = nil) -> AnisetteClient.Result {
        .init(fetched: .init(headers: ["X-Apple-I-MD": server.rawValue], client_info: "test", user_agent: "test"),
              provisioned: state, error: nil)
    }

    private func account(vault: EngineVault = EngineVault(), server: AnisetteServer? = nil,
                         fetch: @escaping (AnisetteServer, AnisetteClient.State?) async -> AnisetteClient.Result) -> AppleAccount {
        AppleAccount(vault: vault, server: server, fetchAnisette: fetch, authenticate: { command in
            switch command.operation {
            case .authenticate: return .init(payload: try AppleAccount.plist(["adsid": "123"]))
            case .appToken: return .init(payload: try AppleAccount.plist(["token": "token"]))
            }
        }, verify: { _ in XCTFail("Unexpected 2FA"); return .init() },
           developer: { _ in .init(status: 200, payload: try AppleAccount.plist(["teams": []])) })
    }

    func testAutomaticFallbackPreservesLegacyCacheAndRemembersWorkingServer() async throws {
        let vault = EngineVault()
        let legacy = Data(repeating: 1, count: 16)
        let fresh = Data(repeating: 2, count: 16)
        try vault.writeJSON(["identifier": legacy.base64EncodedString(), "adi_pb": "AQ=="],
                            to: "anisette/remote-v3.json")
        var attempts: [AnisetteServer] = []
        let client = account(vault: vault) { server, state in
            attempts.append(server)
            if server == .stikStore {
                XCTAssertNil(state)
                return .init(fetched: nil, provisioned: .init(identifier: fresh, adi_pb: Data([2])),
                             error: "offline", canTryAnotherServer: true)
            }
            XCTAssertEqual(state?.identifier, legacy)
            return self.success(server)
        }
        _ = try await client.login(email: email, password: "test")
        XCTAssertEqual(attempts, [.stikStore, .jkcoxson])
        let next = account(vault: vault) { server, state in
            XCTAssertEqual(server, .jkcoxson)
            XCTAssertEqual(state?.identifier, legacy)
            return self.success(server)
        }
        _ = try await next.firstTeam(email: email)
        let manual = account(vault: vault, server: .stikStore) { server, state in
            XCTAssertEqual(server, .stikStore)
            XCTAssertEqual(state?.identifier, fresh)
            XCTAssertEqual(state?.server, server.endpoint)
            return self.success(server)
        }
        _ = try await manual.login(email: email, password: "test")
    }

    func testManualSelectionAndSecurityFailuresNeverRotate() async throws {
        for fixed in [AnisetteServer.sideStore, nil] {
            var attempts: [AnisetteServer] = []
            let client = account(server: fixed) { server, _ in
                attempts.append(server)
                let provider = AnisetteClient(server: server, request: { request in
                    XCTAssertEqual(request.url, server.endpoint + "/v3/client_info")
                    throw AppleNetwork.Failure(kind: fixed == nil ? .tls : .timeout, message: "failure")
                }, connect: { throw CancellationError() })
                return await provider.fetch(cached: nil)
            }
            do {
                _ = try await client.login(email: email, password: "test")
                XCTFail("Expected failure")
            } catch let error as EngineFailure {
                XCTAssertTrue(error.message.contains("failure"))
            }
            XCTAssertEqual(attempts, [fixed ?? .stikStore])
        }
    }

    func testAllServersUnavailableStopsBeforeAuthentication() async throws {
        var attempts: [AnisetteServer] = []
        let client = account { server, _ in
            attempts.append(server)
            return await AnisetteClient(server: server, request: { _ in
                .init(status: 502, headers: [:], body: Data())
            }, connect: { throw CancellationError() }).fetch(cached: nil)
        }
        do {
            _ = try await client.login(email: email, password: "test")
            XCTFail("Expected failure")
        } catch let error as EngineFailure {
            for server in AnisetteServer.allCases { XCTAssertTrue(error.message.contains(server.name)) }
        }
        XCTAssertEqual(attempts, [.stikStore, .jkcoxson, .sideStore])
    }

    func testSecondFactorStaysOnOriginalServerAcrossBackendRequests() async throws {
        let vault = EngineVault()
        var servers: [AnisetteServer] = []
        var checks = 0
        func makeClient() -> AppleAccount {
            AppleAccount(vault: vault, fetchAnisette: { server, _ in
                servers.append(server)
                return self.success(server)
            }, authenticate: { command in
                if command.operation == .appToken { return .init(payload: try AppleAccount.plist(["token": "token"])) }
                return .init(payload: try AppleAccount.plist(["adsid": "1", "GsIdmsToken": "test"]),
                             challenge: checks == 0 ? "trustedDeviceSecondaryAuth" : nil)
            }, verify: { command in
                switch command.action {
                case .begin: return .init(pending: command.pending, status: "2fa_required")
                case .checkCode: return .init(needsVerification: true)
                case .verifyCode: checks += 1; return .init(pending: command.pending)
                default: XCTFail(); return .init()
                }
            }, developer: { _ in throw CancellationError() })
        }
        let first = try await makeClient().login(email: email, password: "test")
        XCTAssertEqual(first["login_status"] as? String, "2fa_required")
        // A background renewal changed the automatic preference between the two calls.
        try vault.writeJSON(["host": AnisetteServer.sideStore.rawValue], to: "anisette/preferred.json")
        let second = try await makeClient().login(email: email, password: "test", code: "123456")
        XCTAssertEqual(second["login_status"] as? String, "authenticated")
        XCTAssertEqual(checks, 1)
        XCTAssertEqual(servers, [.stikStore, .stikStore, .stikStore, .stikStore])
    }

    func testRoutePolicyAndCachedIdentityIsolation() async throws {
        for server in AnisetteServer.allCases {
            let state = AnisetteClient.State(identifier: Data(repeating: 1, count: 16), adi_pb: Data([1]),
                                             server: server.endpoint)
            let client = AnisetteClient(server: server, request: { request in
                XCTAssertEqual(try AppleNetwork.validate(request).host, server.rawValue)
                if request.method == "GET" {
                    let identity = ["client_info": "<Mac> <Mac OS X;10;1> <agent>", "user_agent": "test"]
                    return .init(status: 200, headers: [:], body: try JSONEncoder().encode(identity))
                }
                XCTAssertEqual(request.url, server.endpoint + "/v3/get_headers")
                return .init(status: 502, headers: [:], body: Data())
            }, connect: { throw CancellationError() })
            let result = await client.fetch(cached: state)
            XCTAssertTrue(result.canTryAnotherServer)
            for other in AnisetteServer.allCases where other != server {
                let wrong = AnisetteClient(server: other, request: { _ in XCTFail(); throw CancellationError() },
                                           connect: { throw CancellationError() })
                let rejected = await wrong.fetch(cached: state)
                XCTAssertFalse(rejected.canTryAnotherServer)
                XCTAssertNil(rejected.fetched)
            }
            for url in [server.endpoint + "/v3/client_info?x=1", server.endpoint + "/auth",
                        server.endpoint + ".invalid/v3/client_info"] {
                XCTAssertThrowsError(try AppleNetwork.validate(.init(url: url, method: "GET", headers: [:],
                                                                     body: nil, timeout: 1)))
            }
            XCTAssertThrowsError(try AppleNetwork.validate(.init(url: server.endpoint + "/v3/client_info", method: "GET",
                                                                 headers: ["X-Apple-GS-Token": "test"], body: nil, timeout: 1)))
        }
    }
}
