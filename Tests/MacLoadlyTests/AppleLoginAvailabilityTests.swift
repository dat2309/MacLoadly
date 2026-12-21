import Foundation
import XCTest
@testable import MacLoadlyCore

final class AppleLoginAvailabilityTests: XCTestCase {
    private let email = "signer@example.invalid"

    func testGrandSlamUsesLegacyMacOSLabelOnlyInPlatformField() async throws {
        let agent = "akd/1.0 CFNetwork/808.1.4"
        let client = "<com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        let expected = "<Mac15,7> <Mac OS X;27.0;26A5378j> \(client)"
        let other = "<Device> <OtherOS;1;2> <macOS;test>"
        for (provided, wanted) in [
            ("<Mac15,7> <macOS;27.0;26A5378j> \(client)", expected),
            (expected, expected),
            (other, other)
        ] {
            let anisette = AnisetteClient(request: { request in
                let fields: [String: String]
                if request.url.hasSuffix("/v3/client_info") {
                    fields = ["client_info": provided, "user_agent": agent]
                } else {
                    XCTAssertTrue(request.url.hasSuffix("/v3/get_headers"))
                    fields = ["result": "Headers", "X-Apple-I-MD": "test-md", "X-Apple-I-MD-M": "test-m",
                              "X-Apple-I-MD-RINFO": "test-rinfo"]
                }
                return .init(status: 200, headers: [:], body: try JSONEncoder().encode(fields))
            }, connect: { throw EngineFailure("Unexpected provisioning") })
            let cached = AnisetteClient.State(identifier: Data(repeating: 0, count: 16), adi_pb: Data([1]))
            var requests = 0
            let auth = GrandSlamAuth { request in
                requests += 1
                XCTAssertEqual(request.headers["X-MMe-Client-Info"], wanted)
                XCTAssertEqual(request.headers["User-Agent"], agent)
                let payload = try AppleAccount.dictionary(XCTUnwrap(request.body))
                let fields = try XCTUnwrap(payload["Request"] as? [String: Any])
                let cpd = try XCTUnwrap(fields["cpd"] as? [String: Any])
                XCTAssertEqual(cpd["X-Apple-I-MD"] as? String, "test-md")
                XCTAssertNil(cpd["X-MMe-Client-Info"])
                throw CancellationError()
            }
            let account = AppleAccount(vault: EngineVault(), fetchAnisette: { _, _ in await anisette.fetch(cached: cached) },
                                       authenticate: auth.run, verify: { _ in XCTFail(); return .init() },
                                       developer: { _ in throw CancellationError() })
            do {
                _ = try await account.login(email: email, password: "test")
                XCTFail("Expected mock to stop at the first request")
            } catch is CancellationError {}
            XCTAssertEqual(requests, 1)
        }
    }

    private func account(vault: EngineVault = EngineVault(),
                         authenticate: @escaping (GrandSlamAuth.Command) async throws -> GrandSlamAuth.Result) -> AppleAccount {
        var counter = 0
        return AppleAccount(vault: vault, fetchAnisette: { server, _ in
            counter += 1
            return .init(fetched: .init(headers: ["X-Apple-I-MD": "test-\(counter)"], client_info: "test",
                                        user_agent: server.rawValue), provisioned: nil, error: nil)
        }, authenticate: authenticate, verify: { _ in
            XCTFail("No 2FA request expected")
            return .init()
        }, developer: { _ in
            XCTFail("No developer request expected")
            return .init(status: 500)
        })
    }

    func testTemporary503StartsFreshAndUsesNewHeadersForToken() async throws {
        var headers: [String] = []
        let client = account { command in
            headers.append(try XCTUnwrap(command.headers["X-Apple-I-MD"]))
            XCTAssertEqual(command.userAgent, headers.count == 1 ? AnisetteServer.stikStore.rawValue : AnisetteServer.jkcoxson.rawValue)
            if headers.count == 1 {
                throw GrandSlamAuth.ServiceUnavailable(step: .start, headers: ["retry-after": "1"])
            }
            switch command.operation {
            case .authenticate: return .init(payload: try AppleAccount.plist(["adsid": "123"]))
            case .appToken: return .init(payload: try AppleAccount.plist(["token": "new"]))
            }
        }
        let result = try await client.login(email: email, password: "test")
        XCTAssertEqual(result["login_status"] as? String, "authenticated")
        XCTAssertEqual(headers, ["test-1", "test-2", "test-2"])
    }

    func testRepeated503StopsAfterOneRetryAndPreservesSavedAccount() async throws {
        let vault = EngineVault()
        let path = "session/accounts/\(EngineVault.accountSlug(email)).json"
        try vault.writeJSON(["email": email, "auth_token": "previous"], to: path)
        let original = try vault.read(path)
        var starts = 0
        let auth = GrandSlamAuth { request in
            let data = try XCTUnwrap(request.body)
            let fields = try XCTUnwrap(AppleAccount.dictionary(data)["Request"] as? [String: Any])
            XCTAssertEqual(fields["o"] as? String, "init")
            starts += 1
            return .init(status: 503, headers: ["Retry-After": "1"], body: Data("private".utf8))
        }
        let client = account(vault: vault, authenticate: auth.run)
        do {
            _ = try await client.login(email: email, password: "test")
            XCTFail("Expected 503")
        } catch let error as GrandSlamAuth.ServiceUnavailable {
            XCTAssertEqual(error.step, .start)
            XCTAssertTrue(error.localizedDescription.contains("HTTP 503"))
            XCTAssertFalse(error.localizedDescription.contains("private"))
        }
        XCTAssertEqual(starts, 2)
        XCTAssertEqual(try vault.read(path), original)
    }

    func testLongRetryAfterAndLaterStagesAreNotRetried() async throws {
        for step in [GrandSlamAuth.Step.start, .complete, .appToken] {
            var calls = 0
            let client = account { command in
                calls += 1
                if step == .appToken, command.operation == .authenticate {
                    return .init(payload: try AppleAccount.plist(["adsid": "123"]))
                }
                let headers = step == .start ? ["RETRY-AFTER": "120"] : [:]
                throw GrandSlamAuth.ServiceUnavailable(step: step, headers: headers)
            }
            do {
                _ = try await client.login(email: email, password: "test")
                XCTFail("Expected 503")
            } catch let error as GrandSlamAuth.ServiceUnavailable {
                XCTAssertEqual(error.step, step)
                if step == .start { XCTAssertTrue(error.localizedDescription.contains("120 giây")) }
            }
            XCTAssertEqual(calls, step == .appToken ? 2 : 1)
        }
    }

    func testRetryAfterHTTPDateAndMissingHeader() {
        let now = Date(timeIntervalSince1970: 0)
        let headers = ["Retry-After": "Thu, 01 Jan 1970 00:02:00 GMT"]
        XCTAssertEqual(GrandSlamAuth.ServiceUnavailable(step: .start, headers: headers, now: now).retryAfter, 120)
        XCTAssertNil(GrandSlamAuth.ServiceUnavailable(step: .start, headers: [:]).retryAfter)
    }
}
