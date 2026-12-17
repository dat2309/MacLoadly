import Foundation
import XCTest
@testable import MacLoadly
@testable import MacLoadlyCore

final class RenewalConnectionTests: XCTestCase {
    private static let phone = "00000001-0000000000000001"
    private static let other = "00000002-0000000000000002"

    private static func device(_ id: String, tunnel: String = "connected", canInstall: Bool = true) -> String {
        let capabilities = canInstall ? #"[{"featureIdentifier":"com.apple.coredevice.feature.installapp"}]"# : "[]"
        return """
        {"identifier":"\(id)","hardwareProperties":{"platform":"iOS","udid":"\(id)"},
         "connectionProperties":{"tunnelState":"\(tunnel)","transportType":"localNetwork","pairingState":"paired"},
         "capabilities":\(capabilities)}
        """
    }

    private static func success(_ result: String) -> Data {
        Data(#"{"info":{"outcome":"success"},"result":\#(result)}"#.utf8)
    }

    private func runRenewal(action: String, phones: [String], listed: [String],
                            details: @escaping @Sendable (String) -> Data) async throws -> Library {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let vault = EngineVault()
        let email = "test@example.invalid"
        try vault.writeJSON(["email": email], to: "session/accounts/\(EngineVault.accountSlug(email)).json")
        // The nonexistent IPA makes a premature attempt to read it observable.
        let apps: [[String: Any]] = phones.enumerated().map { index, phone in
            ["id": "\(index)", "bundle_id": "test.app\(index)", "udid": phone, "enabled": true,
             "expires_at": "2020-01-01T00:00:00Z", "source_ipa": root.appendingPathComponent("missing.ipa").path,
             "failures": 2, "last_error": "previous", "retry_after": "2020-01-01T00:00:00Z"]
        }
        try LibraryStore(root: root).saveLocked(["automatic": true, "apps": apps])
        let core = CoreDeviceTransport { args, _ in
            if args == ["list", "devices"] {
                return Self.success(#"{"devices":[\#(listed.joined(separator: ","))]}"#)
            }
            XCTAssertEqual(Array(args.prefix(4)), ["device", "info", "details", "--device"])
            return details(args.last ?? "")
        }
        let transport = NativeDeviceTransport(vault: vault, mux: USBMux(socketPath: root.appendingPathComponent("mux").path),
                                              core: core)
        let backend = NativeBackend(root: root, resources: root, vault: vault, bonjour: [], transport: transport)
        let data = try await backend.run(["action": action])
        let saved = try LibraryStore(root: root).readLocked()
        let records = try XCTUnwrap(saved["apps"] as? [[String: Any]])
        for (index, phone) in phones.enumerated() where phone == Self.phone {
            XCTAssertEqual(records[index] as NSDictionary, apps[index] as NSDictionary)
        }
        return try JSONDecoder().decode(Library.self, from: data)
    }

    func testOfflinePhoneIsNotProbed() async throws {
        let library = try await runRenewal(action: "tick", phones: [Self.phone], listed: []) { _ in
            XCTFail("No device should be contacted")
            return Data()
        }
        XCTAssertTrue(library.devices.isEmpty)
    }

    func testStaleConnectedListingSkipsRemainingAppsOnThatPhone() async throws {
        let probe = expectation(description: "Only one probe for the disconnected phone")
        probe.assertForOverFulfill = true
        let library = try await runRenewal(action: "tick", phones: [Self.phone, Self.phone],
                                           listed: [Self.device(Self.phone)]) { _ in
            probe.fulfill()
            return Data(#"{"info":{"outcome":"failed"}}"#.utf8)
        }
        await fulfillment(of: [probe], timeout: 1)
        XCTAssertTrue(library.devices.isEmpty)
    }

    func testRenewAllSkipsLostTunnelAndStillProcessesOtherPhone() async throws {
        let library = try await runRenewal(action: "refresh", phones: [Self.phone, Self.other],
                                           listed: [Self.device(Self.phone), Self.device(Self.other)]) { id in
            Self.success(Self.device(id, tunnel: id == Self.phone ? "unavailable" : "connected"))
        }
        XCTAssertEqual(library.devices.map(\.udid), [Self.other])
        XCTAssertEqual(library.apps[1].last_error, "Không đọc được file IPA đã chọn.")
    }

    func testRealPreparationErrorsAreNotSkipped() {
        for report in [Self.device(Self.other), Self.device(Self.phone, canInstall: false)] {
            let core = CoreDeviceTransport { _, _ in Self.success(report) }
            XCTAssertThrowsError(try core.prepareForRenewal(identifier: Self.phone, udid: Self.phone))
        }
    }

    func testDroppedUSBConnectionIsSkippedOnlyForRenewal() throws {
        let vault = EngineVault()
        let pair = try PropertyListSerialization.data(fromPropertyList: ["HostID": "test"], format: .binary, options: 0)
        vault.write(pair, to: "devices/\(RenewalPolicy.deviceKey(Self.phone)).plist")
        let mux = USBMux(socketPath: "/tmp/\(UUID().uuidString)")
        let endpoint = NativeDeviceTransport.Endpoint(mux: mux, device: .init(id: 1, udid: Self.phone, usb: true), host: nil)
        let phone = NativeDeviceTransport.Device(udid: Self.phone, name: "test", connection: "USB", ready: true,
                                                 deviceClass: "iPhone", usb: true, endpoint: endpoint, core: nil)
        let transport = NativeDeviceTransport(vault: vault, mux: mux, core: CoreDeviceTransport())
        let installation = try transport.installation(for: phone)
        XCTAssertFalse(try installation.prepareForRenewal())
        XCTAssertThrowsError(try installation.prepare())
    }
}
