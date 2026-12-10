import copy
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from core_devices import CoreDevices, INSTALL_FEATURE, extract_app, parse_devices
from keychain_store import SecurityError

UDID = "00000001-0000000000000001"


def device():
    return {"identifier": "00000000-0000-0000-0000-000000000001",
            "hardwareProperties": {"udid": UDID, "platform": "iOS", "deviceType": "iPhone", "productType": "iPhone16,2"},
            "deviceProperties": {"name": "Synthetic Phone", "osVersionNumber": "27.0"},
            "connectionProperties": {"pairingState": "paired", "transportType": "localNetwork", "tunnelState": "connected"},
            "capabilities": [{"featureIdentifier": INSTALL_FEATURE}]}


class CoreDeviceTests(unittest.TestCase):
    def test_json_catalog_identifies_paired_wifi_phone(self):
        rows = parse_devices({"result": {"devices": [device()]}})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source"], "CoreDevice")
        self.assertEqual(rows[0]["connection_type"], "Network")
        self.assertEqual(rows[0]["serial"], UDID)
        self.assertTrue(rows[0]["paired"])

    def test_paired_device_with_disconnected_tunnel_is_not_online(self):
        offline = device()
        offline["connectionProperties"]["tunnelState"] = "disconnected"
        self.assertEqual(parse_devices({"result": {"devices": [offline]}}), [])

    def test_catalog_rejects_other_platform_or_malformed_udid(self):
        invalid = device()
        invalid["hardwareProperties"]["udid"] = "../../private"
        mac = device()
        mac["hardwareProperties"]["platform"] = "macOS"
        self.assertEqual(parse_devices({"result": {"devices": [invalid, mac]}}), [])

    def test_preflight_requires_matching_identity_and_install_capability(self):
        core = CoreDevices()
        core.command = Mock(return_value={"result": {"devices": [device()]}})
        core.scan()
        good = device()
        core.command.return_value = {"result": good}
        core.prepare(UDID)
        self.assertEqual(core.info(UDID)["DeviceName"], "Synthetic Phone")
        wrong = device()
        wrong["hardwareProperties"]["udid"] = "00000002-0000000000000002"
        core.command.return_value = {"result": wrong}
        with self.assertRaises(SecurityError):
            core.prepare(UDID)
        no_install = device()
        no_install["capabilities"] = []
        core.command.return_value = {"result": no_install}
        with self.assertRaises(SecurityError):
            core.prepare(UDID)

    def test_missing_xcode_does_not_break_other_discovery(self):
        core = CoreDevices()
        core.command = Mock(side_effect=SecurityError("Unavailable"))
        self.assertEqual(core.scan(), [])

    def archive(self, directory):
        ipa = Path(directory) / "signed.ipa"
        with zipfile.ZipFile(ipa, "w") as archive:
            archive.writestr("Payload/Test.app/Info.plist", b"synthetic plist")
            entry = zipfile.ZipInfo("Payload/Test.app/Test")
            entry.external_attr = (stat.S_IFREG | 0o755) << 16
            archive.writestr(entry, b"synthetic executable")
            link = zipfile.ZipInfo("Payload/Test.app/alias")
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(link, b"Test")
        return ipa

    def test_extract_preserves_executable_and_safe_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            app = extract_app(self.archive(directory), Path(directory) / "unpacked")
            self.assertTrue(os.access(app / "Test", os.X_OK))
            self.assertTrue((app / "alias").is_symlink())
            self.assertEqual((app / "alias").read_bytes(), b"synthetic executable")

    def test_extract_rejects_zip_and_symlink_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            ipa = self.archive(directory)
            with zipfile.ZipFile(ipa, "a") as archive:
                archive.writestr("../outside", b"bad")
            with self.assertRaises(SecurityError):
                extract_app(ipa, Path(directory) / "first")
            ipa = self.archive(directory)
            with zipfile.ZipFile(ipa, "a") as archive:
                link = zipfile.ZipInfo("Payload/Test.app/evil")
                link.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(link, b"/private/tmp")
            with self.assertRaises(SecurityError):
                extract_app(ipa, Path(directory) / "second")

    def test_install_uses_app_bundle_and_never_uninstalls(self):
        with tempfile.TemporaryDirectory() as directory:
            core = CoreDevices()
            core.devices = {UDID.replace("-", ""): device()}
            core.prepare = Mock()
            seen = []
            def command(arguments, timeout):
                self.assertEqual(arguments[:3], ["device", "install", "app"])
                self.assertTrue(Path(arguments[-1]).is_dir())
                seen.append(arguments)
                return {"result": {}}
            core.command = command
            core.install(self.archive(directory), UDID)
            self.assertEqual(len(seen), 1)
            self.assertFalse(Path(seen[0][-1]).exists())


if __name__ == "__main__":
    unittest.main()
