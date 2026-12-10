"""Optional CoreDevice transport using an installed Xcode's supported JSON CLI.

No Xcode binaries or account credentials are bundled/copied. Missing Xcode is
normal: the standalone USB/Bonjour transports continue to work.
"""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tempfile
import zipfile

from keychain_store import SecurityError
from scheduler import device_key

INSTALL_FEATURE = "com.apple.coredevice.feature.installapp"
CONNECT_FEATURE = "com.apple.coredevice.feature.connectdevice"


def active_transport(connection):
    if connection.get("tunnelState") != "connected":
        return None
    return {"localNetwork": "Network", "wired": "USB"}.get(connection.get("transportType"))


def parse_devices(report):
    rows = []
    for device in report.get("result", {}).get("devices", []):
        hardware = device.get("hardwareProperties", {})
        connection = device.get("connectionProperties", {})
        udid = hardware.get("udid")
        if hardware.get("platform") != "iOS" or not isinstance(udid, str) or not re.fullmatch(r"[0-9A-Fa-f-]{16,40}", udid):
            continue
        transport = active_transport(connection)
        if transport is None:
            continue
        rows.append({"serial": udid, "name": device.get("deviceProperties", {}).get("name") or "iPhone / iPad",
                     "connection_type": transport,
                     "paired": connection.get("pairingState") == "paired", "source": "CoreDevice",
                     "device_id": None, "core": device})
    return rows


def extract_app(ipa, root):
    """Preserve executable modes/symlinks while rejecting archive path escapes."""
    root = Path(root).resolve()
    with zipfile.ZipFile(ipa) as archive:
        app_roots = {PurePosixPath(name).parts[1] for name in archive.namelist()
                     if len(PurePosixPath(name).parts) >= 3 and PurePosixPath(name).parts[0] == "Payload"
                     and PurePosixPath(name).parts[1].endswith(".app")}
        if len(app_roots) != 1:
            raise SecurityError("IPA phải chứa đúng một app chính trong Payload.")
        app_name = next(iter(app_roots))
        for entry in archive.infolist():
            parts = PurePosixPath(entry.filename)
            if parts.is_absolute() or ".." in parts.parts:
                raise SecurityError("Đã chặn đường dẫn không an toàn trong IPA.")
            if len(parts.parts) < 2 or parts.parts[:2] != ("Payload", app_name):
                continue
            target = root.joinpath(*parts.parts)
            if not target.resolve().is_relative_to(root):
                raise SecurityError("Đã chặn đường dẫn thoát khỏi thư mục IPA.")
            mode = entry.external_attr >> 16
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if stat.S_ISLNK(mode):
                link = archive.read(entry).decode("utf-8")
                if Path(link).is_absolute() or not (target.parent / link).resolve().is_relative_to(root):
                    raise SecurityError("Đã chặn symlink không an toàn trong IPA.")
                target.symlink_to(link)
            else:
                target.write_bytes(archive.read(entry))
                target.chmod((mode & 0o777) or 0o644)
    bundle = root / "Payload" / app_name
    if not (bundle / "Info.plist").is_file():
        raise SecurityError("App trong IPA thiếu Info.plist.")
    return bundle


class CoreDevices:
    def __init__(self):
        self.devices = {}

    def command(self, arguments, timeout=10):
        try:
            selected = subprocess.run(["/usr/bin/xcode-select", "-p"], capture_output=True, text=True, timeout=3)
            if selected.returncode or not (Path(selected.stdout.strip()) / "usr/bin/devicectl").is_file():
                raise ValueError()
        except Exception:
            raise SecurityError("Nguồn CoreDevice cần Xcode đã cài trên Mac. Kết nối USB/Bonjour không yêu cầu Xcode.") from None
        with tempfile.TemporaryDirectory(prefix="MacLoadly-core-") as directory:
            output = Path(directory) / "result.json"
            try:
                result = subprocess.run(["/usr/bin/xcrun", "devicectl", *arguments, "--timeout", str(timeout),
                                         "--json-output", str(output)], capture_output=True,
                                        timeout=timeout + 5, env={"HOME": str(Path.home()), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})
                report = json.loads(output.read_text())
                if result.returncode or report.get("info", {}).get("outcome") != "success":
                    raise ValueError()
                return report
            except Exception:
                raise SecurityError("[E_COREDEVICE] CoreDevice chưa hoàn tất yêu cầu. Kiểm tra kết nối iPhone, Developer Mode và Xcode hỗ trợ phiên bản iOS hiện tại.") from None

    def probe_candidate(self, listed):
        expected = listed["hardwareProperties"]["udid"]
        try:
            report = self.command(["device", "info", "details", "--device", listed["identifier"]], timeout=6)
        except SecurityError:
            return None
        details = report.get("result", {})
        rows = parse_devices({"result": {"devices": [details]}})
        if not rows or not rows[0]["paired"] or device_key(rows[0]["serial"]) != device_key(expected):
            return None
        return rows[0]

    def scan(self):
        self.devices = {}
        try:
            report = self.command(["list", "devices"], timeout=5)
        except SecurityError:
            return []
        rows = parse_devices(report)
        known = {device_key(row["serial"]) for row in rows}
        candidates = []
        for device in report.get("result", {}).get("devices", []):
            hardware = device.get("hardwareProperties", {})
            connection = device.get("connectionProperties", {})
            udid = hardware.get("udid")
            identifier = device.get("identifier")
            if (hardware.get("platform") != "iOS" or not isinstance(udid, str)
                    or not re.fullmatch(r"[0-9A-Fa-f-]{16,40}", udid)
                    or not isinstance(identifier, str) or not re.fullmatch(r"[0-9A-Fa-f-]{36}", identifier)
                    or device_key(udid) in known
                    or connection.get("pairingState") != "paired"
                    or connection.get("transportType") not in {"localNetwork", "wired"}
                    or CONNECT_FEATURE not in {item.get("featureIdentifier") for item in device.get("capabilities", [])}):
                continue
            candidates.append(device)
        if candidates:
            # A paired device may be reachable before CoreDevice opens a tunnel.
            # Use bounded probes and only publish rows confirmed live by details.
            with ThreadPoolExecutor(max_workers=4) as pool:
                for row in pool.map(self.probe_candidate, candidates[:4]):
                    if row is not None and device_key(row["serial"]) not in known:
                        rows.append(row)
                        known.add(device_key(row["serial"]))
        self.devices = {device_key(row["serial"]): row["core"] for row in rows}
        return rows

    def prepare(self, udid):
        known = self.devices.get(device_key(udid))
        if known is None:
            return
        report = self.command(["device", "info", "details", "--device", known["identifier"]], timeout=20)
        device = report.get("result", {})
        actual = device.get("hardwareProperties", {}).get("udid", "")
        if device_key(actual) != device_key(udid) or device.get("connectionProperties", {}).get("pairingState") != "paired":
            raise SecurityError("CoreDevice không xác nhận đúng iPhone đã ghép đôi. Đã dừng trước khi ký app.")
        if active_transport(device.get("connectionProperties", {})) is None:
            raise SecurityError("[E_DEVICE_OFFLINE] iPhone đã ngắt kết nối. Bật Wi-Fi hoặc cắm cáp rồi quét lại.")
        if INSTALL_FEATURE not in {feature.get("featureIdentifier") for feature in device.get("capabilities", [])}:
            raise SecurityError("Đã tìm thấy iPhone qua Xcode nhưng dịch vụ cài app chưa sẵn sàng. Kiểm tra Developer Mode và hỗ trợ iOS/DDI trong Xcode.")
        self.devices[device_key(udid)] = device

    def info(self, udid):
        device = self.devices[device_key(udid)]
        hardware, properties = device["hardwareProperties"], device.get("deviceProperties", {})
        return {"UniqueDeviceID": hardware["udid"], "DeviceName": properties.get("name"),
                "DeviceClass": hardware.get("deviceType", "iPhone"), "ProductType": hardware.get("productType"),
                "ProductVersion": properties.get("osVersionNumber")}

    def installed_app(self, udid, bundle_id):
        identifier = self.devices[device_key(udid)]["identifier"]
        report = self.command(["device", "info", "apps", "--device", identifier,
                               "--bundle-id", bundle_id, "--include-all-apps"], timeout=15)
        return next(({"version": app.get("version"), "build": app.get("bundleVersion")}
                     for app in report.get("result", {}).get("apps", [])
                     if app.get("bundleIdentifier") == bundle_id), None)

    def install(self, ipa, udid, progress=None):
        self.prepare(udid)
        with tempfile.TemporaryDirectory(prefix="MacLoadly-install-") as directory:
            bundle = extract_app(ipa, directory)
            if progress:
                progress({"phase": "install", "percent": 0})
            self.command(["device", "install", "app", "--device", self.devices[device_key(udid)]["identifier"], str(bundle)], timeout=180)
            if progress:
                progress({"phase": "install", "percent": 100, "status": "Complete"})


def attach(discovery):
    from emload import apps, device
    core = CoreDevices()
    original_install, original_info = apps.install, device.get_device_info

    def use_core(udid):
        key = device_key(udid or "")
        row = next((row for row in discovery.rows or [] if device_key(row["serial"]) == key), None)
        return row is not None and row.get("source") == "CoreDevice"

    def install_app(ipa_path, serial=None, progress=None):
        if use_core(serial):
            return core.install(ipa_path, serial, progress)
        return original_install(ipa_path, serial, progress)

    def get_info(serial=None, prefer_usb=True):
        if use_core(serial):
            return core.info(serial)
        return original_info(serial, prefer_usb)

    apps.install, device.get_device_info = install_app, get_info
    discovery.core = core
