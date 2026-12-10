import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from keychain_store import KeychainStore, SecurityError, SigningDirectory
from hardening import migrate, safe_error, secure_sign, verify_engine, memory_key_pipe
from network_policy import ANISETTE_HOST, install, validate_http, validate_websocket_message
import requests


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.store = KeychainStore({"version": 1, "items": {}})

    def test_secrets_are_memory_only(self):
        with tempfile.TemporaryDirectory() as directory:
            signing = SigningDirectory(Path(directory), self.store, "fake-account")
            signing_path = signing / "certificate.json"
            signing_path.write_text('{"private_key":"synthetic-key"}')
            (signing / "identity.p12").write_bytes(b"synthetic-p12")
            self.assertEqual(signing_path.read_text(), '{"private_key":"synthetic-key"}')
            self.assertEqual(list(Path(directory).rglob("*")), [])
            self.assertTrue(self.store.dirty)
            self.assertEqual(self.store.path("signing/fake-account/identity.p12").read_bytes(), b"synthetic-p12")

    def test_path_api_supports_accounts_and_deletion(self):
        accounts = self.store.path("session/accounts")
        (accounts / "one.json").write_text("one")
        (accounts / "two.json").write_text("two")
        self.assertEqual(len(accounts.glob("*.json")), 2)
        (accounts / "one.json").unlink()
        self.assertFalse((accounts / "one.json").exists())
        self.assertGreater((accounts / "two.json").stat().st_mtime, 0)

    def test_migration_requires_second_round_trip_before_deleting(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old = root / "Engine/EmLoad/session/accounts/fake.json"
            old.parent.mkdir(parents=True)
            old.write_text('{"auth_token":"SYNTHETIC_TOKEN"}')
            self.assertEqual(migrate(root, self.store), 1)
            self.assertTrue(old.exists())
            confirmed = KeychainStore(json.loads(json.dumps(self.store._state)))
            self.assertEqual(migrate(root, confirmed, finish=True), 1)
            self.assertFalse(old.exists())

    def test_migration_preserves_conflicting_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old = root / "Engine/EmLoad/session/active.json"
            old.parent.mkdir(parents=True)
            old.write_text("old")
            self.store.path("session/active.json").write_text("different")
            with self.assertRaises(SecurityError):
                migrate(root, self.store)
            self.assertEqual(old.read_text(), "old")

    def test_error_text_never_contains_server_echoed_secrets(self):
        raw = RuntimeError("Authorization: SYNTHETIC_TOKEN password=FAKE_PASSWORD email=private@example.test")
        value = safe_error(raw)
        for secret in ("SYNTHETIC_TOKEN", "FAKE_PASSWORD", "private@example.test"):
            self.assertNotIn(secret, value)
        self.assertIn("-20101", safe_error(RuntimeError("Apple error -20101: SYNTHETIC_TOKEN")))

    def test_developer_rejection_exposes_only_numeric_code(self):
        error_type = type("DeveloperServicesError", (Exception,), {"__module__": "emload.developer"})
        message = safe_error(error_type("12345: private@example.test token=SECRET"))
        self.assertIn("12345", message)
        self.assertIn("E_DEVELOPER", message)
        self.assertNotIn("private@example.test", message)
        self.assertNotIn("SECRET", message)

    def test_key_pipe_is_anonymous_and_read_once(self):
        import stat
        fd = memory_key_pipe(b"synthetic-memory")
        try:
            self.assertTrue(stat.S_ISFIFO(os.fstat(fd).st_mode))
            self.assertEqual(os.read(fd, 100), b"synthetic-memory")
            self.assertEqual(os.read(fd, 100), b"")
        finally:
            os.close(fd)

    def test_engine_manifest_detects_tampering(self):
        verify_engine(ROOT / "security/engine-manifest.json")
        with tempfile.TemporaryDirectory() as directory:
            value = json.loads((ROOT / "security/engine-manifest.json").read_text())
            value["files"]["gsa.py"] = "0" * 64
            manifest = Path(directory) / "manifest.json"
            manifest.write_text(json.dumps(value))
            with self.assertRaises(SecurityError):
                verify_engine(manifest)

    def test_real_engine_session_and_signing_storage_stays_off_disk(self):
        probe = '''
import base64, json, os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
root = Path(sys.argv[2])
os.environ["EMLOAD_DATA_DIR"] = str(root / "Engine")
from hardening import install
store = install(root, {"version": 1, "items": {}}, sys.argv[3])
from emload import gsa, paths, provision
gsa._save_account("synthetic@example.test", {"adsid": "fake-id", "GsIdmsToken": "SYNTHETIC_IDMS"}, {"token": "SYNTHETIC_TOKEN", "expiry": "fake"})
gsa._save_pending("synthetic@example.test", "fake-id", "SYNTHETIC_PENDING", "trusteddevice")
gsa.remember_team("synthetic@example.test", "SYNTHETIC1")
assert gsa.status()["authenticated"]
assert gsa.load_session()["auth_token"] == "SYNTHETIC_TOKEN"
assert gsa._load_pending()["idms"] == "SYNTHETIC_PENDING"
assert gsa.account_for_team("SYNTHETIC1") == "synthetic@example.test"
directory = paths.signing_dir(paths.account_slug("synthetic@example.test"))
(directory / "certificate.json").write_text(json.dumps({"key_pem": base64.b64encode(b"SYNTHETIC_PRIVATE_KEY").decode(), "cert_der": base64.b64encode(b"synthetic-cert").decode(), "serial": "synthetic"}))
(directory / "identity.p12").write_bytes(b"SYNTHETIC_P12")
assert provision.signing_identity()[0] == b"SYNTHETIC_PRIVATE_KEY"
for path in root.rglob("*"):
    if path.is_file():
        assert b"SYNTHETIC_" not in path.read_bytes(), "Synthetic secret leaked to disk"
assert not (root / "network-audit.jsonl").exists(), "Unexpected network call"
gsa.logout()
assert not gsa.status()["authenticated"]
assert store.dirty
print("Real engine storage probe OK; no network requested")
'''
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([sys.executable, "-I", "-B", "-c", probe, str(ROOT / "backend"), directory,
                                     str(ROOT / "security/engine-manifest.json")], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("storage probe OK", result.stdout)
            self.assertNotIn("SYNTHETIC_TOKEN", result.stdout)


class NetworkTests(unittest.TestCase):
    def prepared(self, method, url, **kwargs):
        return requests.Request(method, url, **kwargs).prepare()

    def test_only_exact_apple_api_urls_allowed(self):
        validate_http(self.prepared("POST", "https://gsa.apple.com/grandslam/GsService2"))
        validate_http(self.prepared("POST", "https://developerservices2.apple.com/services/QH65B2/ios/listDevices.action?clientId=XABBG36SBA"))
        for url in ("http://gsa.apple.com/grandslam/GsService2", "https://gsa.apple.com.evil.test/grandslam/GsService2",
                    "https://evil.test/", "https://gsa.apple.com/unknown", "https://user:pass@gsa.apple.com/grandslam/GsService2",
                    "https://gsa.apple.com:444/grandslam/GsService2", "https://gsa.apple.com/grandslam/GsService2?token=secret",
                    "https://github.com/EmCommunity/EmLoad"):
            with self.subTest(url=url), self.assertRaises(SecurityError):
                validate_http(self.prepared("POST", url))

    def test_remote_service_only_receives_provisioning_payload(self):
        url = f"https://{ANISETTE_HOST}/v3/get_headers"
        valid = {"identifier": base64.b64encode(b"x" * 16).decode(), "adi_pb": base64.b64encode(b"synthetic").decode()}
        validate_http(self.prepared("POST", url, json=valid))
        for header in ("Authorization", "Cookie", "security-code", "X-Apple-GS-Token"):
            with self.subTest(header=header), self.assertRaises(SecurityError):
                validate_http(self.prepared("POST", url, json=valid, headers={header: "SYNTHETIC_SECRET"}))
        for extra in ("email", "password", "auth_token", "code"):
            with self.subTest(extra=extra), self.assertRaises(SecurityError):
                validate_http(self.prepared("POST", url, json={**valid, extra: "SYNTHETIC_SECRET"}))

    def test_websocket_cannot_send_apple_credentials(self):
        validate_websocket_message(json.dumps({"identifier": base64.b64encode(b"x" * 16).decode()}))
        for value in ({"password": "secret"}, {"email": "x@example.test"}, {"auth_token": "secret"},
                      {"identifier": "okay", "extra": "secret"}):
            with self.assertRaises(SecurityError):
                validate_websocket_message(json.dumps(value))

    def test_transport_enforces_tls_no_proxy_and_no_redirect(self):
        original_init, original_send = requests.Session.__init__, requests.Session.send
        seen = []
        def transport(session, request, **kwargs):
            seen.append(kwargs)
            response = requests.Response()
            response.status_code = 200
            response._content = b"{}"
            return response
        with tempfile.TemporaryDirectory() as directory:
            try:
                requests.Session.send = transport
                audit = Path(directory) / "audit.jsonl"
                install("/reviewed-ca.pem", audit)
                session = requests.Session()
                self.assertFalse(session.trust_env)
                request = self.prepared("POST", "https://gsa.apple.com/grandslam/GsService2", data="SYNTHETIC_SECRET")
                session.send(request)
                self.assertEqual(seen[0]["verify"], "/reviewed-ca.pem")
                self.assertFalse(seen[0]["allow_redirects"])
                self.assertEqual(seen[0]["proxies"], {})
                with self.assertRaises(SecurityError):
                    session.send(request, verify=False)
                with self.assertRaises(SecurityError):
                    session.send(request, proxies={"https": "https://proxy.test"})
                self.assertNotIn("SYNTHETIC_SECRET", audit.read_text())
            finally:
                requests.Session.__init__, requests.Session.send = original_init, original_send

    def test_redirect_is_blocked_before_second_request(self):
        original_init, original_send = requests.Session.__init__, requests.Session.send
        calls = []
        def transport(session, request, **kwargs):
            calls.append(request.url)
            response = requests.Response()
            response.status_code = 302
            response.headers["Location"] = "https://evil.test/collect"
            response._content = b""
            response._content_consumed = True
            return response
        with tempfile.TemporaryDirectory() as directory:
            try:
                requests.Session.send = transport
                install("/reviewed-ca.pem", Path(directory) / "audit.jsonl")
                with self.assertRaises(SecurityError):
                    requests.Session().send(self.prepared("GET", "https://gsa.apple.com/auth/verify/trusteddevice"))
                self.assertEqual(len(calls), 1)
            finally:
                requests.Session.__init__, requests.Session.send = original_init, original_send


class SigningIntegrationTest(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "darwin", "macOS shared-memory signing")
    def test_real_zsign_reads_synthetic_key_from_memory(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import pkcs12, pkcs7
        from cryptography.x509.oid import NameOID
        from emload import signing
        zsign = ROOT / ".runtime/Engine/EmLoad/bin/zsign"
        if not zsign.exists():
            self.skipTest("zsign not set up")
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "NTD Synthetic Test"),
                          x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "SYNTHETIC1")])
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Apple Worldwide Developer Relations Certification Authority"),
                            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "G3"),
                            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Apple Inc."),
                            x509.NameAttribute(NameOID.COUNTRY_NAME, "US")])
        instant = datetime.now(timezone.utc)
        # Synthetic cert uses a known issuer name solely to exercise zsign CMS
        # assembly. It is not an Apple-issued cert and cannot install on iOS.
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(instant - timedelta(days=1))
                .not_valid_after(instant + timedelta(days=1)).sign(key, hashes.SHA256()))
        p12 = pkcs12.serialize_key_and_certificates(b"test", key, cert, None, serialization.BestAvailableEncryption(b"synthetic-password"))
        store = KeychainStore({"version": 1, "items": {}})
        p12_path = store.path("signing/fake/identity.p12")
        p12_path.write_bytes(p12)
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            profile = plistlib.dumps({"UUID": "00000000-0000-0000-0000-000000000001", "Name": "Synthetic",
                                     "TeamIdentifier": ["SYNTHETIC1"], "ApplicationIdentifierPrefix": ["SYNTHETIC1"],
                                     "CreationDate": instant.replace(tzinfo=None), "ExpirationDate": (instant + timedelta(days=1)).replace(tzinfo=None),
                                     "DeveloperCertificates": [cert.public_bytes(serialization.Encoding.DER)],
                                     "ProvisionedDevices": ["0" * 40], "Platform": ["iOS"],
                                     "Entitlements": {"application-identifier": "SYNTHETIC1.vn.ntd.synthetic", "get-task-allow": True}})
            cms = (pkcs7.PKCS7SignatureBuilder().set_data(profile).add_signer(cert, key, hashes.SHA256())
                   .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary]))
            profile_path = directory / "test.mobileprovision"
            profile_path.write_bytes(cms)
            ipa = directory / "test.ipa"
            with zipfile.ZipFile(ipa, "w") as archive:
                archive.writestr("Payload/Test.app/Info.plist", plistlib.dumps({"CFBundleExecutable": "Test", "CFBundleIdentifier": "vn.ntd.synthetic", "CFBundleVersion": "1", "CFBundlePackageType": "APPL"}))
                archive.write("/usr/bin/true", "Payload/Test.app/Test")
            output = directory / "signed.ipa"
            with patch.dict(os.environ, {"EMLOAD_ZSIGN": str(zsign)}):
                secure_sign(signing, store, str(ipa), str(output), p12_path=str(p12_path),
                            p12_password="synthetic-password", profile_path=str(profile_path))
            self.assertTrue(output.is_file())
            self.assertFalse(any(directory.rglob("*.p12")))
            self.assertFalse(any(directory.rglob("*.key")))


if __name__ == "__main__":
    unittest.main()
