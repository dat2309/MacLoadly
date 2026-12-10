import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
from datetime import datetime, timedelta, timezone

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"NTDLOADLY_DATA_DIR": self.tmp.name})
        self.env.start()
        spec = importlib.util.spec_from_file_location("bridge", Path(__file__).resolve().parents[1] / "backend/bridge.py")
        self.bridge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.bridge)
        self.now = datetime.now(timezone.utc)
        self.entry = {"id": "a", "udid": "phone", "bundle_id": "app", "enabled": True,
                      "expires_at": (self.now + timedelta(days=1)).isoformat(),
                      "last_success": (self.now - timedelta(days=1)).isoformat()}
        self.state = {"apps": [self.entry], "automatic": True}

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def run_refresh(self, result=None, error=None):
        from unittest.mock import Mock
        sideload = types.SimpleNamespace(refresh_record=Mock(return_value={"bundle_id": "app"}, side_effect=error))
        registry = types.SimpleNamespace(get=lambda _: result or {})
        engine = types.SimpleNamespace(sideload=sideload, registry=registry)
        with patch.dict(sys.modules, {"emload": engine}), \
             patch.object(self.bridge, "devices", return_value=[{"udid": "phone"}]), \
             patch.object(self.bridge, "snapshot", side_effect=lambda state: state):
            self.bridge.refresh(self.state)
        return sideload

    def test_preview_only_reads_ipa_and_never_installs_or_saves(self):
        from unittest.mock import Mock
        source = Path(self.tmp.name) / "sample.ipa"
        source.write_bytes(b"synthetic IPA")
        run = Mock()
        info = {"display_name": "Demo", "bundle_id": "test.demo", "encrypted": False,
                "platform": "ios", "unexpected_private_field": "SECRET"}
        engine = types.SimpleNamespace(ipa=types.SimpleNamespace(inspect=lambda _: info),
                                       sideload=types.SimpleNamespace(run_sideload=run))
        with patch.dict(sys.modules, {"emload": engine}):
            result = self.bridge.dispatch({"action": "inspect_ipa", "ipa": str(source)})
        self.assertEqual(result["bundle_id"], "test.demo")
        self.assertNotIn("unexpected_private_field", result)
        run.assert_not_called()
        self.assertFalse(self.bridge.STATE.exists())
        self.assertFalse((self.bridge.ROOT / "IPAs").exists())

    def test_signed_install_skips_signing_and_library_registration(self):
        from unittest.mock import Mock
        source = Path(self.tmp.name) / "sample.ipa"
        source.write_bytes(b"unchanged IPA bytes")
        install = Mock(side_effect=lambda path, _: self.assertEqual(Path(path).read_bytes(), source.read_bytes()))
        engine = types.SimpleNamespace(ipa=types.SimpleNamespace(inspect=lambda _: {}),
                                       sideload=types.SimpleNamespace(run_sideload=Mock()),
                                       apps=types.SimpleNamespace(install=install))
        state = {"apps": [], "automatic": True}
        with patch.dict(sys.modules, {"emload": engine}), \
             patch("existing_signing.check_embedded_profile") as preflight, \
             patch.object(self.bridge, "snapshot", return_value=state):
            self.bridge.install(state, {"action": "install_signed", "ipa": str(source), "udid": "phone"})
        preflight.assert_called_once()
        install.assert_called_once()
        engine.sideload.run_sideload.assert_not_called()
        self.assertFalse(self.bridge.STATE.exists())

    def test_install_reports_phase_without_leaking_engine_message(self):
        source = Path(self.tmp.name) / "sample.ipa"
        source.write_bytes(b"synthetic IPA")
        for step, expected in (("provision", "PROVISION"), ("sign", "SIGN"), ("install", "INSTALL")):
            def run(*args, on_progress, **kwargs):
                on_progress(step, None, "private@example.test")
                raise RuntimeError("password=FAKE token=SECRET")
            engine = types.SimpleNamespace(ipa=types.SimpleNamespace(inspect=lambda _: {}),
                                           sideload=types.SimpleNamespace(run_sideload=run),
                                           gsa=types.SimpleNamespace(status=lambda: {}))
            state = {"apps": [], "automatic": True}
            with patch.dict(sys.modules, {"emload": engine}):
                with self.assertRaises(self.bridge.SecurityError) as error:
                    self.bridge.install(state, {"ipa": str(source), "udid": "phone"})
            message = str(error.exception)
            self.assertIn("E_ADD_" + expected, message)
            for secret in ("FAKE", "SECRET", "private@example.test"):
                self.assertNotIn(secret, message)
            self.assertEqual(state["apps"], [])
            self.assertFalse(self.bridge.STATE.exists())

    def test_encrypted_ipa_fails_before_signing_or_caching(self):
        from unittest.mock import Mock
        source = Path(self.tmp.name) / "sample.ipa"
        source.write_bytes(b"synthetic IPA")
        run = Mock()
        engine = types.SimpleNamespace(ipa=types.SimpleNamespace(inspect=lambda _: {"encrypted": True}),
                                       sideload=types.SimpleNamespace(run_sideload=run))
        with patch.dict(sys.modules, {"emload": engine}):
            with self.assertRaisesRegex(self.bridge.SecurityError, "E_IPA_ENCRYPTED"):
                self.bridge.install({"apps": []}, {"ipa": str(source), "udid": "phone"})
        run.assert_not_called()
        self.assertEqual(list((self.bridge.ROOT / "IPAs").iterdir()), [])

    def test_success_only_after_expiry_extended(self):
        expiry = (self.now + timedelta(days=7)).isoformat()
        self.run_refresh({**self.entry, "expires_at": expiry})
        self.assertEqual(self.entry["expires_at"], expiry)
        self.assertEqual(self.entry["last_error"], "")
        self.assertGreater(datetime.fromisoformat(self.entry["last_success"]), self.now - timedelta(seconds=1))

    def test_failure_preserves_last_success_and_retries(self):
        previous = self.entry["last_success"]
        self.run_refresh(error=RuntimeError("Device disconnected"))
        self.assertEqual(self.entry["last_success"], previous)
        self.assertTrue(self.entry["last_error"])
        self.assertNotIn("Device disconnected", self.entry["last_error"])
        self.assertGreater(datetime.fromisoformat(self.entry["retry_after"]), self.now)
        self.assertEqual(json.loads(self.bridge.STATE.read_text())["apps"][0]["last_success"], previous)

    def test_same_profile_is_not_reported_as_renewed(self):
        previous = self.entry["last_success"]
        self.run_refresh(dict(self.entry))
        self.assertEqual(self.entry["last_success"], previous)
        self.assertTrue(self.entry["last_error"])

    def test_master_switch_prevents_signing(self):
        self.state["automatic"] = False
        engine = self.run_refresh()
        engine.refresh_record.assert_not_called()

    def test_corrupt_library_is_not_overwritten(self):
        self.bridge.STATE.write_text("broken")
        with self.assertRaises(json.JSONDecodeError):
            self.bridge.read_state()
        self.assertEqual(self.bridge.STATE.read_text(), "broken")

    def test_legacy_secrets_allow_startup_but_block_login(self):
        with patch.object(self.bridge, "secret_file_candidates", return_value=[Path("old-account.json")]), \
             patch.object(self.bridge, "snapshot", side_effect=lambda state: {**state, "migration_needed": True}):
            self.assertTrue(self.bridge.dispatch({"action": "tick"})["migration_needed"])
            with self.assertRaises(self.bridge.SecurityError):
                self.bridge.dispatch({"action": "login", "email": "synthetic@example.test", "password": "fake"})

    def test_2fa_email_must_match_pending_request(self):
        from unittest.mock import Mock
        pending = Mock()
        pending.exists.return_value = True
        import time
        pending.stat.return_value = types.SimpleNamespace(st_mtime=time.time())
        gsa = types.SimpleNamespace(paths=types.SimpleNamespace(pending_2fa_file=lambda: pending),
                                    _load_pending=lambda: {"email": "first@example.test"}, complete_2fa=Mock())
        with patch.dict(sys.modules, {"emload": types.SimpleNamespace(gsa=gsa)}):
            with self.assertRaises(self.bridge.SecurityError):
                self.bridge.dispatch({"action": "login", "email": "different@example.test", "password": "fake", "code": "123456"})
        gsa.complete_2fa.assert_not_called()

    def test_sms_branch_does_not_pretend_a_code_was_sent(self):
        from unittest.mock import Mock
        gsa = types.SimpleNamespace(begin_login=Mock(return_value={"status": "2fa_required", "method": "unknown"}), _clear_pending=Mock())
        with patch.dict(sys.modules, {"emload": types.SimpleNamespace(gsa=gsa)}):
            with self.assertRaisesRegex(self.bridge.SecurityError, "E_2FA_UNSUPPORTED"):
                self.bridge.dispatch({"action": "login", "email": "synthetic@example.test", "password": "fake"})
        gsa._clear_pending.assert_called_once()

    def test_trusted_device_branch_keeps_code_entry_flow(self):
        from unittest.mock import Mock
        gsa = types.SimpleNamespace(begin_login=Mock(return_value={"status": "2fa_required", "method": "trusteddevice"}))
        with patch.dict(sys.modules, {"emload": types.SimpleNamespace(gsa=gsa)}):
            result = self.bridge.dispatch({"action": "login", "email": "synthetic@example.test", "password": "fake"})
        self.assertEqual(result, {"login_status": "2fa_required", "method": "trusteddevice"})


if __name__ == "__main__":
    unittest.main()
