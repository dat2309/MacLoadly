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


if __name__ == "__main__":
    unittest.main()
