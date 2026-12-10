"""Check that per-install reuse does not serve changed files or another account."""
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from install_performance import reuse_ipa_inspection, reuse_team_list


class InstallPerformanceTests(TestCase):
    def test_modified_ipa_is_reinspected(self):
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "test.ipa"
            file.write_bytes(b"original")
            inspect = Mock(return_value={"bundle_id": "updated"})
            engine = SimpleNamespace(inspect=inspect)
            with reuse_ipa_inspection(engine, file, {"bundle_id": "original"}):
                self.assertEqual(engine.inspect(str(file))["bundle_id"], "original")
                inspect.assert_not_called()
                file.write_bytes(b"changed file content")
                self.assertEqual(engine.inspect(str(file))["bundle_id"], "updated")
            self.assertIs(engine.inspect, inspect)

    def test_team_list_cached_only_for_same_account(self):
        portal = Mock(side_effect=[[{"teamId": "one"}], [{"teamId": "two"}]])
        current = {"email": "first@example.test"}
        engine = SimpleNamespace(developer=SimpleNamespace(list_teams=portal),
                                 gsa=SimpleNamespace(load_session=lambda: current))
        with patch.dict(sys.modules, {"emload": engine}):
            reuse_team_list()
            engine.developer.list_teams()[0]["teamId"] = "modified"
            self.assertEqual(engine.developer.list_teams(), [{"teamId": "one"}])
            portal.assert_called_once()
            current["email"] = "second@example.test"
            self.assertEqual(engine.developer.list_teams(), [{"teamId": "two"}])
            self.assertEqual(portal.call_count, 2)
