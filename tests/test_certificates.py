"""Validate the safety checks before the destructive Apple API call."""
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import certificates


class CertificateTests(unittest.TestCase):
    def test_revoke_requires_same_account_team_and_exact_certificate(self):
        first = {"serial": "123", "fingerprint": "first"}
        other = {"serial": "456", "fingerprint": "other"}
        listing = {"email": "test@example.test", "team": "test-team", "certificates": [first, other]}
        selected = {key: listing[key] for key in ("email", "team")} | first
        revoke = Mock()
        engine = SimpleNamespace(developer=SimpleNamespace(revoke_certificate=revoke))
        with patch.dict(sys.modules, {"emload": engine}), patch.object(certificates, "certificate_list", return_value=listing):
            for key in ("email", "team", "serial", "fingerprint"):
                with self.subTest(key=key), self.assertRaises(certificates.SecurityError):
                    certificates.revoke_selected(selected | {key: "changed"})
            revoke.assert_not_called()
            updated = certificates.revoke_selected(selected)
            revoke.assert_called_once_with("test-team", "123")
            self.assertEqual(updated["certificates"], [other])
