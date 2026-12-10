"""Exercise the imported-identity path without Apple credentials."""
import json
from pathlib import Path
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from existing_signing import IDENTITY, import_identity, protect_signing, SecurityError


class ExistingSigningTests(unittest.TestCase):
    def test_imported_identity_is_reused_and_never_falls_back_to_issuance(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import pkcs12

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Synthetic identity")])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(123)
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                .sign(key, hashes.SHA256()))
        der = cert.public_bytes(serialization.Encoding.DER)
        issuance = Mock()
        provision = SimpleNamespace(_account_slug=lambda _: "account",
                                    _cert_content=lambda row: row["certificate"],
                                    _ensure_certificate=issuance, ensure_signing_assets=Mock(),
                                    _remove_old_profile_best_effort=Mock())
        developer = SimpleNamespace(list_teams=lambda: [{"teamId": "team"}],
                                    list_certificates=Mock(return_value=[{"serialNumber": "123", "certificate": der}]))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / "identity.p12"
            file.write_bytes(pkcs12.serialize_key_and_certificates(
                b"test", key, cert, None, serialization.BestAvailableEncryption(b"fake-password")))
            engine = SimpleNamespace(apps=SimpleNamespace(), developer=developer, provision=provision,
                                     gsa=SimpleNamespace(load_session=lambda: {"email": "test@example.test"}),
                                     paths=SimpleNamespace(signing_dir=lambda _: root))
            with patch.dict(sys.modules, {"emload": engine}):
                import_identity(file, "fake-password")
                self.assertEqual(json.loads((root / IDENTITY).read_text())["serial"], "123")
                protect_signing()
                _, actual, serial = provision._ensure_certificate("team", "account")
                self.assertEqual((actual, serial), (der, "123"))
                developer.list_certificates.return_value = []
                with self.assertRaisesRegex(SecurityError, "E_XCODE_IDENTITY"):
                    provision._ensure_certificate("team", "account")
                issuance.assert_not_called()
