import json
from pathlib import Path
import sys
import time
import types
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from keychain_store import KeychainStore, SecurityError
from two_factor import AUTH, SMS_SEND, SMS_VERIFY, TwoFactor, trusted_phones
from network_policy import validate_http
import requests


def response(body=None, status=200):
    value = Mock()
    value.status_code = status
    value.content = json.dumps(body).encode() if body is not None else b""
    value.json.return_value = body
    return value


class TwoFactorTests(unittest.TestCase):
    def setUp(self):
        self.store = KeychainStore({"version": 1, "items": {}})
        self.path = self.store.path("session/pending.json")
        self.gsa = types.SimpleNamespace(
            paths=types.SimpleNamespace(pending_2fa_file=lambda: self.path),
            _load_pending=lambda: json.loads(self.path.read_text()) if self.path.exists() else None,
            _clear_pending=lambda: self.path.unlink(missing_ok=True),
            _authenticate_once=Mock(return_value=({"adsid": "fake-id", "GsIdmsToken": "FAKE_TOKEN"}, "secondaryAuth")),
            _finalize_session=Mock(return_value={"status": "authenticated"}),
            _twofa_headers=lambda *args: {"X-Apple-Identity-Token": "FAKE_TOKEN"},
            _trigger_trusted=Mock(), _submit_trusted=Mock(),
        )
        self.flow = TwoFactor(self.gsa, types.SimpleNamespace(get_headers=lambda: {}), types.SimpleNamespace(ca_bundle=lambda: "/fake/ca.pem"))
        self.phones = [{"id": 27, "lastTwoDigits": "89", "numberWithDialCode": "+84123456789"}]

    def begin(self):
        with patch("two_factor.requests.request", return_value=response({"trustedPhoneNumbers": self.phones})) as call:
            result = self.flow.begin("test@example.test", "fake-password")
        self.assertEqual(call.call_args.args, ("GET", AUTH))
        return result

    def send(self):
        with patch("two_factor.requests.request", return_value=response()) as call:
            result = self.flow.send_sms("test@example.test", 27)
        return result, call

    def test_begin_only_lists_phones_and_masks_number(self):
        result = self.begin()
        self.assertEqual(result["status"], "choose_sms")
        self.assertEqual(result["phones"], [{"id": 27, "label": "•••• 89"}])
        self.assertNotIn("123456789", json.dumps(result))
        self.assertNotIn("FAKE_TOKEN", json.dumps(result))
        self.assertEqual(self.gsa._load_pending()["method"], "choose_sms")

    def test_sms_request_uses_real_selected_id_and_json(self):
        self.begin()
        result, call = self.send()
        self.assertEqual(call.call_args.args, ("PUT", SMS_SEND))
        self.assertEqual(call.call_args.kwargs["json"], {"phoneNumber": {"id": 27}, "mode": "sms"})
        self.assertEqual(call.call_args.kwargs["verify"], "/fake/ca.pem")
        self.assertEqual(call.call_args.kwargs["headers"]["Content-Type"], "application/json")
        self.assertEqual(result["status"], "2fa_required")

    def test_unlisted_phone_never_sends(self):
        self.begin()
        with patch("two_factor.requests.request") as call:
            with self.assertRaisesRegex(SecurityError, "E_2FA_PHONE"):
                self.flow.send_sms("test@example.test", 1)
            call.assert_not_called()

    def test_failed_send_does_not_claim_a_code_was_sent(self):
        self.begin()
        with patch("two_factor.requests.request", return_value=response(status=403)):
            with self.assertRaisesRegex(SecurityError, "E_2FA_HTTP_403"):
                self.flow.send_sms("test@example.test", 27)
        self.assertEqual(self.gsa._load_pending()["method"], "choose_sms")

    def test_resend_cooldown_even_after_failed_request(self):
        self.begin()
        self.send()
        with patch("two_factor.requests.request") as call:
            with self.assertRaisesRegex(SecurityError, "E_2FA_COOLDOWN"):
                self.flow.send_sms("test@example.test", 27)
            call.assert_not_called()

    def test_complete_sms_posts_to_sms_endpoint_then_finalizes(self):
        self.begin()
        self.send()
        self.gsa._authenticate_once.return_value = ({"fake": "data"}, None)
        with patch("two_factor.requests.request", return_value=response()) as call:
            result = self.flow.complete("test@example.test", "fake-password", "123456")
        self.assertEqual(call.call_args.args, ("POST", SMS_VERIFY))
        self.assertEqual(call.call_args.kwargs["json"], {"phoneNumber": {"id": 27}, "mode": "sms", "securityCode": {"code": "123456"}})
        self.assertEqual(result["status"], "authenticated")
        self.gsa._submit_trusted.assert_not_called()

    def test_invalid_code_does_not_reauthenticate(self):
        self.begin()
        self.send()
        self.gsa._authenticate_once.reset_mock()
        with patch("two_factor.requests.request", return_value=response(status=400)):
            with self.assertRaises(SecurityError):
                self.flow.complete("test@example.test", "fake-password", "111111")
        self.gsa._authenticate_once.assert_not_called()

    def test_pending_expiry_uses_original_creation_time(self):
        self.begin()
        value = self.gsa._load_pending()
        value["created_at"] = time.time() - 601
        self.flow.save(value)
        with self.assertRaisesRegex(SecurityError, "E_2FA_EXPIRED"):
            self.flow.send_sms("test@example.test", 27)
        self.assertFalse(self.path.exists())

    def test_trusted_device_path_still_uses_trusted_endpoint(self):
        self.gsa._authenticate_once.return_value = ({"adsid": "fake", "GsIdmsToken": "FAKE"}, "trustedDeviceSecondaryAuth")
        self.assertEqual(self.flow.begin("test@example.test", "fake")["method"], "trusteddevice")
        self.gsa._trigger_trusted.assert_called_once()
        self.gsa._authenticate_once.return_value = ({}, None)
        self.flow.complete("test@example.test", "fake", "123456")
        self.gsa._submit_trusted.assert_called_once()

    def test_html_phone_list_and_json_null_security_state(self):
        reply = Mock()
        reply.json.side_effect = ValueError()
        reply.text = '<script class="boot_args">' + json.dumps({"direct": {"phoneNumberVerification": {"trustedPhoneNumbers": self.phones}}}) + '</script>'
        self.assertEqual(trusted_phones(reply)[0]["id"], 27)
        self.begin()
        with patch("two_factor.requests.request", return_value=response({"securityCode": None})):
            self.assertEqual(self.flow.send_sms("test@example.test", 27)["method"], "sms")

    def test_new_routes_stay_restricted_to_apple(self):
        for method, url in (("GET", AUTH), ("PUT", SMS_SEND), ("POST", SMS_VERIFY)):
            validate_http(requests.Request(method, url).prepare())
            with self.assertRaises(SecurityError):
                validate_http(requests.Request(method, url.replace("gsa.apple.com", "mac-ani.jkcoxson.com")).prepare())

    def test_unverified_code_state_only_rejects_verification_not_send(self):
        self.begin()
        with patch("two_factor.requests.request", return_value=response({"securityCode": {"valid": False}})):
            self.assertEqual(self.flow.send_sms("test@example.test", 27)["method"], "sms")
            self.gsa._authenticate_once.reset_mock()
            with self.assertRaisesRegex(SecurityError, "E_2FA_REJECTED"):
                self.flow.complete("test@example.test", "fake", "123456")
            self.gsa._authenticate_once.assert_not_called()


if __name__ == "__main__":
    unittest.main()
