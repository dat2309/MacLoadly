"""Apple 2FA: select an actual trusted phone, request SMS, validate, finalize.

Protocol references: SideStore/apple-private-apis and malmeloo/FindMy.py.
Never guess phone ID 1, retry credentials automatically, or log server bodies.
"""
import json
import re
import time
from html.parser import HTMLParser

import requests
from keychain_store import SecurityError

AUTH = "https://gsa.apple.com/auth"
SMS_SEND = AUTH + "/verify/phone"
SMS_VERIFY = SMS_SEND + "/securitycode"


class BootArgs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.capture = False
        self.chunks = []

    def handle_starttag(self, tag, attrs):
        self.capture = tag == "script" and "boot_args" in dict(attrs).get("class", "").split()

    def handle_endtag(self, tag):
        if tag == "script":
            self.capture = False

    def handle_data(self, text):
        if self.capture:
            self.chunks.append(text)


def trusted_phones(response):
    try:
        document = response.json()
    except ValueError:
        parser = BootArgs()
        parser.feed(response.text)
        try:
            document = json.loads("".join(parser.chunks))
        except ValueError:
            raise SecurityError("[E_2FA_PHONE_LIST] Apple không trả danh sách số tin cậy ở định dạng hỗ trợ.") from None
    if not isinstance(document, dict):
        raise SecurityError("[E_2FA_PHONE_LIST] Danh sách xác thực của Apple không hợp lệ.")
    direct = document.get("direct") or {}
    nested = direct.get("phoneNumberVerification") or {} if isinstance(direct, dict) else {}
    if not isinstance(nested, dict):
        nested = {}
    numbers = document.get("trustedPhoneNumbers", nested.get("trustedPhoneNumbers", []))
    phones = []
    for number in numbers if isinstance(numbers, list) else []:
        if not isinstance(number, dict) or type(number.get("id")) is not int or not 0 <= number["id"] <= 0xFFFFFFFF:
            continue
        digits = re.sub(r"\D", "", str(number.get("lastTwoDigits") or number.get("numberWithDialCode") or ""))
        label = "•••• " + digits[-2:] if len(digits) >= 2 else "Số tin cậy #" + str(number["id"])
        if number["id"] not in {phone["id"] for phone in phones}:
            phones.append({"id": number["id"], "label": label})
    return phones[:10]


class TwoFactor:
    def __init__(self, gsa, anisette, tls):
        self.gsa, self.anisette, self.tls = gsa, anisette, tls

    def load(self, email):
        path = self.gsa.paths.pending_2fa_file()
        pending = self.gsa._load_pending()
        if not pending or time.time() - pending.get("created_at", path.stat().st_mtime) > 600:
            self.gsa._clear_pending()
            raise SecurityError("[E_2FA_EXPIRED] Phiên xác thực hết hạn. Đóng cửa sổ và đăng nhập lại.")
        if pending.get("email", "").casefold() != email.strip().casefold():
            raise SecurityError("[E_2FA_ACCOUNT] Email không khớp phiên xác thực đang chờ.")
        return pending

    def save(self, pending):
        self.gsa.paths.pending_2fa_file().write_text(json.dumps(pending))

    def request(self, method, url, pending, payload=None):
        anisette = self.anisette.get_headers()
        headers = self.gsa._twofa_headers(pending["adsid"], pending["idms"], anisette)
        headers.update({"Content-Type": "application/json", "Accept": "application/json", "Loc": anisette.get("X-Apple-Locale", "en_US")})
        response = requests.request(method, url, headers=headers, json=payload, timeout=30, verify=self.tls.ca_bundle())
        if not 200 <= response.status_code < 300:
            raise SecurityError(f"[E_2FA_HTTP_{response.status_code}] Apple từ chối yêu cầu xác thực. Chưa xác nhận gửi/nhận mã thành công; không tự thử lại.")
        if response.content:
            try:
                body = response.json()
            except ValueError:
                body = {}
            security_code = body.get("securityCode") if isinstance(body, dict) else None
            if isinstance(body, dict) and (body.get("serviceErrors") or (url == SMS_VERIFY and isinstance(security_code, dict) and security_code.get("valid") is False)):
                raise SecurityError("[E_2FA_REJECTED] Apple không chấp nhận yêu cầu hoặc mã xác thực. Không lưu nội dung phản hồi nhạy cảm.")
        return response

    def begin(self, email, password):
        self.gsa._clear_pending()
        headers = self.anisette.get_headers()
        data, secondary = self.gsa._authenticate_once(email, password, headers)
        if not secondary:
            return self.gsa._finalize_session(email, data, headers)
        if secondary not in ("trustedDeviceSecondaryAuth", "secondaryAuth"):
            raise SecurityError("[E_2FA_UNSUPPORTED] Apple yêu cầu một bước xác minh khác mà MacLoadly chưa hỗ trợ.")
        pending = {"email": email, "adsid": data["adsid"], "idms": data["GsIdmsToken"],
                   "created_at": time.time(), "method": "trusteddevice" if secondary == "trustedDeviceSecondaryAuth" else "choose_sms"}
        if pending["method"] == "trusteddevice":
            self.gsa._trigger_trusted(pending["adsid"], pending["idms"], self.anisette.get_headers())
            self.save(pending)
            return {"status": "2fa_required", "method": "trusteddevice"}
        response = self.request("GET", AUTH, pending)
        pending["phones"] = trusted_phones(response)
        if not pending["phones"]:
            raise SecurityError("[E_2FA_NO_PHONE] Không lấy được số điện thoại tin cậy từ Apple. MacLoadly chưa gửi SMS.")
        self.save(pending)
        return {"status": "choose_sms", "method": "sms", "phones": pending["phones"]}

    def send_sms(self, email, phone_id):
        pending = self.load(email)
        if pending.get("method") not in ("choose_sms", "sms"):
            raise SecurityError("[E_2FA_STATE] Phiên này không chờ xác thực SMS.")
        phone = next((p for p in pending.get("phones", []) if type(phone_id) is int and p["id"] == phone_id), None)
        if phone is None:
            raise SecurityError("[E_2FA_PHONE] Chỉ được chọn một số tin cậy Apple đã trả về.")
        if time.time() - pending.get("last_attempt", 0) < 60:
            raise SecurityError("[E_2FA_COOLDOWN] Chờ ít nhất 60 giây trước khi yêu cầu gửi lại SMS.")
        pending["last_attempt"] = time.time()
        self.save(pending)  # Persist cooldown even when Apple/network rejects the send.
        self.request("PUT", SMS_SEND, pending, {"phoneNumber": {"id": phone_id}, "mode": "sms"})
        pending.update(method="sms", phone_id=phone_id)
        self.save(pending)
        return {"status": "2fa_required", "method": "sms", "destination": phone["label"]}

    def complete(self, email, password, code):
        pending = self.load(email)
        if not re.fullmatch(r"[0-9]{6}", code):
            raise SecurityError("Mã xác thực phải gồm 6 chữ số.")
        method = pending.get("method")
        if method == "sms":
            self.request("POST", SMS_VERIFY, pending, {"phoneNumber": {"id": pending["phone_id"]}, "mode": "sms", "securityCode": {"code": code}})
        elif method == "trusteddevice":
            self.gsa._submit_trusted(pending["adsid"], pending["idms"], code, self.anisette.get_headers())
        elif method != "verified":
            raise SecurityError("[E_2FA_STATE] Chọn số và yêu cầu gửi mã trước khi xác nhận.")
        pending["method"] = "verified"
        self.save(pending)
        headers = self.anisette.get_headers()
        data, secondary = self.gsa._authenticate_once(email, password, headers)
        if secondary:
            self.gsa._clear_pending()
            raise SecurityError("[E_2FA_NOT_COMPLETE] Apple đã nhận mã nhưng vẫn yêu cầu xác thực. Đã dừng, không tự đăng nhập hoặc gửi mã tiếp.")
        return self.gsa._finalize_session(email, data, headers)


def install(gsa, anisette, tls):
    flow = TwoFactor(gsa, anisette, tls)
    gsa.begin_login, gsa.complete_2fa = flow.begin, flow.complete
    gsa.request_sms = flow.send_sms
