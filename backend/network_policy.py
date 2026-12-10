"""Constrain the reviewed engine's HTTP and anisette WebSocket call sites.

This is an application policy, not an OS firewall for arbitrary Python code.
"""
import base64
import json
import re
from urllib.parse import urlsplit, parse_qs

from keychain_store import SecurityError

ANISETTE_HOST = "mac-ani.jkcoxson.com"
APPLE_PATHS = {
    "gsa.apple.com": {
        ("GET", "/auth"),
        ("PUT", "/auth/verify/phone"),
        ("POST", "/auth/verify/phone/securitycode"),
        ("POST", "/grandslam/GsService2"),
        ("GET", "/auth/verify/trusteddevice"),
        ("GET", "/grandslam/GsService2/validate"),
        ("POST", "/grandslam/MidService/startMachineProvisioning"),
        ("POST", "/grandslam/MidService/finishMachineProvisioning"),
    }
}
DEVELOPER_ACTIONS = {
    "listTeams.action", "ios/listDevices.action", "ios/addDevice.action",
    "ios/listAllDevelopmentCerts.action", "ios/submitDevelopmentCSR.action",
    "ios/revokeDevelopmentCert.action", "ios/listAppIds.action", "ios/addAppId.action",
    "ios/downloadTeamProvisioningProfile.action",
}
REMOTE_ROUTES = {
    ("GET", "/v3/client_info"): set(),
    ("POST", "/v3/get_headers"): {"identifier", "adi_pb"},
}


def validate_http(request):
    parsed = urlsplit(request.url)
    if parsed.scheme != "https" or parsed.port not in (None, 443) or parsed.username or parsed.password or parsed.fragment:
        raise SecurityError("Đã chặn kết nối không đáp ứng chính sách HTTPS.")
    host, method, path = parsed.hostname, request.method.upper(), parsed.path
    allowed = (method, path) in APPLE_PATHS.get(host, set())
    if host == "developerservices2.apple.com":
        prefix = "/services/QH65B2/"
        allowed = method == "POST" and path.startswith(prefix) and path[len(prefix):] in DEVELOPER_ACTIONS
        if parsed.query and parse_qs(parsed.query) != {"clientId": ["XABBG36SBA"]}:
            allowed = False
    elif host == ANISETTE_HOST and (method, path) in REMOTE_ROUTES and not parsed.query:
        allowed = True
        forbidden = ("authorization", "cookie", "security-code", "proxy-authorization")
        for key in request.headers:
            if key.lower() in forbidden or key.lower().startswith(("x-apple-", "x-mme-")):
                raise SecurityError("Đã chặn gửi header đăng nhập Apple tới dịch vụ anisette.")
        try:
            body = json.loads(request.body) if request.body else {}
            if not isinstance(body, dict) or set(body) != REMOTE_ROUTES[(method, path)]:
                raise ValueError()
            for key, value in body.items():
                raw = base64.b64decode(value, validate=True)
                if (key == "identifier" and len(raw) != 16) or not 1 <= len(raw) <= 65536:
                    raise ValueError()
        except Exception:
            raise SecurityError("Đã chặn payload anisette ngoài định dạng được phép.") from None
    if not allowed or (host != "developerservices2.apple.com" and parsed.query):
        raise SecurityError("Đã chặn địa chỉ hoặc API ngoài danh sách được phép.")
    return host, method, path


def validate_websocket_message(text):
    try:
        value = json.loads(text)
        if not isinstance(value, dict) or set(value) not in ({"identifier"}, {"spim"}, {"ptm", "tk"}):
            raise ValueError()
        for item in value.values():
            if not isinstance(item, str) or not re.fullmatch(r"[A-Za-z0-9+/=]{1,8192}", item):
                raise ValueError()
    except Exception:
        raise SecurityError("Đã chặn payload WebSocket ngoài giao thức provisioning.") from None


def install(ca_bundle, audit_path):
    import requests
    original_init = requests.Session.__init__
    original_send = requests.Session.send

    def init(session, *args, **kwargs):
        original_init(session, *args, **kwargs)
        session.trust_env = False  # No environment proxy, .netrc, or CA overrides.

    def audit(event, host=None, method=None, path=None):
        # No query, headers, bodies, IP addresses, or account identifiers.
        with audit_path.open("a") as stream:
            stream.write(json.dumps({"event": event, "host": host, "method": method, "path": path}) + "\n")

    def send(session, request, **kwargs):
        try:
            host, method, path = validate_http(request)
            if kwargs.get("verify") is False or kwargs.get("proxies"):
                raise SecurityError("Đã chặn tắt TLS hoặc sử dụng proxy.")
        except Exception:
            audit("blocked")
            raise
        kwargs.update(verify=ca_bundle, proxies={}, allow_redirects=False)
        kwargs.setdefault("timeout", 30)
        audit("allowed", host, method, path)
        response = original_send(session, request, **kwargs)
        if 300 <= response.status_code < 400:
            response.close()
            raise SecurityError("Đã chặn chuyển hướng HTTP để bảo vệ thông tin đăng nhập.")
        return response

    requests.Session.__init__ = init
    requests.Session.send = send
