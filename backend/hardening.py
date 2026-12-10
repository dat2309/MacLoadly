"""Small compatibility layer around the exact reviewed EmLoad engine."""
import base64
import hashlib
import importlib.util
import json
import logging
import os
from pathlib import Path
import re
import resource
import subprocess
import threading

from keychain_store import KeychainStore, SigningDirectory, SecurityError
from network_policy import ANISETTE_HOST, validate_websocket_message


def safe_error(exc):
    if isinstance(exc, SecurityError):
        return str(exc)
    if isinstance(exc, RuntimeError) and str(exc) in (
        "NTDLoadly đang xử lý yêu cầu khác. Vui lòng thử lại.",
        "MacLoadly đang xử lý yêu cầu khác. Vui lòng thử lại.",
    ):
        return "[E_BUSY] Một yêu cầu MacLoadly khác đang chạy. Chờ hoàn tất rồi quét lại."
    # Engine/server errors can contain account identifiers, tokens or response bodies.
    code = re.search(r"Apple error (-?\d+)\b", str(exc))
    if code:
        return f"Apple từ chối thao tác (mã {code.group(1)}). Không tự thử lại đăng nhập."
    import errno
    import requests
    if isinstance(exc, requests.exceptions.SSLError):
        return "[E_TLS] Không xác minh được chứng chỉ HTTPS. Kiểm tra ngày giờ Mac và phần mềm lọc HTTPS; không tắt kiểm tra TLS."
    if isinstance(exc, (requests.exceptions.Timeout, TimeoutError)):
        return "[E_TIMEOUT] Kết nối quá thời gian chờ. Kiểm tra mạng rồi thử lại."
    if isinstance(exc, requests.exceptions.HTTPError):
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if isinstance(status, int) and 100 <= status <= 599:
            return f"[E_HTTP_{status}] Dịch vụ trả lỗi HTTP {status}. Thử lại sau; không tự gửi lại mật khẩu."
        return "[E_HTTP] Dịch vụ từ chối yêu cầu HTTPS."
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "[E_NETWORK] Không kết nối được dịch vụ. Kiểm tra DNS, Internet hoặc phần mềm chặn kết nối."
    if isinstance(exc, OSError) and exc.errno in (errno.EPERM, errno.EACCES):
        return "[E_PERMISSION] macOS từ chối quyền truy cập dịch vụ hoặc file. Mở bản MacLoadly.app đã build và kiểm tra quyền hệ thống."
    if isinstance(exc, (ConnectionRefusedError, ConnectionResetError, BrokenPipeError)):
        return "[E_DEVICE_CONNECTION] Kết nối bị từ chối hoặc gián đoạn. Cắm lại cáp, mở khóa iPhone và chọn Trust."
    if isinstance(exc, FileNotFoundError):
        return "[E_FILE_MISSING] Thiếu file IPA, cấu hình hoặc công cụ. Chạy Chẩn đoán để kiểm tra thiết lập."
    if isinstance(exc, json.JSONDecodeError):
        return "[E_JSON] Dữ liệu cấu hình hoặc phản hồi dịch vụ không hợp lệ; không ghi đè dữ liệu hiện có."
    module = type(exc).__module__
    if module == "emload.developer":
        code = re.match(r"(-?\d{1,10}):", str(exc))
        suffix = f" (mã {code.group(1)})" if code else ""
        return "[E_DEVELOPER] Apple từ chối yêu cầu developer" + suffix + ". Kiểm tra quyền tài khoản, điều khoản Apple Developer và giới hạn thiết bị/App ID/chứng chỉ."
    if module == "emload.ipa":
        return "[E_IPA_INVALID] Không đọc được cấu trúc IPA. Kiểm tra ZIP, Payload/*.app và Info.plist; file có thể hỏng hoặc không phải IPA iOS."
    if module == "emload.signing":
        return "[E_SIGN] Không ký được IPA. Kiểm tra IPA chưa mã hóa, chứng chỉ và provisioning profile."
    if module == "emload.sideload":
        return "[E_SIDELOAD] Engine không hoàn tất sideload. Kiểm tra IPA đúng nền tảng iOS và trạng thái thiết bị."
    if module == "emload.gsa":
        text = str(exc)
        if "not signed in" in text or "sign in again" in text:
            return "[E_AUTH_REQUIRED] Phiên Apple chưa có hoặc đã hết hiệu lực. Đăng nhập lại trong MacLoadly."
        if "SMS 2FA" in text:
            return "[E_2FA_SMS] Engine chưa hỗ trợ xác thực SMS. Cần mã từ thiết bị Apple tin cậy."
        http = re.search(r"HTTP (\d{3})\b", text)
        if http:
            return f"[E_APPLE_HTTP_{http.group(1)}] Dịch vụ đăng nhập Apple chưa xử lý được yêu cầu. Thử lại sau."
        return "[E_APPLE_AUTH] Lỗi trong luồng đăng nhập hoặc xác thực Apple; chưa xác nhận đăng nhập thành công."
    if module in ("emload.anisette", "emload.anisette_remote"):
        return "[E_ANISETTE] Không tạo được dữ liệu anisette. Dịch vụ provisioning có thể đang lỗi hoặc không tương thích."
    if module.startswith("pymobiledevice3") or module == "emload.device":
        return "[E_DEVICE] Không giao tiếp được với iPhone. Mở khóa, kết nối cáp, chọn Trust và kiểm tra Developer Mode."
    if isinstance(exc, (KeyError, TypeError, AttributeError)):
        return "[E_ENGINE_DATA] Engine nhận dữ liệu không đúng định dạng dự kiến. Cần kiểm tra tương thích phiên bản; không tự thử lại mật khẩu."
    return "[E_OPERATION] Thao tác chưa hoàn tất. Chi tiết nhạy cảm đã được ẩn; dùng Chẩn đoán để kiểm tra từng thành phần."


def verify_engine(manifest_path):
    spec = importlib.util.find_spec("emload")
    if not spec or not spec.origin:
        raise SecurityError("Không tìm thấy engine đã kiểm tra.")
    root = Path(spec.origin).resolve().parent
    manifest = json.loads(Path(manifest_path).read_text())
    actual_names = {str(p.relative_to(root)) for p in root.rglob("*") if p.suffix in (".py", ".pem")}
    if actual_names != set(manifest["files"]):
        raise SecurityError("Danh sách file engine đã thay đổi. Dừng trước khi xử lý tài khoản.")
    for name, digest in manifest["files"].items():
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != digest:
            raise SecurityError("Mã nguồn engine không khớp bản đã kiểm tra. Đã dừng thao tác.")


def secret_file_candidates(root):
    engine = root / "Engine/EmLoad"
    candidates = list((engine / "session").rglob("*.json"))
    candidates += list((engine / "signing").rglob("certificate.json"))
    candidates += list((engine / "signing").rglob("identity.p12"))
    candidates += [engine / "anisette/remote-v3.json"]
    candidates += [engine / "anisette/anisette.bin"]
    return [p for p in candidates if p.is_file()]


def memory_key_pipe(data):
    """Send PEM once through an anonymous pipe, with no private-key disk file."""
    reader, writer = os.pipe()
    def send():
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(writer, view):]
        except BrokenPipeError:
            pass
        finally:
            os.close(writer)
    threading.Thread(target=send, daemon=True).start()
    return reader


def secure_sign(signing, store, input_ipa, output_ipa, *, p12_path, p12_password, profile_path,
                bundle_id=None, display_name=None, bundle_version=None, remove_extensions=True,
                remove_watch=True, remove_uisd=True, enable_file_sharing=False, entitlements=None,
                zip_level=6, temp_folder=None):
    from install_performance import local_signed_archive
    if local_signed_archive.get() and zip_level == 6:
        zip_level = 1
    prefix = "ntd-keychain://"
    if not p12_path.startswith(prefix):
        raise SecurityError("Đã chặn ký bằng file khóa ngoài Keychain.")
    from cryptography.hazmat.primitives.serialization import pkcs12, Encoding, PrivateFormat, NoEncryption
    key, certificate, _ = pkcs12.load_key_and_certificates(
        store.path(p12_path[len(prefix):]).read_bytes(), p12_password.encode())
    if key is None or certificate is None:
        raise SecurityError("Khóa ký trong Keychain không hợp lệ.")
    # zsign's P12 reader retries/reseeks, which pipes cannot support. A PEM key
    # is read once; zsign matches its public certificate from the profile.
    fd = memory_key_pipe(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    try:
        command = [signing.resolve_zsign(), "-k", f"/dev/fd/{fd}",
                   "-m", profile_path, "-z", str(zip_level), "-o", output_ipa]
        for flag, value in (("-t", temp_folder), ("-b", bundle_id), ("-n", display_name),
                            ("-r", bundle_version), ("-e", entitlements)):
            if value:
                command += [flag, value]
        for flag, enabled in (("-E", remove_extensions), ("-W", remove_watch),
                              ("-U", remove_uisd), ("-S", enable_file_sharing)):
            if enabled:
                command.append(flag)
        command.append(input_ipa)
        result = subprocess.run(command, pass_fds=(fd,), capture_output=True, timeout=600)
        if result.returncode:
            raise SecurityError("zsign không ký được IPA. Không xuất log thô vì có thể chứa dữ liệu nhạy cảm.")
        return {"output": output_ipa, "log": ""}
    finally:
        os.close(fd)


def install(root, initial, manifest):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    logging.disable(logging.CRITICAL)
    verify_engine(manifest)
    from emload import paths, anisette, anisette_remote, signing, tls
    store = KeychainStore(initial)
    # No inherited choice of third-party provider or local-library download.
    os.environ["EMLOAD_ANISETTE"] = "remote"
    os.environ["EMLOAD_ANISETTE_SERVER"] = f"https://{ANISETTE_HOST}"
    original_signing_dir = paths.signing_dir
    paths.pending_2fa_file = lambda: store.path("session/pending.json")
    paths.active_account_file = lambda: store.path("session/active.json")
    paths.accounts_dir = lambda: store.path("session/accounts")
    paths.account_file = lambda email: store.path(f"session/accounts/{paths.account_slug(email)}.json")
    paths.signing_dir = lambda account_slug_=None: SigningDirectory(original_signing_dir(account_slug_), store, account_slug_)

    def load_remote():
        item = store.path("anisette/remote-v3.json")
        if not item.exists():
            return anisette_remote._State.new()
        raw = json.loads(item.read_text())
        identifier = base64.b64decode(raw["identifier"], validate=True)
        if len(identifier) != 16:
            raise SecurityError("Dữ liệu anisette trong Keychain không hợp lệ.")
        adi = raw.get("adi_pb")
        return anisette_remote._State(identifier, base64.b64decode(adi, validate=True) if adi else None)

    def save_remote(state, server):
        store.path("anisette/remote-v3.json").write_text(json.dumps({
            "identifier": state.identifier_b64,
            "adi_pb": base64.b64encode(state.adi_pb).decode() if state.adi_pb else None,
            "server": f"https://{ANISETTE_HOST}",
        }))

    anisette_remote._load_state = load_remote
    anisette_remote._save_state = save_remote
    original_anisette_status = anisette.status
    def anisette_status():
        status = original_anisette_status()
        return {**status, "state_cached": store.path("anisette/remote-v3.json").exists(), "state_path": "macOS Keychain"}
    anisette.status = anisette_status
    original_ws_init = anisette_remote._WebSocket.__init__
    original_ws_send = anisette_remote._WebSocket.send_text

    def ws_init(socket, url):
        if url != f"wss://{ANISETTE_HOST}/v3/provisioning_session":
            raise SecurityError("Đã chặn WebSocket ngoài dịch vụ provisioning được phép.")
        with (root / "network-audit.jsonl").open("a") as stream:
            stream.write(json.dumps({"event": "allowed", "host": ANISETTE_HOST, "method": "WSS", "path": "/v3/provisioning_session"}) + "\n")
        original_ws_init(socket, url)

    def ws_send(socket, text):
        validate_websocket_message(text)
        original_ws_send(socket, text)

    anisette_remote._WebSocket.__init__ = ws_init
    anisette_remote._WebSocket.send_text = ws_send
    signing.sign_ipa = lambda *args, **kwargs: secure_sign(signing, store, *args, **kwargs)
    from network_policy import install as install_network
    install_network(tls.ca_bundle(), root / "network-audit.jsonl")
    from emload import gsa
    from two_factor import install as install_two_factor
    install_two_factor(gsa, anisette, tls)
    from existing_signing import protect_signing
    protect_signing()
    from install_performance import reuse_team_list
    reuse_team_list()
    return store


def migrate(root, store, finish=False):
    """Two-phase migration: app persists Keychain, then a fresh request cleans up."""
    base = root / "Engine/EmLoad"
    files = secret_file_candidates(root)
    for path in files:
        name = str(path.relative_to(base))
        if name in ("signing/certificate.json", "signing/identity.p12"):
            name = name.replace("signing/", "signing/default/", 1)
        data = path.read_bytes()
        if finish:
            if not store.path(name).exists() or store.path(name).read_bytes() != data:
                raise SecurityError("Không xác nhận được dữ liệu Keychain. Đã giữ nguyên file cũ.")
            path.unlink()
        else:
            if store.path(name).exists() and store.path(name).read_bytes() != data:
                raise SecurityError("Dữ liệu cũ khác dữ liệu Keychain. Đã giữ nguyên cả hai để tránh mất phiên.")
            store.path(name).write_bytes(data)
    return len(files)
