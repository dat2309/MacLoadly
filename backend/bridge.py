"""One JSON request on stdin, one JSON response on stdout. Secrets never in argv."""
import contextlib
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import re
from datetime import datetime, timedelta, timezone

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scheduler import eligible, parse_date
from install_performance import reuse_ipa_inspection, signing_transport, stage_signed_ipa
from hardening import safe_error, secret_file_candidates
from keychain_store import SecurityError

os.umask(0o077)
ROOT = Path(os.environ.get("NTDLOADLY_DATA_DIR", Path.home() / "Library/Application Support/NTDLoadly"))
ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
os.environ["EMLOAD_DATA_DIR"] = str(ROOT / "Engine")
os.environ["EMLOAD_CONNECTION"] = "auto"
STATE = ROOT / "library.json"
VAULT = None
DISCOVERY = None


def read_state():
    # Corrupt state must fail visibly, never silently discard the user's library.
    return json.loads(STATE.read_text()) if STATE.exists() else {"apps": [], "automatic": True}


def save_state(state):
    fd, temporary = tempfile.mkstemp(dir=ROOT, prefix=".library-")
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(state, stream, ensure_ascii=False, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, STATE)
    finally:
        Path(temporary).unlink(missing_ok=True)


def now():
    return datetime.now(timezone.utc)


def public_account():
    from emload import gsa
    status = gsa.status()
    # Never forward developer tokens, account IDs, or raw authentication results.
    return {"signed_in": bool(status.get("authenticated")), "email": status.get("email") or ""}


def devices():
    from emload import device
    unique = {}
    for row in device.list_devices():
        serial = row.get("serial")
        if not serial:
            continue
        if serial in unique and unique[serial]["connection"] == "USB":
            continue
        connection = "Wi-Fi" if row.get("connection_type") == "Network" else (row.get("connection_type") or "Unknown")
        if row.get("source") == "CoreDevice":
            connection += " · Xcode/CoreDevice"
        unique[serial] = {"udid": serial, "name": row.get("name") or "iPhone / iPad",
                          "connection": connection,
                          "ready": row.get("paired", True)}
    return list(unique.values())


def device_snapshot():
    try:
        connected = devices()
        device_error = ""
        if not connected and DISCOVERY is not None and DISCOVERY.warning:
            device_error = DISCOVERY.warning + " Kiểm tra quyền Local Network cho MacLoadly và mở khóa iPhone."
    except Exception as exc:
        connected, device_error = [], "Kết nối iPhone: " + safe_error(exc)
    return {"devices": connected, "device_error": device_error}


def snapshot(state):
    from emload import gsa
    connection = device_snapshot()
    try:
        account = public_account()
    except gsa.GsaError:
        account = {"signed_in": False, "email": ""}
    from existing_signing import has_imported_identity
    account["xcode_identity"] = account["signed_in"] and has_imported_identity(account["email"])
    return {**state, **connection, "account": account,
            "security": {"legacy_files": len(secret_file_candidates(ROOT)),
                         "anisette_provider": "mac-ani.jkcoxson.com"}}


def entry_id(result):
    return hashlib.sha256((result["udid"] + ":" + result["bundle_id"]).encode()).hexdigest()


def record_signed_app(state, info, udid, expiry=None, *, adopted=False):
    bundle = info.get("bundle_id")
    if not isinstance(bundle, str) or not bundle:
        raise SecurityError("[E_IPA_BUNDLE_ID] IPA thiếu Bundle ID hợp lệ.")
    record = {"udid": udid, "bundle_id": bundle, "name": info.get("display_name"),
              "enabled": False, "signed_only": True,
              "expires_at": expiry.isoformat() if expiry else None,
              "last_success": None if adopted else now().isoformat()}
    record["id"] = entry_id(record)
    current = next((entry for entry in state["apps"] if entry["id"] == record["id"]), None)
    if adopted and current is not None:
        return
    state["apps"] = [entry for entry in state["apps"] if entry["id"] != record["id"]] + [record]
    save_state(state)


def track_installed(state, request):
    from emload import apps, ipa
    source = Path(request["ipa"]).resolve(strict=True)
    info = ipa.inspect(str(source))
    bundle = info.get("bundle_id")
    if not isinstance(bundle, str) or not bundle:
        raise SecurityError("[E_IPA_BUNDLE_ID] IPA thiếu Bundle ID hợp lệ.")
    udid = request["udid"]
    phone = DISCOVERY.prepare(udid) if DISCOVERY is not None else None
    if phone and phone.get("source") == "CoreDevice":
        installed = DISCOVERY.core.installed_app(udid, bundle)
    else:
        installed = apps.list_installed(udid).get(bundle)
    if not installed:
        raise SecurityError("[E_TRACK_NOT_INSTALLED] Không tìm thấy app có Bundle ID này trên iPhone đã chọn.")
    record_signed_app(state, info, udid, adopted=True)
    return snapshot(state)


def install(state, request):
    from emload import ipa, sideload
    phase = "READ_IPA"
    try:
        source = Path(request["ipa"]).resolve(strict=True)
        if request.get("action") == "install_signed":
            from emload import apps
            from existing_signing import check_embedded_profile
            with tempfile.TemporaryDirectory(prefix="MacLoadly-signed-") as folder:
                staged = Path(folder) / "signed.ipa"
                stage_signed_ipa(source, staged)
                info = ipa.inspect(str(staged))
                if info.get("encrypted"):
                    raise SecurityError("[E_IPA_ENCRYPTED] IPA bị mã hóa FairPlay.")
                if not isinstance(info.get("bundle_id"), str) or not info["bundle_id"]:
                    raise SecurityError("[E_IPA_BUNDLE_ID] IPA thiếu Bundle ID hợp lệ.")
                expiry = check_embedded_profile(staged, request["udid"])
                phase = "DEVICE"
                if DISCOVERY is not None:
                    DISCOVERY.prepare(request["udid"])
                phase = "INSTALL"
                apps.install(str(staged), request["udid"])
            phase = "SAVE_RECORD"
            record_signed_app(state, info, request["udid"], expiry)
            return snapshot(state)
        phase = "CACHE_IPA"
        library = ROOT / "IPAs"
        library.mkdir(exist_ok=True)
        digest = hashlib.sha256()
        with tempfile.NamedTemporaryFile(dir=library, suffix=".partial", delete=False) as output:
            temporary = Path(output.name)
            try:
                with source.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        output.write(chunk)
                        digest.update(chunk)
                output.close()
                cached = library / (digest.hexdigest() + ".ipa")
                new_cache_entry = not cached.exists()
                phase = "READ_IPA"
                info = ipa.inspect(str(temporary if new_cache_entry else cached))
                if info.get("encrypted"):
                    raise SecurityError("[E_IPA_ENCRYPTED] IPA bị mã hóa FairPlay, không thể ký lại. Dùng IPA do bạn tự build hoặc bản chưa mã hóa hợp lệ.")
                if new_cache_entry:
                    phase = "CACHE_IPA"
                    temporary.replace(cached)
            finally:
                temporary.unlink(missing_ok=True)
        phase = "DEVICE"
        phone = DISCOVERY.prepare(request["udid"]) if DISCOVERY is not None else None
        phase = "PREPARE_SIGNING"
        def progress(step, *_):
            nonlocal phase
            # Never use free-form engine messages as diagnostics.
            phase = {"provision": "PROVISION", "sign": "SIGN", "install": "INSTALL"}.get(step, phase)
        from existing_signing import has_imported_identity
        from emload import gsa
        email = gsa.status().get("email")
        options = {"bundle_id": info["bundle_id"]} if has_imported_identity(email) else {}
        with reuse_ipa_inspection(ipa, cached, info), signing_transport(bool(phone and phone.get("source") == "CoreDevice")):
            result = sideload.run_sideload(str(cached), request["udid"], remove_extensions=True,
                                           on_progress=progress, **options)
        phase = "SAVE_RECORD"
        # Preserve exact installed identity and options for future reinstalls.
        from emload import registry
        record = registry.get(result["bundle_id"])
        if not record:
            raise RuntimeError("Cài xong nhưng engine không trả về thông tin để gia hạn.")
        record.update(id=entry_id(result), enabled=True, last_success=now().isoformat(), last_error="")
        state["apps"] = [v for v in state["apps"] if v["id"] != record["id"]] + [record]
        save_state(state)
        return snapshot(state)
    except Exception as exc:
        labels = {"DEVICE": "kiểm tra kết nối iPhone", "READ_IPA": "đọc IPA",
                  "CACHE_IPA": "sao chép IPA vào thư viện", "PREPARE_SIGNING": "chuẩn bị ký",
                  "PROVISION": "xin chứng chỉ/profile từ Apple", "SIGN": "ký IPA",
                  "INSTALL": "cài IPA lên iPhone", "SAVE_RECORD": "lưu thông tin app đã cài"}
        raise SecurityError(f"[E_ADD_{phase}] Lỗi khi {labels[phase]}. " + safe_error(exc)) from None


def refresh(state, force=False, selected=None):
    from emload import sideload, registry
    renewable = [entry for entry in state["apps"] if not entry.get("signed_only")]
    if not renewable or (not force and not state["automatic"]):
        return snapshot(state)
    connected = [row["udid"] for row in devices() if row.get("ready", True)]
    for entry in renewable:
        if selected and entry["id"] != selected:
            continue
        if not eligible(entry, connected, now(), force):
            continue
        try:
            phone = DISCOVERY.prepare(entry["udid"]) if DISCOVERY is not None else None
            old_expiry = parse_date(entry.get("expires_at"))
            with signing_transport(bool(phone and phone.get("source") == "CoreDevice")):
                result = sideload.refresh_record(entry)
            latest = registry.get(result["bundle_id"]) or {}
            entry.update({k: v for k, v in latest.items() if k not in ("id", "enabled")})
            expiry = parse_date(entry.get("expires_at"))
            if expiry is None or expiry <= now():
                raise RuntimeError("Cài lại xong nhưng provisioning profile không có thời hạn hợp lệ.")
            if old_expiry is not None and expiry <= old_expiry:
                raise RuntimeError("Đã cài lại, nhưng Apple chưa cấp profile có thời hạn mới. Sẽ thử lại sau.")
            entry.update(last_success=now().isoformat(), last_error="", retry_after=None, failures=0)
        except Exception as exc:
            failures = entry.get("failures", 0) + 1
            entry.update(last_error=safe_error(exc), failures=failures,
                         retry_after=(now() + timedelta(minutes=min(5 * 2 ** min(failures - 1, 6), 360))).isoformat())
        # Persist after each app: success for one device must survive failure of another.
        save_state(state)
    return snapshot(state)


def inspect_ipa(request):
    from emload import ipa
    try:
        source = Path(request["ipa"]).resolve(strict=True)
        info = ipa.inspect(str(source))
        return {key: info.get(key) for key in
                ("display_name", "bundle_id", "version", "minimum_os", "platform", "encrypted", "icon", "has_embedded_provision")}
    except Exception as exc:
        raise SecurityError("[E_ADD_READ_IPA] Lỗi khi đọc IPA. " + safe_error(exc)) from None


def dispatch(request):
    action = request.get("action", "status")
    if action == "inspect_ipa":
        return inspect_ipa(request)
    if action == "devices":
        return device_snapshot()
    state = read_state()
    legacy = secret_file_candidates(ROOT)
    if action == "tick" and legacy:
        # Startup must still load the library so the migration button is visible.
        return snapshot(state)
    if action in ("login", "request_sms", "install", "import_xcode_identity", "refresh", "list_certificates", "revoke_certificate") and legacy:
        raise SecurityError("Có dữ liệu đăng nhập cũ chưa được bảo vệ. Chọn “Bảo vệ dữ liệu cũ” trước khi tiếp tục.")
    if action in ("migrate", "finish-migration"):
        from hardening import migrate
        migrate(ROOT, VAULT, finish=action == "finish-migration")
        return snapshot(state)
    if action == "status":
        return snapshot(state)
    if action == "request_sms":
        from emload import gsa
        result = gsa.request_sms(request["email"].strip(), request["phone_id"])
        return {"login_status": result["status"], "method": result["method"], "destination": result["destination"]}
    if action == "login":
        from emload import gsa
        email, password = request["email"].strip(), request["password"]
        if "@" not in email or not password or len(password) > 8192:
            raise SecurityError("Email hoặc mật khẩu chưa hợp lệ.")
        if request.get("code"):
            if not re.fullmatch(r"\d{6}", request["code"].strip()):
                raise SecurityError("Mã xác thực phải gồm 6 chữ số.")
            pending = gsa.paths.pending_2fa_file()
            if not pending.exists() or time.time() - pending.stat().st_mtime > 600:
                gsa._clear_pending()
                raise SecurityError("Phiên xác thực đã hết thời gian chờ. Đóng cửa sổ và đăng nhập lại.")
            if gsa._load_pending().get("email", "").lower() != email.lower():
                raise SecurityError("Email không khớp với phiên xác thực đang chờ.")
        result = (gsa.complete_2fa(email, password, request["code"].strip())
                  if request.get("code") else gsa.begin_login(email, password))
        if result["status"] == "2fa_required" and result.get("method") not in ("trusteddevice", "sms"):
            gsa._clear_pending()
            raise SecurityError("[E_2FA_UNSUPPORTED] Apple yêu cầu phương thức xác thực SMS hoặc loại khác mà engine hiện chưa hỗ trợ. MacLoadly chưa gửi mã và không tiếp tục hiện ô chờ mã cho nhánh này.")
        return {"login_status": result["status"], **{key: result[key] for key in ("method", "phones", "destination") if key in result}}
    if action == "logout":
        from emload import gsa
        gsa.logout()
        return snapshot(state)
    if action in ("list_certificates", "revoke_certificate"):
        from certificates import certificate_list, revoke_selected
        return certificate_list() if action == "list_certificates" else revoke_selected(request)
    if action == "import_xcode_identity":
        from existing_signing import import_identity
        import_identity(request["p12"], request["password"])
        return snapshot(state)
    if action == "track_installed":
        return track_installed(state, request)
    if action in ("install", "install_signed"):
        return install(state, request)
    if action in ("tick", "refresh"):
        return refresh(state, force=action == "refresh", selected=request.get("id"))
    if action == "automatic":
        state["automatic"] = bool(request["enabled"])
    elif action == "toggle":
        for entry in state["apps"]:
            if entry["id"] == request["id"] and not entry.get("signed_only"):
                entry["enabled"] = bool(request["enabled"])
    elif action == "forget":
        # Stop managing, never uninstall from the phone.
        state["apps"] = [v for v in state["apps"] if v["id"] != request["id"]]
    elif action == "doctor":
        from emload import doctor
        return {"checks": doctor.check()}
    else:
        raise ValueError("Unknown action")
    save_state(state)
    return snapshot(state)


def main():
    global VAULT, DISCOVERY
    try:
        message = json.load(sys.stdin)
        if not isinstance(message, dict) or "request" not in message or "vault" not in message:
            raise SecurityError("Mở MacLoadly để dùng kho đăng nhập được bảo vệ bằng Keychain.")
        request = message["request"]
        if request.get("action") == "inspect_ipa":
            from hardening import verify_engine
            verify_engine(Path(__file__).resolve().parent.parent / "security/engine-manifest.json")
            print(json.dumps({"ok": True, "data": inspect_ipa(request)}, ensure_ascii=False, default=str))
            return 0
        with (ROOT / "operation.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("MacLoadly đang xử lý yêu cầu khác. Vui lòng thử lại.")
            # Engine progress may print. Capture without exposing auth material.
            with contextlib.redirect_stdout(io.StringIO()):
                from hardening import install as install_hardening
                manifest = Path(__file__).resolve().parent.parent / "security/engine-manifest.json"
                VAULT = install_hardening(ROOT, message["vault"], manifest)
                from wifi_devices import install as install_discovery
                DISCOVERY = install_discovery(VAULT, ROOT)
                DISCOVERY.configure(request.get("bonjour", []))
                result = dispatch(request)
        reply = {"ok": True, "data": result}
        if VAULT.dirty:
            reply["vault"] = VAULT._state
        print(json.dumps(reply, ensure_ascii=False, default=str))
    except Exception as exc:
        reply = {"ok": False, "error": safe_error(exc), "error_kind": type(exc).__module__ + "." + type(exc).__name__}
        if VAULT is not None and VAULT.dirty:
            reply["vault"] = VAULT._state
        print(json.dumps(reply, ensure_ascii=False))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
