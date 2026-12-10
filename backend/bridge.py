"""One JSON request on stdin, one JSON response on stdout. Secrets never in argv."""
import contextlib
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import re
from datetime import datetime, timedelta, timezone

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scheduler import eligible, parse_date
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


def snapshot(state):
    from emload import gsa
    try:
        connected = devices()
        device_error = ""
        if not connected and DISCOVERY is not None and DISCOVERY.warning:
            device_error = DISCOVERY.warning + " Kiểm tra quyền Local Network cho MacLoadly và mở khóa iPhone."
    except Exception as exc:
        connected, device_error = [], "Kết nối iPhone: " + safe_error(exc)
    try:
        account = public_account()
    except gsa.GsaError:
        account = {"signed_in": False, "email": ""}
    return {**state, "devices": connected, "account": account, "device_error": device_error,
            "security": {"legacy_files": len(secret_file_candidates(ROOT)),
                         "anisette_provider": "mac-ani.jkcoxson.com"}}


def entry_id(result):
    return hashlib.sha256((result["udid"] + ":" + result["bundle_id"]).encode()).hexdigest()


def install(state, request):
    from emload import ipa, sideload
    if DISCOVERY is not None:
        DISCOVERY.prepare(request["udid"])
    source = Path(request["ipa"]).resolve(strict=True)
    info = ipa.inspect(str(source))
    if info.get("encrypted"):
        raise ValueError("IPA bị mã hóa FairPlay, không thể ký lại.")
    library = ROOT / "IPAs"
    library.mkdir(exist_ok=True)
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    cached = library / (digest.hexdigest() + ".ipa")
    if not cached.exists():
        temporary = cached.with_suffix(".partial")
        try:
            shutil.copyfile(source, temporary)
            temporary.replace(cached)
        finally:
            temporary.unlink(missing_ok=True)
    result = sideload.run_sideload(str(cached), request["udid"], remove_extensions=True)
    # Preserve exact installed identity and options for future reinstalls.
    from emload import registry
    record = registry.get(result["bundle_id"])
    if not record:
        raise RuntimeError("Cài xong nhưng engine không trả về thông tin để gia hạn.")
    record.update(id=entry_id(result), enabled=True, last_success=now().isoformat(), last_error="")
    state["apps"] = [v for v in state["apps"] if v["id"] != record["id"]] + [record]
    save_state(state)
    return snapshot(state)


def refresh(state, force=False, selected=None):
    from emload import sideload, registry
    if not state["apps"] or (not force and not state["automatic"]):
        return snapshot(state)
    connected = [row["udid"] for row in devices() if row.get("ready", True)]
    for entry in state["apps"]:
        if selected and entry["id"] != selected:
            continue
        if not eligible(entry, connected, now(), force):
            continue
        try:
            if DISCOVERY is not None:
                DISCOVERY.prepare(entry["udid"])
            old_expiry = parse_date(entry.get("expires_at"))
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


def dispatch(request):
    state = read_state()
    action = request.get("action", "status")
    legacy = secret_file_candidates(ROOT)
    if action == "tick" and legacy:
        # Startup must still load the library so the migration button is visible.
        return snapshot(state)
    if action in ("login", "install", "refresh") and legacy:
        raise SecurityError("Có dữ liệu đăng nhập cũ chưa được bảo vệ. Chọn “Bảo vệ dữ liệu cũ” trước khi tiếp tục.")
    if action in ("migrate", "finish-migration"):
        from hardening import migrate
        migrate(ROOT, VAULT, finish=action == "finish-migration")
        return snapshot(state)
    if action == "status":
        return snapshot(state)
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
        return {"login_status": result["status"]}
    if action == "logout":
        from emload import gsa
        gsa.logout()
        return snapshot(state)
    if action == "install":
        return install(state, request)
    if action in ("tick", "refresh"):
        return refresh(state, force=action == "refresh", selected=request.get("id"))
    if action == "automatic":
        state["automatic"] = bool(request["enabled"])
    elif action == "toggle":
        for entry in state["apps"]:
            if entry["id"] == request["id"]:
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
