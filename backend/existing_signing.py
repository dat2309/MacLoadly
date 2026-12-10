"""Install with an embedded profile or reuse an explicitly imported identity."""
import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import plistlib
import subprocess
import zipfile

from keychain_store import SecurityError
from scheduler import device_key

IDENTITY = "xcode-certificate.json"


def check_embedded_profile(path, udid):
    with zipfile.ZipFile(path) as archive:
        profiles = [name for name in archive.namelist()
                    if name.startswith("Payload/") and name.count("/") == 2
                    and name.endswith(".app/embedded.mobileprovision")]
        if len(profiles) != 1 or archive.getinfo(profiles[0]).file_size > 4 * 1024 * 1024:
            raise SecurityError("[E_EMBEDDED_PROFILE] IPA cần đúng một profile hợp lệ trong app chính.")
        encoded = archive.read(profiles[0])
    # Verify CMS integrity locally. iOS performs platform trust and app-signature checks.
    result = subprocess.run(["/usr/bin/openssl", "cms", "-verify", "-noverify", "-inform", "DER"],
                            input=encoded, capture_output=True, timeout=10)
    if result.returncode:
        raise SecurityError("[E_EMBEDDED_PROFILE] Không xác minh được dữ liệu profile trong IPA.")
    info = plistlib.loads(result.stdout)
    expiry = info.get("ExpirationDate")
    if not isinstance(expiry, datetime) or expiry.replace(tzinfo=timezone.utc) <= datetime.now(timezone.utc):
        raise SecurityError("[E_EMBEDDED_EXPIRED] Provisioning profile có sẵn đã hết hạn hoặc thiếu ngày hết hạn.")
    if device_key(udid) not in {device_key(value) for value in info.get("ProvisionedDevices", [])}:
        raise SecurityError("[E_EMBEDDED_DEVICE] Provisioning profile không liệt kê iPhone đã chọn.")
    return expiry.replace(tzinfo=timezone.utc)


def import_identity(path, password):
    from emload import developer, gsa, paths, provision
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, pkcs12

    file = Path(path)
    with file.open("rb") as stream:
        data = stream.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise SecurityError("[E_XCODE_P12] File .p12 vượt quá giới hạn 1 MB.")
    try:
        key, cert, _ = pkcs12.load_key_and_certificates(data, password.encode())
    except ValueError:
        raise SecurityError("[E_XCODE_P12] Không mở được .p12. Kiểm tra mật khẩu và file xuất từ Xcode.") from None
    if key is None or cert is None or not cert.not_valid_before_utc <= datetime.now(timezone.utc) < cert.not_valid_after_utc:
        raise SecurityError("[E_XCODE_P12] File cần chứng chỉ còn hạn và khóa riêng tương ứng.")
    key_pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    cert_der = cert.public_bytes(Encoding.DER)
    email = gsa.load_session().get("email")
    if not email:
        raise SecurityError("[E_XCODE_ACCOUNT] Đăng nhập Apple trước khi nhập chứng chỉ.")
    # The existing provisioning engine uses the first team in its Apple session.
    team = developer.list_teams()[0]["teamId"]
    for item in developer.list_certificates(team):
        if provision._cert_content(item) == cert_der and item.get("serialNumber"):
            identity = {"team": team, "serial": item["serialNumber"],
                        "key_pem": base64.b64encode(key_pem).decode(),
                        "cert_der": base64.b64encode(cert_der).decode()}
            (paths.signing_dir(provision._account_slug(email)) / IDENTITY).write_text(json.dumps(identity))
            return
    raise SecurityError("[E_XCODE_TEAM] Apple không liệt kê chứng chỉ này trong team mà MacLoadly đang dùng.")


def has_imported_identity(email):
    if not email:
        return False
    from emload import paths, provision
    return (paths.signing_dir(provision._account_slug(email)) / IDENTITY).exists()


def protect_signing():
    from emload import apps, developer, gsa, paths, provision
    from cryptography import x509

    original = provision._ensure_certificate
    original_assets = provision.ensure_signing_assets
    original_remove_profile = provision._remove_old_profile_best_effort

    def remove_old_profile(*args, **kwargs):
        if not has_imported_identity(gsa.load_session().get("email")):
            return original_remove_profile(*args, **kwargs)


    def ensure_certificate(team, account):
        cached = paths.signing_dir(account) / IDENTITY
        if not cached.exists():
            return original(team, account)
        identity = json.loads(cached.read_text())
        der = base64.b64decode(identity["cert_der"], validate=True)
        cert = x509.load_der_x509_certificate(der)
        if identity["team"] != team or cert.not_valid_after_utc <= datetime.now(timezone.utc):
            raise SecurityError("[E_XCODE_IDENTITY] Chứng chỉ Xcode đã hết hạn hoặc thuộc team khác. Nhập lại danh tính ký phù hợp.")
        if not any(row.get("serialNumber") == identity["serial"] and provision._cert_content(row) == der
                   for row in developer.list_certificates(team)):
            raise SecurityError("[E_XCODE_IDENTITY] Chứng chỉ Xcode không còn được Apple liệt kê. Nhập lại danh tính ký hợp lệ.")
        return base64.b64decode(identity["key_pem"], validate=True), der, identity["serial"]

    def ensure_assets(*args, **kwargs):
        bundle = original_assets(*args, **kwargs)
        email = bundle.get("account")
        if has_imported_identity(email):
            cached = paths.signing_dir(provision._account_slug(email)) / IDENTITY
            der = base64.b64decode(json.loads(cached.read_text())["cert_der"], validate=True)
            profile = provision.profile_plist(Path(bundle["profile_path"]).read_bytes())
            if der not in profile.get("DeveloperCertificates", []):
                raise SecurityError("[E_XCODE_PROFILE] Profile Apple trả về không chứa chứng chỉ Xcode đã nhập.")
        return bundle

    provision._ensure_certificate = ensure_certificate
    provision.ensure_signing_assets = ensure_assets
    provision._remove_old_profile_best_effort = remove_old_profile
    # Do not allow the vendor's install-repair branch to erase existing app data.
    apps.is_stale_install_journal_error = lambda _: False
