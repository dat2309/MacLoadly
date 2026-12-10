"""List Apple development certificates and revoke a single reviewed identity."""
import hashlib

from keychain_store import SecurityError


def certificate_list():
    from cryptography import x509
    from emload import developer, gsa, provision

    email = gsa.load_session().get("email")
    teams = developer.list_teams()
    if not email or not teams:
        raise SecurityError("[E_CERT_TEAM] Không tìm thấy tài khoản hoặc team phát triển.")
    team = teams[0]
    rows = []
    for item in developer.list_certificates(team["teamId"]):
        serial = item.get("serialNumber")
        der = provision._cert_content(item)
        if not isinstance(serial, str) or not serial or not der:
            continue
        try:
            cert = x509.load_der_x509_certificate(der)
        except ValueError:
            continue
        common_names = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        name = item.get("machineName") or (common_names[0].value if common_names else "Apple Development")
        rows.append({"serial": serial, "name": str(name), "expires": cert.not_valid_after_utc.isoformat(),
                     "fingerprint": hashlib.sha256(der).hexdigest()})
    return {"email": email, "team": team["teamId"], "certificates": rows}


def revoke_selected(request):
    from emload import developer

    current = certificate_list()
    if request.get("email") != current["email"] or request.get("team") != current["team"]:
        raise SecurityError("[E_CERT_CHANGED] Tài khoản hoặc team đã thay đổi. Hãy tải lại danh sách.")
    matches = [row for row in current["certificates"] if row["serial"] == request.get("serial")]
    if len(matches) != 1 or matches[0]["fingerprint"] != request.get("fingerprint"):
        raise SecurityError("[E_CERT_CHANGED] Chứng chỉ đã thay đổi hoặc không còn trong danh sách. Hãy tải lại.")
    developer.revoke_certificate(current["team"], matches[0]["serial"])
    current["certificates"].remove(matches[0])
    return current
