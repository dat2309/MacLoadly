"""Daily scheduling policy. No Apple services or device dependencies."""
from datetime import datetime, timezone


def parse_date(value):
    if not value:
        return None
    date = datetime.fromisoformat(value)
    return date.replace(tzinfo=timezone.utc) if date.tzinfo is None else date


def device_key(value):
    return value.replace("-", "").lower()


def eligible(entry, connected, now, force=False):
    if not force and not entry.get("enabled", True):
        return False
    if device_key(entry["udid"]) not in {device_key(v) for v in connected}:
        return False
    if force:
        return True
    retry = parse_date(entry.get("retry_after"))
    if retry and now < retry:
        return False
    success = parse_date(entry.get("last_success"))
    # Rolling 24 hours avoids signing twice around midnight; expired/near expiry
    # overrides the interval so a short-lived profile never gets ignored.
    expiry = parse_date(entry.get("expires_at"))
    return (success is None or (now - success).total_seconds() >= 86400
            or expiry is None or (expiry - now).total_seconds() <= 86400)
