"""Path-like engine storage backed by macOS Keychain, never by plaintext files."""
import base64
import fnmatch
import json
import time
from pathlib import Path
from types import SimpleNamespace


class SecurityError(RuntimeError):
    """Messages in this class are fixed, safe for display."""


class KeychainStore:
    def __init__(self, initial):
        # Only the signed macOS application reads/writes Keychain. The Python
        # child receives this in-memory snapshot over its private stdin pipe.
        self._state = initial
        self.dirty = False
        if self._state.get("version") != 1 or not isinstance(self._state.get("items"), dict):
            raise SecurityError("Kho Keychain không hợp lệ. Không ghi đè dữ liệu hiện có.")

    @property
    def items(self):
        return self._state["items"]

    def commit(self):
        self.dirty = True

    def path(self, name):
        return VaultPath(self, name)


class VaultPath:
    """Only the small Path API actually used by the pinned engine is exposed."""
    def __init__(self, store, name):
        self.store, self.name = store, name

    def __str__(self):
        return "ntd-keychain://" + self.name

    def __truediv__(self, name):
        return VaultPath(self.store, self.name.rstrip("/") + "/" + name)

    def exists(self):
        return self.name in self.store.items

    def read_bytes(self):
        if not self.exists():
            raise FileNotFoundError("Keychain item missing")
        return base64.b64decode(self.store.items[self.name]["data"], validate=True)

    def read_text(self, encoding="utf-8"):
        return self.read_bytes().decode(encoding)

    def write_bytes(self, data):
        self.store.items[self.name] = {"data": base64.b64encode(data).decode(), "modified": time.time()}
        self.store.commit()
        return len(data)

    def write_text(self, text, encoding="utf-8"):
        self.write_bytes(text.encode(encoding))
        return len(text)

    def unlink(self, missing_ok=False):
        if not self.exists():
            if missing_ok:
                return
            raise FileNotFoundError("Keychain item missing")
        del self.store.items[self.name]
        self.store.commit()

    def stat(self):
        return SimpleNamespace(st_mtime=self.store.items[self.name]["modified"])

    def glob(self, pattern):
        prefix = self.name.rstrip("/") + "/"
        return [VaultPath(self.store, key) for key in self.store.items
                if key.startswith(prefix) and "/" not in key[len(prefix):]
                and fnmatch.fnmatch(key[len(prefix):], pattern)]


class SigningDirectory:
    def __init__(self, directory, store, account):
        self.directory, self.store, self.account = directory, store, account or "default"

    def __truediv__(self, name):
        if name in ("certificate.json", "identity.p12", "xcode-certificate.json"):
            return self.store.path(f"signing/{self.account}/{name}")
        return self.directory / name
