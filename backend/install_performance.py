"""Install optimizations scoped to a single MacLoadly worker request."""
from contextlib import contextmanager
from contextvars import ContextVar
import ctypes
import os
from pathlib import Path
import shutil
import sys

local_signed_archive = ContextVar("local_signed_archive", default=False)


@contextmanager
def signing_transport(local_archive):
    token = local_signed_archive.set(local_archive)
    try:
        yield
    finally:
        local_signed_archive.reset(token)


def stage_signed_ipa(source, destination):
    """Snapshot an existing signed IPA with APFS copy-on-write when available."""
    if sys.platform == "darwin":
        clone = ctypes.CDLL(None, use_errno=True).clonefile
        clone.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
        clone.restype = ctypes.c_int
        if clone(os.fsencode(source), os.fsencode(destination), 0) == 0:
            return
    shutil.copyfile(source, destination)


@contextmanager
def reuse_ipa_inspection(ipa_module, path, inspected):
    """Reuse metadata only for the same unchanged private cache file."""
    path = Path(path).resolve()
    original = ipa_module.inspect

    def signature():
        stat = path.stat()
        return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns

    identity = signature()

    def inspect(other):
        if Path(other).resolve() == path and signature() == identity:
            return inspected.copy()
        return original(other)

    ipa_module.inspect = inspect
    try:
        yield
    finally:
        ipa_module.inspect = original


def reuse_team_list():
    from emload import developer, gsa

    original = developer.list_teams
    teams_by_account = {}

    def list_teams():
        email = gsa.load_session().get("email")
        if not email:
            return original()
        if email not in teams_by_account:
            teams_by_account[email] = original()
        return [team.copy() for team in teams_by_account[email]]

    # The worker handles one request. Never persist Apple team/cert responses.
    developer.list_teams = list_teams
