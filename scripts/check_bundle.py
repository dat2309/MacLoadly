"""Check runtime relocation, dylib links and credential-free engine readiness."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from bundle_runtime import macho


def main():
    app = Path(sys.argv[1]).resolve(strict=True)
    resources = app / "Contents/Resources"
    config = json.loads((resources / "runtime.json").read_text())
    assert config["mode"] == "bundled"
    assert not Path(config["python"]).is_absolute()
    python = (resources / config["python"]).resolve(strict=True)
    assert python.is_relative_to(app)
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(app)], check=True)
    count = 0
    for file in app.rglob("*"):
        if file.is_symlink():
            assert file.resolve().is_relative_to(app), f"External symlink: {file.name}"
        if not macho(file):
            continue
        count += 1
        lines = subprocess.check_output(["/usr/bin/otool", "-L", str(file)], text=True).splitlines()[1:]
        ids = subprocess.check_output(["/usr/bin/otool", "-D", str(file)], text=True).splitlines()[1:]
        ids = {line.strip() for line in ids}
        for line in lines:
            dependency = line.strip().split(" (compatibility", 1)[0]
            if dependency in ids or dependency.startswith(("/System/Library/", "/usr/lib/")):
                continue
            assert dependency.startswith("@loader_path/"), f"External native dependency: {dependency}"
            target = (file.parent / dependency.removeprefix("@loader_path/")).resolve(strict=True)
            assert target.is_relative_to(app)
    probe = '''
import sys, pathlib, ssl
root=pathlib.Path(sys.argv[1]).resolve()
for entry in sys.path:
    assert pathlib.Path(entry).resolve().is_relative_to(root), "External Python search path"
import emload, pymobiledevice3, cryptography, srp, anisette, requests
for module in (emload,pymobiledevice3,cryptography,srp,anisette,requests):
    assert pathlib.Path(module.__file__).resolve().is_relative_to(root), "External Python package"
sys.path.insert(0,str(root/'Contents/Resources/backend'))
from hardening import verify_engine
verify_engine(root/'Contents/Resources/security/engine-manifest.json')
print('Bundled interpreter, TLS, engine and native package imports OK')
'''
    with tempfile.TemporaryDirectory(prefix="macloadly-isolation-") as directory:
        environment = {"HOME": directory, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                       "NTDLOADLY_DATA_DIR": directory,
                       "EMLOAD_ZSIGN": str(resources / "bin/zsign")}
        subprocess.run([str(python), "-I", "-B", "-c", probe, str(app)], env=environment, cwd=directory, check=True)
        request = {"request": {"action": "doctor"}, "vault": {"version": 1, "items": {}}}
        result = subprocess.run([str(python), "-I", "-B", str(resources / "backend/bridge.py")],
                                input=json.dumps(request), capture_output=True, text=True,
                                cwd=directory, env=environment, check=True, timeout=60)
        report = json.loads(result.stdout)
        assert report["ok"], "Embedded engine diagnostic failed"
        failures = [row["name"] for row in report["data"]["checks"] if row["status"] == "error"]
        assert not failures, f"Embedded diagnostic errors: {failures}"
        print("Bundled engine diagnostics OK; no account or credentials used")
    print(f"Standalone verification OK: {count} native images; no external Python/Homebrew dependencies")


if __name__ == "__main__":
    main()
