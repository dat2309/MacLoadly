"""Embed this build's Python, packages and native dependencies in a macOS app.

No credentials, venv launchers, editable links, or developer site-packages are
copied. Native dependency links are rewritten to relative bundle paths.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import sysconfig

MAGIC = {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}


def run(*args):
    return subprocess.check_output(list(map(str, args)), text=True, stderr=subprocess.STDOUT)


def macho(path):
    if not path.is_file() or path.is_symlink():
        return False
    with path.open("rb") as stream:
        return stream.read(4) in MAGIC


def ignored(directory, names):
    return [name for name in names if name in ("__pycache__", ".DS_Store", "site-packages", "config-3.12-darwin")
            or name.endswith((".pyc", ".pth", ".egg-link"))
            or name.startswith("__editable__") or name == "direct_url.json"]


def main():
    app = Path(sys.argv[1]).resolve()
    project = Path(__file__).resolve().parents[1]
    arch = platform.machine()
    prefix = Path(sys.base_prefix).resolve()
    if prefix.name != "3.12" or prefix.parent.parent.name != "Python.framework":
        raise SystemExit("Full packaging requires the Python.org macOS Python 3.12 framework used by setup.sh.")
    embedded = app / "Contents/Frameworks/Python.framework/Versions/3.12"
    embedded.mkdir(parents=True)
    (embedded / "bin").mkdir()
    (embedded / "lib").mkdir()
    shutil.copy2(prefix / "Python", embedded / "Python")
    # Python.org's bin/python3.12 is a launcher that re-execs Python.app.
    # Embed the real interpreter so no external/secondary app is needed.
    interpreter = prefix / "Resources/Python.app/Contents/MacOS/Python"
    worker = app / "Contents/MacOS/MacLoadlyEngine"
    shutil.copy2(interpreter, worker)
    # Keep a bundle-local compatibility alias for tools that expect python3.12.
    (embedded / "bin/python3.12").symlink_to(os.path.relpath(worker, embedded / "bin"))
    shutil.copytree(prefix / "lib/python3.12", embedded / "lib/python3.12", ignore=ignored)
    packages = embedded / "lib/python3.12/site-packages"
    shutil.copytree(Path(sysconfig.get_path("purelib")), packages, ignore=ignored)
    shutil.copytree(project / ".engine/EmLoad/emload", packages / "emload", ignore=ignored, dirs_exist_ok=True)
    # The original installer framework expects this metadata when deriving home.
    (embedded / "Resources").mkdir()
    shutil.copy2(prefix / "Resources/Info.plist", embedded / "Resources/Info.plist")
    (embedded.parent / "Current").symlink_to("3.12")
    framework = embedded.parent.parent
    (framework / "Python").symlink_to("Versions/Current/Python")
    (framework / "Resources").symlink_to("Versions/Current/Resources")

    mapping = {}
    def remember(source_root, destination_root):
        for target in destination_root.rglob("*"):
            if source_root == prefix and target.is_relative_to(packages):
                continue
            if macho(target):
                source = source_root / target.relative_to(destination_root)
                mapping[source.resolve()] = target
    remember(prefix, embedded)
    mapping.pop((prefix / "bin/python3.12").resolve(), None)
    mapping[interpreter.resolve()] = worker
    remember(Path(sysconfig.get_path("purelib")), packages)
    signer = app / "Contents/Resources/bin/zsign"
    mapping[(project / ".runtime/Engine/EmLoad/bin/zsign").resolve()] = signer
    pending = list(mapping)
    changed = []
    minimum = (14, 0)

    def embed_dependency(source):
        source = source.resolve(strict=True)
        if source in mapping:
            return mapping[source]
        if source.is_relative_to(prefix):
            destination = embedded / source.relative_to(prefix)
        else:
            digest = hashlib.sha256(str(source).encode()).hexdigest()[:12]
            destination = app / "Contents/Frameworks/External" / digest / source.name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        mapping[source] = destination
        pending.append(source)
        return destination

    while pending:
        source = pending.pop()
        target = mapping[source]
        architectures = run("/usr/bin/lipo", "-archs", target).split()
        if arch not in architectures:
            raise SystemExit(f"Native dependency has no {arch} slice: {source.name}")
        if len(architectures) > 1:
            temporary = target.with_name(target.name + ".thin")
            run("/usr/bin/lipo", target, "-thin", arch, "-output", temporary)
            temporary.replace(target)
        # Capture native min OS so Finder does not claim support for older Macs.
        load_commands = run("/usr/bin/otool", "-l", target).splitlines()
        for index, line in enumerate(load_commands):
            parts = line.strip().split()
            if parts and parts[0] in ("minos", "version") and len(parts) > 1:
                nearby = " ".join(load_commands[max(0, index - 3):index])
                if "LC_BUILD_VERSION" in nearby or "LC_VERSION_MIN_MACOSX" in nearby:
                    try:
                        minimum = max(minimum, tuple(map(int, parts[1].split("."))))
                    except ValueError:
                        pass
        identifiers = run("/usr/bin/otool", "-D", target).splitlines()[1:]
        identifiers = [line.strip() for line in identifiers if line.strip()]
        for line in run("/usr/bin/otool", "-L", target).splitlines()[1:]:
            dependency = line.strip().split(" (compatibility", 1)[0]
            if dependency in identifiers or dependency.startswith(("/usr/lib/", "/System/Library/")):
                continue
            if dependency.startswith("@loader_path/"):
                resolved = (source.parent / dependency.removeprefix("@loader_path/")).resolve()
            elif dependency.startswith("@rpath/"):
                # Wheel dylibs commonly name themselves @rpath; IDs are excluded above.
                resolved = source.parent / dependency.removeprefix("@rpath/")
                if not resolved.exists():
                    raise SystemExit(f"Unresolved @rpath dependency in {source.name}: {dependency}")
            elif dependency.startswith("/"):
                resolved = Path(dependency)
            else:
                raise SystemExit(f"Unrecognized native dependency in {source.name}: {dependency}")
            destination = embed_dependency(resolved)
            relative = "@loader_path/" + os.path.relpath(destination, target.parent)
            run("/usr/bin/install_name_tool", "-change", dependency, relative, target)
        if identifiers:
            run("/usr/bin/install_name_tool", "-id", "@loader_path/" + target.name, target)
        changed.append(target)

    # Sign every native image after relocation, then the outer app is signed by build.sh.
    for target in changed:
        run("/usr/bin/codesign", "--force", "--sign", "-", target)
    (app / "Contents/Resources/runtime.json").write_text(json.dumps({
        "mode": "bundled", "python": "../MacOS/MacLoadlyEngine",
        "architecture": arch,
    }))
    (app / "Contents/Resources/bundle-info.json").write_text(json.dumps({
        "architecture": arch, "minimum_macos": ".".join(map(str, minimum)),
        "native_images": len(changed), "python_version": platform.python_version(),
    }, indent=2))
    print(f"Embedded Python, engine and packages; {len(changed)} native images; {arch}; macOS {'.'.join(map(str, minimum))}+")


if __name__ == "__main__":
    main()
