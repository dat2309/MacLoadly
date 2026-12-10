#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
export CLANG_MODULE_CACHE_PATH="$ROOT/.build/module-cache"
export SWIFTPM_MODULECACHE_OVERRIDE="$ROOT/.build/module-cache"
.venv/bin/python - <<'PY'
import sys
sys.path.insert(0, 'backend')
from hardening import verify_engine
verify_engine('security/engine-manifest.json')
print('Reviewed engine integrity OK')
PY
swift build -c release --disable-sandbox
STAGING="$ROOT/.build/bundle-stage"
if [ -d "$STAGING" ]; then
  rm -rf "$STAGING"
fi
APP="$STAGING/MacLoadly.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp .build/release/MacLoadly "$APP/Contents/MacOS/MacLoadly"
cp -R backend "$APP/Contents/Resources/"
cp -R security "$APP/Contents/Resources/"
cp README.md SECURITY.md assets/MacLoadly.icns "$APP/Contents/Resources/"
mkdir -p "$APP/Contents/Resources/bin"
ZSIGN="$ROOT/.runtime/Engine/EmLoad/bin/zsign"
if [ ! -x "$ZSIGN" ]; then
  echo "Chưa có zsign. Chạy bash scripts/setup.sh trước." >&2
  exit 1
fi
cp "$ZSIGN" "$APP/Contents/Resources/bin/zsign"
.venv/bin/python scripts/bundle_runtime.py "$APP"
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>MacLoadly</string>
<key>CFBundleIdentifier</key><string>vn.ntd.NTDLoadly</string>
<key>CFBundleName</key><string>MacLoadly</string>
<key>CFBundleIconFile</key><string>MacLoadly.icns</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.0.1</string>
<key>CFBundleVersion</key><string>3</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>NSLocalNetworkUsageDescription</key><string>MacLoadly kết nối iPhone trên mạng nội bộ để cài và gia hạn app.</string>
<key>NSBonjourServices</key><array><string>_apple-mobdev2._tcp</string></array>
</dict></plist>
PLIST
.venv/bin/python - "$APP" <<'PY'
import json, plistlib, sys
from pathlib import Path
app=Path(sys.argv[1])
info=app/'Contents/Info.plist'
value=plistlib.loads(info.read_bytes())
value['LSMinimumSystemVersion']=json.loads((app/'Contents/Resources/bundle-info.json').read_text())['minimum_macos']
info.write_bytes(plistlib.dumps(value))
PY
/usr/bin/codesign --force --deep --sign - "$APP"
/usr/bin/codesign --verify --deep --strict "$APP"
mkdir -p "$ROOT/dist"
.venv/bin/python - "$APP" "$ROOT/dist/MacLoadly.app" <<'PY'
import ctypes, os, shutil, sys
from pathlib import Path
source, destination = map(Path, sys.argv[1:])
if destination.exists():
    # Atomic exchange on macOS: never expose an app directory with its worker
    # missing between removal of the old bundle and publication of the new one.
    libc = ctypes.CDLL(None, use_errno=True)
    swap = libc.renameatx_np
    swap.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    swap.restype = ctypes.c_int
    if swap(-2, os.fsencode(source), -2, os.fsencode(destination), 2) != 0:
        raise OSError(ctypes.get_errno(), 'Atomic app replacement failed; old app preserved')
    shutil.rmtree(source)
else:
    source.rename(destination)
PY
APP="$ROOT/dist/MacLoadly.app"
echo "Built: $APP"
