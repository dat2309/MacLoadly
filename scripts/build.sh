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
APP="$ROOT/dist/MacLoadly.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp .build/release/MacLoadly "$APP/Contents/MacOS/MacLoadly"
cp -R backend "$APP/Contents/Resources/"
cp -R security "$APP/Contents/Resources/"
mkdir -p "$APP/Contents/Resources/bin"
ZSIGN="$ROOT/.runtime/Engine/EmLoad/bin/zsign"
if [ ! -x "$ZSIGN" ]; then
  echo "Chưa có zsign. Chạy bash scripts/setup.sh trước." >&2
  exit 1
fi
cp "$ZSIGN" "$APP/Contents/Resources/bin/zsign"
"${NTDLOADLY_PYTHON:-$ROOT/.venv/bin/python}" - "$APP/Contents/Resources/runtime.json" "$ROOT/.venv/bin/python" <<'PY'
import json, sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps({"python": sys.argv[2]}))
PY
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>MacLoadly</string>
<key>CFBundleIdentifier</key><string>vn.ntd.NTDLoadly</string>
<key>CFBundleName</key><string>MacLoadly</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.2.0</string>
<key>CFBundleVersion</key><string>2</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>NSLocalNetworkUsageDescription</key><string>MacLoadly kết nối iPhone trên mạng nội bộ để cài và gia hạn app.</string>
</dict></plist>
PLIST
/usr/bin/codesign --force --deep --sign - "$APP"
echo "Built: $APP"
