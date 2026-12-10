#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
APP="$ROOT/dist/MacLoadly.app"
if [ ! -f "$APP/Contents/Resources/bundle-info.json" ]; then
  echo "Chạy bash scripts/build.sh để tạo app độc lập trước." >&2
  exit 1
fi
codesign --verify --deep --strict "$APP"
mkdir -p "$ROOT/.runtime"
STAGE="$(mktemp -d "$ROOT/.runtime/dmg-stage.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
ditto "$APP" "$STAGE/MacLoadly.app"
ln -s /Applications "$STAGE/Applications"
cat > "$STAGE/Đọc trước khi cài.txt" <<'TEXT'
Kéo MacLoadly.app vào Applications, tháo DMG rồi mở app trong Applications.
Đã kèm Python, engine và các thư viện; không cần thư mục mã nguồn/Homebrew.
Bản build dành cho kiến trúc ghi trong bundle-info.json bên trong app.
Cần Internet để đăng nhập/ký qua Apple và dịch vụ anisette.
App ký ad hoc để dùng cá nhân, chưa được Apple notarize.
TEXT
VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Contents/Info.plist")"
IMAGE="$ROOT/dist/MacLoadly-$VERSION.dmg"
hdiutil create -volname "MacLoadly $VERSION" -srcfolder "$STAGE" -format UDZO -ov "$IMAGE"
ln -f "$IMAGE" "$ROOT/dist/MacLoadly.dmg"
echo "Built: $IMAGE"
