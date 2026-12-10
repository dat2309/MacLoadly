#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
ENGINE_COMMIT=5c30bc5132d8c4ffc91b903a6faa763d15a9a3df
PYTHON="${NTDLOADLY_PYTHON:-/Library/Frameworks/Python.framework/Versions/3.12/bin/python3}"
if [ ! -x "$PYTHON" ]; then
  echo "Python 3.12 chưa có. Đặt NTDLOADLY_PYTHON trỏ đến Python 3.12+." >&2
  exit 1
fi
mkdir -p .engine
if [ ! -d .engine/EmLoad/.git ]; then
  git clone https://github.com/EmCommunity/EmLoad.git .engine/EmLoad
fi
git -C .engine/EmLoad checkout --detach "$ENGINE_COMMIT"
"$PYTHON" -m venv .venv
if [ -f requirements.lock ]; then
  .venv/bin/python -m pip install -r requirements.lock
fi
.venv/bin/python -m pip install -e .engine/EmLoad
export EMLOAD_DATA_DIR="$PWD/.runtime/Engine"
umask 077
.venv/bin/python -m emload setup
echo "Engine sẵn sàng. Chạy bash scripts/build.sh."
