#!/bin/sh
set -eu

APP_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
VENV_DIR="$APP_DIR/.venv"
PYTHON_BIN="$VENV_DIR/bin/python"

if [ ! -x "$PYTHON_BIN" ]; then
    if [ -e "$VENV_DIR" ]; then
        printf '%s\n' '检测到不完整的 .venv，请删除该目录后重新运行。' >&2
        exit 1
    fi
    SYSTEM_PYTHON=${PYTHON:-python3}
    if ! command -v "$SYSTEM_PYTHON" >/dev/null 2>&1; then
        printf '%s\n' '未找到 Python 3.11 或更高版本。请先安装 Python 后重新运行。' >&2
        exit 1
    fi
    if ! "$SYSTEM_PYTHON" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
        printf '%s\n' '需要 Python 3.11 或更高版本。' >&2
        exit 1
    fi
    "$SYSTEM_PYTHON" -m venv "$VENV_DIR"
fi

if ! "$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
    printf '%s\n' '需要 Python 3.11 或更高版本。若 .venv 使用了较旧版本，请删除该目录后重新运行。' >&2
    exit 1
fi

REQUIREMENTS_HASH=$("$PYTHON_BIN" -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$APP_DIR/requirements.txt")
REQUIREMENTS_MARKER="$VENV_DIR/.requirements.sha256"
INSTALLED_HASH=
if [ -f "$REQUIREMENTS_MARKER" ]; then
    INSTALLED_HASH=$(cat "$REQUIREMENTS_MARKER")
fi
if ! "$PYTHON_BIN" -c 'import dns' >/dev/null 2>&1; then
    INSTALLED_HASH=
fi
if [ "$INSTALLED_HASH" != "$REQUIREMENTS_HASH" ]; then
    printf '%s\n' '正在安装或更新 DNS Alternative 依赖…'
    "$PYTHON_BIN" -m pip install --disable-pip-version-check -r "$APP_DIR/requirements.txt"
    printf '%s\n' "$REQUIREMENTS_HASH" > "$REQUIREMENTS_MARKER"
fi

exec "$PYTHON_BIN" "$APP_DIR/server.py"
