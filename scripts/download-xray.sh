#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-26.11.9}"
TARGET_DIR="${2:-bin}"
ARCH_INPUT="${3:-$(uname -m)}"
OS_INPUT="${4:-$(uname -s)}"

case "$OS_INPUT" in
    Linux|linux) XRAY_OS="linux" ;;
    Darwin|darwin|macos) XRAY_OS="macos" ;;
    Android|android) XRAY_OS="android" ;;
    *) echo "Unsupported OS: $OS_INPUT"; exit 1 ;;
esac

case "$ARCH_INPUT" in
    x86_64|amd64|64) XRAY_ARCH="64" ;;
    aarch64|arm64|arm64-v8a) XRAY_ARCH="arm64-v8a" ;;
    *) echo "Unsupported architecture: $ARCH_INPUT"; exit 1 ;;
esac

echo "=== RustyBox: Downloading Xray-core v${VERSION} for ${XRAY_OS}-${XRAY_ARCH} ==="

mkdir -p "$TARGET_DIR"

ZIP_NAME="Xray-${XRAY_OS}-${XRAY_ARCH}.zip"
URL="https://github.com/XTLS/Xray-core/releases/download/v${VERSION}/${ZIP_NAME}"

echo "Downloading from $URL..."
curl -fsSL "$URL" -o "${TARGET_DIR}/${ZIP_NAME}"

TMP_EXTRACT=$(mktemp -d)
trap 'rm -rf "$TMP_EXTRACT"' EXIT

if command -v unzip >/dev/null 2>&1; then
    unzip -q -o "${TARGET_DIR}/${ZIP_NAME}" xray -d "$TMP_EXTRACT"
else
    python3 -c 'import zipfile, sys; zipfile.ZipFile(sys.argv[1]).extract("xray", sys.argv[2])' "${TARGET_DIR}/${ZIP_NAME}" "$TMP_EXTRACT"
fi

if [ ! -f "${TMP_EXTRACT}/xray" ]; then
    echo "Failed to find xray binary inside ${ZIP_NAME}"
    exit 1
fi

OUT_NAME="xray"
if [ "$XRAY_OS" = "android" ]; then
    OUT_NAME="libxray.so"
fi

mv "${TMP_EXTRACT}/xray" "${TARGET_DIR}/${OUT_NAME}"
rm -f "${TARGET_DIR}/${ZIP_NAME}"
chmod +x "${TARGET_DIR}/${OUT_NAME}"

echo "Xray binary installed to ${TARGET_DIR}/${OUT_NAME}"
HOST_OS=$(uname -s)
HOST_ARCH=$(uname -m)
case "$HOST_ARCH" in
    x86_64|amd64) HOST_XRAY_ARCH="64" ;;
    aarch64|arm64) HOST_XRAY_ARCH="arm64-v8a" ;;
    *) HOST_XRAY_ARCH="" ;;
esac
if [ "$XRAY_OS" != "android" ] && [ "$XRAY_ARCH" = "$HOST_XRAY_ARCH" ]; then
    if { [ "$HOST_OS" = "Linux" ] && [ "$XRAY_OS" = "linux" ]; } || { [ "$HOST_OS" = "Darwin" ] && [ "$XRAY_OS" = "macos" ]; }; then
        "${TARGET_DIR}/${OUT_NAME}" version | head -n 2
    fi
fi
