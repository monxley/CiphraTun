#!/usr/bin/env bash
# Builds the Xray core AAR (gomobile bindings) and drops it into app/libs/.
#
# CiphraTun deliberately does not vendor the Go binary: build it yourself
# so your supply chain for the proxy core is Go + the XTLS sources.
#
# Prerequisites: Go >= 1.22, Android NDK, gomobile
#   go install golang.org/x/mobile/cmd/gomobile@latest
set -euo pipefail

WORK_DIR="${WORK_DIR:-$(mktemp -d)}"
OUT_DIR="$(cd "$(dirname "$0")/.." && pwd)/app/libs"
LIBXRAY_REF="${LIBXRAY_REF:-main}"

mkdir -p "$OUT_DIR"
echo "Building libXray ($LIBXRAY_REF) in $WORK_DIR"

git clone --depth 1 --branch "$LIBXRAY_REF" https://github.com/XTLS/libXray "$WORK_DIR/libXray"
cd "$WORK_DIR/libXray"

gomobile init
gomobile bind -target android -androidapi 26 -o "$OUT_DIR/libxray.aar" ./

echo
echo "Done: $OUT_DIR/libxray.aar"
echo "Note: check the exported class/method names against"
echo "app/src/main/kotlin/app/ciphratun/vpn/XrayEngine.kt (GoXrayEngine)"
echo "and adjust the reflective binding if the libXray API changed."
