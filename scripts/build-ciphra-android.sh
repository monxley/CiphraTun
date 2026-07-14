#!/usr/bin/env bash
# Cross-compiles the Ciphra engine (crates/ciphra-ffi) for Android and drops
# libciphra.so into ciphra-android/src/main/jniLibs/<ABI>/.
#
# Prerequisites:
#   - a checkout of the Ciphra repo (env CIPHRA_REPO, default ../Ciphra)
#   - Android NDK (env ANDROID_NDK_HOME)
#   - rustup targets + cargo-ndk:
#       rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
#       cargo install cargo-ndk
set -euo pipefail

CIPHRA_REPO="${CIPHRA_REPO:-$(dirname "$0")/../../Ciphra}"
OUT_DIR="$(cd "$(dirname "$0")/.." && pwd)/ciphra-android/src/main/jniLibs"
API_LEVEL="${ANDROID_API_LEVEL:-26}"

if [ ! -f "$CIPHRA_REPO/crates/ciphra-ffi/Cargo.toml" ]; then
    echo "error: Ciphra repo not found at '$CIPHRA_REPO' (set CIPHRA_REPO)" >&2
    exit 1
fi
if ! command -v cargo-ndk >/dev/null 2>&1; then
    echo "error: cargo-ndk not installed (cargo install cargo-ndk)" >&2
    exit 1
fi

echo "Building libciphra.so from $CIPHRA_REPO (API $API_LEVEL)"
(
    cd "$CIPHRA_REPO"
    cargo ndk \
        -t arm64-v8a -t armeabi-v7a -t x86_64 \
        -p "$API_LEVEL" \
        -o "$OUT_DIR" \
        build --release -p ciphra-ffi
)

echo
echo "Done:"
find "$OUT_DIR" -name 'libciphra.so' -exec ls -lh {} \;
