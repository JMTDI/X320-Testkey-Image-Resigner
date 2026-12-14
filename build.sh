#!/usr/bin/env bash
# Linux/macOS equivalent of build.ps1. Builds and signs X320-Testkey-Image-Resigner.apk.
#
# Usage: ./build.sh [path/to/testkey_rsa4096.pem]
# If no path is passed, looks for ../tools/testkey_rsa4096.pem (same default as build.ps1).
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
avb_signing_key_path="${1:-$script_dir/../tools/testkey_rsa4096.pem}"

sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
build_tools_version="${ANDROID_BUILD_TOOLS:-36.0.0}"
tools="$sdk/build-tools/$build_tools_version"

# Prefer platform 35 (matches build.ps1 / CI); fall back to 34 if unavailable locally.
if [ -n "${ANDROID_PLATFORM:-}" ]; then
    android="$sdk/platforms/$ANDROID_PLATFORM/android.jar"
elif [ -f "$sdk/platforms/android-35/android.jar" ]; then
    android="$sdk/platforms/android-35/android.jar"
else
    android="$sdk/platforms/android-34/android.jar"
fi

for exe in "$tools/d8" "$tools/aapt2" "$tools/zipalign" "$tools/apksigner" "$android"; do
    if [ ! -e "$exe" ]; then
        echo "error: required SDK path not found: $exe" >&2
        echo "Set ANDROID_HOME/ANDROID_SDK_ROOT, ANDROID_BUILD_TOOLS, and/or ANDROID_PLATFORM." >&2
        exit 1
    fi
done

if ! avb_signing_key_path="$(realpath -e "$avb_signing_key_path" 2>/dev/null)"; then
    echo "error: AVB signing key not found: ${1:-$script_dir/../tools/testkey_rsa4096.pem}" >&2
    exit 1
fi

build="$script_dir/build"
classes="$build/classes"
dex="$build/dex"
assets="$build/assets"
mkdir -p "$classes" "$dex" "$assets"

unsigned="$build/unsigned.apk"
rm -f "$unsigned"

openssl pkcs8 -topk8 -nocrypt -in "$avb_signing_key_path" -outform DER -out "$assets/testkey_rsa4096.pk8"

javac --release 8 -classpath "$android" -d "$classes" \
    "$script_dir/StockFirmware.java" "$script_dir/AvbPair.java" "$script_dir/MainActivity.java"
jar cf "$build/classes.jar" -C "$classes" .
"$tools/d8" --min-api 29 --lib "$android" --output "$dex" "$build/classes.jar"
"$tools/aapt2" link -I "$android" --manifest "$script_dir/AndroidManifest.xml" -o "$unsigned"
jar uf "$unsigned" -C "$dex" classes.dex -C "$build" assets/testkey_rsa4096.pk8
"$tools/zipalign" -f 4 "$unsigned" "$build/aligned.apk"

key="$build/toast-machine-signing.p12"
password_file="$build/toast-machine-signing-password.txt"
if [ ! -f "$key" ]; then
    uuidgen | tr -d '-' > "$password_file"
    keytool -genkeypair -keyalg RSA -keysize 2048 -validity 3650 -alias toast-machine \
        -dname 'CN=Toast-Machine' -keystore "$key" -storepass:file "$password_file"
fi

apk="$script_dir/X320-Testkey-Image-Resigner.apk"
"$tools/apksigner" sign --ks "$key" --ks-key-alias toast-machine --ks-pass "file:$password_file" --out "$apk" "$build/aligned.apk"
"$tools/apksigner" verify --print-certs "$apk"
