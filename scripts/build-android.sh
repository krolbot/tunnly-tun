#!/usr/bin/env bash
set -euo pipefail
export GOTOOLCHAIN=local

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
native_aar="$root/android/library/build/gomobile/tunnly-tun-native.aar"

mkdir -p "$(dirname -- "$native_aar")" "$root/dist"
(
    cd "$root"
    tools=$(mktemp -d)
    trap 'rm -rf -- "$tools"' EXIT
    go build -o "$tools/gobind" golang.org/x/mobile/cmd/gobind
    export PATH="$tools:$PATH"
    go tool gomobile bind \
        -target=android/arm64,android/amd64 \
        -androidapi=29 \
        -javapkg io.tunnly.tun.nativebridge \
        -o "$native_aar" \
        ./mobile
)
gradle -p "$root/android" :library:bundleReleaseAar
cp "$root/android/library/build/outputs/aar/library-release.aar" "$root/dist/tunnly-tun-android.aar"
gradle -p "$root/examples/android" :app:assembleDebug
python3 "$root/scripts/package-sdk.py" android