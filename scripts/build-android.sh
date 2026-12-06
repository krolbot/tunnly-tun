#!/usr/bin/env bash
set -euo pipefail
export GOTOOLCHAIN=local

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
native_aar="$root/android/library/libs/tunnly-tun-native.aar"

mkdir -p "$(dirname -- "$native_aar")" "$root/dist"
(
    cd "$root"
    go tool gomobile bind \
        -target=android/arm64,android/amd64 \
        -androidapi=29 \
        -javapkg io.tunnly.tun.nativebridge \
        -o "$native_aar" \
        ./mobile
)
gradle -p "$root/android" :library:packageReleaseAar
gradle -p "$root/examples/android" :app:assembleDebug
python3 "$root/scripts/package-sdk.py" android