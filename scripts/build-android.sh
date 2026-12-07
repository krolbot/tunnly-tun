#!/usr/bin/env bash
set -euo pipefail
export GOTOOLCHAIN=local

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
native_aar="$root/android/library/build/gomobile/tunnly-tun-native.aar"
aar="$root/dist/tunnly-tun-android.aar"

mkdir -p "$(dirname -- "$native_aar")" "$root/dist"
(
    cd "$root"
    tools=$(mktemp -d)
    trap 'rm -rf -- "$tools"' EXIT
    go build -o "$tools/gobind" golang.org/x/mobile/cmd/gobind
    export PATH="$tools:$PATH"
    go tool gomobile bind \
        -target=android/arm64,android/amd64 \
        -androidapi=31 \
        -javapkg io.tunnly.tun.nativebridge \
        -o "$native_aar" \
        ./mobile
)
gradle -p "$root/android" :library:bundleReleaseAar
cp "$root/android/library/build/outputs/aar/library-release.aar" "$aar"
python3 "$root/scripts/package-sdk.py" android

# Build a consumer that has neither the Go sources nor the library project.
consumer=$(mktemp -d)
trap 'rm -rf -- "$consumer"' EXIT
git -C "$root" archive HEAD examples/android | tar -xf - -C "$consumer"
unzip -q "$root/dist/tunnly-tun-android.zip" -d "$consumer/sdk"
gradle -p "$consumer/examples/android" :app:assembleDebug
apk=examples/android/app/build/outputs/apk/debug/app-debug.apk
install -D "$consumer/$apk" "$root/$apk"