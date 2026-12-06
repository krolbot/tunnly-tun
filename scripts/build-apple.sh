#!/usr/bin/env bash
# Build the unsigned Apple SDK XCFrameworks from this checkout.
set -euo pipefail
export GOTOOLCHAIN=local

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
dist="$root/dist"
build="$dist/apple-build"
sources=("$root"/apple/Sources/TunnlyTunApple/*.swift)

require() {
    command -v "$1" >/dev/null || {
        printf 'missing required command: %s\n' "$1" >&2
        exit 1
    }
}

require go
require xcodebuild
require xcrun
(( ${#sources[@]} > 0 )) || {
    printf 'no Apple SDK sources found\n' >&2
    exit 1
}

rm -rf "$build" "$dist/TunnlyTunApple.xcframework"
mkdir -p "$build"

(
    cd "$root"
    tools=$(mktemp -d)
    trap 'rm -rf -- "$tools"' EXIT
    go build -o "$tools/gobind" golang.org/x/mobile/cmd/gobind
    export PATH="$tools:$PATH"
    go tool gomobile bind -target=ios -iosversion=15.0 -prefix TT -o "$build/TunCore.xcframework" ./mobile
)

core_device="$build/TunCore.xcframework/ios-arm64"
core_simulator="$build/TunCore.xcframework/ios-arm64_x86_64-simulator"
test -d "$core_device"
test -d "$core_simulator"

write_info_plist() {
    local framework=$1 platform=$2
    cat > "$framework/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>TunnlyTunApple</string>
  <key>CFBundleIdentifier</key><string>com.tunnly.tun.apple</string>
  <key>CFBundleName</key><string>TunnlyTunApple</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>CFBundleSupportedPlatforms</key><array><string>$platform</string></array>
  <key>MinimumOSVersion</key><string>15.0</string>
</dict></plist>
EOF
}

build_slice() {
    local framework=$1 sdk=$2 target=$3 core=$4 module=$5 platform=$6
    local modules="$framework/Modules/TunnlyTunApple.swiftmodule"
    mkdir -p "$modules"
    write_info_plist "$framework" "$platform"
    xcrun --sdk "$sdk" swiftc \
        -parse-as-library \
        -emit-library \
        -emit-module \
        -emit-module-path "$modules/$module.swiftmodule" \
        -emit-module-interface-path "$modules/$module.swiftinterface" \
        -enable-library-evolution \
        -module-name TunnlyTunApple \
        -module-link-name TunnlyTunApple \
        -sdk "$(xcrun --sdk "$sdk" --show-sdk-path)" \
        -target "$target" \
        -F "$core" \
        -framework TunCore \
        -framework Foundation \
        -framework NetworkExtension \
        -lresolv \
        -Xlinker -install_name \
        -Xlinker @rpath/TunnlyTunApple.framework/TunnlyTunApple \
        "${sources[@]}" \
        -o "$framework/TunnlyTunApple"
}

device="$build/iphoneos/TunnlyTunApple.framework"
sim_arm64="$build/iphonesimulator-arm64/TunnlyTunApple.framework"
sim_x86_64="$build/iphonesimulator-x86_64/TunnlyTunApple.framework"
simulator="$build/iphonesimulator/TunnlyTunApple.framework"

build_slice "$device" iphoneos arm64-apple-ios15.0 "$core_device" arm64-apple-ios iPhoneOS
build_slice "$sim_arm64" iphonesimulator arm64-apple-ios15.0-simulator "$core_simulator" arm64-apple-ios-simulator iPhoneSimulator
build_slice "$sim_x86_64" iphonesimulator x86_64-apple-ios15.0-simulator "$core_simulator" x86_64-apple-ios-simulator iPhoneSimulator

mkdir -p "$(dirname "$simulator")"
cp -R "$sim_arm64" "$simulator"
cp "$sim_x86_64/Modules/TunnlyTunApple.swiftmodule/"* \
    "$simulator/Modules/TunnlyTunApple.swiftmodule/"
xcrun lipo -create \
    "$sim_arm64/TunnlyTunApple" \
    "$sim_x86_64/TunnlyTunApple" \
    -output "$simulator/TunnlyTunApple"

xcodebuild -create-xcframework \
    -framework "$device" \
    -framework "$simulator" \
    -output "$dist/TunnlyTunApple.xcframework"

test -f "$build/TunCore.xcframework/Info.plist"
test -f "$dist/TunnlyTunApple.xcframework/Info.plist"
python3 "$root/scripts/package-sdk.py" ios
printf 'Built %s\n' "$dist/TunnlyTunApple.xcframework"
