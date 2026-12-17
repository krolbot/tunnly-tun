# SDK distribution and publication

Pushes and pull requests run Go checks only. Android and Apple SDK workflows are manual and produce candidate artifacts; they do not publish packages or create releases.

## Consume version `0.1.0`

### Android

GitHub Packages Maven access requires a GitHub account token with `read:packages`, including for this public Maven package. Keep it outside source control and expose it as `GITHUB_ACTOR` (or `GITHUB_USERNAME`) and `GITHUB_TOKEN`.

```kotlin
repositories {
    maven {
        url = uri("https://maven.pkg.github.com/krolbot/tunnly-tun")
        credentials {
            username = System.getenv("GITHUB_ACTOR") ?: System.getenv("GITHUB_USERNAME")
            password = System.getenv("GITHUB_TOKEN")
        }
    }
}

dependencies {
    implementation("io.tunnly.tun:tunnly-tun-android:0.1.0")
}
```

The published POM declares `org.jetbrains.kotlin:kotlin-stdlib:2.2.10`. The AAR supports API 31+ on `arm64-v8a` and `x86_64`.

### Apple

Add the exact release tag in Xcode's **Add Package Dependencies** dialog, or use SwiftPM:

```swift
.package(url: "https://github.com/krolbot/tunnly-tun.git", exact: "0.1.0")
```

Link the `TunnlyTunApple` product to both the app and tunnel extension. Embed `TunnlyTunApple.framework` only in the signed app bundle; the extension resolves it through its existing rpath. The package requires iOS 15 and Swift tools 5.9.

## Promote a verified candidate

1. Run **Android SDK** and **Apple SDK** for the same full source SHA. Both runs must succeed and retain artifacts named `android-sdk-<sha>` and `apple-sdk-<sha>`.
2. Dispatch **Publish SDK** with the immutable version, that full `source_commit`, and the two run IDs. It verifies the Actions API conclusion, workflow paths, run SHA, checksum sidecars, archive inventory hashes, Android API/ABI/facade/POM data, Apple XCFramework slices, and that engine inputs have not changed since `source_commit`.
3. The workflow extracts the verified AAR without rebuilding, publishes it using `publishing/build.gradle.kts`, reads the Maven AAR/POM back, then creates `v<version>` at the publication commit and uploads both untouched SDK ZIPs, inventories, notices, license bundle, source module files, and `release-manifest.json`.

`publishing/source.properties` pins the source commit for this release line. Updating it is an explicit new source release decision. The promotion script rejects changes to `go.mod`, `go.sum`, `mobile`, `internal`, `apple`, `android`, and build-tool inputs between the pinned source commit and publication HEAD; packaging and documentation changes are allowed.

Versions are immutable. If the Maven version or GitHub Release already exists, the workflow proceeds only when the remote AAR/POM or release assets exactly match the candidate; otherwise it fails. Do not overwrite, delete, or retag a release to repair it—publish a new version from new verified runs.

For local structural validation of already downloaded workflow artifacts (no build), run:

```sh
python3 scripts/promote-sdk.py prepare \
  --version 0.1.0 \
  --source-commit 0575f447a6f5b8ffb7cf0bef2088ad7795d8e970 \
  --android-archive input/android/dist/tunnly-tun-android.zip \
  --android-checksum input/android/dist/tunnly-tun-android.zip.sha256 \
  --apple-archive input/apple/TunnlyTunApple.zip \
  --apple-checksum input/apple/TunnlyTunApple.zip.sha256 \
  --output dist/release
```

Keep the original archives and checksum sidecars together until promotion succeeds. The embedded licenses and third-party notices remain part of redistribution obligations; iOS signing is the host application's responsibility.
