# Preparing an SDK distribution

The **Android SDK** and **Apple SDK** workflows in `krolbot/tunnly-tun` build candidates on pushes to `main`. They also accept a manual run from **Actions → Android SDK / Apple SDK → Run workflow**. Neither workflow tags the source, signs an iOS application, publishes a GitHub Release, or deploys anything. The debug example APK is not a distributable SDK.

1. Record the full commit SHA. In **Actions**, open the successful run of each workflow for that same SHA. Download `android-sdk-<sha>` and `apple-sdk-<sha>` separately. Do not select the latest artifact without checking its source revision.
2. In each download's `dist/` directory, verify the accompanying checksum with `shasum -a 256 -c <archive>.sha256` (or `sha256sum -c` on Linux). The archives are `tunnly-tun-android.zip` and `TunnlyTunApple.zip`. Open each archive's `inventory.json` and confirm `sourceCommit` matches the recorded SHA. The inventory includes per-file hashes, the toolchain and exact dependency source links.
3. Keep the ZIPs, checksums and commit SHA together. Preserve the embedded notices and source links; review [third-party obligations](../THIRD_PARTY_NOTICES.md) against the shipping binaries before redistribution. iOS signing is the host application's responsibility.
4. Release only after the owner has approved that exact candidate and its acceptance evidence. Promote the same archives that were approved, not fresh builds from a moving branch. Keep released versions immutable; a fix requires a new version and new checksums.

The CLI equivalent for downloading one artifact is `gh run download <run-id> -R krolbot/tunnly-tun -n <artifact-name> -D <directory>`. If a run fails, use the failed step to distinguish compilation, packaging and upload failures. Retry the same revision for an infrastructure failure. If an artifact has expired or its checksum does not match, do not distribute it; any replacement must be verified and approved against its own bytes.
