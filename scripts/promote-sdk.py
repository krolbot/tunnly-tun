#!/usr/bin/env python3
"""Validate and promote prebuilt Tunnly Tun SDK archives without rebuilding."""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
GROUP = "io.tunnly.tun"
ARTIFACT = "tunnly-tun-android"
APPLE_NAME = "TunnlyTunApple.zip"
CORE_INPUTS = (
    "go.mod", "go.sum", "mobile", "internal", "apple", "android",
    "scripts/build-android.sh", "scripts/build-apple.sh", "scripts/install-ci-go.sh", "scripts/package-sdk.py",
)
LICENSE_FILES = ("LICENSE", "THIRD_PARTY_NOTICES.md", "go.mod", "go.sum")


def fail(message):
    raise ValueError(message)


def sha256_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checked_version(value):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?", value):
        fail(f"Invalid release version: {value}")
    return value


def checked_commit(value):
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        fail(f"Source commit must be a full lowercase SHA-1: {value}")
    return value


def git(*args):
    return subprocess.check_output(("git", *args), cwd=ROOT, text=True).strip()


def source_pin():
    values = dict(
        line.split("=", 1) for line in (ROOT / "publishing/source.properties").read_text().splitlines()
        if line and not line.startswith("#") and "=" in line
    )
    return checked_commit(values.get("sourceCommit", ""))


def verify_source_tree(source):
    if source != source_pin():
        fail("sourceCommit does not match publishing/source.properties")
    if git("rev-parse", f"{source}^{{commit}}") != source:
        fail("sourceCommit is not available in this checkout")
    try:
        subprocess.run(("git", "merge-base", "--is-ancestor", source, "HEAD"), cwd=ROOT, check=True)
    except subprocess.CalledProcessError as error:
        raise ValueError("sourceCommit must be an ancestor of publication HEAD") from error
    changed = git("diff", "--name-only", source, "HEAD", "--", *CORE_INPUTS)
    if changed:
        fail("SDK input changes after sourceCommit are forbidden:\n" + changed)


def zip_entries(archive):
    bundle = zipfile.ZipFile(archive)
    names = [entry.filename for entry in bundle.infolist() if not entry.is_dir()]
    if len(names) != len(set(names)):
        bundle.close()
        fail(f"Duplicate entries in {archive}")
    return bundle, set(names)


def verify_checksum(archive, checksum_file):
    expected = checksum_file.read_text().strip().split()
    if len(expected) < 2 or not re.fullmatch(r"[0-9a-f]{64}", expected[0]):
        fail(f"Invalid checksum file: {checksum_file}")
    if expected[1].lstrip("*") != archive.name or sha256_file(archive) != expected[0]:
        fail(f"Checksum mismatch: {archive.name}")
    return expected[0]


def inventory(bundle, names, source, platform):
    if "inventory.json" not in names:
        fail("SDK archive has no inventory.json")
    value = json.loads(bundle.read("inventory.json"))
    if value.get("sourceCommit") != source or value.get("platform") != platform:
        fail(f"{platform} inventory sourceCommit or platform does not match")
    recorded = value.get("files")
    actual = {name: hashlib.sha256(bundle.read(name)).hexdigest() for name in names - {"inventory.json"}}
    if not isinstance(recorded, dict) or recorded != actual:
        fail(f"{platform} inventory hashes do not match archive payload")
    return value


def verify_android(archive, source):
    bundle, names = zip_entries(archive)
    try:
        inv = inventory(bundle, names, source, "android")
        version = f"0.0.0-dev.{source}"
        base = f"maven/io/tunnly/tun/{ARTIFACT}/{version}/{ARTIFACT}-{version}"
        aar_name, pom_name = f"{base}.aar", f"{base}.pom"
        if names != set(inv["files"]) | {"inventory.json"} or aar_name not in names or pom_name not in names:
            fail("Android archive does not contain the expected Maven AAR and POM")
        if inv.get("mavenCoordinate") != f"{GROUP}:{ARTIFACT}:{version}":
            fail("Android inventory has an unexpected Maven coordinate")
        aar_bytes = bundle.read(aar_name)
        with zipfile.ZipFile(io.BytesIO(aar_bytes)) as aar:
            manifest = ET.fromstring(aar.read("AndroidManifest.xml"))
            sdk = manifest.find("uses-sdk")
            android = "{http://schemas.android.com/apk/res/android}minSdkVersion"
            if sdk is None or sdk.get(android) != "31":
                fail("Android AAR must declare minSdkVersion 31")
            native = {name for name in aar.namelist() if name.startswith("jni/") and name.endswith(".so")}
            if native != {"jni/arm64-v8a/libgojni.so", "jni/x86_64/libgojni.so"}:
                fail(f"Unexpected Android ABIs: {sorted(native)}")
            classes = set()
            for name in aar.namelist():
                if name == "classes.jar" or name.startswith("libs/") and name.endswith(".jar"):
                    with zipfile.ZipFile(io.BytesIO(aar.read(name))) as jar:
                        classes.update(jar.namelist())
            required = {"io/tunnly/tun/TunnlyTun.class", "io/tunnly/tun/nativebridge/mobile/Mobile.class", "go/Seq.class"}
            if not required <= classes:
                fail(f"Android facade classes are missing: {sorted(required - classes)}")
        pom = ET.fromstring(bundle.read(pom_name))
        ns = {"m": "http://maven.apache.org/POM/4.0.0"}
        get = lambda path: pom.findtext(path, namespaces=ns)
        if (get("m:groupId"), get("m:artifactId"), get("m:version"), get("m:packaging")) != (GROUP, ARTIFACT, version, "aar"):
            fail("Android packaged POM does not match the verified build coordinate")
        dependency = pom.find("m:dependencies/m:dependency", ns)
        if dependency is None or tuple(dependency.findtext(f"m:{field}", namespaces=ns) for field in ("groupId", "artifactId", "version")) != ("org.jetbrains.kotlin", "kotlin-stdlib", "2.2.10"):
            fail("Android packaged POM must depend on kotlin-stdlib 2.2.10")
        return inv, aar_bytes
    finally:
        bundle.close()


def verify_apple(archive, source):
    bundle, names = zip_entries(archive)
    try:
        inv = inventory(bundle, names, source, "ios")
        framework = "TunnlyTunApple.xcframework"
        plist_name = f"{framework}/Info.plist"
        if plist_name not in names:
            fail("Apple SDK has no XCFramework Info.plist")
        plist = plistlib.loads(bundle.read(plist_name))
        slices = {item["LibraryIdentifier"]: set(item["SupportedArchitectures"]) for item in plist.get("AvailableLibraries", [])}
        expected = {"ios-arm64": {"arm64"}, "ios-arm64_x86_64-simulator": {"arm64", "x86_64"}}
        if slices != expected:
            fail(f"Unexpected Apple XCFramework slices: {slices}")
        for slice_name in expected:
            binary = f"{framework}/{slice_name}/TunnlyTunApple.framework/TunnlyTunApple"
            if binary not in names:
                fail(f"Apple XCFramework is missing {binary}")
        return inv
    finally:
        bundle.close()


def write_release_assets(output, android_archive, apple_archive, android_inventory, apple_inventory, aar, version, source, android_sha, apple_sha):
    output.mkdir(parents=True, exist_ok=True)
    aar_path = output / f"{ARTIFACT}-{version}.aar"
    aar_path.write_bytes(aar)
    shutil.copyfile(android_archive, output / android_archive.name)
    shutil.copyfile(apple_archive, output / APPLE_NAME)
    (output / "android-inventory.json").write_text(json.dumps(android_inventory, indent=2) + "\n")
    (output / "apple-inventory.json").write_text(json.dumps(apple_inventory, indent=2) + "\n")
    android_zip, _ = zip_entries(android_archive)
    apple_zip, _ = zip_entries(apple_archive)
    try:
        licenses = {}
        for name in LICENSE_FILES:
            android_bytes, apple_bytes = android_zip.read(name), apple_zip.read(name)
            if android_bytes != apple_bytes:
                fail(f"{name} differs between SDK archives")
            (output / name).write_bytes(apple_bytes)
        for name in sorted(name for name in apple_zip.namelist() if name.startswith("licenses/") and not name.endswith("/")):
            content = apple_zip.read(name)
            if name not in android_zip.namelist() or android_zip.read(name) != content:
                fail(f"License payload differs between SDK archives: {name}")
            licenses[name] = content
        with zipfile.ZipFile(output / "licenses.zip", "w", zipfile.ZIP_DEFLATED) as target:
            for name, content in licenses.items():
                entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                entry.compress_type = zipfile.ZIP_DEFLATED
                entry.external_attr = 0o100644 << 16
                target.writestr(entry, content)
    finally:
        android_zip.close()
        apple_zip.close()
    manifest = {
        "schemaVersion": 1,
        "version": version,
        "sourceCommit": source,
        "publicationCommit": git("rev-parse", "HEAD"),
        "artifacts": {
            "android": {"coordinate": f"{GROUP}:{ARTIFACT}:{version}", "file": aar_path.name, "sha256": sha256_file(aar_path), "archiveFile": android_archive.name, "archiveSha256": android_sha},
            "apple": {"file": APPLE_NAME, "sha256": apple_sha, "url": f"https://github.com/krolbot/tunnly-tun/releases/download/v{version}/{APPLE_NAME}"},
        },
        "releaseAssets": {path.name: sha256_file(path) for path in sorted(output.iterdir()) if path.is_file() and path.name != "release-manifest.json"},
    }
    (output / "release-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


def verify_prepared(directory, version, source):
    manifest = json.loads((directory / "release-manifest.json").read_text())
    expected_url = f"https://github.com/krolbot/tunnly-tun/releases/download/v{version}/{APPLE_NAME}"
    if manifest.get("version") != version or manifest.get("sourceCommit") != source or manifest.get("artifacts", {}).get("apple", {}).get("url") != expected_url:
        fail("Release manifest does not describe the requested release")
    recorded_assets = manifest.get("releaseAssets")
    actual_assets = {path.name: sha256_file(path) for path in directory.iterdir() if path.is_file() and path.name != "release-manifest.json"}
    if recorded_assets != actual_assets:
        fail("Release manifest does not hash the prepared release assets")
    for platform in ("android", "apple"):
        artifact = manifest["artifacts"][platform]
        if sha256_file(directory / artifact["file"]) != artifact["sha256"]:
            fail(f"Release manifest hash mismatch for {platform}")
    android = manifest["artifacts"]["android"]
    if sha256_file(directory / android["archiveFile"]) != android["archiveSha256"]:
        fail("Release manifest hash mismatch for Android source archive")
    package = (ROOT / "Package.swift").read_text()
    if expected_url not in package or f'checksum: "{manifest["artifacts"]["apple"]["sha256"]}"' not in package:
        fail("Root Package.swift does not match the release manifest")


def request(url):
    user = os.environ.get("GITHUB_ACTOR") or os.environ.get("GITHUB_USERNAME")
    token = os.environ.get("GITHUB_TOKEN")
    if not user or not token:
        fail("GITHUB_ACTOR or GITHUB_USERNAME and GITHUB_TOKEN are required for Maven verification")
    auth = base64.b64encode(f"{user}:{token}".encode()).decode()
    return urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": f"Basic {auth}"}), timeout=30).read()


def verify_maven(version, source, aar_path):
    base = f"https://maven.pkg.github.com/krolbot/tunnly-tun/io/tunnly/tun/{ARTIFACT}/{version}/{ARTIFACT}-{version}"
    try:
        remote_aar, remote_pom = request(base + ".aar"), request(base + ".pom")
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise
    if remote_aar != aar_path.read_bytes():
        fail("Existing Maven AAR differs from this release candidate")
    pom = ET.fromstring(remote_pom)
    ns = {"m": "http://maven.apache.org/POM/4.0.0"}
    get = lambda path: pom.findtext(path, namespaces=ns)
    if (get("m:groupId"), get("m:artifactId"), get("m:version"), get("m:packaging")) != (GROUP, ARTIFACT, version, "aar"):
        fail("Existing Maven POM has a different coordinate or packaging")
    revision = pom.findtext("m:properties/m:source.revision", namespaces=ns)
    license_name = pom.findtext("m:licenses/m:license/m:name", namespaces=ns)
    license_url = pom.findtext("m:licenses/m:license/m:url", namespaces=ns)
    scm_tag = pom.findtext("m:scm/m:tag", namespaces=ns)
    dependency = pom.find("m:dependencies/m:dependency", ns)
    kotlin = dependency is not None and tuple(dependency.findtext(f"m:{field}", namespaces=ns) for field in ("groupId", "artifactId", "version")) == ("org.jetbrains.kotlin", "kotlin-stdlib", "2.2.10")
    if revision != source or scm_tag != source or license_name != "Apache License, Version 2.0" or license_url != "https://www.apache.org/licenses/LICENSE-2.0.txt" or not kotlin:
        fail("Existing Maven POM provenance, license, SCM, or kotlin-stdlib dependency differs")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare")
    prepare.add_argument("--version", required=True)
    prepare.add_argument("--source-commit", required=True)
    prepare.add_argument("--android-archive", type=Path, required=True)
    prepare.add_argument("--android-checksum", type=Path, required=True)
    prepare.add_argument("--apple-archive", type=Path, required=True)
    prepare.add_argument("--apple-checksum", type=Path, required=True)
    prepare.add_argument("--output", type=Path, required=True)
    verify = commands.add_parser("verify")
    verify.add_argument("--version", required=True)
    verify.add_argument("--source-commit", required=True)
    verify.add_argument("--directory", type=Path, required=True)
    maven = commands.add_parser("verify-maven")
    maven.add_argument("--version", required=True)
    maven.add_argument("--source-commit", required=True)
    maven.add_argument("--aar", type=Path, required=True)
    args = parser.parse_args()
    version, source = checked_version(args.version), checked_commit(args.source_commit)
    if args.command == "prepare":
        verify_source_tree(source)
        android_sha = verify_checksum(args.android_archive, args.android_checksum)
        apple_sha = verify_checksum(args.apple_archive, args.apple_checksum)
        android_inventory, aar = verify_android(args.android_archive, source)
        apple_inventory = verify_apple(args.apple_archive, source)
        write_release_assets(args.output, args.android_archive, args.apple_archive, android_inventory, apple_inventory, aar, version, source, android_sha, apple_sha)
        verify_prepared(args.output, version, source)
    elif args.command == "verify":
        verify_prepared(args.directory, version, source)
    else:
        if verify_maven(version, source, args.aar):
            print("Maven candidate matches")
        else:
            print("Maven candidate is absent")
            raise SystemExit(3)


if __name__ == "__main__":
    main()
