#!/usr/bin/env python3
"""Bundle an SDK with target-specific dependency records and SHA-256."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {"android": ("arm64", "amd64"), "ios": ("arm64", "amd64")}
ANDROID_ARTIFACT = "io.tunnly.tun:tunnly-tun-android"


def command(*args, env=None):
    return subprocess.check_output(args, cwd=ROOT, env=env, text=True).strip()


def notices(directory):
    names = ("license", "copying", "notice", "patents", "copyright")
    for child in sorted(directory.iterdir()):
        if child.name.lower().startswith(names):
            yield from sorted(child.rglob("*")) if child.is_dir() else (child,)


def modules(platform, arch):
    language = "java" if platform == "android" else "objc"
    env = os.environ | {"GOOS": platform, "GOARCH": arch, "CGO_ENABLED": "1", "GOTOOLCHAIN": "local"}
    result = command("go", "list", "-deps", "-f", '{{with .Module}}{{if .Version}}{{with or .Replace .}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}{{end}}',
                     "./mobile", f"golang.org/x/mobile/bind/{language}", env=env)
    return sorted(set(tuple(line.split("\t")) for line in result.splitlines() if line.strip()))


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def toolchain(platform, goroot):
    tools: dict[str, object] = {"goBinarySha256": digest(goroot / "bin/go")}
    for tool in ("go", "gradle") if platform == "android" else ("go",):
        if checksum := os.environ.get(f"{tool.upper()}_ARCHIVE_SHA256"):
            if not re.fullmatch(r"[0-9a-f]{64}", checksum):
                raise ValueError(f"Invalid {tool} archive checksum")
            tools[f"{tool}ArchiveSha256"] = checksum
    if platform == "android":
        sdk = Path(os.environ["ANDROID_HOME"])
        ndk = Path(os.environ.get("ANDROID_NDK_HOME", sdk / "ndk/28.2.13676358"))
        sdk_platform = sdk / "platforms/android-35"
        gradle_path, java_path = shutil.which("gradle"), shutil.which("java")
        if not gradle_path or not java_path:
            raise ValueError("Gradle and Java must be on PATH")
        gradle = Path(gradle_path).resolve().parents[1]
        core, = (gradle / "lib").glob("gradle-core-[0-9]*.jar")
        clang, = ndk.glob("toolchains/llvm/prebuilt/*/bin/clang")
        tools.update({"java": command("java", "--version").splitlines()[0],
                      "javaBinarySha256": digest(Path(java_path)),
                      "gradle": core.stem.removeprefix("gradle-core-"),
                      "gradleCoreSha256": digest(core),
                      "androidPlatform": (sdk_platform / "source.properties").read_text().splitlines(),
                      "androidJarSha256": digest(sdk_platform / "android.jar"),
                      "ndk": (ndk / "source.properties").read_text().splitlines(),
                      "clangSha256": digest(clang)})
    else:
        tools.update({"xcode": command("xcodebuild", "-version").splitlines(),
                      "swiftcSha256": digest(Path(command("xcrun", "--find", "swiftc"))),
                      "sdk": {sdk: {"version": command("xcrun", "--sdk", sdk, "--show-sdk-version"),
                                    "settingsSha256": digest(Path(command("xcrun", "--sdk", sdk, "--show-sdk-path")) / "SDKSettings.json")}
                              for sdk in ("iphoneos", "iphonesimulator")}})
    return tools


def verify_apple(artifact):
    plist = plistlib.loads((artifact / "Info.plist").read_bytes())
    expected = {"ios-arm64": {"arm64"}, "ios-arm64_x86_64-simulator": {"arm64", "x86_64"}}
    declared = {lib["LibraryIdentifier"]: set(lib["SupportedArchitectures"]) for lib in plist["AvailableLibraries"]}
    if declared != expected:
        raise ValueError(f"Unexpected XCFramework slices: {declared}")
    binaries = {artifact / slice_id / "TunnlyTunApple.framework/TunnlyTunApple" for slice_id in expected}
    for binary in binaries:
        archs = set(command("xcrun", "lipo", "-archs", str(binary)).split())
        if archs != expected[binary.parent.parent.name]:
            raise ValueError(f"Unexpected Mach-O architectures: {binary}: {archs}")
    for file in artifact.rglob("*"):
        if file.is_file() and file not in binaries and file.suffix not in {
                ".plist", ".swiftmodule", ".swiftinterface", ".swiftdoc", ".json", ".abi", ".swiftsourceinfo"}:
            raise ValueError(f"Unexpected XCFramework file: {file}")


def verify_android(artifact):
    with zipfile.ZipFile(artifact) as aar:
        sdk = ET.fromstring(aar.read("AndroidManifest.xml")).find("uses-sdk")
        if sdk is None or sdk.get("{http://schemas.android.com/apk/res/android}minSdkVersion") != "31":
            raise ValueError("Android SDK must declare minSdkVersion 31")
        native = {n for n in aar.namelist() if n.startswith("jni/") and n.endswith(".so")}
        if native != {f"jni/{abi}/libgojni.so" for abi in ("arm64-v8a", "x86_64")}:
            raise ValueError(f"Unexpected native entries: {native}")
        classes = set()
        for name in aar.namelist():
            if name == "classes.jar" or (name.startswith("libs/") and name.endswith(".jar")):
                with aar.open(name) as stream, zipfile.ZipFile(stream) as jar:
                    classes.update(jar.namelist())
        expected = {"io/tunnly/tun/TunnlyTun.class", "io/tunnly/tun/nativebridge/mobile/Mobile.class", "go/Seq.class"}
        if missing := expected - classes:
            raise ValueError(f"Missing Android SDK classes: {missing}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=TARGETS)
    args = parser.parse_args()
    platform = args.platform
    dist = ROOT / "dist"
    name = "tunnly-tun-android" if platform == "android" else "TunnlyTunApple"
    artifact = dist / (f"{name}.aar" if platform == "android" else f"{name}.xcframework")
    if platform == "android":
        verify_android(artifact)
    else:
        verify_apple(artifact)
    graphs, dependencies = {}, {}
    for arch in TARGETS[platform]:
        graphs[arch] = []
        for path, version, directory in modules(platform, arch):
            key = path + "@" + version
            graphs[arch].append(key)
            dependencies[key] = Path(directory)
    goroot = Path(command("go", "env", "GOROOT"))
    checksums = {(path, version): checksum for path, version, checksum in
                 (line.split() for line in (ROOT / "go.sum").read_text().splitlines())}
    command("go", "mod", "verify")
    inventory = {"sourceCommit": command("git", "rev-parse", "HEAD"), "go": command("go", "version"),
                 "platform": platform, "toolchain": toolchain(platform, goroot),
                 "goPackageDependencyGraphs": graphs, "modules": []}
    status = command("git", "status", "--porcelain", "--untracked-files=all")
    if status:
        raise ValueError(f"Build source has uncommitted changes:\n{status}")
    archive = dist / f"{name}.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        files = {}

        def write_file(file, destination):
            bundle.write(file, destination)
            files[destination] = digest(file)

        def write_bytes(content, destination):
            bundle.writestr(destination, content)
            files[destination] = hashlib.sha256(content).hexdigest()

        for file in ("LICENSE", "THIRD_PARTY_NOTICES.md", "go.mod", "go.sum"):
            write_file(ROOT / file, file)
        for file in notices(goroot):
            if file.is_file():
                write_file(file, "licenses/go/" + file.relative_to(goroot).as_posix())
        for key, directory in sorted(dependencies.items()):
            escaped = "".join("!" + c.lower() if c.isupper() else c for c in key)
            module, version = escaped.rsplit("@", 1)
            notice_files = [file for file in notices(directory) if file.is_file()]
            if not notice_files:
                raise ValueError(f"No license notices for {key}")
            path, raw_version = key.rsplit("@", 1)
            inventory["modules"].append({"moduleVersion": key, "goSum": checksums[path, raw_version],
                                         "source": f"https://proxy.golang.org/{module}/@v/{version}.zip"})
            if path == "github.com/juju/ratelimit":
                write_file(ROOT / "licenses/GPL-3.0.txt", "licenses/" + key + "/GPL-3.0.txt")
            for file in notice_files:
                write_file(file, "licenses/" + key + "/" + file.relative_to(directory).as_posix())
        if platform == "android":
            group, artifact_id = ANDROID_ARTIFACT.split(":")
            version = f"0.0.0-dev.{inventory['sourceCommit']}"
            inventory["mavenCoordinate"] = f"{ANDROID_ARTIFACT}:{version}"
            repository = f"maven/{group.replace('.', '/')}/{artifact_id}/{version}"
            write_file(artifact, f"{repository}/{artifact_id}-{version}.aar")
            pom = f'''<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>{group}</groupId>
  <artifactId>{artifact_id}</artifactId>
  <version>{version}</version>
  <packaging>aar</packaging>
  <dependencies>
    <dependency>
      <groupId>org.jetbrains.kotlin</groupId>
      <artifactId>kotlin-stdlib</artifactId>
      <version>2.2.10</version>
    </dependency>
  </dependencies>
</project>
'''.encode()
            write_bytes(pom, f"{repository}/{artifact_id}-{version}.pom")
        else:
            write_file(ROOT / "examples/ios/Frameworks/Package.swift", "Package.swift")
            for path in sorted(p for p in artifact.rglob("*") if p.is_file()):
                write_file(path, path.relative_to(dist).as_posix())
        inventory["files"] = dict(sorted(files.items()))
        bundle.writestr("inventory.json", json.dumps(inventory, indent=2) + "\n")
    with zipfile.ZipFile(archive) as bundle:
        recorded = json.loads(bundle.read("inventory.json"))["files"]
        actual = {}
        for entry in bundle.infolist():
            if entry.filename == "inventory.json":
                continue
            if entry.filename in actual:
                raise ValueError(f"Duplicate archive entry: {entry.filename}")
            with bundle.open(entry) as stream:
                actual[entry.filename] = hashlib.file_digest(stream, "sha256").hexdigest()
        if recorded != actual:
            raise ValueError("Package inventory does not match archive contents")
    (dist / f"{archive.name}.sha256").write_text(f"{digest(archive)}  {archive.name}\n")


if __name__ == "__main__":
    main()
