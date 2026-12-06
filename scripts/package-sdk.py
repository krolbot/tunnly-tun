#!/usr/bin/env python3
"""Bundle an SDK with target-specific dependency records and SHA-256."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {"android": ("arm64", "amd64"), "ios": ("arm64", "amd64")}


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
    elif not (artifact / "Info.plist").is_file():
        raise ValueError("Missing XCFramework")
    graphs, dependencies = {}, {}
    for arch in TARGETS[platform]:
        graphs[arch] = []
        for path, version, directory in modules(platform, arch):
            key = path + "@" + version
            graphs[arch].append(key)
            dependencies[key] = Path(directory)
    inventory = {"sourceCommit": command("git", "rev-parse", "HEAD"), "go": command("go", "version"),
                 "platform": platform, "goPackageDependencyGraphs": graphs, "modules": []}
    status = command("git", "status", "--porcelain", "--untracked-files=all")
    if status:
        raise ValueError(f"Build source has uncommitted changes:\n{status}")
    with zipfile.ZipFile(dist / f"{name}.zip", "w", zipfile.ZIP_DEFLATED) as bundle:
        for file in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
            bundle.write(ROOT / file, file)
        goroot = Path(command("go", "env", "GOROOT"))
        for file in notices(goroot):
            if file.is_file():
                bundle.write(file, "licenses/go/" + file.relative_to(goroot).as_posix())
        for key, directory in sorted(dependencies.items()):
            escaped = "".join("!" + c.lower() if c.isupper() else c for c in key)
            module, version = escaped.rsplit("@", 1)
            files = [file for file in notices(directory) if file.is_file()]
            if not files:
                raise ValueError(f"No license notices for {key}")
            inventory["modules"].append({"moduleVersion": key, "source": f"https://proxy.golang.org/{module}/@v/{version}.zip"})
            for file in files:
                bundle.write(file, "licenses/" + key + "/" + file.relative_to(directory).as_posix())
        files = [artifact] if artifact.is_file() else sorted(p for p in artifact.rglob("*") if p.is_file())
        inventory["files"] = {p.relative_to(dist).as_posix(): digest(p) for p in files}
        for path in files:
            bundle.write(path, path.relative_to(dist).as_posix())
        bundle.writestr("inventory.json", json.dumps(inventory, indent=2) + "\n")
    archive = dist / f"{name}.zip"
    (dist / f"{archive.name}.sha256").write_text(f"{digest(archive)}  {archive.name}\n")


if __name__ == "__main__":
    main()
