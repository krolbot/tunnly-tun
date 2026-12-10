#!/usr/bin/env bash
set -euo pipefail

case "$(uname -s)/$(uname -m)" in
    Linux/x86_64) platform=linux-amd64; sha=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840 ;;
    Darwin/x86_64) platform=darwin-amd64; sha=2b799377704ef12db39bd254995d5c348c9cc8d86562ca817724390e56c38f43 ;;
    Darwin/arm64) platform=darwin-arm64; sha=91a44a2b8a716600ad94a4f143e156116620db8828086a6e3602291be9bd0bb4 ;;
    *) printf 'Unsupported CI Go host\n' >&2; exit 1 ;;
esac
version=$(git show HEAD:go.mod | python3 -c 'import sys; print(next(l.split()[1] for l in sys.stdin if l.startswith("go ")))')
archive="go$version.$platform.tar.gz"
mkdir -p "$1"
curl --fail --location --silent --show-error "https://go.dev/dl/$archive" -o "$1/$archive"
printf '%s  %s\n' "$sha" "$1/$archive" | shasum -a 256 -c -
tar -xzf "$1/$archive" -C "$1"
printf 'GO_ARCHIVE_SHA256=%s\n' "$sha" >> "$GITHUB_ENV"
printf '%s\n' "$1/go/bin" >> "$GITHUB_PATH"
