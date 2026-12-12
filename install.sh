#!/bin/sh
# netbirdbuddy installer:
#   curl -fsSL https://raw.githubusercontent.com/tna76874/netbirdbuddy/main/install.sh | sh
# Options (environment):
#   NETBIRDBUDDY_VERSION=v0.1.0   a fixed release instead of the newest
#   NETBIRDBUDDY_BIN_DIR=/path    where to install (default: /usr/local/bin as root, else ~/.local/bin)
# The binary is checked against SHA256SUMS of the same release before it is installed.
set -eu

REPO="tna76874/netbirdbuddy"
VERSION="${NETBIRDBUDDY_VERSION:-latest}"

say() { printf '%s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

need() { command -v "$1" >/dev/null 2>&1; }
if need curl; then
  fetch() { curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"; }
elif need wget; then
  fetch() { wget -q -O "$2" "$1"; }
else
  die "curl or wget is needed"
fi

os=$(uname -s)
arch=$(uname -m)
case "$os" in
  Linux)
    case "$arch" in
      x86_64|amd64) target=x86_64-unknown-linux-musl ;;
      aarch64|arm64) target=aarch64-unknown-linux-musl ;;
      armv7*|armv8l) target=armv7-unknown-linux-musleabihf ;;
      *) die "no build for Linux $arch" ;;
    esac ;;
  Darwin)
    case "$arch" in
      x86_64) target=x86_64-apple-darwin ;;
      arm64|aarch64) target=aarch64-apple-darwin ;;
      *) die "no build for macOS $arch" ;;
    esac ;;
  MINGW*|MSYS*|CYGWIN*) die "Windows: download netbirdbuddy-x86_64-pc-windows-gnu.exe from https://github.com/$REPO/releases" ;;
  *) die "no build for $os" ;;
esac

asset="netbirdbuddy-$target"
if [ "$VERSION" = latest ]; then
  base="https://github.com/$REPO/releases/latest/download"
else
  base="https://github.com/$REPO/releases/download/$VERSION"
fi

if [ -n "${NETBIRDBUDDY_BIN_DIR:-}" ]; then
  dir=$NETBIRDBUDDY_BIN_DIR
elif [ "$(id -u)" = 0 ]; then
  dir=/usr/local/bin
else
  dir="$HOME/.local/bin"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "downloading $asset ($VERSION)"
fetch "$base/$asset" "$tmp/$asset" || die "download failed: $base/$asset"
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "download failed: $base/SHA256SUMS"

want=$(awk -v n="$asset" '{ f=$2; sub(/^\*/, "", f); if (f == n) print $1 }' "$tmp/SHA256SUMS")
[ -n "$want" ] || die "SHA256SUMS has no entry for $asset"
if need sha256sum; then
  got=$(sha256sum "$tmp/$asset" | awk '{print $1}')
elif need shasum; then
  got=$(shasum -a 256 "$tmp/$asset" | awk '{print $1}')
else
  die "sha256sum or shasum is needed to check the download"
fi
[ "$want" = "$got" ] || die "checksum mismatch for $asset"

mkdir -p "$dir"
chmod 0755 "$tmp/$asset"
mv "$tmp/$asset" "$dir/netbirdbuddy"
say "installed: $dir/netbirdbuddy"
"$dir/netbirdbuddy" --version >&2 || true
case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "note: $dir is not in PATH" ;;
esac
say "next: cd <your compose project> && netbirdbuddy init"
