#!/bin/sh
# Package an explicit file list. Never archive the working tree or a key directory.
set -eu
cd "$(dirname "$0")/.."
export COPYFILE_DISABLE=1 CGO_ENABLED=0 GOOS=linux
mkdir -p dist
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
set --
for arch in arm64 amd64 armv7 riscv64; do
    case "$arch" in
        armv7) export GOARCH=arm GOARM=7;;
        *) export GOARCH="$arch";;
    esac
    name="oc-relay-linux-$arch"
    stage="$work/$name"
    mkdir -p "$stage/router"
    go build -mod=readonly -trimpath -ldflags='-s -w' -o "$stage/router/oc-relay.bin" .
    printf '%s\n' "$arch" > "$stage/router/arch"
    cp openwrt/oc-relay openwrt/install.sh openwrt/wan.uci "$stage/router/"
    cp README.md provision.sh openwrt/*-LICENSE "$stage/"
    tar -czf "dist/$name.tar.gz" -C "$work" "$name"
    set -- "$@" "$name.tar.gz"
done
sh scripts/luci.sh
set -- "$@" oc-relay-luci-arm64.tar.gz
cd dist
if command -v sha256sum >/dev/null; then
    sha256sum "$@" > SHA256SUMS
else
    shasum -a 256 "$@" > SHA256SUMS
fi
cat SHA256SUMS
