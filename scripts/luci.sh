#!/bin/sh
# Additional migration bundle for a router already running the standalone relay.
set -eu
cd "$(dirname "$0")/.."
export COPYFILE_DISABLE=1 CGO_ENABLED=0 GOOS=linux GOARCH=arm64
mkdir -p dist
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/oc-relay-luci"
out="$work/oc-relay-luci"
go build -mod=readonly -trimpath -ldflags='-s -w' -o "$out/oc-relay.bin" .
cp luci/init luci/rpc luci/install.sh luci/rollback.sh luci/view.js luci/acl.json luci/menu.json openwrt/*-LICENSE luci/README.md "$out/"
tar czf dist/oc-relay-luci-arm64.tar.gz -C "$work" oc-relay-luci
