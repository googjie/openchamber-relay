#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
out="$work/test"
sh provision.sh relay.example.org "$out"
if sh provision.sh relay.example.org "$out" 2>/dev/null; then
    echo 'Reused an existing key directory' >&2
    exit 1
fi
cd "$out"
test "$(cat wsl/relay.url)" = 'wss://relay.example.org:443/ws'
grep -q '"host":"relay.example.org","port":443' android/relay.json
openssl verify -CAfile router/ca.crt -purpose sslserver router/server.crt
openssl verify -CAfile router/ca.crt -purpose sslclient router/host.crt router/phone.crt
openssl pkcs12 -in android/phone.p12 -passin file:offline/import-password.txt -noout
test "$(find router -type f | wc -l)" -eq 5
test "$(find wsl -type f | wc -l)" -eq 4
test "$(find android -type f | wc -l)" -eq 2
test -s router/server.key
test -s wsl/host.key
test -s offline/ca.key
