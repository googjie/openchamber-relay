#!/bin/sh
# Run from a staging directory containing only the router bundle.
set -e
cd "$(dirname "$0")"
test "$(id -u)" = 0
if [ -e /etc/oc-relay/devices.json ] || [ -e /etc/config/oc_relay ]; then
    echo "A LuCI-managed relay is present. Refusing to overwrite its service and credentials." >&2
    exit 1
fi
case "$(uname -m):$(cat arch)" in
    aarch64:arm64|arm64:arm64|x86_64:amd64|armv7l:armv7|riscv64:riscv64) ;;
    *) echo "Wrong architecture or missing arch file" >&2; exit 1 ;;
esac
test -x /sbin/procd
test -f oc-relay.bin
for file in ca.crt server.crt server.key host.crt phone.crt; do test -s "$file"; done
if ! id ocrelay >/dev/null 2>&1; then
    . /lib/functions.sh
    if ! type user_add >/dev/null 2>&1 || ! type group_add_next >/dev/null 2>&1; then
        echo "Create user and group ocrelay using the firmware's account tools first" >&2
        exit 1
    fi
    gid=$(group_add_next ocrelay)
    test -n "$gid"
    user_add ocrelay "" "$gid" "OpenChamber relay" /var/empty /bin/false
fi
test "$(id -u ocrelay)" -gt 0
test "$(id -g ocrelay)" -gt 0
umask 077
mkdir -p /etc/oc-relay
chown root:ocrelay /etc/oc-relay
chmod 750 /etc/oc-relay
for file in ca.crt server.crt server.key host.crt phone.crt; do
    cp "$file" "/etc/oc-relay/$file.new"
    chown root:ocrelay "/etc/oc-relay/$file.new"
    chmod 640 "/etc/oc-relay/$file.new"
    mv "/etc/oc-relay/$file.new" "/etc/oc-relay/$file"
done
cp oc-relay.bin /usr/bin/oc-relay.new
chmod 755 /usr/bin/oc-relay.new
mv /usr/bin/oc-relay.new /usr/bin/oc-relay
cp oc-relay /etc/init.d/oc-relay
chmod 755 /etc/init.d/oc-relay
/etc/init.d/oc-relay enable
/etc/init.d/oc-relay restart
echo "Check logread -e oc-relay before configuring the firewall."
