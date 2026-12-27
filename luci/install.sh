#!/bin/sh
# First installation on an existing OpenWrt 0.1 relay. The CA key arrives
# only over stdin. Never stage an issuer key in the distribution directory.
set -eu
umask 077
cd "$(dirname "$0")"
test "$(id -u)" = 0
test -s oc-relay.bin
test -s /usr/bin/oc-relay
test -s /etc/init.d/oc-relay
test -d /www/luci-static/resources/view
test -d /usr/share/rpcd/acl.d
test -d /etc/oc-relay
test -x /sbin/rpcd
/etc/init.d/cron enabled
command -v sha256sum >/dev/null
for f in /etc/oc-relay/issuer /etc/oc-relay/devices.json /etc/config/oc_relay /usr/libexec/rpcd/oc-relay /www/luci-static/resources/view/oc-relay.js /usr/share/rpcd/acl.d/luci-app-oc-relay.json /usr/share/luci/menu.d/luci-app-oc-relay.json; do
    if [ -e "$f" ]; then echo "Already present: $f" >&2; exit 1; fi
done
backup=$(mktemp -d /root/oc-relay-before-luci.XXXXXX)
echo "Rollback directory: $backup"
cp -p /usr/bin/oc-relay "$backup/oc-relay"
cp -p /etc/init.d/oc-relay "$backup/init"
cp rollback.sh "$backup/rollback.sh"
sha256sum /etc/oc-relay/*.crt /etc/oc-relay/server.key /etc/config/firewall /etc/config/uhttpd > "$backup/original.sha256"
if /etc/init.d/oc-relay running; then touch "$backup/running"; fi
trap 'sh "$backup/rollback.sh"' EXIT
mkdir -m 700 /etc/oc-relay/issuer
cat > /etc/oc-relay/issuer/ca.key
chmod 600 /etc/oc-relay/issuer/ca.key
chmod 700 oc-relay.bin
./oc-relay.bin admin init
mkdir -p /usr/libexec/rpcd
chmod 755 /usr/libexec/rpcd
install_one() {
    cp "$1" "$2.tmp"
    chmod "$3" "$2.tmp"
    mv -f "$2.tmp" "$2"
}
install_one oc-relay.bin /usr/bin/oc-relay 755
install_one init /etc/init.d/oc-relay 755
install_one rpc /usr/libexec/rpcd/oc-relay 755
install_one view.js /www/luci-static/resources/view/oc-relay.js 644
install_one acl.json /usr/share/rpcd/acl.d/luci-app-oc-relay.json 644
install_one menu.json /usr/share/luci/menu.d/luci-app-oc-relay.json 644
rm -f /tmp/luci-indexcache.*
/etc/init.d/rpcd reload
sleep 2
ubus list oc-relay | grep -qx oc-relay
ubus call oc-relay describe '{"payload":"{}"}' | grep -q '"Devices"'
if [ -f "$backup/running" ]; then
    /etc/init.d/oc-relay restart
    sleep 2
    /etc/init.d/oc-relay running
    ubus call oc-relay status '{"payload":"{}"}' | grep -q '"Stats"'
fi
sha256sum -c "$backup/original.sha256"
printf '\n17 4 * * * /usr/bin/oc-relay admin tick # oc-relay-renew\n' >> /etc/crontabs/root
/etc/init.d/cron reload
trap - EXIT
echo 'Installed OpenChamber Relay for LuCI'
