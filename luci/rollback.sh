#!/bin/sh
# Immediate rollback of the initial migration, before issuing or revoking devices.
set -eu
cd "$(dirname "$0")"
test -s original.sha256
test -s oc-relay
test -s init
cp -p oc-relay /usr/bin/oc-relay.rollback
mv -f /usr/bin/oc-relay.rollback /usr/bin/oc-relay
cp -p init /etc/init.d/oc-relay
if [ -f /etc/crontabs/root ]; then
    sed -i '/# oc-relay-renew$/d' /etc/crontabs/root
    /etc/init.d/cron reload || true
fi
rm -f /usr/libexec/rpcd/oc-relay /www/luci-static/resources/view/oc-relay.js \
    /usr/share/rpcd/acl.d/luci-app-oc-relay.json /usr/share/luci/menu.d/luci-app-oc-relay.json \
    /etc/config/oc_relay /etc/oc-relay/devices.json /etc/oc-relay/issuer/ca.key /tmp/luci-indexcache.*
rmdir /etc/oc-relay/issuer 2>/dev/null || true
/etc/init.d/rpcd reload
if [ -f running ]; then /etc/init.d/oc-relay restart; fi
sha256sum -c original.sha256
