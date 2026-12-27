# OpenChamber Relay for LuCI

This is a migration for an ARM64 router running the standalone relay with its original service account and certificate directory. The reference target is OpenWrt 25.12 with procd, firewall4, rpcd, uHTTPd and cron. The UI follows the LuCI language (English or Russian). Use **Services → OpenChamber Relay** over HTTPS from the LAN.

## Before installation

* Keep an offline copy of the issuing CA and the original device bundles. The migration gives the router signing authority. Only proceed if you trust its administrators and firmware. A router compromise can enable new credentials to be issued.
* The migration imports the existing CA signing key. It checks the key pair, imports public client certificates into the inventory, and leaves existing client and server certificates untouched. No client private key is needed.
* The original host and phone certificate pins are replaced by CA trust. Any currently valid leaf signed directly by this CA with only clientAuth may take either role. Use a dedicated CA. Hosts must still prove ownership of their OpenChamber identity. Each server ID has an independent group of sessions.
* The installer reloads rpcd and restarts the running relay. Expect a brief interruption. It verifies the installed certificates and the firewall and uHTTPd configuration against their original checksums. Keep SSH access available while upgrading.

## Build and install

Download `oc-relay-luci-arm64.tar.gz` and `SHA256SUMS` from the [same release](https://github.com/googjie/openchamber-relay/releases/latest). Verify the checksum on a trusted Linux computer. To build from source instead, run `sh scripts/luci.sh` at the repository root and use the archive in `dist/`.

Substitute the LAN SSH host, verify its host key, and set the local path to your existing EC issuer key. The script reads that key over SSH standard input. The public bundle contains no secrets.

```sh
grep '  oc-relay-luci-arm64.tar.gz$' SHA256SUMS | sha256sum -c - || exit 1
ROUTER=root@router.lan
CA_KEY=/path/to/offline/ca.key
stage=$(ssh "$ROUTER" 'umask 077; mktemp -d /tmp/oc-luci.XXXXXX') || exit 1
test -n "$stage" || exit 1
ssh "$ROUTER" "cd '$stage' && tar xzf -" < oc-relay-luci-arm64.tar.gz || exit 1
ssh "$ROUTER" "cd '$stage/oc-relay-luci' && sh install.sh" < "$CA_KEY"
```

The installer prints a private rollback directory in /root. For an immediate rollback before issuing or revoking certificates, run `sh /root/oc-relay-before-luci.XXXXXX/rollback.sh` with the printed directory. This restores the old binary, init script and authentication policy. A rollback after revoking a device could re-enable that device.

## Operations

* **Overview** shows active sockets, roles, partial server IDs, allocated Go heap, and payload counters. Restarting resets statistics and the last 80 log entries. The connection limit includes sockets still negotiating TLS.
* **Settings** manages the endpoint, listener, boot state and renewal. Only the named IPv4 redirects in the wan and lan zones are managed. Set a specific public destination for LAN. Update it manually when the address changes. A domain change replaces the server certificate. Update the client URL and Android profile when the endpoint changes.
* **Certificates** issues Android 11 PKCS#12 archives and Node.js PEM archives. Save the archive immediately and transport it securely. PEM archives contain the unencrypted key. Keep the Android password separate. The relay does not retain client private keys. Reissue first, verify the new identity, then explicitly revoke the old identity. Revocation blocks new handshakes and terminates active connections on the next two-second check. Missing or invalid registry data fails closed in managed mode.
* **Backup** encrypts settings and the public device registry with a password. Store the original CA and all private keys separately. Restore requires the same CA, merges existing devices and retains all revocations. The app backup is not a complete router backup. Protect system backups that include the signing key.
* **Log** shows recent connection events in UTC. Filter by level and text, pause refresh, or download the visible entries.

The root-only issuer key lives in `/etc/oc-relay/issuer/ca.key` (0600 under 0700). The network listener runs as `ocrelay`. It serves read-only runtime information on a local Unix socket. Only the LuCI rpcd backend and daily root cron job need signing access. Keep administration restricted to trusted networks. Automatic renewal checks at 04:17 router time and replaces only the server leaf within the configured window (30 days by default). Client and CA expiration require manual action.

To diagnose the installation, run `ubus call oc-relay status`, `/etc/init.d/oc-relay status` and `logread -e oc-relay`. Avoid posting device metadata publicly. This installer is not an apk package. Plan a separate backup and reinstall before a firmware upgrade.
