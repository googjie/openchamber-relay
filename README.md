# OpenChamber Relay

[![Build and test](https://github.com/googjie/openchamber-relay/actions/workflows/build.yml/badge.svg)](https://github.com/googjie/openchamber-relay/actions/workflows/build.yml)
[Download a Linux bundle](https://github.com/googjie/openchamber-relay/releases/latest)

An independent Go implementation of the [OpenChamber Private Relay v1 transport](https://github.com/openchamber/openchamber/blob/e4c510179ea7ce3d8fbd5a99035f310f9fde4e92/packages/web/server/lib/relay/DOCUMENTATION.md) for multiple hosts and clients. Both endpoints connect outbound. The relay requires mutual TLS and forwards OpenChamber's end-to-end encrypted messages.

```text
Android 11  ── WSS + mTLS ──▶  OpenWrt  ◀── WSS + mTLS ──  Node.js in WSL
                         wss://relay.example.org/ws
                         TCP 443 → local TCP 9443
```

The reference platform is a GL.iNet Flint 2 (ARM64). The relay also runs as a standalone Linux binary. The OpenWrt installer uses procd. You need **mTLS-capable clients** on both ends. See the [companion builds](https://github.com/googjie/openchamber/releases/tag/2.10.2-mtls.1) and [source branch](https://github.com/googjie/openchamber/tree/feature/relay-mtls).

## LuCI management on OpenWrt

For the ARM64 migration bundle and installation over an existing relay, see [LuCI setup](https://github.com/googjie/openchamber-relay/tree/main/luci). From v0.2.0, admission uses CA-issued client identities. The managed listener also enforces the local revocation list.

## Installation

### 1. Select a bundle

Use a trusted computer with a POSIX shell and OpenSSL. Download the matching archive and `SHA256SUMS` from the same release. Use `uname -m` on the target to identify it.

| Machine | File |
| --- | --- |
| aarch64, arm64 (Flint 2) | `oc-relay-linux-arm64.tar.gz` |
| x86_64 | `oc-relay-linux-amd64.tar.gz` |
| armv7l | `oc-relay-linux-armv7.tar.gz` |
| riscv64 | `oc-relay-linux-riscv64.tar.gz` |

Example for Flint 2 on a Linux workstation (use `shasum -a 256 -c` on macOS).

```sh
grep '  oc-relay-linux-arm64.tar.gz$' SHA256SUMS | sha256sum -c -
tar xzf oc-relay-linux-arm64.tar.gz
cd oc-relay-linux-arm64
```

### 2. Generate device credentials

Choose a DNS name that resolves to your public IPv4 address. Replace the example name below. The server certificate must match the name in the endpoint URL. Use a direct connection or TCP forwarding that preserves TLS. Keep clocks synchronized.

```sh
sh provision.sh relay.example.org private 443
```

The output directory must be new. The script generates a private CA, separate server and client keys, and a password-protected Android identity. Transfer only the files for each destination over a trusted channel.

| Directory | Destination |
| --- | --- |
| `private/router/` | Router only. Contains the server key, server certificate, CA certificate and both public client certificates. |
| `private/wsl/` | Node.js host only. Contains the host key, host certificate, CA certificate and relay URL. |
| `private/android/` | Phone only. Contains `phone.p12` and `relay.json`. |
| `private/offline/` | Keep encrypted and offline. Contains the CA key, phone key and `import-password.txt`. |

Keep the parent directory private. Never upload it to a repository, issue or release. Deliver the import password separately. The PKCS#12 export uses legacy compatibility settings for Android 11.

### 3. Install on OpenWrt

From the unpacked bundle on your trusted computer, set `ROUTER` to your router's LAN SSH destination. Verify its SSH host key before transferring sensitive files.

```sh
ROUTER=root@router.lan
stage=$(ssh "$ROUTER" 'umask 077; mktemp -d /tmp/oc-relay.XXXXXX') || exit 1
test -n "$stage" || exit 1
COPYFILE_DISABLE=1 tar -cf - -C "$PWD/router" arch oc-relay.bin oc-relay install.sh wan.uci \
  -C "$PWD/private/router" ca.crt server.crt server.key host.crt phone.crt |
  ssh "$ROUTER" "cd '$stage' && tar xf - && sh install.sh"
echo "Temporary router directory: $stage"
ssh "$ROUTER" 'logread -e oc-relay'
```

The installer checks the architecture, creates an unprivileged `ocrelay` service account if supported, installs the five credential files under `/etc/oc-relay`, enables the service and restarts it. If your firmware lacks the user helpers, create a dedicated non-root user and group named `ocrelay` first. After checking the service, remove the printed temporary staging directory on the router. It contains a copy of the server key.

**The installer leaves firewall and LuCI settings unchanged.** On OpenWrt, configure [port 443 sharing](#sharing-port-443-with-luci) separately.

For plain Linux, run the binary as a dedicated user with read access to the router credentials.

```sh
./router/oc-relay.bin -listen 0.0.0.0:9443 -dir /etc/oc-relay
```

#### Sharing port 443 with LuCI

Keep LuCI on HTTPS port 443 and the relay on local port 9443. Both OpenChamber clients use `wss://relay.example.org/ws` on the default port 443, including when the phone switches to home Wi-Fi. OpenWrt redirects selected connections **before TLS starts**. The firewall matches the incoming zone and destination address. The relay then handles TLS and checks the client certificate.

| Connection | Destination | Expected result |
| --- | --- | --- |
| Internet → router | Public IPv4, TCP 443 | WAN redirect → relay on 9443 |
| Home Wi-Fi → router | Same public IPv4, TCP 443 | LAN redirect → relay on 9443 |
| Home Wi-Fi → router | Router's LAN address, TCP 443 | LuCI over HTTPS |
| Home Wi-Fi → router | Router's LAN address, TCP 80 | Existing HTTP behavior, such as redirecting to HTTPS |

**WAN.** Review `router/wan.uci` in the release bundle (source file `openwrt/wan.uci`). It redirects all IPv4 TCP 443 traffic arriving in the WAN zone to the local relay. Check for other services using that port first. Keep remote administration disabled and leave inbound WAN access to 9443 blocked. These rules cover IPv4 only. Check IPv6 management access separately before publishing an AAAA record.

**LAN.** If the phone resolves the relay name to the router's public IPv4 and reaches it through the LAN, add a separate redirect. The following example uses `/etc/config/firewall` syntax. Replace `203.0.113.10` with the router's public IPv4 and check the zone name.

```uci
config redirect 'oc_relay_lan'
        option name 'OpenChamber mTLS from LAN'
        option family 'ipv4'
        option src 'lan'
        option src_dip '203.0.113.10'
        option proto 'tcp'
        option src_dport '443'
        option dest_port '9443'
        option target 'DNAT'
        option reflection '0'
```

**Keep `src_dip` in the LAN rule.** It limits the redirect to the original destination IPv4. Omitting it can divert ordinary HTTPS traffic from LAN devices, including requests for LuCI. Update the rule if the public address changes. If local DNS returns the router's LAN address for the relay name, the phone will reach LuCI instead.

**Verify both paths.** Open LuCI over HTTPS at the router's LAN address. Connect the app over mobile data and then over home Wi-Fi. On the router, compare the matching rule counters before and after each new connection.

```sh
netstat -lntp | grep -E ':(80|443|9443) '
nft list ruleset | grep -F 'OpenChamber mTLS'
```

Expect `uhttpd` on 443 and `oc-relay` on 9443. The WAN counter should increase on mobile data and the LAN counter on home Wi-Fi. If a counter stays at zero, check DNS and the client's VPN route. From outside the LAN, a connection without a client certificate should fail during TLS. If you see LuCI, disable WAN management access and review the firewall rules.

### 4. Connect the host and phone

Copy the four WSL files into `~/.config/oc-relay` on the host's Linux filesystem. Use the [Node.js host build with mTLS support](https://github.com/googjie/openchamber/blob/feature/relay-mtls/packages/web/server/lib/relay/DOCUMENTATION.md#client-certificates-on-the-nodejs-server). In the environment that starts OpenChamber, set the following values.

```sh
export OPENCHAMBER_RELAY_MTLS_DIR="$HOME/.config/oc-relay"
chmod 700 "$OPENCHAMBER_RELAY_MTLS_DIR"
chmod 600 "$OPENCHAMBER_RELAY_MTLS_DIR/host.key"
export OPENCHAMBER_RELAY_URL="$(cat "$OPENCHAMBER_RELAY_MTLS_DIR/relay.url")"
```

Restart OpenChamber with its existing UI password and launch options. Enable the private relay in Anywhere. Verify the host reaches `connected`. An idle host can show zero clients.

On Android 11, import `phone.p12` as a VPN and apps certificate using the password from `offline/import-password.txt`. Launch [OpenChamber mTLS](https://github.com/googjie/openchamber/blob/feature/relay-mtls/packages/mobile/README.md#android-private-relay-build), open `relay.json` and select the installed identity. Generate a fresh Anywhere QR code on the host and scan it in the app. Remove the imported PKCS#12 file from shared storage after setup.

## Operation and limits

* TLS 1.3 requires a valid non-CA certificate directly signed by the configured CA with the single `clientAuth` EKU. Any admitted identity can use `client`, `host-control` or `host-data`. Both host roles must sign the request. The timestamp tolerance is 90 seconds.
* The host keeps a control socket open. Each client gets a separate host data socket. Each server ID allows eight concurrent client sessions and waits up to 20 seconds for a data socket.
* The relay sees addresses, server identifiers, timing and sizes. OpenChamber endpoints handle pairing and payload encryption. Public sharing, webhook storage and cloud push are outside this relay's scope.
* Initial leaf certificates last 365 days. In managed mode, revoke a lost device in LuCI. Standalone mode has no registry or automatic renewal. To remove trust in a compromised credential in standalone mode, stop the service and rotate the CA and identities.
* For diagnostics, run `logread -e oc-relay` and `/etc/init.d/oc-relay status`. Check the endpoint name, clock, certificate pins and network path before troubleshooting pairing.

## Development

Go 1.26 or newer, Make and OpenSSL are required. Run `make test` for certificate, role, forwarding and provisioning tests. Run `make build` for a local executable or `make release` for the four Linux archives and the ARM64 LuCI migration bundle in `dist/`. Push a version tag such as `v0.1.0` to run the GitHub Actions release job. Only explicitly selected files are packaged.
