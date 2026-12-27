# OpenChamber Relay

[![Build and test](https://github.com/googjie/openchamber-relay/actions/workflows/build.yml/badge.svg)](https://github.com/googjie/openchamber-relay/actions/workflows/build.yml)
[Download a Linux bundle](https://github.com/googjie/openchamber-relay/releases/latest)

An independent Go implementation of the [OpenChamber Private Relay v1 transport](https://github.com/openchamber/openchamber/blob/e4c510179ea7ce3d8fbd5a99035f310f9fde4e92/packages/web/server/lib/relay/DOCUMENTATION.md) for one host and one phone. Both endpoints connect outbound. The relay requires mutual TLS and forwards OpenChamber's end-to-end encrypted messages.

```text
Android 11  ── WSS + mTLS ──▶  OpenWrt  ◀── WSS + mTLS ──  Node.js in WSL
                             443 → 9443
                         wss://relay.example.org/ws
```

The reference platform is a GL.iNet Flint 2 (ARM64). The relay also runs as a standalone Linux binary. The OpenWrt installer uses procd. You need **mTLS-capable clients** on both ends. See the [companion builds](https://github.com/googjie/openchamber/releases/tag/2.10.2-mtls.1) and [source branch](https://github.com/googjie/openchamber/tree/feature/relay-mtls).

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

**The installer leaves firewall and LuCI settings unchanged.** The service listens on IPv4 port 9443. Review `router/wan.uci` as an optional example for redirecting WAN TCP 443 to the local relay on 9443. Check zone names, existing redirects, IPv6 and remote administration on your firmware before applying any rules. Keep management access restricted to LAN. Test externally and ensure the WAN endpoint requires a client certificate. LAN clients using the same public hostname may need a separate destination-specific redirect. Preserve access to the router's LAN management address.

For plain Linux, run the binary as a dedicated user with read access to the router credentials.

```sh
./router/oc-relay.bin -listen 0.0.0.0:9443 -dir /etc/oc-relay
```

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

* TLS 1.3 verifies the client chain against the configured CA and checks the exact leaf certificate. The phone may use only `client`. The host may use `host-control` and `host-data` and must sign the request. The timestamp tolerance is 90 seconds.
* The host keeps a control socket open. Each client gets a separate host data socket. The relay allows eight concurrent client sessions and waits up to 20 seconds for a data socket.
* The relay sees addresses, server identifiers, timing and sizes. OpenChamber endpoints handle pairing and payload encryption. Public sharing, webhook storage and cloud push are outside this relay's scope.
* Leaf certificates last 365 days. Plan replacement before expiry. To rotate all credentials, provision a new directory and update all three devices together. If a device is lost, stop the service until its certificate has been replaced. Restart the relay after changing any pins.
* For diagnostics, run `logread -e oc-relay` and `/etc/init.d/oc-relay status`. Check the endpoint name, clock, certificate pins and network path before troubleshooting pairing.

## Development

Go 1.25 or newer, Make and OpenSSL are required. Run `make test` for certificate, role, forwarding and provisioning tests. Run `make build` for a local executable or `make release` for the four Linux archives in `dist/`. Push a version tag such as `v0.1.0` to run the GitHub Actions release job. Only explicitly selected files are packaged.
