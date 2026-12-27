## LuCI management and multiple OpenChamber servers

* **Existing standalone relay on Flint 2** — use [the ARM64 LuCI migration guide](https://github.com/googjie/openchamber-relay/blob/v0.2.0/luci/README.md) with `oc-relay-luci-arm64.tar.gz`. It preserves the existing certificates and adds a device inventory, revocation, server certificate renewal, statistics and logs.
* **New installation** — start with the [standalone setup](https://github.com/googjie/openchamber-relay/blob/v0.2.0/README.md#installation). Select `oc-relay-linux-arm64.tar.gz` for Flint 2. AMD64, ARMv7 and RISC-V 64 are also available. Run the LuCI migration only once on ARM64.
* **Already using the LuCI build** — skip both installers. This release packages the initial LuCI implementation.
* Verify downloads against `SHA256SUMS`. No device keys or certificates are included.

### Changes to certificate trust

Use a dedicated CA. Both standalone and managed modes now accept valid clientAuth identities signed directly by that CA in either role. Host signatures are still required. Only managed mode enforces the device revocation list. LuCI issuance and automatic renewal require storing the signing key on the router. Protect router access and keep an offline backup.

[Compatible Node.js and Android builds](https://github.com/googjie/openchamber/releases/tag/2.10.2-mtls.1)
