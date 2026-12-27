Self-hosted OpenChamber Private Relay v1 with mandatory TLS 1.3 client authentication.

* **Flint 2** uses `oc-relay-linux-arm64.tar.gz`. Other targets include AMD64, ARMv7 and RISC-V 64.
* Each bundle includes a static Linux binary, the OpenWrt procd service and installer, an optional WAN redirect example and an offline provisioning script.
* Verify your archive against `SHA256SUMS`. Generate device credentials on a trusted computer. No private keys are bundled.
* [Setup guide](https://github.com/googjie/openchamber-relay#installation) · [Compatible Node.js and Android builds](https://github.com/googjie/openchamber/releases/tag/2.10.2-mtls.1)
