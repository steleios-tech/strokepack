# How strokepack compares

strokepack is a package format and verifier: it makes one release signed, encrypted, numbered and checkable offline. Several tools below are something else: full device-management services, A/B installers on the device, or public logs. Many deployments would combine strokepack with one of them. This page shows what strokepack does best and how the tools line up, then credits what each of the others does best.

> Facts about other projects come from their official websites, read on 12 December 2026. "Not stated" means the official site did not say. It does not mean "no". Tell us if something has changed.

## What strokepack does best

- **Hybrid post-quantum signatures:** Ed25519 + ML-DSA-65, or ML-DSA-87, on packs, manifests and trust roots. Both must verify.
- **CNSA 2.0 algorithms:** ML-DSA-87, SHA-384 or SHA-512, and AES-256. With ML-DSA-87 and SHA-512, every security property rests on a NIST security level 5 primitive.
- **Encryption built in:** authenticated encryption of every pack, not an add-on.
- **One small proof per device:** RFC 6962 Merkle manifests, so each device fetches only its own path.
- **Rotation and delegation:** threshold-signed trust roots, roles limited to name prefixes, and root keys kept apart from signing keys.
- **Machine-checked core rules:** Lean 4 proofs that encoding and packing are exact, that Merkle proofs are sound and complete, and that rotation needs the threshold.
- **Fails closed:** strict canonical parsing and a fixed exit code for every refusal.

## Capabilities side by side

Read across a row. _n/a_ means the tool is a log, not an updater.

| Capability                   | strokepack             | TUF                   | Uptane             | SUIT            | Mender                | RAUC                     | SWUpdate               | AWS IoT      | Azure DU                  |
| ---------------------------- | ---------------------- | --------------------- | ------------------ | --------------- | --------------------- | ------------------------ | ---------------------- | ------------ | ------------------------- |
| Signed updates               | yes                    | yes                   | yes                | yes             | yes (verify opt-in)   | yes (X.509)              | yes                    | yes          | yes (JWS)                 |
| Payload encryption           | yes                    | not stated            | not stated         | yes (draft)     | not stated            | yes                      | yes (AES)              | not stated   | no (do it yourself)       |
| Post-quantum signatures      | yes (hybrid ML-DSA-65 or -87) | not stated            | not stated         | not stated      | no (RSA, ECDSA P-256) | not stated               | yes (hybrid)           | not stated   | not stated                |
| Rollback protection          | yes (release counters) | yes                   | yes                | not stated      | not stated            | not stated               | yes                    | not stated   | not stated                |
| Threshold root rotation      | yes                    | yes                   | yes                | not stated      | not stated            | not stated               | not stated             | not stated   | partial (vendor root key) |
| Delegated roles              | yes (name prefixes)    | yes                   | yes                | partial (draft) | not stated            | not stated               | not stated             | not stated   | no                        |
| Per-device Merkle proofs     | yes (RFC 6962)         | not stated            | not stated         | not stated      | not stated            | partial (dm-verity tree) | not stated             | not stated   | not stated                |
| Delta updates                | yes                    | not stated            | not stated         | not stated      | yes                   | partial (adaptive)       | yes                    | not stated   | yes (preview)             |
| Offline delivery             | yes                    | not stated            | yes                | not stated      | not stated            | not stated               | yes (USB)              | not stated   | partial (cache)           |
| Fleet server and dashboard   | **no**                 | no                    | partial (Director) | no              | yes                   | no                       | via hawkBit and others | yes          | yes                       |
| A/B install on the device    | **no**                 | no                    | not stated         | not stated      | yes                   | yes                      | yes                    | not stated   | yes                       |
| Formally verified core rules | yes (Lean 4)           | not stated            | not stated         | not stated      | not stated            | not stated               | not stated             | not stated   | not stated                |
| Independent security audit   | **no**                 | yes (5 published)     | not stated         | n/a             | not stated            | not stated               | not stated             | not stated   | not stated                |
| License                      | Apache-2.0             | open (site CC BY 4.0) | open standard      | IETF standard   | Apache-2.0, open core | LGPL-2.1                 | GPL-2.0                | paid service | paid service              |

The public logs fit beside any of these. **Certificate Transparency** and **Sigstore Rekor** offer a public append-only log with monitors. strokepack has no such log; if you need one, add Rekor.

## What each tool does best

### TUF (The Update Framework)

The reference design for secure software repositories, and a CNCF graduated project. It names the attacks an update system must resist (rollback, freeze, mix-and-match, key compromise and more). It has separate root, targets, snapshot and timestamp roles, and five independent security audits published on its site. Implementations exist in Python, Go, JavaScript and Rust. [theupdateframework.io](https://theupdateframework.io/)

### Uptane

TUF adapted to vehicles. Its Director repository targets updates to each vehicle and each ECU, with full or partial verification on primary and secondary ECUs. It is a versioned standard with deployment best practices, and it is the de facto choice for automotive OTA. [uptane.org](https://uptane.org/)

### IETF SUIT

An interoperable manifest format (CBOR and COSE) for firmware on very constrained devices, with roughly 10 KiB of RAM. It is being standardised in the IETF, and the architecture and information model are published as RFC 9019 and RFC 9124. Choose it when you need a standard many vendors' bootloaders can read. [datatracker.ietf.org/wg/suit](https://datatracker.ietf.org/wg/suit/about/)

### Certificate Transparency

Public, append-only Merkle-tree logs that anyone can monitor, so a misissued certificate cannot stay hidden. This is the origin of the RFC 6962 hashing strokepack uses. It is a **complement**, not a competitor. [certificate.transparency.dev](https://certificate.transparency.dev/)

### Sigstore Rekor

A public transparency log for signatures, with keyless signing through short-lived certificates. Clients exist in six languages, and the documentation (security model, threat model, stability policy) is excellent. Pair it with strokepack when you need a public, tamper-evident record of what you released. [docs.sigstore.dev](https://docs.sigstore.dev/logging/overview/)

### Mender

A complete OTA product: device client, server, dashboard, staged rollouts, delta updates, and support for embedded Linux and microcontrollers. It is open core (Apache 2.0), with hosted plans. Choose it when you want fleet management out of the box. [mender.io](https://mender.io/)

### RAUC

A robust A/B updater for embedded Linux. It uses X.509 signing, dm-verity bundles, optional per-recipient encryption and HTTP streaming, and it integrates with Yocto, Buildroot and PTXdist. It also publishes a design checklist for integrators. [rauc.io](https://rauc.io/)

### SWUpdate

A flexible update agent for embedded Linux and IoT. It is atomic and fail-safe, has delta updates over HTTP ranges and anti-downgrade checks, and is scriptable in Lua. It works with hawkBit and other servers, and it can require a hybrid classic and post-quantum signature. GPL-2.0, with "no enterprise edition". [swupdate.org](https://swupdate.org/)

### AWS IoT device updates

Managed fleet operations at cloud scale: device registry, jobs, OTA over MQTT or HTTP through FreeRTOS, and code signing with AWS Signer. Pricing is pay per action. [aws.amazon.com/iot-device-management](https://aws.amazon.com/iot-device-management/)

### Azure Device Update for IoT Hub

Managed updates for IoT Hub devices. It handles package and image updates, groups, staged rollout, A/B with automatic rollback, delta updates (in preview) and an on-premises cache for disconnected sites. [learn.microsoft.com](https://learn.microsoft.com/en-us/azure/iot-hub-device-update/understand-device-update)

## Where strokepack is not the right choice

- **You want a dashboard and staged rollouts today.** Use Mender, AWS IoT or Azure Device Update, and consider strokepack for the package itself.
- **You need A/B partitions and bootloader fallback.** strokepack does not install to partitions. Use RAUC or SWUpdate on the device.
- **Your industry expects Uptane or SUIT.** Follow the standard; strokepack does not implement either format.
- **You need an independent audit now.** strokepack has not been audited. TUF has.
- **You need certified CNSA 2.0 today.** strokepack implements the CNSA 2.0 algorithms it uses (ML-DSA-87, SHA-384 or SHA-512, AES-256) and is CNSA 2.0 ready, but its modules are not FIPS 140-3 validated. To meet CNSA 2.0 requirements, run these algorithms in validated modules. It does not offer LMS or XMSS.
- **You want keyless signing and a public log.** Use Sigstore.

See the [use cases](use-cases.md) for where strokepack fits, and the [security model](../../docs/security.md) for its exact guarantees and limits.
