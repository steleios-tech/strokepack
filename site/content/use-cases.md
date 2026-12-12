# Use cases

strokepack secures the package: who made it, that nobody changed it, that it is not an old release replayed, and that only the intended device can read it. Below is where that fits today, and for each case, what you would still need. We mark the gaps openly so you can plan around them.

> **How to read this page.** _Fits now_ lists what strokepack already gives you. _You still need_ lists what it does not do. Regulations are cited from the issuing bodies; strokepack does not make a product compliant on its own. Compliance is the manufacturer's process, and strokepack can be one part of it.

## Devices in the field

### Firmware and embedded OTA

Most update systems sign a file. strokepack also encrypts it, numbers it and lets a device refuse anything older than what it runs.

- **Fits now:** hybrid signatures, authenticated encryption, release counters and minimum release, delta packs, run-from-memory, fixed exit codes a device can report.
- **You still need:** an A/B partition scheme or bootloader fallback (for example RAUC, SWUpdate or Mender on the device), and a way to deliver packs.

### Automotive ECUs

UN Regulation No. 156 requires a software update management system and records of the software on each vehicle; UN Regulation No. 155 requires a cyber security management system that continues after registration ([R156](https://unece.org/sites/default/files/2024-03/R156e%20%282%29.pdf), [R155](https://unece.org/sites/default/files/2023-02/R155e%20%282%29.pdf)).

- **Fits now:** signed manifests with versions, release counters, delegated roles so a supplier signs only its own name prefix, and threshold key rotation.
- **You still need:** per-vehicle targeting (Uptane's Director role), A/B install, and an independent audit. Uptane is the established framework here; strokepack fits as a package format underneath an Uptane-style flow, not as a replacement.

### Medical devices

FDA guidance names authenticity, integrity and "secure and timely updatability and patchability" as security objectives, and section 524B of the FD&C Act requires makers of cyber devices to provide updates and an SBOM ([FDA guidance](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-management-system-considerations-and-content-premarket-submissions)).

- **Fits now:** signed, rollback-protected updates, and machine-checked proofs of the core rules, which are useful evidence in a submission.
- **You still need:** an independent security audit, SBOM generation, and your own documented threat model.

### Products sold in the EU

The Cyber Resilience Act's main obligations apply from 11 December 2027, and its Annex I asks for mechanisms to distribute security updates securely ([European Commission](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act), [Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)).

- **Fits now:** secure distribution of the update package: signing, encryption, integrity and rollback protection.
- **You still need:** the device's update client and user experience (automatic updates, opt-out), vulnerability handling, and reporting. strokepack covers the package, not the whole obligation.

### Long-lived devices that must survive quantum computers

Infrastructure, utility and defence-adjacent devices often stay in service for 10 to 20 years. ML-DSA is standardised in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), and NSA's CNSA 2.0 calls for an early move to post-quantum signatures for software and firmware.

- **Fits now:** every signature can be hybrid Ed25519 + ML-DSA-65, or Ed25519 + ML-DSA-87 (NIST category 5) for the highest assurance. Both must verify, so a break in either algorithm alone does not forge an update.
- **Also fits:** strokepack implements the CNSA 2.0 algorithms it uses: ML-DSA-87, SHA-384 or SHA-512 (`pack --hash`) and AES-256. A trust root can require SHA-384 or SHA-512 for every update it covers.
- **You still need:** FIPS 140-3 validated modules. strokepack is CNSA 2.0 ready, not certified: to meet CNSA 2.0 requirements, run these algorithms in validated modules. CNSA 2.0 also lists LMS and XMSS for firmware signing, which strokepack does not offer.

### Satellites, remote sensors and low-bandwidth links

- **Fits now:** with a Merkle manifest, each device downloads one signed root and a short proof instead of the whole list (6.0 KiB instead of 11.7 KiB per device at a batch of 100, [measured](../../docs/stroke-modes.md)). Delta packs shrink the payload.
- **You still need:** resumable, chunked transfer and testing on your link and hardware. Treat this as a promising fit to validate, not a proven one.

## Offline and high-assurance

### Air-gapped plants, ships, labs and field sites

A pack carries its own signature and release number, so it can travel by USB stick, courier or one-way link and still be checked on arrival. NIST SP 800-193 asks for authenticated updates anchored in a root of trust and for protection against rollback to older authentic versions ([NIST SP 800-193](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-193.pdf)).

- **Fits now:** offline verification against a pinned trust root, release counters against replayed media, encryption of media in transit, root rotation carried with the update.
- **You still need:** a trusted clock if you rely on manifest expiry. strokepack has no separate timestamp role like TUF's, so freshness without a clock is limited to release counters.

### Election and civic kiosks

The EAC's Voluntary Voting System Guidelines 2.0 call for authenticated software updates and for verification of installed software that does not depend on the vendor's own software ([VVSG 2.0](https://www.eac.gov/sites/default/files/TestingCertification/Voluntary_Voting_System_Guidelines_Version_2_0.pdf)).

- **Fits now:** the pack format is documented byte by byte and the verifier is open source, so an independent party can audit it or write its own; the Lean proofs support high-assurance arguments.
- **You still need:** certification testing by an accredited lab and a documented multi-party key ceremony. strokepack is not certified.

### Regulated software records

Pharmaceutical (GxP), financial and laboratory systems must show which version was installed and when.

- **Fits now:** signed manifests and release counters give a verifiable record per device.
- **You still need:** an append-only public record. strokepack has no transparency log; pair it with one such as Sigstore Rekor.

## Software, models and content

### ML models and datasets

OpenSSF's [Model Signing](https://openssf.org/projects/model-signing/) project shows the need to sign a set of related files (weights, configuration, tokenizer) as one unit.

- **Fits now:** one pack bundles the files, signs them and encrypts proprietary weights at rest; delta packs carry fine-tune updates; counters stop a model being rolled back.
- **You still need:** streaming for very large files, and interoperability with OpenSSF Model Signing or Sigstore if your consumers expect it.

### Plugin and extension ecosystems

- **Fits now:** delegated roles scoped by name prefix let each author sign only under their own prefix, the delegation model TUF made common ([TUF adoptions](https://theupdateframework.io/community/adoptions/)). A Merkle manifest signs many packs under one root.
- **You still need:** a repository and index service, and a timestamp role for freshness across many packages.

### Game content, DLC and mods

- **Fits now:** delta packs for patches, encryption for unreleased content, delegated roles for approved mod authors, and a TypeScript wrapper around the Rust CLI for launchers.
- **You still need:** CDN integration and tuning for very large assets.

### Industrial configuration bundles

Recipes, configurations and calibration tables for PLCs, robots and gateways need the same integrity and rollback protection as code.

- **Fits now:** signed and counted packs; a site integrator can be delegated a prefix such as `site-a/`.
- **You still need:** device-side agents for your specific controller runtimes.

### Multilingual offline content

Schools, libraries and field teams often receive content on physical media.

- **Fits now:** text in 46 language planes round-trips exactly; packs verify offline, so content cannot be swapped in transit.
- **You still need:** a reader or viewer application for the content itself.

### Research data archives

- **Fits now:** signed packs and Merkle proofs let a reader check one entry without fetching the rest; sealed word indexes can be read from Python, Go, Rust, PHP, Java and TypeScript.
- **You still need:** a versioned format specification with a deprecation policy, and DOI or metadata integration.

### Release artifacts for tools and internal apps

- **Fits now:** one signed, encrypted bundle with a post-quantum signature, verifiable offline with the open-source CLI.
- **You still need:** a CI recipe. If you need keyless signing and a public log rather than encryption and offline checks, Sigstore is the better fit.

---

Something missing? See [what each tool does best](compare.md) or the [security model](../../docs/security.md) for the exact guarantees.
