# formal

Machine-checked proofs (Lean 4 + Mathlib) for the stroke code, the language sphere and strokepack's update rules. No `sorry`;
only Lean's standard axioms (`propext`, `Classical.choice`, `Quot.sound`).

| File                   | What it proves                                                                                   |
| ---------------------- | ------------------------------------------------------------------------------------------------ |
| `Formal/Core.lean`     | No theorems: the executable model (strokes, `encode`, `decode`, words, the stroke kernel, `Score.atLeast`). |
| `Formal/Lattice.lean`  | Every code point has its own cell in the 243 × 81 × 81 lattice.                                   |
| `Formal/Proofs.lean`   | The 13-stroke base-3 code is exact and one-to-one over every Unicode code point; stroke geometry, unit word vectors, and the integer ranking that matches the exact cosine order. |
| `Formal/Pack.lean`     | Strokepack's text form (6 strokes/byte) and packed form (5 strokes/byte) are lossless and canonical; `convert` keeps the bytes; pack → unpack returns the data, given round-tripping compression and sealing. |
| `Formal/Planes.lean`   | The 49 language planes: distinct angles, one plane per script (Aramaic's two scripts share one), the resolver never picks an unrelated language, Persian/Ukrainian fallbacks keep old behaviour, placement is strictly increasing and pole-free. `tests/LanguagePlanes.test.ts` keeps its lists in sync with the code. |
| `Formal/Manifest.lean` | Update manifests: u64 and entry encodings round-trip and are canonical; an accepted pack is the listed one (given a collision-resistant hash); accepted manifest versions never go down; a start time or time floor never revives an expired manifest; the device state file is canonical. |
| `Formal/Merkle.lean`   | Merkle manifests, mirroring `merkle.rs`: every honest proof verifies; with collision-free hashing a proof that rebuilds the signed root has the publisher's entry, index and path (no other proof works). |
| `Formal/Trust.lean`    | Trust roots, mirroring `trust.rs`: a thief with fewer than the threshold of root keys can't move a device through any chain; versions never go down; repeats can't inflate a threshold; manifests are accepted only from a role covering the name; root and revoked keys never sign. |
| `Formal/Schemes.lean`  | Signature schemes, mirroring `signing.rs`, `pack.rs` and `manifest.rs`: pack and manifest flags are canonical, one scheme each (Ed25519, hybrid ML-DSA-65, hybrid ML-DSA-87, pure ML-DSA-87); every scheme has its own signature length; a post-quantum key accepts only its own scheme with every part valid (no downgrade); nothing is accepted without Ed25519 except pure ML-DSA-87 by a pure key; roots with any ML-DSA-87 key use format 2. |
| `Formal/Hashes.lean`   | Hash suites, mirroring `hash.rs` and `trust.rs`: version bytes and root formats name exactly one suite each; a raised minimum never accepts more; a manifest's packs share its suite; root rotations never lower the suite; everything accepted under a root meets its suite. |
| `Formal/Delta.lean`    | Delta updates, mirroring `delta.rs`: the delta made from a base and a target rebuilds the target, for every choice of copied runs; the operation encoding is canonical; whatever `apply` accepts has the recorded hashes and declared length, at most the cap, built only from runs inside the base and non-empty inserts; a delta of another suite is refused; with collision-resistant hashing a delta applies to one base only and yields its target or nothing, whatever its body. |
| `Formal/Device.lean`   | Offline catch-up, joining `Trust.lean` and `Manifest.lean` into one device over any sequence of `trust` and `unpack --manifest --trust` events: a refused event changes nothing; an expired root stops every update while `trust` ignores expiry, so a device catches up through roots that expired meanwhile; a chain with a gap, a thief with fewer than the threshold and a dropped role key are refused; root version, manifest version and time floor never go down, and installed versions never go down across rotations; after catching up, every older or meanwhile-expired manifest is refused. The scenario of `offline_catch_up.rs` is run through the model. |
| `Formal/FleetScenario.lean` | A mixed fleet at different stages, joining `Schemes.lean`, `Hashes.lean`, `Manifest.lean` and `Trust.lean`: a release offered in every scheme serves every device; a post-quantum device takes only packs of its own scheme; a device's minimum hash suite is respected; a device no variant covers takes nothing; a replayed manifest is refused. The scenario of `fleet_stages.rs` is run through the model. |
| `Formal/Slots.lean`    | A/B install and device binding, mirroring `slots.rs` and `binding.rs`: the floor never goes down and every change raises the generation; nothing below the floor is installed and an install never touches the committed slot; only a started trial is committed and a trial gets at most the starts it was given; only an installed slot at or above the floor runs; the record's rules hold after every command. With a monotonic counter: it never goes down and equals the record's generation after every command, so a copy of any earlier record is refused through any later commands, a deleted record is refused, and power loss between the file write and the counter raise leaves a working device. With a device key, a record made by another device is refused (MAC taken as unforgeable). Core Lean only (no Mathlib). |
| `Formal/Blocks.lean`   | Hilbert-ordered block skipping is exact: the block bound is sound, a skipped block's words would all be rejected by the linear scan, and removing them leaves the same k best. |
| `Formal/Bundle.lean` | The 21-bit and radix-243 packing of the v0.3.0 research bundle, and the limits of its bytecode check. |
| `Formal/Donut.lean` | Sphere, donut and flat angles: what each keeps and loses. |
| `Formal/Atlas.lean` | The equal-area atlas: strip and polar disks, and the donut between them. |
| `Formal/LeastCurved.lean` | Which donut to unroll, and cutting the sphere into bars. |
| `Formal/PointMatch.lean` | One-to-one, area-keeping matching between sphere, donut and flat strip. |
| `Formal/Limits.lean` | Limits of the packing, the 2D trace and 16.16 numbers, and the integer donut addresses. |
| `Formal/DonutSearch.lean` | How stroke pairs score on any two planes, and the integer tests used for ranking. |
| `Formal/Alignment.lean` | Why the word index lines the planes up: the same letters score 1 in every language, and only the same letters do; the integer ranking is exact. |
| `Formal/SealedIndex.lean` | The stroke arithmetic of the encrypted word index file. AES, HKDF and HMAC are assumed, not proved. |
| `Formal/DonutBlocks.lean` | Skipping a block of the word index never changes the results. |
| `Formal/Mistakes.lean` | The search for mistyped words: the fast mistake counter gives the textbook count, and skipping words that start with too many mistakes never loses a result. |
| `Formal/Audit.lean` | No theorems: the build fails if a listed word index theorem rests on more than Lean's standard axioms. |

Statements and assumptions are listed in `docs/proofs.md`.

## Build

```sh
export PATH="$HOME/.elan/bin:$PATH"   # elan from the official installer
lake build Formal
```

Check that nothing is assumed beyond the standard axioms, for example:

```lean
import Formal.Pack
#print axioms Formal.Pack.accepted_is_genuine
```
