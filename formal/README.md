# formal

Machine-checked proofs (Lean 4 + Mathlib) for the language sphere. No `sorry`;
only Lean's standard axioms (`propext`, `Classical.choice`, `Quot.sound`).

| File                   | What it proves                                                                                   |
| ---------------------- | ------------------------------------------------------------------------------------------------ |
| `Formal/Core.lean`     | The 13-stroke base-3 code: exact, reversible, one code per Unicode code point.                    |
| `Formal/Lattice.lean`  | Every code point has its own cell in the 243 × 81 × 81 lattice.                                   |
| `Formal/Proofs.lean`   | Stroke geometry, unit word vectors, and the integer ranking that matches pgvector's cosine order. |
| `Formal/Pack.lean`     | Strokepack's text form (6 strokes/byte) and packed form (5 strokes/byte) are lossless and canonical; `convert` keeps the bytes; pack → unpack returns the data, given round-tripping compression and sealing. |
| `Formal/Planes.lean`   | The 49 language planes: distinct angles, one plane per script (Aramaic's two scripts share one), the resolver never picks an unrelated language, Persian/Ukrainian fallbacks keep old behaviour, placement is strictly increasing and pole-free. `tests/LanguagePlanes.test.ts` keeps its lists in sync with the code. |
| `Formal/Manifest.lean` | Update manifests: u64 and entry encodings round-trip and are canonical; an accepted pack is the listed one (given a collision-resistant hash); accepted manifest versions never go down; a start time or time floor never revives an expired manifest; the device state file is canonical. |
| `Formal/Merkle.lean`   | Merkle manifests, mirroring `merkle.rs`: every honest proof verifies; with collision-free hashing a proof that rebuilds the signed root has the publisher's entry, index and path (no other proof works). |
| `Formal/Trust.lean`    | Trust roots, mirroring `trust.rs`: a thief with fewer than the threshold of root keys can't move a device through any chain; versions never go down; repeats can't inflate a threshold; manifests are accepted only from a role covering the name; root and revoked keys never sign. |
| `Formal/Schemes.lean`  | Signature schemes, mirroring `signing.rs`, `pack.rs` and `manifest.rs`: pack and manifest flags are canonical, one scheme each (Ed25519, hybrid ML-DSA-65, hybrid ML-DSA-87); every scheme has its own signature length; a hybrid key accepts only its own ML-DSA level with both halves valid (no downgrade); roots with any ML-DSA-87 key use format 2. |
| `Formal/Hashes.lean`   | Hash suites, mirroring `hash.rs` and `trust.rs`: version bytes and root formats name exactly one suite each; a raised minimum never accepts more; a manifest's packs share its suite; root rotations never lower the suite; everything accepted under a root meets its suite. |
| `Formal/Blocks.lean`   | Hilbert-ordered block skipping is exact: the block bound is sound, a skipped block's words would all be rejected by the linear scan, and removing them leaves the same k best. |

Statements and assumptions are listed in `docs/thesis.md`, Chapter 5.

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
