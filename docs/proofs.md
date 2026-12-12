# Proofs

The core claims of the project are machine-checked in Lean 4 with Mathlib. The proofs live in `formal/`. They show that the stroke encoding is exact, that the lattice and plane placement are one-to-one, that strokepack's stroke forms are lossless and canonical, and that the manifest, Merkle and trust-root rules do what they promise. There is no `sorry`, and only Lean's standard axioms are used. This page lists what each file proves, how to build it, and where the proofs stop.

## What is proved

The library is `Formal`, built from eleven files in `formal/Formal/`. `formal/Formal.lean` imports them all.

| File | What it proves |
| --- | --- |
| `Core.lean` | No theorems. It defines the executable model: strokes, `encode`, `decode`, words, the stroke kernel and the integer score comparison `Score.atLeast`. |
| `Proofs.lean` | The 13-stroke code is exact and one-to-one. Stroke geometry, unit word vectors, and the integer ranking that matches cosine order. |
| `Lattice.lean` | Every code point has its own cell in the 243 × 81 × 81 lattice. |
| `Pack.lean` | Strokepack's text form (6 strokes per byte) and packed form (5 strokes per byte) are lossless and canonical. `convert` keeps the bytes. Pack then unpack returns the data, given round-tripping compression and sealing. |
| `Planes.lean` | The 49 planes have distinct angles. Each script has one plane (Aramaic's two scripts share one). The resolver never picks an unrelated language. The Persian and Ukrainian fallbacks keep the old behaviour. Placement is strictly increasing and never uses the poles. |
| `Manifest.lean` | Update manifests and the device state file: encodings round-trip and are canonical; an accepted pack is the listed one (given a collision-resistant hash); accepted versions never go down; a start time or time floor never revives an expired manifest. |
| `Merkle.lean` | Merkle manifests, mirroring `merkle.rs`: every honest proof verifies, and with collision-free hashing a proof that rebuilds the signed root has the publisher's entry, index and path. |
| `Schemes.lean` | Signature schemes, mirroring `signing.rs`, `pack.rs` and `manifest.rs`: pack and manifest flags are canonical (each accepted setting names exactly one scheme: Ed25519, hybrid ML-DSA-65 or hybrid ML-DSA-87); every scheme has its own signature length; a hybrid key accepts only its own ML-DSA level with both halves valid (no downgrade); nothing is accepted without Ed25519; roots with any ML-DSA-87 key use format 2. |
| `Trust.lean` | Trust roots, mirroring `trust.rs`: a thief with fewer than the threshold of root keys cannot move a device through any chain; versions never go down; repeated keys cannot inflate a threshold; manifests are accepted only from a role covering the name; root keys and revoked keys never sign. |
| `Hashes.lean` | Hash suites, mirroring `hash.rs`, `trust.rs` and the minimum-suite checks: the version bytes and root formats name exactly one suite each; a raised minimum never accepts more; a manifest's packs share its suite; a chain of root rotations never lowers the suite; everything accepted under a root meets the root's suite. |
| `Blocks.lean` | Hilbert-ordered block skipping is exact: the block bound is sound, every word in a skipped block would be rejected by the linear scan, and skipping leaves the same k best. |

Two more files sit outside the `Formal` library:

- `formal/Main.lean` builds `lake exe search`, an exact word search that ranks words with `Score.atLeast` only.
- `formal/Twists.lean` checks an older idea of "encrypting" by rotating the sphere. It proves the idea gives no secrecy: one known point reveals the whole key (`key_recovered`). It is not imported by `Formal`; compile it on its own with `lake env lean Twists.lean`.

### The encoding is exact

From `Proofs.lean`. `encode` writes a number as 13 strokes, and `decode` reads them back. 1,594,323 is 3^13.

```lean
theorem decode_encode {n : Nat} (h : n < 1594323) : decode (encode n) = n := by

theorem encode_length (n : Nat) : (encode n).length = 13 := by

/-- All 1,114,112 Unicode code points get distinct 13-stroke codes. -/
theorem unicode_codes_distinct {n m : Nat} (hn : n ≤ 0x10FFFF) (hm : m ≤ 0x10FFFF)
    (h : encode n = encode m) : n = m :=
```

### The lattice is injective

From `Lattice.lean`. `cellOf` deals the 13 strokes into (x, y, z), as `TritLattice` does in TypeScript.

```lean
theorem cellOf_injective {n m : Nat} (hn : n < 1594323) (hm : m < 1594323)
    (h : cellOf n = cellOf m) : n = m :=
```

`cellOf_bounds` shows every cell is inside the grid, and `unicode_cells_distinct` restates injectivity for all code points up to 0x10FFFF.

### The ranking is exact

From `Proofs.lean`. The integer comparison of two scores ranks words exactly as the cosine distance of their 936-number vectors does. This is why the SFI readers can rank without floating point (see [readers.md](readers.md)).

```lean
theorem rank_correct (φ : ℝ) (q a b : Word) :
    (scoreOf q a).atLeast (scoreOf q b) = true ↔
      cosDist (q.vec φ) (a.vec φ) ≤ cosDist (q.vec φ) (b.vec φ) := by
```

Other results in the file: `sdot_eq` (the stroke dot product is 1, √2/2 or 0), `vec_unit` (every word vector has unit length), `cosDist_vec` (the closed form of the similarity) and `atLeast_iff`.

### Packing is lossless and canonical

From `Pack.lean`. The text form decodes back to the bytes, and the packed form unpacks back to the strokes.

```lean
theorem decodeBytes_encodeBytes {bs : List Nat} (h : ∀ b ∈ bs, b < 256) :
    decodeBytes (encodeBytes bs) = some bs := by

theorem unpack5_pack5 (l : List Stroke) : unpack5 l.length (pack5 l) = some l := by

theorem convert_lossless {s : List Stroke} {bs : List Nat} (h : decodeBytes s = some bs) :
    packedDecode (packedEncode bs).1 (packedEncode bs).2 = decodeBytes s := by
```

Canonical means the decoders accept only exact encodings: `encodeBytes_of_decodeBytes`, `pack5_of_unpack5` and `packedEncode_of_packedDecode`. `unpackFile_packFile` and `accepted_is_genuine` cover the whole pipeline, under the assumptions listed in the scope section below. `example`s at the end of the file reproduce the values the Rust tests check, such as byte 255 packing to `[85, 0]`.

### Planes and placement

From `Planes.lean`. The file keeps a copy of the configuration; `tests/LanguagePlanes.test.ts` fails if it drifts from `config/languages.json` and the TypeScript tables. A character always lands on its own script's language, that language's fallback, the chosen Latin-script language, or "Other scripts":

```lean
theorem resolve_related (cfg : List String) (latin : String) (ctx : Context) (s : Script) :
    resolve cfg latin ctx s = latin ∨ resolve cfg latin ctx s = "und" ∨
      ∃ c, codeFor ctx s = some c ∧
        (resolve cfg latin ctx s = c ∨ fallback c = some (resolve cfg latin ctx s)) := by
```

`resolve_latin_only_if_unrelated` adds that, when "Other scripts" is configured, the Latin-script choice is never used for a non-Latin script. `config_planes_length` checks the 49 planes, and `placement_sound` shows placement is pole-free and one-to-one for every shipped range. See [language-planes.md](language-planes.md).

### Manifests and device state

From `Manifest.lean`. Over any sequence of updates, the manifest versions a device accepts never go down:

```lean
theorem accepted_versions_monotone :
    ∀ (st : State) (us : List Update), (run st us).Pairwise (· ≤ ·)
```

Also: `accept_sound` (an accepted manifest had a valid signature, was unexpired and was not older than the stored version), `authorize_genuine` (with an injective hash, the accepted pack is the one the publisher listed), `floor_never_revives`, `floor_bounded`, and round-trip and canonical results for the entry list and the device state file. See [manifests.md](manifests.md).

### Merkle proofs

From `Merkle.lean`, which mirrors `tools/strokepack/src/merkle.rs` function by function. `verify_complete` says every honest proof verifies. `verify_sound` says a proof cannot lie:

```lean
theorem verify_sound (hnode : ∀ a b c d, node a b = node c d → a = c ∧ b = d)
    (l : List E) (i : ℕ) (x : D) (p : List D) (r : D)
    (hv : verify node i l.length x p = some r) (hr : root leaf node l = some r) :
    ∃ hi : i < l.length, x = leaf l[i] ∧ path leaf node i l = some p := by
```

`proof_gives_listed_entry` adds that, with collision-free leaf hashing, the entry in an accepted proof is the entry the publisher listed at that position.

### Trust roots

From `Trust.lean`, which mirrors `tools/strokepack/src/trust.rs`. A thief who holds fewer than the threshold of the trusted root's keys cannot get a new root accepted:

```lean
theorem thief_cannot_rotate (cur next : Root K) (valid : K → Bool)
    (C : K → Prop) [DecidablePred C]
    (hfew : (cur.rootKeys.filter (fun k => decide (C k))).length < cur.threshold)
    (hC : ∀ k, valid k → C k) : ¬ successorOK cur next valid := by
```

`thief_cannot_move` extends this to any chain of updates. Also: `approvals_eq_card`, `update_version_mono`, `update_approved`, `accepted_in_role`, `root_keys_never_sign`, `revoked_key_ignored`, `covers_folder` and `covers_exact`. See [trust-roots.md](trust-roots.md).

### Signature schemes

From `Schemes.lean`, which mirrors the scheme handling in `tools/strokepack/src/signing.rs`, `pack.rs` and `manifest.rs`. The acceptance rule, in one statement:

```lean
theorem accepts_iff (key signed : Scheme) (edOk pqOk : Bool) :
    accepts key signed edOk pqOk = true ↔
      edOk = true ∧ (key = ed25519 ∨ (signed = key ∧ pqOk = true))
```

So a device with a hybrid key accepts only a signature of exactly its own ML-DSA level, with both halves valid: an ML-DSA-87 device never takes an ML-DSA-65 or Ed25519-only signature (`ml_dsa_87_key`), and an ML-DSA-65 device never takes an ML-DSA-87 one (`ml_dsa_65_key_refuses_87`). `packFlags_of_packScheme` and `packScheme_accepts_four` show that of the eight settings of the pack's three signature bits exactly the four the packer writes are accepted; `pack_accepted_level` joins the two: an accepted pack's header names the device's own scheme. Also: `sigBytes_injective`, `manifestFlags_of_manifestScheme`, `manifestScheme_accepts_three`, `hybrid_needs_both`, `accepts_needs_ed`, `accepts_own`, `rootFormat_one_iff` and `rootFormat_eq_two_of_mem`. The Rust tests check the same table (`acceptance_rule_truth_table`, `scheme_flags_are_canonical`). See [security.md](security.md).

### Hash suites

From `Hashes.lean`. A suite is read from one version byte (`ofVersion`) or one root format (`formatSuite`); both are canonical, so an accepted byte is the one written for its suite (`version_of_ofVersion`, `formatSuite_rootFormat`), and exactly three version bytes and four root formats are accepted (`ofVersion_accepts_three`, `formatSuite_accepts_four`). A device under a trust root accepts nothing weaker than the root:

```lean
theorem under_root_at_least {root cli m p : Suite} {entries : List Suite}
    (hm : atLeast m (maxSuite cli root)) (hone : oneSuite m entries)
    (hp : p ∈ entries) : atLeast m root ∧ atLeast p root
```

`chain_suite_mono` and `chain_last_at_least` show that a chain of accepted rotations never lowers the suite. Also: `rank_injective`, `digestBytes_injective`, `deltaHeader_injective`, `rootBytes_injective`, `atLeast_sha256`, `atLeast_sha512`, `atLeast_mono`, `atLeast_maxSuite`, `covered_pack_at_least` and `rootFormat_ge_three`. The Rust tests check the same rules (`hash.rs`, `trust.rs`, `pack.rs`). See [hash suites](pack-format.md#hash-suites).

### Hilbert-ordered blocks

From `Blocks.lean`. `bound_val_ge` shows a block's bound is at least the score of every word of that length in the block. `skip_implies_scan_rejects` shows that if the bound is strictly worse than the current k-th best, the linear scan would reject every word in the block. `inTop_erase` and `inTop_sdiff` show that removing those words leaves the same k best. The block order appears in no statement, so Hilbert order only changes how many blocks are skipped. See [hilbert-order.md](hilbert-order.md).

## Building

You need elan, the Lean toolchain manager. Install it with the official installer from https://github.com/leanprover/elan. The toolchain version is pinned in `formal/lean-toolchain` (`leanprover/lean4:v4.37.0-rc2`) and Mathlib is pinned in `formal/lakefile.toml`; elan installs the right Lean automatically.

```bash
cd formal
lake exe cache get
lake build Formal
```

`lake exe cache get` downloads prebuilt Mathlib files, which saves a long build. `lake build Formal` then checks every proof. A successful build means every theorem is proved.

To check that a theorem uses only the standard axioms, print them:

```lean
import Formal.Pack
#print axioms Formal.Pack.accepted_is_genuine
```

The answer should list only `propext`, `Classical.choice` and `Quot.sound`. The files contain no `sorry` and declare no axioms of their own.

To run the exact search tool:

```bash
lake exe search <word> [limit 1-100] [word list]
```

## Scope and limits

The proofs are strong, but they are about models. Read them with these limits in mind.

- **Cryptography is assumed, not proved.** Signatures are a Boolean input. Each hash (SHA-256, SHA-384 or SHA-512) is an arbitrary function, assumed injective or collision-free only in the theorems that say so; `Hashes.lean` is about which suite is used, not about the hash functions themselves, which are tested against FIPS 180-4 known answers. Encryption, MACs and compression are a `Layers` structure with stated assumptions. ML-DSA-65, ML-DSA-87 and Ed25519 are tested (both ML-DSA levels against NIST ACVP known-answer vectors, and cross-checked with OpenSSL), not proved.
- **The code is not extracted from Lean.** The Rust and TypeScript code is written by hand. `Merkle.lean`, `Trust.lean`, `Schemes.lean` and `Hashes.lean` mirror the Rust functions one by one, and the Lean `example`s and the Rust and TypeScript tests check the same values, but nothing proves that the compiled code matches the model.
- **Mixed-script words are not covered.** The word-vector proofs model words whose characters share one plane.
- **No Unicode tables in Lean.** Lean has no Unicode category tables, so `lake exe search` accepts only ASCII letters and digits, and the resolver's script tests are tested in TypeScript rather than proved.
- **Floating point is tested, not proved.** Placement is proved over exact rationals; the TypeScript code uses floating point and is tested to invert exactly.
- **Gzip is not canonical.** `accepted_is_genuine` assumes canonical compression. For real packs it means the accepted bytes are the publisher's sealed bytes, which is what the signature covers.
- **Some parts are tested only.** The top-k heap and the Hilbert transform are tested, not proved.

For the full list of theorems and their assumptions, see [thesis.md](thesis.md), chapter 5. For the security model as a whole, see [security.md](security.md).
