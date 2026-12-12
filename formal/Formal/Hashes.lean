module

public import Mathlib

/-!
# Hash suites: one suite per file, a minimum that holds, and no downgrade

This file mirrors the hash-suite handling of `tools/strokepack`:

| Rust                                  | Lean             | What it is                            |
| ------------------------------------- | ---------------- | ------------------------------------- |
| `hash::HashSuite`                     | `Suite`          | SHA-256, SHA-384 or SHA-512           |
| `HashSuite::bytes`                    | `digestBytes`    | digest length                         |
| `HashSuite::version`, `of_version`   | `version`, `ofVersion` | version byte of each format |
| `HashSuite::at_least`                 | `atLeast`        | the minimum-suite policy              |
| `manifest::validate` (one suite)      | `oneSuite`       | a manifest never mixes suites         |
| `trust::Root::format`                 | `rootFormat`     | trust-root format 1 to 4              |
| `trust::format_layout`                | `formatSuite`    | the suite a root format names         |
| `SignedRoot::check_successor` (hash)  | `rotationOk`     | a rotation never weakens the hash     |

The hash functions themselves are assumed, not modelled (they are tested
against FIPS 180-4 examples and OpenSSL).

**What is proved, in plain words**

1. *Every suite has its own digest length* (`digestBytes_injective`), so the
   layouts of different suites never coincide (`deltaHeader_injective`,
   `rootBytes_injective`): a file relabelled to another suite is read at
   other offsets.
2. *Version bytes are canonical* (`ofVersion_version`, `version_of_ofVersion`,
   `ofVersion_accepts_three`): of the 256 version bytes exactly 1, 2 and 3
   are accepted, one per suite, and a reader reads back what was written.
3. *The minimum holds* (`atLeast_iff`, `atLeast_sha512`, `atLeast_mono`):
   a reader with minimum `m` accepts only suites at least `m`; with SHA-512
   as the minimum, only SHA-512; raising the minimum never accepts more.
4. *One suite per manifest* (`oneSuite_mem`, `covered_pack_at_least`): every
   entry of a valid manifest has the manifest's suite, so when a device
   accepts a manifest under minimum `m`, every pack it then accepts through
   it is at least `m` too.
5. *Trust roots* (`formatSuite_rootFormat`, `rootFormat_ge_three`): a root's
   format names its suite exactly; SHA-384 and SHA-512 roots are formats 3
   and 4.
6. *No downgrade by rotation* (`chain_suite_mono`, `chain_last_at_least`):
   along any chain of accepted rotations the suite never decreases, so a
   fleet moved to SHA-384 stays at SHA-384 or above.
7. *The root sets a floor* (`under_root_at_least`): a manifest accepted under
   a root, with any `--min-hash`, is at least the root's suite, and so is
   every pack accepted through it.
-/

@[expose] public section

namespace Formal.Hashes

/-- The hash suites, weakest first. -/
inductive Suite
  | sha256
  | sha384
  | sha512
  deriving DecidableEq, Repr, Fintype

open Suite

/-- Strength order: the Rust enum derives `Ord` in this order. -/
def rank : Suite → ℕ
  | sha256 => 0
  | sha384 => 1
  | sha512 => 2

theorem rank_injective : Function.Injective rank := by
  intro a b h
  cases a <;> cases b <;> simp_all [rank]

/-- Digest length in bytes. -/
def digestBytes : Suite → ℕ
  | sha256 => 32
  | sha384 => 48
  | sha512 => 64

theorem digestBytes_injective : Function.Injective digestBytes := by
  intro a b h
  cases a <;> cases b <;> simp_all [digestBytes]

/-- Delta header: magic 3, version 1, two hashes, length 8. -/
def deltaHeader (s : Suite) : ℕ := 12 + 2 * digestBytes s

/-- Merkle root block: 23 fixed bytes and the root hash. -/
def rootBytes (s : Suite) : ℕ := 23 + digestBytes s

theorem deltaHeader_injective : Function.Injective deltaHeader := by
  intro a b h
  apply digestBytes_injective
  unfold deltaHeader at h
  omega

theorem rootBytes_injective : Function.Injective rootBytes := by
  intro a b h
  apply digestBytes_injective
  unfold rootBytes at h
  omega

/-! ## Version bytes (pack, delta, manifest, Merkle root and proof) -/

def version : Suite → ℕ
  | sha256 => 1
  | sha384 => 2
  | sha512 => 3

def ofVersion (v : ℕ) : Option Suite :=
  if v = 1 then some sha256
  else if v = 2 then some sha384
  else if v = 3 then some sha512
  else none

theorem ofVersion_version (s : Suite) : ofVersion (version s) = some s := by
  cases s <;> decide

/-- Canonical: an accepted version byte is exactly the one written for its suite. -/
theorem version_of_ofVersion (v : ℕ) (s : Suite) (h : ofVersion v = some s) :
    version s = v := by
  unfold ofVersion at h
  split_ifs at h <;> subst_vars <;> cases h <;> rfl

theorem ofVersion_accepts_three :
    ((Finset.range 256).filter (fun v => (ofVersion v).isSome)).card = 3 := by
  decide

/-! ## The minimum-suite policy -/

/-- `s` meets the minimum `m` (`HashSuite::at_least`). -/
def atLeast (s m : Suite) : Prop := rank m ≤ rank s

instance (s m : Suite) : Decidable (atLeast s m) := by
  unfold atLeast; infer_instance

theorem atLeast_iff (s m : Suite) : atLeast s m ↔ rank m ≤ rank s := Iff.rfl

theorem atLeast_refl (s : Suite) : atLeast s s := le_refl _

/-- The default minimum (SHA-256) refuses nothing. -/
theorem atLeast_sha256 (s : Suite) : atLeast s sha256 := by
  cases s <;> decide

/-- With SHA-512 as the minimum, only SHA-512 is accepted. -/
theorem atLeast_sha512 {s : Suite} (h : atLeast s sha512) : s = sha512 := by
  cases s <;> simp_all [atLeast, rank]

/-- Raising the minimum never accepts more. -/
theorem atLeast_mono {s m m' : Suite} (hm : rank m ≤ rank m') (h : atLeast s m') :
    atLeast s m := le_trans hm h

/-- The stronger of two minimums (Rust: `min_hash.max(root.hash)`). -/
def maxSuite (a b : Suite) : Suite := if rank a ≤ rank b then b else a

theorem atLeast_maxSuite {s a b : Suite} (h : atLeast s (maxSuite a b)) :
    atLeast s a ∧ atLeast s b := by
  unfold maxSuite at h
  unfold atLeast at *
  split_ifs at h with hab <;> omega

/-! ## One suite per manifest -/

/-- A manifest's entries (their pack suites) share the first entry's suite. -/
def oneSuite (m : Suite) (entries : List Suite) : Prop := ∀ e ∈ entries, e = m

theorem oneSuite_mem {m e : Suite} {entries : List Suite} (h : oneSuite m entries)
    (he : e ∈ entries) : e = m := h e he

/-- A pack accepted through a manifest (its suite equals its entry's, which
`authorize` checks) is at least the minimum the manifest met. -/
theorem covered_pack_at_least {m min p : Suite} {entries : List Suite}
    (hm : atLeast m min) (hone : oneSuite m entries) (hp : p ∈ entries) :
    atLeast p min := by
  rw [hone p hp]
  exact hm

/-! ## Trust roots -/

/-- SHA-256 roots keep formats 1 and 2 (`allMl65`: every key is ML-DSA-65);
SHA-384 is format 3, SHA-512 format 4. -/
def rootFormat (hash : Suite) (allMl65 : Bool) : ℕ :=
  match hash with
  | sha256 => if allMl65 then 1 else 2
  | sha384 => 3
  | sha512 => 4

def formatSuite (f : ℕ) : Option Suite :=
  if f = 1 ∨ f = 2 then some sha256
  else if f = 3 then some sha384
  else if f = 4 then some sha512
  else none

/-- A root's format names its suite exactly. -/
theorem formatSuite_rootFormat (hash : Suite) (allMl65 : Bool) :
    formatSuite (rootFormat hash allMl65) = some hash := by
  cases hash <;> cases allMl65 <;> decide

theorem rootFormat_ge_three {hash : Suite} (h : hash ≠ sha256) (allMl65 : Bool) :
    3 ≤ rootFormat hash allMl65 := by
  cases hash <;> simp_all [rootFormat]

theorem formatSuite_accepts_four :
    ((Finset.range 256).filter (fun f => (formatSuite f).isSome)).card = 4 := by
  decide

/-- A rotation from a root of suite `cur` to one of suite `next` is allowed
only if the hash does not get weaker. -/
def rotationOk (cur next : Suite) : Prop := rank cur ≤ rank next

/-- Along a chain of accepted rotations the suite never decreases. -/
theorem chain_suite_mono :
    ∀ {roots : List Suite}, roots.IsChain rotationOk →
      ∀ {i j : ℕ} (hi : i < roots.length) (hj : j < roots.length), i ≤ j →
        rank roots[i] ≤ rank roots[j] := by
  intro roots hc i j hi hj hij
  have hc' : (roots.map rank).IsChain (· ≤ ·) := (List.isChain_map rank).mpr hc
  have hp : (roots.map rank).Pairwise (· ≤ ·) := List.isChain_iff_pairwise.mp hc'
  rcases Nat.lt_or_eq_of_le hij with hlt | heq
  · have := List.pairwise_iff_getElem.mp hp i j (by simpa using hi) (by simpa using hj) hlt
    simpa using this
  · subst heq; exact le_refl _

/-- The last root of an accepted chain is at least as strong as the first. -/
theorem chain_last_at_least {first : Suite} {rest : List Suite}
    (hc : (first :: rest).IsChain rotationOk) :
    atLeast ((first :: rest).getLast (List.cons_ne_nil _ _)) first := by
  unfold atLeast
  rw [List.getLast_eq_getElem]
  exact chain_suite_mono hc (by simp) (by simp) (Nat.zero_le _)

/-- Under a trusted root of suite `root`, with any `--min-hash`, an accepted
manifest is at least the root's suite, and so is every pack accepted
through it. -/
theorem under_root_at_least {root cli m p : Suite} {entries : List Suite}
    (hm : atLeast m (maxSuite cli root)) (hone : oneSuite m entries)
    (hp : p ∈ entries) : atLeast m root ∧ atLeast p root := by
  have h := (atLeast_maxSuite hm).2
  exact ⟨h, covered_pack_at_least h hone hp⟩

end Formal.Hashes
