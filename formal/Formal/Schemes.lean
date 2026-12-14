module

public import Mathlib

/-!
# Signature schemes: flags name exactly one scheme, and there is no downgrade

This file mirrors the scheme handling of `tools/strokepack`:

| Rust                                | Lean             | What it is                          |
| ----------------------------------- | ---------------- | ----------------------------------- |
| `signing::Scheme`                   | `Scheme`         | Ed25519, hybrid (65 or 87), pure 87 |
| `Scheme::signature_bytes`           | `sigBytes`       | signature length per scheme         |
| `pack::scheme_flags`                | `packFlags`      | pack header bits 5-7, written       |
| `pack::scheme_of_flags`             | `packScheme`     | the same bits, read                 |
| `manifest::scheme_flags`            | `manifestFlags`  | manifest / Merkle-root flags        |
| `manifest::scheme_of_flags`         | `manifestScheme` | the same byte, read                 |
| `Scheme::accepts` (`verify_for`)    | `accepts`        | may a device accept it?             |
| `trust::Root::format`               | `rootFormat`     | trust-root format 1 or 2            |
| `trust::level_byte`                 | `levelByte`      | a key's or signature's level byte   |

Which signature parts verified is an input (`edOk`, `pqOk`): Ed25519 and
ML-DSA themselves are assumed, not modelled. (They are tested: ML-DSA-65 and
ML-DSA-87 against NIST's ACVP vectors, and cross-checked with OpenSSL.)

**What is proved, in plain words**

1. *Every scheme has its own signature length* (`sigBytes_injective`), so a
   signature cut or padded to another scheme's length is read as that other
   scheme, never silently as this one.
2. *Pack flags are canonical* (`packScheme_packFlags`, `packFlags_of_packScheme`, `packScheme_bits`,
   `packScheme_accepts_five`): of the eight settings of the three signature
   bits, exactly the five the packer writes are accepted, each as its own
   scheme, and no signature bit is accepted without the signed bit
   (`packScheme_needs_signed`).
3. *Manifest flags are canonical* (`manifestScheme_manifestFlags`,
   `manifestFlags_of_manifestScheme`): of the 256 flag bytes exactly 0, 1, 2
   and 3 are accepted, one per scheme.
4. *No downgrade* (`accepts_iff`, `pq_accepts_only_its_own`,
   `hybrid_needs_both`, `ml_dsa_87_key`, `pure_87_key`): a device with a
   post-quantum key accepts only a signature of exactly its own scheme, with
   every part valid. An ML-DSA-87 device never accepts an Ed25519-only or
   ML-DSA-65 signature; an ML-DSA-65 device never accepts an ML-DSA-87 one;
   a pure ML-DSA-87 device accepts only pure ML-DSA-87 signatures.
5. *Nothing is accepted without Ed25519, except pure ML-DSA-87 by a pure
   key* (`accepts_needs_ed_or_pure`); *a post-quantum key never accepts
   without its ML-DSA part* (`pq_key_needs_pq`); an Ed25519 key never accepts
   a pure signature (`ed25519_key_refuses_pure`); an honest signature is
   always accepted (`accepts_own`).
6. *The header decides the scheme* (`pack_accepted_level`): whenever a device
   with a post-quantum key accepts a signed pack, the pack's signature bits
   are exactly those written for the device's own scheme.
7. *Trust-root formats* (`rootFormat_one_iff`, `rootFormat_eq_two_of_mem`):
   roots whose keys are all ML-DSA-65 keep format 1; listing any ML-DSA-87
   key, hybrid or pure, makes format 2. Level bytes name one scheme each
   (`levelByte_injective`).
-/

@[expose] public section

namespace Formal.Schemes

/-- The signature schemes. -/
inductive Scheme
  | ed25519
  | hybrid65
  | hybrid87
  | pure87
  deriving DecidableEq, Repr, Fintype

open Scheme

/-- Signature length in bytes: Ed25519 64; plus ML-DSA-65 3309 or ML-DSA-87
4627; pure ML-DSA-87 4627 alone. -/
def sigBytes : Scheme → ℕ
  | ed25519 => 64
  | hybrid65 => 64 + 3309
  | hybrid87 => 64 + 4627
  | pure87 => 4627

theorem sigBytes_injective : Function.Injective sigBytes := by
  intro a b h
  cases a <;> cases b <;> simp_all [sigBytes]

/-- Has an Ed25519 part. -/
def Scheme.hasEd : Scheme → Bool
  | pure87 => false
  | _ => true

/-- Has an ML-DSA part (hybrid or pure). -/
def Scheme.isPq : Scheme → Bool
  | ed25519 => false
  | _ => true

/-- Both parts. -/
def Scheme.isHybrid (s : Scheme) : Bool := s.hasEd && s.isPq

/-! ## Pack flags (header byte 4, bits 5-7) -/

/-- Bit 5 signed, bit 6 hybrid, bit 7 ML-DSA-87. -/
def SIGNED : ℕ := 0x20
def HYBRID : ℕ := 0x40
def ML_DSA_87 : ℕ := 0x80

/-- The bits the packer writes (`none`: unsigned). -/
def packFlags : Option Scheme → ℕ
  | none => 0
  | some ed25519 => SIGNED
  | some hybrid65 => SIGNED + HYBRID
  | some hybrid87 => SIGNED + HYBRID + ML_DSA_87
  | some pure87 => SIGNED + ML_DSA_87

/-- The reader: the three signature bits of the flags byte `f`, or `none` if
they mean nothing (the Rust returns a format error). -/
def packScheme (f : ℕ) : Option (Option Scheme) :=
  let bits := f / 0x20 % 8
  if bits = 0 then some none
  else if bits = 1 then some (some ed25519)
  else if bits = 3 then some (some hybrid65)
  else if bits = 7 then some (some hybrid87)
  else if bits = 5 then some (some pure87)
  else none

theorem packScheme_packFlags (s : Option Scheme) : packScheme (packFlags s) = some s := by
  rcases s with _ | ⟨_ | _ | _ | _⟩ <;> decide

/-- Only the three signature bits matter: `b = f / 32 % 8` (bit 0 signed,
bit 1 hybrid, bit 2 ML-DSA-87). -/
theorem packScheme_bits (f : ℕ) : packScheme f = packScheme (f / 0x20 % 8 * 0x20) := by
  unfold packScheme
  simp only [Nat.mul_div_cancel _ (by norm_num : (0 : ℕ) < 0x20), Nat.mod_mod]

/-- Canonical: whatever the reader accepts in a flags byte has exactly the
signature bits the packer writes for that scheme. -/
theorem packFlags_of_packScheme (f : ℕ) (s : Option Scheme)
    (h : packScheme f = some s) : f / 0x20 % 8 * 0x20 = packFlags s := by
  unfold packScheme at h
  have hb : f / 0x20 % 8 < 8 := Nat.mod_lt _ (by norm_num)
  generalize f / 0x20 % 8 = b at h hb ⊢
  interval_cases b <;> (revert h; revert s; decide)

/-- Of the eight settings of the three signature bits, exactly five are accepted. -/
theorem packScheme_accepts_five :
    ((Finset.range 8).filter (fun b => (packScheme (b * 0x20)).isSome)).card = 5 := by
  decide

/-- No signature bit counts without the signed bit (bit 0 of `b`): the
hybrid or ML-DSA-87 bit alone is refused. -/
theorem packScheme_needs_signed (b : Fin 8) (hs : (b : ℕ) % 2 = 0) (hb : (b : ℕ) ≠ 0) :
    packScheme (b * 0x20) = none := by
  revert hs hb
  revert b
  decide

/-! ## Manifest and Merkle-root flags (one byte) -/

def manifestFlags : Scheme → ℕ
  | ed25519 => 0
  | hybrid65 => 1
  | hybrid87 => 3
  | pure87 => 2

def manifestScheme (f : ℕ) : Option Scheme :=
  if f = 0 then some ed25519
  else if f = 1 then some hybrid65
  else if f = 3 then some hybrid87
  else if f = 2 then some pure87
  else none

theorem manifestScheme_manifestFlags (s : Scheme) :
    manifestScheme (manifestFlags s) = some s := by
  cases s <;> decide

/-- Canonical: an accepted flags byte is exactly the one written for its scheme. -/
theorem manifestFlags_of_manifestScheme (f : ℕ) (s : Scheme) (h : manifestScheme f = some s) :
    manifestFlags s = f := by
  unfold manifestScheme at h
  split_ifs at h <;> subst_vars <;> cases h <;> rfl

theorem manifestScheme_accepts_four :
    ((Finset.range 256).filter (fun f => (manifestScheme f).isSome)).card = 4 := by
  decide

/-! ## The acceptance rule -/

/-- May a device whose verify key has scheme `key` accept a signature of
scheme `signed`, when the signature's Ed25519 part verified (`edOk`; false
if it has none) and its ML-DSA part verified under the key's ML-DSA key
(`pqOk`)? An Ed25519 key checks only the Ed25519 part (migration), so it
can't accept a pure signature; a post-quantum key takes only its own
scheme, with every part that scheme has. -/
def accepts (key signed : Scheme) (edOk pqOk : Bool) : Bool :=
  match key with
  | ed25519 => signed.hasEd && edOk
  | k => decide (signed = k) && (edOk || !k.hasEd) && pqOk

/-- The whole rule, as one statement. -/
theorem accepts_iff (key signed : Scheme) (edOk pqOk : Bool) :
    accepts key signed edOk pqOk = true ↔
      (key = ed25519 ∧ signed ≠ pure87 ∧ edOk = true) ∨
      (key ≠ ed25519 ∧ signed = key ∧ (edOk = true ∨ key = pure87) ∧ pqOk = true) := by
  cases key <;> cases signed <;> cases edOk <;> cases pqOk <;> decide

/-- No downgrade: a post-quantum key accepts only its own scheme. -/
theorem pq_accepts_only_its_own {key signed : Scheme} {edOk pqOk : Bool}
    (hk : key.isPq = true) (h : accepts key signed edOk pqOk = true) : signed = key := by
  cases key <;> cases signed <;> cases edOk <;> cases pqOk <;>
    simp_all [accepts, Scheme.isPq, Scheme.hasEd]

/-- A hybrid key needs both parts. -/
theorem hybrid_needs_both {key signed : Scheme} {edOk pqOk : Bool}
    (hk : key.isHybrid = true) (h : accepts key signed edOk pqOk = true) :
    edOk = true ∧ pqOk = true := by
  cases key <;> cases signed <;> cases edOk <;> cases pqOk <;>
    simp_all [accepts, Scheme.isHybrid, Scheme.isPq, Scheme.hasEd]

/-- A post-quantum key never accepts without its ML-DSA part. -/
theorem pq_key_needs_pq {key signed : Scheme} {edOk pqOk : Bool}
    (hk : key.isPq = true) (h : accepts key signed edOk pqOk = true) : pqOk = true := by
  cases key <;> cases signed <;> cases edOk <;> cases pqOk <;>
    simp_all [accepts, Scheme.isPq, Scheme.hasEd]

/-- A hybrid ML-DSA-87 device accepts only hybrid ML-DSA-87 signatures with
both parts valid. -/
theorem ml_dsa_87_key {signed : Scheme} {edOk pqOk : Bool}
    (h : accepts hybrid87 signed edOk pqOk = true) :
    signed = hybrid87 ∧ edOk = true ∧ pqOk = true := by
  cases signed <;> cases edOk <;> cases pqOk <;> simp_all [accepts, Scheme.hasEd]

/-- A pure ML-DSA-87 device accepts only pure ML-DSA-87 signatures, with the
ML-DSA-87 part valid: never a hybrid, Ed25519-only or ML-DSA-65 one. -/
theorem pure_87_key {signed : Scheme} {edOk pqOk : Bool}
    (h : accepts pure87 signed edOk pqOk = true) :
    signed = pure87 ∧ pqOk = true := by
  cases signed <;> cases edOk <;> cases pqOk <;> simp_all [accepts, Scheme.hasEd]

/-- An ML-DSA-65 device never accepts an ML-DSA-87 signature (its ML-DSA
part could not be checked), hybrid or pure. -/
theorem ml_dsa_65_key_refuses_87 (edOk pqOk : Bool) :
    accepts hybrid65 hybrid87 edOk pqOk = false ∧ accepts hybrid65 pure87 edOk pqOk = false := by
  cases edOk <;> cases pqOk <;> decide

/-- An Ed25519 device never accepts a pure ML-DSA-87 signature: it has
nothing it can check. -/
theorem ed25519_key_refuses_pure (edOk pqOk : Bool) :
    accepts ed25519 pure87 edOk pqOk = false := by
  cases edOk <;> cases pqOk <;> rfl

/-- Nothing is accepted without a valid Ed25519 part, except a pure
ML-DSA-87 signature by a pure ML-DSA-87 key. -/
theorem accepts_needs_ed_or_pure {key signed : Scheme} {edOk pqOk : Bool}
    (h : accepts key signed edOk pqOk = true) :
    edOk = true ∨ (key = pure87 ∧ signed = pure87) := by
  cases key <;> cases signed <;> cases edOk <;> cases pqOk <;> simp_all [accepts, Scheme.hasEd]

/-- An honest signature, made with the device's own scheme, is accepted
(`edOk` is true exactly when the scheme has an Ed25519 part). -/
theorem accepts_own (key : Scheme) : accepts key key key.hasEd true = true := by
  cases key <;> rfl

/-- The header decides the scheme: when a device with a post-quantum key
accepts a signed pack whose flags byte is `f`, the signature bits of `f` are
exactly those the packer writes for the device's own scheme. -/
theorem pack_accepted_level {key s : Scheme} {f : ℕ} {edOk pqOk : Bool}
    (hk : key.isPq = true) (hf : packScheme f = some (some s))
    (h : accepts key s edOk pqOk = true) :
    f / 0x20 % 8 * 0x20 = packFlags (some key) := by
  rw [packFlags_of_packScheme f (some s) hf, pq_accepts_only_its_own hk h]

/-! ## Trust-root formats -/

/-- Format 1 when every key is ML-DSA-65 (no level bytes), else format 2. -/
def rootFormat (keys : List Scheme) : ℕ :=
  if keys.all (· = hybrid65) then 1 else 2

theorem rootFormat_one_iff (keys : List Scheme) :
    rootFormat keys = 1 ↔ ∀ k ∈ keys, k = hybrid65 := by
  simp only [rootFormat, List.all_eq_true, decide_eq_true_eq]
  split_ifs with h
  · exact iff_of_true rfl h
  · exact iff_of_false (by decide) h

/-- Any key other than hybrid ML-DSA-65 (hybrid ML-DSA-87 or pure
ML-DSA-87) makes format 2. -/
theorem rootFormat_eq_two_of_mem {keys : List Scheme} {k : Scheme} (h : k ∈ keys)
    (hk : k ≠ hybrid65) : rootFormat keys = 2 := by
  simp only [rootFormat, List.all_eq_true, decide_eq_true_eq]
  split_ifs with hall
  · exact absurd (hall _ h) hk
  · rfl

/-- A signature fits a root's format: format 1 holds ML-DSA-65 signatures
only; format 2 holds every post-quantum scheme (so old root keys can approve
a root that moves the fleet to ML-DSA-87, hybrid or pure). -/
def sigFits (format : ℕ) (s : Scheme) : Prop := format = 2 ∨ s = hybrid65

theorem rotation_to_87_fits {keys : List Scheme} {k : Scheme} (h : k ∈ keys)
    (hk : k ≠ hybrid65) (s : Scheme) : sigFits (rootFormat keys) s := by
  left
  exact rootFormat_eq_two_of_mem h hk

/-- The level byte of a key or signature in format 2: 65, 87, or 187 for
pure ML-DSA-87 (Ed25519 keys never join a root, so theirs is unused). -/
def levelByte : Scheme → ℕ
  | ed25519 => 0
  | hybrid65 => 65
  | hybrid87 => 87
  | pure87 => 187

theorem levelByte_injective : Function.Injective levelByte := by
  intro a b h
  cases a <;> cases b <;> simp_all [levelByte]

end Formal.Schemes
