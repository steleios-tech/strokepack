module

public import Mathlib

/-!
# Signature schemes: flags name exactly one scheme, and there is no downgrade

This file mirrors the scheme handling of `tools/strokepack`:

| Rust                                | Lean             | What it is                      |
| ----------------------------------- | ---------------- | ------------------------------- |
| `signing::Scheme`                   | `Scheme`         | Ed25519, or hybrid (65 or 87)   |
| `Scheme::signature_bytes`           | `sigBytes`       | signature length per scheme     |
| `pack::scheme_flags`                | `packFlags`      | pack header bits 5-7, written   |
| `pack::scheme_of_flags`             | `packScheme`     | the same bits, read             |
| `manifest::scheme_flags`            | `manifestFlags`  | manifest / Merkle-root flags    |
| `manifest::scheme_of_flags`         | `manifestScheme` | the same byte, read             |
| `Scheme::accepts` (`verify_for`)    | `accepts`        | may a device accept it?         |
| `trust::Root::format`               | `rootFormat`     | trust-root format 1 or 2        |

Which signature halves verified is an input (`edOk`, `pqOk`): Ed25519 and
ML-DSA themselves are assumed, not modelled. (They are tested: ML-DSA-65 and
ML-DSA-87 against NIST's ACVP vectors, and cross-checked with OpenSSL.)

**What is proved, in plain words**

1. *Every scheme has its own signature length* (`sigBytes_injective`), so a
   signature cut or padded to another scheme's length is read as that other
   scheme, never silently as this one.
2. *Pack flags are canonical* (`packScheme_packFlags`, `packFlags_of_packScheme`, `packScheme_bits`,
   `packScheme_accepts_four`): of the eight settings of the three signature
   bits, exactly the four the packer writes are accepted, each as its own
   scheme, and the ML-DSA-87 bit is refused without the hybrid bit.
3. *Manifest flags are canonical* (`manifestScheme_manifestFlags`,
   `manifestFlags_of_manifestScheme`): of the 256 flag bytes exactly 0, 1 and
   3 are accepted, one per scheme.
4. *No downgrade* (`accepts_iff`, `hybrid_accepts_only_its_own`,
   `hybrid_needs_both`, `ml_dsa_87_key`): a device with a hybrid key accepts
   only a signature of exactly its own scheme, with both halves valid. An
   ML-DSA-87 device never accepts an Ed25519-only or ML-DSA-65 signature; an
   ML-DSA-65 device never accepts an ML-DSA-87 one.
5. *Nothing is accepted without Ed25519* (`accepts_needs_ed`), and an honest
   signature is always accepted (`accepts_own`).
6. *The header decides the level* (`pack_accepted_level`): whenever a device
   with a hybrid key accepts a signed pack, the pack's signature bits are
   exactly those written for the device's own scheme.
7. *Trust-root formats* (`rootFormat_one_iff`, `rootFormat_eq_two_of_mem`):
   roots whose keys are all ML-DSA-65 keep format 1; listing any ML-DSA-87
   key makes format 2.
-/

@[expose] public section

namespace Formal.Schemes

/-- The signature schemes. -/
inductive Scheme
  | ed25519
  | hybrid65
  | hybrid87
  deriving DecidableEq, Repr, Fintype

open Scheme

/-- Signature length in bytes: Ed25519 64; plus ML-DSA-65 3309 or ML-DSA-87 4627. -/
def sigBytes : Scheme → ℕ
  | ed25519 => 64
  | hybrid65 => 64 + 3309
  | hybrid87 => 64 + 4627

theorem sigBytes_injective : Function.Injective sigBytes := by
  intro a b h
  cases a <;> cases b <;> simp_all [sigBytes]

/-- A hybrid scheme: one with an ML-DSA half. -/
def Scheme.isHybrid : Scheme → Bool
  | ed25519 => false
  | _ => true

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

/-- The reader: the three signature bits of the flags byte `f`, or `none` if
they mean nothing (the Rust returns a format error). -/
def packScheme (f : ℕ) : Option (Option Scheme) :=
  let bits := f / 0x20 % 8
  if bits = 0 then some none
  else if bits = 1 then some (some ed25519)
  else if bits = 3 then some (some hybrid65)
  else if bits = 7 then some (some hybrid87)
  else none

theorem packScheme_packFlags (s : Option Scheme) : packScheme (packFlags s) = some s := by
  rcases s with _ | ⟨_ | _ | _⟩ <;> decide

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

/-- Of the eight settings of the three signature bits, exactly four are accepted. -/
theorem packScheme_accepts_four :
    ((Finset.range 8).filter (fun b => (packScheme (b * 0x20)).isSome)).card = 4 := by
  decide

/-- The ML-DSA-87 bit (bit 2 of `b`) without the hybrid bit (bit 1) is
refused, signed or not. -/
theorem packScheme_ml87_needs_hybrid (b : Fin 8) (h87 : (b : ℕ) / 4 = 1)
    (hh : (b : ℕ) / 2 % 2 = 0) : packScheme (b * 0x20) = none := by
  revert h87 hh
  revert b
  decide

/-! ## Manifest and Merkle-root flags (one byte) -/

def manifestFlags : Scheme → ℕ
  | ed25519 => 0
  | hybrid65 => 1
  | hybrid87 => 3

def manifestScheme (f : ℕ) : Option Scheme :=
  if f = 0 then some ed25519
  else if f = 1 then some hybrid65
  else if f = 3 then some hybrid87
  else none

theorem manifestScheme_manifestFlags (s : Scheme) :
    manifestScheme (manifestFlags s) = some s := by
  cases s <;> decide

/-- Canonical: an accepted flags byte is exactly the one written for its scheme. -/
theorem manifestFlags_of_manifestScheme (f : ℕ) (s : Scheme) (h : manifestScheme f = some s) :
    manifestFlags s = f := by
  unfold manifestScheme at h
  split_ifs at h <;> subst_vars <;> cases h <;> rfl

theorem manifestScheme_accepts_three :
    ((Finset.range 256).filter (fun f => (manifestScheme f).isSome)).card = 3 := by
  decide

/-! ## The acceptance rule -/

/-- May a device whose verify key has scheme `key` accept a signature of
scheme `signed`, when the Ed25519 half verified (`edOk`) and the ML-DSA half
verified under the key's ML-DSA key (`pqOk`)? An Ed25519 key checks only
the Ed25519 half (migration); a hybrid key takes only its own scheme. -/
def accepts (key signed : Scheme) (edOk pqOk : Bool) : Bool :=
  match key with
  | ed25519 => edOk
  | k => decide (signed = k) && edOk && pqOk

/-- The whole rule, as one statement. -/
theorem accepts_iff (key signed : Scheme) (edOk pqOk : Bool) :
    accepts key signed edOk pqOk = true ↔
      edOk = true ∧ (key = ed25519 ∨ (signed = key ∧ pqOk = true)) := by
  cases key <;> cases signed <;> cases edOk <;> cases pqOk <;> decide

/-- No downgrade: a hybrid key accepts only its own scheme. -/
theorem hybrid_accepts_only_its_own {key signed : Scheme} {edOk pqOk : Bool}
    (hk : key.isHybrid = true) (h : accepts key signed edOk pqOk = true) : signed = key := by
  cases key <;> cases signed <;> cases edOk <;> cases pqOk <;> simp_all [accepts, Scheme.isHybrid]

/-- A hybrid key needs both halves. -/
theorem hybrid_needs_both {key signed : Scheme} {edOk pqOk : Bool}
    (hk : key.isHybrid = true) (h : accepts key signed edOk pqOk = true) :
    edOk = true ∧ pqOk = true := by
  cases key <;> cases signed <;> cases edOk <;> cases pqOk <;> simp_all [accepts, Scheme.isHybrid]

/-- An ML-DSA-87 device accepts only ML-DSA-87 signatures with both halves valid. -/
theorem ml_dsa_87_key {signed : Scheme} {edOk pqOk : Bool}
    (h : accepts hybrid87 signed edOk pqOk = true) :
    signed = hybrid87 ∧ edOk = true ∧ pqOk = true := by
  cases signed <;> cases edOk <;> cases pqOk <;> simp_all [accepts]

/-- An ML-DSA-65 device never accepts an ML-DSA-87 signature (its ML-DSA
half could not be checked). -/
theorem ml_dsa_65_key_refuses_87 (edOk pqOk : Bool) :
    accepts hybrid65 hybrid87 edOk pqOk = false := by
  cases edOk <;> cases pqOk <;> rfl

/-- Nothing is accepted without a valid Ed25519 half. -/
theorem accepts_needs_ed {key signed : Scheme} {edOk pqOk : Bool}
    (h : accepts key signed edOk pqOk = true) : edOk = true := by
  cases key <;> cases signed <;> cases edOk <;> cases pqOk <;> simp_all [accepts]

/-- An honest signature, made with the device's own scheme, is accepted. -/
theorem accepts_own (key : Scheme) : accepts key key true true = true := by
  cases key <;> rfl

/-- The header decides the level: when a device with a hybrid key accepts a
signed pack whose flags byte is `f`, the signature bits of `f` are exactly
those the packer writes for the device's own scheme. -/
theorem pack_accepted_level {key s : Scheme} {f : ℕ} {edOk pqOk : Bool}
    (hk : key.isHybrid = true) (hf : packScheme f = some (some s))
    (h : accepts key s edOk pqOk = true) :
    f / 0x20 % 8 * 0x20 = packFlags (some key) := by
  rw [packFlags_of_packScheme f (some s) hf, hybrid_accepts_only_its_own hk h]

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

theorem rootFormat_eq_two_of_mem {keys : List Scheme} (h : hybrid87 ∈ keys) :
    rootFormat keys = 2 := by
  simp only [rootFormat, List.all_eq_true, decide_eq_true_eq]
  split_ifs with hall
  · exact absurd (hall _ h) (by decide)
  · rfl

/-- A signature fits a root's format: format 1 holds ML-DSA-65 signatures
only; format 2 holds both levels (so old ML-DSA-65 root keys can approve a
root that moves the fleet to ML-DSA-87). -/
def sigFits (format : ℕ) (s : Scheme) : Prop := format = 2 ∨ s = hybrid65

theorem rotation_to_87_fits {keys : List Scheme} (h : hybrid87 ∈ keys) (s : Scheme) :
    sigFits (rootFormat keys) s := by
  left
  exact rootFormat_eq_two_of_mem h

end Formal.Schemes
