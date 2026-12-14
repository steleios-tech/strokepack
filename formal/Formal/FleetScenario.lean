import Mathlib
import Formal.Schemes
import Formal.Hashes
import Formal.Manifest
import Formal.Trust

/-!
# A mixed fleet at different stages: one release, every device served, none downgraded

This file joins the scheme, hash-suite, manifest and trust-root models into
the end-to-end scenario that `tools/strokepack/tests/fleet_stages.rs` runs
against the real binary:

* devices hold verify keys of every scheme (Ed25519, hybrid ML-DSA-65,
  hybrid ML-DSA-87, pure ML-DSA-87) and different hash floors;
* the publisher ships one release as several variants (one per scheme and
  suite), and each device takes the one it can verify;
* devices sit at different trust-root versions (some offline), and catch up
  through a chain of rotations;
* each device's manifest state only moves forward.

Signatures are by the trusted key and honest (the `Schemes` model's `edOk`
is "the signature has an Ed25519 part", `pqOk` is true); forgeries are the
`Schemes` and `Trust` models' business, and their theorems are reused here.

**What is proved, in plain words**

1. *Which variant a device takes* (`takes_iff`): its own scheme (or, for an
   Ed25519 device, any scheme with an Ed25519 part), at or above its floor.
2. *A full offer serves a mixed fleet* (`full_offer_serves_everyone`): one
   SHA-512 variant per post-quantum scheme plus Ed25519 covers every device,
   whatever its key and floor.
3. *No device is downgraded by the offer* (`pq_device_takes_only_its_own`,
   `pure_device_takes_only_pure`, `floor_respected`): extra variants in an
   offer never make a device accept a weaker scheme or suite.
4. *Missing variants fail closed* (`uncovered_takes_nothing`): a device
   whose scheme isn't offered takes nothing (the agent reports
   `offer_unsupported`; it never falls back).
5. *Manifest state only moves forward* (`replay_refused`): once a device
   has accepted manifest version `v`, any older version is refused.
6. Concrete checks of all of the above on an eight-device fleet and a
   three-root rotation, by `decide`: offline devices catch up, a gap or a
   thief's root changes nothing, newer devices skip older roots.
-/

namespace Formal.FleetScenario

open Formal.Schemes Formal.Schemes.Scheme Formal.Hashes

/-- A pack variant in an offer: its signature scheme and hash suite. -/
structure Variant where
  scheme : Scheme
  suite : Suite
  deriving DecidableEq, Repr

/-- A device at some stage: the scheme of its verify key and its hash floor. -/
structure Device where
  key : Scheme
  floor : Suite
  deriving DecidableEq, Repr

/-- The device accepts the variant: the signature rule (`Schemes.accepts`)
for an honest signature of the variant's scheme, and the suite at or above
the floor (`Hashes.atLeast`). -/
def takes (d : Device) (v : Variant) : Bool :=
  accepts d.key v.scheme v.scheme.hasEd true && decide (rank d.floor ≤ rank v.suite)

theorem takes_iff (d : Device) (v : Variant) :
    takes d v = true ↔
      (v.scheme = d.key ∨ (d.key = ed25519 ∧ v.scheme ≠ pure87)) ∧
        rank d.floor ≤ rank v.suite := by
  obtain ⟨k, f⟩ := d
  obtain ⟨s, u⟩ := v
  cases k <;> cases s <;> simp [takes, accepts, Scheme.hasEd]

/-- The variants a device can take from an offer. -/
def choices (d : Device) (offer : List Variant) : List Variant :=
  offer.filter (takes d)

/-- One SHA-512 variant per scheme: what a publisher ships to a mixed fleet. -/
def fullOffer : List Variant :=
  [⟨ed25519, .sha512⟩, ⟨hybrid65, .sha512⟩, ⟨hybrid87, .sha512⟩, ⟨pure87, .sha512⟩]

/-- Every device, whatever its key and floor, takes a variant of a full offer. -/
theorem full_offer_serves_everyone (d : Device) : (choices d fullOffer) ≠ [] := by
  obtain ⟨k, f⟩ := d
  cases k <;> cases f <;> decide

/-- A device with a post-quantum key takes only variants of its own scheme,
however many other variants the offer carries. -/
theorem pq_device_takes_only_its_own {d : Device} {v : Variant} {offer : List Variant}
    (hk : d.key.isPq = true) (h : v ∈ choices d offer) : v.scheme = d.key := by
  simp only [choices, List.mem_filter] at h
  exact pq_accepts_only_its_own hk (Bool.and_eq_true_iff.mp h.2).1

/-- A pure ML-DSA-87 device takes only pure ML-DSA-87 variants. -/
theorem pure_device_takes_only_pure {f : Suite} {v : Variant} {offer : List Variant}
    (h : v ∈ choices ⟨pure87, f⟩ offer) : v.scheme = pure87 :=
  pq_device_takes_only_its_own (d := ⟨pure87, f⟩) rfl h

/-- No variant below a device's floor is ever taken. -/
theorem floor_respected {d : Device} {v : Variant} {offer : List Variant}
    (h : v ∈ choices d offer) : atLeast v.suite d.floor := by
  simp only [choices, List.mem_filter, takes, Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.2.2

/-- A post-quantum device whose scheme no variant has takes nothing: it never
falls back to another scheme. -/
theorem uncovered_takes_nothing {d : Device} {offer : List Variant}
    (hk : d.key.isPq = true) (hnone : ∀ v ∈ offer, v.scheme ≠ d.key) :
    choices d offer = [] := by
  rw [List.eq_nil_iff_forall_not_mem]
  intro v hv
  exact hnone v (List.mem_filter.mp hv).1 (pq_device_takes_only_its_own hk hv)

/-! ## Manifest state only moves forward -/

open Formal.Manifest in
/-- After a device accepts manifest version `v`, every older version is
refused, whatever its signature, expiry or clock. -/
theorem replay_refused {sigOk sigOk' : Bool} {st st' : State} {mv v ex c s mv' v' ex' c' s' : ℕ}
    (h : accept sigOk st mv v ex c s = some st') (hv : v' < v) :
    accept sigOk' st' mv' v' ex' c' s' = none := by
  unfold accept at h ⊢
  split_ifs at h with hc
  cases h
  split_ifs with h2
  · obtain ⟨-, -, -, -, hle⟩ := h2
    simp only at hle
    omega
  · rfl

/-! ## A concrete fleet at eight stages -/

/-- Eight devices: every key scheme, SHA-256 and SHA-512 floors. -/
def fleet : List Device :=
  [⟨ed25519, .sha256⟩, ⟨hybrid65, .sha256⟩, ⟨hybrid65, .sha384⟩, ⟨hybrid87, .sha384⟩,
   ⟨hybrid87, .sha512⟩, ⟨pure87, .sha384⟩, ⟨pure87, .sha512⟩, ⟨ed25519, .sha512⟩]

/-- The release shipped in both SHA-384 and SHA-512 for every scheme. -/
def release : List Variant :=
  [ed25519, hybrid65, hybrid87, pure87].flatMap fun s => [⟨s, .sha384⟩, ⟨s, .sha512⟩]

/-- Every device in the fleet is served. -/
example : fleet.all (fun d => !(choices d release).isEmpty) = true := by decide

/-- Every post-quantum device's choices are of its own scheme only. -/
example :
    fleet.all (fun d => !d.key.isPq || (choices d release).all (·.scheme = d.key)) = true := by
  decide

/-- SHA-512-floor devices take only SHA-512 variants. -/
example : fleet.all (fun d => d.floor ≠ .sha512 ||
    (choices d release).all (·.suite = .sha512)) = true := by decide

/-- A release shipped only as hybrid ML-DSA-87 leaves the ML-DSA-65 and pure
devices with nothing (they report `offer_unsupported`), serves the hybrid
ML-DSA-87 and Ed25519 devices, and downgrades no one. -/
example : (fleet.map fun d => !(choices d [⟨hybrid87, .sha512⟩]).isEmpty) =
    [true, false, false, true, true, false, false, true] := by decide

/-- A SHA-256-only release is refused by every device whose floor is higher. -/
example : (fleet.map fun d => !(choices d (fullOffer.map fun v => ⟨v.scheme, .sha256⟩)).isEmpty) =
    [true, true, false, false, false, false, false, false] := by decide

/-! ## Trust roots: devices at versions 1, 2 and 3 -/

open Formal.Trust

/-- Root 1: hybrid ML-DSA-65 keys 1-3; root 2: hybrid ML-DSA-87 keys 4-6;
root 3: pure ML-DSA-87 keys 7-9. Threshold 2 each; one role key per root. -/
def r1 : Root ℕ := ⟨1, 2, [1, 2, 3], [⟨[10], ["app/".toList]⟩]⟩
def r2 : Root ℕ := ⟨2, 2, [4, 5, 6], [⟨[20], ["app/".toList]⟩]⟩
def r3 : Root ℕ := ⟨3, 2, [7, 8, 9], [⟨[30], ["app/".toList]⟩]⟩

/-- Who signed each published root. -/
def signedBy (ks : List ℕ) : ℕ → Bool := fun k => decide (k ∈ ks)
def chain : List (Root ℕ × (ℕ → Bool)) := [(r2, signedBy [1, 2, 4, 5]), (r3, signedBy [4, 5, 7, 8])]

/-- An offline device still on root 1 catches up to root 3. -/
example : (update r1 chain).map Root.version = some 3 := by decide

/-- A device already on root 2 skips root 2 and moves to root 3. -/
example : (update r2 chain).map Root.version = some 3 := by decide

/-- A device on root 3 skips both older roots and stays on root 3. -/
example : (update r3 chain).map Root.version = some 3 := by decide

/-- A gap (root 3 without root 2) is refused for a device on root 1. -/
example : update r1 [(r3, signedBy [4, 5, 7, 8])] = none := by decide

/-- A thief holding one of root 1's keys can't publish a root 2. -/
example : update r1 [(r2, signedBy [1, 4, 5, 6])] = none := by decide

/-- Root 2 signed only by its own new keys (no approval from root 1): refused. -/
example : update r1 [(r2, signedBy [4, 5, 6])] = none := by decide

/-- After the move, only the newest role key signs for `app/`: the role key
of root 1 is no longer a signer. -/
example : signers r3 "app/x".toList = [30] := by decide
example : 10 ∉ signers r3 "app/x".toList := by decide

/-! ## Manifests: one device's state over time -/

open Formal.Manifest

/-- A plausible clock (2027), and manifests that expire a day later. -/
def t0 : ℕ := 1800000000
def day : ℕ := 86400

/-- Version 2 installs on a fresh device... -/
example : (accept true ⟨0, 0⟩ 0 2 (t0 + day) t0 0).map State.version = some 2 := by decide
/-- ...then version 1 is a rollback and refused... -/
example : accept true ⟨2, t0⟩ 0 1 (t0 + day) t0 0 = none := by decide
/-- ...an expired version 3 is refused... -/
example : accept true ⟨2, t0⟩ 0 3 (t0 - 1) t0 0 = none := by decide
/-- ...a version 3 with a bad signature is refused... -/
example : accept false ⟨2, t0⟩ 0 3 (t0 + day) t0 0 = none := by decide
/-- ...a device whose clock was never set (time 0, no floor) refuses
everything (freeze protection)... -/
example : accept true ⟨0, 0⟩ 0 3 (t0 + day) 0 0 = none := by decide
/-- ...but a device that stored a floor keeps refusing a manifest that
expired before it, even with its clock reset to 0. -/
example : accept true ⟨2, t0⟩ 0 3 (t0 - 1) 0 0 = none := by decide
/-- A valid version 3 installs and moves the state forward. -/
example : (accept true ⟨2, t0⟩ 0 3 (t0 + day) t0 0).map State.version = some 3 := by decide

end Formal.FleetScenario
