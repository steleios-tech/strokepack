module

public import Mathlib

/-!
# Trust roots: key rotation and delegated roles

This file mirrors `tools/strokepack/src/trust.rs`:

| Rust                      | Lean          | What it is                                 |
| ------------------------- | ------------- | ------------------------------------------ |
| `covers`                  | `covers`      | does a role prefix cover a pack name?      |
| `signers_for`             | `signers`     | keys that may sign manifests for a name    |
| `approvals`               | `approvals`   | how many of a root's root keys signed      |
| `check_self`              | `selfOK`      | a root carries its own threshold           |
| `check_successor`         | `successorOK` | root N+1 may replace root N                |
| `update_trust` (main.rs)  | `update`      | move the trusted root through a chain      |
| candidate loop (main.rs)  | `acceptedBy`  | a manifest verifies under one signer       |

Keys are any type with decidable equality. Which keys produced a valid
signature over a given root is an input (`valid : K → Bool`): the signature
scheme itself is assumed, not modelled.

**What is proved, in plain words**

1. *Duplicates can't inflate a threshold* (`approvals_eq_card`): the count
   is the number of distinct approving root keys.
2. *A thief can't rotate* (`thief_cannot_rotate`, `thief_cannot_move`): with
   fewer than the threshold of the trusted root's keys, no new root is
   accepted, through any chain of updates.
3. *The trusted version never goes down* (`update_version_mono`), and every
   root a device moves to was approved by the threshold of the one before
   (`update_approved`).
4. *Roles bound keys* (`accepted_in_role`, `root_keys_never_sign`,
   `revoked_key_ignored`): a manifest is accepted only by a key whose role
   covers the name; root keys never sign manifests; a key dropped from every
   role is no longer a signer.
5. *Prefixes don't leak* (`covers_folder`, `covers_exact`): `planes/` covers
   only names strictly under `planes/`; a prefix without `/` only itself.
-/

@[expose] public section

namespace Formal.Trust

/-! ## Prefixes -/

/-- `p` covers `n`: `p` ends with `/` and `n` is strictly under it, or `n = p`.
Names are lists of characters, as the Rust checks bytes. -/
def covers (p n : List Char) : Prop :=
  if p.getLast? = some '/' then p <+: n ∧ p.length < n.length else n = p

instance (p n : List Char) : Decidable (covers p n) := by
  unfold covers; split <;> infer_instance

/-- A folder prefix covers exactly the names that continue it. -/
theorem covers_folder (dir n : List Char) :
    covers (dir ++ ['/']) n ↔ ∃ rest, rest ≠ [] ∧ n = dir ++ ['/'] ++ rest := by
  simp only [covers, List.getLast?_append, List.getLast?_singleton, Option.some_or]
  constructor
  · rintro ⟨⟨rest, rfl⟩, hl⟩
    refine ⟨rest, ?_, rfl⟩
    rintro rfl; simp at hl
  · rintro ⟨rest, hr, rfl⟩
    refine ⟨⟨rest, rfl⟩, ?_⟩
    have := List.length_pos_of_ne_nil hr
    simp only [List.length_append]
    omega

/-- A prefix that is not a folder covers only the identical name. -/
theorem covers_exact {p n : List Char} (h : p.getLast? ≠ some '/') :
    covers p n ↔ n = p := by
  simp [covers, h]

example : covers "planes/".toList "planes/ka".toList := by decide
example : ¬ covers "planes/".toList "planesX".toList := by decide
example : ¬ covers "planes/".toList "planes/".toList := by decide
example : ¬ covers "cfg".toList "cfg/x".toList := by decide

/-! ## Roots -/

variable {K : Type}

structure Role (K : Type) where
  keys : List K
  prefixes : List (List Char)

structure Root (K : Type) where
  version : ℕ
  threshold : ℕ
  rootKeys : List K
  roles : List (Role K)

/-- The structural rules `Root::validate` enforces that the proofs use. -/
structure Root.Valid (r : Root K) : Prop where
  threshold_pos : 1 ≤ r.threshold
  threshold_le : r.threshold ≤ r.rootKeys.length
  nodup : r.rootKeys.Nodup
  /-- A root key is never also a role key. -/
  disjoint : ∀ role ∈ r.roles, ∀ k ∈ role.keys, k ∉ r.rootKeys

/-- How many of `by`'s root keys produced a valid signature. -/
def approvals (by_ : Root K) (valid : K → Bool) : ℕ :=
  (by_.rootKeys.filter valid).length

/-- The root is approved by the threshold of its own root keys. -/
def selfOK (r : Root K) (valid : K → Bool) : Prop :=
  r.threshold ≤ approvals r valid

/-- `next` (with the keys that signed it) may replace `cur`. -/
def successorOK (cur next : Root K) (valid : K → Bool) : Prop :=
  next.version = cur.version + 1 ∧
    cur.threshold ≤ approvals cur valid ∧ selfOK next valid

instance (cur next : Root K) (valid : K → Bool) : Decidable (successorOK cur next valid) := by
  unfold successorOK selfOK; infer_instance

/-! ## 1. Duplicates can't inflate a threshold -/

/-- With distinct root keys, the count is the number of distinct approving keys. -/
theorem approvals_eq_card [DecidableEq K] (r : Root K) (h : r.rootKeys.Nodup) (valid : K → Bool) :
    approvals r valid = (r.rootKeys.toFinset.filter (fun k => valid k)).card := by
  unfold approvals
  rw [← List.toFinset_filter, List.toFinset_card_of_nodup (h.filter _)]

/-! ## 2. A thief can't rotate -/

/-- Keys that signed lie in a set `C` (what a thief holds): the count is at
most how many of the root keys are in `C`. -/
lemma approvals_le_stolen (r : Root K) (valid : K → Bool) (C : K → Prop) [DecidablePred C]
    (hC : ∀ k, valid k → C k) :
    approvals r valid ≤ (r.rootKeys.filter (fun k => decide (C k))).length := by
  unfold approvals
  apply List.Sublist.length_le
  apply List.monotone_filter_right
  intro k hk
  simpa using hC k hk

/-- A thief holding fewer than the threshold of the trusted root's keys
(and only those keys sign) can't get any new root accepted. -/
theorem thief_cannot_rotate (cur next : Root K) (valid : K → Bool)
    (C : K → Prop) [DecidablePred C]
    (hfew : (cur.rootKeys.filter (fun k => decide (C k))).length < cur.threshold)
    (hC : ∀ k, valid k → C k) : ¬ successorOK cur next valid := by
  rintro ⟨_, happ, _⟩
  have := approvals_le_stolen cur valid C hC
  omega

/-! ## 3. Moving through a chain -/

/-- One step of `update_trust`: roots not newer are skipped; a newer one
must be a valid successor, else the whole update fails. -/
def step (cur : Root K) (next : Root K × (K → Bool)) : Option (Root K) :=
  if next.1.version ≤ cur.version then some cur
  else if successorOK cur next.1 next.2 then some next.1 else none

/-- `update_trust`: every step must pass; nothing changes otherwise. -/
def update (cur : Root K) : List (Root K × (K → Bool)) → Option (Root K)
  | [] => some cur
  | n :: ns => (step cur n).bind (fun r => update r ns)

/-- The trusted version never goes down. -/
theorem update_version_mono (cur : Root K) (ns : List (Root K × (K → Bool))) (r : Root K)
    (h : update cur ns = some r) : cur.version ≤ r.version := by
  induction ns generalizing cur with
  | nil => cases h; rfl
  | cons n ns ih =>
    simp only [update, Option.bind_eq_some_iff] at h
    obtain ⟨mid, hs, hr⟩ := h
    have := ih mid hr
    unfold step at hs
    split_ifs at hs with h1 h2
    · cases hs; exact this
    · cases hs; exact le_trans (by have := h2.1; omega) this

/-- Every root a device moves to was approved by the threshold of the root
it trusted just before (and by its own). -/
theorem update_approved (cur : Root K) (n : Root K × (K → Bool)) (r : Root K)
    (h : step cur n = some r) (hne : r ≠ cur) : r = n.1 ∧ successorOK cur n.1 n.2 := by
  unfold step at h
  split_ifs at h with h1 h2
  · cases h; exact absurd rfl hne
  · cases h; exact ⟨rfl, h2⟩

/-- A thief with fewer than the threshold of the trusted root's keys can't
move the device at all, through any chain they present. -/
theorem thief_cannot_move (cur : Root K) (ns : List (Root K × (K → Bool)))
    (C : K → Prop) [DecidablePred C]
    (hfew : (cur.rootKeys.filter (fun k => decide (C k))).length < cur.threshold)
    (hC : ∀ n ∈ ns, ∀ k, n.2 k → C k) (r : Root K) (h : update cur ns = some r) :
    r = cur := by
  induction ns generalizing cur with
  | nil => simpa [update] using h.symm
  | cons n ns ih =>
    simp only [update, Option.bind_eq_some_iff] at h
    obtain ⟨mid, hs, hr⟩ := h
    unfold step at hs
    split_ifs at hs with h1 h2
    · cases hs
      exact ih cur hfew (fun n' hn' => hC n' (List.mem_cons_of_mem _ hn')) hr
    · exact absurd h2 (thief_cannot_rotate _ _ _ C hfew (hC n (by simp)))

/-! ## 4. Roles bound keys -/

/-- The keys whose roles cover `name` (`signers_for`). -/
def signers (r : Root K) (name : List Char) : List K :=
  (r.roles.filter (fun role => role.prefixes.any (fun p => decide (covers p name)))).flatMap
    Role.keys

/-- A manifest is accepted if it verifies under one of the signers
(`sigOK k`: the manifest's signature verifies with key `k`). -/
def acceptedBy (r : Root K) (name : List Char) (sigOK : K → Bool) : Prop :=
  ∃ k ∈ signers r name, sigOK k

theorem mem_signers {r : Root K} {name : List Char} {k : K} :
    k ∈ signers r name ↔
      ∃ role ∈ r.roles, k ∈ role.keys ∧ ∃ p ∈ role.prefixes, covers p name := by
  simp only [signers, List.mem_flatMap, List.mem_filter, List.any_eq_true, decide_eq_true_eq]
  constructor
  · rintro ⟨role, ⟨hr, p, hp, hc⟩, hk⟩; exact ⟨role, hr, hk, p, hp, hc⟩
  · rintro ⟨role, hr, hk, p, hp, hc⟩; exact ⟨role, ⟨hr, p, hp, hc⟩, hk⟩

/-- An accepted manifest was signed by a key whose role covers the name. -/
theorem accepted_in_role {r : Root K} {name : List Char} {sigOK : K → Bool}
    (h : acceptedBy r name sigOK) :
    ∃ k, sigOK k ∧
      ∃ role ∈ r.roles, k ∈ role.keys ∧ ∃ p ∈ role.prefixes, covers p name := by
  obtain ⟨k, hk, hs⟩ := h
  exact ⟨k, hs, mem_signers.mp hk⟩

/-- Root keys never sign manifests: none is ever a signer. -/
theorem root_keys_never_sign {r : Root K} (hv : r.Valid) (name : List Char) {k : K}
    (hk : k ∈ r.rootKeys) : k ∉ signers r name := by
  intro hs
  obtain ⟨role, hr, hkr, _⟩ := mem_signers.mp hs
  exact hv.disjoint role hr k hkr hk

/-- A key in no role of the trusted root (e.g. revoked by a rotation) is
never a signer, for any name. -/
theorem revoked_key_ignored {r : Root K} {k : K} (hk : ∀ role ∈ r.roles, k ∉ role.keys)
    (name : List Char) : k ∉ signers r name := by
  intro hs
  obtain ⟨role, hr, hkr, _⟩ := mem_signers.mp hs
  exact hk role hr hkr

end Formal.Trust
