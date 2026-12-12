module

public import Mathlib

/-!
# Merkle manifests

This file mirrors `tools/strokepack/src/merkle.rs` one function at a time:

| Rust            | Lean         | What it is                                                |
| --------------- | ------------ | --------------------------------------------------------- |
| `split`         | `split`      | where a tree of `n` leaves divides: largest power of 2 < n |
| `root`          | `root`       | the tree's hash (RFC 6962)                                |
| `path`          | `path`       | the sibling hashes from leaf `i` up to the root           |
| `verify_path`   | `verify`     | rebuild the root from a leaf and its siblings             |

The hash functions are left abstract: `leaf : Entry → Digest` and
`node : Digest → Digest → Digest` (SHA-256 with the 0x00 / 0x01 prefixes in
Rust). The only thing assumed about them is that they have no collisions,
and only where a theorem says so.

**What is proved, in plain words**

1. *Every honest proof verifies* (`verify_complete`): for every entry the
   publisher lists, the path it builds rebuilds the root.
2. *A proof can't lie* (`verify_sound`): if a leaf and some siblings rebuild
   the signed root, then the index is in range, the leaf is exactly the
   publisher's leaf at that index, and the siblings are exactly the
   publisher's path — there is no other proof that works.
3. *So a device gets the publisher's entry* (`proof_gives_listed_entry`):
   with collision-free leaf hashing too, the entry in an accepted proof is
   the entry the publisher put at that position of the signed list.

The signature over the root, expiry, version and the pack-hash check are
covered in `Formal/Manifest.lean`; together they say a device installs only
a pack the publisher listed, under its name, without seeing anyone else's
entries.
-/

@[expose] public section

namespace Formal.Merkle

/-! ## Where a tree splits -/

/-- The largest power of two strictly below `n` (for `n ≥ 2`). In Rust:
`1 << (usize::BITS - 1 - (n - 1).leading_zeros())`. -/
def split (n : ℕ) : ℕ := 2 ^ Nat.log 2 (n - 1)

theorem split_pos (n : ℕ) : 0 < split n := by
  unfold split; positivity

theorem split_lt {n : ℕ} (h : 2 ≤ n) : split n < n := by
  unfold split
  have := Nat.pow_log_le_self 2 (show n - 1 ≠ 0 by omega)
  omega

-- The same values as the Rust test `split_is_the_largest_power_of_two_below`.
example : split 2 = 1 := by decide
example : split 3 = 2 := by decide
example : split 5 = 4 := by decide
example : split 9 = 8 := by decide
example : split 1024 = 512 := by decide
example : split 1025 = 1024 := by decide

section Tree

variable {E D : Type} (leaf : E → D) (node : D → D → D)

/-! ## The tree, its paths, and the device's check -/

/-- The root of the tree over `l` (`none` for no entries). A single entry is
its own leaf; otherwise the left part takes the first `split n` entries. -/
def root (l : List E) : Option D :=
  if _h : l.length ≤ 1 then l.head?.map leaf
  else
    match root (l.take (split l.length)), root (l.drop (split l.length)) with
    | some a, some b => some (node a b)
    | _, _ => none
termination_by l.length
decreasing_by
  · simp only [List.length_take]; have := split_lt (n := l.length) (by omega); omega
  · simp only [List.length_drop]; have := split_pos l.length; omega

/-- The publisher's proof for entry `i`: the sibling hashes from the leaf up
to the root (the last one is the sibling at the top). -/
def path (i : ℕ) (l : List E) : Option (List D) :=
  if _h : l.length ≤ 1 then (if i = 0 ∧ l.length = 1 then some [] else none)
  else if i < split l.length then
    match path i (l.take (split l.length)), root leaf node (l.drop (split l.length)) with
    | some p, some s => some (p ++ [s])
    | _, _ => none
  else
    match path (i - split l.length) (l.drop (split l.length)),
      root leaf node (l.take (split l.length)) with
    | some p, some s => some (p ++ [s])
    | _, _ => none
termination_by l.length
decreasing_by
  · simp only [List.length_take]; have := split_lt (n := l.length) (by omega); omega
  · simp only [List.length_drop]; have := split_pos l.length; omega

/-- The device's check: rebuild the root from leaf hash `x` at position `i`
of `n`, using the siblings `p` (leaf up). `none` if `i` is out of range or
`p` has the wrong length. -/
def verify (i n : ℕ) (x : D) (p : List D) : Option D :=
  if n = 0 then none
  else if n = 1 then (if i = 0 ∧ p = [] then some x else none)
  else
    match p.getLast? with
    | none => none
    | some s =>
      if i < split n then (verify i (split n) x p.dropLast).map (node · s)
      else if i < n then (verify (i - split n) (n - split n) x p.dropLast).map (node s ·)
      else none
termination_by n
decreasing_by
  · exact split_lt (by omega)
  · have := split_pos n; omega

/-! ## Facts used below -/

/-- With two or more entries, the root is the node over the two halves' roots. -/
lemma root_two {l : List E} (h : 2 ≤ l.length) :
    root leaf node l =
      match root leaf node (l.take (split l.length)),
        root leaf node (l.drop (split l.length)) with
      | some a, some b => some (node a b)
      | _, _ => none := by
  rw [root, dite_eq_right (by omega)]

/-- A non-empty list always has a root. -/
theorem root_isSome (l : List E) (hne : l ≠ []) : ∃ r, root leaf node l = some r := by
  by_cases h1 : l.length ≤ 1
  · rw [root, dite_eq_left h1]
    cases l with
    | nil => exact absurd rfl hne
    | cons e _ => exact ⟨leaf e, rfl⟩
  · have hk := split_lt (n := l.length) (by omega)
    have hk0 := split_pos l.length
    obtain ⟨a, ha⟩ := root_isSome (l.take (split l.length))
      (List.ne_nil_of_length_pos (by simp; omega))
    obtain ⟨b, hb⟩ := root_isSome (l.drop (split l.length))
      (List.ne_nil_of_length_pos (by simp; omega))
    exact ⟨node a b, by rw [root_two leaf node (by omega), ha, hb]⟩
termination_by l.length
decreasing_by all_goals (simp only [List.length_take, List.length_drop]; omega)

/-- A list of siblings splits into all-but-the-top and the top one. -/
lemma eq_dropLast_append {p : List D} {s : D} (h : p.getLast? = some s) :
    p = p.dropLast ++ [s] :=
  (List.dropLast_append_getLast? s h).symm

/-! ## 1. Every honest proof verifies -/

/-- For every entry `i` of a list, the publisher's path exists and the
device's check rebuilds exactly the root from the entry's leaf. -/
theorem verify_complete (l : List E) (i : ℕ) (hi : i < l.length) :
    ∃ p, path leaf node i l = some p ∧
      verify node i l.length (leaf l[i]) p = root leaf node l := by
  by_cases h1 : l.length ≤ 1
  · -- one entry: the proof is empty and the root is the leaf
    obtain ⟨e, rfl⟩ : ∃ e, l = [e] := List.length_eq_one_iff.mp (by omega)
    obtain rfl : i = 0 := by simp at hi; omega
    refine ⟨[], by rw [path, dite_eq_left h1, ite_eq_left ⟨rfl, rfl⟩], ?_⟩
    rw [verify, ite_eq_right (by simp), ite_eq_left (by simp), ite_eq_left ⟨rfl, rfl⟩,
      root, dite_eq_left h1]
    rfl
  · -- two or more: prove it for the half holding `i`, then add the other half's root
    set k := split l.length with hkdef
    have hk : k < l.length := split_lt (by omega)
    have hk0 : 0 < k := split_pos l.length
    obtain ⟨a, ha⟩ := root_isSome leaf node (l.take k)
      (List.ne_nil_of_length_pos (by simp; omega))
    obtain ⟨b, hb⟩ := root_isSome leaf node (l.drop k)
      (List.ne_nil_of_length_pos (by simp; omega))
    have hroot : root leaf node l = some (node a b) := by
      rw [root_two leaf node (by omega), ← hkdef, ha, hb]
    by_cases hik : i < k
    · -- `i` is on the left: its sibling at the top is the right root `b`
      obtain ⟨p, hp, hv⟩ := verify_complete (l.take k) i (by simp; omega)
      have hl : (l.take k).length = k := by simp; omega
      have he : l[i] = (l.take k)[i]'(by omega) := by simp
      rw [← he, hl, ha] at hv
      refine ⟨p ++ [b], by rw [path, dite_eq_right h1, ← hkdef, ite_eq_left hik, hp, hb], ?_⟩
      rw [verify, ite_eq_right (by omega), ite_eq_right (by omega), hroot]
      simp only [List.getLast?_concat, ← hkdef, hik, ↓reduceIte, List.dropLast_concat, hv]
      rfl
    · -- `i` is on the right: its sibling at the top is the left root `a`
      obtain ⟨p, hp, hv⟩ := verify_complete (l.drop k) (i - k) (by simp; omega)
      have hl : (l.drop k).length = l.length - k := by simp
      have he : l[i] = (l.drop k)[i - k]'(by omega) := by
        rw [List.getElem_drop]; congr 1; omega
      rw [← he, hl, hb] at hv
      refine ⟨p ++ [a], by rw [path, dite_eq_right h1, ← hkdef, ite_eq_right hik, hp, ha], ?_⟩
      rw [verify, ite_eq_right (by omega), ite_eq_right (by omega), hroot]
      simp only [List.getLast?_concat, ← hkdef, hik, hi, ↓reduceIte, List.dropLast_concat, hv]
      rfl
termination_by l.length
decreasing_by all_goals (simp only [List.length_take, List.length_drop]; omega)

/-! ## 2. A proof can't lie -/

/-- If node hashing has no collisions and a leaf `x` with siblings `p`
rebuilds the root of `l`, then the index is in range, `x` is exactly the
publisher's leaf at that index, and `p` is exactly the publisher's path. -/
theorem verify_sound (hnode : ∀ a b c d, node a b = node c d → a = c ∧ b = d)
    (l : List E) (i : ℕ) (x : D) (p : List D) (r : D)
    (hv : verify node i l.length x p = some r) (hr : root leaf node l = some r) :
    ∃ hi : i < l.length, x = leaf l[i] ∧ path leaf node i l = some p := by
  by_cases h0 : l.length = 0
  · rw [verify, ite_eq_left h0] at hv; cases hv
  by_cases h1 : l.length = 1
  · -- one entry: only `i = 0` with no siblings passes, and then `x` is the root
    obtain ⟨e, rfl⟩ : ∃ e, l = [e] := List.length_eq_one_iff.mp h1
    rw [verify, ite_eq_right h0, ite_eq_left h1] at hv
    split_ifs at hv with hc
    obtain ⟨rfl, rfl⟩ := hc
    rw [root, dite_eq_left (by simp)] at hr
    simp only [List.head?_cons, Option.map_some, Option.some.injEq] at hr hv
    exact ⟨by simp, by simp [← hv, hr],
      by rw [path, dite_eq_left (by simp), ite_eq_left ⟨rfl, rfl⟩]⟩
  · -- two or more: the top node is (left root, right root); with no collisions
    -- the device's top node must be that same pair, so recurse into that half
    set k := split l.length with hkdef
    have hk : k < l.length := split_lt (by omega)
    have hk0 : 0 < k := split_pos l.length
    obtain ⟨a, ha⟩ := root_isSome leaf node (l.take k)
      (List.ne_nil_of_length_pos (by simp; omega))
    obtain ⟨b, hb⟩ := root_isSome leaf node (l.drop k)
      (List.ne_nil_of_length_pos (by simp; omega))
    rw [root_two leaf node (by omega), ← hkdef, ha, hb] at hr
    cases hr
    rw [verify, ite_eq_right h0, ite_eq_right h1] at hv
    cases hs : p.getLast? with
    | none => rw [hs] at hv; cases hv
    | some s =>
      rw [hs] at hv
      simp only [← hkdef] at hv
      have hp := eq_dropLast_append hs
      by_cases hik : i < k
      · rw [ite_eq_left hik, Option.map_eq_some_iff] at hv
        obtain ⟨a', hv', he⟩ := hv
        obtain ⟨rfl, rfl⟩ := hnode _ _ _ _ he
        have hl : (l.take k).length = k := by simp; omega
        obtain ⟨_, hx, hpath⟩ := verify_sound hnode (l.take k) i x p.dropLast a'
          (by rw [hl]; exact hv') ha
        refine ⟨by omega, by rw [hx]; simp, ?_⟩
        rw [path, dite_eq_right (by omega), ← hkdef, ite_eq_left hik, hpath, hb]
        exact congrArg some hp.symm
      · rw [ite_eq_right hik] at hv
        split_ifs at hv with hin
        rw [Option.map_eq_some_iff] at hv
        obtain ⟨b', hv', he⟩ := hv
        obtain ⟨rfl, rfl⟩ := hnode _ _ _ _ he
        have hl : (l.drop k).length = l.length - k := by simp
        obtain ⟨_, hx, hpath⟩ := verify_sound hnode (l.drop k) (i - k) x p.dropLast b'
          (by rw [hl]; exact hv') hb
        refine ⟨hin, by rw [hx, List.getElem_drop]; congr 2; omega, ?_⟩
        rw [path, dite_eq_right (by omega), ← hkdef, ite_eq_right hik, hpath, ha]
        exact congrArg some hp.symm
termination_by l.length
decreasing_by all_goals (simp only [List.length_take, List.length_drop]; omega)

/-! ## 3. So a device gets the publisher's entry -/

/-- With collision-free leaf and node hashing: the entry `e` in a proof that
rebuilds the signed root is exactly the publisher's entry at index `i`. -/
theorem proof_gives_listed_entry (hleaf : Function.Injective leaf)
    (hnode : ∀ a b c d, node a b = node c d → a = c ∧ b = d)
    {l : List E} {i : ℕ} {e : E} {p : List D} {r : D}
    (hv : verify node i l.length (leaf e) p = some r) (hr : root leaf node l = some r) :
    ∃ hi : i < l.length, e = l[i] := by
  obtain ⟨hi, hx, _⟩ := verify_sound leaf node hnode l i (leaf e) p r hv hr
  exact ⟨hi, hleaf hx⟩

end Tree

end Formal.Merkle
