import Mathlib
import Formal.Proofs

/-!
# Hilbert-ordered blocks: skipping a block never changes the results

`FlatWordIndex.nearest` with block bounds (src/services/flat/BlockBounds.ts)
skips a whole block of words when the block's bound is strictly worse than
the current k-th best. This file proves that is exact:

1. **The bound is sound** (`bound_val_ge`): at each aligned position the
   bound takes the best kernel value of any character the block has there,
   so a word of the same length never scores higher than the bound.
2. **Skipping agrees with the scan** (`skip_implies_scan_rejects`): if the
   exact integer comparison (`Score.atLeast`, proved equal to the real-number
   order in `atLeast_iff`) says the bound is strictly worse than the k-th
   best, it says the same of every word in the block, so the linear scan
   would reject each of them too.
3. **Rejected words don't matter** (`not_inTop_of_k_better`, `inTop_erase`):
   with any total order on words (score, then code point), a word strictly
   worse than k others is not among the k best, and removing it leaves
   exactly the same k best.

The block order (Hilbert or any other) does not appear in any statement: it
only changes how many blocks get skipped, never which words are returned.
That the heap in `TopK` computes the k best is tested, not proved here.
-/

namespace Formal.Blocks

open Formal

/-! ## 1. The bound is sound -/

/-- Real value of an (equal, 45°-apart) stroke-pair count: 2M + A·√2. -/
noncomputable def kv (p : ℕ × ℕ) : ℝ := 2 * p.1 + p.2 * Real.sqrt 2

/-- Summing per-position counts. -/
def total (ps : List (ℕ × ℕ)) : ℕ × ℕ := ((ps.map Prod.fst).sum, (ps.map Prod.snd).sum)

lemma kv_total : ∀ ps : List (ℕ × ℕ), kv (total ps) = (ps.map kv).sum
  | [] => by simp [kv, total]
  | p :: ps => by
    have ih := kv_total ps
    simp only [kv, total, List.map_cons, List.sum_cons, Nat.cast_add] at ih ⊢
    rw [← ih]
    ring

/-- Position by position no larger means no larger in total. -/
theorem total_le {ws bs : List (ℕ × ℕ)} (h : List.Forall₂ (fun w b => kv w ≤ kv b) ws bs) :
    kv (total ws) ≤ kv (total bs) := by
  rw [kv_total, kv_total]
  induction h with
  | nil => simp
  | cons hab _ ih => simp only [List.map_cons, List.sum_cons]; linarith

/-- At each position the bound is the best kernel value over the characters
the block holds there (`best`), and the word's character is one of them. -/
theorem word_le_bound {ι : Type*} (chars : List ι) (sets : List (Finset ι))
    (kernel : List (ι → ℕ × ℕ)) (best : List (ℕ × ℕ))
    (hmem : List.Forall₂ (· ∈ ·) chars sets)
    (hbest : List.Forall₂ (fun (s : Finset ι) (kb : (ι → ℕ × ℕ) × (ℕ × ℕ)) =>
      ∀ c ∈ s, kv (kb.1 c) ≤ kv kb.2) sets (kernel.zip best))
    (hlen : kernel.length = chars.length) (hblen : best.length = chars.length) :
    kv (total ((chars.zip kernel).map fun ck => ck.2 ck.1)) ≤ kv (total best) := by
  apply total_le
  induction hmem generalizing kernel best with
  | nil =>
    have : best = [] := List.length_eq_zero_iff.mp (by simpa using hblen)
    subst this; simp
  | @cons c s cs ss hc _ ih =>
    cases kernel with
    | nil => simp at hlen
    | cons k ks =>
      cases best with
      | nil => simp at hblen
      | cons b bs =>
        simp only [List.zip_cons_cons] at hbest
        cases hbest with
        | cons h1 h2 =>
          simp only [List.zip_cons_cons, List.map_cons]
          exact List.Forall₂.cons (h1 c hc)
            (ih ks bs h2 (by simpa using hlen) (by simpa using hblen))

/-- The exact score's real value is kv / √len. -/
lemma val_eq (s : Score) : s.val = kv (s.m, s.a) / Real.sqrt s.len := by
  simp [Score.val, kv]

/-- A word with no more aligned value than the bound, and the bound's
length, scores no higher than the bound. -/
theorem bound_val_ge {w b : Score} (hlen : w.len = b.len)
    (hkv : kv (w.m, w.a) ≤ kv (b.m, b.a)) : w.val ≤ b.val := by
  rw [val_eq, val_eq, hlen]
  exact div_le_div_of_nonneg_right hkv (Real.sqrt_nonneg _)

/-! ## 2. Skipping agrees with the linear scan -/

/-- `compareScores(bound, worst) > 0` is `bound.atLeast worst = false`. If so,
every word the bound covers is also strictly worse than the k-th best, which
is exactly when the linear scan rejects it. -/
theorem skip_implies_scan_rejects {w b worst : Score} (hw : 0 < w.len) (hk : 0 < worst.len)
    (hlen : w.len = b.len) (hkv : kv (w.m, w.a) ≤ kv (b.m, b.a))
    (hskip : b.atLeast worst = false) : w.atLeast worst = false := by
  have hb : 0 < b.len := hlen ▸ hw
  have h1 : ¬ worst.val ≤ b.val := by
    rw [← atLeast_iff b worst hb hk]; simp [hskip]
  have h2 : w.val ≤ b.val := bound_val_ge hlen hkv
  have h3 : ¬ worst.val ≤ w.val := fun h => h1 (le_trans h h2)
  rw [← Bool.not_eq_true, atLeast_iff w worst hw hk]
  exact h3

/-! ## 3. Words worse than k others are never among the k best -/

section TopK

variable {α K : Type*} [LinearOrder K] [DecidableEq α] (f : α → K)

/-- The words of `S` ranked strictly ahead of `x` (smaller key = better). -/
def ahead (S : Finset α) (x : α) : Finset α := S.filter fun y => f y < f x

/-- The k best of `S`: fewer than `k` words ahead. With an injective key (no
two words rank equal, as with score then code point) this is exactly the
first `k` of the sorted list; the theorems below hold for any key. -/
def inTop (S : Finset α) (k : ℕ) (x : α) : Prop := x ∈ S ∧ (ahead f S x).card < k

omit [DecidableEq α] in
/-- A word with `k` words strictly ahead of it is not among the k best. -/
theorem not_inTop_of_k_better {S T : Finset α} {k : ℕ} {x : α} (hT : T ⊆ S)
    (hc : k ≤ T.card) (hb : ∀ y ∈ T, f y < f x) : ¬ inTop f S k x := by
  rintro ⟨_, hlt⟩
  have : T ⊆ ahead f S x := fun y hy => Finset.mem_filter.mpr ⟨hT hy, hb y hy⟩
  have := Finset.card_le_card this
  omega

/-- Removing a word that is not among the k best leaves the k best unchanged. -/
theorem inTop_erase {S : Finset α} {k : ℕ} {x y : α}
    (hx : ¬ inTop f S k x) (hy : y ≠ x) : inTop f (S.erase x) k y ↔ inTop f S k y := by
  by_cases hxS' : x ∉ S
  · rw [Finset.erase_eq_of_notMem hxS']
  have hxS : x ∈ S := not_not.mp hxS'
  have hmem : y ∈ S.erase x ↔ y ∈ S := by simp [hy]
  have hahead : ahead f (S.erase x) y = (ahead f S y).erase x := by
    ext z; simp [ahead, and_assoc]
  unfold inTop
  rw [hmem, hahead]
  by_cases hxy : f x < f y
  · have hxa : x ∈ ahead f S y := Finset.mem_filter.mpr ⟨hxS, hxy⟩
    rw [Finset.card_erase_of_mem hxa]
    constructor
    · rintro ⟨hyS, hc⟩
      refine ⟨hyS, ?_⟩
      -- if y had exactly k ahead, x would have fewer than k: x would be in the top
      by_contra hge
      replace hge := not_lt.mp hge
      apply hx
      refine ⟨hxS, ?_⟩
      have hsub : ahead f S x ⊆ (ahead f S y).erase x := by
        intro z hz
        obtain ⟨hzS, hzx⟩ := Finset.mem_filter.mp hz
        exact Finset.mem_erase.mpr ⟨ne_of_lt hzx |> fun h => fun e => h (by rw [e]),
          Finset.mem_filter.mpr ⟨hzS, lt_trans hzx hxy⟩⟩
      have := Finset.card_le_card hsub
      rw [Finset.card_erase_of_mem hxa] at this
      omega
    · rintro ⟨hyS, hc⟩; exact ⟨hyS, by omega⟩
  · have hxa : x ∉ ahead f S y := fun h => hxy (Finset.mem_filter.mp h).2
    rw [Finset.erase_eq_of_notMem hxa]

/-- Removing a whole set of such words (a skipped block) leaves the k best
unchanged too: each word in it is strictly worse than k words kept. -/
theorem inTop_sdiff {S B : Finset α} {k : ℕ}
    (hB : ∀ x ∈ B, ¬ inTop f S k x) {y : α} (hy : y ∉ B) :
    inTop f (S \ B) k y ↔ inTop f S k y := by
  induction B using Finset.induction_on generalizing y with
  | empty => simp
  | @insert x B hxB ih =>
    have hB' : ∀ z ∈ B, ¬ inTop f S k z := fun z hz => hB z (Finset.mem_insert_of_mem hz)
    have hyx : y ≠ x := fun h => hy (h ▸ Finset.mem_insert_self x B)
    have hyB : y ∉ B := fun h => hy (Finset.mem_insert_of_mem h)
    rw [Finset.sdiff_insert]
    have hx : ¬ inTop f (S \ B) k x := fun h =>
      hB x (Finset.mem_insert_self x B) ((ih hB' hxB).mp h)
    rw [inTop_erase f hx hyx]
    exact ih hB' hyB

end TopK

end Formal.Blocks
