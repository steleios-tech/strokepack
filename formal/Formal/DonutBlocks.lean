import Formal.Alignment
import Formal.Blocks

/-!
# Skipping blocks of the word index

`src/services/donut/DonutBlocks.ts` gives each block of words a score that none of them can beat,
and a search skips the block when that score is worse than the worst of the `k` results it holds.
This file proves that the results stay the same. `Formal/Blocks.lean` proves the general facts about
the `k` best; here they are joined to the integer comparison the word index uses.

Nothing here depends on the order of the words, so the Hilbert order can only affect speed. That the
TypeScript matches this model is covered by tests, not proved.
-/

namespace StrokepackV2.DonutBlocks

open Real Formal.Blocks

/-- A score up to a factor shared by all candidates: `M` equal strokes, `A` at 45°, length `l`. -/
noncomputable def value (M A l : ℕ) : ℝ := (2 * M + A * √2) / √(l : ℝ)

/-- The block's counts come from the best pair at each position, so no word of the same length has
a better score. `chars` are the word's characters and `sets` the block's, position by position. -/
theorem word_le_block {ι : Type*} (chars : List ι) (sets : List (Finset ι))
    (pairs : List (ι → ℕ × ℕ)) (best : List (ℕ × ℕ)) (l : ℕ)
    (hmem : List.Forall₂ (· ∈ ·) chars sets)
    (hbest : List.Forall₂ (fun (s : Finset ι) (pb : (ι → ℕ × ℕ) × (ℕ × ℕ)) =>
      ∀ c ∈ s, kv (pb.1 c) ≤ kv pb.2) sets (pairs.zip best))
    (hp : pairs.length = chars.length) (hb : best.length = chars.length) :
    let word := total ((chars.zip pairs).map fun cp => cp.2 cp.1)
    value word.1 word.2 l ≤ value (total best).1 (total best).2 l := by
  have h := word_le_bound chars sets pairs best hmem hbest hp hb
  simp only [kv] at h
  exact div_le_div_of_nonneg_right h (sqrt_nonneg _)

/-- The integer test that skips a block is exactly "its score is worse than the worst held". -/
theorem skip_iff (M A M' A' l l' : ℕ) (hl : 0 < l) (hl' : 0 < l') :
    ¬ DonutSearch.nonnegSqrt2
        ((4 * M * M + 2 * A * A) * l' - (4 * M' * M' + 2 * A' * A') * l)
        (4 * M * A * l' - 4 * M' * A' * l) ↔
      value M A l < value M' A' l' := by
  rw [Alignment.compare_exact M A M' A' l l' hl hl', not_le]
  rfl

/-- **Skipping a block leaves the `k` best unchanged.** `f` is the full ranking, smaller first, with
any rule for ties (`hf`: a higher score always comes first). `T` is the `k` words held. -/
theorem skip_exact {α K : Type*} [LinearOrder K] [DecidableEq α] (f : α → K) (v : α → ℝ)
    (hf : ∀ x y, v x < v y → f y < f x) {S B T : Finset α} {k : ℕ} {bound worst : ℝ}
    (hbound : ∀ x ∈ B, v x ≤ bound) (hT : T ⊆ S) (hk : k ≤ T.card)
    (hworst : ∀ y ∈ T, worst ≤ v y) (hskip : bound < worst) {y : α} (hy : y ∉ B) :
    inTop f (S \ B) k y ↔ inTop f S k y :=
  inTop_sdiff f (fun x hx => not_inTop_of_k_better f hT hk fun t ht =>
    hf x t ((hbound x hx).trans_lt (hskip.trans_le (hworst t ht)))) hy

end StrokepackV2.DonutBlocks
