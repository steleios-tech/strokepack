import Formal.DonutSearch

/-!
# Comparing words with their planes lined up

A word is a list of stroke slopes in `[0, π]`. Two words on planes an angle `Δ` apart score
`A + B cos Δ`. Search uses `Δ = 0`: both words are rotated onto one plane about the sphere's
vertical axis. This file proves what that choice gives, and why the alternatives fail.
-/

namespace StrokepackV2.Alignment

open Real StrokepackV2.Donut StrokepackV2.DonutSearch

/-! ## The rotation -/

/-- Rotation by `α` about the vertical axis. -/
noncomputable def rotate (α : ℝ) (p : ℝ × ℝ × ℝ) : ℝ × ℝ × ℝ :=
  (cos α * p.1 - sin α * p.2.1, sin α * p.1 + cos α * p.2.1, p.2.2)

/-- It moves a stroke to another plane and keeps its slope. -/
theorem rotate_sphere (α φ s : ℝ) : rotate α (sphere φ s) = sphere (φ + α) s := by
  simp only [rotate, sphere, cos_add, sin_add, Prod.mk.injEq]
  exact ⟨by ring, by ring, trivial⟩

/-- It is rigid: every dot product is unchanged. -/
theorem rotate_dot (α : ℝ) (p q : ℝ × ℝ × ℝ) : dot (rotate α p) (rotate α q) = dot p q := by
  simp only [dot, rotate]
  linear_combination (p.1 * q.1 + p.2.1 * q.2.1) * sin_sq_add_cos_sq α

/-! ## The score as a function of the angle -/

variable {n : ℕ}

/-- Total over `n` aligned strokes, the second word's plane turned by `Δ`. -/
noncomputable def score (s s' : Fin n → ℝ) (Δ : ℝ) : ℝ :=
  ∑ i, dot (sphere 0 (s i)) (sphere Δ (s' i))

noncomputable def partA (s s' : Fin n → ℝ) : ℝ := ∑ i, sin (s i) * sin (s' i)
noncomputable def partB (s s' : Fin n → ℝ) : ℝ := ∑ i, cos (s i) * cos (s' i)

/-- The score is `A + B cos Δ`, and the language enters only through `Δ`. -/
theorem score_form (s s' : Fin n → ℝ) (Δ : ℝ) :
    score s s' Δ = partA s s' + partB s s' * cos Δ := by
  simp only [score, partA, partB, dot_from_angles, zero_sub, cos_neg, Finset.sum_mul,
    ← Finset.sum_add_distrib]
  exact Finset.sum_congr rfl fun i _ => by ring

/-- Its derivative is `-B sin Δ`. -/
theorem score_deriv (s s' : Fin n → ℝ) (Δ : ℝ) :
    HasDerivAt (score s s') (-(partB s s' * sin Δ)) Δ := by
  have h := ((hasDerivAt_cos Δ).const_mul (partB s s')).const_add (partA s s')
  rw [mul_neg] at h
  exact h.congr_of_eventuallyEq (Filter.Eventually.of_forall fun t => score_form s s' t)

/-- So the angle stops mattering only at whole half turns: lined up, or mirrored. -/
theorem stationary_iff (s s' : Fin n → ℝ) (hB : partB s s' ≠ 0) (Δ : ℝ) :
    -(partB s s' * sin Δ) = 0 ↔ ∃ k : ℤ, k * π = Δ := by
  rw [neg_eq_zero, mul_eq_zero, or_iff_right hB, sin_eq_zero_iff]

/-- A word against itself scores highest when lined up. -/
theorem same_word_max (s : Fin n → ℝ) (Δ : ℝ) : score s s Δ ≤ score s s 0 := by
  have hB : 0 ≤ partB s s := Finset.sum_nonneg fun i _ => mul_self_nonneg _
  rw [score_form, score_form, cos_zero]
  nlinarith [cos_le_one Δ]

/-- The other stationary angle swaps `/` and `\`: it scores the mirror image. -/
theorem half_turn_mirrors (s s' : Fin n → ℝ) :
    score s s' π = score s (fun i => π - s' i) 0 := by
  rw [score_form, score_form, cos_pi, cos_zero]
  simp only [partA, partB, sin_pi_sub, cos_pi_sub, mul_neg, Finset.sum_neg_distrib]
  ring

/-- Averaging over all angles keeps only `A`, where `/` and `\` look the same. -/
theorem average_loses_slant (s s' : Fin n → ℝ) :
    (∫ Δ in (0 : ℝ)..(2 * π), score s s' Δ) = 2 * π * partA s s' ∧
      partA s (fun i => π - s' i) = partA s s' := by
  constructor
  · simp only [score_form]
    rw [intervalIntegral.integral_add (by simp) (by
      exact (continuous_const.mul continuous_cos).intervalIntegrable _ _),
      intervalIntegral.integral_const_mul, integral_cos]
    simp
  · simp only [partA, sin_pi_sub]

/-! ## Lined up -/

/-- Lined up, only the slopes matter. -/
theorem aligned_form (s s' : Fin n → ℝ) : score s s' 0 = ∑ i, cos (s i - s' i) := by
  simp only [score, dot_same_plane]

/-- Any plane gives the same result, so neither the language nor the list order can. -/
theorem aligned_any_plane (s s' : Fin n → ℝ) (φ : ℝ) :
    ∑ i, dot (sphere φ (s i)) (sphere φ (s' i)) = score s s' 0 := by
  simp only [aligned_form, dot_same_plane]

/-- **The same letters score 1, and only the same letters do**, for words of equal length. -/
theorem aligned_one_iff (hn : 0 < n) (s s' : Fin n → ℝ) (hs : ∀ i, s i ∈ Set.Icc 0 π)
    (hs' : ∀ i, s' i ∈ Set.Icc 0 π) : score s s' 0 / n = 1 ↔ s = s' := by
  have hn' : (n : ℝ) ≠ 0 := by exact_mod_cast hn.ne'
  rw [div_eq_one_iff_eq hn', aligned_form]
  constructor
  · intro h
    have h0 : ∑ i, (1 - cos (s i - s' i)) = 0 := by
      rw [Finset.sum_sub_distrib, h]; simp
    have hz := (Finset.sum_eq_zero_iff_of_nonneg fun i _ => by
      linarith [cos_le_one (s i - s' i)]).mp h0
    funext i
    have hc : cos (s i - s' i) = 1 := by linarith [hz i (Finset.mem_univ i)]
    have := (cos_eq_one_iff_of_lt_of_lt
      (by linarith [(hs i).1, (hs' i).2, pi_pos]) (by linarith [(hs i).2, (hs' i).1, pi_pos])).mp hc
    linarith
  · rintro rfl
    simp

/-! ## The integer comparison -/

/-- **The code's comparison is exact.** With `M` equal strokes and `A` at 45°, a score is
`(2M + A√2) / √len` up to a factor shared by all candidates. The integer test decides the order
of the real values, with no rounding. -/
theorem compare_exact (M A M' A' l l' : ℕ) (hl : 0 < l) (hl' : 0 < l') :
    DonutSearch.nonnegSqrt2
        ((4 * M * M + 2 * A * A) * l' - (4 * M' * M' + 2 * A' * A') * l)
        (4 * M * A * l' - 4 * M' * A' * l) ↔
      (2 * M' + A' * √2) / √(l' : ℝ) ≤ (2 * M + A * √2) / √(l : ℝ) := by
  have h2 : √2 * √2 = 2 := mul_self_sqrt (by norm_num)
  have pl : (0 : ℝ) < l := by exact_mod_cast hl
  have pl' : (0 : ℝ) < l' := by exact_mod_cast hl'
  rw [nonnegSqrt2_iff, compare_squares (by positivity) (by positivity) pl pl',
    ← sub_nonneg (a := (2 * M + A * √2 : ℝ) ^ 2 * l')]
  push_cast
  have key : ((4 * M * M + 2 * A * A) * l' - (4 * M' * M' + 2 * A' * A') * l : ℝ)
      + (4 * M * A * l' - 4 * M' * A' * l) * √2
      = (2 * M + A * √2) ^ 2 * l' - (2 * M' + A' * √2) ^ 2 * l := by
    linear_combination (A' * A' * l - A * A * l' : ℝ) * h2
  rw [key]

end StrokepackV2.Alignment
