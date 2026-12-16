import Formal.Donut

/-!
# Integer donut search

How stroke pairs score on any two planes, and the integer tests behind
`src/services/donut/DonutKernel.ts`, over exact reals. `Formal/Alignment.lean` builds on this. That
the TypeScript matches this model is covered by tests, not proved.
-/

namespace StrokepackV2.DonutSearch

open Real StrokepackV2.Donut

/-! ## Stroke pairs: slopes are 45° for `/`, 90° for `|`, 135° for `\` -/

/-- `|` against `|` scores 1 on any two planes. -/
theorem bar_bar (φ φ' : ℝ) : dot (sphere φ (π / 2)) (sphere φ' (π / 2)) = 1 := by
  rw [dot_from_angles, cos_pi_div_two, sin_pi_div_two]; ring

private theorem cos_back : cos (3 * π / 4) = -(√2 / 2) := by
  rw [show 3 * π / 4 = π - π / 4 by ring, cos_pi_sub, cos_pi_div_four]

private theorem sin_back : sin (3 * π / 4) = √2 / 2 := by
  rw [show 3 * π / 4 = π - π / 4 by ring, sin_pi_sub, sin_pi_div_four]

private theorem half_sq : √2 / 2 * (√2 / 2) = 1 / 2 := by
  have := mul_self_sqrt (show (0 : ℝ) ≤ 2 by norm_num)
  linarith

/-- `|` against a slanted stroke scores `√2 / 2` on any two planes. -/
theorem bar_slant (φ φ' : ℝ) :
    dot (sphere φ (π / 2)) (sphere φ' (π / 4)) = √2 / 2 ∧
      dot (sphere φ (π / 2)) (sphere φ' (3 * π / 4)) = √2 / 2 := by
  constructor
  · rw [dot_from_angles, cos_pi_div_two, sin_pi_div_two, sin_pi_div_four]; ring
  · rw [dot_from_angles, cos_pi_div_two, sin_pi_div_two, sin_back]; ring

/-- Equal slanted strokes score `(1 + cos Δ) / 2`, with `Δ` the angle between the planes. -/
theorem same_slant (φ φ' : ℝ) :
    dot (sphere φ (π / 4)) (sphere φ' (π / 4)) = (1 + cos (φ - φ')) / 2 ∧
      dot (sphere φ (3 * π / 4)) (sphere φ' (3 * π / 4)) = (1 + cos (φ - φ')) / 2 := by
  constructor
  · rw [dot_from_angles, cos_pi_div_four, sin_pi_div_four]
    linear_combination (cos (φ - φ') + 1) * half_sq
  · rw [dot_from_angles, cos_back, sin_back]
    linear_combination (cos (φ - φ') + 1) * half_sq

/-- Opposite slants score one minus that. -/
theorem opposite_slant (φ φ' : ℝ) :
    dot (sphere φ (π / 4)) (sphere φ' (3 * π / 4)) = 1 - (1 + cos (φ - φ')) / 2 := by
  rw [dot_from_angles, cos_pi_div_four, sin_pi_div_four, cos_back, sin_back]
  linear_combination (1 - cos (φ - φ')) * half_sq

/-- No stroke pair scores below 0, so comparing squares is sound. -/
theorem slant_nonneg (Δ : ℝ) : 0 ≤ (1 + cos Δ) / 2 ∧ 0 ≤ 1 - (1 + cos Δ) / 2 := by
  constructor <;> linarith [neg_one_le_cos Δ, cos_le_one Δ]

/-- On one plane the table gives 1 and 0: the rule of strokepack 0.1.0. -/
theorem one_plane (φ : ℝ) : (1 + cos (φ - φ)) / 2 = 1 := by simp

/-! ## Comparison -/

/-- The integer test `T² · l ≤ S² · l'` is exactly `T / √l' ≤ S / √l`. -/
theorem compare_squares {S T l l' : ℝ} (hS : 0 ≤ S) (hT : 0 ≤ T) (hl : 0 < l) (hl' : 0 < l') :
    T / √l' ≤ S / √l ↔ T ^ 2 * l ≤ S ^ 2 * l' := by
  rw [← pow_le_pow_iff_left₀ (by positivity) (by positivity) two_ne_zero, div_pow, div_pow,
    sq_sqrt hl.le, sq_sqrt hl'.le, div_le_div_iff₀ hl' hl]

/-- The one-plane test for `0 ≤ x + y √2`, as in `nonnegSqrt2`. -/
def nonnegSqrt2 (x y : ℤ) : Prop :=
  if 0 ≤ x then 0 ≤ y ∨ 2 * y * y ≤ x * x else 0 < y ∧ x * x ≤ 2 * y * y

theorem nonnegSqrt2_iff (x y : ℤ) : nonnegSqrt2 x y ↔ (0 : ℝ) ≤ x + y * √2 := by
  have hr : √2 * √2 = 2 := mul_self_sqrt (by norm_num)
  have hr0 : 0 < √2 := by positivity
  have ey : (y * √2) * (y * √2) = 2 * y * y := by linear_combination (y : ℝ) * y * hr
  unfold nonnegSqrt2
  split
  · rename_i hx
    have hx' : (0 : ℝ) ≤ x := by exact_mod_cast hx
    constructor
    · rintro (hy | h)
      · have hy' : (0 : ℝ) ≤ y := by exact_mod_cast hy
        positivity
      · have h' : (2 * y * y : ℝ) ≤ x * x := by exact_mod_cast h
        by_contra hneg
        have hlt : (x : ℝ) < -(y * √2) := by linarith
        have := mul_self_lt_mul_self hx' hlt
        linarith [neg_mul_neg ((y : ℝ) * √2) (y * √2)]
    · intro h
      by_cases hy : 0 ≤ y
      · exact Or.inl hy
      · right
        have hy' : (y : ℝ) < 0 := by exact_mod_cast not_le.mp hy
        have hneg : 0 ≤ -(y * √2) := by nlinarith
        have : (2 * y * y : ℝ) ≤ x * x := by nlinarith
        exact_mod_cast this
  · rename_i hx
    have hx' : (x : ℝ) < 0 := by exact_mod_cast not_le.mp hx
    constructor
    · rintro ⟨hy, h⟩
      have hy' : (0 : ℝ) < y := by exact_mod_cast hy
      have h' : (x * x : ℝ) ≤ 2 * y * y := by exact_mod_cast h
      by_contra hneg
      have hlt : y * √2 < -(x : ℝ) := by linarith
      have := mul_self_lt_mul_self (by positivity) hlt
      linarith [neg_mul_neg (x : ℝ) x]
    · intro h
      have hpos : 0 < y * √2 := by linarith
      have hy' : (0 : ℝ) < y := pos_of_mul_pos_left hpos hr0.le
      have : (x * x : ℝ) ≤ 2 * y * y := by nlinarith
      exact ⟨by exact_mod_cast hy', by exact_mod_cast this⟩

/-- The packed one-plane total gives back both counts. -/
theorem packed_counts (m a : ℕ) (ha : a ≤ 312) :
    (m * 1024 + a) / 1024 = m ∧ (m * 1024 + a) % 1024 = a := by omega

end StrokepackV2.DonutSearch
