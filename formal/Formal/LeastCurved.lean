import Formal.Atlas

/-!
# Choosing the donut with the sphere's area

"Least curved" can mean two things, and they pick opposite shapes: the least total bending gives a
fat donut, while the widest hole with the thinnest tube gives one that unrolls almost unchanged.

A donut with ring radius `R` and tube radius `r` has area `4π²Rr`. Its total bending (the Willmore
energy, the integral of squared mean curvature) is `π² · c² / √(c² - 1)` with `c = R / r`. That
formula is the standard one and is taken as the definition here; the integral is not proved.
-/

namespace StrokepackV2.LeastCurved

open Real StrokepackV2.Donut StrokepackV2.Atlas

noncomputable def bending (c : ℝ) : ℝ := π ^ 2 * (c ^ 2 / √(c ^ 2 - 1))

noncomputable def area (R r : ℝ) : ℝ := 4 * π ^ 2 * R * r

theorem bending_sqrt_two : bending √2 = 2 * π ^ 2 := by
  have h : √2 ^ 2 = 2 := sq_sqrt (by norm_num)
  rw [bending, h, show (2 : ℝ) - 1 = 1 by norm_num, sqrt_one]; ring

/-- No donut of revolution bends less than the one with `R = √2 r`. -/
theorem bending_min {c : ℝ} (hc : 1 < c) : bending √2 ≤ bending c := by
  have hpos : 0 < c ^ 2 - 1 := by nlinarith
  have hs := sqrt_pos.mpr hpos
  have hsq := sq_sqrt hpos.le
  have h : 2 ≤ c ^ 2 / √(c ^ 2 - 1) := by
    rw [le_div_iff₀ hs]
    nlinarith [sq_nonneg (√(c ^ 2 - 1) - 1)]
  rw [bending_sqrt_two, bending, mul_comm]
  exact mul_le_mul_of_nonneg_left h (by positivity)

/-- And it is the only one. -/
theorem bending_min_unique {c : ℝ} (hc : 1 < c) (h : bending c = bending √2) : c = √2 := by
  have hpos : 0 < c ^ 2 - 1 := by nlinarith
  have hs := sqrt_pos.mpr hpos
  have hsq := sq_sqrt hpos.le
  rw [bending_sqrt_two, bending, mul_comm 2] at h
  have h2 := mul_left_cancel₀ (by positivity : π ^ 2 ≠ 0) h
  rw [div_eq_iff hs.ne'] at h2
  have h1 : √(c ^ 2 - 1) = 1 := by
    have : (√(c ^ 2 - 1) - 1) ^ 2 = 0 := by nlinarith
    linarith [pow_eq_zero_iff (two_ne_zero) |>.mp this]
  have hc2 : c ^ 2 = 2 := by rw [h1] at hsq; linarith
  rw [← hc2, sqrt_sq (by linarith)]

/-- Scaled to the unit sphere's area `4π`, its tube radius satisfies `r² = 1 / (√2 π)`. -/
theorem least_curved_area {r : ℝ} (h : r ^ 2 = 1 / (√2 * π)) : area (√2 * r) r = 4 * π := by
  have : area (√2 * r) r = 4 * π ^ 2 * √2 * r ^ 2 := by unfold area; ring
  rw [this, h]
  field_simp

/-- The engine's donut (`R = 1`, `r = 1/π`) also has the sphere's area, but bends more. -/
theorem engine_donut : area 1 (1 / π) = 4 * π ∧ bending √2 < bending π := by
  constructor
  · unfold area; field_simp
  · refine lt_of_le_of_ne (bending_min (by linarith [pi_gt_three])) fun h => ?_
    have h1 := bending_min_unique (by linarith [pi_gt_three]) h.symm
    have h2 : √2 ^ 2 = 2 := sq_sqrt (by norm_num)
    rw [← h1] at h2
    nlinarith [pi_gt_three]

/-! ## What it changes in the flat strip

With ring radius `R` and tube radius `r`, the strip is `u = r · lam`, `v = R · ring φ`. -/

/-- It keeps area whenever `R r = 1/π`, for every shape of donut. -/
theorem strip_area_any {R r : ℝ} (h : R * r = 1 / π) (φ : ℝ) :
    r * (R * (π * sin φ)) = sin φ := by
  rw [show r * (R * (π * sin φ)) = R * r * (π * sin φ) by ring, h]
  field_simp

/-- At the equator it stretches one direction `π R / r` times more than the other. -/
theorem strip_stretch_ratio {R r : ℝ} (hr : 0 < r) :
    (R * (π * sin (π / 2))) / r = π * (R / r) := by
  rw [sin_pi_div_two]; field_simp

/-- So the least curved donut gives `√2 π < 4.5`, where the engine's gives `π² > 9`. -/
theorem stretch_compare : π * √2 < 4.5 ∧ 9 < π * π := by
  have h2 : √2 ^ 2 = 2 := sq_sqrt (by norm_num)
  have h0 : 0 ≤ √2 := sqrt_nonneg 2
  have hs : √2 < 1.4143 := by nlinarith
  constructor
  · nlinarith [pi_lt_d2, pi_pos]
  · nlinarith [pi_gt_three]

/-! ## The widest hole and the thinnest tube

Here the donut is close to a straight pipe, so unrolling it changes area less and less. -/

/-- Unrolling the donut changes area by at most `r / R`. -/
theorem thin_area_error {R r : ℝ} (hr : 0 < r) (hR : 0 < R) (θ : ℝ) :
    |r * (R + r * cos θ) / (r * R) - 1| ≤ r / R := by
  have : r * (R + r * cos θ) / (r * R) - 1 = r / R * cos θ := by field_simp; ring
  rw [this, abs_mul, abs_of_pos (by positivity)]
  exact mul_le_of_le_one_right (by positivity) (abs_cos_le_one θ)

/-- That error can be made as small as you like while keeping the sphere's area. -/
theorem thin_donut_exists {ε : ℝ} (hε : 0 < ε) :
    ∃ R r : ℝ, 0 < r ∧ r < R ∧ area R r = 4 * π ∧ r / R < ε := by
  have hm : 0 < min ε 1 := lt_min hε one_pos
  have h1 : min ε 1 ≤ 1 := min_le_right _ _
  have h2 : min ε 1 ≤ ε := min_le_left _ _
  generalize min ε 1 = m at hm h1 h2
  have hr : 0 < m / (2 * π) := by positivity
  have key : m / (2 * π) / (1 / (π * (m / (2 * π)))) = m * m / (4 * π) := by
    field_simp; ring
  have small : m * m / (4 * π) < m := by
    rw [div_lt_iff₀ (by positivity)]
    nlinarith [pi_gt_three]
  refine ⟨1 / (π * (m / (2 * π))), m / (2 * π), hr, ?_, ?_, ?_⟩
  · rw [← div_lt_one (by positivity), key]; linarith
  · unfold area; field_simp
  · rw [key]; linarith

/-- The price on the sphere's side: one single strip stretches by `(π R)²`, which grows with the
hole. So one thin strip is not enough; the sphere has to be cut into bars. -/
theorem thin_stretch {R r : ℝ} (hr : 0 < r) (h : R * r = 1 / π) : π * (R / r) = (π * R) ^ 2 := by
  have hR : R = 1 / (π * r) := by field_simp; field_simp at h; linarith
  rw [hR]; field_simp

/-! ## Bars, as for the area under a curve -/

/-- `n` bars of equal height each hold `1/n` of the sphere's area, so together they hold it all. -/
theorem bars_area {n : ℕ} (hn : 0 < n) : ∑ _i : Fin n, 2 * π * (2 / n) = 4 * π := by
  have : (n : ℝ) ≠ 0 := by exact_mod_cast hn.ne'
  simp only [Finset.sum_const, Finset.card_univ, Fintype.card_fin, nsmul_eq_mul]
  field_simp
  ring

/-- A bar unrolled along its middle circle `m` is stretched by at most its half height over
`sin m`, so thinner bars are truer. -/
theorem bar_stretch {φ m : ℝ} (hm : 0 < sin m) : |sin φ / sin m - 1| ≤ |φ - m| / sin m := by
  have h : |sin φ - sin m| ≤ |φ - m| := by
    rw [sin_sub_sin, abs_mul, abs_mul, abs_two]
    have h1 : |sin ((φ - m) / 2)| ≤ |(φ - m) / 2| := abs_sin_le_abs
    have h2 := abs_cos_le_one ((φ + m) / 2)
    rw [abs_div, abs_two] at h1
    nlinarith [abs_nonneg (sin ((φ - m) / 2)), abs_nonneg (cos ((φ + m) / 2))]
  rw [div_sub_one hm.ne', abs_div, abs_of_pos hm]
  exact div_le_div_of_nonneg_right h hm.le

/-! ## The donut that is already flat

In four dimensions the ring and the tube each get their own plane. The result has no curvature, so
unrolling it to two angles changes no length. These two angles are the integer coordinates. -/

noncomputable def flatDonut (ψ θ : ℝ) : ℝ × ℝ × ℝ × ℝ := (cos ψ, sin ψ, cos θ, sin θ)

theorem flat_tangents (ψ θ : ℝ) :
    HasDerivAt (fun t => flatDonut t θ) (-sin ψ, cos ψ, 0, 0) ψ ∧
      HasDerivAt (fun t => flatDonut ψ t) (0, 0, -sin θ, cos θ) θ :=
  ⟨(hasDerivAt_cos ψ).prodMk ((hasDerivAt_sin ψ).prodMk
      ((hasDerivAt_const ψ _).prodMk (hasDerivAt_const ψ _))),
    (hasDerivAt_const θ _).prodMk ((hasDerivAt_const θ _).prodMk
      ((hasDerivAt_cos θ).prodMk (hasDerivAt_sin θ)))⟩

/-- Both tangents have length 1 and are perpendicular, at every point: the flat metric. -/
theorem flat_metric (ψ θ : ℝ) :
    (-sin ψ) ^ 2 + cos ψ ^ 2 = 1 ∧ (-sin θ) ^ 2 + cos θ ^ 2 = 1 ∧
      -sin ψ * 0 + cos ψ * 0 + 0 * -sin θ + 0 * cos θ = 0 := by
  refine ⟨?_, ?_, by ring⟩ <;> rw [neg_sq, sin_sq_add_cos_sq]

end StrokepackV2.LeastCurved
