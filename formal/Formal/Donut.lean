import Mathlib

/-!
# Sphere, donut and flat 2D coordinates

`φ` is the language-plane angle and `s` the slope of a stroke (or the latitude of a
character). The sphere point is the one `SphereGeometry.pointOnPlane` computes in strokepack 0.1.0.
Everything here is about exact real numbers, not floating point.
-/

namespace StrokepackV2.Donut

open Real

/-- A point of the unit sphere: slope `s` on the plane at angle `φ`. -/
noncomputable def sphere (φ s : ℝ) : ℝ × ℝ × ℝ :=
  (cos s * cos φ, cos s * sin φ, sin s)

/-- A point of the donut with centre radius `R` and tube radius `r`. -/
noncomputable def donut (R r φ s : ℝ) : ℝ × ℝ × ℝ :=
  ((R + r * cos s) * cos φ, (R + r * cos s) * sin φ, r * sin s)

/-- 3D dot product. -/
def dot (a b : ℝ × ℝ × ℝ) : ℝ := a.1 * b.1 + a.2.1 * b.2.1 + a.2.2 * b.2.2

/-- The sphere is the donut whose hole has closed up. -/
theorem sphere_eq_donut (φ s : ℝ) : sphere φ s = donut 0 1 φ s := by
  simp [sphere, donut]

theorem sphere_unit (φ s : ℝ) : dot (sphere φ s) (sphere φ s) = 1 := by
  simp only [dot, sphere]
  linear_combination (cos s ^ 2) * sin_sq_add_cos_sq φ + sin_sq_add_cos_sq s

/-- The similarity of two sphere vectors, computed from the two flat angles alone. -/
theorem dot_from_angles (φ s φ' s' : ℝ) :
    dot (sphere φ s) (sphere φ' s') = cos s * cos s' * cos (φ - φ') + sin s * sin s' := by
  simp only [dot, sphere, cos_sub]
  ring

/-- On one plane the similarity is the cosine of the slope difference. -/
theorem dot_same_plane (φ s s' : ℝ) :
    dot (sphere φ s) (sphere φ s') = cos (s - s') := by
  rw [dot_from_angles, sub_self, cos_zero, cos_sub]
  ring

/-- The sphere loses the plane at the pole, which is the direction of the `|` stroke. -/
theorem sphere_pole_collapses (φ φ' : ℝ) : sphere φ (π / 2) = sphere φ' (π / 2) := by
  simp [sphere]

/-- Each sphere point has two donut addresses. -/
theorem sphere_double_cover (φ s : ℝ) : sphere (φ + π) (π - s) = sphere φ s := by
  simp [sphere, cos_add_pi, sin_add_pi, cos_pi_sub, sin_pi_sub]

/-- A real donut (`0 < r < R`) loses nothing: a point gives back both angles, up to full turns. -/
theorem donut_injective {R r : ℝ} (hr : 0 < r) (hR : r < R) {φ s φ' s' : ℝ}
    (h : donut R r φ s = donut R r φ' s') :
    (φ : Angle) = φ' ∧ (s : Angle) = s' := by
  simp only [donut, Prod.mk.injEq] at h
  obtain ⟨hx, hy, hz⟩ := h
  have pos : ∀ t : ℝ, 0 < R + r * cos t := fun t => by
    nlinarith [neg_one_le_cos t]
  have hsin : sin s = sin s' := mul_left_cancel₀ hr.ne' hz
  have hsq : (R + r * cos s) ^ 2 = (R + r * cos s') ^ 2 := by
    have h1 := sin_sq_add_cos_sq φ
    have h2 := sin_sq_add_cos_sq φ'
    calc (R + r * cos s) ^ 2
        = ((R + r * cos s) * cos φ) ^ 2 + ((R + r * cos s) * sin φ) ^ 2 := by
          linear_combination (-(R + r * cos s) ^ 2) * h1
      _ = ((R + r * cos s') * cos φ') ^ 2 + ((R + r * cos s') * sin φ') ^ 2 := by rw [hx, hy]
      _ = (R + r * cos s') ^ 2 := by linear_combination ((R + r * cos s') ^ 2) * h2
  have hrad : R + r * cos s = R + r * cos s' :=
    (pow_left_inj₀ (pos s).le (pos s').le two_ne_zero).mp hsq
  have hcos : cos s = cos s' := mul_left_cancel₀ hr.ne' (add_left_cancel hrad)
  rw [hrad] at hx hy
  exact ⟨Angle.cos_sin_inj (mul_left_cancel₀ (pos s').ne' hx) (mul_left_cancel₀ (pos s').ne' hy),
    Angle.cos_sin_inj hcos hsin⟩

/-- So a donut keeps `|` on different planes apart, where the sphere does not. -/
theorem donut_pole_separates {R r : ℝ} (hr : 0 < r) (hR : r < R) {φ φ' : ℝ}
    (hne : (φ : Angle) ≠ φ') : donut R r φ (π / 2) ≠ donut R r φ' (π / 2) :=
  fun h => hne (donut_injective hr hR h).1

/-! ## The equal-area strip

These are the coordinates implied by the bundle's `UNIT_SPHERE_30DEG` constants: width 2 around
the axis and height `2π` from pole to pole. -/

noncomputable def stripU (φ : ℝ) : ℝ := φ / π
noncomputable def stripV (s : ℝ) : ℝ := π * (1 + sin s)

/-- The strip scales area by `cos s`, exactly the sphere's own area element, so area is kept. -/
theorem strip_equal_area (φ s : ℝ) :
    HasDerivAt stripU (1 / π) φ ∧ HasDerivAt stripV (π * cos s) s ∧
      (1 / π) * (π * cos s) = cos s := by
  refine ⟨(hasDerivAt_id φ).div_const π, ((hasDerivAt_sin s).const_add 1).const_mul π, ?_⟩
  field_simp

/-- The strip's total area is the sphere's, `4π`. -/
theorem strip_total_area :
    (stripU (2 * π) - stripU 0) * (stripV (π / 2) - stripV (-(π / 2))) = 4 * π := by
  simp only [stripU, stripV, sin_neg, sin_pi_div_two]
  field_simp
  ring

/-- Between the poles the strip is one-to-one, so a character point comes back exactly. -/
theorem strip_injective {φ φ' s s' : ℝ}
    (hs : s ∈ Set.Icc (-(π / 2)) (π / 2)) (hs' : s' ∈ Set.Icc (-(π / 2)) (π / 2))
    (hu : stripU φ = stripU φ') (hv : stripV s = stripV s') : φ = φ' ∧ s = s' := by
  refine ⟨(div_left_inj₀ pi_ne_zero).mp hu, injOn_sin hs hs' ?_⟩
  exact add_left_cancel (mul_left_cancel₀ pi_ne_zero hv)

/-- But it bends similarity. `/` and `|` are 45° apart on the sphere whatever the plane, while
their strip addresses depend on which plane names the pole. -/
theorem strip_pole_ambiguous {φ φ' : ℝ} (h : φ ≠ φ') :
    sphere φ (π / 2) = sphere φ' (π / 2) ∧ stripU φ ≠ stripU φ' :=
  ⟨sphere_pole_collapses φ φ', fun hu => h ((div_left_inj₀ pi_ne_zero).mp hu)⟩

end StrokepackV2.Donut
