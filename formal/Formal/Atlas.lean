import Formal.Donut

/-!
# The equal-area atlas engine: sphere → donut → strip and polar disks

Models `strokepack_equal_area_engine.rs` for a unit sphere, over exact reals. `φ` is the angle
from the north pole in `[0, π]` and `lam` the longitude. Rounding to 16.16 is not modelled.
-/

namespace StrokepackV2.Atlas

open Real StrokepackV2.Donut

/-- The engine's ring angle `ψ = π (1 - cos φ)`; it is also the strip's `v`. -/
noncomputable def ring (φ : ℝ) : ℝ := π * (1 - cos φ)

/-- The engine's `sphere_to_donut` for a unit sphere: `R = 1`, tube radius `1/π`. -/
noncomputable def bridge (φ lam : ℝ) : ℝ × ℝ × ℝ := donut 1 (1 / π) (ring φ) lam

/-! ## Strip -/

/-- `flat_to_sphere` undoes the strip exactly. -/
theorem strip_inverse {φ : ℝ} (h0 : 0 ≤ φ) (h1 : φ ≤ π) : arccos (1 - ring φ / π) = φ := by
  have : 1 - ring φ / π = cos φ := by unfold ring; field_simp; ring
  rw [this, arccos_cos h0 h1]

/-- Strip area element: `(1/π) · π sin φ = sin φ`, the sphere's. -/
theorem strip_area (φ lam : ℝ) :
    HasDerivAt (fun t : ℝ => t / π) (1 / π) lam ∧ HasDerivAt ring (π * sin φ) φ ∧
      (1 / π) * (π * sin φ) = sin φ := by
  refine ⟨(hasDerivAt_id lam).div_const π, ?_, by field_simp⟩
  have h := ((hasDerivAt_cos φ).const_sub 1).const_mul π
  have e : π * - -sin φ = π * sin φ := by rw [neg_neg]
  rw [e] at h
  exact h

/-- Areas are kept but distances are not: on the equator, equal sphere steps come out `π` long
towards a pole and `1/π` long around, a ratio of `π² > 9`. -/
theorem strip_stretch : (π * sin (π / 2)) / (1 / π) = π ^ 2 ∧ 9 < π ^ 2 := by
  constructor
  · rw [sin_pi_div_two]; field_simp
  · nlinarith [pi_gt_three]

/-! ## Polar disks -/

/-- `flat_to_sphere` undoes the north disk radius exactly. -/
theorem disk_inverse {φ : ℝ} (h0 : 0 ≤ φ) (h1 : φ ≤ π) :
    2 * arcsin (2 * sin (φ / 2) / 2) = φ := by
  rw [mul_div_cancel_left₀ _ (two_ne_zero), arcsin_sin (by linarith) (by linarith)]
  ring

/-- Disk area element `ρ · dρ/dφ = sin φ`, the sphere's, including at the pole. -/
theorem disk_area (φ : ℝ) :
    HasDerivAt (fun t => 2 * sin (t / 2)) (cos (φ / 2)) φ ∧
      2 * sin (φ / 2) * cos (φ / 2) = sin φ := by
  constructor
  · have h := (((hasDerivAt_id φ).div_const 2).sin).const_mul 2
    have e : 2 * (cos (id φ / 2) * (1 / 2)) = cos (φ / 2) := by simp only [id]; ring
    rw [e] at h
    exact h
  · rw [← sin_two_mul]; congr 1; ring

/-! ## The donut in between -/

/-- Away from the poles the donut keeps both coordinates. -/
theorem bridge_interior_injective {φ φ' lam lam' : ℝ}
    (h : φ ∈ Set.Ioo 0 π) (h' : φ' ∈ Set.Ioo 0 π) (heq : bridge φ lam = bridge φ' lam') :
    φ = φ' ∧ (lam : Angle) = lam' := by
  have hr : 1 / π < 1 := by rw [div_lt_one pi_pos]; linarith [pi_gt_three]
  obtain ⟨hring, hlam⟩ := donut_injective (one_div_pos.mpr pi_pos) hr heq
  refine ⟨?_, hlam⟩
  have bounds : ∀ {t : ℝ}, t ∈ Set.Ioo 0 π → 0 < ring t ∧ ring t < 2 * π := fun {t} ht => by
    have a : cos t < 1 := by
      have := cos_lt_cos_of_nonneg_of_le_pi le_rfl ht.2.le ht.1
      rwa [cos_zero] at this
    have b : -1 < cos t := by
      have := cos_lt_cos_of_nonneg_of_le_pi ht.1.le le_rfl ht.2
      rwa [cos_pi] at this
    unfold ring
    constructor <;> nlinarith [pi_pos]
  obtain ⟨k, hk⟩ := Angle.angle_eq_iff_two_pi_dvd_sub.mp hring
  have b := bounds h
  have b' := bounds h'
  have k1 : (k : ℝ) < 1 := by nlinarith [pi_pos]
  have k2 : (-1 : ℝ) < k := by nlinarith [pi_pos]
  have k0 : k = 0 := by
    have : k < 1 := by exact_mod_cast k1
    have : -1 < k := by exact_mod_cast k2
    omega
  have hEq : ring φ = ring φ' := by rw [k0] at hk; simp at hk; linarith
  rw [← strip_inverse h.1.le h.2.le, hEq, strip_inverse h'.1.le h'.2.le]

/-- But the two poles land on the same circle of the donut. -/
theorem bridge_poles_meet (lam : ℝ) : bridge 0 lam = bridge π lam := by
  have h0 : ring 0 = 0 := by simp [ring]
  have h1 : ring π = 2 * π := by rw [ring, cos_pi]; ring
  simp only [bridge, h0, h1, donut, cos_zero, sin_zero, cos_two_pi, sin_two_pi]

noncomputable def tangentRing (R r ψ θ : ℝ) : ℝ × ℝ × ℝ :=
  ((R + r * cos θ) * -sin ψ, (R + r * cos θ) * cos ψ, 0)

noncomputable def tangentTube (r ψ θ : ℝ) : ℝ × ℝ × ℝ :=
  (r * -sin θ * cos ψ, r * -sin θ * sin ψ, r * cos θ)

theorem donut_tangents (R r ψ θ : ℝ) :
    HasDerivAt (fun t => donut R r t θ) (tangentRing R r ψ θ) ψ ∧
      HasDerivAt (fun t => donut R r ψ t) (tangentTube r ψ θ) θ := by
  constructor
  · exact ((hasDerivAt_cos ψ).const_mul _).prodMk
      (((hasDerivAt_sin ψ).const_mul _).prodMk (hasDerivAt_const ψ _))
  · have h := ((hasDerivAt_cos θ).const_mul r).const_add R
    exact (h.mul_const _).prodMk ((h.mul_const _).prodMk ((hasDerivAt_sin θ).const_mul r))

/-- The donut's squared area element (Gram determinant) is `(r (R + r cos θ))²`. -/
theorem donut_gram (R r ψ θ : ℝ) :
    dot (tangentRing R r ψ θ) (tangentRing R r ψ θ) * dot (tangentTube r ψ θ) (tangentTube r ψ θ)
      - dot (tangentRing R r ψ θ) (tangentTube r ψ θ) ^ 2 = (r * (R + r * cos θ)) ^ 2 := by
  have h1 : sin ψ ^ 2 = 1 - cos ψ ^ 2 := by linarith [sin_sq_add_cos_sq ψ]
  have h2 : sin θ ^ 2 = 1 - cos θ ^ 2 := by linarith [sin_sq_add_cos_sq θ]
  simp only [dot, tangentRing, tangentTube]
  ring_nf
  simp only [h1, h2, show sin ψ ^ 4 = (sin ψ ^ 2) ^ 2 by ring]
  ring

/-- Sphere → donut multiplies area by `1 + cos lam / π`, not by 1. -/
theorem bridge_area_factor (φ lam : ℝ) :
    (1 / π * (1 + 1 / π * cos lam)) * (π * sin φ) = sin φ * (1 + cos lam / π) := by
  field_simp

/-- The factor is above 1 outside and below 1 inside, so only the total area matches. -/
theorem bridge_not_equal_area : 1 < 1 + cos 0 / π ∧ 1 + cos π / π < 1 := by
  rw [cos_zero, cos_pi, neg_div]
  have := one_div_pos.mpr pi_pos
  constructor <;> linarith

end StrokepackV2.Atlas
