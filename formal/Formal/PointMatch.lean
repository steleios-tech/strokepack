import Formal.Donut

/-!
# Point-to-point matching: sphere, donut and flat strip

Models `src/services/donut/SurfaceMap.ts` over exact reals. A flat point is given by its height
`z` and its donut tube angle `t`; its longitude on the sphere is `lon e t = t + e sin t` with
`e = r / R`. The code solves that equation for `t`; `lon_bijective` says there is always exactly
one solution.

The steps are standard: Lambert's cylindrical equal-area projection (sphere to strip), the usual
torus parametrisation (strip to donut) with the tube angle from a Kepler-type equation, and the
spherical law of cosines (similarity).
-/

namespace StrokepackV2.PointMatch

open Real StrokepackV2.Donut

/-- Longitude as a function of the donut's tube angle. -/
noncomputable def lon (e t : ℝ) : ℝ := t + e * sin t

/-- The sphere point at height `z` and longitude `l`. -/
noncomputable def onSphere (z l : ℝ) : ℝ × ℝ × ℝ := (√(1 - z ^ 2) * cos l, √(1 - z ^ 2) * sin l, z)

/-- The donut point at height `z` and tube angle `t`. -/
noncomputable def onDonut (R r z t : ℝ) : ℝ × ℝ × ℝ := donut R r (π * z) t

theorem lon_hasDerivAt (e t : ℝ) : HasDerivAt (lon e) (1 + e * cos t) t :=
  (hasDerivAt_id t).add ((hasDerivAt_sin t).const_mul e)

theorem lon_strictMono {e : ℝ} (h0 : 0 < e) (h1 : e < 1) : StrictMono (lon e) :=
  strictMono_of_hasDerivAt_pos (lon_hasDerivAt e) fun t => by
    nlinarith [neg_one_le_cos t]

/-- Every longitude belongs to exactly one tube angle. -/
theorem lon_bijective {e : ℝ} (h0 : 0 < e) (h1 : e < 1) : Function.Bijective (lon e) := by
  refine ⟨(lon_strictMono h0 h1).injective, fun l => ?_⟩
  have hc : Continuous (lon e) := by unfold lon; fun_prop
  have hlow : lon e (l - 1) ≤ l := by unfold lon; nlinarith [sin_le_one (l - 1)]
  have hhigh : l ≤ lon e (l + 1) := by unfold lon; nlinarith [neg_one_le_sin (l + 1)]
  obtain ⟨t, -, ht⟩ := intermediate_value_Icc (by linarith : l - 1 ≤ l + 1) hc.continuousOn
    ⟨hlow, hhigh⟩
  exact ⟨t, ht⟩

/-- A full turn of the tube is a full turn of longitude, so the strip's side edges match up. -/
theorem lon_turn (e t : ℝ) (k : ℤ) : lon e (t + k * (2 * π)) = lon e t + k * (2 * π) := by
  unfold lon; rw [sin_add_int_mul_two_pi]; ring

theorem lon_angle_iff {e : ℝ} (h0 : 0 < e) (h1 : e < 1) (t t' : ℝ) :
    (lon e t : Angle) = lon e t' ↔ (t : Angle) = t' := by
  simp only [Angle.angle_eq_iff_two_pi_dvd_sub]
  constructor
  · rintro ⟨k, hk⟩
    refine ⟨k, ?_⟩
    have : lon e t = lon e (t' + k * (2 * π)) := by rw [lon_turn]; linarith
    have := (lon_strictMono h0 h1).injective this
    linarith
  · rintro ⟨k, hk⟩
    refine ⟨k, ?_⟩
    have : t = t' + k * (2 * π) := by linarith
    rw [this, lon_turn]; ring

/-- **Point-to-point matching.** Away from the poles, two donut points are the same exactly when
their sphere points are the same. -/
theorem match_iff {R r : ℝ} (hr : 0 < r) (hR : r < R) {z z' t t' : ℝ}
    (hz : z ∈ Set.Ioo (-1) 1) (hz' : z' ∈ Set.Ioo (-1) 1) :
    onDonut R r z t = onDonut R r z' t' ↔
      onSphere z (lon (r / R) t) = onSphere z' (lon (r / R) t') := by
  have hRpos : 0 < R := hr.trans hR
  have h0 : 0 < r / R := div_pos hr hRpos
  have h1 : r / R < 1 := (div_lt_one hRpos).mpr hR
  constructor
  · intro h
    obtain ⟨hring, htube⟩ := donut_injective hr hR h
    obtain ⟨k, hk⟩ := Angle.angle_eq_iff_two_pi_dvd_sub.mp hring
    have hk' : z - z' = 2 * k := by
      have : π * (z - z') = π * (2 * k) := by linarith
      exact mul_left_cancel₀ pi_ne_zero this
    have k1 : (k : ℝ) < 1 := by linarith [hz.2, hz'.1]
    have k2 : (-1 : ℝ) < k := by linarith [hz.1, hz'.2]
    have k0 : k = 0 := by
      have : k < 1 := by exact_mod_cast k1
      have : -1 < k := by exact_mod_cast k2
      omega
    have hzz : z = z' := by rw [k0] at hk'; simp at hk'; linarith
    have hl := (lon_angle_iff h0 h1 t t').mpr htube
    have hc := congrArg Angle.cos hl
    have hs := congrArg Angle.sin hl
    simp only [Angle.cos_coe, Angle.sin_coe] at hc hs
    simp only [onSphere, hzz, hc, hs]
  · intro h
    simp only [onSphere, Prod.mk.injEq] at h
    obtain ⟨hx, hy, rfl⟩ := h
    have hpos : √(1 - z ^ 2) ≠ 0 := (sqrt_pos.mpr (by nlinarith [hz.1, hz.2])).ne'
    have hl := Angle.cos_sin_inj (mul_left_cancel₀ hpos hx) (mul_left_cancel₀ hpos hy)
    have ht := (lon_angle_iff h0 h1 t t').mp hl
    have hc := congrArg Angle.cos ht
    have hs := congrArg Angle.sin ht
    simp only [Angle.cos_coe, Angle.sin_coe] at hc hs
    simp only [onDonut, donut, hc, hs]

/-- Nothing is left out: every sphere point is some `onSphere z (lon e t)`. -/
theorem sphere_covered {e : ℝ} (h0 : 0 < e) (h1 : e < 1) {x y z : ℝ}
    (h : x ^ 2 + y ^ 2 + z ^ 2 = 1) : ∃ t, onSphere z (lon e t) = (x, y, z) := by
  have hxy : 1 - z ^ 2 = x ^ 2 + y ^ 2 := by linarith
  let w : ℂ := ⟨x, y⟩
  have hn : √(1 - z ^ 2) = ‖w‖ := by
    rw [hxy, Complex.norm_def, Complex.normSq_apply]; congr 1; simp only [w]; ring
  obtain ⟨t, ht⟩ := (lon_bijective h0 h1).2 w.arg
  refine ⟨t, ?_⟩
  simp only [onSphere, ht, hn, Complex.norm_mul_cos_arg, Complex.norm_mul_sin_arg, w]

/-- And every donut point is some `onDonut z t` with `z` between the poles or on one. -/
theorem donut_covered (R r ψ t : ℝ) :
    ∃ z ∈ Set.Ioc (-1 : ℝ) 1, onDonut R r z t = donut R r ψ t := by
  have hm := Angle.toReal_mem_Ioc (ψ : Angle)
  refine ⟨(ψ : Angle).toReal / π, ⟨?_, ?_⟩, ?_⟩
  · rw [lt_div_iff₀ pi_pos]; linarith [hm.1]
  · rw [div_le_iff₀ pi_pos]; linarith [hm.2]
  · simp only [onDonut, donut, mul_div_cancel₀ _ pi_ne_zero, Angle.cos_toReal,
      Angle.sin_toReal, Angle.cos_coe, Angle.sin_coe]

/-- **Area at every point.** The donut's area element `r (R + r cos t)`, times the ring's speed `π`
in `z`, equals the sphere's and the strip's for the same patch, `dz · d(lon)`. This is what the
engine's uncorrected angle (`e = 0`) misses. -/
theorem area_everywhere {R r : ℝ} (hr : 0 < r) (hR : 0 < R) (h : R * r = 1 / π) (t : ℝ) :
    π * (r * (R + r * cos t)) = 1 + r / R * cos t := by
  have hp : π * (R * r) = 1 := by rw [h]; field_simp
  have : π * (r * (R + r * cos t)) = π * (R * r) * (1 + r / R * cos t) := by field_simp
  rw [this, hp, one_mul]

/-- Similarity can be read from the flat coordinates with nothing lost. -/
theorem similarity {z z' : ℝ} (l l' : ℝ) :
    dot (onSphere z l) (onSphere z' l') =
      √(1 - z ^ 2) * √(1 - z' ^ 2) * cos (l - l') + z * z' := by
  simp only [dot, onSphere, cos_sub]; ring

/-- Both poles share one circle of the donut, so a pole must be stored, not worked out. -/
theorem poles_share (R r t : ℝ) : onDonut R r 1 t = onDonut R r (-1) t := by
  simp [onDonut, donut]

end StrokepackV2.PointMatch
