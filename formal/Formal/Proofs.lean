import Mathlib
import Formal.Core

set_option linter.style.header false

/-!
# Proofs: the stroke code is exact and the word search is cosine distance

1. `decode_encode`, `encode_injective`: the 13-stroke base-3 code is exact for
   every Unicode code point.
2. `Stroke.dir_eq_slope`: strokes are unit directions at 45°, 90°, 135°.
3. `embed3_dot`, `embed3_on_plane`: on any language plane (angle φ) the 3D
   points keep the in-plane dot products and lie on the plane.
4. `dot_vec`, `vec_unit`, `cosDist_vec`: the 936-number word vectors have
   length 1, and cosine distance = 1 − (2M + A√2)/(26√(n·m)) for words on one
   plane.
5. `rank_correct`: `Score.atLeast` (integers only) agrees with cosine distance,
   so the exact search ranks words exactly as pgvector's `<=>` would with
   infinite precision.
-/

namespace Formal

open Real

/-! ## 1. The base-3 stroke code is exact -/

theorem Stroke.toDigit_ofDigit (d : Nat) : (Stroke.ofDigit d).toDigit = d % 3 := by
  unfold Stroke.ofDigit
  have h : d % 3 < 3 := Nat.mod_lt _ (by norm_num)
  generalize d % 3 = r at h ⊢
  interval_cases r <;> rfl

/-- One base-3 step: 3·⌊n/(3p)⌋ + (⌊n/p⌋ mod 3) = ⌊n/p⌋. -/
lemma digit_step (n p q : Nat) (hq : q = p * 3) : 3 * (n / q) + n / p % 3 = n / p := by
  rw [hq, ← Nat.div_div_eq_div_mul]
  exact Nat.div_add_mod (n / p) 3

theorem decode_encode {n : Nat} (h : n < 1594323) : decode (encode n) = n := by
  simp only [decode, encode, places, List.map, List.foldl, Stroke.toDigit_ofDigit,
    Nat.mul_zero, Nat.zero_add]
  have h1 : n / 531441 % 3 = n / 531441 := Nat.mod_eq_of_lt (by omega)
  rw [h1, digit_step n 177147 531441 rfl, digit_step n 59049 177147 rfl,
    digit_step n 19683 59049 rfl, digit_step n 6561 19683 rfl, digit_step n 2187 6561 rfl,
    digit_step n 729 2187 rfl, digit_step n 243 729 rfl, digit_step n 81 243 rfl,
    digit_step n 27 81 rfl, digit_step n 9 27 rfl, digit_step n 3 9 rfl,
    digit_step n 1 3 rfl, Nat.div_one]

theorem encode_length (n : Nat) : (encode n).length = 13 := by
  simp [encode, places]

theorem encode_injective {n m : Nat} (hn : n < 1594323) (hm : m < 1594323)
    (h : encode n = encode m) : n = m := by
  rw [← decode_encode hn, ← decode_encode hm, h]

/-- All 1,114,112 Unicode code points get distinct 13-stroke codes. -/
theorem unicode_codes_distinct {n m : Nat} (hn : n ≤ 0x10FFFF) (hm : m ≤ 0x10FFFF)
    (h : encode n = encode m) : n = m :=
  encode_injective (by omega) (by omega) h

/-! ## 2. Strokes are unit directions at 45°, 90°, 135° -/

noncomputable def Stroke.slope : Stroke → ℝ
  | .back => 3 * π / 4
  | .bar => π / 2
  | .fwd => π / 4

noncomputable def Stroke.dir : Stroke → ℝ × ℝ
  | .back => (-(Real.sqrt 2 / 2), Real.sqrt 2 / 2)
  | .bar => (0, 1)
  | .fwd => (Real.sqrt 2 / 2, Real.sqrt 2 / 2)

theorem Stroke.dir_eq_slope (s : Stroke) : s.dir = (Real.cos s.slope, Real.sin s.slope) := by
  cases s
  · have h : 3 * π / 4 = π - π / 4 := by ring
    simp [Stroke.dir, Stroke.slope, h, Real.cos_pi_sub, Real.sin_pi_sub,
      Real.cos_pi_div_four, Real.sin_pi_div_four]
  · simp [Stroke.dir, Stroke.slope]
  · simp [Stroke.dir, Stroke.slope, Real.cos_pi_div_four, Real.sin_pi_div_four]

/-- In-plane dot product of two stroke directions. -/
noncomputable def sdot (a b : Stroke) : ℝ := a.dir.1 * b.dir.1 + a.dir.2 * b.dir.2

lemma sqrt2_mul_self : Real.sqrt 2 * Real.sqrt 2 = 2 := Real.mul_self_sqrt (by norm_num)

/-- Equal strokes: 1; 45° apart: √2/2; `/` vs `\` (90° apart): 0. -/
theorem sdot_eq (a b : Stroke) : sdot a b = matchK a b + adjK a b * (Real.sqrt 2 / 2) := by
  have h := sqrt2_mul_self
  cases a <;> cases b <;> simp [sdot, Stroke.dir, matchK, adjK] <;> linarith

lemma sdot_self (s : Stroke) : sdot s s = 1 := by
  rw [sdot_eq]; simp [matchK, adjK]

/-! ## 3. Language planes in 3D -/

/-- Stroke direction on the plane rotated by `φ` about the shared vertical
axis (TypeScript `SphereGeometry.pointOnPlane`). -/
noncomputable def embed3 (φ : ℝ) (s : Stroke) : ℝ × ℝ × ℝ :=
  (s.dir.1 * Real.cos φ, s.dir.1 * Real.sin φ, s.dir.2)

noncomputable def normal (φ : ℝ) : ℝ × ℝ × ℝ := (Real.sin φ, -Real.cos φ, 0)

theorem embed3_on_plane (φ : ℝ) (s : Stroke) :
    (embed3 φ s).1 * (normal φ).1 + (embed3 φ s).2.1 * (normal φ).2.1
      + (embed3 φ s).2.2 * (normal φ).2.2 = 0 := by
  simp only [embed3, normal]; ring

theorem embed3_dot (φ : ℝ) (a b : Stroke) :
    (embed3 φ a).1 * (embed3 φ b).1 + (embed3 φ a).2.1 * (embed3 φ b).2.1
      + (embed3 φ a).2.2 * (embed3 φ b).2.2 = sdot a b := by
  simp only [embed3, sdot]
  linear_combination (a.dir.1 * b.dir.1) * Real.cos_sq_add_sin_sq φ

/-! ## 4. Word vectors: the 936 numbers stored in pgvector -/

/-- Index (slot, stroke, coordinate); flattened as 39·slot + 3·stroke + coord. -/
abbrev Idx := Fin 24 × Fin 13 × Fin 3

def coord {α : Type} (p : α × α × α) : Fin 3 → α
  | 0 => p.1
  | 1 => p.2.1
  | 2 => p.2.2

@[simp] lemma coord_zero {α : Type} (p : α × α × α) : coord p 0 = p.1 := rfl
@[simp] lemma coord_one {α : Type} (p : α × α × α) : coord p 1 = p.2.1 := rfl
@[simp] lemma coord_two {α : Type} (p : α × α × α) : coord p 2 = p.2.2 := rfl

/-- The word vector: slot `i < len` holds its character's strokes, scaled by
1/√(13·len); the remaining slots are 0 (TypeScript `WordEmbeddingService`). -/
noncomputable def Word.vec (φ : ℝ) (w : Word) : Idx → ℝ := fun x =>
  if x.1.val < w.len then coord (embed3 φ (w.glyph x.1 x.2.1)) x.2.2 / Real.sqrt (13 * w.len)
  else 0

noncomputable def dot (u v : Idx → ℝ) : ℝ := ∑ x, u x * v x

/-- pgvector's cosine distance `<=>`. -/
noncomputable def cosDist (u v : Idx → ℝ) : ℝ :=
  1 - dot u v / (Real.sqrt (dot u u) * Real.sqrt (dot v v))

/-- Any flattening of the index into `Fin 936` gives the same dot product. -/
theorem dot_flatten (e : Idx ≃ Fin 936) (u v : Idx → ℝ) :
    ∑ i : Fin 936, u (e.symm i) * v (e.symm i) = dot u v :=
  Equiv.sum_comp e.symm (fun x => u x * v x)

noncomputable def kernelSum (a b : Word) : ℝ :=
  ∑ i : Fin 24, if i.val < a.len ∧ i.val < b.len then
    ∑ j : Fin 13, sdot (a.glyph i j) (b.glyph i j) else 0

theorem dot_vec (φ : ℝ) (a b : Word) :
    dot (a.vec φ) (b.vec φ)
      = kernelSum a b / (Real.sqrt (13 * a.len) * Real.sqrt (13 * b.len)) := by
  simp only [dot, kernelSum, Word.vec, Fintype.sum_prod_type]
  rw [Finset.sum_div]
  refine Finset.sum_congr rfl fun i _ => ?_
  by_cases ha : i.val < a.len
  · by_cases hb : i.val < b.len
    · simp only [ha, hb, and_self, ↓reduceIte]
      rw [Finset.sum_div]
      refine Finset.sum_congr rfl fun j _ => ?_
      rw [Fin.sum_univ_three, ← embed3_dot φ]
      simp only [coord_zero, coord_one, coord_two]
      ring
    · simp [ha, hb]
  · simp [ha]

theorem kernelSum_eq (a b : Word) :
    kernelSum a b = matchCount a b + adjCount a b * (Real.sqrt 2 / 2) := by
  simp only [kernelSum, matchCount, adjCount, slotSum, List.sum_ofFn, sdot_eq]
  push_cast
  rw [Finset.sum_mul, ← Finset.sum_add_distrib]
  refine Finset.sum_congr rfl fun i _ => ?_
  split_ifs
  · rw [Finset.sum_mul, ← Finset.sum_add_distrib]
  · simp

lemma sum_lt_len (len : Nat) (h : len ≤ 24) (c : ℝ) :
    (∑ i : Fin 24, if i.val < len then c else 0) = len * c := by
  rw [Fin.sum_univ_eq_sum_range (fun i => if i < len then c else 0) 24, ← Finset.sum_filter]
  have : (Finset.range 24).filter (· < len) = Finset.range len := by
    ext i; simp only [Finset.mem_filter, Finset.mem_range]; omega
  rw [this, Finset.sum_const, Finset.card_range, nsmul_eq_mul]

theorem kernelSum_self (a : Word) : kernelSum a a = 13 * a.len := by
  simp only [kernelSum, and_self, sdot_self, Finset.sum_const, Finset.card_univ,
    Fintype.card_fin, nsmul_eq_mul, mul_one]
  rw [sum_lt_len a.len a.len_le]
  push_cast; ring

/-- Every word vector has length 1. -/
theorem vec_unit (φ : ℝ) (a : Word) : dot (a.vec φ) (a.vec φ) = 1 := by
  have hpos : (0 : ℝ) < 13 * a.len := by
    have : (0 : ℝ) < a.len := by exact_mod_cast a.len_pos
    positivity
  rw [dot_vec, kernelSum_self, Real.mul_self_sqrt hpos.le, div_self hpos.ne']

/-- Cosine distance between word vectors, in closed form. -/
theorem cosDist_vec (φ : ℝ) (q w : Word) :
    cosDist (q.vec φ) (w.vec φ)
      = 1 - (2 * matchCount q w + adjCount q w * Real.sqrt 2)
          / (26 * Real.sqrt (q.len * w.len)) := by
  rw [cosDist, vec_unit, vec_unit, Real.sqrt_one, mul_one, div_one, dot_vec, kernelSum_eq]
  congr 1
  have hq : (0 : ℝ) ≤ 13 * q.len := by positivity
  rw [← Real.sqrt_mul hq]
  have e : 13 * (q.len : ℝ) * (13 * w.len) = 13 ^ 2 * (q.len * w.len) := by ring
  rw [e, Real.sqrt_mul (by positivity), Real.sqrt_sq (by norm_num)]
  ring

/-! ## 5. Exact ranking -/

/-- A candidate's similarity, up to a positive factor fixed by the query. -/
noncomputable def Score.val (s : Score) : ℝ := (2 * s.m + s.a * Real.sqrt 2) / Real.sqrt s.len

theorem nonnegSqrt2_iff (x y : ℤ) : nonnegSqrt2 x y = true ↔ (0 : ℝ) ≤ x + y * Real.sqrt 2 := by
  have hr := sqrt2_mul_self
  have hr0 : 0 ≤ Real.sqrt 2 := Real.sqrt_nonneg 2
  have ey : (y * Real.sqrt 2) * (y * Real.sqrt 2) = 2 * y * y := by
    linear_combination (y : ℝ) * y * hr
  unfold nonnegSqrt2
  by_cases hx : 0 ≤ x
  · have hxr : (0 : ℝ) ≤ x := by exact_mod_cast hx
    by_cases hy : 0 ≤ y
    · have hyr : (0 : ℝ) ≤ y := by exact_mod_cast hy
      simp only [hx, hy, ↓reduceIte, decide_true, Bool.true_or, true_iff]
      nlinarith [mul_nonneg hyr hr0]
    · have hyr : (y : ℝ) < 0 := by exact_mod_cast not_le.mp hy
      simp only [hx, hy, ↓reduceIte, decide_false, Bool.false_or, decide_eq_true_eq]
      constructor
      · intro h
        have h' : (2 * y * y : ℝ) ≤ x * x := by exact_mod_cast h
        by_contra hneg
        have hlt : (x : ℝ) < -(y * Real.sqrt 2) := by linarith
        have := mul_self_lt_mul_self hxr hlt
        linarith
      · intro h
        have ha : 0 ≤ -(y * Real.sqrt 2) := by nlinarith
        have := mul_self_le_mul_self ha (by linarith : -(y * Real.sqrt 2) ≤ x)
        have : (2 * y * y : ℝ) ≤ x * x := by linarith
        exact_mod_cast this
  · have hxr : (x : ℝ) < 0 := by exact_mod_cast not_le.mp hx
    by_cases hy : 0 < y
    · have hyr : (0 : ℝ) < y := by exact_mod_cast hy
      simp only [hx, hy, ↓reduceIte, decide_true, Bool.true_and, decide_eq_true_eq]
      have hyr2 : 0 ≤ y * Real.sqrt 2 := mul_nonneg hyr.le hr0
      constructor
      · intro h
        have h' : (x * x : ℝ) ≤ 2 * y * y := by exact_mod_cast h
        by_contra hneg
        have hlt : y * Real.sqrt 2 < -x := by linarith
        have := mul_self_lt_mul_self hyr2 hlt
        linarith
      · intro h
        have := mul_self_le_mul_self (by linarith : (0 : ℝ) ≤ -x)
          (by linarith : -(x : ℝ) ≤ y * Real.sqrt 2)
        have : (x * x : ℝ) ≤ 2 * y * y := by linarith
        exact_mod_cast this
    · have hyr : (y : ℝ) ≤ 0 := by exact_mod_cast not_lt.mp hy
      simp only [hx, hy, ↓reduceIte, decide_false, Bool.false_and, Bool.false_eq_true, false_iff,
        not_le]
      nlinarith [mul_nonneg (neg_nonneg.mpr hyr) hr0]

theorem atLeast_iff (s t : Score) (hs : 0 < s.len) (ht : 0 < t.len) :
    s.atLeast t = true ↔ t.val ≤ s.val := by
  have hr := sqrt2_mul_self
  have hr0 : 0 ≤ Real.sqrt 2 := Real.sqrt_nonneg 2
  have hl1 : 0 < Real.sqrt s.len := Real.sqrt_pos.mpr (by exact_mod_cast hs)
  have hl2 : 0 < Real.sqrt t.len := Real.sqrt_pos.mpr (by exact_mod_cast ht)
  have hL1 : Real.sqrt s.len * Real.sqrt s.len = s.len := Real.mul_self_sqrt (by positivity)
  have hL2 : Real.sqrt t.len * Real.sqrt t.len = t.len := Real.mul_self_sqrt (by positivity)
  have hA1 : 0 ≤ 2 * (s.m : ℝ) + s.a * Real.sqrt 2 := by positivity
  have hA2 : 0 ≤ 2 * (t.m : ℝ) + t.a * Real.sqrt 2 := by positivity
  simp only [Score.atLeast, nonnegSqrt2_iff, Score.val]
  rw [div_le_div_iff₀ hl2 hl1]
  push_cast
  have key :
      ((4 * (s.m : ℝ) * s.m + 2 * s.a * s.a) * t.len
          - (4 * (t.m : ℝ) * t.m + 2 * t.a * t.a) * s.len)
        + (4 * (s.m : ℝ) * s.a * t.len - 4 * (t.m : ℝ) * t.a * s.len) * Real.sqrt 2
      = ((2 * s.m + s.a * Real.sqrt 2) * Real.sqrt t.len)
          * ((2 * s.m + s.a * Real.sqrt 2) * Real.sqrt t.len)
        - ((2 * t.m + t.a * Real.sqrt 2) * Real.sqrt s.len)
          * ((2 * t.m + t.a * Real.sqrt 2) * Real.sqrt s.len) := by
    linear_combination
      (-(s.a : ℝ) * s.a * t.len + (t.a : ℝ) * t.a * s.len) * hr
      - (2 * (s.m : ℝ) + s.a * Real.sqrt 2) * (2 * s.m + s.a * Real.sqrt 2) * hL2
      + (2 * (t.m : ℝ) + t.a * Real.sqrt 2) * (2 * t.m + t.a * Real.sqrt 2) * hL1
  have hB : 0 ≤ (2 * (t.m : ℝ) + t.a * Real.sqrt 2) * Real.sqrt s.len := by positivity
  have hA : 0 ≤ (2 * (s.m : ℝ) + s.a * Real.sqrt 2) * Real.sqrt t.len := by positivity
  constructor
  · intro h
    exact (mul_self_le_mul_self_iff hB hA).mpr (by linarith [key])
  · intro h
    have := mul_self_le_mul_self hB h
    linarith [key]

/-- The exact integer comparison ranks words exactly as cosine distance does:
`a` is at least as close to the query `q` as `b` iff `atLeast` says so. -/
theorem rank_correct (φ : ℝ) (q a b : Word) :
    (scoreOf q a).atLeast (scoreOf q b) = true ↔
      cosDist (q.vec φ) (a.vec φ) ≤ cosDist (q.vec φ) (b.vec φ) := by
  rw [atLeast_iff _ _ a.len_pos b.len_pos, cosDist_vec, cosDist_vec, sub_le_sub_iff_left,
    Real.sqrt_mul (Nat.cast_nonneg _), Real.sqrt_mul (Nat.cast_nonneg _)]
  simp only [Score.val, scoreOf]
  have hq : 0 < Real.sqrt q.len := Real.sqrt_pos.mpr (by exact_mod_cast q.len_pos)
  have e : ∀ X m : ℝ, X / (26 * (Real.sqrt q.len * m)) = X / m / (26 * Real.sqrt q.len) := by
    intro X m; ring
  rw [e, e, div_le_div_iff_of_pos_right (by positivity)]

end Formal
