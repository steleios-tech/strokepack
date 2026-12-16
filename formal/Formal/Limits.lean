import Mathlib
import Formal.Bundle

/-!
# What the packing, the 2D trace and the VM byte check can and cannot do

`Formal.Bundle` is the v0.3.0 bundle's own model with its three broken proof steps repaired.
-/

namespace StrokepackV2.Limits

open StrokepackEqualAreaAtlas

/-! ## Packing -/

/-- The "radix-243" ASCII byte is the ASCII byte itself. -/
theorem ascii_packing_is_identity (cp : Nat) (h : cp < 128) :
    encodeDenseAsciiByte cp = some (UInt8.ofNat cp) := by
  have h5 : cp < 3 ^ 5 := by omega
  have h' : cp < ASCII_MAX := h
  simp only [encodeDenseAsciiByte, h', ↓reduceIte, decode_encode_exact 5 cp h5]

/-- 21 bits hold every scalar value, and 20 bits cannot: fixed-width packing is optimal there. -/
theorem unicode_needs_21_bits :
    1112064 ≤ 2 ^ 21 ∧ ¬ ∃ f : Fin 1112064 → Fin (2 ^ 20), Function.Injective f := by
  refine ⟨by norm_num, ?_⟩
  rintro ⟨f, hf⟩
  have := Fintype.card_le_of_injective f hf
  simp only [Fintype.card_fin] at this
  omega

/-! ## The 2D trace -/

/-- The bundle's `trace_codepoint_fast` with unit steps. -/
def trace (cp : Nat) : Int × Int :=
  if cp < 128 then (traceHorizontalSign (encodeTrits 5 cp), 5)
  else (traceHorizontalSign (encodeTrits 13 cp), 13)

theorem sign_bound (l : List TritGlyph) :
    -(l.length : Int) ≤ traceHorizontalSign l ∧ traceHorizontalSign l ≤ l.length := by
  induction l with
  | nil => simp [traceHorizontalSign]
  | cons g gs ih =>
      simp only [traceHorizontalSign, List.length_cons, Nat.cast_add, Nat.cast_one]
      cases g <;> simp only [TritGlyph.hSign] <;> omega

theorem encodeTrits_length (k n : Nat) : (encodeTrits k n).length = k := by
  induction k generalizing n with
  | zero => rfl
  | succ k ih => simp [encodeTrits, ih]

/-- Every code point lands on one of these 38 points. -/
def tracePoints : Finset (Int × Int) :=
  (Finset.Icc (-5) 5 ×ˢ {5}) ∪ (Finset.Icc (-13) 13 ×ˢ {13})

theorem tracePoints_card : tracePoints.card = 38 := by decide

theorem trace_mem (cp : Nat) : trace cp ∈ tracePoints := by
  unfold trace tracePoints
  split
  · have := sign_bound (encodeTrits 5 cp)
    rw [encodeTrits_length] at this
    simp only [Finset.mem_union, Finset.mem_product, Finset.mem_Icc, Finset.mem_singleton]
    left; exact ⟨⟨by omega, by omega⟩, trivial⟩
  · have := sign_bound (encodeTrits 13 cp)
    rw [encodeTrits_length] at this
    simp only [Finset.mem_union, Finset.mem_product, Finset.mem_Icc, Finset.mem_singleton]
    right; exact ⟨⟨by omega, by omega⟩, trivial⟩

/-- So the trace is not reversible: `A` and DEL share a point. -/
theorem trace_collision : trace 65 = trace 127 := by decide

/-- The Rust code looks 5-stroke ASCII up in the 6-stroke table, so every ASCII result is one
too low against the model and the bundle's own conformance vectors. -/
theorem ascii_lut_off_by_one : ∀ cp < 128,
    traceHorizontalSign (encodeTrits 6 cp) = traceHorizontalSign (encodeTrits 5 cp) - 1 := by
  decide

/-! ## Fixed-point resolution -/

/-- The bundle's strip is 411,775 Q16 units high. One plane column cannot hold all of Unicode. -/
theorem q16_column_too_coarse :
    ¬ ∃ f : Fin 1112064 → Fin 411776, Function.Injective f := by
  rintro ⟨f, hf⟩
  have := Fintype.card_le_of_injective f hf
  simp only [Fintype.card_fin] at this
  omega

/-! ## An exact integer 2D address: (plane, code point) -/

def address (plane cp : Nat) : Nat := plane * 1114112 + cp

theorem address_roundtrip (plane cp : Nat) (h : cp < 1114112) :
    address plane cp / 1114112 = plane ∧ address plane cp % 1114112 = cp := by
  unfold address; omega

/-- With 49 planes the address fits 26 bits and 17 strokes. -/
theorem address_fits (plane cp : Nat) (hp : plane < 49) (h : cp < 1114112) :
    address plane cp < 2 ^ 26 ∧ address plane cp < 3 ^ 17 := by
  unfold address; omega

/-! ## The VM -/

/-- A single flipped bit can turn one legal opcode into another: the `≥ 243` check misses it. -/
theorem bit_flip_missed :
    decodeTritOp (0 ^^^ 1) = some .nop ∧ decodeTritOp 0 = some .halt := by decide

/-- `i32::MIN / -1` does not fit in `i32`, so the VM's unchecked `Div` can fault. -/
theorem div_overflows_i32 : (-2 ^ 31 : Int) / (-1) > 2 ^ 31 - 1 := by norm_num

end StrokepackV2.Limits
