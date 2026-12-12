import Mathlib
import Formal.Proofs

set_option linter.style.header false

/-!
# One number ↔ one 3D cell

A code point's 13 strokes are dealt out like cards: positions 0, 3, 6, 9, 12
go to x, positions 1, 4, 7, 10 to y and 2, 5, 8, 11 to z. Read in base 3, that
gives a cell in a 243 × 81 × 81 grid (3^5 · 3^4 · 3^4 = 3^13 cells).

* `cellOf_injective`: two code points never share a cell, so the cell gives the
  code point back.
* `cellOf_bounds`: every cell is inside the grid.

Same layout as the TypeScript `TritLattice`.
-/

namespace Formal

/-- Deal 13 strokes into the x, y and z digit strings. -/
def deal : List Stroke → List Stroke × List Stroke × List Stroke
  | [a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12] =>
      ([a0, a3, a6, a9, a12], [a1, a4, a7, a10], [a2, a5, a8, a11])
  | l => (l, [], [])

/-- The cell of a stroke string: each coordinate read in base 3. -/
def cellOfStrokes (l : List Stroke) : Nat × Nat × Nat :=
  match deal l with
  | (x, y, z) => (decode x, decode y, decode z)

/-- The 3D cell of a code point. -/
def cellOf (n : Nat) : Nat × Nat × Nat := cellOfStrokes (encode n)

example : cellOf 100 = (1, 2, 3) := by decide
example : cellOf 65 = (8, 1, 0) := by decide

theorem Stroke.toDigit_lt (s : Stroke) : s.toDigit < 3 := by
  cases s <;> decide

theorem Stroke.toDigit_inj {s t : Stroke} (h : s.toDigit = t.toDigit) : s = t := by
  cases s <;> cases t <;> simp_all [Stroke.toDigit]

theorem decode_inj5 {a b c d e a' b' c' d' e' : Stroke}
    (h : decode [a, b, c, d, e] = decode [a', b', c', d', e']) :
    a = a' ∧ b = b' ∧ c = c' ∧ d = d' ∧ e = e' := by
  simp only [decode, List.foldl] at h
  have := a.toDigit_lt; have := b.toDigit_lt; have := c.toDigit_lt
  have := d.toDigit_lt; have := e.toDigit_lt
  have := a'.toDigit_lt; have := b'.toDigit_lt; have := c'.toDigit_lt
  have := d'.toDigit_lt; have := e'.toDigit_lt
  exact ⟨Stroke.toDigit_inj (by omega), Stroke.toDigit_inj (by omega),
    Stroke.toDigit_inj (by omega), Stroke.toDigit_inj (by omega),
    Stroke.toDigit_inj (by omega)⟩

theorem decode_inj4 {a b c d a' b' c' d' : Stroke}
    (h : decode [a, b, c, d] = decode [a', b', c', d']) :
    a = a' ∧ b = b' ∧ c = c' ∧ d = d' := by
  simp only [decode, List.foldl] at h
  have := a.toDigit_lt; have := b.toDigit_lt; have := c.toDigit_lt
  have := d.toDigit_lt
  have := a'.toDigit_lt; have := b'.toDigit_lt; have := c'.toDigit_lt
  have := d'.toDigit_lt
  exact ⟨Stroke.toDigit_inj (by omega), Stroke.toDigit_inj (by omega),
    Stroke.toDigit_inj (by omega), Stroke.toDigit_inj (by omega)⟩

/-- Two 13-stroke strings in the same cell are the same string. -/
theorem cellOfStrokes_inj {l l' : List Stroke} (hl : l.length = 13)
    (hl' : l'.length = 13) (h : cellOfStrokes l = cellOfStrokes l') : l = l' := by
  match l, l', hl, hl' with
  | [_, _, _, _, _, _, _, _, _, _, _, _, _],
    [_, _, _, _, _, _, _, _, _, _, _, _, _], _, _ =>
    simp only [cellOfStrokes, deal, Prod.mk.injEq] at h
    obtain ⟨hx, hy, hz⟩ := h
    obtain ⟨_, _, _, _, _⟩ := decode_inj5 hx
    obtain ⟨_, _, _, _⟩ := decode_inj4 hy
    obtain ⟨_, _, _, _⟩ := decode_inj4 hz
    subst_vars
    rfl

/-- Distinct code points (indeed any n < 3^13) never share a 3D cell. -/
theorem cellOf_injective {n m : Nat} (hn : n < 1594323) (hm : m < 1594323)
    (h : cellOf n = cellOf m) : n = m :=
  encode_injective hn hm
    (cellOfStrokes_inj (encode_length n) (encode_length m) h)

/-- Every Unicode code point gets its own cell. -/
theorem unicode_cells_distinct {n m : Nat} (hn : n ≤ 0x10FFFF) (hm : m ≤ 0x10FFFF)
    (h : cellOf n = cellOf m) : n = m :=
  cellOf_injective (by omega) (by omega) h

/-- Every cell lies inside the 243 × 81 × 81 grid. -/
theorem cellOf_bounds (n : Nat) :
    (cellOf n).1 < 243 ∧ (cellOf n).2.1 < 81 ∧ (cellOf n).2.2 < 81 := by
  have hl := encode_length n
  unfold cellOf
  generalize encode n = l at hl ⊢
  match l, hl with
  | [a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12], _ =>
    simp only [cellOfStrokes, deal, decode, List.foldl]
    have := a0.toDigit_lt; have := a1.toDigit_lt; have := a2.toDigit_lt
    have := a3.toDigit_lt; have := a4.toDigit_lt; have := a5.toDigit_lt
    have := a6.toDigit_lt; have := a7.toDigit_lt; have := a8.toDigit_lt
    have := a9.toDigit_lt; have := a10.toDigit_lt; have := a11.toDigit_lt
    have := a12.toDigit_lt
    omega

end Formal
