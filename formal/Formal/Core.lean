/-!
# Stroke script and exact word search — executable core (no Mathlib)

Every Unicode code point is written as 13 base-3 digits (3¹³ = 1,594,323 >
0x10FFFF), each drawn as a stroke: `\` = 0 (slope 135°), `|` = 1 (90°),
`/` = 2 (45°). A word puts one code point in each slot (at most 24). Similarity between two words only depends
on how many aligned strokes are equal (`M`, cos 0° = 1) or 45° apart (`A`,
cos 45° = √2/2):

    similarity = (2M + A·√2) / (26·√(n·m))

`Formal.Proofs` proves this equals the cosine similarity of the actual
936-dimensional vectors stored in pgvector, and that `Score.atLeast` ranks
words exactly as pgvector's cosine distance does — with no floating point.

Scope: letters/digits sit on the word's language plane, while emoji, math and
special characters sit on shared planes at other angles. The proofs model
words whose characters share one plane, so the exact search accepts only
ASCII letters and digits (Lean has no Unicode category tables).
-/

namespace Formal

inductive Stroke where
  | back -- `\`, slope 135°
  | bar  -- `|`, slope 90°
  | fwd  -- `/`, slope 45°
  deriving DecidableEq, Repr, Inhabited

namespace Stroke

def ofDigit (d : Nat) : Stroke :=
  match d % 3 with
  | 0 => back
  | 1 => bar
  | _ => fwd

def toDigit : Stroke → Nat
  | back => 0
  | bar => 1
  | fwd => 2

def toChar : Stroke → Char
  | back => '\\'
  | bar => '|'
  | fwd => '/'

end Stroke

/-- Place values of the 13 base-3 digits, most significant first. -/
def places : List Nat :=
  [531441, 177147, 59049, 19683, 6561, 2187, 729, 243, 81, 27, 9, 3, 1]

/-- A code point as 13 strokes (same as the TypeScript `TernaryStrokeEncoder`). -/
def encode (n : Nat) : List Stroke := places.map fun p => Stroke.ofDigit (n / p)

def decode (s : List Stroke) : Nat := s.foldl (fun acc d => 3 * acc + d.toDigit) 0

/-- A word of 1–24 characters; `glyph i j` is stroke `j` of character `i`.
Slots `i ≥ len` are padding and never read. -/
structure Word where
  len : Nat
  len_pos : 0 < len
  len_le : len ≤ 24
  glyph : Fin 24 → Fin 13 → Stroke

/-- 1 when two aligned strokes are equal (cos 0° = 1). -/
def matchK (a b : Stroke) : Nat := if a = b then 1 else 0

/-- 1 when two aligned strokes are 45° apart: different, one of them `|`. -/
def adjK (a b : Stroke) : Nat := if a ≠ b ∧ (a = .bar ∨ b = .bar) then 1 else 0

/-- Sum of `k` over the 13 strokes of every slot that both words use. -/
def slotSum (k : Stroke → Stroke → Nat) (a b : Word) : Nat :=
  (List.ofFn fun i : Fin 24 =>
    if i.val < a.len ∧ i.val < b.len then
      (List.ofFn fun j : Fin 13 => k (a.glyph i j) (b.glyph i j)).sum
    else 0).sum

def matchCount (a b : Word) : Nat := slotSum matchK a b

def adjCount (a b : Word) : Nat := slotSum adjK a b

/-- Decides `0 ≤ x + y·√2` exactly, using integers only. -/
def nonnegSqrt2 (x y : Int) : Bool :=
  if 0 ≤ x then decide (0 ≤ y) || decide (2 * y * y ≤ x * x)
  else decide (0 < y) && decide (x * x ≤ 2 * y * y)

/-- What a candidate contributes to its similarity with a fixed query. -/
structure Score where
  m : Nat   -- M: equal strokes
  a : Nat   -- A: strokes 45° apart
  len : Nat -- candidate length
  deriving Repr, DecidableEq

def scoreOf (q w : Word) : Score := ⟨matchCount q w, adjCount q w, w.len⟩

/-- `s.atLeast t` decides exactly whether `s` is at least as similar to the
query as `t`: (2M₁ + A₁√2)/√len₁ ≥ (2M₂ + A₂√2)/√len₂. Both sides are ≥ 0, so
square them; (2M + A√2)² = (4M² + 2A²) + 4MA·√2. -/
def Score.atLeast (s t : Score) : Bool :=
  let m1 : Int := s.m
  let a1 : Int := s.a
  let l1 : Int := s.len
  let m2 : Int := t.m
  let a2 : Int := t.a
  let l2 : Int := t.len
  nonnegSqrt2 ((4 * m1 * m1 + 2 * a1 * a1) * l2 - (4 * m2 * m2 + 2 * a2 * a2) * l1)
    (4 * m1 * a1 * l2 - 4 * m2 * a2 * l1)

/-- Exact-search words: 1–24 ASCII letters or digits (all on the language plane). -/
def isWordChar (c : Char) : Bool := c.isAlphanum

def Word.ofString? (s : String) : Option Word :=
  let cs := s.toList
  if h : 0 < cs.length ∧ cs.length ≤ 24 ∧ cs.all isWordChar = true then
    some
      { len := cs.length
        len_pos := h.1
        len_le := h.2.1
        glyph := fun i j => (encode (cs.getD i.val 'a').toNat).getD j.val .bar }
  else none

def strokeScript (s : String) : String :=
  " ".intercalate (s.toList.map fun c => String.ofList ((encode c.toNat).map Stroke.toChar))

end Formal
