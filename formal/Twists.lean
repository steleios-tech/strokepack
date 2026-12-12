-- Checked versions of the twist/flatten claims made for a proposed
-- "Spherical Vector Encryption" scheme. Compile: lake env lean Twists.lean
import Mathlib.Tactic.Ring
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.LinearCombination
import Mathlib.Tactic.FinCases
import Mathlib.Data.Fintype.Basic

@[ext] structure Vec3 where
  x : Int
  y : Int
  z : Int
  deriving Repr, DecidableEq

@[ext] structure Slope2 where
  a : Int
  b : Int
  deriving Repr, DecidableEq

def dot (u v : Vec3) : Int := u.x * v.x + u.y * v.y + u.z * v.z
def smul (k : Int) (v : Vec3) : Vec3 := ⟨k * v.x, k * v.y, k * v.z⟩
def vadd (u v : Vec3) : Vec3 := ⟨u.x + v.x, u.y + v.y, u.z + v.z⟩
def cross (u v : Vec3) : Vec3 :=
  ⟨u.y * v.z - u.z * v.y, u.z * v.x - u.x * v.z, u.x * v.y - u.y * v.x⟩
def flipS (b : Bool) (v : Int) : Int := if b then v else -v

-- Octahedral twist (sign flips + cyclic axis turn)
structure TwistKey where
  fx : Bool
  fy : Bool
  fz : Bool
  rot : Fin 3

def turnAxes (r : Fin 3) (v : Vec3) : Vec3 :=
  match r.val with
  | 0 => v
  | 1 => ⟨v.y, v.z, v.x⟩
  | _ => ⟨v.z, v.x, v.y⟩
def unturnAxes (r : Fin 3) (v : Vec3) : Vec3 :=
  match r.val with
  | 0 => v
  | 1 => ⟨v.z, v.x, v.y⟩
  | _ => ⟨v.y, v.z, v.x⟩
def applyFlips (k : TwistKey) (v : Vec3) : Vec3 :=
  ⟨flipS k.fx v.x, flipS k.fy v.y, flipS k.fz v.z⟩
def twist (k : TwistKey) (v : Vec3) : Vec3 := turnAxes k.rot (applyFlips k v)
def untwist (k : TwistKey) (w : Vec3) : Vec3 := applyFlips k (unturnAxes k.rot w)

theorem untwist_twist (k : TwistKey) (v : Vec3) : untwist k (twist k v) = v := by
  obtain ⟨fx, fy, fz, r⟩ := k
  fin_cases r <;> cases fx <;> cases fy <;> cases fz <;>
    simp [untwist, twist, applyFlips, turnAxes, unturnAxes, flipS]

/-- The twist keeps every dot product: so it keeps plane membership, but it
also keeps every distance, which is exactly what an attacker can see. -/
theorem twist_dot (k : TwistKey) (u v : Vec3) : dot (twist k u) (twist k v) = dot u v := by
  obtain ⟨fx, fy, fz, r⟩ := k
  fin_cases r <;> cases fx <;> cases fy <;> cases fz <;>
    simp [dot, twist, applyFlips, turnAxes, flipS] <;> ring

theorem twist_preserves_plane (k : TwistKey) (n c : Vec3) (h : dot n c = 0) :
    dot (twist k n) (twist k c) = 0 := by rw [twist_dot]; exact h

theorem twist_linear (k : TwistKey) (a b : Int) (e1 e2 : Vec3) :
    twist k (vadd (smul a e1) (smul b e2)) = vadd (smul a (twist k e1)) (smul b (twist k e2)) := by
  obtain ⟨fx, fy, fz, r⟩ := k
  fin_cases r <;> cases fx <;> cases fy <;> cases fz <;>
    ext <;> simp [twist, applyFlips, turnAxes, flipS, vadd, smul] <;> ring

-- Language plane and "slope of the slope"
structure LangPlane where
  n : Vec3
  e1 : Vec3
  e2 : Vec3
  orth1 : dot n e1 = 0
  orth2 : dot n e2 = 0
  orth12 : dot e1 e2 = 0
  nz1 : dot e1 e1 ≠ 0
  nz2 : dot e2 e2 ≠ 0

def toCenterVec (P : LangPlane) (s : Slope2) : Vec3 := vadd (smul s.a P.e1) (smul s.b P.e2)
def flattenScaled (P : LangPlane) (c : Vec3) : Slope2 := ⟨dot c P.e1, dot c P.e2⟩

theorem char_in_plane (P : LangPlane) (s : Slope2) : dot P.n (toCenterVec P s) = 0 := by
  have h1 := P.orth1; have h2 := P.orth2
  simp only [toCenterVec, vadd, smul, dot] at *
  linear_combination s.a * h1 + s.b * h2

theorem flatten_exact (P : LangPlane) (s : Slope2) :
    flattenScaled P (toCenterVec P s) = ⟨s.a * dot P.e1 P.e1, s.b * dot P.e2 P.e2⟩ := by
  have h12 := P.orth12
  simp only [flattenScaled, toCenterVec, vadd, smul, dot] at *
  ext
  · linear_combination s.b * h12
  · linear_combination s.a * h12

theorem unique_in_plane (P : LangPlane) (s1 s2 : Slope2)
    (h : toCenterVec P s1 = toCenterVec P s2) : s1 = s2 := by
  have f1 := congrArg (flattenScaled P) h
  rw [flatten_exact, flatten_exact] at f1
  simp only [Slope2.mk.injEq] at f1
  obtain ⟨ha, hb⟩ := f1
  ext
  · exact mul_right_cancel₀ P.nz1 ha
  · exact mul_right_cancel₀ P.nz2 hb

theorem cross_on_both (n1 n2 : Vec3) :
    dot n1 (cross n1 n2) = 0 ∧ dot n2 (cross n1 n2) = 0 := by
  constructor <;> simp [dot, cross] <;> ring

-- Inner 2D twist
structure InnerKey where
  sa : Bool
  sb : Bool
  sw : Bool
def twist2 (k : InnerKey) (s : Slope2) : Slope2 :=
  let s' : Slope2 := ⟨flipS k.sa s.a, flipS k.sb s.b⟩
  if k.sw then ⟨s'.b, s'.a⟩ else s'
def untwist2 (k : InnerKey) (s : Slope2) : Slope2 :=
  let s' : Slope2 := if k.sw then ⟨s.b, s.a⟩ else s
  ⟨flipS k.sa s'.a, flipS k.sb s'.b⟩

theorem untwist2_twist2 (k : InnerKey) (s : Slope2) : untwist2 k (twist2 k s) = s := by
  obtain ⟨sa, sb, sw⟩ := k
  cases sa <;> cases sb <;> cases sw <;> simp [untwist2, twist2, flipS]

-- Security: one known (plain, twisted) pair with distinct non-zero
-- coordinates is enough to read the whole key.
def known : Vec3 := ⟨1, 2, 3⟩
theorem key_recovered (k1 k2 : TwistKey) (h : twist k1 known = twist k2 known) :
    k1.fx = k2.fx ∧ k1.fy = k2.fy ∧ k1.fz = k2.fz ∧ k1.rot = k2.rot := by
  obtain ⟨a1, b1, c1, r1⟩ := k1
  obtain ⟨a2, b2, c2, r2⟩ := k2
  fin_cases r1 <;> fin_cases r2 <;> cases a1 <;> cases b1 <;> cases c1 <;>
    cases a2 <;> cases b2 <;> cases c2 <;>
    simp_all [twist, applyFlips, turnAxes, flipS, known]

-- The scheme's own test example: the "encrypted" character equals the plaintext.
def charVec : Vec3 := ⟨1, 1, -1⟩
def myKey : TwistKey := ⟨false, true, false, 1⟩
example : twist myKey charVec = charVec := by decide
