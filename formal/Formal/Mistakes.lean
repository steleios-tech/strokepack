import Formal.Blocks

/-!
# Counting typing mistakes

`src/services/donut/LetterTree.ts` and `Mistakes.ts`: how far a word is from what was typed. A
mistake is a letter that is missing, extra or wrong, or two neighbours swapped and not changed
again. This file proves that the bit-by-bit counter gives the textbook table, that dropping a branch
of the letter tree never drops a word that should be found, and that a search may stop as soon as it
has enough words.

That the code matches this model is covered by tests, not proved.
-/

namespace StrokepackV2.Mistakes

variable {α : Type*} [DecidableEq α]

/-- The textbook table: mistakes between the first `i` letters typed (`q`) and the first `k` letters
of a word (`w`). -/
def table (q w : ℕ → α) : ℕ → ℕ → ℕ
  | 0, k => k
  | i + 1, 0 => i + 1
  | 1, k + 1 =>
    min (min (table q w 0 (k + 1) + 1) (table q w 1 k + 1))
      (table q w 0 k + if q 0 = w k then 0 else 1)
  | i + 2, 1 =>
    min (min (table q w (i + 1) 1 + 1) (table q w (i + 2) 0 + 1))
      (table q w (i + 1) 0 + if q (i + 1) = w 0 then 0 else 1)
  | i + 2, k + 2 =>
    min (min (min (table q w (i + 1) (k + 2) + 1) (table q w (i + 2) (k + 1) + 1))
      (table q w (i + 1) (k + 1) + if q (i + 1) = w (k + 1) then 0 else 1))
      (if q (i + 1) = w k ∧ q i = w (k + 1) then table q w i k + 1
        else table q w (i + 1) (k + 1) + 1)
termination_by i k => i + k

/-- The neighbours at `(i, k)` were typed the wrong way round. -/
def Swapped (q w : ℕ → α) (i k : ℕ) : Prop :=
  1 ≤ i ∧ 1 ≤ k ∧ q i = w (k - 1) ∧ q (i - 1) = w k

@[simp] theorem table_zero_left (q w : ℕ → α) (k : ℕ) : table q w 0 k = k := by
  unfold table; rfl

@[simp] theorem table_zero_right (q w : ℕ → α) (i : ℕ) : table q w i 0 = i := by
  cases i <;> simp [table]

/-- One cell of the table, whichever border it is near: it is at most every way to reach it, and
it is one of them. -/
theorem cell (q w : ℕ → α) (i k : ℕ) :
    table q w (i + 1) (k + 1) ≤ table q w i (k + 1) + 1 ∧
    table q w (i + 1) (k + 1) ≤ table q w (i + 1) k + 1 ∧
    table q w (i + 1) (k + 1) ≤ table q w i k + 1 ∧
    (q i = w k → table q w (i + 1) (k + 1) ≤ table q w i k) ∧
    (Swapped q w i k → table q w (i + 1) (k + 1) ≤ table q w (i - 1) (k - 1) + 1) ∧
    (table q w (i + 1) (k + 1) = table q w i (k + 1) + 1 ∨
      table q w (i + 1) (k + 1) = table q w (i + 1) k + 1 ∨
      table q w (i + 1) (k + 1) = table q w i k + 1 ∨
      (q i = w k ∧ table q w (i + 1) (k + 1) = table q w i k) ∨
      (Swapped q w i k ∧ table q w (i + 1) (k + 1) = table q w (i - 1) (k - 1) + 1)) := by
  rcases i with _ | i <;> rcases k with _ | k
  · have h := table.eq_3 q w 0
    simp only [Swapped, Nat.zero_add] at h ⊢
    by_cases h1 : q 0 = w 0 <;> simp only [h1, ite_true, ite_false] at h <;>
      refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> grind
  · have h := table.eq_3 q w (k + 1)
    simp only [Swapped, Nat.zero_add] at h ⊢
    by_cases h1 : q 0 = w (k + 1) <;> simp only [h1, ite_true, ite_false] at h <;>
      refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> grind
  · have h := table.eq_4 q w i
    simp only [Swapped, Nat.zero_add] at h ⊢
    by_cases h1 : q (i + 1) = w 0 <;> simp only [h1, ite_true, ite_false] at h <;>
      refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> grind
  · have h := table.eq_5 q w i k
    simp only [Swapped, Nat.add_sub_cancel] at h ⊢
    by_cases h1 : q (i + 1) = w (k + 1) <;>
      by_cases h2 : q (i + 1) = w k ∧ q i = w (k + 1) <;>
      simp only [h1, h2, ite_true, ite_false] at h <;>
      refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> grind

/-- Neighbouring cells differ by at most 1, and a step down the diagonal never lowers the count. -/
theorem neighbours (q w : ℕ → α) (n : ℕ) : ∀ i k, i + k = n →
    table q w i k ≤ table q w (i + 1) k + 1 ∧
    table q w i k ≤ table q w i (k + 1) + 1 ∧
    table q w i k ≤ table q w (i + 1) (k + 1) := by
  induction n using Nat.strong_induction_on with
  | _ n ih =>
    intro i k hn
    have ha : table q w i k ≤ table q w (i + 1) k + 1 := by
      rcases k with _ | k
      · simp; omega
      · rcases i with _ | i
        · have := (ih k (by omega) 0 k (by omega)).1
          obtain ⟨-, -, -, -, -, h | h | h | ⟨-, h⟩ | ⟨h', -⟩⟩ := cell q w 0 k
          all_goals first | (simp at *; omega) | exact absurd h'.1 (by omega)
        · have h1 := (ih (i + 1 + k) (by omega) (i + 1) k rfl).1
          have h2 := (cell q w i k).2.1
          have h3 := (cell q w i k).1
          obtain ⟨-, -, -, -, -, h | h | h | ⟨-, h⟩ | ⟨h', h⟩⟩ := cell q w (i + 1) k
          · omega
          · omega
          · omega
          · omega
          · obtain ⟨k, rfl⟩ : ∃ j, k = j + 1 := ⟨k - 1, by have := h'.2.1; omega⟩
            have h4 := (cell q w i k).2.2.1
            simp only [Nat.add_sub_cancel] at h
            omega
    have hb : table q w i k ≤ table q w i (k + 1) + 1 := by
      rcases i with _ | i
      · simp; omega
      · rcases k with _ | k
        · have := (ih i (by omega) i 0 (by omega)).2.1
          obtain ⟨-, -, -, -, -, h | h | h | ⟨-, h⟩ | ⟨h', -⟩⟩ := cell q w i 0
          all_goals first | (simp at *; omega) | exact absurd h'.2.1 (by omega)
        · have h1 := (ih (i + (k + 1)) (by omega) i (k + 1) rfl).2.1
          have h2 := (cell q w i k).1
          have h3 := (cell q w i k).2.1
          obtain ⟨-, -, -, -, -, h | h | h | ⟨-, h⟩ | ⟨h', h⟩⟩ := cell q w i (k + 1)
          · omega
          · omega
          · omega
          · omega
          · obtain ⟨i, rfl⟩ : ∃ j, i = j + 1 := ⟨i - 1, by have := h'.1; omega⟩
            have h4 := (cell q w i k).2.2.1
            simp only [Nat.add_sub_cancel] at h
            omega
    refine ⟨ha, hb, ?_⟩
    obtain ⟨-, -, -, -, -, h | h | h | ⟨-, h⟩ | ⟨h', h⟩⟩ := cell q w i k
    · omega
    · omega
    · omega
    · omega
    · obtain ⟨i, rfl⟩ : ∃ j, i = j + 1 := ⟨i - 1, by have := h'.1; omega⟩
      obtain ⟨k, rfl⟩ : ∃ j, k = j + 1 := ⟨k - 1, by have := h'.2.1; omega⟩
      have h4 := (cell q w i k).2.2.1
      simp only [Nat.add_sub_cancel] at h
      omega

theorem up_le (q w : ℕ → α) (i k : ℕ) : table q w (i + 1) k ≤ table q w i k + 1 := by
  rcases k with _ | k
  · simp
  · exact (cell q w i k).1

theorem across_le (q w : ℕ → α) (i k : ℕ) : table q w i (k + 1) ≤ table q w i k + 1 := by
  rcases i with _ | i
  · simp
  · exact (cell q w i k).2.1

/-! ## Dropping a branch -/

/-- The count is at least the difference in length, so only starts of about `k` letters matter. -/
theorem length_gap (q w : ℕ → α) (i k : ℕ) :
    k ≤ table q w i k + i ∧ i ≤ table q w i k + k := by
  constructor
  · induction i with
    | zero => simp
    | succ i ih => have := (neighbours q w _ i k rfl).1; omega
  · induction k with
    | zero => simp
    | succ k ih => have := (neighbours q w _ i k rfl).2.1; omega

/-- **The least count in a column never falls as letters are added.** -/
theorem least_never_falls (q w : ℕ → α) (c n k : ℕ) (h : ∀ i ≤ n, c ≤ table q w i k) :
    ∀ j, k ≤ j → ∀ i ≤ n, c ≤ table q w i j := by
  intro j hj
  induction j, hj using Nat.le_induction with
  | base => exact h
  | succ j _ ih =>
    intro i
    induction i with
    | zero => intro _; have := ih 0 (by omega); simp at *; omega
    | succ i ihi =>
      intro hi
      have h1 := ihi (by omega)
      have h2 := ih i (by omega)
      have h3 := ih (i + 1) hi
      have := (neighbours q w _ i j rfl).2.2
      omega

/-- The table only depends on the letters read so far, so words that start alike share it. -/
theorem shared_start (q w w' : ℕ → α) (n : ℕ) : ∀ i k, i + k = n → (∀ j < k, w j = w' j) →
    table q w i k = table q w' i k := by
  induction n using Nat.strong_induction_on with
  | _ n ih =>
    intro i k hn hw
    rcases i with _ | i
    · simp
    rcases k with _ | k
    · simp
    have h1 := ih (i + (k + 1)) (by omega) i (k + 1) rfl hw
    have h2 := ih (i + 1 + k) (by omega) (i + 1) k rfl fun j hj => hw j (by omega)
    have h3 := ih (i + k) (by omega) i k rfl fun j hj => hw j (by omega)
    have h4 := ih (i - 1 + (k - 1)) (by omega) (i - 1) (k - 1) rfl fun j hj => hw j (by omega)
    have hk := hw k (by omega)
    have hk' := hw (k - 1) (by omega)
    obtain ⟨a1, a2, a3, a4, a5, a6⟩ := cell q w i k
    obtain ⟨b1, b2, b3, b4, b5, b6⟩ := cell q w' i k
    have hs : Swapped q w i k ↔ Swapped q w' i k := by simp only [Swapped, hk, hk']
    rw [hk] at a4 a6
    rw [hs] at a5 a6
    apply le_antisymm
    · rcases b6 with h | h | h | ⟨e, h⟩ | ⟨e, h⟩
      · omega
      · omega
      · omega
      · have := a4 e; omega
      · have := a5 e; omega
    · rcases a6 with h | h | h | ⟨e, h⟩ | ⟨e, h⟩
      · omega
      · omega
      · omega
      · have := b4 e; omega
      · have := b5 e; omega

/-- **Dropping a branch never loses a word.** If, after `k` letters, every start of the query whose
length is within `most` of `k` already has more than `most` mistakes, then so has every word that
shares those `k` letters. `n` is the length of the query and `j` that of the word. -/
theorem drop_exact (q w w' : ℕ → α) (most n k j : ℕ)
    (hdead : ∀ i ≤ n, k ≤ i + most → i ≤ k + most → most < table q w i k)
    (hshared : ∀ m < k, w m = w' m) (hj : k ≤ j) : most < table q w' n j := by
  refine least_never_falls q w' (most + 1) n k (fun i hi => ?_) j hj n le_rfl
  rw [← shared_start q w w' _ i k rfl hshared]
  by_cases h1 : k ≤ i + most
  · by_cases h2 : i ≤ k + most
    · exact hdead i hi h1 h2
    · have := (length_gap q w i k).2; omega
  · have := (length_gap q w i k).1; omega

/-! ## Stopping early -/

open Formal.Blocks in
/-- **A search may stop when it has enough words.** `mistakes` comes first in the ranking `f`
(`hf`). If `k` words have at most `most` mistakes, the `k` best of all the words are the `k` best of
those. The same fact covers the second rule, the first letter. -/
theorem stop_exact {β K : Type*} [LinearOrder K] [DecidableEq β] (f : β → K) (mistakes : β → ℕ)
    (hf : ∀ x y, mistakes x < mistakes y → f x < f y) (S : Finset β) (most k : ℕ)
    (hk : k ≤ (S.filter (mistakes · ≤ most)).card) {y : β} (hy : y ∈ S) :
    (inTop f S k y ↔ mistakes y ≤ most ∧ inTop f (S.filter (mistakes · ≤ most)) k y) := by
  set near := S.filter (mistakes · ≤ most) with hnear
  have hsplit : S \ S.filter (¬ mistakes · ≤ most) = near := by
    ext z; simp only [hnear, Finset.mem_sdiff, Finset.mem_filter]; tauto
  have hfar : ∀ x ∈ S.filter (¬ mistakes · ≤ most), ¬ inTop f S k x := fun x hx =>
    not_inTop_of_k_better f (Finset.filter_subset _ S) hk fun t ht =>
      hf t x (by have := (Finset.mem_filter.1 ht).2; have := (Finset.mem_filter.1 hx).2; omega)
  by_cases h : mistakes y ≤ most
  · have hy' : y ∉ S.filter (¬ mistakes · ≤ most) := by simp [h]
    rw [← inTop_sdiff f hfar hy', hsplit]
    simp [h]
  · have := hfar y (Finset.mem_filter.2 ⟨hy, h⟩)
    simp [h, this]

/-! ## The bit-by-bit counter -/

/-- What one letter of a word does to the counter, on 32-bit numbers: the code of `within`. -/
structure State where
  up : BitVec 32
  down : BitVec 32
  same : BitVec 32
  equal : BitVec 32

def newSame (s : State) (equal : BitVec 32) : BitVec 32 :=
  (((equal &&& s.up) + s.up) ^^^ s.up) ||| equal ||| s.down |||
    (((~~~s.same &&& equal) <<< 1) &&& s.equal)
def rise (s : State) (equal : BitVec 32) : BitVec 32 := s.down ||| ~~~(newSame s equal ||| s.up)
def fall (s : State) (equal : BitVec 32) : BitVec 32 := newSame s equal &&& s.up
def step (s : State) (equal : BitVec 32) : State where
  same := newSame s equal
  equal := equal
  up := (fall s equal <<< 1) ||| ~~~(newSame s equal ||| ((rise s equal <<< 1) ||| 1#32))
  down := ((rise s equal <<< 1) ||| 1#32) &&& newSame s equal

/-- The carry of `equal &&& up` plus `up` runs along a row of raised bits from an equal letter. -/
theorem carry_run (e p : BitVec 32) (i : ℕ) (hi : i < 32) :
    (((((e &&& p) + p) ^^^ p) ||| e).getLsbD i = true) ↔
      (e.getLsbD i = true ∨
        (1 ≤ i ∧ p.getLsbD (i - 1) = true ∧
          (((e &&& p) + p) ^^^ p ||| e).getLsbD (i - 1) = true)) := by
  have hbit : ∀ j, j < 32 → (((e &&& p) + p) ^^^ p ||| e).getLsbD j =
      (e.getLsbD j || BitVec.carry j (e &&& p) p false) := by
    intro j hj
    simp only [BitVec.getLsbD_or, BitVec.getLsbD_xor, BitVec.getLsbD_add hj, BitVec.getLsbD_and]
    cases e.getLsbD j <;> cases p.getLsbD j <;> cases BitVec.carry j (e &&& p) p false <;> rfl
  rw [hbit i hi]
  rcases i with _ | i
  · simp [BitVec.carry_zero]
  · rw [Nat.add_sub_cancel, hbit i (by omega), BitVec.carry_succ]
    simp only [BitVec.getLsbD_and]
    cases e.getLsbD (i + 1) <;> cases e.getLsbD i <;> cases p.getLsbD i <;>
      cases BitVec.carry i (e &&& p) p false <;> simp [Bool.atLeastTwo]

/-- What the bits say after `k` letters, for a query of `n` letters. -/
structure Right (q w : ℕ → α) (n k : ℕ) (s : State) : Prop where
  up : ∀ i < n, s.up.getLsbD i = true ↔ table q w (i + 1) k = table q w i k + 1
  down : ∀ i < n, s.down.getLsbD i = true ↔ table q w (i + 1) k + 1 = table q w i k
  same : 1 ≤ k → ∀ i < n, s.same.getLsbD i = true ↔ table q w (i + 1) k = table q w i (k - 1)
  equal : ∀ i < n, s.equal.getLsbD i = true ↔ 1 ≤ k ∧ q i = w (k - 1)

/-- The first state: `up` all ones, the rest 0. -/
theorem start_right (q w : ℕ → α) (n : ℕ) (hn : n ≤ 32) :
    Right q w n 0 ⟨BitVec.allOnes 32, 0#32, 0#32, 0#32⟩ where
  up i hi := by
    have h : i < 32 := by omega
    change (BitVec.allOnes 32).getLsbD i = true ↔ _
    rw [BitVec.getLsbD_allOnes]
    simp only [h, decide_true, table_zero_right]
  down i hi := by simp; omega
  same h := by omega
  equal i hi := by simp

theorem newSame_right {q w : ℕ → α} {n k : ℕ} {s : State} (hn : n ≤ 32) (hs : Right q w n k s)
    {e : BitVec 32} (he : ∀ i < n, e.getLsbD i = true ↔ q i = w k) :
    ∀ i < n, (newSame s e).getLsbD i = true ↔ table q w (i + 1) (k + 1) = table q w i k := by
  intro i
  -- The carry alone marks letters reached along raised bits; it is enough.
  have split : ∀ j < n, (newSame s e).getLsbD j = true ↔
      ((((e &&& s.up) + s.up) ^^^ s.up ||| e).getLsbD j = true ∨ s.down.getLsbD j = true ∨
        (1 ≤ j ∧ s.same.getLsbD (j - 1) = false ∧ e.getLsbD (j - 1) = true ∧
          s.equal.getLsbD j = true)) := by
    intro j hj
    have hj' : j < 32 := by omega
    have hj'' : j - 1 < 32 := by omega
    unfold newSame
    generalize ((e &&& s.up) + s.up) ^^^ s.up = c
    simp only [BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_shiftLeft,
      BitVec.getLsbD_not, hj', hj'', Bool.or_eq_true, Bool.and_eq_true, decide_true,
      Bool.true_and, Bool.not_eq_true', decide_eq_false_iff_not, not_lt]
    tauto
  have key : ∀ i < n,
      ((((e &&& s.up) + s.up) ^^^ s.up ||| e).getLsbD i = true →
        table q w (i + 1) (k + 1) = table q w i k) ∧
      (table q w (i + 1) (k + 1) = table q w i k → (newSame s e).getLsbD i = true) := by
    intro i
    induction i with
    | zero =>
      intro hi
      have hc := carry_run e s.up 0 (by omega)
      have hd := hs.down 0 hi
      have hE := he 0 hi
      obtain ⟨c1, c2, c3, c4, c5, c6⟩ := cell q w 0 k
      have nb := (neighbours q w _ 0 k rfl).2.2
      rw [split 0 hi, hc, hd, hE]
      constructor
      · rintro (h | h)
        · have := c4 h; omega
        · omega
      · intro h
        rcases c6 with g | g | g | ⟨g, -⟩ | ⟨g, -⟩
        · simp at g h; omega
        · right; left; omega
        · omega
        · exact Or.inl (Or.inl g)
        · exact absurd g.1 (by omega)
    | succ i ih =>
      intro hi
      obtain ⟨ih1, ih2⟩ := ih (by omega)
      have hc := carry_run e s.up (i + 1) (by omega)
      rw [Nat.add_sub_cancel] at hc
      have hd := hs.down (i + 1) hi
      have hu := hs.up i (by omega)
      have hE := he (i + 1) hi
      have hE' := he i (by omega)
      have hq := hs.equal (i + 1) hi
      obtain ⟨c1, c2, c3, c4, c5, c6⟩ := cell q w (i + 1) k
      have nb := (neighbours q w _ (i + 1) k rfl).2.2
      have ac := (neighbours q w _ (i + 1) k rfl).2.1
      have dg := (neighbours q w _ i k rfl).2.2
      constructor
      · rw [hc, hE, hu]
        rintro (h | ⟨-, h1, h2⟩)
        · have := c4 h; omega
        · have := ih1 h2; omega
      · intro h
        rw [split (i + 1) hi, hc, hE, hu, hd, Nat.add_sub_cancel, hE', hq]
        rcases c6 with g | g | g | ⟨g, -⟩ | ⟨g, g'⟩
        · -- reached from above: the row above fell, so its diagonal was level
          have h1 : table q w (i + 1) (k + 1) = table q w i k := by
            have := up_le q w i k; omega
          have h2 := ih2 h1
          rw [split i (by omega)] at h2
          have hdi := hs.down i (by omega)
          have hqi := hs.equal i (by omega)
          rcases h2 with h2 | h2 | ⟨i1, h2, h3, h4⟩
          · exact Or.inl (Or.inr ⟨by omega, by omega, h2⟩)
          · rw [hdi] at h2; omega
          · -- a swap just above cannot sit beside a raised bit
            obtain ⟨i, rfl⟩ : ∃ j, i = j + 1 := ⟨i - 1, by omega⟩
            rw [Nat.add_sub_cancel] at h2 h3
            have k1 : 1 ≤ k := (hqi.1 h4).1
            obtain ⟨k, rfl⟩ : ∃ j, k = j + 1 := ⟨k - 1, by omega⟩
            have e1 := (hqi.1 h4).2
            have s1 := hs.same k1 i (by omega)
            rw [h2, Nat.add_sub_cancel] at s1
            rw [Nat.add_sub_cancel] at e1
            have := (cell q w (i + 1) k).2.2.2.1 e1
            have := (neighbours q w _ i k rfl).2.2
            have := up_le q w i k
            have : table q w (i + 1) (k + 1) ≠ table q w i k := by simpa using s1
            omega
        · right; left; omega
        · omega
        · exact Or.inl (Or.inl g)
        · -- reached by a swap
          obtain ⟨-, k1, g1, g2⟩ := g
          rw [Nat.add_sub_cancel] at g2 g'
          by_cases hsm : s.same.getLsbD i = true
          · have := (hs.same k1 i (by omega)).1 hsm
            obtain ⟨k, rfl⟩ : ∃ j, k = j + 1 := ⟨k - 1, by omega⟩
            rw [Nat.add_sub_cancel] at this g'
            omega
          · exact Or.inr (Or.inr ⟨by omega, by simpa using hsm, g2, k1, g1⟩)
  intro hi
  refine ⟨fun h => ?_, (key i hi).2⟩
  rw [split i hi] at h
  have nb := (neighbours q w _ i k rfl).2.2
  rcases h with h | h | ⟨i1, h2, h3, h4⟩
  · exact (key i hi).1 h
  · have := (hs.down i hi).1 h
    have := (cell q w i k).2.1
    omega
  · obtain ⟨i, rfl⟩ : ∃ j, i = j + 1 := ⟨i - 1, by omega⟩
    rw [Nat.add_sub_cancel] at h2 h3
    obtain ⟨k1, e1⟩ := (hs.equal (i + 1) hi).1 h4
    have e2 := (he i (by omega)).1 h3
    have s1 := hs.same k1 i (by omega)
    have c5 := (cell q w (i + 1) k).2.2.2.2.1 ⟨by omega, k1, e1, e2⟩
    obtain ⟨k, rfl⟩ : ∃ j, k = j + 1 := ⟨k - 1, by omega⟩
    rw [Nat.add_sub_cancel] at s1 c5
    have ne : table q w (i + 1) (k + 1) ≠ table q w i k := by simpa [h2] using s1
    have := (neighbours q w _ i k rfl).2.2
    have := (cell q w i k).2.2.1
    rw [Nat.add_sub_cancel] at c5
    omega

private theorem shift_bit (x : BitVec 32) (i : ℕ) (hi : i < 32) :
    (x <<< 1).getLsbD i = true ↔ 1 ≤ i ∧ x.getLsbD (i - 1) = true := by
  rw [BitVec.getLsbD_shiftLeft]
  simp only [hi, decide_true, Bool.true_and, Bool.and_eq_true, Bool.not_eq_true',
    decide_eq_false_iff_not, not_lt]

/-- `rise` and `fall` say how each count changes when the letter is added. -/
theorem rise_fall {q w : ℕ → α} {n k : ℕ} {s : State} (hn : n ≤ 32) (hs : Right q w n k s)
    {e : BitVec 32} (he : ∀ i < n, e.getLsbD i = true ↔ q i = w k) (i : ℕ) (hi : i < n) :
    ((rise s e).getLsbD i = true ↔ table q w (i + 1) (k + 1) = table q w (i + 1) k + 1) ∧
    ((fall s e).getLsbD i = true ↔ table q w (i + 1) (k + 1) + 1 = table q w (i + 1) k) := by
  have hi' : i < 32 := by omega
  have h1 := newSame_right hn hs he i hi
  have h2 := hs.up i hi
  have h3 := hs.down i hi
  have a1 := (neighbours q w _ i k rfl).2.2
  have a2 := (cell q w i k).2.1
  have a3 := (cell q w i k).2.2.1
  have a4 := up_le q w i k
  have a5 := (neighbours q w _ i k rfl).1
  constructor
  · simp only [rise, BitVec.getLsbD_or, BitVec.getLsbD_not, hi', decide_true, Bool.true_and,
      Bool.or_eq_true, Bool.not_eq_true', ← Bool.not_eq_true, h1, h2, h3]
    omega
  · simp only [fall, BitVec.getLsbD_and, Bool.and_eq_true, h1, h2]
    omega

/-- **One step of the counter is right whenever the state before it was.** -/
theorem step_right {q w : ℕ → α} {n k : ℕ} {s : State} (hn : n ≤ 32) (hs : Right q w n k s)
    {e : BitVec 32} (he : ∀ i < n, e.getLsbD i = true ↔ q i = w k) :
    Right q w n (k + 1) (step s e) := by
  have hR : ∀ i < n, ((rise s e <<< 1) ||| 1#32).getLsbD i = true ↔
      table q w i (k + 1) = table q w i k + 1 := by
    intro i hi
    have hi' : i < 32 := by omega
    rw [BitVec.getLsbD_or, Bool.or_eq_true, shift_bit _ i hi']
    rcases i with _ | i
    · simp
    · have := (rise_fall hn hs he i (by omega)).1
      simp [this]
  constructor
  · intro i hi
    have hi' : i < 32 := by omega
    have h1 := newSame_right hn hs he i hi
    have h2 := hR i hi
    have a1 := (neighbours q w _ i k rfl).2.2
    have a2 := (cell q w i k).2.2.1
    have a3 := across_le q w i k
    have a4 := (neighbours q w _ i k rfl).2.1
    have a5 := up_le q w i (k + 1)
    simp only [step]
    rw [BitVec.getLsbD_or, Bool.or_eq_true, shift_bit _ i hi', BitVec.getLsbD_not, BitVec.getLsbD_or]
    simp only [hi', decide_true, Bool.true_and, Bool.not_eq_true', ← Bool.not_eq_true,
      Bool.or_eq_true, h1, h2]
    rcases i with _ | i
    · simp at *; omega
    · rw [Nat.add_sub_cancel, (rise_fall hn hs he i (by omega)).2]
      omega
  · intro i hi
    have h1 := newSame_right hn hs he i hi
    have h2 := hR i hi
    have a1 := (neighbours q w _ i k rfl).2.2
    have a2 := (cell q w i k).2.2.1
    have a3 := across_le q w i k
    simp only [step]
    rw [BitVec.getLsbD_and, Bool.and_eq_true, h1, h2]
    omega
  · intro _ i hi
    simpa [step] using newSame_right hn hs he i hi
  · intro i hi
    simpa [step] using he i hi

/-- The counter after `k` letters, whose masks are `e 0`, `e 1`, …, for a query of `n` letters. -/
def run (n : ℕ) (e : ℕ → BitVec 32) : ℕ → State × ℕ
  | 0 => (⟨BitVec.allOnes 32, 0#32, 0#32, 0#32⟩, n)
  | k + 1 =>
    let (s, count) := run n e k
    (step s (e k),
      if (rise s (e k)).getLsbD (n - 1) then count + 1
      else if (fall s (e k)).getLsbD (n - 1) then count - 1
      else count)

/-- **The counter gives the textbook count.** `e k` marks the places in the query that hold the
word's letter `k`. Queries have 1 to 24 letters, so 32 bits are enough. -/
theorem counter_exact (q w : ℕ → α) (n : ℕ) (hn1 : 1 ≤ n) (hn : n ≤ 32) (e : ℕ → BitVec 32)
    (he : ∀ k, ∀ i < n, (e k).getLsbD i = true ↔ q i = w k) (k : ℕ) :
    Right q w n k (run n e k).1 ∧ (run n e k).2 = table q w n k := by
  induction k with
  | zero => exact ⟨start_right q w n hn, by simp [run]⟩
  | succ k ih =>
    obtain ⟨hs, hc⟩ := ih
    refine ⟨step_right hn hs (he k), ?_⟩
    obtain ⟨h1, h2⟩ := rise_fall hn hs (he k) (n - 1) (by omega)
    rw [Nat.sub_add_cancel hn1] at h1 h2
    have a1 := across_le q w n k
    have a2 := (neighbours q w _ n k rfl).2.1
    simp only [run]
    rw [hc]
    by_cases r1 : (rise (run n e k).1 (e k)).getLsbD (n - 1) = true
    · rw [ite_eq_left r1]; exact (h1.1 r1).symm
    · rw [ite_eq_right r1]
      by_cases r2 : (fall (run n e k).1 (e k)).getLsbD (n - 1) = true
      · rw [ite_eq_left r2]; have := h2.1 r2; omega
      · rw [ite_eq_right r2]
        have := mt h1.2 r1
        have := mt h2.2 r2
        omega

/-- Any count in the column can be read from the bits below it: how `canStay` finds the counts near
`k` letters, which `drop_exact` needs. -/
theorem count_from_bits {q w : ℕ → α} {n k : ℕ} {s : State} (hs : Right q w n k s) (i : ℕ)
    (hi : i ≤ n) :
    table q w i k + ((Finset.range i).filter fun j => s.down.getLsbD j = true).card =
      k + ((Finset.range i).filter fun j => s.up.getLsbD j = true).card := by
  induction i with
  | zero => simp
  | succ i ih =>
    have h := ih (by omega)
    have h1 := hs.up i (by omega)
    have h2 := hs.down i (by omega)
    have a1 := up_le q w i k
    have a2 := (neighbours q w _ i k rfl).1
    rw [Finset.range_add_one, Finset.filter_insert, Finset.filter_insert]
    split_ifs with d u u
    · rw [h2] at d; rw [h1] at u; omega
    · rw [Finset.card_insert_of_notMem (by simp)]; rw [h2] at d; omega
    · rw [Finset.card_insert_of_notMem (by simp)]; rw [h1] at u; omega
    · rw [h2] at d; rw [h1] at u; omega

end StrokepackV2.Mistakes
