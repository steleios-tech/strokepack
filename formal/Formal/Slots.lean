/-!
# A/B slots, and the monotonic counter that binds them

`tools/strokepack/src/slots.rs` keeps an A/B install in one authenticated
record; `tools/strokepack/src/binding.rs` adds a monotonic counter that the
record's generation is checked against. This file models both and proves
their rules. It mirrors:

| Rust (`slots.rs`, `binding.rs`) | Lean            | What it is                        |
| ------------------------------- | --------------- | --------------------------------- |
| `Record`                        | `Record`        | the record (hashes left out)      |
| `Record::check`                 | `Record.ok`     | the rules every record keeps      |
| `install_target`, `install`     | same names      | a verified pack becomes the trial |
| `start`                         | `Record.start`  | the slot to run, saved first      |
| `trial_failed`, `abort`         | same names      | the trial gives up                |
| `commit`                        | `Record.commit` | the trial becomes committed       |
| `Binding::check` / `advance`    | `load`, `save`  | the counter check and its raise   |

The record's MAC is not modelled here: a record that loads is one this
device wrote (HMAC-SHA-384, keyed from the pack key and, when bound, the
device key; see `bound_load`). The pack checks at every start (hash,
AES-GCM, release) are not repeated either: they only refuse more.

**What is proved, in plain words**

1. *The floor never goes down* (`step_floor`), and *every change raises the
   generation* (`step_gen`).
2. *Nothing below the floor is installed* (`install_floor`), and *an install
   never touches the committed slot* (`install_keeps_committed`).
3. *Only a started trial is committed* (`commit_started`), and *a trial gets
   at most the starts it was given* (`start_budget`).
4. *Only an installed slot at or above the floor runs* (`start_runs_ok`).
5. *The rules hold after every change* (`step_ok`).
6. With a counter: *the counter never goes down* (`run_counter_mono`), it
   *stays equal to the file's generation* (`run_in_step`), and so *a copy of
   any earlier record is refused, through any later commands*
   (`older_copy_refused_forever`); *a deleted record is refused*
   (`deleted_refused`); *power loss between the file write and the counter
   raise leaves a device that still works* (`crash_between_writes`).
7. With a device key: *another device's record is refused* (`bound_load`).
-/

namespace Formal.Slots

noncomputable section

inductive Slot where
  | a
  | b
  deriving DecidableEq, Repr

def Slot.other : Slot → Slot
  | .a => .b
  | .b => .a

theorem Slot.other_ne (s : Slot) : s.other ≠ s := by cases s <;> decide

inductive Status where
  | empty
  | installed
  | failed
  deriving DecidableEq, Repr

/-- A slot as the record describes it (its two hashes left out). -/
structure Info where
  status : Status
  release : Nat
  deriving DecidableEq, Repr

def Info.empty : Info := ⟨.empty, 0⟩

structure Trial where
  slot : Slot
  left : Nat
  used : Nat
  deriving DecidableEq, Repr

/-- `MAX_ATTEMPTS`. -/
abbrev maxAttempts : Nat := 10

structure Record where
  gen : Nat
  committed : Option Slot
  floor : Nat
  trial : Option Trial
  slots : Slot → Info

/-- One slot replaced. -/
def setSlot (f : Slot → Info) (s : Slot) (i : Info) : Slot → Info :=
  fun x => if x = s then i else f x

@[simp] theorem setSlot_same (f : Slot → Info) (s : Slot) (i : Info) :
    setSlot f s i s = i := by simp [setSlot]

@[simp] theorem setSlot_ne {f : Slot → Info} {s x : Slot} {i : Info} (h : x ≠ s) :
    setSlot f s i x = f x := by simp [setSlot, h]

/-! ## The rules (`Record::check`) -/

def Record.committedOK (r : Record) : Prop :=
  match r.committed with
  | none => r.floor = 0
  | some c => (r.slots c).status = .installed ∧ (r.slots c).release = r.floor

def Record.trialOK (r : Record) : Prop :=
  match r.trial with
  | none => True
  | some t => r.committed ≠ some t.slot ∧ (r.slots t.slot).status = .installed ∧
      r.floor ≤ (r.slots t.slot).release ∧ 0 < t.left + t.used ∧
      t.left + t.used ≤ maxAttempts

def Record.ok (r : Record) : Prop :=
  (∀ s, (r.slots s).status = .empty → r.slots s = Info.empty) ∧
  (∀ s, (r.slots s).status ≠ .empty → (r.slots s).release ≠ 0) ∧
  r.committedOK ∧ r.trialOK

/-! ## The commands -/

def Record.target (r : Record) : Slot :=
  match r.committed, r.trial with
  | some c, _ => c.other
  | none, some t => t.slot
  | none, none => .a

open Classical in
def Record.install (r : Record) (i : Info) (n : Nat) : Option Record :=
  if n = 0 ∨ maxAttempts < n ∨ i.release < r.floor then none
  else
    if ({ r with
          slots := setSlot r.slots r.target { i with status := .installed }
          trial := some ⟨r.target, n, 0⟩
          gen := r.gen + 1 } : Record).ok then
      some { r with
          slots := setSlot r.slots r.target { i with status := .installed }
          trial := some ⟨r.target, n, 0⟩
          gen := r.gen + 1 }
    else none

def Record.trialFailed (r : Record) : Record :=
  match r.trial with
  | none => r
  | some t =>
    { r with
      slots := setSlot r.slots t.slot { (r.slots t.slot) with status := .failed }
      trial := none
      gen := r.gen + 1 }

structure Choice where
  slot : Slot
  trial : Bool
  deriving DecidableEq, Repr

/-- The committed slot runs, if there is one. -/
def Record.runCommitted (r : Record) : Option (Record × Choice) :=
  match r.committed with
  | some c => some (r, ⟨c, false⟩)
  | none => none

def Record.start (r : Record) : Option (Record × Choice) :=
  match r.trial with
  | some t =>
    if 0 < t.left then
      some ({ r with gen := r.gen + 1, trial := some ⟨t.slot, t.left - 1, t.used + 1⟩ },
        ⟨t.slot, true⟩)
    else ({ r with gen := r.gen + 1 } : Record).trialFailed.runCommitted
  | none => ({ r with gen := r.gen + 1 } : Record).runCommitted

/-- The record after committing trial `t`. -/
def Record.committedTo (r : Record) (t : Trial) : Record :=
  { r with
    committed := some t.slot
    floor := max r.floor (r.slots t.slot).release
    trial := none
    gen := r.gen + 1 }

open Classical in
def Record.commit (r : Record) : Option Record :=
  match r.trial with
  | none => none
  | some t =>
    if t.used = 0 then none
    else
      if (r.committedTo t).ok then some (r.committedTo t) else none

/-- `abort`, and slot-start's "trial failed its check". -/
def Record.abort (r : Record) : Option Record :=
  match r.trial with
  | none => none
  | some _ => some r.trialFailed

inductive Op where
  | install (i : Info) (n : Nat)
  | start
  | commit
  | abort

/-- One command's change to the record (`none`: refused, nothing saved). -/
def Record.step (r : Record) : Op → Option Record
  | .install i n => r.install i n
  | .start => (r.start).map Prod.fst
  | .commit => r.commit
  | .abort => r.abort

/-! ## What each command does, unfolded -/

theorem install_some {r r' : Record} {i : Info} {n : Nat} (h : r.install i n = some r') :
    0 < n ∧ n ≤ maxAttempts ∧ r.floor ≤ i.release ∧ r'.ok ∧
    r' = { r with slots := setSlot r.slots r.target { i with status := .installed },
                  trial := some ⟨r.target, n, 0⟩, gen := r.gen + 1 } := by
  unfold Record.install at h
  by_cases h1 : n = 0 ∨ maxAttempts < n ∨ i.release < r.floor
  · simp [h1] at h
  · simp only [h1, ↓reduceIte] at h
    by_cases h2 : ({ r with
          slots := setSlot r.slots r.target { i with status := .installed }
          trial := some ⟨r.target, n, 0⟩
          gen := r.gen + 1 } : Record).ok
    · simp only [h2, ↓reduceIte] at h
      cases h
      refine ⟨by omega, by omega, by omega, h2, rfl⟩
    · simp only [h2, ↓reduceIte] at h
      cases h

theorem trialFailed_some {r : Record} {t : Trial} (h : r.trial = some t) :
    r.trialFailed = { r with
      slots := setSlot r.slots t.slot { (r.slots t.slot) with status := .failed }
      trial := none
      gen := r.gen + 1 } := by
  simp [Record.trialFailed, h]

theorem commit_some {r r' : Record} (h : r.commit = some r') :
    ∃ t, r.trial = some t ∧ 0 < t.used ∧ r'.ok ∧ r' = r.committedTo t := by
  unfold Record.commit at h
  cases ht : r.trial with
  | none => simp [ht] at h
  | some t =>
    simp only [ht] at h
    by_cases h0 : t.used = 0
    · simp [h0] at h
    · simp only [h0, ↓reduceIte] at h
      by_cases h2 : (r.committedTo t).ok
      · simp only [h2, ↓reduceIte, Option.some.injEq] at h
        exact ⟨t, rfl, by omega, h ▸ h2, h.symm⟩
      · simp [h2] at h

theorem abort_some {r r' : Record} (h : r.abort = some r') :
    ∃ t, r.trial = some t ∧ r' = r.trialFailed := by
  unfold Record.abort at h
  cases ht : r.trial with
  | none => simp [ht] at h
  | some t => simp [ht] at h; exact ⟨t, rfl, h.symm⟩

theorem runCommitted_some {r r' : Record} {c : Choice} (h : r.runCommitted = some (r', c)) :
    r' = r ∧ c.trial = false ∧ r.committed = some c.slot := by
  unfold Record.runCommitted at h
  cases hc : r.committed with
  | none => simp [hc] at h
  | some k =>
    simp [hc] at h
    obtain ⟨h1, h2⟩ := h
    subst h1; subst h2
    exact ⟨rfl, rfl, rfl⟩

/-- `start` either runs the trial (one start used), or runs the committed
slot: after failing a trial whose starts ran out, or with no trial. -/
theorem start_some {r r' : Record} {c : Choice} (h : r.start = some (r', c)) :
    (∃ t, r.trial = some t ∧ 0 < t.left ∧ c = ⟨t.slot, true⟩ ∧
      r' = { r with gen := r.gen + 1, trial := some ⟨t.slot, t.left - 1, t.used + 1⟩ }) ∨
    (∃ t, r.trial = some t ∧ t.left = 0 ∧ c.trial = false ∧
      r' = ({ r with gen := r.gen + 1 } : Record).trialFailed ∧ r.committed = some c.slot) ∨
    (r.trial = none ∧ c.trial = false ∧ r' = { r with gen := r.gen + 1 } ∧
      r.committed = some c.slot) := by
  unfold Record.start at h
  cases ht : r.trial with
  | none =>
    simp only [ht] at h
    obtain ⟨h1, h2, h3⟩ := runCommitted_some h
    exact Or.inr (Or.inr ⟨rfl, h2, h1, h3⟩)
  | some t =>
    simp only [ht] at h
    by_cases hl : 0 < t.left
    · simp only [hl, ↓reduceIte] at h
      cases h
      exact Or.inl ⟨t, rfl, hl, rfl, rfl⟩
    · simp only [hl, ↓reduceIte] at h
      obtain ⟨h1, h2, h3⟩ := runCommitted_some h
      have hc : ({ r with gen := r.gen + 1 } : Record).trialFailed.committed = r.committed := by
        simp [Record.trialFailed, ht]
      exact Or.inr (Or.inl ⟨t, rfl, by omega, h2, h1, hc ▸ h3⟩)

/-! ## 1. Floor and generation -/

theorem step_floor {r r' : Record} {o : Op} (h : r.step o = some r') : r.floor ≤ r'.floor := by
  cases o with
  | install i n =>
    obtain ⟨-, -, -, -, rfl⟩ := install_some h
    exact Nat.le_refl _
  | start =>
    simp only [Record.step, Option.map_eq_some_iff] at h
    obtain ⟨⟨r1, c⟩, hs, rfl⟩ := h
    rcases start_some hs with ⟨t, -, -, -, rfl⟩ | ⟨t, ht, -, -, rfl, -⟩ | ⟨-, -, rfl, -⟩
    · exact Nat.le_refl _
    · simp [trialFailed_some (r := { r with gen := r.gen + 1 }) ht]
    · exact Nat.le_refl _
  | commit =>
    obtain ⟨t, -, -, -, rfl⟩ := commit_some h
    exact Nat.le_max_left _ _
  | abort =>
    obtain ⟨t, ht, rfl⟩ := abort_some h
    simp [trialFailed_some ht]

theorem step_gen {r r' : Record} {o : Op} (h : r.step o = some r') : r.gen < r'.gen := by
  cases o with
  | install i n =>
    obtain ⟨-, -, -, -, rfl⟩ := install_some h
    exact Nat.lt_succ_self _
  | start =>
    simp only [Record.step, Option.map_eq_some_iff] at h
    obtain ⟨⟨r1, c⟩, hs, rfl⟩ := h
    rcases start_some hs with ⟨t, -, -, -, rfl⟩ | ⟨t, ht, -, -, rfl, -⟩ | ⟨-, -, rfl, -⟩
    · exact Nat.lt_succ_self _
    · (simp [trialFailed_some (r := { r with gen := r.gen + 1 }) ht]) <;> omega
    · exact Nat.lt_succ_self _
  | commit =>
    obtain ⟨t, -, -, -, rfl⟩ := commit_some h
    show r.gen < r.gen + 1
    omega
  | abort =>
    obtain ⟨t, ht, rfl⟩ := abort_some h
    (simp [trialFailed_some ht]) <;> omega

/-! ## 2. Installs -/

theorem install_floor {r r' : Record} {i : Info} {n : Nat} (h : r.install i n = some r') :
    r.floor ≤ i.release := by
  obtain ⟨-, -, hf, -, -⟩ := install_some h
  exact hf

theorem target_ne_committed {r : Record} {c : Slot} (h : r.committed = some c) :
    r.target ≠ c := by
  simp [Record.target, h, Slot.other_ne]

/-- The committed slot, the floor and the committed release are untouched
by an install. -/
theorem install_keeps_committed {r r' : Record} {i : Info} {n : Nat} {c : Slot}
    (h : r.install i n = some r') (hc : r.committed = some c) :
    r'.committed = some c ∧ r'.slots c = r.slots c ∧ r'.floor = r.floor := by
  obtain ⟨-, -, -, -, rfl⟩ := install_some h
  exact ⟨hc, setSlot_ne (Ne.symm (target_ne_committed hc)), rfl⟩

/-! ## 3. Commits and the start budget -/

theorem commit_started {r r' : Record} (h : r.commit = some r') :
    ∃ t, r.trial = some t ∧ 0 < t.used := by
  obtain ⟨t, ht, hu, -⟩ := commit_some h
  exact ⟨t, ht, hu⟩

/-- A trial start uses one start: the total stays, the starts left drop.
So a trial given `n` starts runs at most `n` times. -/
theorem start_budget {r r' : Record} {c : Choice} {t : Trial}
    (h : r.start = some (r', c)) (ht : r.trial = some t) (hc : c.trial = true) :
    ∃ t', r'.trial = some t' ∧ t'.slot = t.slot ∧
      t'.left + t'.used = t.left + t.used ∧ t'.left < t.left := by
  rcases start_some h with ⟨t1, h1, hl, rfl, rfl⟩ | ⟨-, -, -, hf, -⟩ | ⟨-, hf, -⟩
  · rw [ht] at h1
    cases h1
    exact ⟨_, rfl, rfl, by simp; omega, by simp; omega⟩
  · rw [hc] at hf; cases hf
  · rw [hc] at hf; cases hf

/-! ## 5. The rules hold after every change -/

theorem trialFailed_ok {r : Record} (h : r.ok) : r.trialFailed.ok := by
  cases ht : r.trial with
  | none => simpa [Record.trialFailed, ht] using h
  | some t =>
    rw [trialFailed_some ht]
    obtain ⟨he, hr, hc, htr⟩ := h
    simp only [Record.trialOK, ht] at htr
    obtain ⟨hne, hins, -, -, -⟩ := htr
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro s hs
      by_cases hst : s = t.slot
      · subst hst; simp at hs
      · simp [setSlot_ne hst] at hs ⊢; exact he s hs
    · intro s hs
      by_cases hst : s = t.slot
      · subst hst
        simp only [setSlot_same]
        exact hr _ (by rw [hins]; decide)
      · simp only [setSlot_ne hst] at hs ⊢; exact hr s hs
    · simp only [Record.committedOK] at hc ⊢
      cases hcm : r.committed with
      | none => simpa [hcm] using hc
      | some k =>
        rw [hcm] at hc
        have hk : k ≠ t.slot := fun e => hne (by rw [hcm, e])
        simpa [setSlot_ne hk] using hc
    · simp [Record.trialOK]

theorem start_ok {r r' : Record} {c : Choice} (h : r.ok) (hs : r.start = some (r', c)) :
    r'.ok := by
  rcases start_some hs with ⟨t, ht, hl, -, rfl⟩ | ⟨t, ht, -, -, rfl, -⟩ | ⟨ht, -, rfl, -⟩
  · obtain ⟨he, hr, hc, htr⟩ := h
    simp only [Record.trialOK, ht] at htr
    obtain ⟨hne, hins, hfl, -, hmax⟩ := htr
    refine ⟨he, hr, hc, ?_⟩
    simp only [Record.trialOK]
    exact ⟨hne, hins, hfl, by omega, by omega⟩
  · exact trialFailed_ok (r := { r with gen := r.gen + 1 }) h
  · exact h

theorem step_ok {r r' : Record} {o : Op} (h : r.ok) (hs : r.step o = some r') : r'.ok := by
  cases o with
  | install i n =>
    obtain ⟨-, -, -, hok, -⟩ := install_some hs
    exact hok
  | start =>
    simp only [Record.step, Option.map_eq_some_iff] at hs
    obtain ⟨⟨r1, c⟩, hst, rfl⟩ := hs
    exact start_ok h hst
  | commit =>
    obtain ⟨-, -, -, hok, -⟩ := commit_some hs
    exact hok
  | abort =>
    obtain ⟨t, -, rfl⟩ := abort_some hs
    exact trialFailed_ok h

/-! ## 4. What runs -/

/-- The slot `start` picks is installed, and holds a release at or above the
floor, in the record it saves. -/
theorem start_runs_ok {r r' : Record} {c : Choice} (h : r.ok) (hs : r.start = some (r', c)) :
    (r'.slots c.slot).status = .installed ∧ r'.floor ≤ (r'.slots c.slot).release := by
  have h' := start_ok h hs
  cases hct : c.trial with
  | false =>
    have hcm : r'.committed = some c.slot := by
      rcases start_some hs with ⟨t, -, -, rfl, -⟩ | ⟨t, ht, -, -, hr', hcs⟩ | ⟨-, -, hr', hcs⟩
      · simp at hct
      · rw [hr', trialFailed_some (r := { r with gen := r.gen + 1 }) ht]; exact hcs
      · rw [hr']; exact hcs
    obtain ⟨-, -, hc, -⟩ := h'
    simp only [Record.committedOK, hcm] at hc
    exact ⟨hc.1, Nat.le_of_eq hc.2.symm⟩
  | true =>
    rcases start_some hs with ⟨t, ht, -, rfl, rfl⟩ | ⟨-, -, -, hf, -⟩ | ⟨-, hf, -⟩
    · obtain ⟨-, -, -, htr⟩ := h
      simp only [Record.trialOK, ht] at htr
      exact ⟨htr.2.1, htr.2.2.1⟩
    · rw [hct] at hf; cases hf
    · rw [hct] at hf; cases hf

/-! ## 6. The counter (`--counter`, `--counter-helper`) -/

/-- What the device holds: its record file (`none` when missing) and the
counter. -/
structure Dev where
  file : Option Record
  counter : Nat

/-- A fresh device's record (`Record::default`). -/
def fresh : Record := ⟨0, none, 0, none, fun _ => Info.empty⟩

/-- `Records::load`: a missing file is a fresh record; a record below the
counter is refused. -/
def load (d : Dev) : Option Record :=
  if d.counter ≤ (d.file.getD fresh).gen then some (d.file.getD fresh) else none

/-- `Records::save`: the file first, then the counter raised to it. -/
def save (d : Dev) (r : Record) : Dev := ⟨some r, max d.counter r.gen⟩

/-- One command: load, change, save. `none`: refused, nothing written. -/
def run (d : Dev) (o : Op) : Option Dev :=
  match load d with
  | none => none
  | some r =>
    match r.step o with
    | none => none
    | some r' => some (save d r')

theorem run_some {d d' : Dev} {o : Op} (h : run d o = some d') :
    ∃ r r', load d = some r ∧ r.step o = some r' ∧ d' = save d r' := by
  unfold run at h
  cases hl : load d with
  | none => simp [hl] at h
  | some r =>
    simp only [hl] at h
    cases hs : r.step o with
    | none => simp [hs] at h
    | some r' =>
      simp only [hs, Option.some.injEq] at h
      exact ⟨r, r', rfl, hs, h.symm⟩

theorem load_some {d : Dev} {r : Record} (h : load d = some r) :
    r = d.file.getD fresh ∧ d.counter ≤ r.gen := by
  unfold load at h
  split at h
  · cases h; exact ⟨rfl, ‹_›⟩
  · cases h

theorem run_counter_mono {d d' : Dev} {o : Op} (h : run d o = some d') :
    d.counter ≤ d'.counter := by
  obtain ⟨-, -, -, -, rfl⟩ := run_some h
  exact Nat.le_max_left _ _

/-- After any command, the counter equals the generation of the record just
written: no slack an older copy could use. -/
theorem run_in_step {d d' : Dev} {o : Op} (h : run d o = some d') :
    ∃ r', d'.file = some r' ∧ d'.counter = r'.gen := by
  obtain ⟨r, r', hl, hs, rfl⟩ := run_some h
  have hc := (load_some hl).2
  have hg := step_gen hs
  refine ⟨r', rfl, ?_⟩
  show max d.counter r'.gen = r'.gen
  exact Nat.max_eq_right (by omega)

/-- Any sequence of commands, each one accepted. -/
def runAll : Dev → List Op → Option Dev
  | d, [] => some d
  | d, o :: os =>
    match run d o with
    | none => none
    | some d' => runAll d' os

theorem runAll_counter_mono {d d' : Dev} {os : List Op} (h : runAll d os = some d') :
    d.counter ≤ d'.counter := by
  induction os generalizing d with
  | nil => simp [runAll] at h; rw [h]; exact Nat.le_refl _
  | cons o os ih =>
    simp only [runAll] at h
    cases hr : run d o with
    | none => simp [hr] at h
    | some d1 =>
      simp only [hr] at h
      exact Nat.le_trans (run_counter_mono hr) (ih h)

/-- The record a device loaded before a command, copied back after it and
any later commands, is refused, whatever else the copy keeps. -/
theorem older_copy_refused_forever {d d1 d' : Dev} {o : Op} {os : List Op} {r : Record}
    (hl : load d = some r) (h1 : run d o = some d1) (hs : runAll d1 os = some d') :
    load ⟨some r, d'.counter⟩ = none := by
  obtain ⟨r0, r1, hl0, hst, rfl⟩ := run_some h1
  rw [hl] at hl0
  cases hl0
  have hg := step_gen hst
  have hm := runAll_counter_mono hs
  have h3 : r1.gen ≤ (save d r1).counter := Nat.le_max_right _ _
  have h4 := (load_some hl).2
  unfold load
  split
  · rename_i hle
    simp only [Option.getD_some] at hle
    omega
  · rfl

/-- Deleting the record after any command does not reset the device. -/
theorem deleted_refused {d d' : Dev} {o : Op} (h : run d o = some d') :
    load ⟨none, d'.counter⟩ = none := by
  obtain ⟨r, r', hl, hs, rfl⟩ := run_some h
  have hg := step_gen hs
  have h3 : r'.gen ≤ (save d r').counter := Nat.le_max_right _ _
  have h5 : fresh.gen = 0 := rfl
  unfold load
  split
  · rename_i hle
    have hle2 : (save d r').counter ≤ fresh.gen := hle
    rw [h5] at hle2
    omega
  · rfl

/-- Power lost after the file was written, before the counter was raised:
the new record still loads (one generation ahead of the counter), and the
next save brings the counter level again. -/
theorem crash_between_writes {d : Dev} {o : Op} {r r' : Record}
    (hl : load d = some r) (hs : r.step o = some r') :
    load ⟨some r', d.counter⟩ = some r' := by
  have hc := (load_some hl).2
  have hg := step_gen hs
  unfold load
  split
  · rfl
  · rename_i hn
    simp only [Option.getD_some] at hn
    omega

/-! ## 7. The device key (`--device-key`) -/

/-- A record file as stored, with the key its MAC was made with. The MAC is
taken as unforgeable: only the key's holder makes a record that verifies
under it (HMAC-SHA-384 as a PRF). The key may be a key file or a key kept
in hardware (`--device-key-helper`): the model is the same, only who can
compute tags differs. -/
structure Stored (κ : Type) where
  record : Record
  key : κ

/-- A bound device loads only records made with its own key. -/
def loadBound {κ : Type} [DecidableEq κ] (k : κ) (s : Stored κ) : Option Record :=
  if s.key = k then some s.record else none

/-- A record from another device, even of the same fleet and pack key, is
refused. -/
theorem bound_load {κ : Type} [DecidableEq κ] {k k' : κ} (s : Stored κ) (h : s.key = k')
    (hne : k' ≠ k) : loadBound k s = none := by
  simp [loadBound, h, hne]

end

end Formal.Slots
