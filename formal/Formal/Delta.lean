import Mathlib
import Formal.Manifest
import Formal.Hashes

/-!
# Delta updates: the line delta rebuilds the target, and nothing else

This file mirrors `tools/strokepack/src/delta.rs`:

| Rust                        | Lean          | What it is                                     |
| --------------------------- | ------------- | ---------------------------------------------- |
| `lines`                     | `lines`       | split after every `\n` (`split_inclusive`)     |
| `MAGIC`, header in `diff`   | `header`      | `"SPD" | version | hash(base) | hash(out) | len` |
| op bytes in `diff`          | `encodeOps`   | `COPY start count` / `ADD len bytes`           |
| op parsing in `apply`       | `decodeOps`   | the bytes after the header, back to ops        |
| op checks in `apply`        | `run`         | bounds and length checks while rebuilding      |
| `diff`                      | `diffDelta`   | the delta that turns `base` into `target`      |
| `apply`                     | `applyDelta`  | rebuild the target from `base` and a delta     |

Bytes are natural numbers; the hash of a suite is any function `dig s` whose
output has that suite's digest length. The hash functions themselves are
assumed, not modelled, and assumed injective only where stated.

`applyDelta` parses every operation before it runs any; `apply` in Rust parses
and runs them one at a time. Both refuse exactly the same deltas and return
the same output: a parse error refuses in both, and when every operation
parses, the checks run in the same order on the same values.

`diffDelta` takes the choice of base line as an input (`pick`): the Rust
index, its 64-candidate cap and the "continue the last copy" rule only decide
*which* run of base lines to copy, never whether the delta is correct. The
round trip is proved for every `pick`, so for the Rust choice too (when Rust
finds no run, `pick` names the end of the base, whose run is empty).

**What is proved, in plain words**

1. *Round trip* (`applyDelta_diffDelta`): for every base and target, applying
   the delta made from them rebuilds the target, under any output cap at
   least the target's length. It needs the target under 2^32 bytes and the
   base under 2^32 lines, since `COPY` and `ADD` fields are u32; `pack.rs`
   caps both files at `MAX_FILE_BYTES` (64 MiB) before `diff` runs.
2. *Operations are canonical* (`decodeOps_encodeOps`, `encodeOps_of_decodeOps`):
   the reader reads back the operations the writer wrote, and any operation
   bytes it accepts are exactly the encoding of what it read.
3. *Hostile deltas are contained* (`applyDelta_sound`): whatever `apply`
   returns has the hash the delta records, the length it declares, at most
   the output cap; the base has the hash the delta records; the version byte
   is the pack's suite; and the output is made only of whole runs of base
   lines that lie inside the base and non-empty inserted bytes. While
   rebuilding, the output never grows past the declared length (`run_sound`).
4. *Wrong deltas are refused* (`applyDelta_other_suite`, `applyDelta_one_base`):
   a delta of another suite is refused, and with a collision-resistant hash a
   delta applies to one base only.
5. *The body can't be swapped* (`applyDelta_genuine`): with a
   collision-resistant hash, a delta whose header was made for `base` and
   `target` yields `target` (from `base`) or nothing, whatever its operations.
-/

namespace Formal.Delta

open Formal.Manifest (beK ofBE be64 ofBE_beK ofBE_inj ofBE_lt ofBE_be64 be64_length)
open Formal.Hashes (Suite digestBytes deltaHeader version ofVersion ofVersion_version
  version_of_ofVersion)

/-! ## Lines -/

/-- The base split after every `\n` (byte 10), as `split_inclusive`: no empty
lines, and the last line may lack its `\n`. -/
def lines : List ℕ → List (List ℕ)
  | [] => []
  | b :: rest =>
    if b = 10 then [10] :: lines rest
    else match lines rest with
      | [] => [[b]]
      | l :: ls => (b :: l) :: ls

example : lines [97, 10, 98, 98, 10, 10, 99] = [[97, 10], [98, 98, 10], [10], [99]] := by decide
example : lines [] = [] := rfl

/-- The lines put back together give the data. -/
theorem flatten_lines : ∀ d : List ℕ, (lines d).flatten = d
  | [] => rfl
  | b :: rest => by
    have ih := flatten_lines rest
    by_cases h : b = 10
    · simp [lines, h, ih]
    · simp only [lines, h, ↓reduceIte]
      cases hl : lines rest with
      | nil => rw [hl, List.flatten_nil] at ih; subst ih; simp
      | cons l ls => rw [hl] at ih; rw [← ih]; simp

/-! ## u32 fields -/

lemma beK_length (k n : ℕ) : (beK k n).length = k := by simp [beK]

lemma beK_bytes (k n : ℕ) : ∀ b ∈ beK k n, b < 256 := by
  intro b hb
  simp only [beK, List.mem_map] at hb
  obtain ⟨i, _, rfl⟩ := hb
  exact Nat.mod_lt _ (by norm_num)

lemma ofBE_beK4 {n : ℕ} (h : n < 2 ^ 32) : ofBE (beK 4 n) = n := by
  rw [ofBE_beK, Nat.mod_eq_of_lt (by norm_num at h ⊢; omega)]

/-- Canonical: `k` bytes that read as `n` are exactly `beK k n`. -/
lemma beK_ofBE {k : ℕ} {bs : List ℕ} (hl : bs.length = k) (hb : ∀ b ∈ bs, b < 256) :
    beK k (ofBE bs) = bs := by
  apply ofBE_inj (by rw [beK_length, hl]) (beK_bytes _ _) hb
  have := ofBE_lt bs hb
  rw [ofBE_beK, Nat.mod_eq_of_lt (by rw [← hl]; exact this)]

lemma ofBE_take4_lt {bs : List ℕ} (hb : ∀ b ∈ bs, b < 256) (h : 4 ≤ bs.length) :
    ofBE (bs.take 4) < 2 ^ 32 := by
  have := ofBE_lt (bs.take 4) (fun b hm => hb b (List.mem_of_mem_take hm))
  rw [List.length_take, Nat.min_eq_left h] at this
  norm_num at this ⊢
  exact this

/-! ## Operations and their encoding -/

inductive Op
  | copy (start count : ℕ)
  | add (bytes : List ℕ)
  deriving DecidableEq

/-- `0x00 start u32 | count u32` or `0x01 len u32 | bytes`. -/
def encodeOp : Op → List ℕ
  | .copy s c => 0 :: (beK 4 s ++ beK 4 c)
  | .add bs => 1 :: (beK 4 bs.length ++ bs)

def encodeOps (ops : List Op) : List ℕ := ops.flatMap encodeOp

/-- The operation parser: every byte after the header is part of an
operation; a short field, a short insert or an unknown op byte refuses. -/
def decodeOps : List ℕ → Option (List Op)
  | [] => some []
  | 0 :: rest =>
    if 8 ≤ rest.length then
      (decodeOps (rest.drop 8)).map (.copy (ofBE (rest.take 4)) (ofBE ((rest.drop 4).take 4)) :: ·)
    else none
  | 1 :: rest =>
    if 4 ≤ rest.length ∧ 4 + ofBE (rest.take 4) ≤ rest.length then
      (decodeOps (rest.drop (4 + ofBE (rest.take 4)))).map
        (.add ((rest.drop 4).take (ofBE (rest.take 4))) :: ·)
    else none
  | (_ + 2) :: _ => none
termination_by l => l.length
decreasing_by all_goals simp

/-- The fields fit their u32s. -/
def Op.fits : Op → Prop
  | .copy s c => s < 2 ^ 32 ∧ c < 2 ^ 32
  | .add bs => bs.length < 2 ^ 32

theorem decodeOps_encodeOps :
    ∀ ops : List Op, (∀ op ∈ ops, op.fits) → decodeOps (encodeOps ops) = some ops
  | [], _ => by simp [encodeOps, decodeOps]
  | .copy s c :: ops, h => by
    have hf : Op.fits (.copy s c) := h _ (by simp)
    simp only [Op.fits] at hf
    have ih := decodeOps_encodeOps ops (fun o ho => h o (List.mem_cons_of_mem _ ho))
    have l1 := beK_length 4 s
    have l2 := beK_length 4 c
    have e : encodeOps (.copy s c :: ops) = 0 :: (beK 4 s ++ (beK 4 c ++ encodeOps ops)) := by
      simp [encodeOps, encodeOp]
    rw [e, decodeOps, ite_eq_left (by simp [l1, l2]; omega)]
    have d8 : (beK 4 s ++ (beK 4 c ++ encodeOps ops)).drop 8 = encodeOps ops := by
      rw [show (8 : ℕ) = 4 + 4 from rfl, ← List.drop_drop, List.drop_left' l1, List.drop_left' l2]
    rw [d8, ih, List.take_left' l1, List.drop_left' l1, List.take_left' l2, ofBE_beK4 hf.1,
      ofBE_beK4 hf.2]
    rfl
  | .add bs :: ops, h => by
    have hf : Op.fits (.add bs) := h _ (by simp)
    simp only [Op.fits] at hf
    have ih := decodeOps_encodeOps ops (fun o ho => h o (List.mem_cons_of_mem _ ho))
    have l1 := beK_length 4 bs.length
    have e : encodeOps (.add bs :: ops) = 1 :: (beK 4 bs.length ++ (bs ++ encodeOps ops)) := by
      simp [encodeOps, encodeOp]
    have t4 : (beK 4 bs.length ++ (bs ++ encodeOps ops)).take 4 = beK 4 bs.length :=
      List.take_left' l1
    rw [e, decodeOps, t4, ofBE_beK4 hf, ite_eq_left (by simp [l1])]
    have dr : (beK 4 bs.length ++ (bs ++ encodeOps ops)).drop (4 + bs.length) = encodeOps ops := by
      rw [← List.drop_drop, List.drop_left' l1, List.drop_left' rfl]
    rw [dr, ih, List.drop_left' l1, List.take_left' rfl]
    rfl

/-- Canonical: whatever operation bytes the parser accepts are exactly the
encoding of what it read, and every field fits its u32. -/
theorem encodeOps_of_decodeOps :
    ∀ (bs : List ℕ) (ops : List Op), (∀ b ∈ bs, b < 256) → decodeOps bs = some ops →
      encodeOps ops = bs ∧ ∀ op ∈ ops, op.fits
  | [], ops, _, h => by
    rw [decodeOps] at h
    cases h
    simp [encodeOps]
  | 0 :: rest, ops, hb, h => by
    rw [decodeOps] at h
    split_ifs at h with hc
    rw [Option.map_eq_some_iff] at h
    obtain ⟨tail, ht, rfl⟩ := h
    have hr : ∀ b ∈ rest, b < 256 := fun b hm => hb b (List.mem_cons_of_mem _ hm)
    have hr4 : ∀ b ∈ rest.drop 4, b < 256 := fun b hm => hr b (List.mem_of_mem_drop hm)
    obtain ⟨he, hf⟩ := encodeOps_of_decodeOps (rest.drop 8) tail
      (fun b hm => hr b (List.mem_of_mem_drop hm)) ht
    refine ⟨?_, ?_⟩
    · simp only [encodeOps, List.flatMap_cons, encodeOp] at he ⊢
      rw [he, beK_ofBE (by simp; omega) (fun b hm => hr b (List.mem_of_mem_take hm)),
        beK_ofBE (by simp; omega) (fun b hm => hr4 b (List.mem_of_mem_take hm))]
      rw [List.cons_append, List.append_assoc, show (8 : ℕ) = 4 + 4 from rfl, ← List.drop_drop,
        List.take_append_drop, List.take_append_drop]
    · intro op hop
      rcases List.mem_cons.mp hop with rfl | hm
      · exact ⟨ofBE_take4_lt hr (by omega), ofBE_take4_lt hr4 (by simp; omega)⟩
      · exact hf op hm
  | 1 :: rest, ops, hb, h => by
    rw [decodeOps] at h
    split_ifs at h with hc
    rw [Option.map_eq_some_iff] at h
    obtain ⟨tail, ht, rfl⟩ := h
    have hr : ∀ b ∈ rest, b < 256 := fun b hm => hb b (List.mem_cons_of_mem _ hm)
    obtain ⟨he, hf⟩ := encodeOps_of_decodeOps _ tail
      (fun b hm => hr b (List.mem_of_mem_drop hm)) ht
    have hlen : ((rest.drop 4).take (ofBE (rest.take 4))).length = ofBE (rest.take 4) := by
      simp; omega
    refine ⟨?_, ?_⟩
    · simp only [encodeOps, List.flatMap_cons, encodeOp] at he ⊢
      rw [he, hlen, beK_ofBE (by simp; omega) (fun b hm => hr b (List.mem_of_mem_take hm))]
      rw [List.cons_append, List.append_assoc, ← List.drop_drop, List.take_append_drop,
        List.take_append_drop]
    · intro op hop
      rcases List.mem_cons.mp hop with rfl | hm
      · simp only [Op.fits, hlen]
        exact ofBE_take4_lt hr hc.1
      · exact hf op hm
  | (_ + 2) :: rest, ops, _, h => by
    rw [decodeOps] at h
    cases h

/-! ## Running the operations -/

/-- What an operation adds to the output. -/
def evalOp (old : List (List ℕ)) : Op → List ℕ
  | .copy s c => ((old.drop s).take c).flatten
  | .add bs => bs

def eval (old : List (List ℕ)) (ops : List Op) : List ℕ := ops.flatMap (evalOp old)

/-- The checks `apply` makes of each operation: a copy of at least one line
inside the base, an insert of at least one byte. -/
def Op.valid (old : List (List ℕ)) : Op → Prop
  | .copy s c => 0 < c ∧ s + c ≤ old.length
  | .add bs => bs ≠ []

/-- Copy lines one at a time; refuse as soon as the output would pass `outLen`. -/
def copyLines (outLen : ℕ) : List ℕ → List (List ℕ) → Option (List ℕ)
  | out, [] => some out
  | out, l :: ls => if out.length + l.length ≤ outLen then copyLines outLen (out ++ l) ls else none

/-- The loop of `apply` over the parsed operations. -/
def run (old : List (List ℕ)) (outLen : ℕ) : List ℕ → List Op → Option (List ℕ)
  | out, [] => some out
  | out, .copy s c :: ops =>
    if 0 < c ∧ s + c ≤ old.length then
      match copyLines outLen out ((old.drop s).take c) with
      | some out' => run old outLen out' ops
      | none => none
    else none
  | out, .add bs :: ops =>
    if bs ≠ [] ∧ out.length + bs.length ≤ outLen then run old outLen (out ++ bs) ops else none

theorem copyLines_sound {L : ℕ} :
    ∀ {out r : List ℕ} {ls : List (List ℕ)}, copyLines L out ls = some r →
      r = out ++ ls.flatten ∧ (out.length ≤ L → r.length ≤ L)
  | out, r, [], h => by
    simp only [copyLines, Option.some.injEq] at h
    subst h
    simp
  | out, r, l :: ls, h => by
    simp only [copyLines] at h
    split_ifs at h with hc
    obtain ⟨rfl, hl⟩ := copyLines_sound h
    exact ⟨by simp, fun _ => hl (by simpa using hc)⟩

theorem copyLines_complete {L : ℕ} :
    ∀ {out : List ℕ} {ls : List (List ℕ)}, (out ++ ls.flatten).length ≤ L →
      copyLines L out ls = some (out ++ ls.flatten)
  | out, [], _ => by simp [copyLines]
  | out, l :: ls, h => by
    simp only [List.flatten_cons, List.length_append] at h
    simp only [copyLines]
    rw [ite_eq_left (by omega)]
    rw [copyLines_complete (by simp only [List.length_append]; omega)]
    simp

/-- Whatever `run` returns is the operations' output, every operation passed
its checks, and the output never grew past `L`. -/
theorem run_sound {old : List (List ℕ)} {L : ℕ} :
    ∀ {out r : List ℕ} {ops : List Op}, run old L out ops = some r →
      (∀ op ∈ ops, op.valid old) ∧ r = out ++ eval old ops ∧ (out.length ≤ L → r.length ≤ L)
  | out, r, [], h => by
    simp only [run, Option.some.injEq] at h
    subst h
    simp [eval]
  | out, r, .copy s c :: ops, h => by
    simp only [run] at h
    split_ifs at h with hc
    split at h
    · next out' hcopy =>
      obtain ⟨rfl, hl⟩ := copyLines_sound hcopy
      obtain ⟨hv, rfl, hl'⟩ := run_sound h
      refine ⟨?_, by simp [eval, evalOp], fun h0 => hl' (hl h0)⟩
      intro op hop
      rcases List.mem_cons.mp hop with rfl | hm
      · exact hc
      · exact hv op hm
    · cases h
  | out, r, .add bs :: ops, h => by
    simp only [run] at h
    split_ifs at h with hc
    obtain ⟨hv, rfl, hl⟩ := run_sound h
    refine ⟨?_, by simp [eval, evalOp], fun _ => hl (by simpa using hc.2)⟩
    intro op hop
    rcases List.mem_cons.mp hop with rfl | hm
    · exact hc.1
    · exact hv op hm

theorem run_complete {old : List (List ℕ)} {L : ℕ} :
    ∀ {out : List ℕ} {ops : List Op}, (∀ op ∈ ops, op.valid old) →
      (out ++ eval old ops).length ≤ L → run old L out ops = some (out ++ eval old ops)
  | out, [], _, _ => by simp [run, eval]
  | out, .copy s c :: ops, hv, hL => by
    have hc : Op.valid old (.copy s c) := hv _ (by simp)
    simp only [Op.valid] at hc
    have hrest := fun o (ho : o ∈ ops) => hv o (List.mem_cons_of_mem _ ho)
    simp only [eval, List.flatMap_cons, evalOp, List.length_append] at hL
    simp only [run, ite_eq_left hc]
    rw [copyLines_complete (by simp only [List.length_append]; omega)]
    dsimp only
    rw [run_complete hrest (by simp only [eval, List.length_append]; omega)]
    simp [eval, evalOp]
  | out, .add bs :: ops, hv, hL => by
    have hc : Op.valid old (.add bs) := hv _ (by simp)
    simp only [Op.valid] at hc
    have hrest := fun o (ho : o ∈ ops) => hv o (List.mem_cons_of_mem _ ho)
    simp only [eval, List.flatMap_cons, evalOp, List.length_append] at hL
    simp only [run]
    rw [ite_eq_left ⟨hc, by omega⟩,
      run_complete hrest (by simp only [eval, List.length_append]; omega)]
    simp [eval, evalOp]

/-! ## Applying a delta -/

/-- `"SPD"`. -/
def magic : List ℕ := [83, 80, 68]

/-- The declared output length: the u64 after the two hashes. -/
def outLenOf (s : Suite) (rest : List ℕ) : ℕ := ofBE ((rest.drop (2 * digestBytes s)).take 8)

/-- `delta::apply`. `rest` is everything after the version byte. -/
def applyDelta (dig : Suite → List ℕ → List ℕ) (s : Suite) (base delta : List ℕ) (maxOut : ℕ) :
    Option (List ℕ) :=
  match delta.drop 3 with
  | [] => none
  | v :: rest =>
    if delta.take 3 = magic ∧ ofVersion v = some s ∧ 2 * digestBytes s + 8 ≤ rest.length ∧
        rest.take (digestBytes s) = dig s base ∧ outLenOf s rest ≤ maxOut then
      match decodeOps (rest.drop (2 * digestBytes s + 8)) with
      | none => none
      | some ops =>
        match run (lines base) (outLenOf s rest) [] ops with
        | none => none
        | some out =>
          if out.length = outLenOf s rest ∧
              dig s out = (rest.drop (digestBytes s)).take (digestBytes s) then some out
          else none
    else none

/-- Hostile deltas are contained: everything `apply` returns has the recorded
output hash and the declared length (at most the cap), the base has the
recorded base hash, the version byte is the pack's suite, and the output is
whole runs of base lines inside the base and non-empty inserts. -/
theorem applyDelta_sound {dig : Suite → List ℕ → List ℕ} {s : Suite} {base delta out : List ℕ}
    {maxOut : ℕ} (h : applyDelta dig s base delta maxOut = some out) :
    ∃ rest ops, delta = magic ++ version s :: rest ∧
      rest.take (digestBytes s) = dig s base ∧
      dig s out = (rest.drop (digestBytes s)).take (digestBytes s) ∧
      out.length = outLenOf s rest ∧ out.length ≤ maxOut ∧
      decodeOps (rest.drop (2 * digestBytes s + 8)) = some ops ∧
      (∀ op ∈ ops, op.valid (lines base)) ∧ out = eval (lines base) ops := by
  unfold applyDelta at h
  split at h
  · cases h
  · next v rest hd =>
    split_ifs at h with hc
    obtain ⟨hm, hv, _, hb, hmax⟩ := hc
    split at h
    · cases h
    · next ops hops =>
      split at h
      · cases h
      · next r hrun =>
        split_ifs at h with hc'
        cases h
        obtain ⟨hval, hr, _⟩ := run_sound hrun
        refine ⟨rest, ops, ?_, hb, hc'.2, hc'.1, by omega, hops, hval, by simpa using hr⟩
        rw [← List.take_append_drop 3 delta, hm, hd, version_of_ofVersion v s hv]

/-- A delta of another suite is refused. -/
theorem applyDelta_other_suite {dig : Suite → List ℕ → List ℕ} {s : Suite} {base delta : List ℕ}
    {maxOut : ℕ} {v : ℕ} {rest : List ℕ} (hd : delta = magic ++ v :: rest) (hv : v ≠ version s) :
    applyDelta dig s base delta maxOut = none := by
  cases h : applyDelta dig s base delta maxOut with
  | none => rfl
  | some out =>
    obtain ⟨rest', _, hd', _⟩ := applyDelta_sound h
    rw [hd] at hd'
    simp only [magic, List.cons_append, List.nil_append, List.cons.injEq] at hd'
    exact absurd hd'.2.2.2.1 hv

/-- With a collision-resistant hash, a delta applies to one base only. -/
theorem applyDelta_one_base {dig : Suite → List ℕ → List ℕ} {s : Suite}
    (hinj : Function.Injective (dig s)) {b1 b2 delta o1 o2 : List ℕ} {m1 m2 : ℕ}
    (h1 : applyDelta dig s b1 delta m1 = some o1) (h2 : applyDelta dig s b2 delta m2 = some o2) :
    b1 = b2 := by
  obtain ⟨r1, _, hd1, hb1, _⟩ := applyDelta_sound h1
  obtain ⟨r2, _, hd2, hb2, _⟩ := applyDelta_sound h2
  rw [hd1] at hd2
  have : r1 = r2 := by simpa [magic] using hd2
  subst this
  exact hinj (hb1.symm.trans hb2)

/-! ## Making a delta -/

/-- `"SPD" | version | hash(base) | hash(target) | len u64 BE`. -/
def header (dig : Suite → List ℕ → List ℕ) (s : Suite) (base target : List ℕ) : List ℕ :=
  magic ++ version s :: (dig s base ++ (dig s target ++ be64 target.length))

theorem header_length {dig : Suite → List ℕ → List ℕ}
    (hd : ∀ s x, (dig s x).length = digestBytes s) (s : Suite) (base target : List ℕ) :
    (header dig s base target).length = deltaHeader s := by
  simp [header, magic, hd, be64_length, deltaHeader]
  omega

/-- With a collision-resistant hash, a delta whose header was made for `base`
and `target` yields `target`, from `base` only, whatever operations follow
the header. -/
theorem applyDelta_genuine {dig : Suite → List ℕ → List ℕ}
    (hd : ∀ s x, (dig s x).length = digestBytes s) {s : Suite}
    (hinj : Function.Injective (dig s)) {base base' target body out : List ℕ} {maxOut : ℕ}
    (h : applyDelta dig s base' (header dig s base target ++ body) maxOut = some out) :
    out = target ∧ base' = base := by
  obtain ⟨rest, _, hdl, hb, ho, _⟩ := applyDelta_sound h
  have hrest : rest = dig s base ++ (dig s target ++ (be64 target.length ++ body)) := by
    simpa [header, magic] using hdl.symm
  subst hrest
  have l1 := hd s base
  have l2 := hd s target
  rw [List.take_left' l1] at hb
  rw [List.drop_left' l1, List.take_left' l2] at ho
  exact ⟨hinj ho, hinj hb.symm⟩

/-- Lines `a` and `b` agree on, from the start (`run_len` in `diff`). -/
def runLen {α : Type} [DecidableEq α] : List α → List α → ℕ
  | a :: as, b :: bs => if a = b then runLen as bs + 1 else 0
  | _, _ => 0

theorem runLen_le_right {α : Type} [DecidableEq α] : ∀ a b : List α, runLen a b ≤ b.length
  | _ :: as, _ :: bs => by
    simp only [runLen]
    split_ifs
    · simp [runLen_le_right as bs]
    · simp
  | [], _ => by simp [runLen]
  | _ :: _, [] => by simp [runLen]

theorem take_runLen {α : Type} [DecidableEq α] :
    ∀ a b : List α, a.take (runLen a b) = b.take (runLen a b)
  | x :: as, y :: bs => by
    simp only [runLen]
    split_ifs with h
    · subst h
      simp [take_runLen as bs]
    · simp
  | [], _ => by simp [runLen]
  | _ :: _, [] => by simp [runLen]

/-- `flush_add`: an insert of the pending bytes, if there are any. -/
def flushAdd (pending : List ℕ) : List Op := if pending = [] then [] else [.add pending]

/-- The loop of `diff` over the target's lines. At target line `i`, `pick i nx`
is the base line the copy starts at (`nx`: where the last copy ended). A run
of at least one line and 12 bytes is copied; otherwise the line is added to
the pending insert. -/
def diffOps (old : List (List ℕ)) (pick : ℕ → Option ℕ → ℕ) :
    ℕ → Option ℕ → List ℕ → List (List ℕ) → List Op
  | _, _, pending, [] => flushAdd pending
  | i, nx, pending, l :: ls =>
    if _h : 0 < runLen (l :: ls) (old.drop (pick i nx)) ∧
        12 ≤ ((l :: ls).take (runLen (l :: ls) (old.drop (pick i nx)))).flatten.length then
      flushAdd pending ++
        .copy (pick i nx) (runLen (l :: ls) (old.drop (pick i nx))) ::
          diffOps old pick (i + runLen (l :: ls) (old.drop (pick i nx)))
            (some (pick i nx + runLen (l :: ls) (old.drop (pick i nx)))) []
            ((l :: ls).drop (runLen (l :: ls) (old.drop (pick i nx))))
    else diffOps old pick (i + 1) (nx.map (· + 1)) (pending ++ l) ls
termination_by _ _ _ rest => rest.length
decreasing_by
  · simp only [List.length_drop, List.length_cons]; omega
  · simp

/-- `delta::diff`. -/
def diffDelta (dig : Suite → List ℕ → List ℕ) (s : Suite) (base target : List ℕ)
    (pick : ℕ → Option ℕ → ℕ) : List ℕ :=
  header dig s base target ++ encodeOps (diffOps (lines base) pick 0 none [] (lines target))

lemma eval_flushAdd (old : List (List ℕ)) (p : List ℕ) : eval old (flushAdd p) = p := by
  unfold flushAdd
  split_ifs with h
  · simp [eval, h]
  · simp [eval, evalOp]

lemma valid_flushAdd {old : List (List ℕ)} {p : List ℕ} : ∀ op ∈ flushAdd p, op.valid old := by
  unfold flushAdd
  split_ifs with h
  · simp
  · simpa [Op.valid] using h

/-- The delta's operations rebuild the pending bytes and the rest of the target. -/
theorem eval_diffOps (old : List (List ℕ)) (pick : ℕ → Option ℕ → ℕ) :
    ∀ (i : ℕ) (nx : Option ℕ) (pending : List ℕ) (rest : List (List ℕ)),
      eval old (diffOps old pick i nx pending rest) = pending ++ rest.flatten
  | _, _, pending, [] => by simp [diffOps, eval_flushAdd]
  | i, nx, pending, l :: ls => by
    rw [diffOps]
    split
    · next h =>
      have ih := eval_diffOps old pick (i + runLen (l :: ls) (old.drop (pick i nx)))
        (some (pick i nx + runLen (l :: ls) (old.drop (pick i nx)))) []
        ((l :: ls).drop (runLen (l :: ls) (old.drop (pick i nx))))
      have ht := take_runLen (l :: ls) (old.drop (pick i nx))
      simp only [eval, List.flatMap_append, List.flatMap_cons] at ih ⊢
      rw [show (flushAdd pending).flatMap (evalOp old) = pending from eval_flushAdd old pending,
        ih, evalOp, ← ht, List.nil_append, ← List.flatten_append, List.take_append_drop]
    · rw [eval_diffOps old pick]
      simp
termination_by _ _ _ rest => rest.length
decreasing_by
  · simp only [List.length_drop, List.length_cons]; omega
  · simp

/-- Every operation of the delta passes `apply`'s checks. -/
theorem valid_diffOps (old : List (List ℕ)) (pick : ℕ → Option ℕ → ℕ) :
    ∀ (i : ℕ) (nx : Option ℕ) (pending : List ℕ) (rest : List (List ℕ)),
      ∀ op ∈ diffOps old pick i nx pending rest, op.valid old
  | _, _, pending, [] => by simpa [diffOps] using valid_flushAdd
  | i, nx, pending, l :: ls => by
    rw [diffOps]
    split
    · next h =>
      intro op hop
      rcases List.mem_append.mp hop with hm | hm
      · exact valid_flushAdd op hm
      rcases List.mem_cons.mp hm with rfl | hm
      · have := runLen_le_right (l :: ls) (old.drop (pick i nx))
        simp only [List.length_drop] at this
        exact ⟨h.1, by omega⟩
      · exact valid_diffOps old pick _ _ _ _ op hm
    · exact valid_diffOps old pick _ _ _ _
termination_by _ _ _ rest => rest.length
decreasing_by
  · simp only [List.length_drop, List.length_cons]; omega
  · simp

lemma evalOp_length_le {old : List (List ℕ)} :
    ∀ {ops : List Op} {op : Op}, op ∈ ops → (evalOp old op).length ≤ (eval old ops).length
  | o :: os, op, h => by
    simp only [eval, List.flatMap_cons, List.length_append]
    rcases List.mem_cons.mp h with rfl | hm
    · omega
    · have := evalOp_length_le (old := old) hm
      simp only [eval] at this
      omega

/-- Round trip: the delta made from `base` and `target` rebuilds `target`,
for every choice of copied runs. -/
theorem applyDelta_diffDelta {dig : Suite → List ℕ → List ℕ}
    (hd : ∀ s x, (dig s x).length = digestBytes s) (s : Suite) (base target : List ℕ)
    (pick : ℕ → Option ℕ → ℕ) {maxOut : ℕ} (hT : target.length < 2 ^ 32)
    (hL : (lines base).length < 2 ^ 32) (hmax : target.length ≤ maxOut) :
    applyDelta dig s base (diffDelta dig s base target pick) maxOut = some target := by
  set ops := diffOps (lines base) pick 0 none [] (lines target) with hops
  have hev : eval (lines base) ops = target := by
    rw [hops, eval_diffOps, List.nil_append, flatten_lines]
  have hval : ∀ op ∈ ops, op.valid (lines base) :=
    valid_diffOps (lines base) pick 0 none [] (lines target)
  have hfit : ∀ op ∈ ops, op.fits := by
    intro op hop
    have hv := hval op hop
    have hl := evalOp_length_le (old := lines base) hop
    rw [hev] at hl
    cases op with
    | copy s' c => exact ⟨by simp [Op.valid] at hv; omega, by simp [Op.valid] at hv; omega⟩
    | add bs => simp only [Op.fits]; simp only [evalOp] at hl; omega
  have l1 := hd s base
  have l2 := hd s target
  have l8 := be64_length target.length
  set rest := dig s base ++ (dig s target ++ (be64 target.length ++ encodeOps ops)) with hrest
  have hdelta : diffDelta dig s base target pick = magic ++ version s :: rest := by
    simp [diffDelta, header, hrest, hops]
  have hlen : (2 * digestBytes s + 8) ≤ rest.length := by simp [hrest, l1, l2, l8]; omega
  have htake : rest.take (digestBytes s) = dig s base := by rw [hrest, List.take_left' l1]
  have hwant : (rest.drop (digestBytes s)).take (digestBytes s) = dig s target := by
    rw [hrest, List.drop_left' l1, List.take_left' l2]
  have hdrop : rest.drop (2 * digestBytes s) = be64 target.length ++ encodeOps ops := by
    rw [hrest, two_mul, ← List.drop_drop, List.drop_left' l1, List.drop_left' l2]
  have hout : outLenOf s rest = target.length := by
    rw [outLenOf, hdrop, List.take_left' l8, ofBE_be64 (by omega)]
  have hbody : rest.drop (2 * digestBytes s + 8) = encodeOps ops := by
    rw [← List.drop_drop, hdrop, List.drop_left' l8]
  have hrun : run (lines base) target.length [] ops = some target := by
    rw [run_complete hval (by rw [List.nil_append, hev]), List.nil_append, hev]
  unfold applyDelta
  rw [hdelta, show (magic ++ version s :: rest).drop 3 = version s :: rest from rfl]
  dsimp only
  rw [ite_eq_left ⟨rfl, ofVersion_version s, hlen, htake, by omega⟩, hbody,
    decodeOps_encodeOps ops hfit]
  dsimp only
  rw [hout, hrun]
  dsimp only
  rw [ite_eq_left ⟨rfl, hwant.symm⟩]

end Formal.Delta
