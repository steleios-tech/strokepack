import Mathlib

/-!
# Update manifests and device state

Models strokepack's `manifest.rs` and `device.rs` and proves:

* **Encoding.** Big-endian u64 fields and the list of manifest entries
  decode to exactly what was encoded, and anything the decoder accepts is
  the encoding of its result (`be64_*`, `decodeEntries_*`). The device state
  file round-trips and is canonical too (`decodeState_*`).
* **Pack check.** A pack is accepted only if its name is listed with its
  hash and release (`authorize_sound`); with collision-resistant hashing and
  unique names, the accepted pack is exactly the one the publisher listed
  (`authorize_genuine`).
* **Device checks.** Every accepted manifest had a valid signature, was
  unexpired at the device's time, expired at most `maxLifetime` later, and was
  not older than the stored version (`accept_sound`).
* **Rollback.** Over any sequence of updates, accepted versions never go
  down (`accepted_versions_monotone`).
* **Clock.** The device's time is the latest of its clock, its start time
  and the stored floor; a manifest expired by the clock is refused whatever
  start time or floor is given (`floor_never_revives`), and the stored floor
  only rises, and never past an expiry the publisher signed (`floor_bounded`).

Cryptography is not modelled: the signature check is a Boolean input and
SHA-256 is any function, assumed injective only where stated.
-/

namespace Formal.Manifest

/-! ## Big-endian u64 -/

/-- `n` as 8 bytes, most significant first. -/
def be64 (n : ℕ) : List ℕ := (List.range 8).reverse.map fun i => n / 256 ^ i % 256

/-- Bytes, most significant first, as a number. -/
def ofBE (bs : List ℕ) : ℕ := bs.foldl (fun acc b => acc * 256 + b) 0

theorem be64_length (n : ℕ) : (be64 n).length = 8 := by simp [be64]

theorem be64_bytes (n : ℕ) : ∀ b ∈ be64 n, b < 256 := by
  intro b hb
  simp only [be64, List.mem_map] at hb
  obtain ⟨i, _, rfl⟩ := hb
  exact Nat.mod_lt _ (by norm_num)

lemma ofBE_append (a b : List ℕ) : ofBE (a ++ b) = ofBE a * 256 ^ b.length + ofBE b := by
  unfold ofBE
  induction b using List.reverseRecOn with
  | nil => simp
  | append_singleton l x ih =>
    rw [← List.append_assoc, List.foldl_append, ih, List.foldl_append]
    simp only [List.foldl_cons, List.foldl_nil, List.length_append, List.length_singleton]
    ring

/-- The bytes of `n mod 256^k`, most significant first. -/
def beK (k n : ℕ) : List ℕ := (List.range k).reverse.map fun i => n / 256 ^ i % 256

lemma beK_succ (k n : ℕ) : beK (k + 1) n = (n / 256 ^ k % 256) :: beK k n := by
  simp [beK, List.range_succ]

lemma ofBE_beK (k n : ℕ) : ofBE (beK k n) = n % 256 ^ k := by
  induction k with
  | zero => simp [beK, ofBE, Nat.mod_one]
  | succ k ih =>
    rw [beK_succ, show (n / 256 ^ k % 256) :: beK k n = [n / 256 ^ k % 256] ++ beK k n from rfl,
      ofBE_append, ih]
    simp only [ofBE, List.foldl_cons, List.foldl_nil, zero_mul, zero_add]
    rw [show (beK k n).length = k by simp [beK]]
    rw [pow_succ, Nat.mod_mul]
    ring

/-- Decoding the 8 bytes gives the number back, for every u64. -/
theorem ofBE_be64 {n : ℕ} (h : n < 2 ^ 64) : ofBE (be64 n) = n := by
  have : be64 n = beK 8 n := rfl
  rw [this, ofBE_beK, Nat.mod_eq_of_lt (by norm_num at h ⊢; omega)]

lemma ofBE_lt (bs : List ℕ) (h : ∀ b ∈ bs, b < 256) : ofBE bs < 256 ^ bs.length := by
  induction bs using List.reverseRecOn with
  | nil => simp [ofBE]
  | append_singleton l x ih =>
    rw [ofBE_append, List.length_append, pow_add]
    have hl := ih (fun b hb => h b (List.mem_append_left _ hb))
    have hx : x < 256 := h x (by simp)
    have h1 : ofBE [x] = x := by simp [ofBE]
    rw [h1, List.length_singleton, pow_one]
    nlinarith

lemma ofBE_cons (x : ℕ) (rest : List ℕ) :
    ofBE (x :: rest) = x * 256 ^ rest.length + ofBE rest := by
  rw [show x :: rest = [x] ++ rest from rfl, ofBE_append]
  simp [ofBE]

/-- Equal-length byte strings with the same value are equal. -/
theorem ofBE_inj {a b : List ℕ} (hlen : a.length = b.length)
    (ha : ∀ x ∈ a, x < 256) (hb : ∀ x ∈ b, x < 256) (h : ofBE a = ofBE b) : a = b := by
  induction a generalizing b with
  | nil => exact (List.length_eq_zero_iff.mp hlen.symm).symm
  | cons x ra ih =>
    cases b with
    | nil => simp at hlen
    | cons y rb =>
      simp only [List.length_cons, Nat.add_right_cancel_iff] at hlen
      have hra := fun z hz => ha z (List.mem_cons_of_mem x hz)
      have hrb := fun z hz => hb z (List.mem_cons_of_mem y hz)
      have la := ofBE_lt ra hra
      have lb := ofBE_lt rb hrb
      rw [ofBE_cons, ofBE_cons, hlen] at h
      rw [hlen] at la
      have hp : 0 < 256 ^ rb.length := by positivity
      -- the leading byte is the quotient, the rest the remainder
      have hq : x = y := by
        have e1 : (x * 256 ^ rb.length + ofBE ra) / 256 ^ rb.length = x := by
          rw [Nat.add_comm, Nat.add_mul_div_right _ _ hp, Nat.div_eq_of_lt la, zero_add]
        have e2 : (y * 256 ^ rb.length + ofBE rb) / 256 ^ rb.length = y := by
          rw [Nat.add_comm, Nat.add_mul_div_right _ _ hp, Nat.div_eq_of_lt lb, zero_add]
        rw [← e1, ← e2, h]
      subst hq
      rw [ih hlen hra hrb (by omega)]

/-- Canonical: 8 bytes that decode to `n` are exactly `be64 n`. -/
theorem be64_ofBE {bs : List ℕ} (hl : bs.length = 8) (hb : ∀ b ∈ bs, b < 256) :
    be64 (ofBE bs) = bs := by
  have hlt : ofBE bs < 2 ^ 64 := by
    have := ofBE_lt bs hb
    rw [hl] at this
    norm_num at this ⊢
    exact this
  apply ofBE_inj (by rw [be64_length, hl]) (be64_bytes _) hb
  exact ofBE_be64 hlt

/-! ## Manifest entries -/

structure Entry where
  name : List ℕ
  release : ℕ
  hash : List ℕ
  deriving DecidableEq

/-- What `Manifest::build` and the parser both require of an entry. -/
def Entry.valid (e : Entry) : Prop :=
  1 ≤ e.name.length ∧ e.name.length ≤ 64 ∧ (∀ b ∈ e.name, b < 256) ∧
    e.release < 2 ^ 64 ∧ e.hash.length = 32 ∧ ∀ b ∈ e.hash, b < 256

/-- `name_len u8 | name | release u64 BE | SHA-256 (32)` -/
def encodeEntry (e : Entry) : List ℕ := [e.name.length] ++ e.name ++ be64 e.release ++ e.hash

def encodeEntries (es : List Entry) : List ℕ := es.flatMap encodeEntry

/-- The parser: exactly `count` entries and no byte after the last. -/
def decodeEntries : ℕ → List ℕ → Option (List Entry)
  | 0, [] => some []
  | 0, _ :: _ => none
  | _ + 1, [] => none
  | k + 1, len :: rest =>
    if 1 ≤ len ∧ len ≤ 64 ∧ len + 40 ≤ rest.length then
      (decodeEntries k (rest.drop (len + 40))).map fun tail =>
        ⟨rest.take len, ofBE ((rest.drop len).take 8), (rest.drop (len + 8)).take 32⟩ :: tail
    else none

theorem decodeEntries_encodeEntries :
    ∀ (es : List Entry), (∀ e ∈ es, e.valid) → decodeEntries es.length (encodeEntries es) = some es
  | [], _ => rfl
  | e :: es, h => by
    obtain ⟨h1, h2, _, hr, hh, _⟩ := h e (by simp)
    have ih := decodeEntries_encodeEntries es (fun x hx => h x (List.mem_cons_of_mem e hx))
    have l8 := be64_length e.release
    have henc : encodeEntries (e :: es) =
        e.name.length :: (e.name ++ (be64 e.release ++ (e.hash ++ encodeEntries es))) := by
      simp [encodeEntries, encodeEntry]
    rw [henc, List.length_cons, decodeEntries,
      ite_eq_left ⟨h1, h2, by simp [l8, hh]; omega⟩]
    have d1 : (e.name ++ (be64 e.release ++ (e.hash ++ encodeEntries es))).drop
        (e.name.length + 40) = encodeEntries es := by
      simp only [List.drop_append, l8, hh]
      rw [List.drop_eq_nil_of_le (by omega), List.drop_eq_nil_of_le (by rw [l8]; omega)]
      simp [hh]
    have t1 : (e.name ++ (be64 e.release ++ (e.hash ++ encodeEntries es))).take
        e.name.length = e.name := List.take_left' rfl
    have t2 : ((e.name ++ (be64 e.release ++ (e.hash ++ encodeEntries es))).drop
        e.name.length).take 8 = be64 e.release := by
      rw [List.drop_left' rfl, List.take_left' l8]
    have t3 : ((e.name ++ (be64 e.release ++ (e.hash ++ encodeEntries es))).drop
        (e.name.length + 8)).take 32 = e.hash := by
      rw [← List.drop_drop, List.drop_left' rfl, List.drop_left' l8, List.take_left' hh]
    rw [d1, t1, t2, t3, ih, ofBE_be64 hr]
    rfl

/-- Canonical: whatever the parser accepts is exactly the encoding of the
entries it returns, and every entry is valid. -/
theorem encodeEntries_of_decodeEntries :
    ∀ (k : ℕ) (bs : List ℕ) (es : List Entry), (∀ b ∈ bs, b < 256) →
      decodeEntries k bs = some es → encodeEntries es = bs ∧ es.length = k ∧ ∀ e ∈ es, e.valid
  | 0, [], es, _, h => by
    simp only [decodeEntries, Option.some.injEq] at h; subst h; simp [encodeEntries]
  | 0, _ :: _, _, _, h => by simp [decodeEntries] at h
  | _ + 1, [], _, _, h => by simp [decodeEntries] at h
  | k + 1, len :: rest, es, hb, h => by
    rw [decodeEntries] at h
    split_ifs at h with hc
    obtain ⟨h1, h2, h3⟩ := hc
    rw [Option.map_eq_some_iff] at h
    obtain ⟨tail, ht, rfl⟩ := h
    have hrest : ∀ b ∈ rest, b < 256 := fun b hm => hb b (List.mem_cons_of_mem _ hm)
    obtain ⟨he, hl, hv⟩ := encodeEntries_of_decodeEntries k _ tail
      (fun b hm => hrest b (List.mem_of_mem_drop hm)) ht
    have hrel : (((rest.drop len).take 8)).length = 8 := by simp; omega
    have hrelb : ∀ b ∈ (rest.drop len).take 8, b < 256 :=
      fun b hm => hrest b (List.mem_of_mem_drop (List.mem_of_mem_take hm))
    refine ⟨?_, by simp [hl], ?_⟩
    · simp only [encodeEntries, List.flatMap_cons, encodeEntry] at he ⊢
      rw [he, be64_ofBE hrel hrelb]
      have hn : (rest.take len).length = len := by simp; omega
      rw [hn]
      simp only [List.singleton_append]
      -- rest = take len ++ take 8 (drop len) ++ take 32 (drop (len+8)) ++ drop (len+40)
      conv_rhs => rw [← List.take_append_drop len rest]
      rw [List.append_assoc, List.append_assoc]
      conv_rhs => rw [← List.take_append_drop 8 (rest.drop len)]
      rw [List.drop_drop]
      conv_rhs => rw [← List.take_append_drop 32 (rest.drop (len + 8))]
      rw [List.drop_drop]
      congr 2
    · intro e he'
      rcases List.mem_cons.mp he' with rfl | hm
      · refine ⟨by simp; omega, by simp; omega,
          fun b hm => hrest b (List.mem_of_mem_take hm), ?_, by simp; omega,
          fun b hm => hrest b (List.mem_of_mem_drop (List.mem_of_mem_take hm))⟩
        have := ofBE_lt _ hrelb
        rw [hrel] at this
        norm_num at this ⊢
        exact this
      · exact hv e hm

/-! ## Checking a pack against the manifest -/

/-- Names strictly ascending (what the parser enforces), so no name repeats. -/
def namesAscending (es : List Entry) : Prop := es.Pairwise fun a b => a.name < b.name

theorem names_nodup {es : List Entry} (h : namesAscending es) : (es.map Entry.name).Nodup :=
  List.Pairwise.map _ (fun _ _ hab => ne_of_lt hab) h

/-- `Verified::authorize`: the entry listed under `name`, if the pack's hash
and header release match it and the release is at least `minRelease`. -/
def authorize (H : List ℕ → List ℕ) (es : List Entry) (name pack : List ℕ)
    (headerRelease minRelease : ℕ) : Option Entry :=
  match es.find? (fun e => decide (e.name = name)) with
  | some e => if e.hash = H pack ∧ e.release = headerRelease ∧ minRelease ≤ e.release
      then some e else none
  | none => none

theorem authorize_sound {H : List ℕ → List ℕ} {es : List Entry} {name pack : List ℕ}
    {hr mr : ℕ} {e : Entry} (h : authorize H es name pack hr mr = some e) :
    e ∈ es ∧ e.name = name ∧ e.hash = H pack ∧ e.release = hr ∧ mr ≤ e.release := by
  unfold authorize at h
  split at h
  · next e' hf =>
    split_ifs at h with hc
    cases h
    exact ⟨List.mem_of_find?_eq_some hf, by simpa using List.find?_some hf, hc⟩
  · cases h

/-- With unique names and an injective (collision-resistant) hash, the only
pack a device accepts under `name` is the one the publisher listed. -/
theorem authorize_genuine {H : List ℕ → List ℕ} (hH : Function.Injective H)
    {es : List Entry} (hasc : namesAscending es) {name pack published : List ℕ}
    {hr mr : ℕ} {e0 e : Entry} (h0 : e0 ∈ es) (hn0 : e0.name = name)
    (hp0 : e0.hash = H published) (h : authorize H es name pack hr mr = some e) :
    pack = published := by
  obtain ⟨he, hn, hh, _⟩ := authorize_sound h
  have : e = e0 := List.inj_on_of_nodup_map (names_nodup hasc) he h0 (hn.trans hn0.symm)
  subst this
  exact hH (hh.symm.trans hp0)

/-! ## The device -/

/-- 2026-01-01T00:00:00Z: an earlier time means an unset clock. -/
def minPlausible : ℕ := 1767225600
def maxLifetime : ℕ := 366 * 86400

structure State where
  version : ℕ
  floor : ℕ
  deriving DecidableEq

/-- The device's time: the latest of its clock, its start time (0 if none)
and the stored floor. -/
def deviceTime (clock start : ℕ) (st : State) : ℕ := max clock (max start st.floor)

/-- `unpack --manifest`: the new state if the manifest is accepted. -/
def accept (sigOk : Bool) (st : State) (minVersion version expires clock start : ℕ) :
    Option State :=
  if sigOk = true ∧ minPlausible ≤ deviceTime clock start st ∧
      deviceTime clock start st < expires ∧
      expires - deviceTime clock start st ≤ maxLifetime ∧ max st.version minVersion ≤ version
  then some ⟨max st.version version, max st.floor (deviceTime clock start st)⟩ else none

theorem accept_sound {sigOk : Bool} {st st' : State} {mv v ex clock start : ℕ}
    (h : accept sigOk st mv v ex clock start = some st') :
    sigOk = true ∧ minPlausible ≤ deviceTime clock start st ∧ deviceTime clock start st < ex ∧
      ex ≤ deviceTime clock start st + maxLifetime ∧ st.version ≤ v ∧ mv ≤ v := by
  unfold accept at h
  split_ifs at h with hc
  obtain ⟨h1, h2, h3, h4, h5⟩ := hc
  exact ⟨h1, h2, h3, by omega, le_of_max_le_left h5, le_of_max_le_right h5⟩

/-- The state only moves forward. -/
theorem accept_monotone {sigOk : Bool} {st st' : State} {mv v ex clock start : ℕ}
    (h : accept sigOk st mv v ex clock start = some st') :
    st.version ≤ st'.version ∧ st.floor ≤ st'.floor ∧ v ≤ st'.version := by
  unfold accept at h
  split_ifs at h
  cases h
  exact ⟨le_max_left _ _, le_max_left _ _, le_max_right _ _⟩

/-- The stored floor never passes an expiry the publisher signed. -/
theorem floor_bounded {sigOk : Bool} {st st' : State} {mv v ex clock start : ℕ}
    (h : accept sigOk st mv v ex clock start = some st') :
    st'.floor = st.floor ∨ st'.floor < ex := by
  unfold accept at h
  split_ifs at h with hc
  cases h
  rcases le_total st.floor (deviceTime clock start st) with hl | hl
  · exact Or.inr (by rw [max_eq_right hl]; exact hc.2.2.1)
  · exact Or.inl (max_eq_left hl)

/-- A start time or floor can't revive a manifest the clock says expired. -/
theorem floor_never_revives (sigOk : Bool) (st : State) (mv v ex start : ℕ) {clock : ℕ}
    (h : ex ≤ clock) : accept sigOk st mv v ex clock start = none := by
  unfold accept deviceTime
  rw [ite_eq_right]
  intro ⟨_, _, h3, _⟩
  have : clock ≤ max clock (max start st.floor) := le_max_left _ _
  omega

/-- One update offered to the device. -/
structure Update where
  sigOk : Bool
  minVersion : ℕ
  version : ℕ
  expires : ℕ
  clock : ℕ
  start : ℕ

/-- The device applying updates in turn: the versions it accepted, in order. -/
def run : State → List Update → List ℕ
  | _, [] => []
  | st, u :: us =>
    match accept u.sigOk st u.minVersion u.version u.expires u.clock u.start with
    | some st' => u.version :: run st' us
    | none => run st us

lemma run_ge : ∀ (st : State) (us : List Update), ∀ w ∈ run st us, st.version ≤ w
  | _, [] => by simp [run]
  | st, u :: us => by
    intro w hw
    unfold run at hw
    split at hw
    · next st' hacc =>
      obtain ⟨h1, _, h3⟩ := accept_monotone hacc
      rcases List.mem_cons.mp hw with rfl | hm
      · exact (accept_sound hacc).2.2.2.2.1
      · exact le_trans h1 (run_ge st' us w hm)
    · exact run_ge st us w hw

/-- Rollback protection over any sequence of updates: the versions a device
accepts never go down (equal versions are allowed, for a retried install). -/
theorem accepted_versions_monotone :
    ∀ (st : State) (us : List Update), (run st us).Pairwise (· ≤ ·)
  | _, [] => by simp [run]
  | st, u :: us => by
    unfold run
    split
    · next st' hacc =>
      refine List.Pairwise.cons (fun w hw => ?_) (accepted_versions_monotone st' us)
      exact le_trans (accept_monotone hacc).2.2 (run_ge st' us w hw)
    · exact accepted_versions_monotone st us

/-! ## The device state file -/

/-- `"SPD" | 1 | version u64 | floor u64 | checksum` (the checksum is any
function of the first 20 bytes; strokepack uses SHA-256). -/
def encodeState (sum : List ℕ → List ℕ) (s : State) : List ℕ :=
  let body := [83, 80, 68, 1] ++ be64 s.version ++ be64 s.floor
  body ++ sum body

def decodeState (sum : List ℕ → List ℕ) (bs : List ℕ) : Option State :=
  if bs.length = 52 ∧ bs.take 4 = [83, 80, 68, 1] ∧ sum (bs.take 20) = bs.drop 20 then
    some ⟨ofBE ((bs.drop 4).take 8), ofBE ((bs.drop 12).take 8)⟩
  else none

theorem decodeState_encodeState {sum : List ℕ → List ℕ} (hs : ∀ b, (sum b).length = 32)
    {s : State} (hv : s.version < 2 ^ 64) (hf : s.floor < 2 ^ 64) :
    decodeState sum (encodeState sum s) = some s := by
  have l1 := be64_length s.version
  have l2 := be64_length s.floor
  have hbody : ([83, 80, 68, 1] ++ be64 s.version ++ be64 s.floor).length = 20 := by
    simp [l1, l2]
  unfold decodeState encodeState
  simp only
  rw [ite_eq_left ⟨by simp [hs, l1, l2], by simp, by rw [← hbody, List.take_left, List.drop_left]⟩]
  have d1 : (([83, 80, 68, 1] ++ be64 s.version ++ be64 s.floor ++
      sum ([83, 80, 68, 1] ++ be64 s.version ++ be64 s.floor)).drop 4).take 8 = be64 s.version := by
    simp [List.append_assoc, List.take_left' l1]
  have d2 : (([83, 80, 68, 1] ++ be64 s.version ++ be64 s.floor ++
      sum ([83, 80, 68, 1] ++ be64 s.version ++ be64 s.floor)).drop 12).take 8 = be64 s.floor := by
    rw [show [83, 80, 68, 1] ++ be64 s.version ++ be64 s.floor ++
        sum ([83, 80, 68, 1] ++ be64 s.version ++ be64 s.floor) =
        ([83, 80, 68, 1] ++ be64 s.version) ++ (be64 s.floor ++
          sum ([83, 80, 68, 1] ++ be64 s.version ++ be64 s.floor)) by simp]
    rw [List.drop_left' (by simp [l1]), List.take_left' l2]
  rw [d1, d2, ofBE_be64 hv, ofBE_be64 hf]

/-- Canonical: a state file that loads is exactly the encoding of what it
loads as, so a damaged file can't load as some other state. -/
theorem encodeState_of_decodeState {sum : List ℕ → List ℕ} {bs : List ℕ} {s : State}
    (hb : ∀ b ∈ bs, b < 256) (h : decodeState sum bs = some s) : encodeState sum s = bs := by
  unfold decodeState at h
  split_ifs at h with hc
  obtain ⟨hl, hm, hsum⟩ := hc
  cases h
  have b1 : ∀ b ∈ (bs.drop 4).take 8, b < 256 :=
    fun b hm => hb b (List.mem_of_mem_drop (List.mem_of_mem_take hm))
  have b2 : ∀ b ∈ (bs.drop 12).take 8, b < 256 :=
    fun b hm => hb b (List.mem_of_mem_drop (List.mem_of_mem_take hm))
  unfold encodeState
  simp only
  rw [be64_ofBE (by simp; omega) b1, be64_ofBE (by simp; omega) b2]
  have hbody : [83, 80, 68, 1] ++ (bs.drop 4).take 8 ++ (bs.drop 12).take 8 = bs.take 20 := by
    rw [← hm]
    apply List.ext_getElem
    · simp; omega
    · intro i h1 h2
      simp only [List.length_append, List.length_take, List.length_drop] at h1
      rw [List.getElem_take]
      by_cases a : i < 4
      · rw [List.getElem_append_left (by simp; omega), List.getElem_append_left (by simp; omega),
          List.getElem_take]
      · by_cases b : i < 12
        · rw [List.getElem_append_left (by simp; omega), List.getElem_append_right (by simp; omega),
            List.getElem_take, List.getElem_drop]
          congr 1; simp; omega
        · rw [List.getElem_append_right (by simp; omega), List.getElem_take, List.getElem_drop]
          congr 1; simp; omega
  rw [hbody, hsum, List.take_append_drop]

/-! ## Start dates (`--start-time YYYY-MM-DD`) -/

/-- Days since 1970-01-01 (Hinnant's `days_from_civil`), as in device.rs. -/
def daysFromCivil (y m d : ℕ) : ℕ :=
  let y := if m ≤ 2 then y - 1 else y
  let era := y / 400
  let yoe := y - era * 400
  let mp := (m + 9) % 12
  let doy := (153 * mp + 2) / 5 + d - 1
  let doe := yoe * 365 + yoe / 4 - yoe / 100 + doy
  era * 146097 + doe - 719468

def unixOf (y m d hh mm ss : ℕ) : ℕ := daysFromCivil y m d * 86400 + hh * 3600 + mm * 60 + ss

-- The values device.rs's tests check.
example : unixOf 2026 1 1 0 0 0 = minPlausible := by decide
example : unixOf 2026 1 1 0 0 1 = minPlausible + 1 := by decide
example : unixOf 2028 2 29 0 0 0 = 1835395200 := by decide
example : unixOf 2026 12 12 23 59 59 = 1797119999 := by decide
example : unixOf 2026 12 12 0 0 0 = 1797033600 := by decide
example : unixOf 1970 1 1 0 0 0 = 0 := by decide
-- The device's lifetime cap, in seconds, as in manifest.rs.
example : maxLifetime = 31622400 := by decide

end Formal.Manifest
