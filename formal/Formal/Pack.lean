import Mathlib
import Formal.Lattice

set_option linter.style.header false

/-!
# Packs as strokes: text and packed forms are exact and canonical

The byte layer of `tools/strokepack`, as it is built:

* **Text form** (`strokes.rs`): each byte is 6 strokes, most significant first
  (3⁶ = 729 ≥ 256); the decoder reads groups of 6 and refuses a glyph
  above 255. (The file also separates glyphs with spaces, which the decoder
  skips; this model leaves the spaces out.)
* **Packed form** (`packed.rs`): the same stroke sequence, five strokes per
  byte, `byte = s0·81 + s1·27 + s2·9 + s3·3 + s4`; a short last group is
  padded with `\` (0). The decoder is given the stroke count and refuses a
  byte of 243 or more, non-zero padding, and a wrong number of bytes.

Proved here:

1. `decodeBytes_encodeBytes`: text strokes give back exactly the bytes.
2. `encodeBytes_of_decodeBytes`: the text decoder is **canonical**: any
   stroke stream it accepts is exactly the encoding of what it returned.
3. `unpack5_pack5`, `pack5_of_unpack5`, `pack5_lt`, `pack5_length`: packing
   five strokes per byte is exact, canonical, uses only bytes 0–242, and
   takes ⌈n/5⌉ bytes.
4. `packedDecode_packedEncode`, `convert_lossless`: bytes → packed strokes →
   bytes is the identity, and so is text → packed conversion.
5. `unpackFile_packFile`, `accepted_is_genuine`: the whole pipeline
   (compress, seal, strokes, packed) returns the data, *assuming* the
   compression and sealing layers round-trip; and with an authentic seal
   every accepted file is exactly one the publisher made.
-/

namespace Formal.Pack

open Formal

/-! ## Base-3 digit strings of a fixed width -/

/-- The low `k` base-3 digits of `n` as strokes, most significant first. -/
def digits : Nat → Nat → List Stroke
  | 0, _ => []
  | k + 1, n => Stroke.ofDigit (n / 3 ^ k) :: digits k n

theorem digits_length (k n : Nat) : (digits k n).length = k := by
  induction k with
  | zero => rfl
  | succ k ih => simp [digits, ih]

/-- `decode` with a running accumulator. -/
lemma foldl_decode (acc : Nat) (l : List Stroke) :
    l.foldl (fun a d => 3 * a + d.toDigit) acc = acc * 3 ^ l.length + decode l := by
  induction l generalizing acc with
  | nil => simp [decode]
  | cons x l ih =>
    simp only [List.foldl, decode, List.length_cons] at ih ⊢
    rw [ih, ih (3 * 0 + x.toDigit)]
    ring

theorem decode_cons (a : Stroke) (l : List Stroke) :
    decode (a :: l) = a.toDigit * 3 ^ l.length + decode l := by
  have := foldl_decode (3 * 0 + a.toDigit) l
  simp only [decode, List.foldl] at this ⊢
  rw [this]
  ring

theorem decode_lt (l : List Stroke) : decode l < 3 ^ l.length := by
  induction l with
  | nil => simp [decode]
  | cons a l ih =>
    rw [decode_cons, List.length_cons, pow_succ]
    cases a <;> simp [Stroke.toDigit] <;> omega

/-- One base-3 step backwards: the top digit and the rest are determined. -/
lemma digit_split {x y P u v : Nat} (hu : u < P) (hv : v < P)
    (h : x * P + u = y * P + v) : x = y ∧ u = v := by
  have hP : 0 < P := by omega
  have hx : (u + x * P) / P = x := by
    rw [Nat.add_mul_div_right _ _ hP, Nat.div_eq_of_lt hu, Nat.zero_add]
  have hy : (v + y * P) / P = y := by
    rw [Nat.add_mul_div_right _ _ hP, Nat.div_eq_of_lt hv, Nat.zero_add]
  have hxy : x = y := by
    rw [← hx, ← hy, Nat.add_comm u, Nat.add_comm v, h]
  subst hxy
  exact ⟨rfl, Nat.add_left_cancel h⟩

/-- Equal-length stroke strings with the same value are equal. -/
theorem decode_inj {l m : List Stroke} (hlen : l.length = m.length)
    (h : decode l = decode m) : l = m := by
  induction l generalizing m with
  | nil => cases m <;> simp_all
  | cons a l ih =>
    cases m with
    | nil => simp at hlen
    | cons b m =>
      simp only [List.length_cons, Nat.add_right_cancel_iff] at hlen
      rw [decode_cons, decode_cons, hlen] at h
      have hl := decode_lt l
      have hm := decode_lt m
      rw [hlen] at hl
      obtain ⟨hd, hr⟩ := digit_split hl hm h
      rw [Stroke.toDigit_inj hd, ih hlen hr]

theorem decode_digits (k n : Nat) : decode (digits k n) = n % 3 ^ k := by
  induction k with
  | zero => simp [digits, decode, Nat.mod_one]
  | succ k ih =>
    rw [digits, decode_cons, digits_length, ih, Stroke.toDigit_ofDigit, pow_succ,
      Nat.mod_mul]
    ring

/-- `k` strokes are the digits of their own value: the code is canonical. -/
theorem digits_decode (l : List Stroke) : digits l.length (decode l) = l := by
  apply decode_inj (digits_length _ _)
  rw [decode_digits, Nat.mod_eq_of_lt (decode_lt l)]

/-! ## 1–2. Text form: six strokes per byte -/

/-- A byte as its six strokes (`ByteStrokes::encode` without the spaces). -/
def glyph (b : Nat) : List Stroke := digits 6 b

def encodeBytes (bs : List Nat) : List Stroke := bs.flatMap glyph

/-- Groups of six strokes back to bytes; a glyph above 255 or a short last
group is refused (`StrokeDecoder`). -/
def decodeBytes : List Stroke → Option (List Nat)
  | [] => some []
  | a :: b :: c :: d :: e :: f :: rest =>
    if decode [a, b, c, d, e, f] ≤ 255 then
      (decodeBytes rest).map (decode [a, b, c, d, e, f] :: ·)
    else none
  | _ => none

theorem glyph_length (b : Nat) : (glyph b).length = 6 := digits_length 6 b

theorem decode_glyph {b : Nat} (h : b < 256) : decode (glyph b) = b := by
  rw [glyph, decode_digits, Nat.mod_eq_of_lt (by norm_num; omega)]

theorem encodeBytes_length (bs : List Nat) : (encodeBytes bs).length = 6 * bs.length := by
  induction bs with
  | nil => rfl
  | cons b bs ih =>
    simp only [encodeBytes, List.flatMap_cons, List.length_append, List.length_cons] at ih ⊢
    rw [glyph_length, ih]
    ring

/-- A six-stroke string written out as its six strokes. -/
lemma six (l : List Stroke) (h : l.length = 6) :
    ∃ a b c d e f, l = [a, b, c, d, e, f] := by
  match l, h with
  | [a, b, c, d, e, f], _ => exact ⟨a, b, c, d, e, f, rfl⟩

theorem decodeBytes_encodeBytes {bs : List Nat} (h : ∀ b ∈ bs, b < 256) :
    decodeBytes (encodeBytes bs) = some bs := by
  induction bs with
  | nil => rfl
  | cons b bs ih =>
    have hb : b < 256 := h b (by simp)
    have hrest := ih (fun x hx => h x (by simp [hx]))
    obtain ⟨s0, s1, s2, s3, s4, s5, hg⟩ := six (glyph b) (glyph_length b)
    have hv : decode [s0, s1, s2, s3, s4, s5] = b := by rw [← hg, decode_glyph hb]
    simp only [encodeBytes, List.flatMap_cons] at hrest ⊢
    rw [hg]
    simp only [List.cons_append, List.nil_append, decodeBytes, hv, hrest]
    simp [show b ≤ 255 by omega]

/-- Canonical: whatever the text decoder accepts is exactly the encoding of
its result, and every result is a byte. -/
theorem encodeBytes_of_decodeBytes {s : List Stroke} {bs : List Nat}
    (h : decodeBytes s = some bs) : encodeBytes bs = s ∧ ∀ b ∈ bs, b < 256 := by
  induction s using decodeBytes.induct generalizing bs with
  | case1 => simp [decodeBytes] at h; subst h; simp [encodeBytes]
  | case2 a b c d e f rest hle ih =>
    simp only [decodeBytes, hle, ↓reduceIte, Option.map_eq_some_iff] at h
    obtain ⟨bs', hrest, rfl⟩ := h
    obtain ⟨henc, hlt⟩ := ih hrest
    refine ⟨?_, ?_⟩
    · simp only [encodeBytes, List.flatMap_cons] at henc ⊢
      rw [henc, glyph]
      have := digits_decode [a, b, c, d, e, f]
      simp only [List.length_cons, List.length_nil] at this
      rw [this]
      rfl
    · intro x hx
      simp only [List.mem_cons] at hx
      rcases hx with rfl | hx
      · omega
      · exact hlt x hx
  | case3 a b c d e f rest hle =>
    simp [decodeBytes, hle] at h
  | case4 l h1 h2 => cases l <;> simp_all [decodeBytes]

/-! ## 3. Packed form: five strokes per byte -/

/-- Five strokes per byte, a short last group padded with `\` (`PackedStrokes`). -/
def pack5 : List Stroke → List Nat
  | [] => []
  | a :: b :: c :: d :: e :: rest => decode [a, b, c, d, e] :: pack5 rest
  | l => [decode (l ++ List.replicate (5 - l.length) .back)]

/-- Bytes back to `n` strokes; refuses a byte ≥ 243, a wrong byte count and
non-zero padding. -/
def unpack5 : Nat → List Nat → Option (List Stroke)
  | 0, [] => some []
  | n + 1, v :: rest =>
    if v < 243 then
      if 5 ≤ n + 1 then (unpack5 (n + 1 - 5) rest).map (digits 5 v ++ ·)
      else if rest = [] ∧ (digits 5 v).drop (n + 1) = List.replicate (5 - (n + 1)) .back
        then some ((digits 5 v).take (n + 1))
        else none
    else none
  | _, _ => none

lemma decode5_lt (l : List Stroke) (h : l.length = 5) : decode l < 243 := by
  have := decode_lt l
  rw [h] at this
  norm_num at this
  exact this

/-- What is left for `pack5`'s last case: one to four strokes. -/
lemma short_list (l : List Stroke) (h1 : l = [] → False)
    (h2 : ∀ a b c d e rest, l = a :: b :: c :: d :: e :: rest → False) :
    1 ≤ l.length ∧ l.length < 5 := by
  match l, h1, h2 with
  | [], h1, _ => exact absurd rfl h1
  | [_], _, _ | [_, _], _, _ | [_, _, _], _, _ | [_, _, _, _], _, _ => simp
  | a :: b :: c :: d :: e :: rest, _, h2 => exact absurd rfl (h2 a b c d e rest)

/-- Every packed byte is 0–242. -/
theorem pack5_lt (l : List Stroke) : ∀ v ∈ pack5 l, v < 243 := by
  induction l using pack5.induct with
  | case1 => simp [pack5]
  | case2 a b c d e rest ih =>
    intro v hv
    simp only [pack5, List.mem_cons] at hv
    rcases hv with rfl | hv
    · exact decode5_lt _ rfl
    · exact ih v hv
  | case3 l h1 h2 =>
    intro v hv
    have hlen := (short_list l h1 h2).2
    rw [pack5.eq_3 l h1 h2] at hv
    simp only [List.mem_singleton] at hv
    subst hv
    exact decode5_lt _ (by simp; omega)

/-- ⌈n/5⌉ bytes for n strokes. -/
theorem pack5_length (l : List Stroke) : (pack5 l).length = (l.length + 4) / 5 := by
  induction l using pack5.induct with
  | case1 => rfl
  | case2 a b c d e rest ih => simp only [pack5, List.length_cons, ih]; omega
  | case3 l h1 h2 =>
    have := short_list l h1 h2
    rw [pack5.eq_3 l h1 h2, List.length_singleton]
    omega

theorem unpack5_pack5 (l : List Stroke) : unpack5 l.length (pack5 l) = some l := by
  induction l using pack5.induct with
  | case1 => rfl
  | case2 a b c d e rest ih =>
    have hd := digits_decode [a, b, c, d, e]
    simp only [List.length_cons, List.length_nil] at hd
    simp only [pack5, List.length_cons]
    rw [show rest.length + 1 + 1 + 1 + 1 + 1 = (rest.length + 4) + 1 by ring, unpack5]
    simp only [decode5_lt [a, b, c, d, e] rfl, ↓reduceIte,
      show 5 ≤ rest.length + 4 + 1 by omega, show rest.length + 4 + 1 - 5 = rest.length by omega,
      ih, Option.map_some, hd]
    rfl
  | case3 l h1 h2 =>
    obtain ⟨hl1, hl5⟩ := short_list l h1 h2
    obtain ⟨n, hn⟩ : ∃ n, l.length = n + 1 := ⟨l.length - 1, by omega⟩
    rw [pack5.eq_3 l h1 h2, hn]
    have hlen5 : (l ++ List.replicate (5 - (n + 1)) Stroke.back).length = 5 := by
      simp only [List.length_append, List.length_replicate]; omega
    have hd := digits_decode (l ++ List.replicate (5 - (n + 1)) Stroke.back)
    rw [hlen5] at hd
    rw [unpack5, ite_eq_left (decode5_lt _ hlen5), ite_eq_right (by omega), hd,
      ite_eq_left ⟨rfl, List.drop_left' hn⟩, List.take_left' hn]

/-- Canonical: whatever the unpacker accepts is exactly the packing of its
result, with the stated number of strokes. -/
theorem pack5_of_unpack5 :
    ∀ (n : Nat) (bytes : List Nat) (l : List Stroke),
      unpack5 n bytes = some l → pack5 l = bytes ∧ l.length = n
  | 0, [], l, h => by
    simp only [unpack5, Option.some.injEq] at h
    subst h
    exact ⟨rfl, rfl⟩
  | 0, _ :: _, _, h => by simp [unpack5] at h
  | _ + 1, [], _, h => by simp [unpack5] at h
  | n + 1, v :: rest, l, h => by
    rw [unpack5] at h
    by_cases hv : v < 243
    swap
    · rw [ite_eq_right hv] at h; exact absurd h (by simp)
    rw [ite_eq_left hv] at h
    have hval : decode (digits 5 v) = v := by
      rw [decode_digits, Nat.mod_eq_of_lt (by norm_num; omega)]
    by_cases h5 : 5 ≤ n + 1
    · -- a full group of five, then the rest
      rw [ite_eq_left h5, Option.map_eq_some_iff] at h
      obtain ⟨l', hl', rfl⟩ := h
      obtain ⟨hp, hlen⟩ := pack5_of_unpack5 (n + 1 - 5) rest l' hl'
      obtain ⟨a, b, c, d, e, hg⟩ : ∃ a b c d e, digits 5 v = [a, b, c, d, e] := by
        have := digits_length 5 v
        match digits 5 v, this with
        | [a, b, c, d, e], _ => exact ⟨a, b, c, d, e, rfl⟩
      rw [hg] at hval ⊢
      refine ⟨?_, ?_⟩
      · simp only [List.cons_append, List.nil_append, pack5, hval, hp]
      · simp only [List.cons_append, List.nil_append, List.length_cons, hlen]; omega
    · -- the short last group, with its padding
      rw [ite_eq_right h5] at h
      by_cases hpad : rest = [] ∧
          (digits 5 v).drop (n + 1) = List.replicate (5 - (n + 1)) Stroke.back
      swap
      · rw [ite_eq_right hpad] at h; exact absurd h (by simp)
      rw [ite_eq_left hpad, Option.some.injEq] at h
      subst h
      obtain ⟨hrest, hdrop⟩ := hpad
      subst hrest
      have hlen : ((digits 5 v).take (n + 1)).length = n + 1 := by
        rw [List.length_take, digits_length]; omega
      refine ⟨?_, hlen⟩
      have hfull : (digits 5 v).take (n + 1) ++ List.replicate (5 - (n + 1)) Stroke.back =
          digits 5 v := by
        rw [← hdrop, List.take_append_drop]
      have hne : (digits 5 v).take (n + 1) ≠ [] := by
        intro he; rw [he] at hlen; simp at hlen
      have heq := pack5.eq_3 ((digits 5 v).take (n + 1)) hne (by
        intro a b c d e r hr
        have := congrArg List.length hr
        rw [hlen] at this
        simp at this
        omega)
      rw [heq, hlen, hfull, hval]

/-! ## 4. Bytes ↔ packed strokes, and text ↔ packed conversion -/

/-- A pack's bytes as packed strokes: the stroke count and the packed bytes. -/
def packedEncode (bs : List Nat) : Nat × List Nat :=
  (6 * bs.length, pack5 (encodeBytes bs))

def packedDecode (count : Nat) (body : List Nat) : Option (List Nat) :=
  (unpack5 count body).bind decodeBytes

theorem packedDecode_packedEncode {bs : List Nat} (h : ∀ b ∈ bs, b < 256) :
    packedDecode (packedEncode bs).1 (packedEncode bs).2 = some bs := by
  simp only [packedEncode, packedDecode]
  rw [← encodeBytes_length, unpack5_pack5, Option.bind_some, decodeBytes_encodeBytes h]

/-- Canonical: an accepted packed file is exactly the packed form of its bytes. -/
theorem packedEncode_of_packedDecode {count : Nat} {body bs : List Nat}
    (h : packedDecode count body = some bs) :
    packedEncode bs = (count, body) ∧ ∀ b ∈ bs, b < 256 := by
  simp only [packedDecode, Option.bind_eq_some_iff] at h
  obtain ⟨s, hs, hd⟩ := h
  obtain ⟨hp, hlen⟩ := pack5_of_unpack5 _ _ _ hs
  obtain ⟨henc, hlt⟩ := encodeBytes_of_decodeBytes hd
  refine ⟨?_, hlt⟩
  simp only [packedEncode, henc, hp, Prod.mk.injEq, and_true]
  rw [← hlen, ← henc, encodeBytes_length]

/-- `strokepack convert`: text strokes rewritten as packed strokes decode to
the same bytes, so MACs and signatures over those bytes still verify. -/
theorem convert_lossless {s : List Stroke} {bs : List Nat} (h : decodeBytes s = some bs) :
    packedDecode (packedEncode bs).1 (packedEncode bs).2 = decodeBytes s := by
  rw [h, packedDecode_packedEncode (encodeBytes_of_decodeBytes h).2]

/-! ## 5. The whole pipeline -/

/-- The layers under the strokes. Their own correctness (gzip, AES-GCM,
signatures) is not proved in Lean; it is stated as hypotheses below and
tested in the Rust and TypeScript suites. -/
structure Layers where
  compress : List Nat → List Nat
  decompress : List Nat → Option (List Nat)
  /-- Encrypt, authenticate and sign, under fixed keys. -/
  lock : List Nat → List Nat
  /-- Check, decrypt; `none` when anything fails. -/
  unlock : List Nat → Option (List Nat)

def packFile (L : Layers) (data : List Nat) : Nat × List Nat :=
  packedEncode (L.lock (L.compress data))

def unpackFile (L : Layers) (count : Nat) (body : List Nat) : Option (List Nat) :=
  (packedDecode count body).bind fun sealed =>
    (L.unlock sealed).bind L.decompress

/-- Pack then unpack gives the data back, given layers that round-trip and
a seal that outputs bytes. -/
theorem unpackFile_packFile (L : Layers) (data : List Nat)
    (hz : ∀ d, L.decompress (L.compress d) = some d)
    (hs : ∀ p, L.unlock (L.lock p) = some p)
    (hb : ∀ p, ∀ v ∈ L.lock p, v < 256) :
    unpackFile L (packFile L data).1 (packFile L data).2 = some data := by
  simp only [unpackFile, packFile]
  rw [packedDecode_packedEncode (hb _), Option.bind_some, hs, Option.bind_some, hz]

/-- With an authentic seal (only what `lock` produced is accepted), every
packed file that unpacks is exactly the file the publisher made for that data
— so a changed stroke, byte, padding or count can only get through by
breaking the seal itself. -/
theorem accepted_is_genuine (L : Layers) {count : Nat} {body data : List Nat}
    (hauth : ∀ b p, L.unlock b = some p → b = L.lock p)
    (hz : ∀ d c, L.decompress c = some d → c = L.compress d)
    (h : unpackFile L count body = some data) :
    packFile L data = (count, body) := by
  simp only [unpackFile, Option.bind_eq_some_iff] at h
  obtain ⟨sealed, hd, plain, hu, hdz⟩ := h
  obtain ⟨henc, _⟩ := packedEncode_of_packedDecode hd
  rw [packFile, ← hz data plain hdz, ← hauth sealed plain hu, henc]

/-! ## The same values as the Rust tests -/

-- strokes.rs `known_glyphs`: 255 = 100110 in base 3; 0 = six `\`.
example : (glyph 255).map Stroke.toChar = ['|', '\\', '\\', '|', '|', '\\'] := by decide
example : (glyph 0).map Stroke.toChar = List.replicate 6 '\\' := by decide
-- packed.rs `known_layout`: one byte = 6 strokes = two packed bytes.
example : pack5 (glyph 255) = [85, 0] := by decide
example : pack5 (glyph 2) = [0, 162] := by decide
example : packedEncode [] = (0, []) := by decide
-- packed.rs `rejects_glyphs_above_255`: `//////` (728) unpacks but is no byte.
example : unpack5 6 [242, 162] = some (List.replicate 6 .fwd) := by decide
example : decodeBytes (List.replicate 6 .fwd) = none := by decide
-- packed.rs `rejects_non_zero_padding` and `rejects_bytes_of_243_and_above`.
example : unpack5 6 [0, 1] = none := by decide
example : unpack5 5 [243] = none := by decide
example : unpack5 6 [0, 0, 0] = none := by decide

end Formal.Pack
