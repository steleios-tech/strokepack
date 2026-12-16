import Mathlib
import Formal.Bundle

/-!
# The sealed index file

The stroke arithmetic of `src/services/donut/SealedIndex.ts` and `IndexCipher.ts`. AES, HKDF and HMAC
are not modelled: their security is assumed, as usual. These results say that nothing around them
loses information or weakens them.
-/

namespace StrokepackV2.SealedIndex

open StrokepackEqualAreaAtlas

/-- Decryption undoes encryption, stroke by stroke, whatever the keystream. -/
theorem decrypt_encrypt {n : ℕ} (p k : Fin n → ZMod 3) : (fun i => (p i + k i) - k i) = p := by
  funext i; ring

/-- The code's decryption `(c + 3 - k) % 3` on whole numbers. -/
theorem decrypt_encrypt_nat (p k : ℕ) (hp : p < 3) (hk : k < 3) :
    ((p + k) % 3 + 3 - k) % 3 = p := by omega

/-- For every plain stream, each ciphertext comes from exactly one keystream. So if the keystream
is uniform, the ciphertext is uniform too and says nothing about the plain stream. -/
theorem ciphertext_hides {n : ℕ} (p c : Fin n → ZMod 3) : ∃! k : Fin n → ZMod 3, p + k = c :=
  ⟨c - p, by simp, fun k h => by rw [← h]; simp⟩

/-- Skipping bytes of 243 and above leaves exactly one byte for each group of five strokes. -/
theorem five_trits_one_byte :
    Function.Bijective fun t : Fin 3 × Fin 3 × Fin 3 × Fin 3 × Fin 3 =>
      (⟨t.1 * 81 + t.2.1 * 27 + t.2.2.1 * 9 + t.2.2.2.1 * 3 + t.2.2.2.2, by omega⟩ : Fin 243) := by
  rw [Fintype.bijective_iff_injective_and_card]
  constructor
  · rintro ⟨a, b, c, d, e⟩ ⟨a', b', c', d', e'⟩ h
    simp only [Fin.mk.injEq] at h
    simp only [Prod.mk.injEq, Fin.ext_iff]
    omega
  · simp

/-- Every field is wide enough for the largest value the format allows. -/
theorem fields_fit : 49 ≤ 3 ^ 4 ∧ 26 ≤ 3 ^ 3 ∧ 65536 ≤ 3 ^ 11 ∧ 1114112 ≤ 3 ^ 13 ∧ 24 ≤ 3 ^ 3 := by
  norm_num

/-- So every field reads back as it was written. -/
theorem field_roundtrip (width value : ℕ) (h : value < 3 ^ width) :
    decodeTrits (encodeTrits width value) = value := decode_encode_exact width value h

/-- The AES block counter starts at 0 and has 32 bits. Even if 99 of every 100 keystream bytes were
skipped, the longest stream would not wrap it. -/
theorem counter_never_wraps : 1000000000 / 5 * 100 / 16 < 2 ^ 32 := by norm_num

end StrokepackV2.SealedIndex
