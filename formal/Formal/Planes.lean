import Mathlib

/-!
# Language planes

Models `config/languages.json`, `ScriptPlaneResolver` and `PlanePlacement`
(src/services/) and proves:

* plane angles are distinct and lie in a half turn (`planeAngle_injective`);
* the shipped configuration has 49 distinct planes, "Other scripts" last,
  and every script has its own configured plane, except Aramaic's two
  scripts, which share one (`config_*`);
* the resolver never puts a character on a language of another script
  (`resolve_related`), and the Persian / Ukrainian fallback behaves exactly
  as before those planes existed (`fa_compat`, `uk_compat`);
* the context rule: Urdu-only letters win over Persian letters
  (`context_urdu_first`), and every context is one the resolver accepts;
* placement along a plane's half circle is strictly increasing in the code
  point and stays strictly inside (0, 1), so the poles are never used and
  (plane, code point) ↦ point is one-to-one (`fraction_strictMono`,
  `fraction_pos`, `fraction_lt_one`), for every range in `mainRanges`.

`tests/LanguagePlanes.test.ts` checks that the lists here match the
TypeScript configuration, so the two can't drift apart silently.
-/

namespace Formal.Planes

/-! ## Plane angles -/

/-- Plane `k` of `n` is at angle π·k/n about the shared vertical axis. -/
noncomputable def planeAngle (k n : ℕ) : ℝ := Real.pi * k / n

theorem planeAngle_nonneg (k n : ℕ) : 0 ≤ planeAngle k n := by
  unfold planeAngle; positivity

theorem planeAngle_lt_pi {k n : ℕ} (h : k < n) : planeAngle k n < Real.pi := by
  unfold planeAngle
  have hn : (0 : ℝ) < n := by exact_mod_cast (Nat.zero_lt_of_lt h)
  rw [div_lt_iff₀ hn]
  have : (k : ℝ) < n := by exact_mod_cast h
  nlinarith [Real.pi_pos]

/-- Distinct planes have distinct angles. -/
theorem planeAngle_injective {k j n : ℕ} (hk : k < n)
    (h : planeAngle k n = planeAngle j n) : k = j := by
  unfold planeAngle at h
  have hn : (n : ℝ) ≠ 0 := by exact_mod_cast (Nat.pos_of_ne_zero (by omega)).ne'
  rw [div_left_inj₀ hn] at h
  have := mul_left_cancel₀ Real.pi_ne_zero h
  exact_mod_cast this

/-! ## The shipped configuration (config/languages.json) -/

/-- Language plane codes, in configuration order. -/
def languages : List String :=
  ["en", "es", "fr", "de", "hi", "ru", "ja", "ar", "ur", "el", "he", "ko", "th",
   "bn", "ta", "te", "gu", "pa", "it", "zh", "sw", "yo", "ha", "zu", "am", "zgh",
   "pt", "tr", "vi", "id", "uk", "fa", "kn", "ml", "or", "si", "my", "km", "lo",
   "ka", "hy", "bo", "dv", "chr", "arc", "und"]

/-- Planes shared by every language, after the language planes. -/
def shared : List String := ["special", "emoji", "math"]

def planes : List String := languages ++ shared

theorem config_planes_length : planes.length = 49 := by decide
theorem config_languages_length : languages.length = 46 := by decide
theorem config_planes_nodup : planes.Nodup := by decide
theorem config_und_last : languages.getLast? = some "und" := by decide

/-- Scripts that identify one language (ScriptPlaneResolver's SCRIPT_LANGUAGE,
with kana as Japanese). -/
def ownScripts : List (String × String) :=
  [("Devanagari", "hi"), ("Kana", "ja"), ("Greek", "el"), ("Hebrew", "he"),
   ("Hangul", "ko"), ("Thai", "th"), ("Bengali", "bn"), ("Tamil", "ta"),
   ("Telugu", "te"), ("Gujarati", "gu"), ("Gurmukhi", "pa"), ("Ethiopic", "am"),
   ("Tifinagh", "zgh"), ("Kannada", "kn"), ("Malayalam", "ml"), ("Oriya", "or"),
   ("Sinhala", "si"), ("Myanmar", "my"), ("Khmer", "km"), ("Lao", "lo"),
   ("Georgian", "ka"), ("Armenian", "hy"), ("Tibetan", "bo"), ("Thaana", "dv"),
   ("Cherokee", "chr"), ("Syriac", "arc"), ("Imperial_Aramaic", "arc")]

/-- Every own-script language has a configured plane. -/
theorem config_ownScripts_configured :
    ∀ p ∈ ownScripts, p.2 ∈ languages := by decide

/-- Each script is listed once, so the script → plane map is a function. -/
theorem config_ownScripts_function : (ownScripts.map Prod.fst).Nodup := by decide

/-- Aramaic is the only language written in two scripts here (Syriac and
Imperial Aramaic); every other script has a plane to itself. -/
theorem config_ownScripts_distinct :
    ((ownScripts.map Prod.snd).filter (· ≠ "arc")).Nodup ∧
      (ownScripts.filter (·.2 = "arc")).map Prod.fst = ["Syriac", "Imperial_Aramaic"] := by
  decide

/-- Context choices for the three shared scripts are all configured. -/
theorem config_shared_scripts_configured :
    ∀ c ∈ ["zh", "ja", "ar", "ur", "fa", "ru", "uk", "und"], c ∈ languages := by
  decide

/-! ## The resolver -/

/-- What `ScriptPlaneResolver.planeFor` sees of a language character. -/
inductive Script where
  /-- Latin, Common or Inherited: goes on the chosen Latin language. -/
  | latin
  /-- A script owned by one language (`ownScripts`). -/
  | own (code : String)
  | han
  | arabic
  | cyrillic
  /-- A script with no entry at all. -/
  | unmapped
  deriving DecidableEq

/-- Decided from the surrounding text (`scriptContextFor`). -/
structure Context where
  han : String
  arabic : String
  cyrillic : String
  deriving DecidableEq

/-- The values the resolver accepts (`assertContext`). -/
def Context.valid (c : Context) : Prop :=
  c.han ∈ ["zh", "ja"] ∧ c.arabic ∈ ["ar", "ur", "fa"] ∧ c.cyrillic ∈ ["ru", "uk"]

/-- Which letters the text contains. -/
structure Letters where
  kana : Bool
  urduOnly : Bool
  persian : Bool
  ukrainian : Bool

/-- `scriptContextFor`: Urdu-only letters first, then Persian letters. -/
def contextFor (t : Letters) : Context where
  han := if t.kana then "ja" else "zh"
  arabic := if t.urduOnly then "ur" else if t.persian then "fa" else "ar"
  cyrillic := if t.ukrainian then "uk" else "ru"

theorem contextFor_valid (t : Letters) : (contextFor t).valid := by
  unfold contextFor Context.valid
  refine ⟨?_, ?_, ?_⟩ <;> split_ifs <;> simp

/-- Urdu uses the Persian letters too, so its own letters decide first. -/
theorem context_urdu_first (t : Letters) (h : t.urduOnly = true) :
    (contextFor t).arabic = "ur" := by
  simp [contextFor, h]

theorem context_persian (t : Letters) (hu : t.urduOnly = false) (hp : t.persian = true) :
    (contextFor t).arabic = "fa" := by
  simp [contextFor, hu, hp]

theorem context_arabic_default (t : Letters) (hu : t.urduOnly = false)
    (hp : t.persian = false) : (contextFor t).arabic = "ar" := by
  simp [contextFor, hu, hp]

theorem context_ukrainian (t : Letters) :
    (contextFor t).cyrillic = if t.ukrainian then "uk" else "ru" := rfl

/-- The language a non-Latin script asks for (`codeFor`). -/
def codeFor (ctx : Context) : Script → Option String
  | .latin => none
  | .own c => some c
  | .han => some ctx.han
  | .arabic => some ctx.arabic
  | .cyrillic => some ctx.cyrillic
  | .unmapped => none

/-- Where Persian and Ukrainian go when their plane isn't configured. -/
def fallback : String → Option String
  | "fa" => some "ar"
  | "uk" => some "ru"
  | _ => none

/-- After the script's own language: its fallback, then "Other scripts",
then the Latin choice (`planeFor`'s `??` chain). -/
def afterCode (cfg : List String) (latin : String) (c : String) : String :=
  match fallback c with
  | some f => if f ∈ cfg then f else if "und" ∈ cfg then "und" else latin
  | none => if "und" ∈ cfg then "und" else latin

def resolveCode (cfg : List String) (latin : String) : Option String → String
  | none => if "und" ∈ cfg then "und" else latin
  | some c => if c ∈ cfg then c else afterCode cfg latin c

/-- `ScriptPlaneResolver.planeFor` on language characters. -/
def resolve (cfg : List String) (latin : String) (ctx : Context) (s : Script) : String :=
  if s = .latin then latin else resolveCode cfg latin (codeFor ctx s)

/-- A configured own-script language always gets its own letters. -/
theorem resolve_own {cfg : List String} (latin : String) (ctx : Context) {c : String}
    (h : c ∈ cfg) : resolve cfg latin ctx (.own c) = c := by
  simp [resolve, codeFor, resolveCode, h]

lemma afterCode_cases (cfg : List String) (latin c : String) :
    afterCode cfg latin c = latin ∨ afterCode cfg latin c = "und" ∨
      fallback c = some (afterCode cfg latin c) := by
  unfold afterCode
  split
  · next f hf => split_ifs <;> simp [hf]
  · split_ifs <;> simp

lemma afterCode_mem {cfg : List String} {latin : String} (c : String) (hl : latin ∈ cfg) :
    afterCode cfg latin c ∈ cfg := by
  unfold afterCode
  split <;> split_ifs <;> assumption

/-- Never an unrelated language: the result is the script's own language,
its fallback, "Other scripts", or the Latin choice. -/
theorem resolve_related (cfg : List String) (latin : String) (ctx : Context) (s : Script) :
    resolve cfg latin ctx s = latin ∨ resolve cfg latin ctx s = "und" ∨
      ∃ c, codeFor ctx s = some c ∧
        (resolve cfg latin ctx s = c ∨ fallback c = some (resolve cfg latin ctx s)) := by
  unfold resolve
  split_ifs with hs
  · exact Or.inl rfl
  rcases hc : codeFor ctx s with _ | c
  · simp only [resolveCode]; split_ifs <;> simp
  · simp only [resolveCode]
    split_ifs with h1
    · exact Or.inr (Or.inr ⟨c, rfl, Or.inl rfl⟩)
    · rcases afterCode_cases cfg latin c with h | h | h
      · exact Or.inl h
      · exact Or.inr (Or.inl h)
      · exact Or.inr (Or.inr ⟨c, rfl, Or.inr h⟩)

/-- With "Other scripts" configured, the Latin choice is never used for a
non-Latin script: the result is "und", the script's language or its fallback. -/
theorem resolve_latin_only_if_unrelated (cfg : List String) (latin : String) (ctx : Context)
    (s : Script) (hs : s ≠ .latin) (hund : "und" ∈ cfg) :
    resolve cfg latin ctx s = "und" ∨
      ∃ c, codeFor ctx s = some c ∧
        (resolve cfg latin ctx s = c ∨ fallback c = some (resolve cfg latin ctx s)) := by
  unfold resolve
  rw [ite_eq_right hs]
  rcases hc : codeFor ctx s with _ | c
  · simp [resolveCode, hund]
  · simp only [resolveCode]
    split_ifs with h1
    · exact Or.inr ⟨c, rfl, Or.inl rfl⟩
    · unfold afterCode
      split
      · next f hf =>
        split_ifs
        · exact Or.inr ⟨c, rfl, Or.inr hf⟩
        · exact Or.inl rfl
      · simp [hund]

/-- When the Latin choice is configured, the result always is. -/
theorem resolve_configured {cfg : List String} {latin : String} (ctx : Context)
    (s : Script) (hl : latin ∈ cfg) : resolve cfg latin ctx s ∈ cfg := by
  unfold resolve
  split_ifs with hs
  · exact hl
  rcases codeFor ctx s with _ | c
  · simp only [resolveCode]; split_ifs <;> assumption
  · simp only [resolveCode]
    split_ifs with h1
    · exact h1
    · exact afterCode_mem c hl

/-- Without a Persian plane, text read as Persian lands exactly where it did
when it was read as Arabic. -/
theorem fa_compat {cfg : List String} (latin : String) (ctx : Context)
    (h : "fa" ∉ cfg) :
    resolve cfg latin { ctx with arabic := "fa" } .arabic =
      resolve cfg latin { ctx with arabic := "ar" } .arabic := by
  simp only [resolve, codeFor, resolveCode, afterCode, fallback, reduceCtorEq, ite_false, h]
  split_ifs <;> rfl

/-- Without a Ukrainian plane, text read as Ukrainian lands exactly where it
did when it was read as Russian. -/
theorem uk_compat {cfg : List String} (latin : String) (ctx : Context)
    (h : "uk" ∉ cfg) :
    resolve cfg latin { ctx with cyrillic := "uk" } .cyrillic =
      resolve cfg latin { ctx with cyrillic := "ru" } .cyrillic := by
  simp only [resolve, codeFor, resolveCode, afterCode, fallback, reduceCtorEq, ite_false, h]
  split_ifs <;> rfl

/-- Urdu keeps its old rule: no Urdu plane means "Other scripts", not Arabic. -/
theorem ur_no_fallback (cfg : List String) (latin : String) (ctx : Context)
    (hu : "ur" ∉ cfg) (hund : "und" ∈ cfg) :
    resolve cfg latin { ctx with arabic := "ur" } .arabic = "und" := by
  simp [resolve, codeFor, resolveCode, afterCode, fallback, hu, hund]

-- The shipped configuration, on the examples the TypeScript tests use.
example : resolve languages "en" (contextFor ⟨false, false, false, false⟩) (.own "ka") = "ka" := by
  decide
example : resolve languages "en" (contextFor ⟨false, false, true, false⟩) .arabic = "fa" := by
  decide
example : resolve languages "en" (contextFor ⟨false, true, true, false⟩) .arabic = "ur" := by
  decide
example : resolve languages "en" (contextFor ⟨false, false, false, true⟩) .cyrillic = "uk" := by
  decide
example : resolve languages "pt" (contextFor ⟨false, false, false, false⟩) .latin = "pt" := by
  decide
example : resolve languages "en" (contextFor ⟨false, false, false, false⟩) .unmapped = "und" := by
  decide

/-! ## Placement along a plane -/

/-- The largest code point. -/
def maxCp : ℕ := 0x10FFFF

def low : ℚ := 1 / 10
def high : ℚ := 9 / 10

/-- `PlanePlacement.fraction`: code points below the plane's main range share
the first 10% of the half circle, the range takes the middle 80%, and code
points above it share the last 10%. -/
def fraction (lo hi c : ℕ) : ℚ :=
  if c < lo then low * (c + 1) / (lo + 1)
  else if hi < c then high + (1 - high) * ((c : ℚ) - hi) / ((maxCp : ℚ) - hi + 1)
  else low + (high - low) * ((c : ℚ) - lo + 1 / 2) / ((hi : ℚ) - lo + 1)

section Fraction

variable {lo hi : ℕ}

/-- Below the range: inside (0, low). -/
lemma piece1_bounds {c : ℕ} : 0 < low * (c + 1) / (lo + 1) ∧
    (c < lo → low * (c + 1) / (lo + 1) < low) := by
  refine ⟨by unfold low; positivity, fun h => ?_⟩
  have hc : (c : ℚ) + 1 < lo + 1 := by
    have : (c : ℚ) < lo := by exact_mod_cast h
    linarith
  unfold low
  rw [div_lt_iff₀ (by positivity)]
  nlinarith

/-- The range itself: inside (low, high). -/
lemma piece2_bounds (_hlh : lo ≤ hi) {c : ℕ} (h1 : lo ≤ c) (h2 : c ≤ hi) :
    low < low + (high - low) * ((c : ℚ) - lo + 1 / 2) / ((hi : ℚ) - lo + 1) ∧
    low + (high - low) * ((c : ℚ) - lo + 1 / 2) / ((hi : ℚ) - lo + 1) < high := by
  have a : (lo : ℚ) ≤ c := by exact_mod_cast h1
  have b : (c : ℚ) ≤ hi := by exact_mod_cast h2
  have hd : (0 : ℚ) < (hi : ℚ) - lo + 1 := by linarith
  unfold low high
  constructor
  · have : 0 < (9 / 10 - 1 / 10 : ℚ) * ((c : ℚ) - lo + 1 / 2) / ((hi : ℚ) - lo + 1) := by
      apply div_pos <;> nlinarith
    linarith
  · have : (9 / 10 - 1 / 10 : ℚ) * ((c : ℚ) - lo + 1 / 2) / ((hi : ℚ) - lo + 1) <
        9 / 10 - 1 / 10 := by
      rw [div_lt_iff₀ hd]; nlinarith
    linarith

/-- Above the range: inside (high, 1). -/
lemma piece3_bounds (_hhm : hi ≤ maxCp) {c : ℕ} (h1 : hi < c) (h2 : c ≤ maxCp) :
    high < high + (1 - high) * ((c : ℚ) - hi) / ((maxCp : ℚ) - hi + 1) ∧
    high + (1 - high) * ((c : ℚ) - hi) / ((maxCp : ℚ) - hi + 1) < 1 := by
  have a : (hi : ℚ) < c := by exact_mod_cast h1
  have b : (c : ℚ) ≤ maxCp := by exact_mod_cast h2
  have hd : (0 : ℚ) < (maxCp : ℚ) - hi + 1 := by linarith
  unfold high
  constructor
  · have : 0 < (1 - 9 / 10 : ℚ) * ((c : ℚ) - hi) / ((maxCp : ℚ) - hi + 1) := by
      apply div_pos <;> nlinarith
    linarith
  · have : (1 - 9 / 10 : ℚ) * ((c : ℚ) - hi) / ((maxCp : ℚ) - hi + 1) < 1 - 9 / 10 := by
      rw [div_lt_iff₀ hd]; nlinarith
    linarith

theorem fraction_pos (hlh : lo ≤ hi) (hhm : hi ≤ maxCp) {c : ℕ} (hc : c ≤ maxCp) :
    0 < fraction lo hi c := by
  unfold fraction
  split_ifs with h1 h2
  · exact piece1_bounds.1
  · have := (piece3_bounds hhm h2 hc).1; unfold high at *; linarith
  · have := (piece2_bounds hlh (by omega) (by omega) (c := c)).1; unfold low at *; linarith

theorem fraction_lt_one (hlh : lo ≤ hi) (hhm : hi ≤ maxCp) {c : ℕ} (hc : c ≤ maxCp) :
    fraction lo hi c < 1 := by
  unfold fraction
  split_ifs with h1 h2
  · have := (piece1_bounds (lo := lo) (c := c)).2 h1; unfold low at *; linarith
  · exact (piece3_bounds hhm h2 hc).2
  · have := (piece2_bounds hlh (by omega) (by omega) (c := c)).2; unfold high at *; linarith

/-- One step up the code points moves strictly up the half circle. -/
theorem fraction_step (hlh : lo ≤ hi) (hhm : hi ≤ maxCp) {c : ℕ} (hc : c < maxCp) :
    fraction lo hi c < fraction lo hi (c + 1) := by
  unfold fraction
  by_cases h1 : c + 1 < lo
  · -- both below the range
    have h1' : c < lo := by omega
    rw [ite_eq_left h1', ite_eq_left h1]
    unfold low
    apply div_lt_div_of_pos_right _ (by positivity)
    push_cast; linarith
  by_cases h2 : c < lo
  · -- c is the last code point below, c + 1 = lo is the first in the range
    have hc1 : c + 1 = lo := by omega
    rw [ite_eq_left h2, ite_eq_right h1, ite_eq_right (show ¬ hi < c + 1 by omega)]
    have := (piece1_bounds (lo := lo) (c := c)).2 h2
    have := (piece2_bounds hlh (show lo ≤ c + 1 by omega) (show c + 1 ≤ hi by omega)).1
    linarith
  rw [ite_eq_right h2, ite_eq_right h1]
  by_cases h3 : hi < c
  · -- both above the range
    rw [ite_eq_left h3, ite_eq_left (show hi < c + 1 by omega)]
    have hd : (0 : ℚ) < (maxCp : ℚ) - hi + 1 := by
      have : (hi : ℚ) ≤ maxCp := by exact_mod_cast hhm
      linarith
    unfold high
    have : (1 - 9 / 10 : ℚ) * ((c : ℚ) - hi) / ((maxCp : ℚ) - hi + 1) <
        (1 - 9 / 10 : ℚ) * (((c + 1 : ℕ) : ℚ) - hi) / ((maxCp : ℚ) - hi + 1) := by
      apply div_lt_div_of_pos_right _ hd
      push_cast; linarith
    linarith
  rw [ite_eq_right h3]
  by_cases h4 : c = hi
  · -- c is the last in the range, c + 1 the first above it
    subst h4
    rw [ite_eq_left (show c < c + 1 by omega)]
    have := (piece2_bounds hlh (show lo ≤ c by omega) (le_refl c)).2
    have := (piece3_bounds hhm (show c < c + 1 by omega) (by omega)).1
    linarith
  · -- both in the range
    rw [ite_eq_right (show ¬ hi < c + 1 by omega)]
    have hd : (0 : ℚ) < (hi : ℚ) - lo + 1 := by
      have : (lo : ℚ) ≤ hi := by exact_mod_cast hlh
      linarith
    unfold low high
    have : (9 / 10 - 1 / 10 : ℚ) * ((c : ℚ) - lo + 1 / 2) / ((hi : ℚ) - lo + 1) <
        (9 / 10 - 1 / 10 : ℚ) * (((c + 1 : ℕ) : ℚ) - lo + 1 / 2) / ((hi : ℚ) - lo + 1) := by
      apply div_lt_div_of_pos_right _ hd
      push_cast; linarith
    linarith

/-- Placement is strictly increasing in the code point, so distinct code
points get distinct points on a plane. -/
theorem fraction_strictMono (hlh : lo ≤ hi) (hhm : hi ≤ maxCp) {c d : ℕ}
    (hcd : c < d) (hd : d ≤ maxCp) : fraction lo hi c < fraction lo hi d := by
  induction d with
  | zero => omega
  | succ d ih =>
    have step := fraction_step hlh hhm (c := d) (by omega)
    rcases Nat.lt_succ_iff_lt_or_eq.mp hcd with h | h
    · exact lt_trans (ih h (by omega)) step
    · subst h; exact step

theorem fraction_injective (hlh : lo ≤ hi) (hhm : hi ≤ maxCp) {c d : ℕ}
    (hc : c ≤ maxCp) (hd : d ≤ maxCp) (h : fraction lo hi c = fraction lo hi d) : c = d := by
  rcases lt_trichotomy c d with hlt | heq | hgt
  · exact absurd h (fraction_strictMono hlh hhm hlt hd).ne
  · exact heq
  · exact absurd h (fraction_strictMono hlh hhm hgt hc).ne'

end Fraction

/-- `PlanePlacement.MAIN_RANGES`, plus the whole code space for planes without
a range of their own. -/
def mainRanges : List (String × ℕ × ℕ) :=
  [("latin", 0x41, 0x7a), ("hi", 0x0900, 0x097f), ("ru", 0x0400, 0x04ff),
   ("ja", 0x3040, 0x30ff), ("zh", 0x4e00, 0x9fff), ("ar", 0x0600, 0x06ff),
   ("ur", 0x0600, 0x06ff), ("el", 0x0370, 0x03ff), ("he", 0x0590, 0x05ff),
   ("ko", 0xac00, 0xd7af), ("th", 0x0e00, 0x0e7f), ("bn", 0x0980, 0x09ff),
   ("ta", 0x0b80, 0x0bff), ("te", 0x0c00, 0x0c7f), ("gu", 0x0a80, 0x0aff),
   ("pa", 0x0a00, 0x0a7f), ("am", 0x1200, 0x137f), ("zgh", 0x2d30, 0x2d7f),
   ("fa", 0x0600, 0x06ff), ("uk", 0x0400, 0x04ff), ("kn", 0x0c80, 0x0cff),
   ("ml", 0x0d00, 0x0d7f), ("or", 0x0b00, 0x0b7f), ("si", 0x0d80, 0x0dff),
   ("my", 0x1000, 0x109f), ("km", 0x1780, 0x17ff), ("lo", 0x0e80, 0x0eff),
   ("ka", 0x10a0, 0x10ff), ("hy", 0x0530, 0x058f), ("bo", 0x0f00, 0x0fff),
   ("dv", 0x0780, 0x07bf), ("chr", 0x13a0, 0x13ff), ("arc", 0x0700, 0x074f),
   ("whole", 0, 0x10FFFF)]

theorem mainRanges_wellFormed : ∀ r ∈ mainRanges, r.2.1 ≤ r.2.2 ∧ r.2.2 ≤ maxCp := by
  decide

/-- Every shipped range gives a one-to-one, pole-free placement. -/
theorem placement_sound {r : String × ℕ × ℕ} (hr : r ∈ mainRanges) {c d : ℕ}
    (hc : c ≤ maxCp) (hd : d ≤ maxCp) :
    (0 < fraction r.2.1 r.2.2 c ∧ fraction r.2.1 r.2.2 c < 1) ∧
      (fraction r.2.1 r.2.2 c = fraction r.2.1 r.2.2 d → c = d) := by
  obtain ⟨h1, h2⟩ := mainRanges_wellFormed r hr
  exact ⟨⟨fraction_pos h1 h2 hc, fraction_lt_one h1 h2 hc⟩, fraction_injective h1 h2 hc hd⟩

/-- Every range with its own plane belongs to a configured language. -/
theorem mainRanges_configured :
    ∀ r ∈ mainRanges, r.1 ∈ languages ∨ r.1 = "latin" ∨ r.1 = "whole" := by
  decide

end Formal.Planes
