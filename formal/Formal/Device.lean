import Mathlib
import Formal.Manifest
import Formal.Trust

/-!
# A device that catches up after weeks offline

`Trust.lean` proves the rules for moving through trust roots, and
`Manifest.lean` the rules for accepting one manifest. This file puts them
together into one device that handles any sequence of events: root chains
offered to `strokepack trust`, and manifests offered to
`strokepack unpack --manifest --trust`. It mirrors:

| Rust                          | Lean      | What it is                               |
| ----------------------------- | --------- | ---------------------------------------- |
| `SignedRoot`                  | `Signed`  | a root as stored, with its expiry        |
| `update_trust` (main.rs)      | `trust`   | own threshold, then the chain            |
| `SignedRoot::check_current`   | `current` | threshold, clock set, unexpired          |
| `unpack` candidate loop       | `install` | root current, role key signed, manifest  |
| the device over time          | `runDev`  | events in turn; refused ones change nothing |

Signatures are inputs (`valid`, `sigOK`: which keys' signatures verify), as
in `Trust.lean`. The pack check after the manifest (`authorize`) is proved in
`Manifest.lean` and is not repeated here.

`install` checks the root first, then the manifest: whichever check fails,
the install is refused, so the order only changes the exit code. Trying the
candidate keys in turn (a bad signature moves on, any other failure is final)
accepts exactly when some candidate's signature verifies and the manifest's
own checks pass, because those checks don't depend on the key.

**What is proved, in plain words**

1. *Fail closed* (`runDev_refused`): a refused event changes nothing: not
   the root, not the state.
2. *An expired root stops every update* (`install_expired_root`), and
   *`trust` ignores expiry* (`trust_root`): moving through a chain depends
   only on versions and signatures, so a device can catch up through roots
   that expired while it was away.
3. *No gaps, no thieves* (`trust_gap_refused`, `trust_thief`): a chain whose
   first newer root skips a version is refused; with fewer than the threshold
   of the trusted root's keys, no chain moves the device.
4. *Dropped keys stay dropped* (`install_revoked`): a manifest signed only by
   keys in no role of the trusted root is refused.
5. *Over any sequence of events*, the root version, the stored manifest
   version and the time floor never go down (`runDev_mono`), and the manifest
   versions installed never go down (`installed_monotone`).
6. *Once seen, a time stays* (`install_stale`, `install_rollback`): a
   manifest that expires by the stored floor, or is older than the stored
   version, is refused whatever the clock or start time says.
7. *The catch-up itself* (`offline_catch_up`): a device whose root has
   expired, offered the full chain of newer roots and a current manifest
   signed by a role key of the newest root, moves to that root and installs
   the manifest; from then on, through any later events, every manifest older
   than it, or expired by the time it was installed, is refused.

`offline_catch_up_example` runs the scenario of
`tools/strokepack/tests/offline_catch_up.rs` through the model.
-/

namespace Formal.Device

open Formal.Trust (Root Role selfOK successorOK signers acceptedBy approvals mem_signers)
open Formal.Manifest (State deviceTime accept minPlausible maxLifetime accept_sound
  accept_monotone)

variable {K : Type}

/-! ## Roots as the device stores them -/

/-- A trust root with its expiry, and which keys' signatures over it verify. -/
structure Signed (K : Type) where
  root : Root K
  expires : ℕ
  valid : K → Bool

/-- What `Trust.update` sees of a root: no expiry. -/
def Signed.pair (s : Signed K) : Root K × (K → Bool) := (s.root, s.valid)

instance (r : Root K) (valid : K → Bool) : Decidable (selfOK r valid) :=
  inferInstanceAs (Decidable (r.threshold ≤ approvals r valid))

/-- The same decision as `Trust.lean`'s instance, built without casts, so
that `decide` can run the example at the end. -/
instance (priority := high) (cur next : Root K) (valid : K → Bool) :
    Decidable (successorOK cur next valid) :=
  inferInstanceAs (Decidable (next.version = cur.version + 1 ∧
    cur.threshold ≤ approvals cur valid ∧ selfOK next valid))

/-- One step of `update_trust`: older or equal roots are skipped, a newer one
must be the next valid successor. -/
def stepS (cur next : Signed K) : Option (Signed K) :=
  if next.root.version ≤ cur.root.version then some cur
  else if successorOK cur.root next.root next.valid then some next else none

def updateS (cur : Signed K) : List (Signed K) → Option (Signed K)
  | [] => some cur
  | n :: ns => (stepS cur n).bind fun r => updateS r ns

/-- `strokepack trust`: the trusted root must carry its own threshold; then
every step must pass, or nothing changes. -/
def trust (cur : Signed K) (chain : List (Signed K)) : Option (Signed K) :=
  if selfOK cur.root cur.valid then updateS cur chain else none

lemma stepS_root (c n : Signed K) :
    (stepS c n).map Signed.root = Formal.Trust.step c.root n.pair := by
  simp only [stepS, Formal.Trust.step, Signed.pair]
  split_ifs <;> simp_all

lemma updateS_root :
    ∀ (c : Signed K) (ns : List (Signed K)),
      (updateS c ns).map Signed.root = Formal.Trust.update c.root (ns.map Signed.pair)
  | _, [] => rfl
  | c, n :: ns => by
    have h := stepS_root c n
    simp only [updateS, Formal.Trust.update, List.map_cons]
    cases hs : stepS c n with
    | none =>
      rw [hs, Option.map_none] at h
      rw [← h]
      rfl
    | some m =>
      rw [hs, Option.map_some] at h
      rw [← h, Option.bind_some, Option.bind_some]
      exact updateS_root m ns

/-- `trust` is `Trust.update` with the root's own threshold checked first:
expiry plays no part, so the theorems of `Trust.lean` apply. -/
theorem trust_root (c : Signed K) (ns : List (Signed K)) :
    (trust c ns).map Signed.root =
      if selfOK c.root c.valid then Formal.Trust.update c.root (ns.map Signed.pair) else none := by
  unfold trust
  split_ifs
  · exact updateS_root c ns
  · rfl

lemma trust_update {c r : Signed K} {ns : List (Signed K)} (h : trust c ns = some r) :
    Formal.Trust.update c.root (ns.map Signed.pair) = some r.root := by
  have := trust_root c ns
  rw [h, Option.map_some] at this
  split_ifs at this
  exact this.symm

/-- The trusted version never goes down. -/
theorem trust_version_mono {c r : Signed K} {ns : List (Signed K)} (h : trust c ns = some r) :
    c.root.version ≤ r.root.version :=
  Formal.Trust.update_version_mono _ _ _ (trust_update h)

/-- A chain whose first newer root skips a version is refused. -/
theorem trust_gap_refused {c n : Signed K} (ns : List (Signed K))
    (hgap : c.root.version + 1 < n.root.version) : trust c (n :: ns) = none := by
  unfold trust
  split_ifs
  · have h1 : ¬ n.root.version ≤ c.root.version := by omega
    have h2 : ¬ successorOK c.root n.root n.valid := fun h => by have := h.1; omega
    simp [updateS, stepS, h1, h2]
  · rfl

/-- With fewer than the threshold of the trusted root's keys (and only those
keys sign), no chain moves the device. -/
theorem trust_thief {c r : Signed K} {ns : List (Signed K)} (C : K → Prop) [DecidablePred C]
    (hfew : (c.root.rootKeys.filter (fun k => decide (C k))).length < c.root.threshold)
    (hC : ∀ n ∈ ns, ∀ k, n.valid k → C k) (h : trust c ns = some r) : r.root = c.root :=
  Formal.Trust.thief_cannot_move c.root (ns.map Signed.pair) C hfew
    (fun n hn k hk => by
      obtain ⟨m, hm, rfl⟩ := List.mem_map.mp hn
      exact hC m hm k hk)
    r.root (trust_update h)

/-! ## Installing a manifest -/

/-- 3 × 366 days: the longest a root may still have to live. -/
def maxRootLifetime : ℕ := 3 * 366 * 86400

/-- `check_current` at the device's time `t`. -/
def current (r : Signed K) (t : ℕ) : Prop :=
  selfOK r.root r.valid ∧ minPlausible ≤ t ∧ t < r.expires ∧ r.expires - t ≤ maxRootLifetime

instance (r : Signed K) (t : ℕ) : Decidable (current r t) :=
  inferInstanceAs (Decidable (selfOK r.root r.valid ∧ minPlausible ≤ t ∧ t < r.expires ∧
    r.expires - t ≤ maxRootLifetime))

instance (r : Root K) (name : List Char) (sigOK : K → Bool) :
    Decidable (acceptedBy r name sigOK) :=
  inferInstanceAs (Decidable (∃ k ∈ signers r name, sigOK k = true))

/-- One manifest offered to the device. -/
structure Offer (K : Type) where
  name : List Char
  version : ℕ
  expires : ℕ
  /-- Which keys the manifest's signature verifies under. -/
  sigOK : K → Bool
  clock : ℕ
  start : ℕ
  minVersion : ℕ

/-- `unpack --manifest --trust`: the trusted root must be current at the
device's time; a key of a role covering the name must have signed; then the
manifest checks of `Manifest.accept`. -/
def install (r : Signed K) (st : State) (o : Offer K) : Option State :=
  if current r (deviceTime o.clock o.start st) then
    accept (decide (acceptedBy r.root o.name o.sigOK)) st o.minVersion o.version o.expires
      o.clock o.start
  else none

theorem install_sound {r : Signed K} {st st' : State} {o : Offer K}
    (h : install r st o = some st') :
    current r (deviceTime o.clock o.start st) ∧ acceptedBy r.root o.name o.sigOK ∧
      deviceTime o.clock o.start st < o.expires ∧ st.version ≤ o.version ∧
      o.minVersion ≤ o.version ∧
      st' = ⟨max st.version o.version, max st.floor (deviceTime o.clock o.start st)⟩ := by
  unfold install at h
  split_ifs at h with hc
  have hs := accept_sound h
  refine ⟨hc, by simpa using hs.1, hs.2.2.1, hs.2.2.2.2.1, hs.2.2.2.2.2, ?_⟩
  unfold accept at h
  split_ifs at h
  exact (Option.some.inj h).symm

/-- An expired root stops every update, whatever the manifest. -/
theorem install_expired_root {r : Signed K} {st : State} {o : Offer K}
    (h : r.expires ≤ deviceTime o.clock o.start st) : install r st o = none := by
  unfold install
  rw [ite_eq_right]
  rintro ⟨_, _, hlt, _⟩
  omega

/-- A manifest signed only by keys in no role of the trusted root (dropped by
a rotation) is refused. -/
theorem install_revoked {r : Signed K} {st : State} {o : Offer K}
    (hk : ∀ k, o.sigOK k = true → ∀ role ∈ r.root.roles, k ∉ role.keys) :
    install r st o = none := by
  cases h : install r st o with
  | none => rfl
  | some st' =>
    obtain ⟨_, ⟨k, hks, hs⟩, _⟩ := install_sound h
    exact absurd hks (Formal.Trust.revoked_key_ignored (hk k hs) o.name)

/-- A manifest that expires by the stored time floor is refused, whatever the
clock or start time. -/
theorem install_stale {r : Signed K} {st : State} {o : Offer K} (h : o.expires ≤ st.floor) :
    install r st o = none := by
  cases hi : install r st o with
  | none => rfl
  | some st' =>
    have := (install_sound hi).2.2.1
    have : st.floor ≤ deviceTime o.clock o.start st :=
      le_trans (le_max_right _ _) (le_max_right _ _)
    omega

/-- A manifest older than the stored version is refused. -/
theorem install_rollback {r : Signed K} {st : State} {o : Offer K} (h : o.version < st.version) :
    install r st o = none := by
  cases hi : install r st o with
  | none => rfl
  | some st' => have := (install_sound hi).2.2.2.1; omega

/-- An honest install: a current root, a covering role key that signed, an
unexpired manifest within its lifetime and not older than the stored version. -/
theorem install_honest {r : Signed K} {st : State} {o : Offer K} {k : K}
    (hcur : current r (deviceTime o.clock o.start st)) (hk : k ∈ signers r.root o.name)
    (hs : o.sigOK k = true) (hex : deviceTime o.clock o.start st < o.expires)
    (hlife : o.expires - deviceTime o.clock o.start st ≤ maxLifetime)
    (hv : max st.version o.minVersion ≤ o.version) :
    install r st o =
      some ⟨max st.version o.version, max st.floor (deviceTime o.clock o.start st)⟩ := by
  unfold install accept
  rw [ite_eq_left hcur, ite_eq_left ⟨by simpa using ⟨k, hk, hs⟩, hcur.2.1, hex, hlife, hv⟩]

/-! ## The device over time -/

structure Dev (K : Type) where
  root : Signed K
  st : State

inductive Event (K : Type)
  | trust (chain : List (Signed K))
  | install (o : Offer K)

def Event.apply (d : Dev K) : Event K → Option (Dev K)
  | .trust chain => (Formal.Device.trust d.root chain).map fun r => ⟨r, d.st⟩
  | .install o => (Formal.Device.install d.root d.st o).map fun st => ⟨d.root, st⟩

/-- The manifest version an event installs, if it is an install. -/
def Event.version? : Event K → Option ℕ
  | .trust _ => none
  | .install o => some o.version

/-- The device handles events in turn. A refused event changes nothing. -/
def runDev (d : Dev K) : List (Event K) → Dev K
  | [] => d
  | e :: es => runDev ((e.apply d).getD d) es

/-- The manifest versions the device installed, in order. -/
def installed (d : Dev K) : List (Event K) → List ℕ
  | [] => []
  | e :: es =>
    match e.apply d with
    | some d' => e.version?.toList ++ installed d' es
    | none => installed d es

/-- Fail closed: a refused event changes nothing. -/
theorem runDev_refused {d : Dev K} {e : Event K} (es : List (Event K)) (h : e.apply d = none) :
    runDev d (e :: es) = runDev d es := by
  simp [runDev, h]

/-- `d'` is no older than `d`: root version, manifest version and floor. -/
def Le (d d' : Dev K) : Prop :=
  d.root.root.version ≤ d'.root.root.version ∧ d.st.version ≤ d'.st.version ∧
    d.st.floor ≤ d'.st.floor

lemma Le.refl (d : Dev K) : Le d d := ⟨le_rfl, le_rfl, le_rfl⟩

lemma Le.trans {a b c : Dev K} (h1 : Le a b) (h2 : Le b c) : Le a c :=
  ⟨h1.1.trans h2.1, h1.2.1.trans h2.2.1, h1.2.2.trans h2.2.2⟩

lemma install_mono {r : Signed K} {st st' : State} {o : Offer K} (h : install r st o = some st') :
    st.version ≤ st'.version ∧ st.floor ≤ st'.floor := by
  obtain ⟨_, _, _, _, _, rfl⟩ := install_sound h
  exact ⟨le_max_left _ _, le_max_left _ _⟩

lemma apply_mono {d d' : Dev K} {e : Event K} (h : e.apply d = some d') : Le d d' := by
  cases e with
  | trust chain =>
    simp only [Event.apply, Option.map_eq_some_iff] at h
    obtain ⟨r, hr, rfl⟩ := h
    exact ⟨trust_version_mono hr, le_rfl, le_rfl⟩
  | install o =>
    simp only [Event.apply, Option.map_eq_some_iff] at h
    obtain ⟨st, hst, rfl⟩ := h
    exact ⟨le_rfl, (install_mono hst).1, (install_mono hst).2⟩

lemma getD_mono (d : Dev K) (e : Event K) : Le d ((e.apply d).getD d) := by
  cases h : e.apply d with
  | none => exact Le.refl d
  | some d' => exact apply_mono h

/-- Over any sequence of events, the root version, the stored manifest
version and the time floor never go down. -/
theorem runDev_mono : ∀ (d : Dev K) (es : List (Event K)), Le d (runDev d es)
  | d, [] => Le.refl d
  | d, e :: es => (getD_mono d e).trans (runDev_mono _ es)

lemma installed_ge : ∀ (d : Dev K) (es : List (Event K)), ∀ w ∈ installed d es, d.st.version ≤ w
  | _, [] => by simp [installed]
  | d, e :: es => by
    intro w hw
    unfold installed at hw
    split at hw
    · next d' hd =>
      rcases List.mem_append.mp hw with hm | hm
      · cases e with
        | trust _ => simp [Event.version?] at hm
        | install o =>
          simp only [Event.version?, Option.toList_some, List.mem_singleton] at hm
          subst hm
          simp only [Event.apply, Option.map_eq_some_iff] at hd
          obtain ⟨st, hst, rfl⟩ := hd
          exact (install_sound hst).2.2.2.1
      · exact le_trans (apply_mono hd).2.1 (installed_ge d' es w hm)
    · exact installed_ge d es w hw

/-- Rollback protection through root rotations: the manifest versions a
device installs never go down, whatever events come in between. -/
theorem installed_monotone : ∀ (d : Dev K) (es : List (Event K)), (installed d es).Pairwise (· ≤ ·)
  | _, [] => by simp [installed]
  | d, e :: es => by
    unfold installed
    split
    · next d' hd =>
      rw [List.pairwise_append]
      refine ⟨?_, installed_monotone d' es, ?_⟩
      · cases e <;> simp [Event.version?]
      · intro a ha b hb
        cases e with
        | trust _ => simp [Event.version?] at ha
        | install o =>
          simp only [Event.version?, Option.toList_some, List.mem_singleton] at ha
          subst ha
          simp only [Event.apply, Option.map_eq_some_iff] at hd
          obtain ⟨st, hst, rfl⟩ := hd
          have h1 := installed_ge _ es b hb
          obtain ⟨_, _, _, _, _, rfl⟩ := install_sound hst
          exact le_trans (le_max_right _ _) h1
    · exact installed_monotone d es

/-! ## The catch-up -/

/-- Each root is the valid successor of the one before. -/
def Chain : Signed K → List (Signed K) → Prop
  | _, [] => True
  | c, n :: ns => successorOK c.root n.root n.valid ∧ Chain n ns

/-- The newest root of a chain. -/
def last : Signed K → List (Signed K) → Signed K
  | c, [] => c
  | _, n :: ns => last n ns

theorem updateS_chain : ∀ (c : Signed K) (ns : List (Signed K)), Chain c ns →
    updateS c ns = some (last c ns)
  | _, [], _ => rfl
  | c, n :: ns, ⟨hs, hc⟩ => by
    simp only [updateS, stepS]
    rw [ite_eq_right (by have := hs.1; omega), ite_eq_left hs, Option.bind_some]
    exact updateS_chain n ns hc

/-- The offline catch-up. A device trusts root `d.root`, which may have
expired; it is offered the full chain `ns` of newer roots (any of which may
have expired too) and a manifest `o` signed by a key `k` of a role of the
newest root that covers the name, current at the device's time `t`. Then it
moves to the newest root and installs `o`; and through any later events `es`,
every manifest older than `o` or expired by `t` is refused. -/
theorem offline_catch_up (d : Dev K) (ns : List (Signed K)) (o : Offer K) (k : K)
    (hself : selfOK d.root.root d.root.valid) (hchain : Chain d.root ns)
    (hcur : current (last d.root ns) (deviceTime o.clock o.start d.st))
    (hk : k ∈ signers (last d.root ns).root o.name) (hs : o.sigOK k = true)
    (hex : deviceTime o.clock o.start d.st < o.expires)
    (hlife : o.expires - deviceTime o.clock o.start d.st ≤ maxLifetime)
    (hv : max d.st.version o.minVersion ≤ o.version) (es : List (Event K)) :
    let d' := runDev d [.trust ns, .install o]
    d'.root = last d.root ns ∧ d'.st.version = max d.st.version o.version ∧
      deviceTime o.clock o.start d.st ≤ d'.st.floor ∧
      ∀ o' : Offer K, (o'.version < o.version ∨ o'.expires ≤ deviceTime o.clock o.start d.st) →
        install (runDev d' es).root (runDev d' es).st o' = none := by
  have htrust : trust d.root ns = some (last d.root ns) := by
    unfold trust
    rw [ite_eq_left hself]
    exact updateS_chain _ _ hchain
  have hinst := install_honest (st := d.st) hcur hk hs hex hlife hv
  have hrun : runDev d [.trust ns, .install o] =
      ⟨last d.root ns, ⟨max d.st.version o.version,
        max d.st.floor (deviceTime o.clock o.start d.st)⟩⟩ := by
    simp [runDev, Event.apply, htrust, hinst]
  intro d'
  have hd' : d' = _ := hrun
  refine ⟨by rw [hd'], by rw [hd'], by rw [hd']; exact le_max_right _ _, ?_⟩
  intro o' ho'
  have hm := runDev_mono d' es
  rw [hd'] at hm
  obtain ⟨_, hver, hfl⟩ := hm
  rw [hd']
  rcases ho' with ho' | ho'
  · exact install_rollback (by simp only at hver; omega)
  · exact install_stale (by simp only at hfl; omega)

/-! ## The scenario of `tests/offline_catch_up.rs`, run through the model

Keys: root keys 0, 1, 2; the old role key 3; the new role key 4. Root 1
(old role key) expires after 14 days; root 2 (both role keys) after 14 days;
root 3 (new role key only) after a year. The device installs manifest 1, then
comes back 21 days later. -/

section Example

def day : ℕ := 86400
def t0 : ℕ := 1797182920
def name : List Char := "sensor/app.env".toList

def sensor (keys : List ℕ) : Role ℕ := ⟨keys, ["sensor/".toList]⟩

def mkRoot (v : ℕ) (roleKeys : List ℕ) : Root ℕ := ⟨v, 2, [0, 1, 2], [sensor roleKeys]⟩

def r1 : Signed ℕ := ⟨mkRoot 1 [3], t0 + 14 * day, fun k => k == 0 || k == 1⟩
def r2 : Signed ℕ := ⟨mkRoot 2 [3, 4], t0 + 14 * day, fun k => k == 0 || k == 1⟩
def r3 : Signed ℕ := ⟨mkRoot 3 [4], t0 + 365 * day, fun k => k == 1 || k == 2⟩
/-- A root 2 signed by root key 0 alone. -/
def thief : Signed ℕ := ⟨mkRoot 2 [3], t0 + 365 * day, fun k => k == 0⟩

def offer (v ex signer at_ : ℕ) : Offer ℕ := ⟨name, v, ex, fun k => k == signer, t0, at_, 0⟩

def back : ℕ := t0 + 21 * day

def scenario : List (Event ℕ) :=
  [ .install (offer 1 (t0 + 60 * day) 3 t0),        -- online: manifest 1
    .install (offer 2 (t0 + 7 * day) 4 back),       -- 1. refused: root 1 expired
    .install (offer 5 (t0 + 60 * day) 4 back),      --    refused: root 1 expired
    .trust [r3],                                    -- 2. refused: gap
    .trust [thief],                                 --    refused: one root key
    .trust [r2, r3],                                -- 3. accepted
    .install (offer 2 (t0 + 7 * day) 4 back),       -- 4. refused: expired
    .install (offer 9 (t0 + 60 * day) 3 back),      -- 5. refused: dropped key
    .install (offer 5 (t0 + 60 * day) 4 back),      -- 6. installed
    .install (offer 4 (t0 + 60 * day) 4 back),      -- 7. refused: rollback
    .install (offer 4 (t0 + 60 * day) 4 t0),        --    refused, clock fell back
    .install (offer 2 (t0 + 7 * day) 4 t0),         --    refused: floor
    .trust [r1, r2],                                --    skipped: stays on root 3
    .install (offer 5 (t0 + 60 * day) 4 back) ]     --    retried

def d0 : Dev ℕ := ⟨r1, ⟨0, 0⟩⟩

/-- Manifests 1 and 5 are installed, and 5 again on the retry: everything
else is refused. -/
theorem offline_catch_up_example :
    installed d0 scenario = [1, 5, 5] ∧ (runDev d0 scenario).root.root.version = 3 ∧
      (runDev d0 scenario).st.version = 5 ∧ (runDev d0 scenario).st.floor = back := by
  decide +kernel

end Example

end Formal.Device
