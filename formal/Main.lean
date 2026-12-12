import Formal.Core

/-!
# `search` — exact word search on the language sphere

    lake exe search <word> [limit 1-100] [word list]

Ranks every word in the list by cosine distance to the query, using only
integer arithmetic (`Score.atLeast`). `Formal.Proofs.rank_correct` proves this
order is exactly the order of pgvector's cosine distance `<=>` on the stored
936-number vectors. The printed distance is a Float, for display only.
-/

open Formal

structure Hit where
  word : String
  score : Score

/-- Strictly more similar, or equally similar and alphabetically first. -/
def Hit.before (x y : Hit) : Bool :=
  if x.score.atLeast y.score then
    if y.score.atLeast x.score then decide (x.word < y.word) else true
  else false

/-- 1 − (2M + A√2) / (26√(n·m)), for display. -/
def displayDistance (n : Nat) (s : Score) : Float :=
  1 - (2 * s.m.toFloat + s.a.toFloat * Float.sqrt 2)
      / (26 * Float.sqrt (n.toFloat * s.len.toFloat))

def fmt4 (x : Float) : String :=
  let r := (x * 10000).round / 10000
  let s := toString r
  match s.splitOn "." with
  | [i, f] => i ++ "." ++ (f ++ "0000").take 4
  | _ => s

def usage : String := "usage: search <word> [limit 1-100] [word list path]"

def main (args : List String) : IO UInt32 := do
  let query := args.getD 0 ""
  let some limit := (args.getD 1 "10").toNat?
    | IO.eprintln s!"limit must be a whole number\n{usage}"; return 1
  let path := args.getD 2 "../data/words_alpha.txt"
  let some q := Word.ofString? query
    | IO.eprintln s!"word must be 1-24 ASCII letters or digits\n{usage}"
      return 1
  if limit < 1 || limit > 100 then
    IO.eprintln s!"limit must be 1-100\n{usage}"
    return 1
  let text ← IO.FS.readFile path
  let mut hits : Array Hit := #[]
  for line in text.splitOn "\n" do
    let w := String.ofList (line.toList.filter (· != '\r'))
    if let some cand := Word.ofString? w then
      hits := hits.push ⟨w, scoreOf q cand⟩
  let sorted := hits.qsort Hit.before
  IO.println s!"query {query} = {strokeScript query}   ({hits.size} words searched)"
  IO.println "rank  distance  M   A   word"
  let mut rank := 1
  for h in sorted.extract 0 limit do
    let s := h.score
    IO.println s!"{rank}\t{fmt4 (displayDistance q.len s)}\t{s.m}\t{s.a}\t{h.word}"
    rank := rank + 1
  return 0
