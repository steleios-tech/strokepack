package sfi

import (
	"cmp"
	"fmt"
	"math"
	"math/bits"
	"slices"
)

// TypedMatch is one result of SearchTyped.
type TypedMatch struct {
	Entry
	// Mistakes counts letters missing, extra or wrong, and neighbours swapped.
	Mistakes int
}

// typedCandidate is a word with what ranks it, best first.
type typedCandidate struct {
	mistakes   int
	otherStart bool // its first letter is not the query's
	wrong      int
	word       int
}

func (c typedCandidate) group() int {
	if c.otherStart {
		return 2*c.mistakes + 1
	}
	return 2 * c.mistakes
}

// SearchTyped returns the limit (1 to MaxResults) words that word is most
// likely a mistyped form of, best first: the fewest mistakes, then the same
// first letter, then the fewest wrong letters, then as Search orders words
// that score the same. Letters are compared without their language.
func (x *Index) SearchTyped(word, language string, limit int) ([]TypedMatch, error) {
	query, err := checkedQuery(word, language, limit)
	if err != nil {
		return nil, err
	}
	masks := make([]uint32, len(x.letters)) // the query positions each letter has
	for p, l := range x.letters {
		for i, q := range query {
			if q.character == l.character {
				masks[p] |= 1 << i
			}
		}
	}
	x.treeOnce.Do(func() { x.tree = newLetterTree(x) })

	// Words with no mistakes first, then up to one, and so on, until there are
	// enough: every other word has more mistakes than all of these.
	wanted := min(limit, x.Len())
	var found []typedCandidate
	for most := 0; most <= MaxWordLength && len(found) < wanted; most++ {
		found = x.within(masks, len(query), most, found[:0])
	}

	// The cheap rules first, to leave few words for the others.
	var groups [2*MaxWordLength + 2]int
	for _, c := range found {
		groups[c.group()]++
	}
	last := 0
	for kept := groups[0]; kept < wanted; kept += groups[last] {
		last++
	}
	found = slices.DeleteFunc(found, func(c typedCandidate) bool { return c.group() > last })
	for i := range found {
		found[i].wrong = wrongLetters(masks, len(query), x.word(found[i].word))
	}
	slices.SortFunc(found, func(a, b typedCandidate) int {
		if d := cmp.Or(cmp.Compare(a.group(), b.group()), cmp.Compare(a.wrong, b.wrong)); d != 0 {
			return d
		}
		return x.compareTies(a.word, b.word, query)
	})

	out := make([]TypedMatch, 0, wanted)
	for _, c := range found[:wanted] {
		out = append(out, TypedMatch{x.entry(c.word), c.mistakes})
	}
	return out, nil
}

// checkedQuery is the query's letters with their planes.
func checkedQuery(word, language string, limit int) ([]letter, error) {
	if limit < 1 || limit > MaxResults {
		return nil, fmt.Errorf("%w: limit must be 1-%d", ErrArgument, MaxResults)
	}
	planes, err := WordPlanes(word, language)
	if err != nil {
		return nil, err
	}
	query := make([]letter, 0, len(planes))
	for i, r := range []rune(word) {
		query = append(query, letter{planes[i], r})
	}
	return query, nil
}

// branch is a word, and the number of letters it shares with the one before.
type branch struct {
	word   uint32
	shared uint8
}

// newLetterTree puts the words in letter order. Words that start alike are
// then next to each other, so a shared start is counted once, and one that
// already has too many mistakes rules out all its words.
func newLetterTree(x *Index) []branch {
	type keyed struct {
		start uint64 // the first four letters, for speed
		word  uint32
	}
	order := make([]keyed, x.Len())
	for i := range order {
		w := x.word(i)
		start := uint64(0)
		for k := range 4 {
			start <<= 16
			if k < len(w) {
				start |= uint64(w[k])
			}
		}
		order[i] = keyed{start, uint32(i)} // #nosec G115 -- at most MaxWords
	}
	slices.SortFunc(order, func(a, b keyed) int {
		if a.start != b.start {
			return cmp.Compare(a.start, b.start)
		}
		return slices.Compare(x.word(int(a.word)), x.word(int(b.word)))
	})
	tree := make([]branch, len(order))
	var last []uint16
	for i, o := range order {
		w := x.word(int(o.word))
		shared := uint8(0) // at most 24
		for int(shared) < min(len(w), len(last)) && w[shared] == last[shared] {
			shared++
		}
		tree[i] = branch{o.word, shared}
		last = w
	}
	return tree
}

// count is the number of mistakes against one start of a word. Bit i of each
// number stands for the query's letter i, so one step handles the whole query
// (Hyyrö, "A bit-vector algorithm for computing Levenshtein and Damerau edit
// distances", 2003). Proved exact in formal/Formal/Mistakes.lean.
type count struct {
	up       uint32 // the count rises by 1 from query letter i-1 to i
	down     uint32 // it falls by 1
	same     uint32 // it is the same as one letter back in both words
	equal    uint32 // the last letter's mask
	mistakes int
}

// step reads one more letter; equal has bit i set when it is the query's
// letter i, and last is the bit of the query's last letter.
func (c *count) step(equal, last uint32) count {
	swapped := (^c.same & equal) << 1 & c.equal
	same := (equal&c.up + c.up) ^ c.up | equal | c.down | swapped
	rise := c.down | ^(same | c.up)
	fall := same & c.up
	mistakes := c.mistakes
	if rise&last != 0 {
		mistakes++
	} else if fall&last != 0 {
		mistakes--
	}
	rise = rise<<1 | 1
	return count{fall<<1 | ^(same | rise), rise & same, same, equal, mistakes}
}

// canStay says whether some start of the query is within limit mistakes of the
// k letters read so far. If none is, no longer word can be either: the least
// count never falls as letters are added. Only starts of about k letters can
// qualify.
func (c *count) canStay(k, queryLength, limit int) bool {
	if k <= limit {
		return true // against no letters at all
	}
	at := k - limit
	if at > queryLength {
		return false
	}
	below := uint32(1)<<at - 1 // at is at most 24
	n := k + bits.OnesCount32(c.up&below) - bits.OnesCount32(c.down&below)
	for end := min(queryLength, k+limit); n > limit; at++ {
		if at == end {
			return false
		}
		n += int(c.up>>at&1) - int(c.down>>at&1)
	}
	return true
}

// within appends every word with at most limit mistakes to found.
func (x *Index) within(masks []uint32, queryLength, limit int, found []typedCandidate) []typedCandidate {
	last := uint32(1) << (queryLength - 1)
	// The counts after each letter of the current word, from 0 letters.
	var counts [MaxWordLength + 1]count
	counts[0] = count{up: math.MaxUint32, mistakes: queryLength}
	const alive = MaxWordLength + 1
	dead := alive // the letters of a dropped start
words:
	for _, b := range x.tree {
		if int(b.shared) >= dead {
			continue
		}
		dead = alive
		w := x.word(int(b.word))
		for k := int(b.shared); k < len(w); k++ {
			counts[k+1] = counts[k].step(masks[w[k]], last)
			if !counts[k+1].canStay(k+1, queryLength, limit) {
				dead = k + 1
				continue words
			}
		}
		if n := counts[len(w)].mistakes; n <= limit {
			found = append(found, typedCandidate{
				mistakes: n, otherStart: masks[w[0]]&1 == 0, word: int(b.word),
			})
		}
	}
	return found
}

// mistake is one mistake, in units that leave room for 24 wrong letters.
const mistake = 32

// wrongLetters is the fewest wrong letters among all the ways to explain a
// word with the fewest mistakes: people drop, double and swap letters more
// often than they replace them.
func wrongLetters(masks []uint32, queryLength int, word []uint16) int {
	var rows [3][MaxWordLength + 1]int
	before, previous, row := &rows[0], &rows[1], &rows[2]
	for i := range previous {
		previous[i] = i * mistake
	}
	last := uint32(0)
	for k, l := range word {
		equal := masks[l]
		row[0] = (k + 1) * mistake
		for i := 1; i <= queryLength; i++ {
			bit := uint32(1) << (i - 1)
			across := previous[i-1]
			if equal&bit == 0 {
				across += mistake + 1
			}
			best := min(across, previous[i]+mistake, row[i-1]+mistake)
			if i > 1 && equal&(bit>>1) != 0 && last&bit != 0 { // last is 0 for the first letter
				best = min(best, before[i-2]+mistake)
			}
			row[i] = best
		}
		before, previous, row = previous, row, before
		last = equal
	}
	return previous[queryLength] % mistake
}
