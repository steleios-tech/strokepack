package sfi

import (
	"cmp"
	"iter"
	"slices"
	"strings"
	"sync"
)

const (
	// maxLetters is the most distinct (plane, character) pairs in one index:
	// positions are 16-bit.
	maxLetters = 65_536
	// MaxResults is the most results one search returns.
	MaxResults = 1_000
)

// Entry is a word and the language of its Latin letters and digits.
type Entry struct{ Word, Language string }

// Match is one search result.
type Match struct {
	Entry
	// Equal counts equal strokes, Near those 45 degrees apart.
	Equal, Near int
	// Cosine is 1 for the same letters in any language. For display only.
	Cosine float64
}

type letter struct {
	plane     string
	character rune
}

// Index is an opened word index. It is safe for concurrent searches.
type Index struct {
	letters   []letter
	positions []uint16 // of each word's characters in letters
	ends      []uint32 // of each word in positions; it starts where the last ended
	languages []string
	blocks    []block
	treeOnce  sync.Once
	tree      []branch // made by the first search that needs it
}

var (
	errRepeats = badContents("repeats a word")
	errLetters = badContents("too many characters")
)

// builder collects words, checking each one.
type builder struct {
	index  Index
	known  map[letter]uint16
	recent memo[letter, uint16]
	infos  memo[rune, charInfo]
	seen   *repeats
}

func newBuilder(capacity int) *builder {
	return &builder{
		index: Index{
			ends:      make([]uint32, 0, capacity),
			languages: make([]string, 0, capacity),
		},
		known: map[letter]uint16{},
		seen:  newRepeats(capacity),
	}
}

// add takes a word of 1 to MaxWordLength characters.
func (b *builder) add(word []rune, language string) error {
	table := bundledPlanes()
	if !slices.Contains(table.languages, language) {
		return badContents(errUnknownLanguage.Error())
	}
	var space [MaxWordLength]charInfo
	infos := space[:0]
	for _, r := range word {
		info, ok := b.infos.get(r, r)
		if !ok {
			if info, ok = table.info(r); !ok {
				return badContents(errCharacter.Error())
			}
			b.infos.put(r, r, info)
		}
		infos = append(infos, info)
	}
	context := newWordContext(language, infos)
	x := &b.index
	start := len(x.positions)
	for i, r := range word {
		at, err := b.position(letter{context.plane(infos[i]), r})
		if err != nil {
			return err
		}
		x.positions = append(x.positions, at)
	}
	// At most 5,000,000 words of 24 characters: far below 2^32.
	x.ends = append(x.ends, uint32(len(x.positions))) // #nosec G115
	if !b.seen.insert(x, x.Len()-1) {
		x.positions, x.ends = x.positions[:start], x.ends[:x.Len()-1]
		return errRepeats
	}
	x.languages = append(x.languages, language)
	return nil
}

func (b *builder) position(l letter) (uint16, error) {
	if at, ok := b.recent.get(l.character, l); ok {
		return at, nil
	}
	at, ok := b.known[l]
	if !ok {
		if len(b.index.letters) == maxLetters {
			return 0, errLetters
		}
		at = uint16(len(b.index.letters)) // #nosec G115 -- below maxLetters
		b.known[l] = at
		b.index.letters = append(b.index.letters, l)
	}
	b.recent.put(l.character, l, at)
	return at, nil
}

// Len is the number of words.
func (x *Index) Len() int { return len(x.ends) }

// All yields every word in file order.
func (x *Index) All() iter.Seq2[int, Entry] {
	return func(yield func(int, Entry) bool) {
		for i := range x.ends {
			if !yield(i, x.entry(i)) {
				return
			}
		}
	}
}

func (x *Index) entry(i int) Entry {
	var text strings.Builder
	for _, p := range x.word(i) {
		text.WriteRune(x.letters[p].character)
	}
	return Entry{text.String(), x.languages[i]}
}

func (x *Index) word(i int) []uint16 {
	start := uint32(0)
	if i > 0 {
		start = x.ends[i-1]
	}
	return x.positions[start:x.ends[i]]
}

type candidate struct {
	score
	word int
}

// Search returns the limit (1 to MaxResults) words most similar to word, best
// first, in the order docs/index-format.md defines.
func (x *Index) Search(word, language string, limit int) ([]Match, error) {
	found, _, err := x.searchCounted(word, language, limit)
	return found, err
}

// searchCounted is Search, and how many words it had to score.
func (x *Index) searchCounted(word, language string, limit int) ([]Match, int, error) {
	query, err := checkedQuery(word, language, limit)
	if err != nil {
		return nil, 0, err
	}
	rows := make([][]score, len(query))
	for k, q := range query {
		rows[k] = make([]score, len(x.letters))
		for p, l := range x.letters {
			rows[k][p] = pairScore(q.character, l.character)
		}
	}

	// Keep up to twice the limit, and cut back to the best when full.
	order := func(a, b candidate) int { return x.compare(a, b, query) }
	best := make([]candidate, 0, 2*limit)
	full := false
	scored := 0
	for _, b := range x.blocksBestFirst(rows) {
		// The blocks come best first, so no later one can do better.
		if full && b.bound.bestFirst(best[limit-1].score) > 0 {
			break
		}
		first, end := x.blocks[b.block].first, x.blocks[b.block].end
		scored += end - first
		for i := first; i < end; i++ {
			c := candidate{x.score(i, rows), i}
			if full && order(c, best[limit-1]) > 0 {
				continue
			}
			best = append(best, c)
			if len(best) == 2*limit {
				slices.SortFunc(best, order)
				best = best[:limit]
				full = true
			}
		}
	}
	slices.SortFunc(best, order)

	out := make([]Match, 0, limit)
	for _, c := range best[:min(limit, len(best))] {
		out = append(out, Match{x.entry(c.word), c.equal, c.near, c.cosine(len(query))})
	}
	return out, scored, nil
}

func (x *Index) score(i int, rows [][]score) score {
	w := x.word(i)
	s := score{length: len(w)}
	for k := range min(len(w), len(rows)) {
		pair := &rows[k][w[k]]
		s.equal += pair.equal
		s.near += pair.near
	}
	return s
}

// compare is negative when a is the better result. Two different words never
// compare equal: the same text is only listed twice when its language differs.
func (x *Index) compare(a, b candidate, query []letter) int {
	if d := a.bestFirst(b.score); d != 0 {
		return d
	}
	return x.compareTies(a.word, b.word, query)
}

// compareTies puts the query's own planes first, then goes by code point, then
// by language.
func (x *Index) compareTies(a, b int, query []letter) int {
	v, w := x.word(a), x.word(b)
	return cmp.Or(
		cmp.Compare(x.offPlane(v, query), x.offPlane(w, query)),
		slices.CompareFunc(v, w, func(p, q uint16) int {
			return cmp.Compare(x.letters[p].character, x.letters[q].character)
		}),
		strings.Compare(x.languages[a], x.languages[b]),
	)
}

// offPlane counts lined-up characters on another plane than the query's.
func (x *Index) offPlane(word []uint16, query []letter) int {
	off := 0
	for k := range min(len(word), len(query)) {
		if x.letters[word[k]].plane != query[k].plane {
			off++
		}
	}
	return off
}
