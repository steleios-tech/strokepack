// Package flat is the decrypted flat word index and its exact integer
// similarity search (spec §3 rules and §6).
package flat

import (
	"bytes"
	"sort"
	"unicode"
	"unicode/utf8"

	"lang/sfi/sfierr"
	"lang/sfi/trits"
)

const (
	// MaxWordLength is the longest word or query, in characters.
	MaxWordLength = 24
	// MaxAlphabet is the largest alphabet.
	MaxAlphabet = 243
	// MaxWords is the largest index.
	MaxWords = 5_000_000
	// MaxLimit is the most results Nearest returns.
	MaxLimit = 1000
)

// OnLanguagePlane reports whether cp is a valid Unicode scalar value in
// general category L, M or N.
func OnLanguagePlane(cp rune) bool {
	if cp < 0 || cp > unicode.MaxRune || (cp >= 0xD800 && cp <= 0xDFFF) {
		return false
	}
	return unicode.IsLetter(cp) || unicode.IsMark(cp) || unicode.IsNumber(cp)
}

// Match is one search result.
type Match struct {
	Word string
	M    int // equal strokes
	A    int // strokes 45 degrees apart
}

// Index is an alphabet plus words stored as alphabet positions.
type Index struct {
	alphabet []rune
	words    [][]uint8
	digits   [][trits.Strokes]uint8
}

func streamErr(msg string) error { return sfierr.New(sfierr.ErrStream, msg) }

// New validates and builds an index: alphabet 1-243 code points, strictly
// ascending, all on the language plane; 1-5,000,000 unique words of 1-24
// positions, each below the alphabet size. The slices are copied.
func New(alphabet []rune, words [][]uint8) (*Index, error) {
	if len(alphabet) < 1 || len(alphabet) > MaxAlphabet {
		return nil, streamErr("alphabet must hold 1-243 characters")
	}
	for i, cp := range alphabet {
		if i > 0 && cp <= alphabet[i-1] {
			return nil, streamErr("alphabet must be sorted with no repeats")
		}
	}
	for _, cp := range alphabet {
		if !OnLanguagePlane(cp) {
			return nil, streamErr("alphabet character not on the language plane")
		}
	}
	if len(words) < 1 || len(words) > MaxWords {
		return nil, streamErr("index must hold 1-5,000,000 words")
	}
	seen := make(map[string]struct{}, len(words))
	ws := make([][]uint8, len(words))
	for i, w := range words {
		if len(w) < 1 || len(w) > MaxWordLength {
			return nil, streamErr("word length must be 1-24")
		}
		for _, p := range w {
			if int(p) >= len(alphabet) {
				return nil, streamErr("alphabet position beyond the alphabet")
			}
		}
		if _, dup := seen[string(w)]; dup {
			return nil, streamErr("repeated word")
		}
		seen[string(w)] = struct{}{}
		ws[i] = append([]uint8(nil), w...)
	}
	ix := &Index{alphabet: append([]rune(nil), alphabet...), words: ws}
	ix.digits = make([][trits.Strokes]uint8, len(alphabet))
	for i, cp := range alphabet {
		ix.digits[i] = trits.StrokeDigits(cp)
	}
	return ix, nil
}

// Alphabet returns a copy of the sorted alphabet.
func (ix *Index) Alphabet() []rune { return append([]rune(nil), ix.alphabet...) }

// Len is the number of words.
func (ix *Index) Len() int { return len(ix.words) }

// Word returns word i as text; ok is false when i is out of range.
func (ix *Index) Word(i int) (string, bool) {
	if i < 0 || i >= len(ix.words) {
		return "", false
	}
	return ix.text(ix.words[i]), true
}

// Words returns every word in file order.
func (ix *Index) Words() []string {
	out := make([]string, len(ix.words))
	for i, w := range ix.words {
		out[i] = ix.text(w)
	}
	return out
}

func (ix *Index) text(w []uint8) string {
	var b []byte
	for _, p := range w {
		b = utf8.AppendRune(b, ix.alphabet[p])
	}
	return string(b)
}

// NonnegSqrt2 decides 0 <= x + y*sqrt(2) exactly.
func NonnegSqrt2(x, y int64) bool {
	if x >= 0 {
		return y >= 0 || 2*y*y <= x*x
	}
	return y > 0 && x*x <= 2*y*y
}

// AtLeast reports whether (m1, a1, l1) ranks at least as high as (m2, a2, l2).
func AtLeast(m1, a1, l1, m2, a2, l2 int64) bool {
	return NonnegSqrt2(
		(4*m1*m1+2*a1*a1)*l2-(4*m2*m2+2*a2*a2)*l1,
		4*m1*a1*l2-4*m2*a2*l1,
	)
}

type scored struct {
	m, a, l int64
	i       int
}

// Nearest ranks every word against query and returns the best limit
// (1-1000). Exact ties are ordered by code points, a prefix first.
func (ix *Index) Nearest(query string, limit int) ([]Match, error) {
	if limit < 1 || limit > MaxLimit {
		return nil, sfierr.New(sfierr.ErrArgument, "limit must be 1-1000")
	}
	if !utf8.ValidString(query) {
		return nil, sfierr.New(sfierr.ErrQuery, "")
	}
	q := []rune(query)
	if len(q) < 1 || len(q) > MaxWordLength {
		return nil, sfierr.New(sfierr.ErrQuery, "")
	}
	for _, cp := range q {
		if !OnLanguagePlane(cp) {
			return nil, sfierr.New(sfierr.ErrQuery, "")
		}
	}
	type ma struct{ m, a int64 }
	rows := make([][]ma, len(q))
	for k, cp := range q {
		qd := trits.StrokeDigits(cp)
		rows[k] = make([]ma, len(ix.alphabet))
		for p, ad := range ix.digits {
			var m, a int64
			for j := range qd {
				if qd[j] == ad[j] {
					m++
				} else if qd[j] == 1 || ad[j] == 1 {
					a++
				}
			}
			rows[k][p] = ma{m, a}
		}
	}
	all := make([]scored, len(ix.words))
	for i, w := range ix.words {
		var m, a int64
		for k := 0; k < len(w) && k < len(q); k++ {
			r := rows[k][w[k]]
			m += r.m
			a += r.a
		}
		all[i] = scored{m, a, int64(len(w)), i}
	}
	sort.Slice(all, func(x, y int) bool {
		s, t := all[x], all[y]
		st := AtLeast(s.m, s.a, s.l, t.m, t.a, t.l)
		ts := AtLeast(t.m, t.a, t.l, s.m, s.a, s.l)
		if st && ts { // exact tie: the alphabet is sorted, so positions order like code points
			return bytes.Compare(ix.words[s.i], ix.words[t.i]) < 0
		}
		return st
	})
	if limit > len(all) {
		limit = len(all)
	}
	out := make([]Match, limit)
	for k, s := range all[:limit] {
		out[k] = Match{Word: ix.text(ix.words[s.i]), M: int(s.m), A: int(s.a)}
	}
	return out, nil
}
