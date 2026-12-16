package sfi

import (
	"cmp"
	"slices"
)

// The order a builder stores words in (docs/index-format.md, "Word order").
// Similar words sit together, so a search can skip more blocks.
const (
	orderCharacters = 5 // leading characters that place a word
	orderDimensions = orderCharacters + 1
	orderBits       = 8
	orderSteps      = 16 // coordinates the characters are spread over
)

// characterSteps gives each letter a coordinate from 1 to orderSteps, by its
// character's place among all characters of the words, in code point order.
// The plane is left out: it does not affect scores.
func (x *Index) characterSteps() []uint32 {
	uses := map[rune]int{}
	for _, p := range x.positions {
		uses[x.letters[p].character]++
	}
	characters := make([]rune, 0, len(uses))
	for r := range uses {
		characters = append(characters, r)
	}
	slices.Sort(characters)
	step := map[rune]uint32{}
	before := 0
	for _, r := range characters {
		n := uses[r]
		step[r] = uint32(1 + orderSteps*(2*before+n)/(2*len(x.positions))) // #nosec G115 -- 1 to 16
		before += n
	}
	out := make([]uint32, len(x.letters))
	for i, l := range x.letters {
		out[i] = step[l.character]
	}
	return out
}

// inCurveOrder gives the same words, similar ones side by side.
func (x *Index) inCurveOrder() *Index {
	steps := x.characterSteps()
	type keyed struct {
		key  uint64
		word int
	}
	order := make([]keyed, x.Len())
	for i := range order {
		w := x.word(i)
		var point [orderDimensions]uint32
		for k := range min(len(w), orderCharacters) {
			point[k] = steps[w[k]]
		}
		point[orderCharacters] = uint32(len(w)) * 10 // #nosec G115 -- at most 240
		order[i] = keyed{hilbertKey(point), i}
	}
	slices.SortFunc(order, func(a, b keyed) int {
		return cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(a.word, b.word))
	})
	out := &Index{
		letters:   x.letters,
		positions: make([]uint16, 0, len(x.positions)),
		ends:      make([]uint32, 0, len(x.ends)),
		languages: make([]string, 0, len(x.languages)),
	}
	for _, o := range order {
		out.positions = append(out.positions, x.word(o.word)...)
		out.ends = append(out.ends, uint32(len(out.positions))) // #nosec G115 -- as in add
		out.languages = append(out.languages, x.languages[o.word])
	}
	return out
}

// hilbertKey is a point's position on the Hilbert curve: John Skilling,
// "Programming the Hilbert curve", AIP Conf. Proc. 707 (2004).
func hilbertKey(x [orderDimensions]uint32) uint64 {
	for bit := orderBits - 1; bit > 0; bit-- {
		low := uint32(1)<<bit - 1
		for i := range x {
			if x[i]>>bit&1 == 1 {
				x[0] ^= low
			} else {
				t := (x[0] ^ x[i]) & low
				x[0] ^= t
				x[i] ^= t
			}
		}
	}
	for i := 1; i < len(x); i++ {
		x[i] ^= x[i-1]
	}
	turn := uint32(0)
	for bit := orderBits - 1; bit > 0; bit-- {
		if x[len(x)-1]>>bit&1 == 1 {
			turn ^= uint32(1)<<bit - 1
		}
	}
	key := uint64(0)
	for bit := orderBits - 1; bit >= 0; bit-- {
		for _, v := range x {
			key = key<<1 | uint64((v^turn)>>bit&1)
		}
	}
	return key
}
