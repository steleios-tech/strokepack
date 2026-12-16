package sfi

import (
	"math/rand/v2"
	"slices"
)

// Helpers that keep building and opening an index fast: both meet the same few
// characters, and look for repeats, millions of times.

// memo remembers the last answer for each of 256 groups of characters, so a
// common character is looked up once. K says exactly what was asked.
type memo[K comparable, V any] struct {
	slots [256]struct {
		key   K
		value V
		used  bool
	}
}

func (m *memo[K, V]) get(r rune, key K) (V, bool) {
	s := &m.slots[uint8(r)] // #nosec G115 -- the group is the low byte
	if s.used && s.key == key {
		return s.value, true
	}
	var none V
	return none, false
}

func (m *memo[K, V]) put(r rune, key K, value V) {
	s := &m.slots[uint8(r)] // #nosec G115 -- as in get
	s.key, s.value, s.used = key, value, true
}

// repeats finds repeated words, as numbers. The multiplier is random, so a word
// list cannot be written to make every word collide. It never affects the
// result: words with equal hashes are still compared.
type repeats struct {
	slots      []repeatSlot // at most half full; a power of 2
	used       int
	multiplier uint32
}

// repeatSlot is empty when next is 0.
type repeatSlot struct{ hash, next uint32 } // next is the word's number + 1

func newRepeats(words int) *repeats {
	size := 256
	for size < 2*words {
		size *= 2
	}
	return &repeats{
		slots:      make([]repeatSlot, size),
		multiplier: rand.Uint32() | 1, // #nosec G404 -- spreads words; not a secret
	}
}

// insert adds word i of x, or returns false if it equals an earlier one.
func (s *repeats) insert(x *Index, i int) bool {
	if 2*(s.used+1) > len(s.slots) {
		old := s.slots
		s.slots = make([]repeatSlot, 2*len(old))
		for _, slot := range old {
			if slot.next != 0 {
				s.slots[s.free(slot.hash)] = slot
			}
		}
	}
	w := x.word(i)
	hash := uint32(len(w)) // #nosec G115 -- at most MaxWordLength
	for _, p := range w {
		hash = hash*s.multiplier + uint32(p) + 1
	}
	hash = (hash ^ hash>>16) * 0x9e3779b1
	mask := len(s.slots) - 1
	at := int(hash) & mask
	for ; s.slots[at].next != 0; at = (at + 1) & mask {
		if s.slots[at].hash == hash && slices.Equal(x.word(int(s.slots[at].next)-1), w) {
			return false
		}
	}
	s.slots[at] = repeatSlot{hash, uint32(i) + 1} // #nosec G115 -- at most MaxWords + 1
	s.used++
	return true
}

func (s *repeats) free(hash uint32) int {
	mask := len(s.slots) - 1
	at := int(hash) & mask
	for s.slots[at].next != 0 {
		at = (at + 1) & mask
	}
	return at
}
