package sfi

import (
	"math/rand/v2"
	"testing"
)

func TestRepeatsAreFoundThroughManyGrowths(t *testing.T) {
	random := rand.New(rand.NewPCG(3, 4)) // #nosec G404 -- repeatable test data
	x := &Index{}
	known := map[string]bool{}
	seen := newRepeats(0)
	for range 50_000 {
		start := len(x.positions)
		name := make([]byte, 1+random.IntN(6))
		for i := range name {
			name[i] = byte(random.IntN(9))
			x.positions = append(x.positions, uint16(name[i]))
		}
		x.ends = append(x.ends, uint32(len(x.positions)))
		if fresh := seen.insert(x, x.Len()-1); fresh == known[string(name)] {
			t.Fatalf("word %v: new is %v", name, fresh)
		} else if !fresh {
			x.positions, x.ends = x.positions[:start], x.ends[:x.Len()-1]
		}
		known[string(name)] = true
	}
	if len(known) < 10_000 {
		t.Fatalf("only %d words", len(known))
	}
}

func TestMemoNeverMixesUpCharacters(t *testing.T) {
	var m memo[rune, int]
	if _, ok := m.get(0, 0); ok {
		t.Error("an empty memo answered")
	}
	const twin = 'a' + 256
	m.put('a', 'a', 1)
	if v, ok := m.get('a', 'a'); !ok || v != 1 {
		t.Error("a is forgotten")
	}
	if _, ok := m.get(twin, twin); ok {
		t.Error("another character got the answer for a")
	}
	m.put(twin, twin, 2)
	if _, ok := m.get('a', 'a'); ok {
		t.Error("a got the answer for another character")
	}
}
