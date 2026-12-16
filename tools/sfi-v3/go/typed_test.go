package sfi

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
)

func english(t *testing.T, words ...string) *Index {
	t.Helper()
	list := make([]Entry, len(words))
	for i, w := range words {
		list[i] = Entry{w, "en"}
	}
	x, err := Build(list)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func typed(t *testing.T, x *Index, word string) string {
	t.Helper()
	found, err := x.SearchTyped(word, "en", 10)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range found {
		out = append(out, fmt.Sprintf("%s/%d", m.Word, m.Mistakes))
	}
	return strings.Join(out, " ")
}

func TestTypedVectors(t *testing.T) {
	var v struct {
		Hex, Key string
		Entries  [][2]string
		Queries  []struct {
			Word, Language string
			Ranking        [][2]int
		}
	}
	load(t, "typed-vectors.json", &v)
	opened, err := Open(unhex(v.Hex), unhex(v.Key))
	if err != nil {
		t.Fatal(err)
	}
	list := make([]Entry, len(v.Entries))
	for i, e := range v.Entries {
		list[i] = Entry{e[0], e[1]}
	}
	// The same words again, in the order this library stores them.
	built, err := Build(list)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Queries) < 60 {
		t.Fatalf("only %d queries", len(v.Queries))
	}
	for _, q := range v.Queries {
		if len(q.Ranking) != opened.Len() {
			t.Fatalf("%q ranks %d words", q.Word, len(q.Ranking))
		}
		want := make([]TypedMatch, len(q.Ranking))
		for i, r := range q.Ranking {
			want[i] = TypedMatch{list[r[0]], r[1]}
		}
		for _, limit := range []int{1, 2, 7, 50, len(want), len(want) + 1} {
			for _, x := range []*Index{opened, built} {
				got, err := x.SearchTyped(q.Word, q.Language, limit)
				if err != nil || !slices.Equal(got, want[:min(limit, len(want))]) {
					t.Fatalf("%q limit %d: got %v, %v", q.Word, limit, got, err)
				}
			}
		}
	}
}

func TestMistypedWordIsNearerThanAnotherWord(t *testing.T) {
	x := english(t, "dog", "cats")
	if got := must(x.Search("cat", "en", 1)); got[0].Word != "dog" {
		t.Errorf("Search found %v", got)
	}
	if got := typed(t, x, "cat"); got != "cats/1 dog/3" {
		t.Error(got)
	}
}

func TestMistakesThenFirstLetterThenWrongLetters(t *testing.T) {
	x := english(t, "bat", "cut", "cats", "cat", "cot", "coats", "at")
	if got := typed(t, x, "cat"); got != "cat/0 cats/1 cot/1 cut/1 at/1 bat/1 coats/2" {
		t.Error(got)
	}
}

func TestTypedEdges(t *testing.T) {
	x := english(t, "a", "abcdefghijklmnopqrstuvwx", "null")
	if got := typed(t, x, "漢"); got != "a/1 null/4 abcdefghijklmnopqrstuvwx/24" {
		t.Error(got)
	}
	if got := typed(t, x, "bcdefghijklmnopqrstuvwxa"); !strings.HasPrefix(got, "abcdefghijklmnopqrstuvwx/2 ") {
		t.Error(got)
	}
	if got := typed(t, x, "nul"); !strings.HasPrefix(got, "null/1 ") {
		t.Error(got)
	}
	for _, c := range []struct{ word, query, want string }{
		{"cat", "Cat", "cat/1"},
		{"café", "cafe", "café/1"},
		{"café", "café", "café/2"},
		{"а", "a", "а/1"}, // the word is Cyrillic
		{"👍🏽", "👍", "👍🏽/1"},
		{"ca", "ac", "ca/1"},
		{"abc", "ca", "abc/3"}, // swapped letters are not changed again
	} {
		if got := typed(t, english(t, c.word), c.query); got != c.want {
			t.Errorf("%q: got %s, want %s", c.query, got, c.want)
		}
	}
}

func TestBadTypedQueries(t *testing.T) {
	x := english(t, "cat")
	for _, word := range []string{"", "a b", "a\t", "ca\x00t", "͸", "\xff", strings.Repeat("a", 25)} {
		_, err := x.SearchTyped(word, "en", 10)
		wantError(t, err, ErrArgument, "")
	}
	for _, limit := range []int{-1, 0, MaxResults + 1} {
		_, err := x.SearchTyped("cat", "en", limit)
		wantError(t, err, ErrArgument, "limit must be 1-1000")
	}
	for _, language := range []string{"", "xx", "EN"} {
		_, err := x.SearchTyped("cat", language, 10)
		wantError(t, err, ErrArgument, "unknown language")
	}
}

// slowMistakes fills the textbook table: mistakes, times 32, plus wrong letters.
func slowMistakes(query, word []rune) int {
	table := make([][]int, len(word)+1)
	for k := range table {
		table[k] = make([]int, len(query)+1)
		for i := range table[k] {
			if k == 0 || i == 0 {
				table[k][i] = 32 * (k + i)
				continue
			}
			across := table[k-1][i-1]
			if word[k-1] != query[i-1] {
				across += 33
			}
			best := min(across, table[k-1][i]+32, table[k][i-1]+32)
			if k > 1 && i > 1 && word[k-1] == query[i-2] && word[k-2] == query[i-1] {
				best = min(best, table[k-2][i-2]+32)
			}
			table[k][i] = best
		}
	}
	return table[len(word)][len(query)]
}

// Few different letters make many ways to explain each word.
func TestTypedSearchAgainstTheTextbook(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- repeatable test data
	word := func() string {
		w := make([]byte, 1+random.IntN(MaxWordLength))
		for i := range w {
			w[i] = "abc"[random.IntN(3)]
		}
		return string(w)
	}
	list := make([]string, 300)
	for i := range list {
		list[i] = word()
	}
	x := english(t, list...)
	for range 200 {
		query := word()
		key := func(e Entry) [3]int {
			cost := slowMistakes([]rune(query), []rune(e.Word))
			other := 0
			if e.Word[0] != query[0] {
				other = 1
			}
			return [3]int{cost / 32, other, cost % 32}
		}
		want := entries(x)
		slices.SortFunc(want, func(a, b Entry) int {
			j, k := key(a), key(b)
			if d := slices.Compare(j[:], k[:]); d != 0 {
				return d
			}
			return strings.Compare(a.Word, b.Word)
		})
		got, err := x.SearchTyped(query, "en", MaxResults)
		if err != nil || len(got) != len(want) {
			t.Fatalf("%d results, %v", len(got), err)
		}
		for i, m := range got {
			if m.Entry != want[i] || m.Mistakes != key(want[i])[0] {
				t.Fatalf("%q result %d: got %v, want %v", query, i, m, want[i])
			}
		}
	}
}

func TestTypedSearchesAtTheSameTime(t *testing.T) {
	x := english(t, "cats", "dog")
	var all sync.WaitGroup
	for range 8 {
		all.Go(func() {
			if got, err := x.SearchTyped("cat", "en", 1); err != nil || got[0].Word != "cats" {
				t.Errorf("got %v, %v", got, err)
			}
		})
	}
	all.Wait()
}
