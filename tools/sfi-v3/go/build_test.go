package sfi

import (
	"bytes"
	"cmp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

type buildVectors struct {
	Key, Nonce string
	Words      int
	Files      []struct {
		Suite uint8
		Hex   string
	}
	Entries [][2]string
}

// builtVectors gives the shared word list, and an index of it.
func builtVectors(t *testing.T) (buildVectors, *Index) {
	t.Helper()
	var v buildVectors
	load(t, "build-vectors.json", &v)
	var given []Entry
	for _, e := range v.Entries {
		given = append(given, Entry{e[0], e[1]})
	}
	x, err := Build(given)
	if err != nil {
		t.Fatal(err)
	}
	return v, x
}

func TestFilesAreTheSameAsFromAnyBuilder(t *testing.T) {
	v, x := builtVectors(t)
	if x.Len() != v.Words || len(v.Files) != 2 {
		t.Fatalf("%d words, want %d; %d files", x.Len(), v.Words, len(v.Files))
	}
	for _, f := range v.Files {
		suite, _ := suiteByID(f.Suite)
		file, err := sealWithNonce(x, unhex(v.Key), suite, unhex(v.Nonce))
		if err != nil || !bytes.Equal(file, unhex(f.Hex)) {
			t.Errorf("%s: a different file, %v", suite.Name, err)
		}
	}
}

func TestSealedFilesOpenAgain(t *testing.T) {
	_, x := builtVectors(t)
	for _, suite := range bothSuites {
		file, again := must(Seal(x, testKey, suite)), must(Seal(x, testKey, suite))
		if bytes.Equal(file[13:25], again[13:25]) || bytes.Equal(file[25:], again[25:]) {
			t.Error("a nonce was used twice")
		}
		opened := must(Open(file, testKey))
		if !slices.Equal(entries(opened), entries(x)) {
			t.Error("the words changed")
		}
	}
}

// With a limit of every word nothing is skipped, so that ranking is the full
// one. Smaller limits must give its start while scoring fewer words.
func TestSkippingBlocksNeverChangesAResult(t *testing.T) {
	v, x := builtVectors(t)
	skipped := 0
	for i := 0; i < len(v.Entries); i += 9 {
		word, language := v.Entries[i][0], v.Entries[i][1]
		all, scored, err := x.searchCounted(word, language, MaxResults)
		if err != nil || len(all) != x.Len() || scored != x.Len() {
			t.Fatalf("%d results, %d scored, %v", len(all), scored, err)
		}
		for _, limit := range []int{1, 2, 10, 50, 300, 600} {
			found, scored, err := x.searchCounted(word, language, limit)
			if err != nil || !slices.Equal(found, all[:limit]) {
				t.Errorf("%q limit %d differs, %v", word, limit, err)
			}
			skipped += x.Len() - scored
		}
	}
	if skipped == 0 {
		t.Error("nothing was skipped")
	}
}

func TestPairWeightIsExact(t *testing.T) {
	var pairs []score
	for m := range strokes + 1 {
		for a := range strokes + 1 - m {
			pairs = append(pairs, score{m, a, 1})
		}
	}
	if len(pairs) != 105 {
		t.Fatalf("%d pairs", len(pairs))
	}
	for _, p := range pairs {
		for _, q := range pairs {
			if cmp.Compare(pairWeight(q), pairWeight(p)) != p.bestFirst(q) {
				t.Errorf("%v against %v", p, q)
			}
		}
	}
}

func TestBuildRefusals(t *testing.T) {
	for _, e := range []Entry{
		{"", "en"}, {"a b", "en"}, {strings.Repeat("a", 25), "en"},
		{"a", "xx"}, {"a", "emoji"}, {"a\xff", "en"},
	} {
		_, err := Build([]Entry{{"fine", "en"}, e})
		wantError(t, err, ErrArgument, "entry 1: ")
	}
	_, err := Build(nil)
	wantError(t, err, ErrArgument, "at least one word")
	_, err = Seal(&Index{}, testKey, SHA384)
	wantError(t, err, ErrArgument, "at least one word")

	// A repeated word is kept once, with the first one's language.
	x := must(Build([]Entry{{"क", "fr"}, {"क", "en"}, {"क", "fr"}}))
	if got := entries(x); !slices.Equal(got, []Entry{{"क", "fr"}}) {
		t.Errorf("got %v", got)
	}
	_, err = Seal(x, testKey[1:], SHA384)
	wantError(t, err, ErrArgument, "32 bytes")
	_, err = Seal(x, testKey, Suite{})
	wantError(t, err, ErrArgument, "unknown cipher suite")
}

func TestTheMostLetters(t *testing.T) {
	var given []Entry
	for r := rune('a'); len(given) < maxLetters; r++ {
		if _, ok := bundledPlanes().info(r); ok && utf8.ValidRune(r) {
			given = append(given, Entry{string(r), "en"})
		}
	}
	if _, err := Build(given); err != nil {
		t.Error(err)
	}
	_, err := Build(append(given, Entry{"a", "fr"}))
	wantError(t, err, ErrArgument, "different characters")
}

func TestWordLists(t *testing.T) {
	a24 := strings.Repeat("a", 24)
	text := "\ufeffchat\tfr\r\nchat\n\n\r\nशांति\n" + a24 + "\n" + strings.Repeat("🚀", 25)
	got, tooLong, err := ParseWordList([]byte(text), "en")
	want := []Entry{{"chat", "fr"}, {"chat", "en"}, {"शांति", "en"}, {a24, "en"}}
	if err != nil || tooLong != 1 || !slices.Equal(got, want) {
		t.Errorf("got %v, %d too long, %v", got, tooLong, err)
	}
	for _, c := range []struct{ text, language, want string }{
		{"fine\n\nnot fine", "en", "line 3: invalid argument: unsupported character"},
		{"a\ten\tx", "en", "line 1: invalid argument: too many tabs"},
		{"a\n\ten", "en", "line 2: invalid argument: word must be 1-24"},
		{"a\txx", "en", "line 1: invalid argument: unknown language"},
		{"a\t", "en", "line 1: invalid argument: unknown language"},
		{"a", "EN", "line 1: invalid argument: unknown language"},
		{"a\rb", "en", "line 1: invalid argument: unsupported character"},
		{"caf\xe9", "en", "UTF-8"},
	} {
		_, _, err := ParseWordList([]byte(c.text), c.language)
		wantError(t, err, ErrArgument, c.want)
	}
}
