package sfi

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
)

var testKey = bytes.Repeat([]byte{9}, KeyBytes)
var bothSuites = []Suite{SHA384, SHA512}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func unhex(s string) []byte { return must(hex.DecodeString(s)) }

func load(t *testing.T, name string, into any) {
	t.Helper()
	data, err := os.ReadFile("../../../tests/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatal(err)
	}
}

func entries(x *Index) []Entry {
	var out []Entry
	for _, e := range x.All() {
		out = append(out, e)
	}
	return out
}

// wantError checks the class of an error and a part of its text.
func wantError(t *testing.T, err, class error, text string) {
	t.Helper()
	if !errors.Is(err, class) || !strings.Contains(err.Error(), text) {
		t.Errorf("got error %v, want %v with %q", err, class, text)
	}
}

// stream builds a plain stroke stream field by field, right or wrong.
type stream []uint8

func (s stream) push(value, width int) stream {
	digits := make(stream, width)
	for i := width - 1; i >= 0; i-- {
		digits[i] = uint8(value % 3)
		value /= 3
	}
	return slices.Concat(s, digits)
}

func (s stream) language(code string) stream {
	s = s.push(len(code)-2, 1)
	for _, c := range []byte(code) {
		s = s.push(int(c-'a'), 3)
	}
	return s
}

// start writes one language and the given code points.
func start(language string, codePoints ...int) stream {
	s := stream{}.push(0, 4).language(language).push(len(codePoints)-1, 11)
	for _, cp := range codePoints {
		s = s.push(cp, strokes)
	}
	return s
}

var testNonce = bytes.Repeat([]byte{7}, nonceBytes)

func (s stream) packed(suite Suite) []byte {
	trits := slices.Clone(s)
	c := must(newIndexCipher(testKey, suite))
	add := func(t, k uint8) uint8 { return (t + k) % 3 }
	if err := c.combine(trits, testNonce, add); err != nil {
		panic(err)
	}
	var out []byte
	for group := range slices.Chunk(trits, tritsPerByte) {
		var five [tritsPerByte]uint8
		copy(five[:], group)
		b := byte(0)
		for _, t := range five {
			b = b*3 + t
		}
		out = append(out, b)
	}
	return out
}

// sign makes a file as a faulty writer with the key could.
func sign(suite Suite, words, trits int, packed []byte) []byte {
	file := []byte{'S', 'F', 'I', 3, suite.ID}
	file = binary.BigEndian.AppendUint32(file, uint32(words))
	file = binary.BigEndian.AppendUint32(file, uint32(trits))
	file = slices.Concat(file, testNonce, packed)
	return append(file, must(newIndexCipher(testKey, suite)).tag(file)...)
}

func (s stream) seal(suite Suite, words int) []byte {
	return sign(suite, words, len(s), s.packed(suite))
}

// sample holds "a" and "ab" in English.
func sample() stream {
	return start("en", 'a', 'b').push(0, 3).push(0, 1).push(1, 3).push(0, 1).push(1, 1)
}

func TestIndexVectors(t *testing.T) {
	var v struct {
		Key   string
		Files []struct {
			Suite   uint8
			Hex     string
			Entries [][2]string
		}
	}
	load(t, "index-vectors.json", &v)
	if len(v.Files) != 4 {
		t.Fatalf("%d files, want 4", len(v.Files))
	}
	for _, f := range v.Files {
		x, err := Open(unhex(f.Hex), unhex(v.Key))
		if err != nil {
			t.Fatal(err)
		}
		var want []Entry
		for _, e := range f.Entries {
			want = append(want, Entry{e[0], e[1]})
		}
		if got := entries(x); !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
		info, err := ReadInfo(unhex(f.Hex))
		if err != nil || info.Suite.ID != f.Suite || info.Words != len(want) {
			t.Errorf("info %+v, %v", info, err)
		}
	}
}

func TestSearchVectors(t *testing.T) {
	var v struct {
		Key, Hex string
		Entries  [][3]string
		Queries  []struct {
			Word, Language string
			Ranking        [][3]int
		}
	}
	load(t, "search-vectors.json", &v)
	for _, e := range v.Entries {
		planes, err := WordPlanes(e[0], e[1])
		if got := strings.Join(planes, " "); err != nil || got != e[2] {
			t.Errorf("%q in %s: planes %q, %v; want %q", e[0], e[1], got, err, e[2])
		}
	}
	x, err := Open(unhex(v.Hex), unhex(v.Key))
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Queries) < 20 {
		t.Fatalf("only %d queries", len(v.Queries))
	}
	for _, q := range v.Queries {
		for limit := 1; limit <= x.Len()+1; limit++ {
			found, err := x.Search(q.Word, q.Language, limit)
			if err != nil || len(found) != min(limit, x.Len()) {
				t.Fatalf("%q limit %d: %d results, %v", q.Word, limit, len(found), err)
			}
			for k, m := range found {
				r := q.Ranking[k]
				want := Entry{v.Entries[r[0]][0], v.Entries[r[0]][1]}
				if m.Entry != want || m.Equal != r[1] || m.Near != r[2] {
					t.Fatalf("%q limit %d, result %d: got %+v, want %v %v", q.Word, limit, k, m, want, r)
				}
				lengths := len([]rune(m.Word)) * len([]rune(q.Word))
				cosine := (float64(r[1]) + float64(r[2])/math.Sqrt2) / 13 / math.Sqrt(float64(lengths))
				if math.Abs(m.Cosine-cosine) > 1e-12 {
					t.Fatalf("cosine %v, want %v", m.Cosine, cosine)
				}
			}
		}
	}
}

func TestPlaneTableIsTheSharedOne(t *testing.T) {
	shared, err := os.ReadFile("../planes.txt")
	if err != nil {
		t.Fatal(err)
	}
	if string(shared) != planesText {
		t.Error("planes.txt differs from ../planes.txt: run bun run tools/sfi-v3/planes.ts")
	}
}

func TestBrokenPlaneTables(t *testing.T) {
	if _, err := parsePlanes("# x\nlanguages en fr\n61 7a *latin -\n"); err != nil {
		t.Error(err)
	}
	for _, text := range []string{
		"",
		"languages en",
		"codes en\n61 7a *latin -",
		"languages en\n7a 61 *latin -",
		"languages en\n61 7a *latin -\n7a 7b special -",
		"languages en\n61 7a *greek -",
		"languages en\n61 7a  -",
		"languages en\n61 7a *latin xx",
		"languages en\n61 7a *latin",
		"languages en\n61 7a *latin - more",
		"languages en\nzz 7a *latin -",
		"languages en\n61 zz *latin -",
	} {
		if _, err := parsePlanes(text); err == nil {
			t.Errorf("accepted %q", text)
		}
	}
}

func TestAnyChangedBitIsRefused(t *testing.T) {
	for _, suite := range bothSuites {
		file := sample().seal(suite, 2)
		if _, err := Open(file, testKey); err != nil {
			t.Fatal(err)
		}
		for i := range len(file) * 8 {
			bad := slices.Clone(file)
			bad[i/8] ^= 1 << (i % 8)
			_, err := Open(bad, testKey)
			// Never ErrContents: nothing may be decrypted before the tag.
			if !errors.Is(err, ErrNotIndex) && !errors.Is(err, ErrDamaged) {
				t.Errorf("%s bit %d: %v", suite.Name, i, err)
			}
		}
	}
}

func TestAnyOtherLengthIsRefused(t *testing.T) {
	for _, suite := range bothSuites {
		file := sample().seal(suite, 2)
		for n := range file {
			if _, err := Open(file[:n], testKey); err == nil {
				t.Errorf("%s: accepted %d bytes", suite.Name, n)
			}
		}
		if _, err := Open(append(file, 0), testKey); err == nil {
			t.Error("accepted an extra byte")
		}
	}
}

func TestWrongKeyAndDamageLookTheSame(t *testing.T) {
	file := sample().seal(SHA384, 2)
	damaged := slices.Clone(file)
	damaged[30] ^= 1
	// Relabelled, and padded so that only the other suite's tag can fail.
	relabelled := append(slices.Clone(file), make([]byte, 16)...)
	relabelled[4] = SHA512.ID
	for _, c := range []struct{ file, key []byte }{
		{file, make([]byte, KeyBytes)}, {damaged, testKey}, {relabelled, testKey},
	} {
		if _, err := Open(c.file, c.key); err != ErrDamaged {
			t.Errorf("got %v", err)
		}
	}
	_, err := Open(file, testKey[1:])
	wantError(t, err, ErrArgument, "32 bytes")
}

func TestBadHeaders(t *testing.T) {
	u32 := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	type header struct {
		at    int
		value []byte
		want  string
	}
	cases := []header{{0, []byte("sfi"), "wrong magic"}}
	for _, b := range []byte{0, 1, 2, 4, 255} {
		cases = append(cases, header{3, []byte{b}, fmt.Sprintf("unsupported version %d", b)})
	}
	for _, b := range []byte{0, 1, 2, 5, 255} {
		cases = append(cases, header{4, []byte{b}, fmt.Sprintf("unknown cipher suite %d", b)})
	}
	for _, n := range []uint32{0, MaxWords + 1, math.MaxUint32} {
		cases = append(cases, header{5, u32(n), "bad word count"})
	}
	for _, n := range []uint32{maxTrits + 1, math.MaxUint32} {
		cases = append(cases, header{9, u32(n), "too long"})
	}
	for _, n := range []uint32{0, 1000, maxTrits} {
		cases = append(cases, header{9, u32(n), "length does not match"})
	}
	file := sample().seal(SHA384, 2)
	for _, c := range cases {
		bad := slices.Clone(file)
		copy(bad[c.at:], c.value)
		_, err := ReadInfo(bad)
		wantError(t, err, ErrNotIndex, c.want)
		_, err = Open(bad, testKey)
		wantError(t, err, ErrNotIndex, c.want)
	}
	_, err := ReadInfo(file[:headerBytes-1])
	wantError(t, err, ErrNotIndex, "too short")
}

type contentsCase struct {
	want  string
	words int
	stream
}

func badContentsCases() []contentsCase {
	a := start("en", 'a')
	two := stream{}.push(1, 4).language("en").language("fr").push(0, 11)
	return []contentsCase{
		{"ends early", 1, nil},
		{"ends early", 1, a[:len(a)-1]},
		{"ends early", 2, a.push(0, 3)},
		{"ends early", MaxWords, a.push(0, 3)},
		{"ends early", 1, start("en", 'a', 'b').push(0, 3)},
		{"unknown language", 1, start("xx", 'a').push(0, 3)},
		{"bad language code", 1, stream{}.push(0, 4).push(0, 1).push(26, 3).push(0, 3)},
		{"bad language code", 1, stream{}.push(0, 4).push(2, 1)},
		{"not in order", 1, stream{}.push(1, 4).language("fr").language("en")},
		{"not in order", 1, stream{}.push(1, 4).language("en").language("en")},
		{"too many characters", 1, stream{}.push(0, 4).language("en").push(65_536, 11)},
		{"bad character list", 1, start("en", 0x110000)},
		{"bad character list", 1, start("en", 0xD800, 0xDC00)},
		{"bad character list", 1, start("en", 'a', 'a')},
		{"bad character list", 1, start("en", 'b', 'a')},
		{"unsupported character", 1, start("en", ' ').push(0, 3)},
		{"unsupported character", 1, start("en", 0x378).push(0, 3)},
		{"bad language number", 1, two.push('a', 13).push(2, 1).push(0, 3)},
		{"word is too long", 1, a.push(24, 3)},
		{"bad character number", 1, start("en", 'a', 'b').push(0, 3).push(2, 1)},
		{"repeats a word", 2, a.push(0, 3).push(0, 3)},
		// A Hindi letter has its own plane, so "en" and "fr" are the same word.
		{"repeats a word", 2, two.push(0x915, 13).push(0, 1).push(0, 3).push(1, 1).push(0, 3)},
		{"left over", 1, a.push(0, 3).push(0, 1)},
	}
}

func TestSignedFilesWithBadContents(t *testing.T) {
	for _, c := range badContentsCases() {
		for _, suite := range bothSuites {
			_, err := Open(c.seal(suite, c.words), testKey)
			wantError(t, err, ErrContents, c.want)
		}
	}
}

func TestSignedFilesAtTheEdgeOpen(t *testing.T) {
	both := stream{}.push(1, 4).language("en").language("fr").push(0, 11).push('a', 13).
		push(0, 1).push(0, 3).push(1, 1).push(0, 3)
	for _, c := range []struct {
		stream
		want []Entry
	}{
		{both, []Entry{{"a", "en"}, {"a", "fr"}}},
		{start("zgh", 'a').push(23, 3), []Entry{{strings.Repeat("a", 24), "zgh"}}},
	} {
		x, err := Open(c.seal(SHA512, len(c.want)), testKey)
		if err != nil {
			t.Fatal(err)
		}
		if got := entries(x); !slices.Equal(got, c.want) {
			t.Errorf("got %v, want %v", got, c.want)
		}
	}
}

func TestSignedFilesWithBadPacking(t *testing.T) {
	s := start("en", 'a').push(0, 3)
	if len(s)%tritsPerByte == 0 {
		t.Fatal("the test needs padding")
	}
	for _, suite := range bothSuites {
		good := s.packed(suite)
		open := func(at int, b byte) error {
			bad := slices.Clone(good)
			bad[at] = b
			_, err := Open(sign(suite, 1, len(s), bad), testKey)
			return err
		}
		last := len(good) - 1
		wantError(t, open(last, good[last]+1), ErrContents, "padding")
		wantError(t, open(0, 243), ErrContents, "trit group")
		wantError(t, open(0, 255), ErrContents, "trit group")
	}
}

// 65,536 characters fit; one more, such as a Latin letter in a second
// language, does not.
func TestTooManyLetters(t *testing.T) {
	b := newBuilder(0)
	added := 0
	for r := rune(0); added < maxLetters; r++ {
		if _, ok := bundledPlanes().info(r); !ok {
			continue
		}
		if err := b.add([]rune{r}, "en"); err != nil {
			t.Fatal(err)
		}
		added++
	}
	wantError(t, b.add([]rune{'a'}, "fr"), ErrContents, "too many characters")
}

func TestKeyFiles(t *testing.T) {
	key := make([]byte, KeyBytes)
	for i := range key {
		key[i] = byte(i * 8)
	}
	text := hex.EncodeToString(key)
	for _, good := range []string{text, strings.ToUpper(text), text + "\n", text + "\r\n"} {
		if got, err := ParseKeyFile([]byte(good)); err != nil || !bytes.Equal(got, key) {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{
		"", text[1:], text[2:], text + "0", text + "00", text + "\n\n", text + "\r",
		text + "\r\r\n", " " + text, "0x" + text, "\ufeff" + text, text[1:] + "g",
		text[2:] + "а", // Cyrillic, 2 bytes
		text + "\n" + strings.Repeat(" ", 100),
	} {
		// The bare error, which cannot quote the key.
		if _, err := ParseKeyFile([]byte(bad)); err != ErrKeyFile {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestBadQueries(t *testing.T) {
	x := must(Open(sample().seal(SHA384, 2), testKey))
	for _, limit := range []int{0, -1, MaxResults + 1, math.MaxInt} {
		_, err := x.Search("a", "en", limit)
		wantError(t, err, ErrArgument, "limit")
	}
	for _, word := range []string{"", strings.Repeat("a", 25), "a b", "\t", "͸", "a\xff", "\xed\xa0\x80"} {
		_, err := x.Search(word, "en", 1)
		wantError(t, err, ErrArgument, "")
	}
	for _, language := range []string{"", "xx", "EN", "math", "*latin"} {
		_, err := x.Search("a", language, 1)
		wantError(t, err, ErrArgument, "unknown language")
	}
	// A query may use characters the index does not hold.
	if found, err := x.Search("中🚀", "en", MaxResults); err != nil || len(found) != 2 {
		t.Errorf("%v, %v", found, err)
	}
}

func TestExactComparison(t *testing.T) {
	for _, c := range []struct {
		x, y int64
		want bool
	}{
		{0, 0, true},
		{3, -2, true},
		{1, -1, false},
		{-1, 1, true},
		{-2, 1, false},
		{-1, 0, false},
		{665_857, -470_832, true}, // less than 0.000001 above 0
		{-665_857, 470_832, false},
	} {
		if got := nonnegSqrt2(c.x, c.y); got != c.want {
			t.Errorf("%d + %d√2: %v", c.x, c.y, got)
		}
	}
	for _, c := range []struct {
		a, b score
		want int
	}{
		{score{312, 0, 24}, score{0, 0, 1}, -1},
		{score{0, 0, 1}, score{0, 312, 24}, 1},
		{score{0, 0, 1}, score{0, 0, 24}, 0},
		{score{26, 4, 4}, score{13, 2, 1}, 0},
	} {
		if got := c.a.bestFirst(c.b); got != c.want {
			t.Errorf("%v against %v: %d", c.a, c.b, got)
		}
	}
}

// Whatever a writer with the key puts in a file, Open returns an index or an
// error: go test -fuzz FuzzContents
func FuzzContents(f *testing.F) {
	for _, c := range append(badContentsCases(), contentsCase{"", 2, sample()}) {
		f.Add(c.words, []byte(c.stream))
	}
	f.Fuzz(func(t *testing.T, words int, trits []byte) {
		if words < 1 || words > MaxWords {
			return
		}
		for i := range trits {
			trits[i] %= 3
		}
		x, err := readStream(trits, words)
		if err != nil {
			if !errors.Is(err, ErrContents) {
				t.Errorf("unclassified error: %v", err)
			}
			return
		}
		if x.Len() != words {
			t.Errorf("%d words, want %d", x.Len(), words)
		}
		if _, err := x.Search("a", "en", 10); err != nil {
			t.Error(err)
		}
	})
}
