package sfi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"lang/sfi/flat"
	"lang/sfi/internal/vectors"
	"lang/sfi/sfierr"
	"lang/sfi/surface"
)

const damagedMsg = "wrong key or damaged index file"

func TestOpenVectors(t *testing.T) {
	v := vectors.Load(t)
	key := vectors.Hex(t, v.Key)
	for _, s := range v.Suites {
		t.Run(s.Name, func(t *testing.T) {
			f, err := Open(vectors.Hex(t, s.File), key)
			if err != nil {
				t.Fatal(err)
			}
			if f.Language != v.Language {
				t.Errorf("language %q", f.Language)
			}
			if f.Suite.Name != s.Name || uint8(f.Suite.ID) != s.ID {
				t.Errorf("suite %+v", f.Suite)
			}
			if !slices.Equal(f.Index.Alphabet(), v.Alphabet) {
				t.Errorf("alphabet %v", f.Index.Alphabet())
			}
			if !slices.Equal(f.Index.Words(), v.Words) {
				t.Errorf("words %v", f.Index.Words())
			}
		})
	}
}

func TestSearchVectors(t *testing.T) {
	v := vectors.Load(t)
	key := vectors.Hex(t, v.Key)
	for _, s := range v.Suites {
		f, err := Open(vectors.Hex(t, s.File), key)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range v.Queries {
			t.Run(s.Name+"/"+q.Query, func(t *testing.T) {
				res, err := f.Index.Nearest(q.Query, len(v.Words))
				if err != nil {
					t.Fatal(err)
				}
				got := make([]vectors.Result, len(res))
				for i, r := range res {
					got[i] = vectors.Result{Word: r.Word, M: r.M, A: r.A}
				}
				if !slices.Equal(got, q.Top) {
					t.Errorf("got  %v\nwant %v", got, q.Top)
				}
			})
		}
	}
}

// TestPlaneVectors opens the Georgian, Burmese, Persian and Tibetan indexes.
func TestPlaneVectors(t *testing.T) {
	v := vectors.Load(t)
	key := vectors.Hex(t, v.Key)
	langs := make([]string, len(v.Planes))
	for i, p := range v.Planes {
		langs[i] = p.Language
	}
	if !slices.Equal(langs, []string{"ka", "my", "fa", "bo"}) {
		t.Fatalf("planes %v", langs)
	}
	for _, p := range v.Planes {
		for _, pf := range p.Files {
			t.Run(p.Language+"/"+pf.Suite, func(t *testing.T) {
				f, err := Open(vectors.Hex(t, pf.File), key)
				if err != nil {
					t.Fatal(err)
				}
				if f.Language != p.Language || f.Suite.Name != pf.Suite {
					t.Errorf("language %q suite %q", f.Language, f.Suite.Name)
				}
				if !slices.Equal(f.Index.Alphabet(), p.Alphabet) {
					t.Errorf("alphabet %v", f.Index.Alphabet())
				}
				if !slices.Equal(f.Index.Words(), p.Words) {
					t.Errorf("words %v", f.Index.Words())
				}
				for _, q := range p.Queries {
					res, err := f.Index.Nearest(q.Query, len(p.Words))
					if err != nil {
						t.Fatal(err)
					}
					got := make([]vectors.Result, len(res))
					for i, r := range res {
						got[i] = vectors.Result{Word: r.Word, M: r.M, A: r.A}
					}
					if !slices.Equal(got, q.Top) {
						t.Errorf("%s: got %v want %v", q.Query, got, q.Top)
					}
				}
			})
		}
	}
}

func TestEveryByteFlipRefused(t *testing.T) {
	v := vectors.Load(t)
	key := vectors.Hex(t, v.Key)
	for _, s := range v.Suites {
		file := vectors.Hex(t, s.File)
		for i := range file {
			for _, mask := range []byte{0x01, 0x80, 0xFF} {
				bad := slices.Clone(file)
				bad[i] ^= mask
				if _, err := Open(bad, key); err == nil {
					t.Errorf("%s: byte %d ^ %#x accepted", s.Name, i, mask)
				}
			}
		}
	}
}

func TestHeaderRefusals(t *testing.T) {
	v := vectors.Load(t)
	key := vectors.Hex(t, v.Key)
	var chacha []byte
	for _, s := range v.Suites {
		if s.Name == "chacha20" {
			chacha = vectors.Hex(t, s.File)
		}
	}
	with := func(at int, b byte) []byte {
		out := slices.Clone(chacha)
		out[at] = b
		return out
	}
	tests := []struct {
		name string
		data []byte
		msg  string
	}{
		{"suite 0", with(4, 0), "unknown cipher suite 0"},
		{"suite 5", with(4, 5), "unknown cipher suite 5"},
		{"suite 255", with(4, 255), "unknown cipher suite 255"},
		{"version 1", with(3, 1), "unknown version 1"},
		{"version 3", with(3, 3), "unknown version 3"},
		{"bad magic", with(0, 'X'), "wrong magic"},
		{"empty", nil, "wrong magic"},
		{"five bytes", chacha[:5], "wrong magic"},
		{"lang length 1", with(5, 1), "bad language"},
		{"lang length 4", with(5, 4), "bad language"},
		{"upper-case lang", with(6, 'E'), "bad language"},
		{"digit lang", with(7, '1'), "bad language"},
		{"truncated by one", chacha[:len(chacha)-1], "length does not match the header"},
		{"truncated to header", chacha[:30], "too short"},
		{"extended by one", append(slices.Clone(chacha), 0), "length does not match the header"},
		{"zero words", withU32(chacha, 8, 0), "bad word count"},
		{"too many words", withU32(chacha, 8, 5_000_001), "bad word count"},
		{"stream too long", withU32(chacha, 12, MaxTrits+1), "stroke stream too long"},
		{"trit count off by 5", withU32(chacha, 12, 359+5), "length does not match the header"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Open(tc.data, key)
			if !errors.Is(err, sfierr.ErrHeader) {
				t.Fatalf("want ErrHeader, got %v", err)
			}
			if !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("message %q lacks %q", err.Error(), tc.msg)
			}
		})
	}
}

func withU32(file []byte, at int, v uint32) []byte {
	out := slices.Clone(file)
	binary.BigEndian.PutUint32(out[at:], v)
	return out
}

func TestWrongKey(t *testing.T) {
	v := vectors.Load(t)
	right := vectors.Hex(t, v.Key)
	wrong := slices.Clone(right)
	wrong[31] ^= 1
	for _, s := range v.Suites {
		for _, key := range [][]byte{make([]byte, 32), wrong} {
			_, err := Open(vectors.Hex(t, s.File), key)
			if !errors.Is(err, sfierr.ErrDamaged) || err.Error() != damagedMsg {
				t.Errorf("%s: got %v", s.Name, err)
			}
		}
		for _, key := range [][]byte{nil, make([]byte, 31), make([]byte, 33)} {
			if _, err := Open(vectors.Hex(t, s.File), key); !errors.Is(err, sfierr.ErrArgument) {
				t.Errorf("%s: key of %d bytes: got %v", s.Name, len(key), err)
			}
		}
	}
}

func TestSuiteRelabelRefused(t *testing.T) {
	// Moving a file to another suite id fails on the tag (same tag length)
	// or on the length check (another tag length).
	v := vectors.Load(t)
	key := vectors.Hex(t, v.Key)
	for _, s := range v.Suites {
		for id := uint8(1); id <= 4; id++ {
			if id == s.ID {
				continue
			}
			bad := vectors.Hex(t, s.File)
			bad[4] = id
			_, err := Open(bad, key)
			other, _ := surface.SuiteByID(id)
			want := sfierr.ErrDamaged
			if other.TagBytes != s.TagBytes {
				want = sfierr.ErrHeader
			}
			if !errors.Is(err, want) {
				t.Errorf("%s relabelled as %d: got %v", s.Name, id, err)
			}
		}
	}
}

func TestTagLengthIsTheSuites(t *testing.T) {
	v := vectors.Load(t)
	key := vectors.Hex(t, v.Key)
	for _, s := range v.Suites {
		file := vectors.Hex(t, s.File)
		for _, bad := range [][]byte{file[:len(file)-1], file[:len(file)-s.TagBytes], append(slices.Clone(file), 0)} {
			if _, err := Open(bad, key); !errors.Is(err, sfierr.ErrHeader) {
				t.Errorf("%s with %d bytes: got %v", s.Name, len(bad), err)
			}
		}
	}
}

// --- validation behind a valid tag: a test-only writer -------------------

type stream struct{ t []uint8 }

func (s *stream) put(v, width int) {
	for i := width - 1; i >= 0; i-- {
		d := v
		for range i {
			d /= 3
		}
		s.t = append(s.t, uint8(d%3))
	}
}

func plainStream(alphabet []rune, words [][]int) []uint8 {
	s := &stream{}
	s.put(len(alphabet)-1, 5)
	for _, cp := range alphabet {
		s.put(int(cp), 13)
	}
	for _, w := range words {
		s.put(len(w)-1, 3)
		for _, p := range w {
			s.put(p, 5)
		}
	}
	return s.t
}

// seal encrypts plain trits into a file with a valid tag. padTrit sets the
// first padding trit of the ciphertext (0 for a well-formed file).
func seal(t *testing.T, suite string, lang string, words int, plain []uint8, padTrit uint8) []byte {
	t.Helper()
	v := vectors.Load(t)
	c, err := surface.NewByName(vectors.Hex(t, v.Key), suite)
	if err != nil {
		t.Fatal(err)
	}
	nonce := vectors.Hex(t, v.Nonce)
	k, err := c.Keystream(nonce, len(plain))
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]uint8, len(plain))
	for i := range plain {
		ct[i] = (plain[i] + k[i]) % 3
	}
	if len(ct)%5 != 0 {
		ct = append(ct, padTrit)
	}
	for len(ct)%5 != 0 {
		ct = append(ct, 0)
	}
	body := []byte{'S', 'F', 'I', 2, byte(c.Suite().ID), byte(len(lang))}
	body = append(body, lang...)
	body = binary.BigEndian.AppendUint32(body, uint32(words))
	body = binary.BigEndian.AppendUint32(body, uint32(len(plain)))
	body = append(body, nonce...)
	for i := 0; i < len(ct); i += 5 {
		body = append(body, ct[i]*81+ct[i+1]*27+ct[i+2]*9+ct[i+3]*3+ct[i+4])
	}
	return append(body, c.Tag(body)...)
}

func TestStreamValidation(t *testing.T) {
	abc := []rune{'a', 'b', 'c'}
	good := plainStream(abc, [][]int{{0, 1}, {2}})        // 65 trits: no padding
	padded := plainStream(abc, [][]int{{0, 1}, {2}, {1}}) // 73 trits: 2 padding trits
	tests := []struct {
		name   string
		lang   string
		words  int
		plain  []uint8
		pad    uint8
		detail string // "" = must open
	}{
		{"well formed", "en", 2, good, 0, ""},
		{"three-letter language", "deu", 2, good, 0, ""},
		{"well formed, padded", "en", 3, padded, 0, ""},
		{"non-zero padding", "en", 3, padded, 1, "non-zero padding after the last trit"},
		{"word count too high", "en", 3, good, 0, "trit stream ends early"},
		{"word count too low", "en", 1, good, 0, "index stream has trailing strokes"},
		{"trailing trit", "en", 2, append(slices.Clone(good), 0), 0, "index stream has trailing strokes"},
		{"stream ends inside alphabet", "en", 1, good[:10], 0, "trit stream ends early"},
		{"unsorted alphabet", "en", 1, plainStream([]rune{'b', 'a'}, [][]int{{0}}), 0, "alphabet must be sorted with no repeats"},
		{"repeated alphabet", "en", 1, plainStream([]rune{'a', 'a'}, [][]int{{0}}), 0, "alphabet must be sorted with no repeats"},
		{"space in alphabet", "en", 1, plainStream([]rune{' ', 'a'}, [][]int{{1}}), 0, "alphabet character not on the language plane"},
		{"surrogate in alphabet", "en", 1, plainStream([]rune{'a', 0xD800}, [][]int{{0}}), 0, "alphabet character not on the language plane"},
		{"code point past U+10FFFF", "en", 1, plainStream([]rune{'a', 0x110000}, [][]int{{0}}), 0, "alphabet character not on the language plane"},
		{"position beyond alphabet", "en", 1, plainStream(abc, [][]int{{3}}), 0, "alphabet position beyond the alphabet"},
		{"word of 25", "en", 1, plainStream(abc, [][]int{make([]int, 25)}), 0, "word longer than 24"},
		{"word of 24", "en", 1, plainStream(abc, [][]int{make([]int, 24)}), 0, ""},
		{"repeated word", "en", 2, plainStream(abc, [][]int{{0, 1}, {0, 1}}), 0, "repeated word"},
	}
	for _, suite := range []string{"aes-256-ctr", "chacha20"} {
		for _, tc := range tests {
			t.Run(fmt.Sprintf("%s/%s", suite, tc.name), func(t *testing.T) {
				f, err := Open(seal(t, suite, tc.lang, tc.words, tc.plain, tc.pad), vectors.Hex(t, vectors.Load(t).Key))
				if tc.detail == "" {
					if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
					if f.Language != tc.lang {
						t.Fatalf("language %q", f.Language)
					}
					return
				}
				var e *sfierr.Error
				if !errors.As(err, &e) || e.Kind != sfierr.ErrDamaged {
					t.Fatalf("want ErrDamaged, got %v", err)
				}
				if err.Error() != damagedMsg {
					t.Fatalf("message leaks detail: %q", err.Error())
				}
				if e.Detail != tc.detail {
					t.Fatalf("detail %q, want %q", e.Detail, tc.detail)
				}
			})
		}
	}
}

func TestBadLanguageBehindValidTag(t *testing.T) {
	// A key holder could seal a bad language; the header check must still
	// refuse it before the tag is even computed.
	good := plainStream([]rune{'a'}, [][]int{{0}})
	for _, lang := range []string{"e", "EN", "e1", "en\n", "abcd", "é"} {
		_, err := Open(seal(t, "chacha20", lang, 1, good, 0), vectors.Hex(t, vectors.Load(t).Key))
		if !errors.Is(err, sfierr.ErrHeader) {
			t.Errorf("language %q: got %v", lang, err)
		}
	}
}

func TestSearchOnOpenedFile(t *testing.T) {
	f, err := Open(seal(t, "aes-256-ctr", "en", 3, plainStream([]rune{'a', 'b'}, [][]int{{0, 1}, {0}, {0, 0}}), 0),
		vectors.Hex(t, vectors.Load(t).Key))
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.Index.Nearest("ab", flat.MaxLimit)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 3 || res[0].Word != "ab" || res[0].M != 26 || res[0].A != 0 {
		t.Fatalf("got %v", res)
	}
}
