package flat

import (
	"errors"
	"testing"

	"lang/sfi/sfierr"
)

func TestOnLanguagePlane(t *testing.T) {
	tests := []struct {
		cp   rune
		want bool
	}{
		{'a', true}, {'Z', true}, {'é', true}, {'1', true}, {'٣', true},
		{0x0301, true}, // combining acute: Mn
		{0x4E00, true}, // CJK: Lo
		{0x2167, true}, // Roman numeral eight: Nl
		{' ', false}, {'-', false}, {'$', false}, {0x1F600, false},
		{0xD800, false}, {0xDFFF, false}, {0x110000, false}, {-1, false},
		{0, false},
	}
	for _, tc := range tests {
		if got := OnLanguagePlane(tc.cp); got != tc.want {
			t.Errorf("OnLanguagePlane(%U) = %v", tc.cp, got)
		}
	}
}

func TestNonnegSqrt2(t *testing.T) {
	tests := []struct {
		x, y int64
		want bool
	}{
		{0, 0, true},
		{1, 0, true},
		{0, 1, true},
		{-1, 0, false},
		{0, -1, false},
		{2, -1, true},  // 2 - 1.414 > 0
		{1, -1, false}, // 1 - 1.414 < 0
		{-1, 1, true},  // -1 + 1.414 > 0
		{-2, 1, false}, // -2 + 1.414 < 0
		{-3, 2, false}, // -3 + 2.828 < 0
		{3, -2, true},  // 3 - 2.828 > 0
		{-1, -1, false},
	}
	for _, tc := range tests {
		if got := NonnegSqrt2(tc.x, tc.y); got != tc.want {
			t.Errorf("NonnegSqrt2(%d, %d) = %v", tc.x, tc.y, got)
		}
	}
}

func TestNewValidation(t *testing.T) {
	abc := []rune{'a', 'b', 'c'}
	tests := []struct {
		name     string
		alphabet []rune
		words    [][]uint8
		ok       bool
	}{
		{"valid", abc, [][]uint8{{0, 1}, {2}}, true},
		{"empty alphabet", nil, [][]uint8{{0}}, false},
		{"alphabet too large", make([]rune, 244), [][]uint8{{0}}, false},
		{"unsorted alphabet", []rune{'b', 'a'}, [][]uint8{{0}}, false},
		{"repeated alphabet", []rune{'a', 'a'}, [][]uint8{{0}}, false},
		{"off-plane alphabet", []rune{' ', 'a'}, [][]uint8{{1}}, false},
		{"surrogate alphabet", []rune{'a', 0xD800}, [][]uint8{{0}}, false},
		{"beyond unicode", []rune{'a', 0x110000}, [][]uint8{{0}}, false},
		{"no words", abc, nil, false},
		{"empty word", abc, [][]uint8{{}}, false},
		{"24 letters", abc, [][]uint8{make([]uint8, 24)}, true},
		{"25 letters", abc, [][]uint8{make([]uint8, 25)}, false},
		{"position at size", abc, [][]uint8{{3}}, false},
		{"duplicate word", abc, [][]uint8{{0, 1}, {0, 1}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.alphabet, tc.words)
			if tc.ok && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.ok && !errors.Is(err, sfierr.ErrStream) {
				t.Fatalf("want ErrStream, got %v", err)
			}
		})
	}
}

func TestNearestArguments(t *testing.T) {
	ix, err := New([]rune{'a', 'b'}, [][]uint8{{0}, {1}, {0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		query string
		limit int
		kind  error
	}{
		{"limit 0", "a", 0, sfierr.ErrArgument},
		{"limit 1001", "a", 1001, sfierr.ErrArgument},
		{"empty query", "", 1, sfierr.ErrQuery},
		{"25 letters", "aaaaaaaaaaaaaaaaaaaaaaaaa", 1, sfierr.ErrQuery},
		{"space", "a b", 1, sfierr.ErrQuery},
		{"punctuation", "a!", 1, sfierr.ErrQuery},
		{"invalid utf-8", "a\xff", 1, sfierr.ErrQuery},
		{"ok 24 letters", "aaaaaaaaaaaaaaaaaaaaaaaa", 1000, nil},
		{"ok limit 1", "ab", 1, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ix.Nearest(tc.query, tc.limit)
			if tc.kind == nil {
				if err != nil || len(res) != min(tc.limit, ix.Len()) {
					t.Fatalf("got %v, %v", res, err)
				}
				return
			}
			if !errors.Is(err, tc.kind) {
				t.Fatalf("want %v, got %v", tc.kind, err)
			}
		})
	}
}

func TestNearestTiesUseCodePoints(t *testing.T) {
	// Every word scores the same against a query character that shares no
	// prefix position: identical words differing only past the query length.
	ix, err := New([]rune{'a', 'b'}, [][]uint8{{0, 1}, {0}, {0, 0}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ix.Nearest("a", 3)
	if err != nil {
		t.Fatal(err)
	}
	// "a" (len 1) beats the two len-2 words; "aa" and "ab" tie exactly.
	want := []string{"a", "aa", "ab"}
	for i, w := range want {
		if res[i].Word != w {
			t.Fatalf("ranking %v, want %v", res, want)
		}
	}
}
