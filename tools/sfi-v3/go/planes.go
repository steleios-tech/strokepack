package sfi

import (
	_ "embed" // for planes.txt
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// MaxWordLength is the longest word or query, in characters.
const MaxWordLength = 24

// The shared table, used instead of Go's own Unicode data, whose version
// depends on the Go version. tools/sfi-v3/planes.ts writes it.
//
//go:embed planes.txt
var planesText string

// charInfo is one character's plane and mark. A plane is a code or a rule
// such as "*latin". A mark is what the character decides about the shared
// scripts in its word, or "-".
type charInfo struct{ plane, mark string }

type planeRange struct {
	first, last rune
	charInfo
}

type planeTable struct {
	languages []string
	ranges    []planeRange // ascending, without overlaps
}

// bundledPlanes panics only if the file built into the program is broken,
// which the tests rule out.
var bundledPlanes = sync.OnceValue(func() *planeTable {
	t, err := parsePlanes(planesText)
	if err != nil {
		panic(err)
	}
	return t
})

var errPlaneTable = errors.New("broken plane table")

func parsePlanes(text string) (*planeTable, error) {
	lines := slices.DeleteFunc(strings.Split(strings.TrimSuffix(text, "\n"), "\n"),
		func(line string) bool { return strings.HasPrefix(line, "#") })
	if len(lines) < 2 {
		return nil, errPlaneTable
	}
	names, ok := strings.CutPrefix(lines[0], "languages ")
	if !ok {
		return nil, errPlaneTable
	}
	t := &planeTable{languages: strings.Split(names, " ")}
	previous := rune(-1)
	for _, line := range lines[1:] {
		f := strings.Split(line, " ")
		if len(f) != 4 {
			return nil, errPlaneTable
		}
		first, err1 := strconv.ParseInt(f[0], 16, 32)
		last, err2 := strconv.ParseInt(f[1], 16, 32)
		r := planeRange{rune(first), rune(last), charInfo{f[2], f[3]}}
		if err1 != nil || err2 != nil || r.first <= previous || r.last < r.first || !r.valid() {
			return nil, errPlaneTable
		}
		t.ranges = append(t.ranges, r)
		previous = r.last
	}
	return t, nil
}

func (i charInfo) valid() bool {
	rules := []string{"*latin", "*han", "*arabic", "*cyrillic"}
	marks := []string{"-", "ja", "ur", "fa", "uk"}
	return i.plane != "" && (i.plane[0] != '*' || slices.Contains(rules, i.plane)) &&
		slices.Contains(marks, i.mark)
}

// info is false for a character that no word may hold.
func (t *planeTable) info(r rune) (charInfo, bool) {
	at := sort.Search(len(t.ranges), func(i int) bool { return t.ranges[i].last >= r })
	if at == len(t.ranges) || t.ranges[at].first > r {
		return charInfo{}, false
	}
	return t.ranges[at].charInfo, true
}

// wordContext says which plane each rule stands for in one word.
type wordContext struct{ latin, han, arabic, cyrillic string }

func newWordContext(language string, word []charInfo) wordContext {
	c := wordContext{latin: language, han: "zh", arabic: "ar", cyrillic: "ru"}
	for _, i := range word {
		switch i.mark {
		case "ja":
			c.han = "ja"
		case "ur":
			c.arabic = "ur"
		case "fa":
			if c.arabic != "ur" {
				c.arabic = "fa"
			}
		case "uk":
			c.cyrillic = "uk"
		}
	}
	return c
}

func (c wordContext) plane(i charInfo) string {
	switch i.plane {
	case "*latin":
		return c.latin
	case "*han":
		return c.han
	case "*arabic":
		return c.arabic
	case "*cyrillic":
		return c.cyrillic
	}
	return i.plane
}

var (
	errUnknownLanguage = errors.New("unknown language")
	errCharacter       = errors.New("unsupported character")
)

// planes appends the plane of each character of a word to dst.
func (t *planeTable) planes(dst []string, word []rune, language string) ([]string, error) {
	if !slices.Contains(t.languages, language) {
		return nil, errUnknownLanguage
	}
	var space [MaxWordLength]charInfo
	infos := space[:0]
	for _, r := range word {
		i, ok := t.info(r)
		if !ok {
			return nil, errCharacter
		}
		infos = append(infos, i)
	}
	context := newWordContext(language, infos)
	for _, i := range infos {
		dst = append(dst, context.plane(i))
	}
	return dst, nil
}

// WordPlanes is the plane of each character of word, whose own language, for
// its Latin letters and digits, is language.
func WordPlanes(word, language string) ([]string, error) {
	// Ranging over broken UTF-8 would give U+FFFD, which is a valid character.
	if !utf8.ValidString(word) {
		return nil, fmt.Errorf("%w: word is not valid UTF-8", ErrArgument)
	}
	if n := utf8.RuneCountInString(word); n < 1 || n > MaxWordLength {
		return nil, fmt.Errorf("%w: word must be 1-%d characters long", ErrArgument, MaxWordLength)
	}
	planes, err := bundledPlanes().planes(nil, []rune(word), language)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrArgument, err)
	}
	return planes, nil
}
