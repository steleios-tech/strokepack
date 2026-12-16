package sfi

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

var (
	errTooManyWords   = fmt.Errorf("%w: an index holds at most %d words", ErrArgument, MaxWords)
	errTooManyLetters = fmt.Errorf("%w: an index holds at most %d different characters", ErrArgument, maxLetters)
	errNoWords        = fmt.Errorf("%w: an index needs at least one word", ErrArgument)
)

// Build makes an index, ready to search or to Seal. A word given again is kept
// once. Two entries are the same word if their characters are on the same
// planes; the first one wins. The words are stored in the order that makes
// searches fastest.
func Build(entries []Entry) (*Index, error) {
	b := newBuilder(0)
	for i, e := range entries {
		if _, err := WordPlanes(e.Word, e.Language); err != nil { // names what is wrong
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		switch err := b.add([]rune(e.Word), e.Language); {
		case errors.Is(err, errRepeats):
		case errors.Is(err, errLetters):
			return nil, errTooManyLetters
		case err != nil:
			return nil, err
		case b.index.Len() > MaxWords:
			return nil, errTooManyWords
		}
	}
	if b.index.Len() == 0 {
		return nil, errNoWords
	}
	x := b.index.inCurveOrder()
	x.makeBlocks()
	return x, nil
}

// Seal encrypts an index into the bytes of an .sfi file. Each call takes a new
// random nonce from the operating system, so two files never look alike.
func Seal(x *Index, key []byte, suite Suite) ([]byte, error) {
	nonce := make([]byte, nonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("random nonce: %w", err)
	}
	return sealWithNonce(x, key, suite, nonce)
}

// sealWithNonce must never be given the same nonce twice with one key. Tests
// pin it.
func sealWithNonce(x *Index, key []byte, suite Suite, nonce []byte) ([]byte, error) {
	if known, ok := suiteByID(suite.ID); !ok || known != suite {
		return nil, fmt.Errorf("%w: unknown cipher suite", ErrArgument)
	}
	if x.Len() == 0 {
		return nil, errNoWords
	}
	c, err := newIndexCipher(key, suite)
	if err != nil {
		return nil, err
	}
	trits := x.stream()
	if len(trits) > maxTrits {
		return nil, fmt.Errorf("%w: the index is too large to seal", ErrArgument)
	}
	count := len(trits)
	if err := c.encrypt(trits, nonce); err != nil {
		return nil, err
	}
	file := make([]byte, 0, headerBytes+packedBytes(count)+suite.TagBytes)
	file = append(file, 'S', 'F', 'I', version, suite.ID)
	file = binary.BigEndian.AppendUint32(file, uint32(x.Len())) // #nosec G115 -- at most MaxWords
	file = binary.BigEndian.AppendUint32(file, uint32(count))   // #nosec G115 -- at most maxTrits
	file = append(file, nonce...)
	file = appendPacked(file, trits)
	return append(file, c.tag(file)...), nil
}

// stream writes every field of the plain stroke stream.
func (x *Index) stream() []uint8 {
	languages := slices.Compact(slices.Sorted(slices.Values(x.languages)))
	alphabet := make([]rune, 0, len(x.letters))
	for _, l := range x.letters {
		alphabet = append(alphabet, l.character)
	}
	slices.Sort(alphabet)
	alphabet = slices.Compact(alphabet)

	out := appendTrits(nil, len(languages)-1, languageCountTrits)
	languageAt := map[string]int{}
	for i, code := range languages {
		languageAt[code] = i
		out = appendTrits(out, len(code)-2, 1)
		for _, c := range []byte(code) {
			out = appendTrits(out, int(c-'a'), letterTrits)
		}
	}
	out = appendTrits(out, len(alphabet)-1, alphabetCountTrits)
	for _, r := range alphabet {
		out = appendTrits(out, int(r), strokes)
	}

	numbers := make([]int, len(x.letters)) // each letter's number in the file
	for i, l := range x.letters {
		numbers[i], _ = slices.BinarySearch(alphabet, l.character)
	}
	languageWidth, width := widthFor(len(languages)), widthFor(len(alphabet))
	for i, language := range x.languages {
		w := x.word(i)
		out = appendTrits(out, languageAt[language], languageWidth)
		out = appendTrits(out, len(w)-1, lengthTrits)
		for _, p := range w {
			out = appendTrits(out, numbers[p], width)
		}
	}
	return out
}
