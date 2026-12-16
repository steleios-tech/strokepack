// Package sfi builds, opens and searches sealed word indexes (SFI version 3,
// docs/index-format.md).
//
// Open checks the header, then the tag in constant time, and only then
// decrypts. Every decrypted field is validated too. Searches rank words
// exactly as the TypeScript, Rust and Python libraries do.
package sfi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

// Classes of failure, for errors.Is. No error ever holds key material.
var (
	// ErrKeyFile means the file is not 64 hex characters and at most one line ending.
	ErrKeyFile = errors.New("key file must hold 64 hex characters")
	// ErrNotIndex means the header, which is visible without the key, is wrong.
	ErrNotIndex = errors.New("not a sealed index")
	// ErrDamaged means the tag does not match. A wrong key looks the same.
	ErrDamaged = errors.New("wrong key or damaged index file")
	// ErrContents means a faulty writer: the tag is right but the contents are not.
	ErrContents = errors.New("index file")
	// ErrArgument means a bad key size, query, language or limit.
	ErrArgument = errors.New("invalid argument")
)

const (
	version     = 3
	nonceBytes  = 12
	headerBytes = 25
	// MaxWords is the most words in one index.
	MaxWords = 5_000_000
	maxTrits = 1_000_000_000
	// MaxFileBytes is the largest valid file. Check a file's size against it
	// before reading the file into memory.
	MaxFileBytes = headerBytes + maxTrits/tritsPerByte + 64

	languageCountTrits = 4
	letterTrits        = 3
	alphabetCountTrits = 11
	lengthTrits        = 3
)

// Info is what anyone can see without the key. ReadInfo verifies none of it.
type Info struct {
	Suite Suite
	Words int
	Trits int
}

func notIndex(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNotIndex, fmt.Sprintf(format, args...))
}

func badContents(reason string) error {
	return fmt.Errorf("%w: %s", ErrContents, reason)
}

// ReadInfo reads the header without a key.
func ReadInfo(file []byte) (Info, error) {
	if len(file) < headerBytes {
		return Info{}, notIndex("too short")
	}
	if string(file[:3]) != "SFI" {
		return Info{}, notIndex("wrong magic")
	}
	if file[3] != version {
		return Info{}, notIndex("unsupported version %d", file[3])
	}
	suite, ok := suiteByID(file[4])
	if !ok {
		return Info{}, notIndex("unknown cipher suite %d", file[4])
	}
	words := binary.BigEndian.Uint32(file[5:])
	if words < 1 || words > MaxWords {
		return Info{}, notIndex("bad word count")
	}
	trits := binary.BigEndian.Uint32(file[9:])
	if trits > maxTrits {
		return Info{}, notIndex("stroke stream too long")
	}
	if len(file) != headerBytes+packedBytes(int(trits))+suite.TagBytes {
		return Info{}, notIndex("length does not match the header")
	}
	return Info{Suite: suite, Words: int(words), Trits: int(trits)}, nil
}

// Open checks, decrypts and validates a sealed index. The key comes from
// ParseKeyFile.
func Open(file, key []byte) (*Index, error) {
	info, err := ReadInfo(file)
	if err != nil {
		return nil, err
	}
	c, err := newIndexCipher(key, info.Suite)
	if err != nil {
		return nil, err
	}
	end := len(file) - info.Suite.TagBytes
	if !c.verify(file[:end], file[end:]) {
		return nil, ErrDamaged
	}
	trits, err := unpackTrits(file[headerBytes:end], info.Trits)
	if err != nil {
		return nil, err
	}
	if err := c.decrypt(trits, file[headerBytes-nonceBytes:headerBytes]); err != nil {
		return nil, err
	}
	return readStream(trits, info.Words)
}

// readStream checks every field: a good tag proves who wrote the stream, not
// that it is right.
func readStream(trits []uint8, words int) (*Index, error) {
	in := &tritReader{trits: trits}
	languages, err := readLanguages(in)
	if err != nil {
		return nil, err
	}
	alphabet, err := readAlphabet(in)
	if err != nil {
		return nil, err
	}
	languageWidth, width := widthFor(len(languages)), widthFor(len(alphabet))

	// A word takes at least 3 strokes, so a false count reserves little.
	b := newBuilder(min(words, len(trits)/lengthTrits))
	word := make([]rune, 0, MaxWordLength)
	for range words {
		language := in.read(languageWidth)
		length := in.read(lengthTrits) + 1
		switch {
		case in.short:
			return nil, errEndsEarly
		case language >= len(languages):
			return nil, badContents("bad language number")
		case length > MaxWordLength:
			return nil, badContents("word is too long")
		}
		word = word[:0]
		for range length {
			at := in.read(width)
			if in.short {
				return nil, errEndsEarly
			}
			if at >= len(alphabet) {
				return nil, badContents("bad character number")
			}
			word = append(word, alphabet[at])
		}
		if err := b.add(word, languages[language]); err != nil {
			return nil, err
		}
	}
	if len(in.trits) != 0 {
		return nil, badContents("strokes left over")
	}
	b.index.makeBlocks()
	return &b.index, nil
}

func readLanguages(in *tritReader) ([]string, error) {
	count := in.read(languageCountTrits) + 1
	var languages []string
	for range count {
		length := in.read(1) + 2
		if length > 3 {
			return nil, badContents("bad language code")
		}
		code := make([]byte, length)
		for i := range code {
			letter := in.read(letterTrits)
			if letter > 25 {
				return nil, badContents("bad language code")
			}
			code[i] = "abcdefghijklmnopqrstuvwxyz"[letter]
		}
		if in.short {
			return nil, errEndsEarly
		}
		if n := len(languages); n > 0 && string(code) <= languages[n-1] {
			return nil, badContents("languages are not in order")
		}
		languages = append(languages, string(code))
	}
	return languages, nil
}

func readAlphabet(in *tritReader) ([]rune, error) {
	count := in.read(alphabetCountTrits) + 1
	if count > maxLetters {
		return nil, badContents("too many characters")
	}
	var alphabet []rune
	previous := rune(-1)
	for range count {
		r := rune(in.read(strokes)) // #nosec G115 -- 13 trits: below 2^21
		if in.short {
			return nil, errEndsEarly
		}
		// ValidRune refuses surrogates and anything past U+10FFFF.
		if !utf8.ValidRune(r) || r <= previous {
			return nil, badContents("bad character list")
		}
		alphabet = append(alphabet, r)
		previous = r
	}
	return alphabet, nil
}
