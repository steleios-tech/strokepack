package sfi

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// MaxWordListBytes is the largest word list. Check a file's size against it
// before reading the file into memory.
const MaxWordListBytes = 512 << 20

// ParseWordList reads UTF-8 text with one word per line, or a word, a tab and
// its language. language is for lines that name none. Empty lines are ignored.
// tooLong counts the words left out because they have over MaxWordLength
// characters. Any other bad line is an error that gives its number.
func ParseWordList(text []byte, language string) (entries []Entry, tooLong int, err error) {
	if !utf8.Valid(text) {
		return nil, 0, fmt.Errorf("%w: word list is not valid UTF-8", ErrArgument)
	}
	number := 0
	for line := range strings.SplitSeq(strings.TrimPrefix(string(text), "\ufeff"), "\n") {
		number++
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		e := Entry{fields[0], language}
		if len(fields) > 1 {
			e.Language = fields[1]
		}
		if utf8.RuneCountInString(e.Word) > MaxWordLength {
			tooLong++
			continue
		}
		_, err := WordPlanes(e.Word, e.Language)
		if len(fields) > 2 {
			err = fmt.Errorf("%w: too many tabs", ErrArgument)
		}
		if err != nil {
			return nil, 0, fmt.Errorf("word list line %d: %w", number, err)
		}
		entries = append(entries, e)
	}
	return entries, tooLong, nil
}
