// Command sfi builds and searches sealed word indexes.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"strokepack/sfi"
)

const usage = `usage (INDEX_KEY_FILE names the key file):
  sfi build <out.sfi> <words.txt> [language] [--sha512]
                                  one word per line, or word<TAB>language
  sfi search <in.sfi> <word> [language] [limit]
  sfi typed <in.sfi> <word> [language] [limit]
                                  finds mistyped words
  sfi info <in.sfi>               needs no key
`

func main() {
	os.Exit(run(os.Args[1:], os.Getenv("INDEX_KEY_FILE"), os.Stdout, os.Stderr))
}

// run returns the exit code: 1 for an error, 2 for wrong usage.
func run(args []string, keyPath string, stdout, stderr io.Writer) int {
	out := bufio.NewWriter(stdout)
	var err error
	suite := sfi.SHA384
	if n := len(args); n > 0 && args[0] == "build" && args[n-1] == "--sha512" {
		suite, args = sfi.SHA512, args[:n-1]
	}
	switch {
	case (len(args) == 3 || len(args) == 4) && args[0] == "build":
		err = build(out, stderr, keyPath, args[1], args[2], args[3:], suite)
	case len(args) >= 3 && len(args) <= 5 && (args[0] == "search" || args[0] == "typed"):
		err = search(out, keyPath, args[0] == "typed", args[1], args[2], args[3:])
	case len(args) == 2 && args[0] == "info":
		err = info(out, args[1])
	default:
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	if err = errors.Join(err, out.Flush()); err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func readKey(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("set INDEX_KEY_FILE to the key file")
	}
	file, err := read(path, sfi.MaxKeyFileBytes)
	if err != nil {
		return nil, err
	}
	return sfi.ParseKeyFile(file)
}

func build(out, warnings io.Writer, keyPath, path, list string, rest []string, suite sfi.Suite) error {
	language := "en"
	if len(rest) > 0 {
		language = rest[0]
	}
	// The cheap checks first: a wrong setup should fail before the slow work.
	if !strings.HasSuffix(path, ".sfi") {
		return errors.New("index files must end in .sfi")
	}
	key, err := readKey(keyPath)
	if err != nil {
		return err
	}
	text, err := read(list, sfi.MaxWordListBytes)
	if err != nil {
		return err
	}
	entries, tooLong, err := sfi.ParseWordList(text, language)
	if err != nil {
		return err
	}
	index, err := sfi.Build(entries)
	if err != nil {
		return err
	}
	file, err := sfi.Seal(index, key, suite)
	if err != nil {
		return err
	}
	if err := replace(path, file); err != nil {
		return err
	}
	if tooLong > 0 {
		_, _ = fmt.Fprintf(warnings, "warning: left out %d words of over %d characters\n", tooLong, sfi.MaxWordLength)
	}
	return printInfo(out, file)
}

// replace writes a new file beside the target, flushes it to disk and renames
// it into place, so a crash leaves the old file or the new one, never half.
func replace(path string, data []byte) (err error) {
	// CreateTemp makes a new file that only its owner can read.
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(f.Name()) // the first error matters more
		}
	}()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func search(out io.Writer, keyPath string, typed bool, path, word string, rest []string) error {
	language, limit := "en", 10
	if len(rest) > 0 {
		language = rest[0]
	}
	if len(rest) > 1 {
		n, err := strconv.Atoi(rest[1])
		if err != nil {
			return errors.New("limit must be a whole number")
		}
		limit = n
	}
	key, err := readKey(keyPath)
	if err != nil {
		return err
	}
	file, err := read(path, sfi.MaxFileBytes)
	if err != nil {
		return err
	}
	index, err := sfi.Open(file, key)
	if err != nil {
		return err
	}
	if typed {
		found, err := index.SearchTyped(word, language, limit)
		if err != nil {
			return err
		}
		for _, m := range found {
			if _, err := fmt.Fprintf(out, "%d\t%s\t%s\n", m.Mistakes, m.Word, m.Language); err != nil {
				return err
			}
		}
		return nil
	}
	found, err := index.Search(word, language, limit)
	if err != nil {
		return err
	}
	for _, m := range found {
		if _, err := fmt.Fprintf(out, "%.4f\t%s\t%s\n", m.Cosine, m.Word, m.Language); err != nil {
			return err
		}
	}
	return nil
}

func info(out io.Writer, path string) error {
	file, err := read(path, sfi.MaxFileBytes)
	if err != nil {
		return err
	}
	return printInfo(out, file)
}

func printInfo(out io.Writer, file []byte) error {
	i, err := sfi.ReadInfo(file)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"suite": i.Suite.Name, "words": i.Words, "trits": i.Trits, "bytes": len(file),
	})
}

// read stops at limit bytes, so a huge file cannot fill the memory.
func read(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- the user names the file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // opened only for reading
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("file is too large")
	}
	return data, nil
}
