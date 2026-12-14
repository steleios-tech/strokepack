// Package vectors loads docs/sfi/vectors.json for the conformance tests.
package vectors

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Suite is one cipher suite's vectors.
type Suite struct {
	Name           string `json:"name"`
	ID             uint8  `json:"id"`
	Hash           string `json:"hash"`
	TagBytes       int    `json:"tagBytes"`
	EncKey         string `json:"encKey"`
	MacKey         string `json:"macKey"`
	KeystreamBytes string `json:"keystreamBytes"`
	Keystream      string `json:"keystream"`
	File           string `json:"file"`
}

// Result is one ranked word.
type Result struct {
	Word string `json:"word"`
	M    int    `json:"m"`
	A    int    `json:"a"`
}

// Query is one search and its full ranking.
type Query struct {
	Query string   `json:"query"`
	Top   []Result `json:"top"`
}

// PlaneFile is one plane index sealed with one cipher suite.
type PlaneFile struct {
	Suite string `json:"suite"`
	File  string `json:"file"`
}

// Plane is a small index on a non-Latin language plane.
type Plane struct {
	Language string      `json:"language"`
	Words    []string    `json:"words"`
	Alphabet []rune      `json:"alphabet"`
	Files    []PlaneFile `json:"files"`
	Queries  []Query     `json:"queries"`
}

// Vectors is the whole file.
type Vectors struct {
	KDFLabel string    `json:"kdfLabel"`
	Key      string    `json:"key"`
	Nonce    string    `json:"nonce"`
	MacKey   string    `json:"macKey"`
	Language string    `json:"language"`
	Words    []string  `json:"words"`
	Alphabet []rune    `json:"alphabet"`
	Suites   []Suite   `json:"suites"`
	Queries  []Query   `json:"queries"`
	Planes   []Plane   `json:"planes"`
	KeyFiles []KeyFile `json:"keyFiles"`
}

// KeyFile is one key-file case: the file's bytes in hex, and the key it
// decodes to, or nil when every reader must refuse it.
type KeyFile struct {
	Name string  `json:"name"`
	File string  `json:"file"`
	Key  *string `json:"key"`
}

// Path is docs/sfi/vectors.json, found from this source file.
func Path() string {
	_, file, _, _ := runtime.Caller(0)
	// .../tools/sfi/go/internal/vectors/vectors.go -> repository root
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "..", "docs", "sfi", "vectors.json")
}

// Load reads and decodes the vectors, failing the test on any error.
func Load(t testing.TB) *Vectors {
	t.Helper()
	raw, err := os.ReadFile(Path())
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v Vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return &v
}

// Hex decodes a hex string, failing the test on error.
func Hex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex in vectors: %v", err)
	}
	return b
}
