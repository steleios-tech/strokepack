package keyfile

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"lang/sfi/internal/vectors"
	"lang/sfi/sfierr"
)

func TestParse(t *testing.T) {
	want := bytes.Repeat([]byte{0x07}, 32)
	hex64 := strings.Repeat("07", 32)
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"bare", hex64, true},
		{"lf", hex64 + "\n", true},
		{"crlf", hex64 + "\r\n", true},
		{"upper case", strings.Repeat("0A", 32), true},
		{"empty", "", false},
		{"31 bytes", strings.Repeat("07", 31), false},
		{"33 bytes", strings.Repeat("07", 33), false},
		{"63 chars", hex64[:63], false},
		{"non hex", strings.Repeat("zz", 32), false},
		{"two line endings", hex64 + "\n\n", false},
		{"lone cr", hex64 + "\r", false},
		{"leading space", " " + hex64, false},
		{"trailing space", hex64 + " ", false},
		{"0x prefix", "0x" + hex64[2:], false},
		{"over 128 bytes", hex64 + strings.Repeat("\n", 65), false},
		{"unicode digit", strings.Repeat("٠", 64), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, err := Parse([]byte(tc.in))
			if tc.ok {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if tc.name != "upper case" && !bytes.Equal(key, want) {
					t.Fatalf("key = %x", key)
				}
				if len(key) != 32 {
					t.Fatalf("key length %d", len(key))
				}
				return
			}
			if !errors.Is(err, sfierr.ErrKeyFile) {
				t.Fatalf("want ErrKeyFile, got %v", err)
			}
			if key != nil {
				t.Fatal("key returned with error")
			}
		})
	}
}

// The shared key-file cases in docs/sfi/vectors.json, which every reader
// runs: ASCII hex in either case decodes; lookalikes, Unicode digits, a
// byte order mark or any other byte are refused.
func TestSharedKeyFileVectors(t *testing.T) {
	v := vectors.Load(t)
	if len(v.KeyFiles) < 30 {
		t.Fatalf("only %d key-file cases", len(v.KeyFiles))
	}
	for _, c := range v.KeyFiles {
		key, err := Parse(vectors.Hex(t, c.File))
		switch {
		case c.Key == nil && err == nil:
			t.Errorf("%s: accepted", c.Name)
		case c.Key == nil && !errors.Is(err, sfierr.ErrKeyFile):
			t.Errorf("%s: wrong error %v", c.Name, err)
		case c.Key != nil && err != nil:
			t.Errorf("%s: refused: %v", c.Name, err)
		case c.Key != nil && hex.EncodeToString(key) != *c.Key:
			t.Errorf("%s: decoded %x", c.Name, key)
		}
	}
}
