// Package keyfile parses SFI / strokepack key files (spec §5).
package keyfile

import (
	"bytes"
	"encoding/hex"

	"lang/sfi/sfierr"
)

// MaxFileBytes bounds what Parse looks at before anything else.
const MaxFileBytes = 128

// KeyBytes is the master key size.
const KeyBytes = 32

// Parse decodes exactly 64 hex characters, optionally followed by one "\n"
// or "\r\n", into the 32-byte master key.
func Parse(text []byte) ([]byte, error) {
	bad := sfierr.New(sfierr.ErrKeyFile, "")
	if len(text) > MaxFileBytes {
		return nil, bad
	}
	if bytes.HasSuffix(text, []byte("\r\n")) {
		text = text[:len(text)-2]
	} else if bytes.HasSuffix(text, []byte("\n")) {
		text = text[:len(text)-1]
	}
	if len(text) != 2*KeyBytes {
		return nil, bad
	}
	for _, c := range text {
		if !isHex(c) {
			return nil, bad
		}
	}
	key := make([]byte, KeyBytes)
	if _, err := hex.Decode(key, text); err != nil {
		return nil, bad
	}
	return key, nil
}

func isHex(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}
