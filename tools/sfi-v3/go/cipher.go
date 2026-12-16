package sfi

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"strings"
)

const (
	// KeyBytes is the size of the master key.
	KeyBytes = 32
	// MaxKeyFileBytes is the largest key file worth reading.
	MaxKeyFileBytes = 128

	kdfLabel = "strokepack/index/v3"
	chunk    = 64 * 1024
)

// Suite is AES-256-CTR with HKDF and HMAC over one of two hashes. Ids 1 and 2
// belong to format version 2.
type Suite struct {
	ID   uint8
	Name string
	// TagBytes is the full HMAC output, never truncated.
	TagBytes int
}

// The two suites. SHA384 is the usual choice.
var (
	SHA384 = Suite{3, "aes-256-ctr-sha384", sha512.Size384}
	SHA512 = Suite{4, "aes-256-ctr-sha512", sha512.Size}
)

func suiteByID(id uint8) (Suite, bool) {
	for _, s := range []Suite{SHA384, SHA512} {
		if s.ID == id {
			return s, true
		}
	}
	return Suite{}, false
}

func (s Suite) hash() func() hash.Hash {
	if s == SHA384 {
		return sha512.New384
	}
	return sha512.New
}

// ParseKeyFile reads exactly 64 ASCII hex characters, then at most one line
// ending, into the master key.
func ParseKeyFile(data []byte) ([]byte, error) {
	if len(data) > MaxKeyFileBytes {
		return nil, ErrKeyFile
	}
	text, ended := strings.CutSuffix(string(data), "\n")
	if ended {
		text = strings.TrimSuffix(text, "\r")
	}
	key, err := hex.DecodeString(text) // accepts only 0-9, a-f and A-F
	if err != nil || len(key) != KeyBytes {
		return nil, ErrKeyFile // err could quote the file
	}
	return key, nil
}

// indexCipher holds the two sub-keys of one master key and one suite.
type indexCipher struct {
	suite  Suite
	block  cipher.Block
	macKey []byte
}

func newIndexCipher(key []byte, suite Suite) (*indexCipher, error) {
	if len(key) != KeyBytes {
		return nil, fmt.Errorf("%w: key must be %d bytes", ErrArgument, KeyBytes)
	}
	derive := func(purpose string, length int) ([]byte, error) {
		info := kdfLabel + "/" + purpose + "/" + suite.Name
		return hkdf.Key(suite.hash(), key, nil, info, length)
	}
	encKey, err := derive("enc", KeyBytes)
	if err != nil {
		return nil, fmt.Errorf("derive the encryption key: %w", err)
	}
	macKey, err := derive("mac", suite.TagBytes)
	if err != nil {
		return nil, fmt.Errorf("derive the tag key: %w", err)
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, fmt.Errorf("set up AES: %w", err)
	}
	return &indexCipher{suite: suite, block: block, macKey: macKey}, nil
}

func (c *indexCipher) tag(data []byte) []byte {
	m := hmac.New(c.suite.hash(), c.macKey)
	m.Write(data) // a hash never returns an error
	return m.Sum(nil)
}

// verify checks a full-length tag in constant time.
func (c *indexCipher) verify(data, tag []byte) bool {
	return hmac.Equal(c.tag(data), tag)
}

// encrypt adds the secret strokes mod 3, in place. A nonce must never be used
// twice with one key.
func (c *indexCipher) encrypt(trits []uint8, nonce []byte) error {
	return c.combine(trits, nonce, func(t, k uint8) uint8 { return (t + k) % 3 })
}

// decrypt subtracts the secret strokes mod 3, in place. Call it only after
// verify has succeeded.
func (c *indexCipher) decrypt(trits []uint8, nonce []byte) error {
	return c.combine(trits, nonce, func(t, k uint8) uint8 { return (t + 3 - k) % 3 })
}

func (c *indexCipher) combine(trits []uint8, nonce []byte, op func(t, k uint8) uint8) error {
	if len(nonce) != nonceBytes {
		return fmt.Errorf("%w: nonce must be %d bytes", ErrArgument, nonceBytes)
	}
	counter := make([]byte, aes.BlockSize) // the last 4 bytes count from 0
	copy(counter, nonce)
	stream := cipher.NewCTR(c.block, counter)
	buf := make([]byte, chunk)
	for at := 0; at < len(trits); {
		clear(buf)
		stream.XORKeyStream(buf, buf)
		for _, b := range buf {
			if b >= byteStates {
				continue // skipping these keeps every stroke uniform
			}
			for _, k := range byteTrits(b) {
				if at == len(trits) {
					return nil
				}
				trits[at] = op(trits[at], k)
				at++
			}
		}
	}
	return nil
}
