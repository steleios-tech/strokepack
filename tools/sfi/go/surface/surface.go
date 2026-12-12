// Package surface is the SFI surface cipher (spec §5): HKDF sub-keys, the
// suite keystreams turned into trits by rejection sampling, the trit-wise
// decryption and the HMAC tag (SHA-256, SHA-384 or SHA-512 by suite).
package surface

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	_ "crypto/sha256" // registers crypto.SHA256
	_ "crypto/sha512" // registers crypto.SHA384 and crypto.SHA512

	"golang.org/x/crypto/chacha20"

	"lang/sfi/sfierr"
	"lang/sfi/trits"
)

const (
	// KDFLabel prefixes every HKDF info string.
	KDFLabel = "lang-sphere/surface-cipher/v2"
	// KeyBytes is the size of the master key and of each sub-key.
	KeyBytes = 32
	// NonceBytes is the nonce size of every suite.
	NonceBytes = 12
	// MaxTagBytes is the longest tag of any suite (HMAC-SHA512).
	MaxTagBytes = 64
	// maxBlocks: both suites stop at 2^32 blocks per nonce.
	maxBlocks = uint64(1) << 32
	chunk     = 4096
)

// SuiteID is the cipher suite byte of the file header.
type SuiteID uint8

// Known suites. Ids are never reused.
const (
	AES256CTR       SuiteID = 1
	ChaCha20        SuiteID = 2
	AES256CTRSHA384 SuiteID = 3
	AES256CTRSHA512 SuiteID = 4
)

// Suite names a cipher suite: its keystream, its hash (HKDF and HMAC), its
// tag length (the full HMAC output) and the HKDF label of its MAC key.
type Suite struct {
	ID       SuiteID
	Name     string
	Hash     crypto.Hash
	TagBytes int
	MacLabel string
}

var suites = []Suite{
	{AES256CTR, "aes-256-ctr", crypto.SHA256, 32, "mac"},
	{ChaCha20, "chacha20", crypto.SHA256, 32, "mac"},
	{AES256CTRSHA384, "aes-256-ctr-sha384", crypto.SHA384, 48, "mac/aes-256-ctr-sha384"},
	{AES256CTRSHA512, "aes-256-ctr-sha512", crypto.SHA512, 64, "mac/aes-256-ctr-sha512"},
}

const suiteNames = "aes-256-ctr, chacha20, aes-256-ctr-sha384, aes-256-ctr-sha512"

// Suites lists every supported suite in id order.
func Suites() []Suite { return append([]Suite(nil), suites...) }

// SuiteByID finds a suite by its header byte.
func SuiteByID(id uint8) (Suite, bool) {
	for _, s := range suites {
		if uint8(s.ID) == id {
			return s, true
		}
	}
	return Suite{}, false
}

// SuiteByName finds a suite by name.
func SuiteByName(name string) (Suite, bool) {
	for _, s := range suites {
		if s.Name == name {
			return s, true
		}
	}
	return Suite{}, false
}

func (s Suite) blockBytes() uint64 {
	if s.ID == ChaCha20 {
		return 64 // ChaCha20 block
	}
	return aes.BlockSize
}

// newStream returns the raw keystream generator of a suite.
func newStream(s Suite, encKey, nonce []byte) (cipher.Stream, error) {
	if len(encKey) != KeyBytes {
		return nil, sfierr.New(sfierr.ErrArgument, "key must be 32 bytes")
	}
	if len(nonce) != NonceBytes {
		return nil, sfierr.New(sfierr.ErrArgument, "nonce must be 12 bytes")
	}
	switch s.ID {
	case AES256CTR, AES256CTRSHA384, AES256CTRSHA512:
		block, err := aes.NewCipher(encKey)
		if err != nil {
			return nil, sfierr.New(sfierr.ErrArgument, "bad AES key")
		}
		iv := make([]byte, aes.BlockSize) // nonce || 00000000, big-endian counter
		copy(iv, nonce)
		return cipher.NewCTR(block, iv), nil
	case ChaCha20:
		// RFC 8439, 96-bit nonce, block counter starts at 0.
		c, err := chacha20.NewUnauthenticatedCipher(encKey, nonce)
		if err != nil {
			return nil, sfierr.New(sfierr.ErrArgument, "bad ChaCha20 key or nonce")
		}
		return c, nil
	}
	return nil, sfierr.New(sfierr.ErrArgument, "unknown cipher suite")
}

// RawKeystream returns the first n keystream bytes of a suite (the
// encryption of n zero bytes). For conformance checks.
func RawKeystream(s Suite, encKey, nonce []byte, n int) ([]byte, error) {
	if n < 0 || uint64(n) > maxBlocks*s.blockBytes() {
		return nil, sfierr.New(sfierr.ErrArgument, "keystream length out of range")
	}
	st, err := newStream(s, encKey, nonce)
	if err != nil {
		return nil, err
	}
	out := make([]byte, n)
	st.XORKeyStream(out, out)
	return out, nil
}

// Cipher holds the sub-keys derived from one master key for one suite.
type Cipher struct {
	suite  Suite
	encKey []byte
	macKey []byte
}

// New derives encKey (32 bytes) and macKey (TagBytes) for a suite: HKDF
// with the suite's hash and an empty salt.
func New(key []byte, s Suite) (*Cipher, error) {
	if len(key) != KeyBytes {
		return nil, sfierr.New(sfierr.ErrArgument, "key must be 32 bytes")
	}
	if known, ok := SuiteByID(uint8(s.ID)); !ok || known != s {
		return nil, sfierr.New(sfierr.ErrArgument, "cipher must be one of: "+suiteNames)
	}
	enc, err := hkdf.Key(s.Hash.New, key, nil, KDFLabel+"/enc/"+s.Name, KeyBytes)
	if err != nil {
		return nil, sfierr.New(sfierr.ErrArgument, "key derivation failed")
	}
	mac, err := hkdf.Key(s.Hash.New, key, nil, KDFLabel+"/"+s.MacLabel, s.TagBytes)
	if err != nil {
		return nil, sfierr.New(sfierr.ErrArgument, "key derivation failed")
	}
	return &Cipher{suite: s, encKey: enc, macKey: mac}, nil
}

// NewByName is New with the suite given by name.
func NewByName(key []byte, name string) (*Cipher, error) {
	s, ok := SuiteByName(name)
	if !ok {
		return nil, sfierr.New(sfierr.ErrArgument, "cipher must be one of: "+suiteNames)
	}
	return New(key, s)
}

// Suite returns the cipher's suite.
func (c *Cipher) Suite() Suite { return c.suite }

// EncKey returns a copy of the encryption sub-key.
func (c *Cipher) EncKey() []byte { return append([]byte(nil), c.encKey...) }

// MacKey returns a copy of the MAC sub-key.
func (c *Cipher) MacKey() []byte { return append([]byte(nil), c.macKey...) }

// tritSource turns keystream bytes into trits: bytes >= 243 are skipped,
// every other byte gives 5 trits.
type tritSource struct {
	stream cipher.Stream
	limit  uint64 // keystream bytes allowed for this nonce
	used   uint64
	buf    [chunk]byte
	bufPos int
	bufLen int
	pend   [trits.PerByte]uint8
	pendAt int
}

func (c *Cipher) newSource(nonce []byte) (*tritSource, error) {
	st, err := newStream(c.suite, c.encKey, nonce)
	if err != nil {
		return nil, err
	}
	return &tritSource{stream: st, limit: maxBlocks * c.suite.blockBytes(), pendAt: trits.PerByte}, nil
}

func (s *tritSource) next() (uint8, error) {
	for s.pendAt == trits.PerByte {
		if s.bufPos == s.bufLen {
			if s.used+chunk > s.limit {
				return 0, sfierr.New(sfierr.ErrArgument, "keystream exhausted for this nonce")
			}
			clear(s.buf[:])
			s.stream.XORKeyStream(s.buf[:], s.buf[:])
			s.used += chunk
			s.bufPos, s.bufLen = 0, chunk
		}
		b := s.buf[s.bufPos]
		s.bufPos++
		if t, ok := trits.OfByte(b); ok { // rejection sampling keeps trits uniform
			s.pend, s.pendAt = t, 0
		}
	}
	t := s.pend[s.pendAt]
	s.pendAt++
	return t, nil
}

// Keystream returns the first count keystream trits for a nonce.
func (c *Cipher) Keystream(nonce []byte, count int) ([]uint8, error) {
	if count < 0 {
		return nil, sfierr.New(sfierr.ErrArgument, "count must not be negative")
	}
	src, err := c.newSource(nonce)
	if err != nil {
		return nil, err
	}
	out := make([]uint8, count)
	for i := range out {
		if out[i], err = src.next(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// DecryptInPlace computes p[i] = (c[i] - k[i]) mod 3 over the slice.
func (c *Cipher) DecryptInPlace(ct []uint8, nonce []byte) error {
	src, err := c.newSource(nonce)
	if err != nil {
		return err
	}
	for i, x := range ct {
		if x > 2 {
			return sfierr.New(sfierr.ErrArgument, "not a trit")
		}
		k, err := src.next()
		if err != nil {
			return err
		}
		ct[i] = (x + 3 - k) % 3
	}
	return nil
}

// Tag is HMAC(macKey, data) with the suite's hash, never truncated.
func (c *Cipher) Tag(data []byte) []byte {
	m := hmac.New(c.suite.Hash.New, c.macKey)
	m.Write(data)
	return m.Sum(nil)
}

// Verify checks the tag in constant time.
func (c *Cipher) Verify(data, tag []byte) bool {
	return len(tag) == c.suite.TagBytes && hmac.Equal(c.Tag(data), tag)
}
