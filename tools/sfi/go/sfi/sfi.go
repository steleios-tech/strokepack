// Package sfi opens Sealed Flat Index (SFI v2) files: docs/sfi/README.md.
//
// Order of checks: header bounds, then the HMAC-SHA256 tag in constant
// time, then decryption in memory, then full validation of the decrypted
// stroke stream. Every failure after the header is reported as
// sfierr.ErrDamaged with the single message "wrong key or damaged index
// file".
package sfi

import (
	"encoding/binary"
	"fmt"

	"lang/sfi/flat"
	"lang/sfi/sfierr"
	"lang/sfi/surface"
	"lang/sfi/trits"
)

const (
	// Version is the only file version read.
	Version = 2
	fixed   = 6 // magic, version, suite, lang length
	// MaxTrits bounds the stroke stream before any allocation.
	MaxTrits      = 5 + flat.MaxAlphabet*trits.Strokes + flat.MaxWords*(3+flat.MaxWordLength*5)
	alphabetTrits = 5
	lengthTrits   = 3
	positionTrits = 5
	minWordTrits  = lengthTrits + positionTrits
)

var magic = [3]byte{'S', 'F', 'I'}

// File is an opened index.
type File struct {
	Suite    surface.Suite
	Language string
	Index    *flat.Index
}

func header(format string, args ...any) error {
	return sfierr.New(sfierr.ErrHeader, fmt.Sprintf(format, args...))
}

func damaged(detail string) error { return sfierr.New(sfierr.ErrDamaged, detail) }

// Open verifies, decrypts and validates a whole SFI file held in memory.
func Open(data, key []byte) (*File, error) {
	if len(key) != surface.KeyBytes {
		return nil, sfierr.New(sfierr.ErrArgument, "key must be 32 bytes")
	}
	if len(data) < fixed || [3]byte(data[:3]) != magic {
		return nil, header("wrong magic")
	}
	if data[3] != Version {
		return nil, header("unknown version %d", data[3])
	}
	suite, ok := surface.SuiteByID(data[4])
	if !ok {
		return nil, header("unknown cipher suite %d", data[4])
	}
	langLen := int(data[5])
	if langLen < 2 || langLen > 3 {
		return nil, header("bad language")
	}
	hdr := fixed + langLen + 8 + surface.NonceBytes
	if len(data) < hdr+suite.TagBytes {
		return nil, header("too short")
	}
	lang := data[fixed : fixed+langLen]
	for _, c := range lang {
		if c < 'a' || c > 'z' {
			return nil, header("bad language")
		}
	}
	at := fixed + langLen
	words := binary.BigEndian.Uint32(data[at:])
	count := binary.BigEndian.Uint32(data[at+4:])
	if words < 1 || words > flat.MaxWords {
		return nil, header("bad word count")
	}
	if uint64(count) > MaxTrits {
		return nil, header("stroke stream too long")
	}
	if uint64(len(data)) != uint64(hdr)+trits.PackedLen(uint64(count))+uint64(suite.TagBytes) {
		return nil, header("length does not match the header")
	}
	nonce := data[at+8 : at+8+surface.NonceBytes]

	c, err := surface.New(key, suite)
	if err != nil {
		return nil, err
	}
	body, tag := data[:len(data)-suite.TagBytes], data[len(data)-suite.TagBytes:]
	if !c.Verify(body, tag) {
		return nil, damaged("tag mismatch")
	}
	plain, err := trits.Unpack(body[hdr:], int(count))
	if err != nil {
		return nil, sfierr.Damaged(err)
	}
	if err := c.DecryptInPlace(plain, nonce); err != nil {
		return nil, sfierr.Damaged(err)
	}
	ix, err := parseStream(plain, int(words))
	if err != nil {
		return nil, sfierr.Damaged(err)
	}
	return &File{Suite: suite, Language: string(lang), Index: ix}, nil
}

type reader struct {
	t   []uint8
	pos int
}

func (r *reader) read(width int) (int, error) {
	if width > len(r.t)-r.pos {
		return 0, damaged("trit stream ends early")
	}
	v := 0
	for _, t := range r.t[r.pos : r.pos+width] {
		v = v*3 + int(t)
	}
	r.pos += width
	return v, nil
}

// parseStream decodes the plain stroke stream (§3) and validates it in full.
func parseStream(plain []uint8, words int) (*flat.Index, error) {
	r := &reader{t: plain}
	n, err := r.read(alphabetTrits)
	if err != nil {
		return nil, err
	}
	alphabet := make([]rune, n+1)
	for i := range alphabet {
		cp, err := r.read(trits.Strokes)
		if err != nil {
			return nil, err
		}
		alphabet[i] = rune(cp)
	}
	// Never allocate more words than the stream could hold.
	capWords := min(words, (len(plain)-r.pos)/minWordTrits+1)
	out := make([][]uint8, 0, capWords)
	for range words {
		l, err := r.read(lengthTrits)
		if err != nil {
			return nil, err
		}
		if l+1 > flat.MaxWordLength {
			return nil, damaged("word longer than 24")
		}
		w := make([]uint8, l+1)
		for k := range w {
			p, err := r.read(positionTrits)
			if err != nil {
				return nil, err
			}
			w[k] = uint8(p) // < 243 by construction (5 trits)
		}
		out = append(out, w)
	}
	if r.pos != len(plain) {
		return nil, damaged("index stream has trailing strokes")
	}
	return flat.New(alphabet, out)
}
