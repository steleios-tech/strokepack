// Package trits packs trits into bytes and splits code points into strokes
// (spec §1 and §4).
package trits

import "lang/sfi/sfierr"

const (
	// PerByte trits are packed into one byte.
	PerByte = 5
	// ByteLimit: every packed byte is below this value (3^5).
	ByteLimit = 243
	// Strokes per code point (3^13 > 0x10FFFF).
	Strokes = 13
)

var table [ByteLimit][PerByte]uint8

func init() {
	for b := 0; b < ByteLimit; b++ {
		v := b
		for i := PerByte - 1; i >= 0; i-- {
			table[b][i] = uint8(v % 3)
			v /= 3
		}
	}
}

// OfByte returns the 5 trits of a packed byte, most significant first.
// ok is false for bytes >= 243.
func OfByte(b byte) (t [PerByte]uint8, ok bool) {
	if b >= ByteLimit {
		return t, false
	}
	return table[b], true
}

// PackedLen is ceil(count / 5).
func PackedLen(count uint64) uint64 { return (count + PerByte - 1) / PerByte }

// Unpack reverses §4: data must be exactly ceil(count/5) bytes, every byte
// < 243 and every padding trit 0.
func Unpack(data []byte, count int) ([]uint8, error) {
	if count < 0 || uint64(len(data)) != PackedLen(uint64(count)) {
		return nil, sfierr.New(sfierr.ErrStream, "packed length does not match the trit count")
	}
	out := make([]uint8, len(data)*PerByte)
	for i, b := range data {
		t, ok := OfByte(b)
		if !ok {
			return nil, sfierr.New(sfierr.ErrStream, "byte is not a packed trit group")
		}
		copy(out[i*PerByte:], t[:])
	}
	for _, t := range out[count:] {
		if t != 0 {
			return nil, sfierr.New(sfierr.ErrStream, "non-zero padding after the last trit")
		}
	}
	return out[:count], nil
}

// StrokeDigits writes a code point as 13 trits, most significant first.
func StrokeDigits(cp rune) [Strokes]uint8 {
	var d [Strokes]uint8
	v := uint32(cp)
	for i := Strokes - 1; i >= 0; i-- {
		d[i] = uint8(v % 3)
		v /= 3
	}
	return d
}
