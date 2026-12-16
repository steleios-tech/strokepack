package sfi

import "fmt"

const (
	strokes      = 13 // per character: 3^13 > 0x10FFFF
	tritsPerByte = 5
	byteStates   = 243 // 3^5: a packed byte is always below this
)

var errEndsEarly = badContents("stroke stream ends early")

func packedBytes(trits int) int { return (trits + tritsPerByte - 1) / tritsPerByte }

// byteTrits gives the 5 trits of a byte below 243, most significant first.
func byteTrits(b byte) [tritsPerByte]uint8 {
	return [tritsPerByte]uint8{b / 81 % 3, b / 27 % 3, b / 9 % 3, b / 3 % 3, b % 3}
}

// widthFor is the fewest trits that can number count things.
func widthFor(count int) int {
	width := 0
	for states := 1; states < count; states *= 3 {
		width++
	}
	return width
}

// appendTrits adds a number as exactly width trits, most significant first.
func appendTrits(out []uint8, value, width int) []uint8 {
	start := len(out)
	for range width {
		out = append(out, 0)
	}
	for i := len(out) - 1; i >= start; i-- {
		out[i] = uint8(value % 3) // #nosec G115 -- 0 to 2
		value /= 3
	}
	return out
}

// appendPacked adds trits five to a byte; 0s fill the last group.
func appendPacked(out []byte, trits []uint8) []byte {
	for at := 0; at < len(trits); at += tritsPerByte {
		b := byte(0)
		for i := at; i < at+tritsPerByte; i++ {
			b *= 3
			if i < len(trits) {
				b += trits[i]
			}
		}
		out = append(out, b)
	}
	return out
}

// unpackTrits refuses bytes of 243 or more and padding that is not 0.
func unpackTrits(packed []byte, count int) ([]uint8, error) {
	if len(packed) != packedBytes(count) {
		return nil, fmt.Errorf("%w: packed length does not match the trit count", ErrArgument)
	}
	out := make([]uint8, 0, len(packed)*tritsPerByte)
	for _, b := range packed {
		if b >= byteStates {
			return nil, badContents("a byte is not a packed trit group")
		}
		t := byteTrits(b)
		out = append(out, t[:]...)
	}
	for _, t := range out[count:] {
		if t != 0 {
			return nil, badContents("padding is not zero")
		}
	}
	return out[:count], nil
}

// tritReader reads fixed-width base-3 numbers. Past the end it returns 0 and
// sets short, which callers must check before they use a value.
type tritReader struct {
	trits []uint8
	short bool
}

func (r *tritReader) read(width int) int {
	if width > len(r.trits) {
		r.trits, r.short = nil, true
		return 0
	}
	v := 0
	for _, t := range r.trits[:width] {
		v = v*3 + int(t)
	}
	r.trits = r.trits[width:]
	return v
}
