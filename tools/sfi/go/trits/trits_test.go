package trits

import (
	"errors"
	"testing"

	"lang/sfi/sfierr"
)

func TestOfByte(t *testing.T) {
	tests := []struct {
		b    byte
		want [5]uint8
		ok   bool
	}{
		{0, [5]uint8{0, 0, 0, 0, 0}, true},
		{1, [5]uint8{0, 0, 0, 0, 1}, true},
		{81, [5]uint8{1, 0, 0, 0, 0}, true},
		{242, [5]uint8{2, 2, 2, 2, 2}, true},
		{243, [5]uint8{}, false},
		{255, [5]uint8{}, false},
	}
	for _, tc := range tests {
		got, ok := OfByte(tc.b)
		if ok != tc.ok || got != tc.want {
			t.Errorf("OfByte(%d) = %v, %v", tc.b, got, ok)
		}
	}
}

func TestUnpack(t *testing.T) {
	tests := []struct {
		name  string
		data  []byte
		count int
		want  []uint8
		ok    bool
	}{
		{"empty", nil, 0, []uint8{}, true},
		{"one full byte", []byte{242}, 5, []uint8{2, 2, 2, 2, 2}, true},
		{"partial, zero padding", []byte{2 * 81}, 1, []uint8{2}, true},
		{"partial, non-zero padding", []byte{2*81 + 1}, 1, nil, false},
		{"byte 243", []byte{243}, 5, nil, false},
		{"too many bytes", []byte{0, 0}, 5, nil, false},
		{"too few bytes", []byte{0}, 6, nil, false},
		{"negative count", nil, -1, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Unpack(tc.data, tc.count)
			if !tc.ok {
				if !errors.Is(err, sfierr.ErrStream) {
					t.Fatalf("want ErrStream, got %v", err)
				}
				return
			}
			if err != nil || len(got) != len(tc.want) {
				t.Fatalf("got %v, %v", got, err)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got %v want %v", got, tc.want)
				}
			}
		})
	}
}

func TestStrokeDigits(t *testing.T) {
	tests := []struct {
		cp   rune
		want [13]uint8
	}{
		{0, [13]uint8{}},
		{1, [13]uint8{12: 1}},
		{3, [13]uint8{11: 1}},
		{0x10FFFF, [13]uint8{}}, // round trip only
	}
	for _, tc := range tests {
		got := StrokeDigits(tc.cp)
		v := 0
		for _, d := range got {
			v = v*3 + int(d)
		}
		if v != int(tc.cp) {
			t.Errorf("StrokeDigits(%d) does not round-trip: %v", tc.cp, got)
		}
		if tc.cp != 0x10FFFF && got != tc.want {
			t.Errorf("StrokeDigits(%d) = %v", tc.cp, got)
		}
	}
}
