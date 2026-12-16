package sfi

import "math"

// score counts strokes over the lined-up characters of a query and a word.
type score struct {
	equal  int // strokes that are equal
	near   int // strokes 45 degrees apart
	length int // the word's, in characters
}

// pairScore is the strokes two characters have in common.
func pairScore(p, q rune) score {
	var s score
	for range strokes {
		a, b := p%3, q%3 // 0 is '\', 1 is '|', 2 is '/'
		if a == b {
			s.equal++
		} else if a == 1 || b == 1 {
			s.near++
		}
		p, q = p/3, q/3
	}
	return s
}

// nonnegSqrt2 decides 0 <= x + y*sqrt(2) exactly. Values stay below 2^25.
func nonnegSqrt2(x, y int64) bool {
	if x >= 0 {
		return y >= 0 || 2*y*y <= x*x
	}
	return y > 0 && x*x <= 2*y*y
}

// bestFirst is negative when s is the better score, without rounding
// (proved in formal/Formal/Alignment.lean).
func (s score) bestFirst(t score) int {
	m, a, l := int64(s.equal), int64(s.near), int64(s.length)
	n, b, k := int64(t.equal), int64(t.near), int64(t.length)
	// (2M + A√2)² = (4M² + 2A²) + 4MA√2, cross-multiplied by the lengths.
	x := (4*m*m+2*a*a)*k - (4*n*n+2*b*b)*l
	y := 4*m*a*k - 4*n*b*l
	switch {
	case !nonnegSqrt2(x, y):
		return 1
	case nonnegSqrt2(-x, -y):
		return 0
	}
	return -1
}

// cosine is for display only, never for ranking.
func (s score) cosine(queryLength int) float64 {
	sum := float64(s.equal) + float64(s.near)*math.Sqrt2/2
	return sum / (strokes * math.Sqrt(float64(s.length*queryLength)))
}
