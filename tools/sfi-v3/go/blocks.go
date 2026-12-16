package sfi

import (
	"cmp"
	"slices"
)

const blockSize = 256

// block is a run of words, with what is needed for a score that none of them
// can beat. A search skips a block that cannot reach the results. Skipping
// never changes them (proved in formal/Formal/DonutBlocks.lean).
type block struct {
	first, end int
	lengths    uint32 // bit L-1 is set when a word of length L is in the block
	// members has the distinct characters at each position, the list for
	// position k ending at ends[k].
	members []uint16
	ends    [MaxWordLength]uint16 // at most 24 lists of 256
}

func (x *Index) makeBlocks() {
	x.blocks = make([]block, 0, (x.Len()+blockSize-1)/blockSize)
	list := make([]uint16, 0, blockSize)
	// Which list each letter was last put in, so that it goes in once.
	listed := make([]uint32, len(x.letters))
	number := uint32(0) // at most 24 lists for each of 19,532 blocks
	for first := 0; first < x.Len(); first += blockSize {
		b := block{first: first, end: min(first+blockSize, x.Len())}
		for k := range MaxWordLength {
			list = list[:0]
			number++
			for i := b.first; i < b.end; i++ {
				w := x.word(i)
				if k < len(w) && listed[w[k]] != number {
					listed[w[k]] = number
					list = append(list, w[k])
				}
				if k == 0 {
					b.lengths |= 1 << (len(w) - 1)
				}
			}
			slices.Sort(list)
			b.members = append(b.members, list...)
			b.ends[k] = uint16(len(b.members)) // #nosec G115 -- at most 6,144
		}
		b.members = slices.Clip(b.members)
		x.blocks = append(x.blocks, b)
	}
}

type boundedBlock struct {
	bound score
	block int
}

// blocksBestFirst gives every block a score at least as good as any of its
// words', best first. rows has the strokes each query character shares with
// each letter.
func (x *Index) blocksBestFirst(rows [][]score) []boundedBlock {
	out := make([]boundedBlock, len(x.blocks))
	for i := range x.blocks {
		out[i] = boundedBlock{x.blocks[i].bound(rows), i}
	}
	slices.SortFunc(out, func(a, b boundedBlock) int {
		return cmp.Or(a.bound.bestFirst(b.bound), cmp.Compare(a.block, b.block))
	})
	return out
}

// bound takes the best pair at each position, as if one word had them all, at
// the length that scores best.
func (b *block) bound(rows [][]score) score {
	var best, sum score // length 0 means none yet
	start := uint16(0)
	for k, end := range b.ends {
		if k < len(rows) {
			var top score
			for _, m := range b.members[start:end] {
				if p := rows[k][m]; pairWeight(p) > pairWeight(top) {
					top = p
				}
			}
			sum.equal += top.equal
			sum.near += top.near
		}
		start = end
		sum.length = k + 1
		if b.lengths>>k&1 == 1 && (best.length == 0 || sum.bestFirst(best) < 0) {
			best = sum
		}
	}
	return best
}

// pairWeight orders the pairs of two characters exactly as equal + near/√2
// does: with at most 13 strokes, 29/41 is close enough. A test checks all 105.
func pairWeight(s score) int { return 41*s.equal + 29*s.near }
