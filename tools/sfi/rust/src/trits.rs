//! Trits, packing (spec §4) and strokes of a code point (spec §1).

use crate::error::{Corruption, Result, SfiError};

/// Trits per code point (3^13 > 0x10FFFF).
pub const STROKES: usize = 13;

/// The 5 trits of a byte < 243, most significant first.
pub(crate) fn byte_trits(b: u8) -> [u8; 5] {
    [(b / 81) % 3, (b / 27) % 3, (b / 9) % 3, (b / 3) % 3, b % 3]
}

/// Number of packed bytes for `count` trits.
pub(crate) fn packed_len(count: usize) -> usize {
    count.div_ceil(5)
}

/// Unpacks `count` trits; rejects bytes ≥ 243 and non-zero padding.
pub fn unpack_trits(data: &[u8], count: usize) -> Result<Vec<u8>> {
    if data.len() != packed_len(count) {
        return Err(SfiError::InvalidArgument(
            "packed length does not match the trit count",
        ));
    }
    let mut out = Vec::with_capacity(data.len() * 5);
    for &b in data {
        if b >= 243 {
            return Err(SfiError::Damaged(Corruption::ByteNotTritGroup));
        }
        out.extend_from_slice(&byte_trits(b));
    }
    if out
        .get(count..)
        .is_some_and(|pad| pad.iter().any(|&t| t != 0))
    {
        return Err(SfiError::Damaged(Corruption::NonZeroPadding));
    }
    out.truncate(count);
    Ok(out)
}

/// Packs trits (each 0–2) five per byte, zero-padding the last group.
pub fn pack_trits(trits: &[u8]) -> Result<Vec<u8>> {
    trits
        .chunks(5)
        .map(|group| {
            let mut b: u8 = 0;
            for i in 0..5 {
                let t = group.get(i).copied().unwrap_or(0);
                if t > 2 {
                    return Err(SfiError::InvalidArgument("trit must be 0, 1 or 2"));
                }
                b = b * 3 + t;
            }
            Ok(b)
        })
        .collect()
}

/// The 13 strokes of a code point, most significant first.
pub fn stroke_digits(cp: u32) -> [u8; STROKES] {
    let mut d = [0u8; STROKES];
    let mut v = cp;
    for slot in d.iter_mut().rev() {
        *slot = (v % 3) as u8;
        v /= 3;
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_round_trip_and_padding() {
        let t = [2, 1, 0, 2, 2, 1, 1];
        let p = pack_trits(&t).unwrap();
        assert_eq!(p, vec![2 * 81 + 27 + 6 + 2, 81 + 27]);
        assert_eq!(unpack_trits(&p, 7).unwrap(), t);
        assert!(matches!(
            unpack_trits(&[0, 1], 6), // padding trit non-zero
            Err(SfiError::Damaged(Corruption::NonZeroPadding))
        ));
        assert!(matches!(
            unpack_trits(&[243], 5),
            Err(SfiError::Damaged(Corruption::ByteNotTritGroup))
        ));
        assert!(unpack_trits(&[0, 0], 5).is_err());
        assert_eq!(unpack_trits(&[], 0).unwrap(), Vec::<u8>::new());
        assert!(pack_trits(&[3]).is_err());
    }

    #[test]
    fn strokes() {
        assert_eq!(stroke_digits(0), [0; 13]);
        assert_eq!(stroke_digits(1_594_322), [2; 13]);
        assert_eq!(stroke_digits(5), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]);
    }
}
