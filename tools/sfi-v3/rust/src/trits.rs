//! Trits (base-3 digits), five to a byte.

use crate::error::{Corruption, Result, SfiError};

/// Trits per code point (3^13 > 0x10FFFF).
pub const STROKES: usize = 13;
/// 3^5: a packed byte is always below this.
pub(crate) const BYTE_STATES: u8 = 243;

/// The 5 trits of a byte < 243, most significant first.
pub(crate) fn byte_trits(b: u8) -> [u8; 5] {
    [(b / 81) % 3, (b / 27) % 3, (b / 9) % 3, (b / 3) % 3, b % 3]
}

/// The fewest trits that can number `count` things; none for a single one.
pub(crate) fn width_for(count: usize) -> usize {
    let mut width = 0;
    let mut states = 1usize;
    while states < count {
        states = states.saturating_mul(3);
        width += 1;
    }
    width
}

/// Unpacks `count` trits; refuses bytes of 243 or more and non-zero padding.
pub fn unpack_trits(data: &[u8], count: usize) -> Result<Vec<u8>> {
    if data.len() != count.div_ceil(5) {
        return Err(SfiError::InvalidArgument(
            "packed length does not match the trit count",
        ));
    }
    let mut out = Vec::with_capacity(data.len() * 5);
    for &b in data {
        if b >= BYTE_STATES {
            return Err(Corruption::ByteNotTritGroup.into());
        }
        out.extend_from_slice(&byte_trits(b));
    }
    if out.iter().skip(count).any(|&t| t != 0) {
        return Err(Corruption::NonZeroPadding.into());
    }
    out.truncate(count);
    Ok(out)
}

/// Packs trits (each 0-2) five per byte, zero-padding the last group.
pub fn pack_trits(trits: &[u8]) -> Result<Vec<u8>> {
    if trits.iter().any(|&t| t > 2) {
        return Err(SfiError::InvalidArgument("trit must be 0, 1 or 2"));
    }
    Ok(trits
        .chunks(5)
        .map(|g| (0..5).fold(0, |b, i| b * 3 + g.get(i).copied().unwrap_or(0)))
        .collect())
}

/// Reads fixed-width base-3 numbers.
pub(crate) struct TritReader<'a> {
    rest: &'a [u8],
}

impl<'a> TritReader<'a> {
    pub fn new(trits: &'a [u8]) -> Self {
        Self { rest: trits }
    }

    /// `width` is at most 13 here, so the value always fits.
    pub fn read(&mut self, width: usize) -> Result<u32> {
        let (group, rest) = self
            .rest
            .split_at_checked(width)
            .ok_or(Corruption::EndsEarly)?;
        self.rest = rest;
        Ok(group.iter().fold(0, |v, &t| v * 3 + u32::from(t)))
    }

    pub fn is_finished(&self) -> bool {
        self.rest.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_and_length_round_trips() {
        for b in 0..BYTE_STATES {
            assert_eq!(pack_trits(&byte_trits(b)).unwrap(), [b]);
        }
        for n in 0..12 {
            let t: Vec<u8> = (0..n).map(|i| (i * 2 % 3) as u8).collect();
            assert_eq!(unpack_trits(&pack_trits(&t).unwrap(), n).unwrap(), t);
        }
    }

    #[test]
    fn bad_packing_is_refused() {
        for b in BYTE_STATES..=255 {
            let want = Err(Corruption::ByteNotTritGroup.into());
            assert_eq!(unpack_trits(&[b], 5), want);
        }
        let want = Err(Corruption::NonZeroPadding.into());
        assert_eq!(unpack_trits(&[0, 1], 6), want);
        assert!(unpack_trits(&[0, 0], 5).is_err());
        assert!(unpack_trits(&[], 1).is_err());
        assert!(pack_trits(&[3]).is_err());
    }

    #[test]
    fn widths() {
        for (n, w) in [
            (1, 0),
            (2, 1),
            (3, 1),
            (4, 2),
            (9, 2),
            (10, 3),
            (65_536, 11),
        ] {
            assert_eq!(width_for(n), w, "{n}");
        }
    }

    #[test]
    fn reader_stops_at_the_end() {
        let mut r = TritReader::new(&[1, 2, 0]);
        assert_eq!(r.read(2), Ok(5));
        assert_eq!(r.read(0), Ok(0));
        assert!(!r.is_finished());
        assert_eq!(r.read(2), Err(Corruption::EndsEarly.into()));
        assert_eq!(r.read(1), Ok(0));
        assert!(r.is_finished());
    }
}
