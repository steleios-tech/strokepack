//! Packed strokes: the same stroke sequence as the text form, stored five
//! strokes per byte instead of one character each (plus spaces).
//!
//! file = "STRK" | version 1 | stroke count u64 BE | ceil(count / 5) bytes
//!
//! Each byte holds five strokes, first stroke most significant, the same
//! order the SFI format uses: `byte = s0·81 + s1·27 + s2·9 + s3·3 + s4`
//! (0 = '\', 1 = '|', 2 = '/'), so every byte is below 243. A short last
//! group is padded with '\' (0). The strokes are the text form's 6-stroke
//! glyphs, one per pack byte, so converting between the two forms is
//! lossless and changes nothing that is signed or authenticated.
//!
//! Decoding is strict, so each pack has exactly one packed form: a byte of
//! 243 or more, a non-zero padding stroke, a count that is not a whole number
//! of glyphs, a glyph above 255, a missing or extra byte all fail.
//! Like the text form, this is an encoding only: it hides nothing.

use crate::error::PackError;
use crate::strokes::{STROKES_PER_BYTE, StrokeCodec};

pub const MAGIC: &[u8; 4] = b"STRK";
const VERSION: u8 = 1;
pub const HEADER_BYTES: usize = 4 + 1 + 8;
pub const STROKES_PER_PACKED_BYTE: usize = 5;
/// 3^5: packed byte values run 0..=242.
const PACKED_VALUES: u16 = 243;

pub struct PackedStrokes;

/// True when a stroke file is in packed form (text files hold only strokes
/// and whitespace, so they never start with the magic).
pub fn is_packed(file: &[u8]) -> bool {
    file.starts_with(MAGIC)
}

/// The packed file size for a pack of `pack_bytes` bytes.
pub fn packed_len(pack_bytes: usize) -> usize {
    HEADER_BYTES + (pack_bytes * STROKES_PER_BYTE).div_ceil(STROKES_PER_PACKED_BYTE)
}

impl StrokeCodec for PackedStrokes {
    fn encode(&self, bytes: &[u8]) -> Vec<u8> {
        let count = bytes.len() * STROKES_PER_BYTE;
        let mut out = Vec::with_capacity(packed_len(bytes.len()));
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&(count as u64).to_be_bytes());
        let mut group = 0u16;
        let mut filled = 0usize;
        for &byte in bytes {
            for stroke in glyph(byte) {
                group = group * 3 + stroke as u16;
                filled += 1;
                if filled == STROKES_PER_PACKED_BYTE {
                    out.push(group as u8);
                    group = 0;
                    filled = 0;
                }
            }
        }
        if filled > 0 {
            for _ in filled..STROKES_PER_PACKED_BYTE {
                group *= 3;
            }
            out.push(group as u8);
        }
        out
    }

    fn decode(&self, file: &[u8], max_bytes: usize) -> Result<Vec<u8>, PackError> {
        if file.len() < HEADER_BYTES || !is_packed(file) {
            return Err(PackError::Format("not a packed stroke file".into()));
        }
        if file[4] != VERSION {
            return Err(PackError::Format(format!(
                "packed strokes version {} is not supported",
                file[4]
            )));
        }
        let mut count_be = [0u8; 8];
        count_be.copy_from_slice(&file[5..HEADER_BYTES]);
        let count = u64::from_be_bytes(count_be);
        if count % STROKES_PER_BYTE as u64 != 0 {
            return Err(PackError::Format(
                "stroke count is not a multiple of 6".into(),
            ));
        }
        let out_len = count / STROKES_PER_BYTE as u64;
        if out_len > max_bytes as u64 {
            return Err(PackError::TooLarge(max_bytes));
        }
        let out_len = out_len as usize;
        let count = out_len * STROKES_PER_BYTE;
        let body = &file[HEADER_BYTES..];
        if body.len() != count.div_ceil(STROKES_PER_PACKED_BYTE) {
            return Err(PackError::Format(format!(
                "packed body is {} bytes, the stroke count needs {}",
                body.len(),
                count.div_ceil(STROKES_PER_PACKED_BYTE)
            )));
        }

        let mut out = Vec::with_capacity(out_len);
        let mut value = 0u16;
        let mut in_glyph = 0usize;
        for (i, &b) in body.iter().enumerate() {
            if b as u16 >= PACKED_VALUES {
                return Err(PackError::Format(format!(
                    "packed byte {} is {b}, above 242",
                    HEADER_BYTES + i
                )));
            }
            let strokes = split(b);
            let used = (count - i * STROKES_PER_PACKED_BYTE).min(STROKES_PER_PACKED_BYTE);
            if strokes[used..].iter().any(|&s| s != 0) {
                return Err(PackError::Format("non-zero padding stroke".into()));
            }
            for &s in &strokes[..used] {
                value = value * 3 + s as u16;
                in_glyph += 1;
                if in_glyph == STROKES_PER_BYTE {
                    if value > 255 {
                        return Err(PackError::Format(format!(
                            "glyph {} is {value}, above 255",
                            out.len()
                        )));
                    }
                    out.push(value as u8);
                    value = 0;
                    in_glyph = 0;
                }
            }
        }
        Ok(out)
    }
}

/// A byte's six strokes, most significant first (as in the text form).
fn glyph(byte: u8) -> [u8; STROKES_PER_BYTE] {
    let mut g = [0u8; STROKES_PER_BYTE];
    let mut v = byte;
    for slot in g.iter_mut().rev() {
        *slot = v % 3;
        v /= 3;
    }
    g
}

/// A packed byte's five strokes, most significant first.
fn split(b: u8) -> [u8; STROKES_PER_PACKED_BYTE] {
    let mut s = [0u8; STROKES_PER_PACKED_BYTE];
    let mut v = b;
    for slot in s.iter_mut().rev() {
        *slot = v % 3;
        v /= 3;
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strokes::ByteStrokes;

    fn strokes_of(text: &[u8]) -> Vec<u8> {
        text.iter()
            .filter_map(|c| match c {
                b'\\' => Some(0),
                b'|' => Some(1),
                b'/' => Some(2),
                _ => None,
            })
            .collect()
    }

    fn body_strokes(file: &[u8]) -> Vec<u8> {
        let count = u64::from_be_bytes(file[5..13].try_into().unwrap()) as usize;
        let mut all: Vec<u8> = file[HEADER_BYTES..]
            .iter()
            .flat_map(|&b| split(b))
            .collect();
        all.truncate(count);
        all
    }

    #[test]
    fn known_layout() {
        // 1 byte = 6 strokes: 5 in the first packed byte, 1 + 4 padding.
        // 255 = 100110 base 3 -> 10011 | 0(0000) -> 81+3+1 = 85, 0
        let f = PackedStrokes.encode(&[255]);
        assert_eq!(&f[..4], b"STRK");
        assert_eq!(f[4], 1);
        assert_eq!(&f[5..13], &6u64.to_be_bytes());
        assert_eq!(&f[13..], &[85, 0]);
        // 2 = 000002 -> 00000 | 2(0000) = 0, 162
        assert_eq!(&PackedStrokes.encode(&[2])[13..], &[0, 162]);
        // empty pack: header only
        assert_eq!(PackedStrokes.encode(&[]).len(), HEADER_BYTES);
    }

    #[test]
    fn same_strokes_as_the_text_form() {
        let data: Vec<u8> = (0..=255).chain((0..=255).rev()).collect();
        let text = ByteStrokes.encode(&data);
        let packed = PackedStrokes.encode(&data);
        assert_eq!(body_strokes(&packed), strokes_of(&text));
    }

    #[test]
    fn round_trips_every_byte_at_every_length() {
        let data: Vec<u8> = (0..=255).collect();
        for n in 0..=40 {
            let d = &data[..n];
            let f = PackedStrokes.encode(d);
            assert_eq!(f.len(), packed_len(n), "len {n}");
            assert_eq!(PackedStrokes.decode(&f, 1024).unwrap(), d, "len {n}");
        }
        let f = PackedStrokes.encode(&data);
        assert_eq!(PackedStrokes.decode(&f, 256).unwrap(), data);
    }

    #[test]
    fn every_packed_byte_is_below_243() {
        let data: Vec<u8> = (0..=255).cycle().take(5000).collect();
        let f = PackedStrokes.encode(&data);
        assert!(f[HEADER_BYTES..].iter().all(|&b| b < 243));
    }

    #[test]
    fn five_point_eight_times_smaller_than_text() {
        let data = vec![0x5au8; 100_000];
        let text = ByteStrokes.encode(&data).len();
        let packed = PackedStrokes.encode(&data).len();
        assert_eq!(packed, HEADER_BYTES + 120_000);
        assert!(text as f64 / packed as f64 > 5.8, "{text} / {packed}");
    }

    #[test]
    fn detects_the_form() {
        assert!(is_packed(&PackedStrokes.encode(&[1])));
        assert!(!is_packed(&ByteStrokes.encode(&[1])));
        assert!(!is_packed(b""));
    }

    fn format_err(f: &[u8]) -> bool {
        matches!(PackedStrokes.decode(f, 1024), Err(PackError::Format(_)))
    }

    #[test]
    fn rejects_bad_headers() {
        let good = PackedStrokes.encode(&[1, 2, 3]);
        assert!(format_err(b""));
        assert!(format_err(&good[..HEADER_BYTES - 1]));
        assert!(format_err(&ByteStrokes.encode(&[1, 2, 3])));
        let mut v = good.clone();
        v[0] = b'X';
        assert!(format_err(&v));
        let mut v = good.clone();
        v[4] = 2;
        assert!(format_err(&v), "unknown version");
        let mut v = good.clone();
        v[12] = 17; // 17 strokes: not whole glyphs
        assert!(format_err(&v));
    }

    #[test]
    fn rejects_wrong_body_length() {
        let good = PackedStrokes.encode(&[1, 2, 3]);
        let mut longer = good.clone();
        longer.push(0);
        assert!(format_err(&longer), "trailing byte");
        assert!(format_err(&good[..good.len() - 1]), "missing byte");
        // count says 4 glyphs, body holds 3
        let mut v = good.clone();
        v[12] = 24;
        assert!(format_err(&v));
    }

    #[test]
    fn rejects_bytes_of_243_and_above() {
        let good = PackedStrokes.encode(&[1, 2, 3, 4, 5]);
        for bad in [243u8, 250, 255] {
            let mut v = good.clone();
            v[HEADER_BYTES + 1] = bad;
            assert!(format_err(&v), "{bad}");
        }
    }

    #[test]
    fn rejects_non_zero_padding() {
        // 1 byte: second packed byte holds 1 stroke + 4 padding.
        let mut v = PackedStrokes.encode(&[0]);
        assert_eq!(v[HEADER_BYTES + 1], 0);
        v[HEADER_BYTES + 1] = 1; // last padding stroke = '|'
        assert!(format_err(&v));
    }

    #[test]
    fn rejects_glyphs_above_255() {
        // 6 strokes '//////' = 728: first packed byte 22222 = 242, then 2(0000) = 162.
        let mut v = PackedStrokes.encode(&[0]);
        v[HEADER_BYTES] = 242;
        v[HEADER_BYTES + 1] = 162;
        assert!(format_err(&v));
    }

    #[test]
    fn enforces_max_bytes_before_reading_the_body() {
        let f = PackedStrokes.encode(&[1, 2, 3]);
        assert!(PackedStrokes.decode(&f, 3).is_ok());
        assert!(matches!(
            PackedStrokes.decode(&f, 2),
            Err(PackError::TooLarge(2))
        ));
        // A huge claimed count is refused without allocating for it.
        let mut v = f.clone();
        v[5..13].copy_from_slice(&(u64::MAX - 3).to_be_bytes());
        assert!(PackedStrokes.decode(&v, 1024).is_err());
    }
}
