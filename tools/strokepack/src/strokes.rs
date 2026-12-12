//! Bytes <-> strokes: 6 base-3 strokes per byte (3^6 = 729 >= 256), bytes
//! separated by spaces. Same alphabet and layout as the TypeScript
//! `ByteStrokeCodec`: 0 = '\', 1 = '|', 2 = '/'. Encoding only: hides nothing.

use crate::error::PackError;

pub const STROKES_PER_BYTE: usize = 6;
const DIGITS: &[u8; 3] = b"\\|/";

/// Contract for turning bytes into a stroke text and back.
pub trait StrokeCodec {
    fn encode(&self, bytes: &[u8]) -> Vec<u8>;
    fn decode(&self, strokes: &[u8], max_bytes: usize) -> Result<Vec<u8>, PackError>;
}

pub struct ByteStrokes;

/// Decodes strokes fed in any-sized chunks, so a huge stroke file is never
/// held in memory: memory stays at the decoded size, which is capped.
pub struct StrokeDecoder {
    out: Vec<u8>,
    max_bytes: usize,
    value: usize,
    count: usize,
    pos: usize,
}

impl StrokeDecoder {
    pub fn new(max_bytes: usize) -> Self {
        StrokeDecoder {
            out: Vec::new(),
            max_bytes,
            value: 0,
            count: 0,
            pos: 0,
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<(), PackError> {
        for &s in chunk {
            let pos = self.pos;
            self.pos += 1;
            let digit = match s {
                b'\\' => 0,
                b'|' => 1,
                b'/' => 2,
                b' ' | b'\n' | b'\r' | b'\t' => continue,
                _ => return Err(PackError::Format(format!("byte {pos} is not a stroke"))),
            };
            self.value = self.value * 3 + digit;
            self.count += 1;
            if self.count == STROKES_PER_BYTE {
                if self.value > 255 {
                    return Err(PackError::Format(format!(
                        "glyph ending at {pos} is {}, above 255",
                        self.value
                    )));
                }
                if self.out.len() == self.max_bytes {
                    return Err(PackError::TooLarge(self.max_bytes));
                }
                self.out.push(self.value as u8);
                self.value = 0;
                self.count = 0;
            }
        }
        Ok(())
    }

    pub fn finish(self) -> Result<Vec<u8>, PackError> {
        if self.count != 0 {
            return Err(PackError::Format(
                "stroke count is not a multiple of 6".into(),
            ));
        }
        Ok(self.out)
    }
}

impl StrokeCodec for ByteStrokes {
    fn encode(&self, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len() * (STROKES_PER_BYTE + 1));
        for (i, &byte) in bytes.iter().enumerate() {
            if i > 0 {
                out.push(b' ');
            }
            let mut glyph = [0u8; STROKES_PER_BYTE];
            let mut v = byte as usize;
            for slot in glyph.iter_mut().rev() {
                *slot = DIGITS[v % 3];
                v /= 3;
            }
            out.extend_from_slice(&glyph);
        }
        out
    }

    /// Ignores all ASCII whitespace; rejects anything else that is not a stroke.
    fn decode(&self, strokes: &[u8], max_bytes: usize) -> Result<Vec<u8>, PackError> {
        let mut decoder = StrokeDecoder::new(max_bytes);
        decoder.push(strokes)?;
        decoder.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_glyphs() {
        let c = ByteStrokes;
        assert_eq!(c.encode(&[0]), b"\\\\\\\\\\\\");
        assert_eq!(c.encode(&[255]), b"|\\\\||\\"); // 255 = 100110 base 3
        assert_eq!(c.encode(&[1, 2]), b"\\\\\\\\\\| \\\\\\\\\\/");
        assert!(c.encode(&[]).is_empty());
    }

    #[test]
    fn round_trips_every_byte() {
        let c = ByteStrokes;
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(c.decode(&c.encode(&all), 1024).unwrap(), all);
    }

    #[test]
    fn ignores_whitespace_and_wrapping() {
        let c = ByteStrokes;
        let mut s = c.encode(&[7, 200]);
        s.retain(|&b| b != b' ');
        s.insert(4, b'\n');
        s.insert(2, b'\t');
        assert_eq!(c.decode(&s, 10).unwrap(), vec![7, 200]);
    }

    #[test]
    fn rejects_bad_input() {
        let c = ByteStrokes;
        assert!(matches!(c.decode(b"||x|||", 10), Err(PackError::Format(_))));
        assert!(matches!(
            c.decode(b"|||||||", 10),
            Err(PackError::Format(_))
        ));
        // 100111 base 3 = 256
        assert!(matches!(
            c.decode(b"|\\\\|||", 10),
            Err(PackError::Format(_))
        ));
        assert!(matches!(c.decode(b"//////", 10), Err(PackError::Format(_))));
    }

    #[test]
    fn enforces_max_bytes() {
        let c = ByteStrokes;
        let s = c.encode(&[1, 2, 3]);
        assert!(c.decode(&s, 3).is_ok());
        assert!(matches!(c.decode(&s, 2), Err(PackError::TooLarge(2))));
    }

    #[test]
    fn empty_input_is_empty_output() {
        assert!(ByteStrokes.decode(b"  \n", 10).unwrap().is_empty());
    }

    #[test]
    fn streaming_decoder_matches_one_shot_at_every_split() {
        let c = ByteStrokes;
        let data: Vec<u8> = (0..=255).rev().collect();
        let s = c.encode(&data);
        for split in [0, 1, 5, 6, 7, 13, s.len() / 2, s.len() - 1, s.len()] {
            let mut d = StrokeDecoder::new(1024);
            d.push(&s[..split]).unwrap();
            d.push(&s[split..]).unwrap();
            assert_eq!(d.finish().unwrap(), data, "split at {split}");
        }
    }

    #[test]
    fn streaming_decoder_enforces_limit_across_chunks() {
        let s = ByteStrokes.encode(&[1, 2, 3, 4]);
        let mut d = StrokeDecoder::new(3);
        d.push(&s[..10]).unwrap();
        assert!(matches!(d.push(&s[10..]), Err(PackError::TooLarge(3))));
    }

    #[test]
    fn streaming_decoder_reports_positions_across_chunks() {
        let mut d = StrokeDecoder::new(10);
        d.push(b"|||").unwrap();
        match d.push(b"||x") {
            Err(PackError::Format(m)) => assert!(m.contains("byte 5"), "{m}"),
            other => panic!("expected format error, got {other:?}"),
        }
    }
}
