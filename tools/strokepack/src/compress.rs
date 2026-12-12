//! Compression with a hard output limit, so a small malicious pack cannot
//! expand into gigabytes (zip bomb) when it is unpacked on the server.

use crate::error::PackError;
use flate2::Compression;
use flate2::bufread::GzDecoder;
use flate2::write::GzEncoder;
use std::io::{Read, Write};

pub trait Compressor {
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, PackError>;
    fn decompress(&self, data: &[u8], max_out: usize) -> Result<Vec<u8>, PackError>;
}

pub struct Gzip {
    pub level: u32,
}

impl Default for Gzip {
    fn default() -> Self {
        Gzip { level: 9 }
    }
}

impl Compressor for Gzip {
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, PackError> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::new(self.level.min(9)));
        enc.write_all(data)?;
        Ok(enc.finish()?)
    }

    /// Zip-bomb safe: never trusts the size the stream claims (gzip's own
    /// length field is only 32 bits and attacker-controlled), stops after
    /// max_out + 1 bytes, and rejects anything after the compressed stream
    /// (hidden data, or a second stream).
    fn decompress(&self, data: &[u8], max_out: usize) -> Result<Vec<u8>, PackError> {
        let mut out = Vec::new();
        let mut decoder = GzDecoder::new(data);
        // Read at most max_out + 1 bytes: one extra byte proves it is too large.
        let read = (&mut decoder)
            .take(max_out as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|e| PackError::Format(format!("bad compressed data: {e}")))?;
        if read > max_out {
            return Err(PackError::TooLarge(max_out));
        }
        // bufread::GzDecoder over a slice leaves exactly the unread bytes.
        if !decoder.into_inner().is_empty() {
            return Err(PackError::Format("data after the compressed stream".into()));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_shrinks_repetitive_data() {
        let g = Gzip::default();
        let data = b"fn main() { println!(\"hi\"); }\n".repeat(200);
        let packed = g.compress(&data).unwrap();
        assert!(packed.len() < data.len() / 10);
        assert_eq!(g.decompress(&packed, data.len()).unwrap(), data);
    }

    #[test]
    fn empty_round_trip() {
        let g = Gzip::default();
        assert!(
            g.decompress(&g.compress(b"").unwrap(), 0)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn blocks_zip_bombs() {
        let g = Gzip::default();
        let bomb = g.compress(&vec![0u8; 10_000_000]).unwrap();
        assert!(bomb.len() < 20_000);
        assert!(matches!(
            g.decompress(&bomb, 1_000_000),
            Err(PackError::TooLarge(_))
        ));
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(
            Gzip::default().decompress(b"not gzip at all", 100),
            Err(PackError::Format(_))
        ));
    }

    #[test]
    fn rejects_hidden_data_after_the_stream() {
        let g = Gzip::default();
        let mut packed = g.compress(b"print('safe')").unwrap();
        packed.extend_from_slice(b"HIDDEN EXTRA PAYLOAD");
        assert!(matches!(
            g.decompress(&packed, 100),
            Err(PackError::Format(_))
        ));
    }

    #[test]
    fn rejects_a_second_gzip_stream() {
        let g = Gzip::default();
        let mut two = g.compress(b"first").unwrap();
        two.extend(g.compress(b"second").unwrap());
        assert!(matches!(g.decompress(&two, 100), Err(PackError::Format(_))));
    }

    #[test]
    fn limit_is_exact_at_the_boundary() {
        let g = Gzip::default();
        let packed = g.compress(&[7u8; 1000]).unwrap();
        assert_eq!(g.decompress(&packed, 1000).unwrap().len(), 1000);
        assert!(matches!(
            g.decompress(&packed, 999),
            Err(PackError::TooLarge(999))
        ));
    }

    #[test]
    fn worst_case_ratio_is_about_1000_to_1() {
        // gzip can't beat ~1032:1, so a pack of n bytes expands to at most ~1 KiB * n.
        let g = Gzip::default();
        let packed = g.compress(&vec![0u8; 4 * 1024 * 1024]).unwrap();
        let ratio = 4 * 1024 * 1024 / packed.len();
        assert!((900..=1100).contains(&ratio), "ratio {ratio}");
    }
}
