//! Line-based delta: describe a new version as "copy these lines from the
//! base, insert these bytes", so an update costs only what changed.
//!
//! delta = "SPD" | version | hash(base) | hash(output) | out_len u64 BE | ops
//! version 1: SHA-256 (32-byte hashes); 2: SHA-384 (48); 3: SHA-512 (64).
//! A pack holds a delta of its own hash suite only (see `hash`).
//! op    = 0x00 COPY  start u32 BE | count u32 BE   (whole lines of the base)
//!       | 0x01 ADD   len u32 BE | bytes
//!
//! `apply` treats the delta as hostile even after decryption: the base must
//! hash to the recorded value, every COPY must lie inside the base, the
//! output may never exceed the declared length (itself capped), and the
//! rebuilt output must hash to the recorded value.

use crate::error::PackError;
use crate::hash::HashSuite;
use std::collections::HashMap;

const MAGIC: &[u8; 3] = b"SPD";
const OP_COPY: u8 = 0;
const OP_ADD: u8 = 1;

/// Magic, version, two hashes and the output length.
fn header_bytes(suite: HashSuite) -> usize {
    3 + 1 + 2 * suite.bytes() + 8
}
/// A COPY op costs 9 bytes; shorter runs are cheaper as plain bytes.
const MIN_COPY_BYTES: usize = 12;
/// Candidate positions tried per line: bounds the work on very repetitive
/// input (thousands of "}\n" lines) to linear time.
const MAX_CANDIDATES: usize = 64;

fn lines(data: &[u8]) -> Vec<&[u8]> {
    data.split_inclusive(|&b| b == b'\n').collect()
}

/// Builds the delta that turns `base` into `target`, hashed with `suite`.
pub fn diff(suite: HashSuite, base: &[u8], target: &[u8]) -> Vec<u8> {
    let old = lines(base);
    let new = lines(target);
    let mut index: HashMap<&[u8], Vec<u32>> = HashMap::new();
    for (j, line) in old.iter().enumerate() {
        let v = index.entry(line).or_default();
        if v.len() < MAX_CANDIDATES {
            v.push(j as u32);
        }
    }

    let mut out = Vec::with_capacity(header_bytes(suite) + target.len() / 8);
    out.extend_from_slice(MAGIC);
    out.push(suite.version());
    out.extend_from_slice(suite.digest(base).as_bytes());
    out.extend_from_slice(suite.digest(target).as_bytes());
    out.extend_from_slice(&(target.len() as u64).to_be_bytes());

    let mut pending: Vec<u8> = Vec::new();
    let mut next_expected: Option<usize> = None; // continue the last copy first
    let mut i = 0;
    while i < new.len() {
        let mut best = (0usize, 0usize); // (start in base, lines)
        let run_len = |j: usize| {
            let mut k = 0;
            while i + k < new.len() && j + k < old.len() && new[i + k] == old[j + k] {
                k += 1;
            }
            k
        };
        if let Some(j) = next_expected.filter(|&j| j < old.len()) {
            best = (j, run_len(j));
        }
        if let Some(cands) = index.get(new[i]) {
            for &j in cands {
                let k = run_len(j as usize);
                if k > best.1 {
                    best = (j as usize, k);
                }
            }
        }
        let bytes: usize = new[i..i + best.1].iter().map(|l| l.len()).sum();
        if best.1 > 0 && bytes >= MIN_COPY_BYTES {
            flush_add(&mut out, &mut pending);
            out.push(OP_COPY);
            out.extend_from_slice(&(best.0 as u32).to_be_bytes());
            out.extend_from_slice(&(best.1 as u32).to_be_bytes());
            i += best.1;
            next_expected = Some(best.0 + best.1);
        } else {
            pending.extend_from_slice(new[i]);
            i += 1;
            next_expected = next_expected.map(|j| j + 1);
        }
    }
    flush_add(&mut out, &mut pending);
    out
}

fn flush_add(out: &mut Vec<u8>, pending: &mut Vec<u8>) {
    if !pending.is_empty() {
        out.push(OP_ADD);
        out.extend_from_slice(&(pending.len() as u32).to_be_bytes());
        out.append(pending);
    }
}

/// Rebuilds the target from `base` and a delta; `max_out` caps the output.
/// The delta must use `suite` (the suite of the pack that carried it), so a
/// pack can't hold a delta checked with a weaker hash than its own.
pub fn apply(
    suite: HashSuite,
    base: &[u8],
    delta: &[u8],
    max_out: usize,
) -> Result<Vec<u8>, PackError> {
    let bad = |m: &str| PackError::Format(format!("delta: {m}"));
    if delta.len() < 4 || &delta[..3] != MAGIC {
        return Err(bad("missing SPD header"));
    }
    match HashSuite::of_version(delta[3]) {
        None => return Err(bad("unknown version")),
        Some(s) if s != suite => {
            return Err(bad(&format!(
                "uses {}, but its pack uses {}",
                s.name(),
                suite.name()
            )));
        }
        Some(_) => {}
    }
    let n = suite.bytes();
    let header = header_bytes(suite);
    if delta.len() < header {
        return Err(bad("missing SPD header"));
    }
    if delta[4..4 + n] != *suite.digest(base).as_bytes() {
        return Err(PackError::WrongBase(
            "base does not match the one this update was made from".into(),
        ));
    }
    let want_hash = &delta[4 + n..4 + 2 * n];
    let out_len = u64::from_be_bytes(delta[4 + 2 * n..header].try_into().expect("8 bytes"));
    let out_len = usize::try_from(out_len)
        .ok()
        .filter(|&n| n <= max_out)
        .ok_or(PackError::TooLarge(max_out))?;

    let old = lines(base);
    let mut out = Vec::with_capacity(out_len);
    let mut at = header;
    let take = |at: &mut usize, n: usize| -> Result<&[u8], PackError> {
        let end = at.checked_add(n).filter(|&e| e <= delta.len());
        let end = end.ok_or_else(|| bad("truncated"))?;
        let s = &delta[*at..end];
        *at = end;
        Ok(s)
    };
    let u32_at = |at: &mut usize| -> Result<usize, PackError> {
        let b = take(at, 4)?;
        Ok(u32::from_be_bytes(b.try_into().expect("4 bytes")) as usize)
    };
    while at < delta.len() {
        let op = take(&mut at, 1)?[0];
        match op {
            OP_COPY => {
                let start = u32_at(&mut at)?;
                let count = u32_at(&mut at)?;
                let end = start
                    .checked_add(count)
                    .filter(|&e| e <= old.len() && count > 0)
                    .ok_or_else(|| bad("copy outside the base"))?;
                for line in &old[start..end] {
                    if out.len() + line.len() > out_len {
                        return Err(bad("output longer than declared"));
                    }
                    out.extend_from_slice(line);
                }
            }
            OP_ADD => {
                let len = u32_at(&mut at)?;
                if len == 0 {
                    return Err(bad("empty insert"));
                }
                let bytes = take(&mut at, len)?;
                if out.len() + bytes.len() > out_len {
                    return Err(bad("output longer than declared"));
                }
                out.extend_from_slice(bytes);
            }
            _ => return Err(bad("unknown operation")),
        }
    }
    if out.len() != out_len {
        return Err(bad("output shorter than declared"));
    }
    if suite.digest(&out).as_bytes() != want_hash {
        return Err(bad("rebuilt output does not match its fingerprint"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: usize = 1 << 20;
    const S: HashSuite = HashSuite::Sha256;
    const HEADER_BYTES: usize = 3 + 1 + 32 + 32 + 8;

    fn diff(base: &[u8], target: &[u8]) -> Vec<u8> {
        super::diff(S, base, target)
    }

    fn apply(base: &[u8], delta: &[u8], max_out: usize) -> Result<Vec<u8>, PackError> {
        super::apply(S, base, delta, max_out)
    }

    fn round_trip(base: &[u8], target: &[u8]) -> Vec<u8> {
        let d = diff(base, target);
        assert_eq!(apply(base, &d, LIMIT).unwrap(), target);
        d
    }

    #[test]
    fn every_suite_round_trips_with_its_own_header() {
        let (base, target) = (code(40), code(41));
        for suite in HashSuite::ALL {
            let d = super::diff(suite, &base, &target);
            assert_eq!(d[3], suite.version());
            assert_eq!(
                d.len() - header_bytes(suite),
                diff(&base, &target).len() - HEADER_BYTES
            );
            assert_eq!(super::apply(suite, &base, &d, LIMIT).unwrap(), target);
            assert_eq!(header_bytes(suite), 12 + 2 * suite.bytes());
        }
        assert_eq!(header_bytes(S), HEADER_BYTES, "version 1 is unchanged");
    }

    #[test]
    fn a_delta_of_another_suite_is_refused() {
        let (base, target) = (code(10), code(11));
        for made in HashSuite::ALL {
            let d = super::diff(made, &base, &target);
            for pack in HashSuite::ALL.into_iter().filter(|&p| p != made) {
                let r = super::apply(pack, &base, &d, LIMIT);
                assert!(
                    matches!(&r, Err(PackError::Format(m)) if m.contains("but its pack uses")),
                    "{made:?} delta in a {pack:?} pack: {r:?}"
                );
            }
        }
    }

    #[test]
    fn a_relabelled_version_fails_its_hashes() {
        // a SHA-512 delta whose version byte claims SHA-256 (or the reverse)
        // reads hashes at the wrong offsets: the base check fails
        let (base, target) = (code(10), code(11));
        let mut d = super::diff(HashSuite::Sha512, &base, &target);
        d[3] = 1;
        assert!(apply(&base, &d, LIMIT).is_err());
        let mut d = diff(&base, &target);
        d[3] = 3;
        assert!(super::apply(HashSuite::Sha512, &base, &d, LIMIT).is_err());
    }

    fn code(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| format!("\tconst value{i} = compute({i}, \"line {i}\");\n"))
            .collect::<String>()
            .into_bytes()
    }

    #[test]
    fn small_edit_gives_a_small_delta() {
        let base = code(2000);
        let mut target = base.clone();
        let at = target.len() / 2;
        target.splice(at..at, b"// one new line in the middle\n".iter().copied());
        let d = round_trip(&base, &target);
        assert!(d.len() < 200, "delta was {} bytes", d.len());
    }

    #[test]
    fn identical_files_need_one_copy() {
        let base = code(500);
        assert_eq!(round_trip(&base, &base).len(), HEADER_BYTES + 9);
    }

    #[test]
    fn edge_cases_round_trip() {
        let b = code(50);
        round_trip(b"", b"");
        round_trip(b"", &b);
        round_trip(&b, b"");
        round_trip(b"no newline at end", b"no newline at end!");
        round_trip(&b, &[b.as_slice(), b"tail without newline"].concat());
        round_trip(b"\n\n\n\n", b"\n\n\n\n\n");
        round_trip(&[0u8, 255, 10, 13, 0, 10], &[0u8, 255, 10, 13, 1, 10]);
        // moved block: second half first
        let half = b.len() / 2;
        let cut = b[..half].iter().rposition(|&c| c == b'\n').unwrap() + 1;
        round_trip(&b, &[&b[cut..], &b[..cut]].concat());
    }

    #[test]
    fn very_repetitive_input_stays_fast_and_correct() {
        let base = b"}\n".repeat(200_000);
        let target = [b"x\n".as_slice(), &base, b"}\n"].concat();
        let start = std::time::Instant::now();
        round_trip(&base, &target);
        assert!(start.elapsed().as_secs() < 5);
    }

    #[test]
    fn wrong_base_is_refused() {
        let d = diff(&code(10), &code(11));
        let r = apply(&code(12), &d, LIMIT);
        assert!(matches!(r, Err(PackError::WrongBase(m)) if m.contains("base does not match")));
    }

    #[test]
    fn hostile_deltas_are_rejected() {
        let base = code(10);
        let good = diff(&base, &code(12));
        let header = &good[..HEADER_BYTES];
        let with_ops = |ops: &[u8]| [header, ops].concat();
        let fmt = |r: Result<Vec<u8>, PackError>| matches!(r, Err(PackError::Format(_)));

        assert!(fmt(apply(&base, &good[..10], LIMIT)), "truncated header");
        let mut m = good.clone();
        m[0] = b'X';
        assert!(fmt(apply(&base, &m, LIMIT)), "bad magic");
        let mut m = good.clone();
        m[3] = 4;
        assert!(fmt(apply(&base, &m, LIMIT)), "bad version");
        m[3] = 0;
        assert!(fmt(apply(&base, &m, LIMIT)), "version 0");
        assert!(fmt(apply(&base, &good[..3], LIMIT)), "no version byte");
        assert!(fmt(apply(&base, &with_ops(&[9]), LIMIT)), "unknown op");
        assert!(
            fmt(apply(&base, &with_ops(&[0, 0, 0]), LIMIT)),
            "truncated op"
        );
        let copy = |s: u32, c: u32| [&[OP_COPY][..], &s.to_be_bytes(), &c.to_be_bytes()].concat();
        assert!(fmt(apply(&base, &with_ops(&copy(5, 6)), LIMIT)), "past end");
        assert!(
            fmt(apply(&base, &with_ops(&copy(u32::MAX, 2)), LIMIT)),
            "overflow"
        );
        assert!(
            fmt(apply(&base, &with_ops(&copy(0, 0)), LIMIT)),
            "empty copy"
        );
        let add = [&[OP_ADD][..], &100u32.to_be_bytes(), b"short"].concat();
        assert!(fmt(apply(&base, &with_ops(&add), LIMIT)), "add past end");
        let add0 = [&[OP_ADD][..], &0u32.to_be_bytes()].concat();
        assert!(fmt(apply(&base, &with_ops(&add0), LIMIT)), "empty add");
        // trailing ops that overrun the declared length
        let extra = [good.as_slice(), &copy(0, 1)].concat();
        assert!(fmt(apply(&base, &extra, LIMIT)), "longer than declared");
        // missing ops: shorter than declared
        assert!(fmt(apply(&base, header, LIMIT)), "shorter than declared");
    }

    #[test]
    fn tampered_output_fingerprint_is_caught() {
        let base = code(10);
        let mut d = diff(&base, &code(12));
        d[40] ^= 1; // inside the output hash
        let r = apply(&base, &d, LIMIT);
        assert!(matches!(r, Err(PackError::Format(m)) if m.contains("fingerprint")));
    }

    #[test]
    fn declared_size_over_the_limit_is_refused_before_work() {
        let base = code(10);
        let mut d = diff(&base, &code(12));
        d[68..76].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(matches!(
            apply(&base, &d, LIMIT),
            Err(PackError::TooLarge(_))
        ));
    }
}
