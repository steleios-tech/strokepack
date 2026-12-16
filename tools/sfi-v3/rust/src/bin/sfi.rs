//! The command line. `INDEX_KEY_FILE` names the key file, as for the
//! TypeScript command; the key itself is never an argument.

use sfi::{Suite, WordIndex};
use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::Path;
use std::process::ExitCode;

type Outcome = Result<(), Box<dyn Error>>;

const USAGE: &str = "usage (INDEX_KEY_FILE names the key file):
  sfi build <out.sfi> <words.txt> [language] [--sha512]
                                  one word per line, or word<TAB>language
  sfi search <in.sfi> <word> [language] [limit]
  sfi typed <in.sfi> <word> [language] [limit]
                                  finds mistyped words
  sfi info <in.sfi>               needs no key";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args.as_slice() {
        ["build", rest @ .., "--sha512"] => build(rest, Suite::Sha512),
        ["build", rest @ ..] => build(rest, Suite::Sha384),
        ["search", rest @ ..] => search(rest, false),
        ["typed", rest @ ..] => search(rest, true),
        ["info", path] => Some(info(path)),
        _ => None,
    };
    match done {
        Some(Ok(())) => ExitCode::SUCCESS,
        Some(Err(error)) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
        None => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Reads at most `limit` bytes, so a huge file cannot fill the memory.
fn read(path: impl AsRef<Path>, limit: u64) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut data = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err("file is too large".into());
    }
    Ok(data)
}

fn read_key() -> Result<sfi::MasterKey, Box<dyn Error>> {
    let path: OsString = std::env::var_os("INDEX_KEY_FILE")
        .filter(|path| !path.is_empty())
        .ok_or("set INDEX_KEY_FILE to the key file")?;
    Ok(sfi::parse_key_file(&read(path, sfi::MAX_KEY_FILE_BYTES)?)?)
}

/// `None` means wrong usage, here and below.
fn build(args: &[&str], suite: Suite) -> Option<Outcome> {
    match *args {
        [out, list] => Some(build_file(out, list, "en", suite)),
        [out, list, language] => Some(build_file(out, list, language, suite)),
        _ => None,
    }
}

fn build_file(out: &str, list: &str, language: &str, suite: Suite) -> Outcome {
    // The cheap checks first: a wrong setup should fail before the slow work.
    if !out.ends_with(".sfi") {
        return Err("index files must end in .sfi".into());
    }
    let key = read_key()?;
    let text = read(list, sfi::MAX_WORD_LIST_BYTES)?;
    let words = sfi::parse_word_list(&text, language)?;
    let index = WordIndex::build(words.entries)?;
    let file = sfi::seal_index(&index, &key, suite)?;
    replace(Path::new(out), &file)?;
    if words.too_long > 0 {
        eprintln!(
            "warning: left out {} words of over 24 characters",
            words.too_long
        );
    }
    print_info(&file)
}

/// Writes a new file beside the target, flushes it to disk and renames it into
/// place, so a crash leaves the old file or the new one, never half.
fn replace(path: &Path, data: &[u8]) -> Outcome {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random)?;
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".tmp-{:016x}", u64::from_be_bytes(random)));
    let temporary = Path::new(&name);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(temporary)?;
    let written = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    written
        .and_then(|()| fs::rename(temporary, path))
        .map_err(|error| {
            let _ = fs::remove_file(temporary); // the first error matters more
            error.into()
        })
}

fn search(args: &[&str], typed: bool) -> Option<Outcome> {
    match *args {
        [path, word] => Some(search_file(path, word, "en", "10", typed)),
        [path, word, language] => Some(search_file(path, word, language, "10", typed)),
        [path, word, language, limit] => Some(search_file(path, word, language, limit, typed)),
        _ => None,
    }
}

fn search_file(path: &str, word: &str, language: &str, limit: &str, typed: bool) -> Outcome {
    let limit = limit.parse().map_err(|_| "limit must be 1-1000")?;
    let key = read_key()?;
    let index = sfi::open_index(&read(path, sfi::MAX_FILE_BYTES)?, &key)?;
    let mut out = BufWriter::new(std::io::stdout().lock());
    if typed {
        for m in index.search_typed(word, language, limit)? {
            writeln!(out, "{}\t{}\t{}", m.mistakes, m.word, m.language)?;
        }
    } else {
        for m in index.search(word, language, limit)? {
            writeln!(out, "{:.4}\t{}\t{}", m.cosine, m.word, m.language)?;
        }
    }
    Ok(out.flush()?)
}

fn info(path: &str) -> Outcome {
    print_info(&read(path, sfi::MAX_FILE_BYTES)?)
}

fn print_info(file: &[u8]) -> Outcome {
    let i = sfi::info(file)?;
    writeln!(
        std::io::stdout(),
        r#"{{"suite":"{}","words":{},"trits":{},"bytes":{}}}"#,
        i.suite.name(),
        i.words,
        i.trits,
        file.len()
    )?;
    Ok(())
}
