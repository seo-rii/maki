//! `maki-check` — offline volume format checker (SPEC §43).
//!
//! `maki-check <root>` runs the fast metadata checks; `--deep` additionally
//! verifies checkpoint state, the key canary, the durable mark, the whole
//! journal (with the recovery scanner) and every allocated slot (review
//! M-018). The deep check takes the volume lock: run it after detach. A root
//! this process may not write is checked read-only: nothing is written, the
//! deep check takes the lock shared, and its verdict is at best `unproven`.

// Output goes through `diagnostic!` and the stdout helpers below: the
// `print!` family panics when a write fails (a closed pipe, a full disk),
// which replaces the exit status with 101.
#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Arc;

use maki_backing::Backing;
use maki_format::journal::MAX_JOURNAL_SEGMENT_SIZE;

const USAGE: &str =
    "usage: maki-check <volume-backing-root> [--deep] [--journal-segment-size <bytes>]
       maki-check --help | --version";

/// `eprintln!` that cannot panic. The macro panics when the write fails,
/// and stderr can be a pipe whose reader has gone: the panic would replace
/// the command's exit status with 101. A diagnostic that cannot be
/// delivered is dropped instead.
macro_rules! diagnostic {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($arg)*);
    }};
}

fn usage() -> ExitCode {
    diagnostic!("{USAGE}");
    ExitCode::from(2)
}

/// Write `text` to stdout and flush it.
///
/// `println!` panics when the write fails, and the panic replaces the
/// command's exit status with 101. A reader that has gone (`| head -1`,
/// `| grep -q`) has what it wanted, so a closed pipe is not an error and the
/// command keeps its own verdict; any other failure is returned for the
/// caller to report.
fn print_stdout(text: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Err(error),
        _ => Ok(()),
    }
}

/// Print help or the version, which is all such a command produces.
fn print_result(text: &str) -> ExitCode {
    match print_stdout(text) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            diagnostic!("error: writing the output failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    // The store reports adopted shards and repaired allocation maps through
    // `tracing`; the checker must not drop them (R4-001).
    maki_core::logging::install_default_logging();
    // Opening a volume keeps every shard data file open (BUG-124).
    if let Err(e) = maki_backing::raise_open_file_limit() {
        diagnostic!("warning: cannot raise the open-file soft limit: {e}");
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    // Help and the version are answered only as the sole argument, as by the
    // other binaries: anywhere else they are misuse, so a wrapper that
    // appends arguments never turns a check into a no-op that exits 0, the
    // status of a passed check.
    if let [only] = args.as_slice() {
        match only.to_str() {
            Some("--help" | "-h") => return print_result(&format!("{USAGE}\n")),
            Some("--version" | "-V") => {
                return print_result(&format!("maki-check {}\n", env!("CARGO_PKG_VERSION")));
            }
            _ => {}
        }
    }
    let mut root: Option<&std::path::Path> = None;
    let mut deep = false;
    let mut segment_size: u64 = 256 << 20;
    let mut seen: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let option = args[i].to_str();
        // A repeated option is refused rather than letting the last one win,
        // which would hide a typo.
        if let Some(name @ ("--deep" | "--journal-segment-size")) = option {
            if seen.contains(&name) {
                diagnostic!("error: duplicate option: {name}");
                return usage();
            }
            seen.push(name);
        }
        match option {
            Some("--deep") => deep = true,
            Some("--journal-segment-size") => {
                i += 1;
                // Only a size a configuration can hold: the deep check bounds
                // segment files by the largest any of them produces, and a
                // larger value would lift that bound and pass a segment that
                // attach refuses as corrupt.
                match args.get(i).and_then(|v| v.to_str()?.parse::<u64>().ok()) {
                    Some(v) if (1..=MAX_JOURNAL_SEGMENT_SIZE).contains(&v) => segment_size = v,
                    Some(v) => {
                        diagnostic!(
                            "error: --journal-segment-size {v} is out of range: it must be \
                             1 to {MAX_JOURNAL_SEGMENT_SIZE} bytes (1 GiB)"
                        );
                        return usage();
                    }
                    None => return usage(),
                }
            }
            _ if args[i].as_encoded_bytes().starts_with(b"-") => return usage(),
            _ if root.is_none() => root = Some(std::path::Path::new(&args[i])),
            _ => return usage(),
        }
        i += 1;
    }
    let Some(root) = root else {
        return usage();
    };
    // `FileBacking::new` creates a missing root; an offline checker must
    // never mutate, so a root that is not an existing directory is refused
    // first (R5-026).
    let display = root.display();
    match std::fs::metadata(root) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            diagnostic!("error: {display}: not a directory");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            diagnostic!("error: {display}: {e}");
            return ExitCode::FAILURE;
        }
    }
    // A rollback-protected root keeps the volume inside an outer format that
    // only the configured daemon path can open (BUG-110).
    if root.join(maki_backing::ROLLBACK_MARKER).exists() {
        diagnostic!(
            "error: {display} is a rollback-protected backing; maki-check cannot open its \
             outer format. Run `maki check <config.toml> [--deep]` with the volume configuration"
        );
        return ExitCode::FAILURE;
    }
    // A root this process may not write (a read-only mount, a tree it may
    // not write; Linux only) is read through a view that creates, writes,
    // syncs and removes nothing; the report says what that cannot prove. The
    // view asked is the view read. Elsewhere the check opens the root as
    // before.
    let backing = match maki_backing::FileBacking::read_only(root).and_then(|view| {
        if view.may_write()? {
            maki_backing::FileBacking::new(root)
        } else {
            Ok(view)
        }
    }) {
        Ok(b) => b,
        Err(e) => {
            diagnostic!("error: {display}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let report = if deep {
        maki_core::check::deep_check(Arc::new(backing) as Arc<dyn Backing>, segment_size)
            .map_err(|e| e.to_string())
    } else {
        maki_format::checker::check_volume(&backing).map_err(|e| e.to_string())
    };
    match report {
        Ok(report) => {
            // A reader that has gone leaves the verdict to the exit status.
            // A report that could not be written is an error, which still
            // names the verdict.
            if let Err(error) = print_stdout(&report.render()) {
                let verdict = report.verdict();
                diagnostic!("error: check {verdict}, but writing the report failed: {error}");
                return ExitCode::FAILURE;
            }
            if report.ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            diagnostic!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
