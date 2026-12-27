//! `maki` — administrative CLI (SPEC §7).
//!
//! Volume lifecycle (`volume create/inspect`, `check`) works everywhere;
//! `key generate` and `volume setup`, which prepare a new local-key volume
//! on a host, need Unix; runtime commands (`status`, `metrics`, `checkpoint`, `drain`, `reload`) talk to
//! the daemon control socket (Unix). `attach`/`detach`/`grow` are not run
//! here: `maki` prints the command for the privileged helper `maki-attach`
//! and exits 3.

// Output goes through `diagnostic!` and the stdout helpers below: the
// `print!` family panics when a write fails (a closed pipe, a full disk),
// which replaces the exit status with 101.
#![deny(clippy::print_stdout, clippy::print_stderr)]

#[path = "../../output.rs"]
mod output;
use output::{diagnostic, print_stdout};

#[cfg(unix)]
mod setup;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage:
  maki volume setup <name> --size <size> [--backing-root <dir>] [--discard] [--container <layout>]
    as root: a new local-key volume in one step (key, configuration, backing
    directory, create). For exports large enough for XFS and LVM, run
    `maki-attach provision --volume <name>`
    keep --backing-root outside /tmp, /var/tmp, /home, /root and /run/user
    so the packaged service can see it
  maki key generate <key-file> [--bytes 32|64]  create a local-provider key file; never replaces one
  maki volume create <config.toml> [--discard]  initialize a volume (opt-in v3 discard)
  maki volume inspect <config.toml>    print volume metadata
  maki volume witness <config.toml>    inspect remote authority without claiming a writer
  maki volume gc <config.toml>         reclaim quiescent remote writer namespaces
  maki volume resume-enrollment <admin-config> <fence> <storage-uuid> [--discard]
  maki volume snapshot <config.toml> <backup-dir>  capture an offline remote backing
  maki volume takeover <admin-config> <fence> <current-root-hex>
  maki volume restore <admin-config> <backup-dir> <fence> <current-root-hex> <snapshot-root-hex>
  maki check <config.toml> [--deep] [--require-witness]    offline format and configuration check
    --deep checks the journal, checkpoint and slots
    --require-witness verifies the backing against an independent witness, read-only
  maki status <config.toml>            daemon status (control socket)
  maki metrics <config.toml>           metrics snapshot (control socket)
  maki checkpoint <config.toml>        graceful checkpoint (control socket)
  maki drain <config.toml>             close I/O admission, flush and checkpoint
  maki reload <config.toml> cache [--max-bytes <size>] [--ttl <duration>]
  maki reload <config.toml> <section>  hot config reload (control socket); sections:
    cache, retry, circuit-breaker, batch, limits, timeouts, semaphores, endpoints, credentials
    control commands take --socket <path> in place of <config.toml>, e.g.
    --socket /run/maki-control/<volume>/control.sock for maki-admin members,
    and --timeout <seconds> (default 60; 600 for checkpoint and drain)
  maki attach|detach|grow ...          not run here: prints the privileged maki-attach command to run (exit 3)
  maki --help | --version";

/// Misuse: the usage on stderr, status 2.
fn usage() -> ExitCode {
    diagnostic!("{USAGE}");
    ExitCode::from(2)
}

/// Misuse with its reason: an option or argument the command cannot use,
/// refused before anything is read or contacted. Status 2, like [`usage`];
/// a command that fails exits 1 ([`fail`]).
fn misuse(message: String) -> ExitCode {
    diagnostic!("error: {message}");
    ExitCode::from(2)
}

struct Operands<'a> {
    words: Vec<&'a str>,
    /// The operand after the command's own words: the volume configuration
    /// for most commands, the key file of `key generate`, the volume name
    /// of `volume setup`.
    config: Option<&'a Path>,
    backup: Option<&'a Path>,
}

/// Separate native pathname operands from command and protocol text after
/// removing global options. A leading dash where a path or section belongs
/// is a misplaced option; even a non-Unicode filename can start with one.
fn operands(args: &[OsString], by_socket: bool) -> Result<Operands<'_>, String> {
    let word = |index: usize| args.get(index).and_then(|arg| arg.to_str());
    let command = word(0);
    let config = match command {
        Some("volume" | "key") => Some(2),
        Some(command)
            if !by_socket && (command == "check" || control_timeout(command).is_some()) =>
        {
            Some(1)
        }
        _ => None,
    };
    let backup = command == Some("volume") && matches!(word(1), Some("snapshot" | "restore"));
    let mut parsed = Operands {
        words: Vec::new(),
        config: None,
        backup: None,
    };
    for (index, arg) in args.iter().enumerate() {
        let what = if Some(index) == config {
            parsed.config = Some(Path::new(arg));
            if command == Some("key") {
                Some("the key file")
            } else if command == Some("volume") && word(1) == Some("setup") {
                Some("the volume name")
            } else if command == Some("volume")
                && matches!(word(1), Some("takeover" | "restore" | "resume-enrollment"))
            {
                Some("the administrator configuration")
            } else {
                Some("the volume configuration")
            }
        } else if backup && index == 3 {
            parsed.backup = Some(Path::new(arg));
            Some("the backup directory")
        } else {
            None
        };
        let section = command == Some("reload") && index == if by_socket { 1 } else { 2 };
        if let Some(description) = what.or(section.then_some("the reload section")) {
            if arg.as_encoded_bytes().starts_with(b"-") {
                return Err(format!(
                    "expected {description}, found the option {arg:?}\n{USAGE}"
                ));
            }
        }
        if what.is_none() {
            parsed.words.push(
                arg.to_str()
                    .ok_or("command-line arguments must be valid UTF-8")?,
            );
        }
    }
    Ok(parsed)
}

/// Print the result of a command that produces nothing else: output that
/// could not be written is its failure.
fn print_result(text: &str) -> Result<(), String> {
    print_stdout(text).map_err(|error| format!("writing the output failed: {error}"))
}

/// The exit status of a command that completes or reports one error.
fn finish(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => fail(error),
    }
}

/// Read a volume configuration through the checked reader: the file decides
/// where plaintext and credentials go, so one another user could write or
/// substitute is refused before it is parsed (SPEC §8).
fn read_config_text(path: &std::path::Path) -> Result<String, String> {
    maki_nbdkit::config_file::read_volume_config(path)
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// Apply the configured process protections before loading a metadata
/// key or a remote witness TLS identity.
fn protect_offline_credentials(config: &maki_format::config::VolumeConfig) -> Result<(), String> {
    if config.backing.metadata_key.is_some()
        || config
            .backing
            .rollback_protection
            .as_ref()
            .is_some_and(|rollback| rollback.remote.is_some())
    {
        maki_nbdkit::security::protect_credentials(config).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn read_config(
    path: impl AsRef<std::path::Path>,
) -> Result<maki_format::config::VolumeConfig, String> {
    let path = path.as_ref();
    let raw = read_config_text(path)?;
    let cfg = maki_format::config::parse_config(&raw).map_err(|e| e.to_string())?;
    cfg.validate().map_err(|e| e.to_string())?;
    protect_offline_credentials(&cfg)?;
    Ok(cfg)
}

/// Default bound on a control-socket round trip. A stalled daemon (a
/// checkpoint holding the volume lock, a provider that never answers) must
/// not hang the operator's shell forever; `--timeout <seconds>` overrides.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(60);
/// A checkpoint legitimately takes a while on a large journal.
const CHECKPOINT_TIMEOUT: Duration = Duration::from_secs(600);

/// The control commands, which talk to the daemon's control socket, each
/// with the bound on its round trip that `--timeout` overrides. `--socket`
/// applies to these alone. `operands`, `main` and `run_control` read this
/// table; `USAGE` lists the same commands.
const CONTROL_COMMANDS: [(&str, Duration); 5] = [
    ("status", CONTROL_TIMEOUT),
    ("metrics", CONTROL_TIMEOUT),
    ("checkpoint", CHECKPOINT_TIMEOUT),
    ("drain", CHECKPOINT_TIMEOUT),
    ("reload", CONTROL_TIMEOUT),
];

/// The sections `reload` names: those SPEC 20 lists as reloadable, which
/// the daemon's control backend (`maki-nbdkit` `control.rs`) answers. Any
/// other word is refused here before anything is read or contacted: with
/// `--socket`, a forgotten section leaves the configuration's path in its
/// place, which was sent to the daemon as the section.
const RELOAD_SECTIONS: [&str; 9] = [
    "cache",
    "retry",
    "circuit-breaker",
    "batch",
    "limits",
    "timeouts",
    "semaphores",
    "endpoints",
    "credentials",
];

/// The default round-trip bound of a control command; `None` for any other
/// command.
fn control_timeout(command: &str) -> Option<Duration> {
    CONTROL_COMMANDS
        .iter()
        .find(|(name, _)| *name == command)
        .map(|(_, timeout)| *timeout)
}

/// The privileged helper's verbs: `maki` only prints the `maki-attach`
/// command for them, with every option the helper takes.
const HELPER_COMMANDS: [&str; 3] = ["attach", "detach", "grow"];

/// What the global options make of a command line, before any operand is
/// read.
#[derive(Debug, PartialEq)]
enum Route {
    /// A helper verb: print the `maki-attach` command with these arguments
    /// and exit 3.
    Helper(Vec<OsString>),
    /// Misuse with its reason, status 2.
    Misuse(String),
    /// Any other command, with `--timeout` and `--socket` removed.
    Command {
        args: Vec<OsString>,
        socket: Option<PathBuf>,
        timeout: Option<Duration>,
    },
}

/// Take the global options `--timeout <seconds>` and `--socket <path>` off
/// the command line. Pure: nothing is read or contacted, so every
/// combination of command, option, position and repetition is pinned by the
/// unit tests below.
fn route(args: Vec<OsString>) -> Route {
    // Find the command before validating option values. Offline commands
    // refuse any timeout, and a socket before a helper has its own diagnostic
    // regardless of the helper's options. Both global options take one value.
    let mut leading_socket = false;
    let mut command = None;
    for word in args.iter().step_by(2) {
        if word == "--socket" {
            leading_socket = true;
        } else if word != "--timeout" {
            command = word.to_str();
            break;
        }
    }
    let helper = command.filter(|word| HELPER_COMMANDS.contains(word));
    if let Some(verb) = helper {
        if leading_socket {
            let commands: Vec<_> = CONTROL_COMMANDS.iter().map(|(name, _)| *name).collect();
            return Route::Misuse(format!(
                "--socket before {verb} is the control socket option, which only the control \
                 commands take ({}); give the helper's NBD socket after the verb",
                commands.join(", ")
            ));
        }
    } else if command.and_then(control_timeout).is_none()
        && args.iter().any(|arg| arg == "--timeout")
    {
        let commands: Vec<_> = CONTROL_COMMANDS.iter().map(|(name, _)| *name).collect();
        return Route::Misuse(format!(
            "--timeout applies only to the control commands ({})\n{USAGE}",
            commands.join(", ")
        ));
    }

    // Consume each value beside its option, before removing any other pair.
    // Otherwise `--socket --timeout 5 path` could connect to `path`.
    let is_helper = helper.is_some();
    let mut words = Vec::with_capacity(args.len());
    let mut socket = None;
    let mut timeout = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "--timeout" {
            if timeout.is_some() {
                return Route::Misuse("duplicate option: --timeout".into());
            }
            let Some(value) = args.next() else {
                return Route::Misuse("--timeout needs a value in seconds".into());
            };
            let Some(seconds) = value
                .to_str()
                .and_then(|text| text.parse().ok())
                .filter(|s| *s > 0)
            else {
                return Route::Misuse(format!(
                    "--timeout: {value:?} is not a positive number of seconds"
                ));
            };
            timeout = Some(Duration::from_secs(seconds));
        } else if arg == "--socket" {
            if socket.is_some() {
                return Route::Misuse("duplicate option: --socket".into());
            }
            let Some(path) = args
                .next()
                .filter(|path| !path.is_empty() && !path.as_encoded_bytes().starts_with(b"--"))
            else {
                return Route::Misuse("--socket needs the control socket path".into());
            };
            socket = Some(path.into());
        } else {
            words.push(arg);
            if is_helper {
                // All options after the verb belong to the helper.
                words.extend(args);
                return Route::Helper(words);
            }
        }
    }
    Route::Command {
        args: words,
        socket,
        timeout,
    }
}

/// Where a control command connects (BUG-108). The volume configuration
/// names the socket; `--socket` gives it directly, for a `maki-admin` member
/// who cannot read the root-owned configuration. Non-Unix builds refuse
/// every control command before connecting.
#[cfg_attr(not(unix), allow(dead_code))]
enum ControlTarget<'a> {
    Config(&'a Path),
    Socket(PathBuf),
}

#[cfg_attr(not(unix), allow(dead_code))]
impl ControlTarget<'_> {
    /// Only the socket address is needed: the configuration is parsed, not
    /// validated, so one edited for the next start cannot block `drain` on
    /// the running daemon. It is still read through the checked reader: a
    /// substituted file would send the command to another listener.
    fn socket(&self) -> Result<PathBuf, String> {
        match self {
            Self::Socket(path) => Ok(path.clone()),
            Self::Config(config) => {
                let raw = maki_nbdkit::config_file::read_volume_config(config).map_err(|e| {
                    if e.is_access_denied() {
                        format!(
                            "{}: {e}; without access to the volume configuration pass \
                             --socket /run/maki-control/<volume>/control.sock",
                            config.display()
                        )
                    } else {
                        format!("{}: {e}", config.display())
                    }
                })?;
                let cfg = maki_format::config::parse_config(&raw).map_err(|e| e.to_string())?;
                Ok(maki_nbdkit::daemon::control_socket_path(&cfg).into())
            }
        }
    }
}

fn main() -> ExitCode {
    // Store repairs and recovery decisions are reported through `tracing`;
    // an offline check or volume creation must show them too (R4-001).
    maki_core::logging::install_default_logging();
    // Opening a volume keeps every shard data file open (BUG-124).
    if let Err(e) = maki_backing::raise_open_file_limit() {
        diagnostic!("warning: cannot raise the open-file soft limit: {e}");
    }
    let (args, socket, timeout) = match route(std::env::args_os().skip(1).collect()) {
        Route::Helper(args) => return privileged_helper(&args),
        Route::Misuse(error) => return misuse(error),
        Route::Command {
            args,
            socket,
            timeout,
        } => (args, socket, timeout),
    };
    let Operands {
        words,
        config,
        backup,
    } = match operands(&args, socket.is_some()) {
        Ok(parsed) => parsed,
        Err(error) => return misuse(error),
    };
    if let Some(socket) = socket {
        return control_by_socket(&words, socket, timeout);
    }
    match (config, words.as_slice()) {
        // BUG-112: asking for help is not misuse.
        (None, ["--help" | "-h" | "help"]) => finish(print_result(&format!("{USAGE}\n"))),
        (None, ["--version" | "-V"]) => finish(print_result(&format!(
            "maki {}\n",
            env!("CARGO_PKG_VERSION")
        ))),
        (Some(key), ["key", "generate", options @ ..]) => key_generate(key, options),
        (Some(name), ["volume", "setup", options @ ..]) => volume_setup(name, options),
        (Some(config), ["volume", "inspect"]) => finish(inspect(config)),
        (Some(config), ["volume", "create"] | ["volume", "create", "--discard"]) => {
            let raw = match read_config_text(config) {
                Ok(raw) => raw,
                Err(e) => return fail(e),
            };
            let creation = match maki_nbdkit::daemon::VolumeCreationConfig::parse(&raw) {
                Ok(creation) => creation,
                Err(error) => return fail(error.to_string()),
            };
            if let Err(error) = protect_offline_credentials(creation.config()) {
                return fail(error);
            }
            match creation.create(words.len() == 3) {
                Ok(sb) => {
                    let cfg = creation.config();
                    let name = &cfg.volume.name;
                    // Creation is already durable. Report output errors without
                    // making callers retry a successfully initialized volume.
                    let summary = output::write_output(io::stdout().lock(), |out| {
                        writeln!(
                            out,
                            "created volume {name} (provider {}, uuid {}, {} bytes virtual, slot size {})",
                            sb.provider_type,
                            sb.volume_uuid,
                            sb.geometry.max_virtual_size,
                            sb.geometry.slot_size
                        )
                    });
                    if let Err(error) = summary {
                        diagnostic!("warning: volume {name} was created, but writing the creation summary failed: {error}");
                    }
                    if let Some(hint) = ownership_hint(running_as_root(), cfg) {
                        let _ = writeln!(io::stderr().lock(), "warning: {hint}");
                    }
                    for warning in cfg.warnings() {
                        let _ = writeln!(io::stderr().lock(), "warning: {warning}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e.to_string()),
            }
        }
        (Some(config), ["volume", verb, tail @ ..]) => {
            // A malformed approval is misuse, refused before the
            // configuration is read.
            let command = match (*verb, backup, tail) {
                ("witness", None, []) => Ok(RemoteVolume::Witness),
                ("gc", None, []) => Ok(RemoteVolume::Gc),
                ("snapshot", Some(directory), []) => Ok(RemoteVolume::Snapshot { directory }),
                ("resume-enrollment", None, [fence, identity] | [fence, identity, "--discard"]) => {
                    enrollment_approval(fence, identity).map(|(fence, identity)| {
                        RemoteVolume::ResumeEnrollment {
                            fence,
                            identity,
                            discard: tail.len() == 3,
                        }
                    })
                }
                ("takeover", None, [fence, root]) => {
                    Approval::parse(fence, root).map(|approval| RemoteVolume::Takeover { approval })
                }
                ("restore", Some(directory), [fence, root, approved_source]) => {
                    Approval::parse(fence, root).and_then(|approval| {
                        Ok(RemoteVolume::Restore {
                            directory,
                            approval,
                            approved_source: approved_hash(approved_source)?,
                        })
                    })
                }
                _ => return usage(),
            };
            let command = match command {
                Ok(command) => command,
                Err(error) => return misuse(error),
            };
            let inspects = matches!(command, RemoteVolume::Witness);
            match remote_volume(config, command) {
                // `witness` only reports.
                Ok(reported) if inspects => {
                    let status = finish(print_result(&reported.line));
                    reported.print_approval();
                    status
                }
                // The others have changed the authority or the backing by
                // now, and most refuse a retry with the same approval. Like
                // `volume create`, they report an output error and succeed.
                Ok(reported) => {
                    if let Err(error) = print_stdout(&reported.line) {
                        let _ = writeln!(
                            io::stderr().lock(),
                            "warning: volume {verb} completed, but writing its result failed: {error}"
                        );
                    }
                    reported.print_approval();
                    ExitCode::SUCCESS
                }
                Err(error) => fail(error),
            }
        }
        (
            Some(config),
            ["check"]
            | ["check", "--deep" | "--require-witness"]
            | ["check", "--deep", "--require-witness"]
            | ["check", "--require-witness", "--deep"],
        ) => match check(
            config,
            words.contains(&"--deep"),
            words.contains(&"--require-witness"),
        ) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(e) => fail(e),
        },
        (Some(config), words) => {
            run_control(&ControlTarget::Config(config), words, timeout).unwrap_or_else(usage)
        }
        _ => usage(),
    }
}

/// `maki key generate <key-file> [--bytes 32|64]`.
fn key_generate(path: &Path, options: &[&str]) -> ExitCode {
    let length = match options {
        [] => 32,
        ["--bytes", "32"] => 32,
        ["--bytes", "64"] => 64,
        ["--bytes", other] => {
            return misuse(format!(
                "--bytes: {other:?} is not a key length; 32 (local-aes-gcm-siv, the default) \
                 or 64 (local-aes-xts)"
            ))
        }
        ["--bytes"] => return misuse("--bytes needs a key length: 32 or 64".into()),
        _ => return usage(),
    };
    #[cfg(unix)]
    {
        match setup::generate_key(path, length).map(drop) {
            Ok(()) => {
                // The key is published: an output error does not undo it.
                if let Err(error) = print_stdout(&format!(
                    "created key {} ({length} bytes, mode 0400). Back it up separately from the \
                     volume's backing directory: without it the volume is unreadable.\n",
                    path.display()
                )) {
                    diagnostic!(
                        "warning: the key {} was created, but writing the confirmation failed: {error}",
                        path.display()
                    );
                }
                ExitCode::SUCCESS
            }
            Err(error) => fail(error),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, length);
        diagnostic!("key generate requires Linux");
        ExitCode::from(3)
    }
}

/// `maki volume setup <name> --size <size> [--backing-root <dir>] [--discard]
/// [--container <layout>]`.
fn volume_setup(name: &Path, options: &[&str]) -> ExitCode {
    let Some(name) = name.to_str() else {
        return misuse("the volume name must be valid UTF-8".into());
    };
    let mut size = None;
    let mut backing_root = None;
    let mut container = None;
    let mut discard = false;
    let mut options = options.iter();
    while let Some(option) = options.next() {
        let slot = match *option {
            "--size" => &mut size,
            "--backing-root" => &mut backing_root,
            "--container" => &mut container,
            "--discard" if !discard => {
                discard = true;
                continue;
            }
            "--discard" => return misuse("duplicate option: --discard".into()),
            other => return misuse(format!("volume setup: unknown option {other:?}\n{USAGE}")),
        };
        if slot.is_some() {
            return misuse(format!("duplicate option: {option}"));
        }
        let Some(value) = options
            .next()
            .filter(|value| !value.is_empty() && !value.starts_with('-'))
        else {
            return misuse(format!("{option} needs a value"));
        };
        *slot = Some(*value);
    }
    let Some(size) = size else {
        return misuse(
            "volume setup needs --size <size>, the size of the block device the volume \
             exports, such as 8GiB; it is fixed at creation"
                .into(),
        );
    };
    #[cfg(unix)]
    {
        let request = setup::Request {
            volume: name,
            size,
            backing_root,
            discard,
            container,
        };
        // What cannot be a volume is misuse, whoever runs the command.
        let default_root = format!("{}/{name}", setup::STATE);
        if let Err(error) = setup::volume_configuration(
            name,
            size,
            backing_root.unwrap_or(&default_root),
            container,
        ) {
            return misuse(error);
        }
        let created =
            match setup::Layout::system().and_then(|layout| setup::setup(&layout, &request)) {
                Ok(created) => created,
                Err(error) => return fail(error),
            };
        // The volume is durable: like `volume create`, report an output
        // error without making the caller retry a finished setup.
        let sb = &created.superblock;
        let summary = format!(
            "created volume {name} (provider {}, uuid {}, {} bytes virtual) in {}\n\
             configuration: {}\n\
             key: {} (back it up separately from the backing directory: without it the volume is unreadable)\n\
             {}\n",
            sb.provider_type,
            sb.volume_uuid,
            sb.geometry.max_virtual_size,
            created.backing_root.display(),
            created.config.display(),
            created.key.display(),
            created.next_step(),
        );
        if let Err(error) = print_stdout(&summary) {
            diagnostic!(
                "warning: volume {name} was set up, but writing the summary failed: {error}"
            );
        }
        if let Some(warning) = created.warning() {
            diagnostic!("warning: {warning}");
        }
        ExitCode::SUCCESS
    }
    #[cfg(not(unix))]
    {
        let _ = (name, size, backing_root, discard, container);
        diagnostic!("volume setup requires Linux");
        ExitCode::from(3)
    }
}

fn shell_word(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+-.,/@%:=".contains(&b))
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn privileged_helper(args: &[OsString]) -> ExitCode {
    let Some(words) = args
        .iter()
        .map(|arg| arg.to_str().map(shell_word))
        .collect::<Option<Vec<_>>>()
    else {
        return misuse("command-line arguments must be valid UTF-8".into());
    };
    let command = words.join(" ");
    diagnostic!("this operation requires the privileged helper: run `maki-attach {command}`");
    ExitCode::from(3)
}

/// Run the control command `words` (the command and its operands after the
/// configuration) against `target`, with `timeout` or the command's default
/// bound; `None` when `words` is no control command's shape.
fn run_control(
    target: &ControlTarget<'_>,
    words: &[&str],
    timeout: Option<Duration>,
) -> Option<ExitCode> {
    let (command, operands) = words.split_first()?;
    let timeout = timeout.unwrap_or(control_timeout(command)?);
    let null = serde_json::Value::Null;
    Some(match (*command, operands) {
        ("reload", ["cache", flags @ ..]) => reload_cache(target, flags, timeout),
        ("reload", [section]) if !RELOAD_SECTIONS.contains(section) => misuse(format!(
            "reload: unknown section {section:?}; the sections are {}",
            RELOAD_SECTIONS.join(", ")
        )),
        ("reload", [section]) => control(target, "reload", Some(section), null, timeout),
        ("reload", _) | (_, [_, ..]) => return None,
        (command, []) => control(target, command, None, null, timeout),
    })
}

/// The control commands with `--socket <path>` in place of the volume
/// configuration; any other command refuses the option.
fn control_by_socket(argv: &[&str], socket: PathBuf, timeout: Option<Duration>) -> ExitCode {
    if let Some(status) = run_control(&ControlTarget::Socket(socket), argv, timeout) {
        return status;
    }
    match argv.first() {
        Some(command) if control_timeout(command).is_some() => {
            misuse("pass either a volume configuration or --socket <path>, not both".to_string())
        }
        _ => {
            let commands: Vec<_> = CONTROL_COMMANDS.iter().map(|(name, _)| *name).collect();
            misuse(format!(
                "--socket applies only to the control commands ({})",
                commands.join(", ")
            ))
        }
    }
}

fn reload_cache(target: &ControlTarget<'_>, flags: &[&str], timeout: Duration) -> ExitCode {
    let mut max_bytes = None;
    let mut ttl = None;
    let mut args = flags.iter();
    while let Some(flag) = args.next() {
        if !matches!(*flag, "--max-bytes" | "--ttl") {
            return misuse(format!("reload cache: unknown option {flag:?}"));
        }
        let Some(value) = args.next() else {
            return misuse(format!("reload cache: {flag} needs a value"));
        };
        match *flag {
            "--max-bytes" => {
                if max_bytes.is_some() {
                    return misuse("reload cache: duplicate --max-bytes".into());
                }
                // The syntax of `cache.max_bytes`: a byte count, bare or with
                // a B/KiB/MiB/GiB/TiB suffix. The daemon takes the count.
                let Ok(value) = value.parse::<maki_format::config::ByteSize>() else {
                    return misuse(format!("--max-bytes: {value:?} is not a byte size"));
                };
                max_bytes = Some(value.0);
            }
            "--ttl" => {
                if ttl.is_some() {
                    return misuse("reload cache: duplicate --ttl".into());
                }
                match value.parse::<maki_format::config::MakiDuration>() {
                    Ok(duration) if !duration.0.is_zero() => ttl = Some(*value),
                    _ => return misuse(format!("--ttl: {value:?} is not a positive duration")),
                }
            }
            _ => unreachable!(),
        }
    }
    if max_bytes.is_none() && ttl.is_none() {
        return misuse("reload cache needs a new size, a new TTL or both: maki reload <config> cache [--max-bytes <size>] [--ttl <duration>]".into());
    }
    // An omitted setting keeps its current value.
    let mut payload = serde_json::json!({});
    if let Some(max_bytes) = max_bytes {
        payload["max_bytes"] = serde_json::json!(max_bytes);
    }
    if let Some(ttl) = ttl {
        payload["ttl"] = serde_json::json!(ttl);
    }
    control(target, "reload", Some("cache"), payload, timeout)
}

/// The backing tree is created owner-only, and a root-owned entry in it is
/// unreadable to the `maki` daemon user (SPEC 8: `maki:maki 0700`). Root
/// creates each file and directory for the owner of the directory it creates
/// it in, so what it leaves root-owned is a backing root or local rollback
/// witness directory that root owns, such as one that did not exist and the
/// command had to create, and everything below one. Name each path that
/// holds such an entry.
fn ownership_hint(as_root: bool, cfg: &maki_format::config::VolumeConfig) -> Option<String> {
    if !as_root {
        return None;
    }
    let local_witness = cfg
        .backing
        .rollback_protection
        .as_ref()
        .filter(|rollback| rollback.remote.is_none() && !rollback.witness_root.is_empty())
        .map(|rollback| rollback.witness_root.as_str());
    let held: Vec<(&str, &str)> = [("the volume tree", cfg.backing.root.as_str())]
        .into_iter()
        .chain(local_witness.map(|witness| ("the rollback witness in", witness)))
        .filter(|(_, path)| holds_root_owned_entry(std::path::Path::new(path)))
        .collect();
    if held.is_empty() {
        return None;
    }
    let named: Vec<String> = held
        .iter()
        .map(|(what, path)| format!("{what} {path}"))
        .collect();
    let arguments: Vec<String> = held.iter().map(|(_, path)| shell_word(path)).collect();
    let next = if cfg.backing.metadata_key.is_some() {
        "create its directories for the daemon user and run `maki volume create <config.toml>` \
         as a user who can read the metadata key"
    } else {
        "create its directories for that user and run `runuser -u maki -- maki volume create <config.toml>`"
    };
    Some(format!(
        "{} {} entries created owner-only by root; the daemon runs as the maki user and \
         cannot open them: run `chown -R maki:maki {}` before starting the service. \
         To avoid this for the next volume, {next}",
        named.join(" and "),
        if held.len() == 1 { "holds" } else { "hold" },
        arguments.join(" ")
    ))
}

/// Whether `path` or anything below it is owned by root. An entry that
/// cannot be described counts, so the warning errs towards a hand-back.
#[cfg(unix)]
fn holds_root_owned_entry(path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return true;
    };
    if metadata.uid() == 0 {
        return true;
    }
    if !metadata.is_dir() {
        return false;
    }
    match std::fs::read_dir(path) {
        Ok(mut entries) => entries.any(|entry| match entry {
            Ok(entry) => holds_root_owned_entry(&entry.path()),
            Err(_) => true,
        }),
        Err(_) => true,
    }
}

#[cfg(not(unix))]
fn holds_root_owned_entry(_path: &std::path::Path) -> bool {
    true
}

#[cfg(unix)]
fn running_as_root() -> bool {
    // SAFETY: plain geteuid.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
fn running_as_root() -> bool {
    false
}

fn fail(message: String) -> ExitCode {
    diagnostic!("error: {message}");
    ExitCode::FAILURE
}

fn witness_record(
    rpc: &dyn maki_backing::remote_witness::Rpc,
) -> Result<maki_backing::remote_witness::Record, String> {
    use maki_backing::remote_witness::{Action, Request};
    let record = rpc
        .call(&Request {
            authorization: None,
            operation_id: *uuid::Uuid::new_v4().as_bytes(),
            expected: None,
            action: Action::Inspect,
        })
        .map_err(|e| e.to_string())?;
    record.validate().map_err(|e| e.to_string())?;
    Ok(record)
}

fn approved_hash(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("approved roots must be 64 lower-case hexadecimal characters".into());
    }
    let mut hash = [0; 32];
    for (index, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|_| "invalid approved root")?;
    }
    Ok(hash)
}

/// The fence and current root an administrator approved for a takeover or
/// a restore.
struct Approval {
    fence: u64,
    root: [u8; 32],
}

impl Approval {
    fn parse(fence: &str, root: &str) -> Result<Self, String> {
        Ok(Self {
            fence: fence
                .parse()
                .map_err(|_| "expected fence must be an unsigned integer")?,
            root: approved_hash(root)?,
        })
    }
}

/// The fence and storage identity of the never-activated authority that
/// `resume-enrollment` is approved for.
fn enrollment_approval(fence: &str, identity: &str) -> Result<(u64, uuid::Uuid), String> {
    let fence = fence
        .parse()
        .map_err(|_| "approved fence must be an unsigned integer")?;
    let identity =
        uuid::Uuid::parse_str(identity).map_err(|_| "approved storage identity must be a UUID")?;
    if identity.is_nil() {
        return Err("approved storage identity must be nonzero".into());
    }
    Ok((fence, identity))
}

fn approved_record(
    rpc: &dyn maki_backing::remote_witness::Rpc,
    approval: &Approval,
) -> Result<maki_backing::remote_witness::Record, String> {
    let record = witness_record(rpc)?;
    if record.fence != approval.fence
        || record.current.as_ref().map(|current| current.anchor.root) != Some(approval.root)
    {
        return Err("authority changed or approval does not match its current fence/root; inspect and obtain a new approval".into());
    }
    Ok(record)
}

/// Release the writer session that a takeover or a restore (`completed`)
/// claimed, and confirm the release by inspecting the authority. The
/// release is not left to the drop of the backing, which discards its
/// error: a failure names what completed and why the release failed. The
/// transition stands either way, so the approval is not given again.
fn release_and_confirm(
    backing: maki_backing::RollbackBacking,
    completed: &str,
    rpc: &dyn maki_backing::remote_witness::Rpc,
    before: &maki_backing::remote_witness::Record,
    restored: bool,
) -> Result<maki_backing::remote_witness::Record, String> {
    use maki_backing::Backing as _;
    // The release itself sends a request the authority did not answer once
    // more, with the same operation id.
    let released = backing.release_writer();
    drop(backing);
    if let Err(error) = released {
        return Err(format!(
            "the {completed} completed, but the release of its writer session at the remote \
             witness failed: {error}; do not run it again: inspect the authority with \
             `maki volume witness` and confirm that any active writer is stale before takeover"
        ));
    }
    confirm_released(rpc, before, restored)
        .map_err(|error| format!("the {completed} completed, but {error}"))
}

fn confirm_released(
    rpc: &dyn maki_backing::remote_witness::Rpc,
    before: &maki_backing::remote_witness::Record,
    restored: bool,
) -> Result<maki_backing::remote_witness::Record, String> {
    use maki_backing::remote_witness::Phase;
    let after = witness_record(rpc).map_err(|error| {
        format!(
            "its writer release could not be confirmed: the authority could not be \
             inspected ({error}); inspect authority before proceeding"
        )
    })?;
    let old = before.current.as_ref().ok_or("uninitialized authority")?;
    let current = after
        .current
        .as_ref()
        .ok_or("authority lost its current descriptor")?;
    if after.identity != before.identity
        || after.phase != Phase::Released
        || Some(after.fence) != before.fence.checked_add(1)
        || Some(current.anchor.generation) != old.anchor.generation.checked_add(u64::from(restored))
        || Some(current.epoch) != old.epoch.checked_add(u64::from(restored))
        || (!restored && current.anchor.root != old.anchor.root)
    {
        return Err("transition or writer release could not be confirmed; inspect authority before proceeding".into());
    }
    Ok(after)
}

/// Lower-case hexadecimal, the form an approved root is given in.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The line a remote-volume command reports on stdout, and the values in it
/// that an approval takes, in the form the approving commands read them.
struct Reported {
    line: String,
    approval: Option<String>,
}

impl Reported {
    fn plain(line: String) -> Self {
        Self {
            line,
            approval: None,
        }
    }

    /// The authority's record, and its fence, current root and storage
    /// identity: the JSON prints the root and the identity as arrays of
    /// numbers, while `takeover` and `restore` take the root in lower-case
    /// hexadecimal and `resume-enrollment` the identity as a UUID.
    fn record(record: &maki_backing::remote_witness::Record) -> Result<Self, String> {
        let root = record
            .current
            .as_ref()
            .map_or_else(|| "none".to_owned(), |current| hex(&current.anchor.root));
        Ok(Self {
            line: serde_json::to_string(record).map_err(|e| e.to_string())?,
            approval: Some(format!(
                "info: fence {}, current root {root}, storage identity {}",
                record.fence,
                uuid::Uuid::from_bytes(record.identity)
            )),
        })
    }

    /// The snapshot descriptor, and its root, which `restore` takes.
    fn snapshot(descriptor: &maki_backing::remote_witness::Descriptor) -> Result<Self, String> {
        Ok(Self {
            line: serde_json::to_string(descriptor).map_err(|e| e.to_string())?,
            approval: Some(format!(
                "info: snapshot root {}",
                hex(&descriptor.anchor.root)
            )),
        })
    }

    /// The approval values go to stderr, so that stdout stays the one JSON
    /// line a script parses.
    fn print_approval(&self) {
        if let Some(approval) = &self.approval {
            diagnostic!("{approval}");
        }
    }
}

enum RemoteVolume<'a> {
    Witness,
    Gc,
    Snapshot {
        directory: &'a Path,
    },
    Takeover {
        approval: Approval,
    },
    Restore {
        directory: &'a Path,
        approval: Approval,
        approved_source: [u8; 32],
    },
    ResumeEnrollment {
        fence: u64,
        identity: uuid::Uuid,
        discard: bool,
    },
}

/// Run a remote-volume command and return what it reports: the authority's
/// record, the snapshot descriptor or the collection report.
fn remote_volume(config: &Path, command: RemoteVolume<'_>) -> Result<Reported, String> {
    use maki_backing::remote_witness::Phase;
    use maki_backing::RollbackBacking;
    use std::path::Path;
    #[cfg(not(target_os = "linux"))]
    if !matches!(command, RemoteVolume::Witness) {
        return Err("remote rollback volume operations are supported only on Linux".into());
    }
    let cfg = read_config(config)?;
    let remote = cfg
        .backing
        .rollback_protection
        .as_ref()
        .and_then(|rollback| rollback.remote.as_ref())
        .ok_or("command requires remote rollback protection")?;
    let rpc = maki_nbdkit::daemon::remote_witness_client(remote).map_err(|e| e.to_string())?;
    let mut reported = match command {
        RemoteVolume::Witness => Reported::record(&witness_record(rpc.as_ref())?)?,
        RemoteVolume::Gc => {
            let report =
                RollbackBacking::collect_remote(Path::new(&cfg.backing.root), rpc.as_ref())
                    .map_err(|e| e.to_string())?;
            Reported::plain(
                serde_json::json!({
                    "removed": report.removed,
                    "skipped_live": report.skipped_live,
                    "skipped_unrecognized": report.skipped_unrecognized,
                    "skipped_unreadable": report.skipped_unreadable,
                    "unfinished": report.unfinished,
                    "retained": report.retained,
                    "counts": report.counts,
                    "details_truncated": report.details_truncated,
                })
                .to_string(),
            )
        }
        RemoteVolume::ResumeEnrollment {
            fence,
            identity,
            discard,
        } => {
            // Initialization records the provider in the new superblock.
            // Refuse one this build cannot construct before asking the
            // authority anything (M-008).
            maki_nbdkit::daemon::check_provider_compiled(&cfg).map_err(|e| e.to_string())?;
            let before = witness_record(rpc.as_ref())?;
            if before.identity != *identity.as_bytes()
                || before.fence != fence
                || before.current.is_some()
            {
                return Err(
                    "enrollment approval does not match a never-activated authority".into(),
                );
            }
            maki_nbdkit::daemon::resume_enrollment_from_config(&cfg, rpc.clone(), &before, discard)
                .map_err(|e| e.to_string())?;
            let after = witness_record(rpc.as_ref())?;
            if after.identity != before.identity
                || Some(after.fence) != before.fence.checked_add(1)
                || after.phase != Phase::Released
                || after.current.is_none()
            {
                return Err("enrollment initialized but writer release could not be confirmed; inspect authority before proceeding".into());
            }
            Reported::plain(serde_json::to_string(&after).map_err(|e| e.to_string())?)
        }
        RemoteVolume::Snapshot { directory: target } => {
            let descriptor = maki_backing::ReadOnlyRollbackBacking::publish_remote_snapshot(
                Path::new(&cfg.backing.root),
                rpc.clone(),
                target,
            )
            .map_err(|e| e.to_string())?;
            Reported::snapshot(&descriptor)?
        }
        RemoteVolume::Takeover { approval } => {
            let before = approved_record(rpc.as_ref(), &approval)?;
            let backing = RollbackBacking::takeover_remote(
                Path::new(&cfg.backing.root),
                rpc.clone(),
                &before,
            )
            .map_err(|e| e.to_string())?;
            let record = release_and_confirm(backing, "takeover", rpc.as_ref(), &before, false)?;
            Reported::plain(serde_json::to_string(&record).map_err(|e| e.to_string())?)
        }
        RemoteVolume::Restore {
            directory,
            approval,
            approved_source,
        } => {
            let source = maki_backing::remote_witness::read_snapshot_descriptor(directory)
                .map_err(|e| e.to_string())?;
            if source.anchor.root != approved_source {
                return Err("snapshot root does not match the independently approved root".into());
            }
            let before = approved_record(rpc.as_ref(), &approval)?;
            let backing = RollbackBacking::restore_remote(
                Path::new(&cfg.backing.root),
                directory,
                &source,
                rpc.clone(),
                &before,
            )
            .map_err(|e| e.to_string())?;
            let record = release_and_confirm(backing, "restore", rpc.as_ref(), &before, true)?;
            Reported::plain(serde_json::to_string(&record).map_err(|e| e.to_string())?)
        }
    };
    reported.line.push('\n');
    Ok(reported)
}

fn existing_backing<T>(
    cfg: &maki_format::config::VolumeConfig,
    open: fn(&maki_format::config::VolumeConfig) -> Result<T, maki_nbdkit::daemon::DaemonError>,
) -> Result<T, String> {
    // An existing directory only: opening it read-only creates nothing.
    maki_backing::configured::BACKING_ROOT
        .reachable(std::path::Path::new(&cfg.backing.root))
        .map_err(|error| error.to_string())?;
    // A root this process may not write (a read-only mount) is read through
    // a view that changes nothing, and the check says so. So is every
    // remote-protected backing: opening one to write claims a writer at the
    // authority and forks a namespace, which a diagnostic command must never
    // do, even if it fails or is killed before it could release that session.
    open(cfg).map_err(|error| error.to_string())
}

/// A command reading a volume whose backing it has opened, and the log
/// lines it holds back meanwhile. With a remote witness, what the command
/// logs while it reads (a repair the store would make, a page that stopped
/// the view) is a report of what it read, and the authority must be asked
/// again before the command reports anything it read (SPEC §27): the lines
/// are written once the authority has answered that it still selects what
/// was read, and otherwise dropped, with a warning that counts them. Lines
/// are held from the moment the view is open: its open logs nothing, and
/// asks the authority once more before it reports a failure it met after
/// reading the record twice. A local witness is read before every operation,
/// and nothing is held.
struct Reading(Option<maki_core::logging::HeldLines>);

impl Reading {
    fn start(cfg: &maki_format::config::VolumeConfig) -> Self {
        let remote = cfg
            .backing
            .rollback_protection
            .as_ref()
            .is_some_and(|rollback| rollback.remote.is_some());
        Self(if remote {
            maki_core::logging::hold()
        } else {
            None
        })
    }

    /// Ask the witness, once everything the command reports has been read,
    /// whether it still selects what was read
    /// ([`maki_nbdkit::daemon::still_current`]): a remote rollback view asks
    /// its authority only here (one inspection, however much the command
    /// read), and a record that changed since the view was opened fails the
    /// command.
    fn still_current(&mut self, backing: &dyn maki_backing::Backing) -> Result<(), String> {
        match maki_nbdkit::daemon::still_current(backing) {
            Ok(()) => {
                self.answered(true);
                Ok(())
            }
            Err(reported) => {
                self.answered(reported.witness_selects);
                Err(reported.error)
            }
        }
    }

    /// `error`, met after the backing was opened, as the command reports it:
    /// once the witness has been asked again, as before a report
    /// ([`maki_nbdkit::daemon::read_failure`]).
    fn read_failure(
        &mut self,
        backing: &dyn maki_backing::Backing,
        error: impl std::fmt::Display,
    ) -> String {
        let reported = maki_nbdkit::daemon::read_failure(backing, error.to_string());
        self.answered(reported.witness_selects);
        reported.error
    }

    /// Write the held lines where the witness answered that it still
    /// selects what was read, and drop them, saying so, where it did not.
    fn answered(&mut self, witness_selects: bool) {
        let Some(held) = self.0.take() else {
            return;
        };
        if witness_selects {
            held.release();
            return;
        }
        let dropped = held.discard();
        if dropped > 0 {
            diagnostic!(
                "warning: dropped {dropped} log line{} held back since the volume was opened: \
                 the remote authority did not confirm that it still selects what was read",
                if dropped == 1 { "" } else { "s" }
            );
        }
    }
}

fn inspect(config: &std::path::Path) -> Result<(), String> {
    let cfg = read_config(config)?;
    let maki_nbdkit::daemon::Inspection { backing, container } =
        existing_backing(&cfg, maki_nbdkit::daemon::open_for_inspection)?;
    let mut reading = Reading::start(&cfg);
    let envelope = maki_format::superblock::load_volume_superblock(backing.as_ref())
        .map_err(|e| reading.read_failure(backing.as_ref(), e))?;
    reading.still_current(backing.as_ref())?;
    let sb = envelope.superblock;
    // The superblock stores no name: the one value taken from the
    // configuration says so, since inspect does not compare the two.
    let mut text = format!(
        "configured name:   {}\n\
         uuid:              {}\n\
         provider:          {}\n\
         compatibility:     {}\n\
         key identity:      {}\n\
         crypto format:     {}\n\
         created:           {}\n\
         virtual size:      {}\n\
         unit size:         {}\n\
         slot size:         {}\n\
         generation:        {}\n\
         metadata envelope: {}\n",
        cfg.volume.name,
        sb.volume_uuid,
        sb.provider_type,
        sb.crypto_compatibility_id,
        stored_key_identity(&sb.key_identity),
        sb.format_version,
        creation_time(sb.created_unix),
        sb.geometry.max_virtual_size,
        sb.geometry.crypto_unit_size,
        sb.geometry.slot_size,
        sb.generation,
        envelope.metadata_envelope,
    );
    if let (Some(shape), Some(section)) = (&container, &cfg.backing.container) {
        text += &format!(
            "metadata encryption: AES-256-GCM-SIV (container)\n\
             container layout:          {}\n",
            section.layout.as_str()
        );
        if let Some(pages) = shape.layout.batch_pages() {
            text += &format!("container batch pages:     {pages}\n");
        }
        let batches = section.batches_per_interval();
        if let Some(interval) = section.write_interval_ms {
            text += &format!(
                "container write interval:  {interval} ms\n\
                 container bytes a second:  {}\n",
                shape.beat_bytes(batches) * 1000 / interval
            );
            let read = shape.beat_read_bytes(batches) * 1000 / interval;
            if read != 0 {
                text += &format!("container bytes read/s:    {read}\n");
            }
        }
        let resident = section.reads == maki_format::config::ContainerReads::Resident;
        if resident {
            text += "container reads:           resident\n";
        }
        text += &format!(
            "container file bytes:      {}\n\
             container usable bytes:    {}\n\
             container write buffer:    {}\n\
             container memory bound:    {}\n",
            shape.total_bytes(),
            shape.capacity_bytes(),
            section.write_buffer_bytes.0,
            shape.memory_bound(resident, batches),
        );
    }
    let capacity = if backing.metadata_cipher().is_some() {
        text.push_str("metadata encryption: AES-256-GCM-SIV\n");
        sb.geometry.sealed_capacity_plan(envelope.metadata_envelope)
    } else {
        sb.geometry.capacity_plan(envelope.metadata_envelope)
    };
    let plan = match capacity {
        Ok(plan) => plan,
        Err(error) => {
            // What the superblock says is still shown before the error.
            print_result(&text)?;
            return Err(error.to_string());
        }
    };
    text += &format!(
        "maximum units:             {}\n\
         maximum shards:            {}\n\
         full slot span bytes:      {}\n\
         allocation map A/B bytes: {}\n\
         discard map A/B bytes:    {}\n\
         catalog A/B bytes:        {}\n",
        plan.num_units,
        plan.num_shards,
        plan.full_slot_span_bytes,
        plan.allocation_map_ab_bytes,
        plan.discard_map_ab_bytes,
        plan.catalog_ab_bytes,
    );
    print_result(&text)
}

/// The key identity a volume stores, quoted as the configuration mismatch
/// line quotes it; a volume a remote provider created stores none.
fn stored_key_identity(identity: &str) -> String {
    match identity {
        "" => "none".to_owned(),
        identity => format!("{identity:?}"),
    }
}

/// A superblock's creation time: UTC calendar time and the stored seconds.
fn creation_time(unix_seconds: u64) -> String {
    let days = unix_seconds / 86_400;
    let seconds = unix_seconds % 86_400;
    // Days to a proleptic Gregorian date (Howard Hinnant's civil_from_days),
    // in unsigned arithmetic: the epoch lies after the 0000-03-01 origin.
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z (unix {unix_seconds})",
        seconds / 3_600,
        seconds % 3_600 / 60,
        seconds % 60
    )
}

fn check(config: &Path, deep: bool, require_witness: bool) -> Result<bool, String> {
    let cfg = read_config(config)?;
    let open = if require_witness {
        maki_nbdkit::daemon::build_witnessed_backing_to_read
    } else {
        maki_nbdkit::daemon::build_backing_to_read
    };
    let backing = existing_backing(&cfg, open)?;
    let mut reading = Reading::start(&cfg);
    let mut report = if deep {
        maki_core::check::deep_check(backing.clone(), cfg.backing.journal_segment_size.0)
            .map_err(|e| reading.read_failure(backing.as_ref(), e))?
    } else {
        maki_format::checker::check_volume(backing.as_ref())
            .map_err(|e| reading.read_failure(backing.as_ref(), e))?
    };
    // After the deep verdict, which describes the volume: a configuration
    // that attach refuses for it fails the check whatever the verdict says.
    maki_nbdkit::daemon::report_configuration_mismatches(&cfg, backing.as_ref(), &mut report)
        .map_err(|e| reading.read_failure(backing.as_ref(), e))?;
    reading.still_current(backing.as_ref())?;
    if require_witness {
        report.info.push(
            "verified the manifest and its committed pages against the current witness".into(),
        );
    }
    // A reader that has gone leaves the verdict to the exit status. A report
    // that could not be written is an error, which still names the verdict.
    print_stdout(&report.render()).map_err(|error| {
        format!(
            "check {}, but writing the report failed: {error}",
            report.verdict()
        )
    })?;
    Ok(report.ok())
}

#[cfg(unix)]
async fn within_control_timeout<T>(
    timeout: Duration,
    round_trip: impl std::future::Future<Output = T>,
) -> Option<T> {
    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(timeout, round_trip).await.ok()?;
    // Tokio can poll a ready reply first when the CLI resumes after its timer.
    (started.elapsed() < timeout).then_some(result)
}

#[cfg(unix)]
fn control(
    target: &ControlTarget<'_>,
    command: &str,
    section: Option<&str>,
    payload: serde_json::Value,
    timeout: Duration,
) -> ExitCode {
    let socket = match target.socket() {
        Ok(socket) => socket,
        Err(e) => return fail(e),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(format!("cannot start the control client: {error}")),
    };
    let round_trip = async {
        let stream = tokio::net::UnixStream::connect(&socket)
            .await
            .map_err(|e| format!("{}: {e}", socket.display()))?;
        let (rd, mut wr) = tokio::io::split(stream);
        let mut rd = tokio::io::BufReader::new(rd);
        let mut request = maki_control::protocol::Request::new(command);
        request.section = section.map(|s| s.to_string());
        request.payload = payload;
        maki_control::protocol::send_command(&mut wr, &request)
            .await
            .map_err(|e| e.to_string())?;
        maki_control::protocol::read_buffered_response(&mut rd)
            .await
            .map_err(|e| e.to_string())
    };
    let result: Result<serde_json::Value, String> = runtime.block_on(async {
        match within_control_timeout(timeout, round_trip).await {
            Some(result) => result,
            None => Err(format!(
                "{command}: no response from {} within {}s; the daemon may be stalled \
                 (pass --timeout <seconds> to wait longer)",
                socket.display(),
                timeout.as_secs()
            )),
        }
    });
    match result {
        Ok(v) => {
            let ok = v["ok"] == serde_json::Value::Bool(true);
            let written = output::write_output(io::stdout().lock(), |out| {
                serde_json::to_writer_pretty(&mut *out, &v)?;
                writeln!(out)
            });
            // The JSON on stdout is for parsers; a refusal also says why on
            // stderr, where a caller discarding stdout or a journal keeping
            // only stderr still finds it.
            if !ok {
                let reason = match &v["error"] {
                    serde_json::Value::String(error) => error.clone(),
                    _ => v.to_string(),
                };
                diagnostic!("error: {command}: daemon refused: {reason}");
            }
            if let Err(error) = written {
                let verdict = if ok { "success" } else { "failure" };
                diagnostic!("{command}: daemon reported {verdict}, but writing the response failed: {error}");
                return ExitCode::FAILURE;
            }
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => fail(e),
    }
}

#[cfg(not(unix))]
fn control(
    _target: &ControlTarget<'_>,
    _command: &str,
    _section: Option<&str>,
    _payload: serde_json::Value,
    _timeout: Duration,
) -> ExitCode {
    fail("control socket commands require a Unix host".to_string())
}

#[cfg(test)]
mod inspect_tests {
    use super::*;

    #[test]
    fn a_volume_without_a_key_identity_says_none() {
        assert_eq!(stored_key_identity(""), "none");
        assert_eq!(stored_key_identity("crypto-token"), "\"crypto-token\"");
    }

    #[test]
    fn creation_time_is_utc_calendar_time() {
        assert_eq!(creation_time(0), "1970-01-01T00:00:00Z (unix 0)");
        // 2000-02-29, a leap day of a century leap year.
        assert_eq!(
            creation_time(951_782_400),
            "2000-02-29T00:00:00Z (unix 951782400)"
        );
        assert_eq!(
            creation_time(1_798_761_599),
            "2026-12-31T23:59:59Z (unix 1798761599)"
        );
        assert_eq!(
            creation_time(u64::MAX),
            "584554051223-11-09T07:00:15Z (unix 18446744073709551615)"
        );
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ready_response_after_the_control_deadline_is_rejected() {
        let timeout = Duration::from_millis(5);
        let response = within_control_timeout(timeout, async {
            // The reply and timer are both ready before the executor regains control.
            std::thread::sleep(timeout * 2);
            "reply"
        })
        .await;
        assert_eq!(response, None);
    }

    /// The hint is read on hosts that have only what the package depends
    /// on: `runuser` comes with util-linux, sudo with neither package.
    #[test]
    fn the_ownership_hint_reaches_the_daemon_user_without_sudo() {
        let cfg = maki_format::config::parse_config(
            r#"
config_schema_version = 1

[volume]
name = "demo"
max_virtual_size = "8GiB"
device_block_size = 4096
crypto_unit_size = 4096
shard_logical_size = "1GiB"

[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-aes-gcm-siv-v1"
key = { source = "credential", name = "crypto-token" }

[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384

[backing]
root = "/nonexistent/maki-ownership-hint"
"#,
        )
        .unwrap();
        // A backing root that cannot be described counts as root's.
        let hint = ownership_hint(true, &cfg).expect("a hint for a root-owned tree");
        assert!(
            hint.contains("`runuser -u maki -- maki volume create <config.toml>`"),
            "{hint}"
        );
        assert!(!hint.contains("sudo"), "{hint}");
        // The hint is printed once the volume exists, which a creation run
        // as the daemon user would refuse: the hand-back is the step to
        // take, and running the creation as that user only avoids it for
        // the next volume.
        let hand_back = "`chown -R maki:maki /nonexistent/maki-ownership-hint`";
        assert!(
            hint.contains(&format!(
                "cannot open them: run {hand_back} before starting the service"
            )),
            "{hint}"
        );
        let next = hint
            .find("To avoid this for the next volume")
            .expect("the creation as the daemon user is offered for the next volume");
        assert!(hint.find(hand_back).is_some_and(|at| at < next), "{hint}");
        assert_eq!(ownership_hint(false, &cfg), None);
    }

    /// Only a command reading a volume with a remote witness holds its log:
    /// a local witness is read before every operation, and a plain backing
    /// has none to ask.
    #[test]
    fn only_a_volume_with_a_remote_witness_holds_its_log_while_it_is_read() {
        let config = |protection: &str| {
            maki_format::config::parse_config(&format!(
                r#"
config_schema_version = 1
[volume]
name = "demo"
max_virtual_size = "1MiB"
shard_logical_size = "64KiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-aes-gcm-siv-v1"
key = {{ source = "credential", name = "crypto-token" }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[backing]
root = "/nonexistent/maki-reading"
{protection}"#
            ))
            .unwrap()
        };
        let local = r#"[backing.rollback_protection]
witness_root = "/nonexistent/maki-witness"
capacity = "1MiB"
"#;
        let remote = r#"[backing.rollback_protection]
capacity = "1MiB"
[backing.rollback_protection.remote]
address = "127.0.0.1:1"
server_name = "localhost"
timeout_ms = 1000
ca_file = "/nonexistent/ca"
client_cert_file = "/nonexistent/cert"
client_key_file = "/nonexistent/key"
"#;
        for (protection, holds) in [("", false), (local, false), (remote, true)] {
            let cfg = config(protection);
            assert_eq!(
                cfg.backing
                    .rollback_protection
                    .as_ref()
                    .map(|rollback| rollback.remote.is_some()),
                (!protection.is_empty()).then_some(holds),
                "{protection}"
            );
            let reading = Reading::start(&cfg);
            assert_eq!(reading.0.is_some(), holds, "{protection}");
        }
    }
}

/// The global options over every command, position and repetition. The
/// spawn tests under `tests/` keep the end-to-end exit statuses of a
/// handful of these; this table is what a change of the pass order in
/// `route` has to keep.
#[cfg(test)]
mod route_tests {
    use super::*;

    const CONFIG: &str = "/etc/maki/volume.toml";
    const SOCKET: &str = "/run/maki-control/volume/control.sock";
    const OTHER: &str = "/run/maki-control/other/control.sock";

    fn args(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    /// `words` with `option` and its value inserted at `at`.
    fn with(words: &[&str], at: usize, option: &str, value: &str) -> Vec<OsString> {
        insert(args(words), at, option, value)
    }

    /// `line` with `option` and its value inserted at `at`.
    fn insert(mut line: Vec<OsString>, at: usize, option: &str, value: &str) -> Vec<OsString> {
        line.splice(at..at, [OsString::from(option), OsString::from(value)]);
        line
    }

    fn command(words: &[&str], socket: Option<&str>, timeout: Option<u64>) -> Route {
        Route::Command {
            args: args(words),
            socket: socket.map(PathBuf::from),
            timeout: timeout.map(Duration::from_secs),
        }
    }

    /// The control commands with a configuration, and the same with
    /// `--socket` in its place.
    fn control_lines() -> Vec<(Vec<&'static str>, Vec<&'static str>)> {
        vec![
            (vec!["status", CONFIG], vec!["status"]),
            (vec!["metrics", CONFIG], vec!["metrics"]),
            (vec!["checkpoint", CONFIG], vec!["checkpoint"]),
            (vec!["drain", CONFIG], vec!["drain"]),
            (vec!["reload", CONFIG, "limits"], vec!["reload", "limits"]),
            (
                vec!["reload", CONFIG, "cache", "--max-bytes", "4096"],
                vec!["reload", "cache", "--max-bytes", "4096"],
            ),
        ]
    }

    /// The commands without a control round trip.
    const OFFLINE: [&[&str]; 6] = [
        &["check", CONFIG],
        &["check", CONFIG, "--deep"],
        &["volume", "inspect", CONFIG],
        &["volume", "create", CONFIG, "--discard"],
        &["--help"],
        &["no-such-command"],
    ];

    const HELPERS: [&[&str]; 3] = [
        &["attach", "example"],
        &["detach", "--volume", "example"],
        &["grow", "--volume", "example", "--size-bytes", "8589934592"],
    ];

    #[test]
    fn a_line_without_global_options_is_passed_on_whole() {
        for (configured, _) in control_lines() {
            assert_eq!(route(args(&configured)), command(&configured, None, None));
        }
        for words in OFFLINE {
            assert_eq!(route(args(words)), command(words, None, None));
        }
        for words in HELPERS {
            assert_eq!(route(args(words)), Route::Helper(args(words)));
        }
        assert_eq!(route(Vec::new()), command(&[], None, None));
    }

    /// A control command takes `--timeout` anywhere on its line. (A second
    /// option is inserted anywhere except between the first and its value.)
    #[test]
    fn a_control_command_takes_timeout_in_every_position() {
        for (configured, by_socket) in control_lines() {
            for at in 0..=configured.len() {
                let line = with(&configured, at, "--timeout", "5");
                assert_eq!(route(line), command(&configured, None, Some(5)), "{at}");
            }
            for at in 0..=by_socket.len() {
                for socket_at in (0..=by_socket.len() + 2).filter(|&p| p != at + 1) {
                    let line = insert(
                        with(&by_socket, at, "--timeout", "5"),
                        socket_at,
                        "--socket",
                        SOCKET,
                    );
                    assert_eq!(
                        route(line.clone()),
                        command(&by_socket, Some(SOCKET), Some(5)),
                        "{line:?}"
                    );
                }
            }
        }
    }

    /// `--socket` is taken anywhere on any line that does not start with a
    /// helper verb; whether the command takes it is decided after the
    /// operands are read (`control_by_socket`).
    #[test]
    fn socket_is_taken_in_every_position_of_a_line_without_a_helper_verb() {
        let mut lines: Vec<Vec<&str>> = control_lines().into_iter().map(|(_, s)| s).collect();
        lines.extend(OFFLINE.iter().map(|words| words.to_vec()));
        for words in lines {
            for at in 0..=words.len() {
                let line = with(&words, at, "--socket", SOCKET);
                assert_eq!(
                    route(line),
                    command(&words, Some(SOCKET), None),
                    "{words:?} {at}"
                );
            }
        }
    }

    /// A command without a control round trip refuses `--timeout` with its
    /// reason and the usage wherever it stands and whatever its value.
    #[test]
    fn a_command_without_a_round_trip_refuses_timeout_in_every_position() {
        for words in OFFLINE {
            for at in 0..=words.len() {
                for value in ["5", "0", "soon"] {
                    let line = with(words, at, "--timeout", value);
                    assert_eq!(
                        route(line),
                        Route::Misuse(format!(
                            "--timeout applies only to the control commands \
                             (status, metrics, checkpoint, drain, reload)\n{USAGE}"
                        )),
                        "{words:?} {at} {value}"
                    );
                }
            }
        }
    }

    /// The helper verbs keep every option after the verb, the helper's own
    /// `--timeout` and NBD `--socket` included; a leading `--timeout` is
    /// dropped from the printed command and a leading `--socket` refused.
    #[test]
    fn a_helper_verb_keeps_its_own_options_and_refuses_a_leading_socket() {
        for words in HELPERS {
            for at in 1..=words.len() {
                for (option, value) in [("--timeout", "helper-owned"), ("--socket", SOCKET)] {
                    let line = with(words, at, option, value);
                    assert_eq!(route(line.clone()), Route::Helper(line));
                }
            }
            assert_eq!(
                route(with(words, 0, "--timeout", "5")),
                Route::Helper(args(words))
            );
            let both = insert(with(words, 1, "--timeout", "x"), 0, "--timeout", "5");
            assert_eq!(route(both), Route::Helper(with(words, 1, "--timeout", "x")));
            let verb = words[0];
            let leading = with(words, 0, "--socket", SOCKET);
            let own = words.len() + 2;
            for line in [
                leading.clone(),
                insert(leading.clone(), 0, "--timeout", "5"),
                insert(with(words, 0, "--timeout", "5"), 0, "--socket", SOCKET),
                insert(leading.clone(), 0, "--socket", OTHER),
                // The helper's own options after the verb do not change the
                // answer, a malformed or repeated one included.
                insert(leading.clone(), own, "--socket", OTHER),
                insert(leading.clone(), own, "--timeout", "helper-owned"),
                insert(
                    insert(leading.clone(), 0, "--timeout", "5"),
                    own + 2,
                    "--timeout",
                    "helper-owned",
                ),
            ] {
                let Route::Misuse(error) = route(line.clone()) else {
                    panic!("{line:?} was not refused");
                };
                assert!(
                    error.starts_with(&format!("--socket before {verb} is the control socket")),
                    "{error}"
                );
                assert!(
                    error.contains("helper's NBD socket after the verb"),
                    "{error}"
                );
            }
        }
    }

    /// A repeated `--timeout` or `--socket` is refused by name in every
    /// pair of positions, before a helper verb too.
    #[test]
    fn a_repeated_global_option_is_refused_by_name() {
        let refused = |option: &str| Route::Misuse(format!("duplicate option: {option}"));
        for (configured, by_socket) in control_lines() {
            for first in 0..=configured.len() {
                for second in (0..=configured.len() + 2).filter(|&p| p != first + 1) {
                    let line = insert(
                        with(&configured, first, "--timeout", "1"),
                        second,
                        "--timeout",
                        "2",
                    );
                    assert_eq!(route(line.clone()), refused("--timeout"), "{line:?}");
                }
            }
            for first in 0..=by_socket.len() {
                for second in (0..=by_socket.len() + 2).filter(|&p| p != first + 1) {
                    let line = insert(
                        with(&by_socket, first, "--socket", SOCKET),
                        second,
                        "--socket",
                        OTHER,
                    );
                    assert_eq!(route(line.clone()), refused("--socket"), "{line:?}");
                }
            }
        }
        for words in HELPERS {
            let line = insert(with(words, 0, "--timeout", "1"), 0, "--timeout", "2");
            assert_eq!(route(line), refused("--timeout"));
        }
    }

    /// A missing or malformed value is refused with its reason, not taken
    /// for the next word.
    #[test]
    fn a_global_option_without_its_value_is_refused_with_the_reason() {
        for (line, expected) in [
            (
                vec!["status", CONFIG, "--timeout"],
                "--timeout needs a value in seconds",
            ),
            (
                vec!["status", CONFIG, "--timeout", "0"],
                "--timeout: \"0\" is not a positive number of seconds",
            ),
            (
                vec!["--timeout", "-5", "drain", CONFIG],
                "--timeout: \"-5\" is not a positive number of seconds",
            ),
            (
                vec!["status", "--socket"],
                "--socket needs the control socket path",
            ),
            (
                vec!["status", "--socket", ""],
                "--socket needs the control socket path",
            ),
            (
                vec!["status", "--socket", "--timeout", "5"],
                "--socket needs the control socket path",
            ),
            (
                vec!["status", "--socket", "--timeout", "5", SOCKET],
                "--socket needs the control socket path",
            ),
            (
                vec!["drain", "--socket", "--timeout", "5", CONFIG],
                "--socket needs the control socket path",
            ),
        ] {
            assert_eq!(
                route(args(&line)),
                Route::Misuse(expected.into()),
                "{line:?}"
            );
        }
    }
}
