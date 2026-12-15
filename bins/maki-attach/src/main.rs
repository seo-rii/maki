//! `maki-attach` — the privileged one-shot helper (SPEC §6).
//!
//! A new volume is provisioned once (`provision`): the helper creates its
//! LVM layout and XFS filesystem and writes the attach configuration that
//! every later verb reads.
//!
//! Attach parameters come from the root-owned configuration
//! `/etc/maki/attach/<volume>.toml` (review M-016), optionally overridden
//! on the command line; every value is hygiene-checked before it reaches a
//! system utility. Plans are printed for audit; execution runs on Linux
//! only, with NBD device allocation, mount-identity verification and, when
//! an attach fails, a rollback of what is observed on the host.

// Output goes through `diagnostic!` and the stdout helpers below: the
// `print!` family panics when a write fails (a closed pipe, a full disk),
// which replaces the exit status with 101.
#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use maki_privileged::config::{self, AttachConfig, AttachOverrides};
#[cfg(target_os = "linux")]
use maki_privileged::plan::unpinned_identity_warnings;
use maki_privileged::plan::{
    plan_attach, plan_detach, plan_grow, AttachRequest, GrowRequest, Plan,
};

mod failed_start;

#[path = "../../output.rs"]
mod output;
use output::{diagnostic, print_stdout};

const USAGE: &str = "usage:
  maki-attach provision --volume <v> [--uuid <volume-uuid>] [--size-bytes <n>]
                     [--nbd-device /dev/nbdN] [--vg <vg>] [--lv <lv>] [--mountpoint <dir>]
                     [--socket <path>] [--block-size <n>] [--plan]
                     (once, for a new volume: its LVM layout, XFS and attach configuration)
  maki-attach attach --volume <v> [--config <attach.toml>] [--nbd-device /dev/nbdN]
                     [--vg <vg>] [--lv <lv>] [--mountpoint <dir>] [--socket <path>]
                     [--uuid <volume-uuid>] [--fs-uuid <xfs-uuid>] [--init-sentinel] [--plan]
  maki-attach detach --volume <v> [...]
  maki-attach recover --volume <v> [...] (disconnected storage only; stop workloads first)
  maki-attach cleanup --volume <v> [...] (record-driven detach or recovery; stop workloads first)
  maki-attach recover-failed-start --volume <v> [--plan] (systemd ExecStopPost hook)
  maki-attach verify --volume <v> [--config <attach.toml>] [--plan]
  maki-attach grow   --volume <v> --size-bytes <n> [...]
  maki-attach nbd-connect --nbd-device /dev/nbdN --socket <path> --identifier <id>
                     [--block-size <n>] [--plan] (a connection outside any attachment)
  maki-attach nbd-disconnect --nbd-device /dev/nbdN --identifier <id> [--plan]
  maki-attach --help | --version

Without --config, /etc/maki/attach/<v>.toml is read when it exists. Execution
requires the volume UUID (config or --uuid); --plan prints the plan without it.";

/// Misuse: the usage on stderr, status 2.
fn usage() -> ExitCode {
    diagnostic!("{USAGE}");
    ExitCode::from(2)
}

/// Print a `--plan` preview, which is all that such a run produces: a plan
/// that could not be written is its failure.
fn print_plan(text: &str) -> Result<(), String> {
    print_stdout(text).map_err(|error| format!("writing the plan failed: {error}"))
}

/// The target of `grow --size-bytes`: plain decimal digits only.
/// `u64::from_str` accepts a leading `+`, which turned an intended relative
/// "+N" into an absolute target that an existing larger LV already met
/// (BUG-116).
fn size_bytes(value: &str) -> Result<u64, String> {
    Some(value)
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|size| *size > 0)
        .ok_or_else(|| {
            format!("--size-bytes {value:?} is not a size: plain decimal bytes greater than 0")
        })
}

struct VolumeCommand<'a> {
    verb: &'a str,
    volume: &'a str,
    config: Option<&'a Path>,
    plan: PlanOptions,
}

#[derive(Default)]
struct PlanOptions {
    overrides: AttachOverrides,
    /// `--size-bytes`: the target of a grow, the logical volume's size for
    /// provisioning.
    target_bytes: Option<u64>,
    /// `--block-size` of `provision`.
    block_size: Option<u32>,
    plan_only: bool,
}

/// A device block size: plain decimal digits only, as `--size-bytes` takes
/// them. Whether the kernel accepts the size is checked with the request.
fn block_size(value: &str) -> Result<u32, String> {
    value
        .parse::<u32>()
        .ok()
        .filter(|_| value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(|| format!("--block-size {value:?} is not a block size"))
}

/// Parse the complete command before reading configuration or printing a
/// plan. Missing values, duplicates and flags belonging to another verb are
/// usage errors; an omitted flag alone may select a default.
fn parse_arguments(args: &[OsString]) -> Result<VolumeCommand<'_>, String> {
    let verb = args
        .first()
        .ok_or("missing command")?
        .to_str()
        .ok_or("command must be valid UTF-8")?;
    if !matches!(
        verb,
        "provision"
            | "attach"
            | "detach"
            | "recover"
            | "cleanup"
            | "grow"
            | "verify"
            | "recover-failed-start"
    ) {
        return Err(format!("unknown command {verb:?}"));
    }
    let mut volume = None;
    let mut config = None;
    let mut plan = PlanOptions::default();
    let allow_overrides = !matches!(verb, "verify" | "recover-failed-start");
    let mut seen = std::collections::HashSet::new();
    let mut arguments = args.iter().skip(1);
    while let Some(argument) = arguments.next() {
        let argument = argument.to_str().ok_or("option must be valid UTF-8")?;
        if !seen.insert(argument) {
            return Err(format!("duplicate option {argument}"));
        }
        let mut next_value = || {
            arguments
                .next()
                .filter(|value| !value.as_encoded_bytes().starts_with(b"-"))
                .ok_or_else(|| format!("missing value for {argument}"))
        };
        let mut text = || -> Result<&str, String> {
            let value = next_value()?
                .to_str()
                .ok_or("option value must be valid UTF-8")?;
            config::check_argument(argument, value).map_err(|error| error.to_string())?;
            Ok(value)
        };
        let overrides = &mut plan.overrides;
        match argument {
            "--volume" => {
                // The name selects the configuration, attachment state and
                // units. Refuse malformed names before reading any of them.
                let value = text()?;
                if matches!(verb, "provision" | "attach" | "verify") {
                    config::check_volume_name(value)
                } else {
                    config::check_instance_name(value)
                }
                .map_err(|error| error.to_string())?;
                volume = Some(value);
            }
            // Provisioning writes the volume's own configuration,
            // /etc/maki/attach/<volume>.toml, and reads none.
            "--config" if !matches!(verb, "recover-failed-start" | "provision") => {
                // Only syntax is checked through this display view. The filesystem
                // receives the original OS pathname, including non-Unicode bytes.
                let value = next_value()?;
                config::check_argument(argument, &value.to_string_lossy())
                    .map_err(|error| error.to_string())?;
                config = Some(Path::new(value));
            }
            "--plan" => plan.plan_only = true,
            "--init-sentinel" if verb == "attach" => overrides.init_sentinel = true,
            "--fs-uuid" if matches!(verb, "attach" | "grow") => {
                overrides.fs_uuid = Some(text()?.into())
            }
            // Validate syntax before reading configuration. LVM alignment
            // and the export limit are checked when planning the growth.
            "--size-bytes" if matches!(verb, "grow" | "provision") => {
                plan.target_bytes = Some(size_bytes(text()?)?)
            }
            "--block-size" if verb == "provision" => plan.block_size = Some(block_size(text()?)?),
            // The former relative option is refused with its reason: a retry
            // after a partial failure could not tell whether its increase
            // had already been applied.
            "--add-bytes" if verb == "grow" => {
                return Err("relative growth is unsupported; use --size-bytes with the \
                            absolute desired LV size and reuse it on retry"
                    .into());
            }
            "--nbd-device" if allow_overrides => overrides.nbd_device = Some(text()?.into()),
            "--vg" if allow_overrides => overrides.vg_name = Some(text()?.into()),
            "--lv" if allow_overrides => overrides.lv_name = Some(text()?.into()),
            "--mountpoint" if allow_overrides => overrides.mountpoint = Some(text()?.into()),
            "--socket" if allow_overrides => overrides.nbd_socket = Some(text()?.into()),
            "--uuid" if allow_overrides => overrides.volume_uuid = Some(text()?.into()),
            _ => return Err(format!("unsupported argument {argument:?} for {verb}")),
        }
    }
    let volume = volume.ok_or("missing --volume")?;
    if verb == "grow" && plan.target_bytes.is_none() {
        return Err("missing --size-bytes".into());
    }
    Ok(VolumeCommand {
        verb,
        volume,
        config,
        plan,
    })
}

/// What `nbd-connect` and `nbd-disconnect` act on.
struct RawConnection {
    device: String,
    identifier: String,
    /// `nbd-connect` only.
    socket: Option<String>,
    block_size: u32,
    plan_only: bool,
}

/// The options of `nbd-connect` (`connect`) or `nbd-disconnect`: misuse is
/// a usage error, and a value these verbs must not take is refused.
fn raw_connection(args: &[OsString], connect: bool) -> Result<RawConnection, Refusal> {
    let mut seen = std::collections::HashSet::new();
    let mut values = std::collections::HashMap::new();
    let mut arguments = args.iter();
    let verb = if connect {
        "nbd-connect"
    } else {
        "nbd-disconnect"
    };
    while let Some(argument) = arguments.next() {
        let argument = argument
            .to_str()
            .ok_or_else(|| Refusal::Usage("option must be valid UTF-8".into()))?;
        if !seen.insert(argument) {
            return Err(Refusal::Usage(format!("duplicate option {argument}")));
        }
        match argument {
            "--plan" => continue,
            "--nbd-device" | "--identifier" => {}
            "--socket" | "--block-size" if connect => {}
            _ => {
                return Err(Refusal::Usage(format!(
                    "unsupported argument {argument:?} for {verb}"
                )))
            }
        }
        let value = arguments
            .next()
            .filter(|value| !value.as_encoded_bytes().starts_with(b"-"))
            .ok_or_else(|| Refusal::Usage(format!("missing value for {argument}")))?
            .to_str()
            .ok_or_else(|| Refusal::Usage("option value must be valid UTF-8".into()))?;
        values.insert(argument, value.to_string());
    }
    let mut take = |name: &str| {
        values
            .remove(name)
            .ok_or_else(|| Refusal::Usage(format!("missing {name}")))
    };
    let device = take("--nbd-device")?;
    let identifier = take("--identifier")?;
    let socket = if connect {
        Some(take("--socket")?)
    } else {
        None
    };
    let invalid = |error: config::ConfigError| Refusal::Invalid(error.to_string());
    if maki_privileged::probe::nbd_index(&device).is_none() {
        return Err(Refusal::Invalid(format!(
            "--nbd-device {device:?} is not a canonical /dev/nbdN"
        )));
    }
    config::check_raw_identifier(&identifier).map_err(invalid)?;
    if let Some(socket) = &socket {
        config::check_raw_connection_socket(socket, &device).map_err(invalid)?;
    }
    let block_size = match values.remove("--block-size") {
        None => 4096,
        Some(text) => block_size(&text).map_err(Refusal::Invalid)?,
    };
    config::check_device_block_size("--block-size", block_size)
        .map_err(|error| Refusal::Invalid(format!("block size: {error}")))?;
    Ok(RawConnection {
        device,
        identifier,
        socket,
        block_size,
        plan_only: seen.contains("--plan"),
    })
}

/// `nbd-connect` and `nbd-disconnect`: a connection outside any
/// attachment, for provisioning a new volume (and the qualification
/// runner), with the attach steps' own NBD code.
fn raw_nbd(verb: &str, args: &[OsString]) -> ExitCode {
    let connect = verb == "nbd-connect";
    let raw = match raw_connection(args, connect) {
        Ok(raw) => raw,
        Err(Refusal::Usage(error)) => {
            diagnostic!("error: {error}");
            return usage();
        }
        Err(Refusal::Invalid(error)) => {
            diagnostic!("error: {error}");
            return ExitCode::from(2);
        }
    };
    let name = raw.device.strip_prefix("/dev/").unwrap_or(&raw.device);
    let step = match &raw.socket {
        // The line the executed step logs and reports.
        Some(socket) => maki_privileged::plan::PlannedStep::NbdConnect {
            socket: socket.clone(),
            device: raw.device.clone(),
            block_size: raw.block_size,
        }
        .executed_with(&raw.identifier),
        None => format!(
            "disconnect {name} over netlink, only while its backend identifier is '{}'",
            raw.identifier
        ),
    };
    let plan = format!(
        "# {verb} {} outside any attachment\n1. {step}\n",
        raw.device
    );
    if raw.plan_only {
        return match print_plan(&plan) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                diagnostic!("error: {error}");
                ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    {
        let result = match &raw.socket {
            Some(socket) => maki_privileged::exec::connect_raw(
                socket,
                &raw.device,
                raw.block_size,
                &raw.identifier,
            ),
            None => maki_privileged::exec::disconnect_raw(&raw.device, &raw.identifier),
        };
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                diagnostic!("error: {error}");
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        diagnostic!("{verb} requires Linux");
        ExitCode::from(3)
    }
}

/// The attach configuration a verb runs on: the file at `config_path` when
/// it was named with `--config` or exists, built-in defaults otherwise. An
/// executing verb runs as root on what the file says: only a root-controlled
/// file is accepted (R5-030). A plan executes nothing and reads any file.
///
/// Only a default path that does not exist selects the defaults. One that
/// cannot be examined (a caller who may not search the directory, a path
/// through something that is no directory) or that names a link to nothing
/// is read like any other, and that read fails with the path: a plan from
/// the defaults would show another attachment than the one configured.
fn attach_config(
    config_path: &Path,
    explicit: bool,
    plan_only: bool,
) -> Result<Option<AttachConfig>, String> {
    if !explicit {
        match std::fs::symlink_metadata(config_path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            _ => {}
        }
    }
    #[cfg(target_os = "linux")]
    if !plan_only {
        return maki_privileged::exec::load_trusted_config(config_path).map(Some);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = plan_only;
    config::load(config_path)
        .map(Some)
        .map_err(|e| e.to_string())
}

/// What an operator needs beside the error of `verb`: that the verb ran on
/// the built-in defaults because no file was at `defaults_for`, when it was
/// refused for a configuration that names another attachment, and that a
/// teardown or growth stopped by a failed command resumes when run again
/// (only an attach rolls back, and its error says what the rollback did).
#[cfg(target_os = "linux")]
fn failure_notes(
    verb: &str,
    defaults_for: Option<&Path>,
    error: &maki_privileged::exec::ExecError,
) -> Vec<String> {
    use maki_privileged::exec::ExecError;
    match error {
        ExecError::ConfigMismatch { .. } => defaults_for
            .map(|path| {
                format!(
                    "no attach configuration was read: {} does not exist, so {verb} ran on the \
                     built-in defaults and the command-line options. Restore that file, or name \
                     the volume's configuration with --config",
                    path.display()
                )
            })
            .into_iter()
            .collect(),
        ExecError::StepFailed { .. } => match verb {
            "grow" => vec![
                "grow stopped at the failed command. Once its cause is resolved, run the same \
                 command again, with the same --size-bytes: a logical volume that already has \
                 that size is not extended again"
                    .into(),
            ],
            "detach" | "cleanup" | "recover" => vec![format!(
                "{verb} stopped at the failed command. Once its cause is resolved, run the same \
                 command again: it continues with what is left"
            )],
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// Why a verb has no plan: misuse, answered with its reason and the usage,
/// or a value that is refused for the reason given. Both exit with status 2.
enum Refusal {
    Usage(String),
    Invalid(String),
}

/// The request and plan of `attach`, `detach`, `recover`, `cleanup` or `grow`
/// for `volume`: `config` with the parsed command-line overrides applied.
/// The failed-start hook rolls back with the plan of `cleanup --volume
/// <volume>`, which has no overrides.
fn verb_plan(
    verb: &str,
    volume: &str,
    config: AttachConfig,
    options: PlanOptions,
) -> Result<(AttachRequest, Plan), Refusal> {
    let PlanOptions {
        overrides,
        target_bytes,
        plan_only,
        block_size: _,
    } = options;
    let require_uuid = verb == "attach" && !plan_only;
    let request = if verb == "attach" {
        config.into_request(volume, overrides, require_uuid)
    } else {
        config.into_existing_request(volume, overrides, require_uuid)
    }
    .map_err(|e| Refusal::Invalid(e.to_string()))?;

    let plan = match verb {
        "attach" => plan_attach(&request),
        "detach" | "recover" | "cleanup" => plan_detach(&request),
        "grow" => {
            let target =
                target_bytes.ok_or_else(|| Refusal::Usage("missing --size-bytes".into()))?;
            if target > i64::MAX as u64 {
                return Err(Refusal::Invalid(format!(
                    "--size-bytes {target} exceeds the signed 64-bit NBD export limit"
                )));
            }
            // LVM refuses a byte size that is not sector aligned, so such a
            // target would fail on every attempt, retries included.
            if target % 512 != 0 {
                return Err(Refusal::Invalid(format!(
                    "--size-bytes {target} is not a multiple of 512; LVM refuses unaligned \
                     byte sizes"
                )));
            }
            plan_grow(&GrowRequest {
                volume: volume.to_string(),
                nbd_device: request.nbd_device.clone(),
                volume_uuid: request.volume_uuid.clone(),
                nbd_socket: request.nbd_socket.clone(),
                vg_name: request.vg_name.clone(),
                lv_name: request.lv_name.clone(),
                lvm_identity: request.lvm_identity.clone(),
                fs_uuid: request.fs_uuid.clone(),
                target_bytes: target,
                mountpoint: request.mountpoint.clone(),
            })
        }
        _ => return Err(Refusal::Usage(format!("unknown command {verb:?}"))),
    };
    Ok((request, plan))
}

/// `provision`: the first provisioning of a new volume. The request is the
/// volume's attach defaults with the command's options, checked like an
/// attach request's; the plan is printed before anything runs.
fn provision(volume: &str, options: PlanOptions) -> ExitCode {
    use maki_privileged::provision::ProvisionRequest;

    let PlanOptions {
        mut overrides,
        target_bytes,
        block_size,
        plan_only,
    } = options;
    let volume_uuid = overrides.volume_uuid.take();
    let defaults = AttachConfig {
        device_block_size: block_size,
        ..AttachConfig::default()
    };
    let request = defaults
        .into_request(volume, overrides, false)
        .map_err(|error| error.to_string())
        .and_then(|attach| ProvisionRequest::new(&attach, volume_uuid, target_bytes));
    let request = match request {
        Ok(request) => request,
        Err(error) => {
            diagnostic!("error: {error}");
            return ExitCode::from(2);
        }
    };
    let plan = maki_privileged::provision::plan(&request);
    if plan_only {
        return match print_plan(&plan) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                diagnostic!("error: {error}");
                ExitCode::FAILURE
            }
        };
    }
    // An audit copy of what follows, as for the other verbs: whether it
    // could be written does not decide whether the volume is provisioned.
    if let Err(error) = print_stdout(&plan) {
        diagnostic!("warning: writing the plan failed: {error}; continuing with provision");
    }
    #[cfg(target_os = "linux")]
    {
        match maki_privileged::exec::provision::provision(&request) {
            Ok(done) => {
                let summary = format!(
                    "provisioned volume {}: XFS on {}, for {}
                     created {}
                     next, start it: systemctl start maki-workload@{}.target
",
                    done.volume, done.lv_path, done.mountpoint, done.attach_config, done.volume
                );
                if let Err(error) = print_stdout(&summary) {
                    diagnostic!(
                        "warning: volume {volume} was provisioned ({}), but writing the summary \
                         failed: {error}",
                        done.attach_config
                    );
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                diagnostic!("error: {error}");
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        diagnostic!("provisioning requires Linux; plan printed above (--plan)");
        ExitCode::from(3)
    }
}

fn main() -> ExitCode {
    // Executed steps and every halted rollback are reported through
    // `tracing`; without a sink they vanish and the operator sees only the
    // exit status.
    maki_privileged::logging::install_default_logging();
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    // Asking for help or the version is not misuse (BUG-112). Either is
    // answered only as the sole argument, before the arguments are
    // validated and before any configuration or attachment state is looked
    // at; anywhere else it is refused like any other unknown argument.
    if let [only] = args.as_slice() {
        let answer = match only.to_str() {
            Some("--help" | "-h" | "help") => Some(format!("{USAGE}\n")),
            Some("--version" | "-V") => {
                Some(format!("maki-attach {}\n", env!("CARGO_PKG_VERSION")))
            }
            _ => None,
        };
        if let Some(answer) = answer {
            return match print_stdout(&answer) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    diagnostic!("error: writing the output failed: {error}");
                    ExitCode::FAILURE
                }
            };
        }
    }
    // The provisioning verbs act on a device, not on a volume.
    if let Some(verb @ ("nbd-connect" | "nbd-disconnect")) =
        args.first().and_then(|verb| verb.to_str())
    {
        return raw_nbd(verb, &args[1..]);
    }
    let VolumeCommand {
        verb,
        volume,
        config: explicit_config,
        plan: options,
    } = match parse_arguments(&args) {
        Ok(command) => command,
        Err(error) => {
            diagnostic!("error: {error}");
            return usage();
        }
    };
    let plan_only = options.plan_only;

    if verb == "provision" {
        return provision(volume, options);
    }
    if verb == "recover-failed-start" {
        // Without Linux there is no systemd to run the hook and nothing it
        // could schedule: like every other action, it executes only on Linux.
        if !plan_only && !cfg!(target_os = "linux") {
            diagnostic!("failed-start recovery requires Linux");
            return ExitCode::from(3);
        }
        return match failed_start::run(volume, plan_only) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                diagnostic!("error: {error}");
                ExitCode::FAILURE
            }
        };
    }

    let config_path = explicit_config
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(config::default_path(volume)));
    if verb == "verify" {
        // Workload gates use only the root-controlled config. An argument
        // cannot replace its filesystem pin or any stored attachment identity.
        if let Err(error) = config::check_abs_path("config", &config_path.to_string_lossy()) {
            diagnostic!("error: {error}");
            return ExitCode::from(2);
        }
        if plan_only {
            let preview = format!(
                "# verify volume {volume}: PLAN ONLY; no live evidence has been checked\n\
                 Require trusted config {} with volume_uuid and fs_uuid, and existing trusted attachment state and lock.\n\
                 Check the connected backend identifier, complete persisted mapping proof and complete read/write XFS mount in this namespace.\n\
                 Read the pinned XFS UUID and volume sentinel; recheck kernel identity around reads. No write probe or repair.\n",
                config_path.display()
            );
            return match print_plan(&preview) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    diagnostic!("error: {error}");
                    ExitCode::FAILURE
                }
            };
        }
        #[cfg(target_os = "linux")]
        {
            return match maki_privileged::exec::verify(volume, &config_path) {
                Ok(()) => {
                    // The gate's answer is the exit status: a confirmation
                    // that cannot be written does not withdraw it.
                    if let Err(error) = print_stdout(&format!(
                        "verified current storage attachment for volume {volume}\n"
                    )) {
                        diagnostic!(
                            "warning: volume {volume} was verified, but writing the confirmation failed: {error}"
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    diagnostic!("error: {error}");
                    ExitCode::FAILURE
                }
            };
        }
        #[cfg(not(target_os = "linux"))]
        {
            diagnostic!("verification requires Linux");
            return ExitCode::from(3);
        }
    }
    let attach_config = match attach_config(&config_path, explicit_config.is_some(), plan_only) {
        Ok(cfg) => cfg,
        Err(e) => {
            diagnostic!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let used_config_file = attach_config.is_some();
    let (request, plan) = match verb_plan(verb, volume, attach_config.unwrap_or_default(), options)
    {
        Ok(planned) => planned,
        Err(Refusal::Usage(reason)) => {
            diagnostic!("error: {reason}");
            return usage();
        }
        Err(Refusal::Invalid(reason)) => {
            diagnostic!("error: {reason}");
            return ExitCode::from(2);
        }
    };

    if verb == "attach" && used_config_file {
        if let Err(error) = config::check_outside_mount(
            &config_path,
            &request.mountpoint,
            "attachment configuration",
        ) {
            diagnostic!("error: {error}");
            return ExitCode::from(2);
        }
    }

    let mut printed = String::new();
    if verb == "recover" {
        printed += &format!("# recover disconnected volume {}; require an absent backend and unchanged persisted kernel identities before each conditional cleanup step\n", request.volume);
        // Recovery consumes the detach identity but never disconnects NBD.
        // Print only the conditional upper-layer cleanup it can execute.
        for (index, step) in plan
            .steps
            .iter()
            .filter(|step| step.applies_to_disconnected_recovery())
            .enumerate()
        {
            printed += &format!("{}. {step} (only if still present)\n", index + 1);
        }
    } else if verb == "cleanup" {
        printed += &format!("# cleanup volume {}; no trusted record is success; owned connected backend follows detach; known absent backend follows recovery; foreign or unreadable backend is preserved\n", request.volume);
        for (index, step) in plan.steps.iter().enumerate() {
            let condition = if step.applies_to_disconnected_recovery() {
                "only if still present in the selected detach or recovery path"
            } else {
                "only for the owned connected backend detach path"
            };
            printed += &format!("{}. {step} ({condition})\n", index + 1);
        }
    } else {
        printed = plan.to_string();
    }
    if plan_only {
        return match print_plan(&printed) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                diagnostic!("error: {error}");
                ExitCode::FAILURE
            }
        };
    }
    // Before execution the plan is an audit copy of what follows. Whether it
    // could be written must not decide whether storage is attached, detached
    // or cleaned up: the exit status is the execution's.
    if let Err(error) = print_stdout(&printed) {
        diagnostic!("warning: writing the plan failed: {error}; continuing with {verb}");
    }

    #[cfg(target_os = "linux")]
    {
        // An unpinned attach still runs (a compatibility mode), but every
        // boot's journal says so, with the file and the pins to add.
        if verb == "attach" {
            for warning in unpinned_identity_warnings(&request, &config_path) {
                diagnostic!("warning: {warning}");
            }
        }
        let result = match verb {
            "recover" => maki_privileged::exec::recover(&plan),
            "cleanup" => maki_privileged::exec::cleanup(&plan),
            _ => maki_privileged::exec::execute(&plan),
        };
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                diagnostic!("error: {e}");
                let defaults_for = (!used_config_file).then_some(config_path.as_path());
                for note in failure_notes(verb, defaults_for, &e) {
                    diagnostic!("note: {note}");
                }
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        diagnostic!("execution requires Linux; plan printed above (--plan)");
        ExitCode::from(3)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::attach_config;

    #[test]
    fn parsed_options_keep_the_os_config_path_and_typed_growth_target() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let mut args = [
            "grow",
            "--config",
            "",
            "--size-bytes",
            "0004096",
            "--volume",
            "pg",
            "--plan",
            "--socket",
            "/run/pg.sock",
            "--vg",
            "custom",
        ]
        .map(OsString::from);
        args[2] = OsString::from_vec(b"/etc/maki/pg-\xff.toml".to_vec());
        let parsed = super::parse_arguments(&args).unwrap();
        assert_eq!(parsed.config, Some(std::path::Path::new(&args[2])));
        assert_eq!(parsed.volume, "pg");
        assert!(parsed.plan.plan_only);
        assert_eq!(parsed.plan.target_bytes, Some(4096));
        assert_eq!(
            parsed.plan.overrides.nbd_socket.as_deref(),
            Some("/run/pg.sock")
        );
        assert_eq!(parsed.plan.overrides.vg_name.as_deref(), Some("custom"));
    }

    const CONFIG: &str =
        "volume_uuid = \"0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c\"\nvg_name = \"vg_custom\"\n";

    /// Without `--config` a verb reads `/etc/maki/attach/<volume>.toml` when
    /// it exists and runs on the built-in defaults otherwise. Only "does not
    /// exist" selects the defaults: a path that cannot be examined, or that
    /// names a link to nothing, may hide a configuration, and a plan from the
    /// defaults would then show another attachment than the configured one.
    #[test]
    fn only_a_default_path_that_does_not_exist_selects_the_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let absent = dir.path().join("attach/pg.toml");
        assert!(attach_config(&absent, false, true).unwrap().is_none());

        let present = dir.path().join("pg.toml");
        std::fs::write(&present, CONFIG).unwrap();
        assert_eq!(
            attach_config(&present, false, true)
                .unwrap()
                .unwrap()
                .vg_name
                .as_deref(),
            Some("vg_custom")
        );

        // A path through a file: no directory to look in.
        let beyond = present.join("pg.toml");
        let dangling = dir.path().join("link.toml");
        std::os::unix::fs::symlink(dir.path().join("gone.toml"), &dangling).unwrap();
        for path in [&beyond, &dangling] {
            for plan_only in [true, false] {
                let error = attach_config(path, false, plan_only)
                    .expect_err("the verb went on with the built-in defaults");
                assert!(error.contains(path.to_str().unwrap()), "{error}");
            }
        }
    }

    /// A caller who may not search the directory cannot tell whether a
    /// configuration exists: `--plan` as an unprivileged user printed the
    /// plan of the defaults, with status 0, beside a root-only
    /// `/etc/maki/attach`.
    #[test]
    fn a_default_path_the_caller_may_not_examine_is_an_error() {
        use std::os::unix::fs::PermissionsExt;

        let uid = std::process::Command::new("id").arg("-u").output().unwrap();
        if String::from_utf8_lossy(&uid.stdout).trim() == "0" {
            // No directory's mode refuses root: nothing to check.
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let closed = dir.path().join("attach");
        std::fs::create_dir(&closed).unwrap();
        let path = closed.join("pg.toml");
        std::fs::write(&path, CONFIG).unwrap();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
        let result = attach_config(&path, false, true);
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
        let error = result.expect_err("planned from the built-in defaults");
        assert!(error.contains(path.to_str().unwrap()), "{error}");
        assert!(error.contains("Permission denied"), "{error}");
    }

    /// A verb refused for a configuration that names another attachment
    /// says when it ran on the built-in defaults because no file was there:
    /// a missing `/etc/maki/attach/<volume>.toml` read like a changed one.
    /// A detach, cleanup or grow stopped by a failed command says that it
    /// resumes when run again; only an attach rolls back.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_verb_says_where_its_configuration_came_from_and_how_to_go_on() {
        use super::failure_notes;
        use maki_privileged::exec::ExecError;
        use std::path::Path;

        let absent = Path::new("/etc/maki/attach/pg.toml");
        let mismatch = || ExecError::ConfigMismatch {
            verb: "detach",
            differs: vec!["volume_uuid"],
        };
        assert_eq!(
            failure_notes("detach", Some(absent), &mismatch()),
            [
                "no attach configuration was read: /etc/maki/attach/pg.toml does not exist, so \
              detach ran on the built-in defaults and the command-line options. Restore that \
              file, or name the volume's configuration with --config"
            ]
        );
        assert!(failure_notes("detach", None, &mismatch()).is_empty());

        let failed = || ExecError::StepFailed {
            step: "xfs_growfs /srv/pg".into(),
            status: Some(1),
            detail: "the command wrote nothing to stderr".into(),
        };
        assert_eq!(
            failure_notes("grow", None, &failed()),
            [
                "grow stopped at the failed command. Once its cause is resolved, run the same \
              command again, with the same --size-bytes: a logical volume that already has that \
              size is not extended again"
            ]
        );
        for verb in ["detach", "cleanup"] {
            assert_eq!(
                failure_notes(verb, Some(absent), &failed()),
                [format!(
                    "{verb} stopped at the failed command. Once its cause is resolved, run the \
                     same command again: it continues with what is left"
                )]
            );
        }
        assert!(failure_notes("attach", None, &failed()).is_empty());
    }
}
