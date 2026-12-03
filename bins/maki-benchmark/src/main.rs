//! Engine throughput and latency over a configured, disposable volume.
//! An existing volume needs --destroy-data: its working set is overwritten.

// Output goes through `diagnostic!` and explicit writes to a locked stdout:
// the `print!` family panics when a write fails (a closed pipe, a full
// disk), which replaces the exit status with 101.
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod latency;
mod workload;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use maki_format::error::FormatError;
use maki_nbdkit::daemon::DaemonError;
use serde::Serialize;

use latency::{Latencies, LatencyReport};

const USAGE: &str = "usage: maki-benchmark [--destroy-data] [--json] [--fua] [--concurrency 1..256]\n  [--access sequential|random] [--read-percent 0..100] [--working-set bytes]\n  [--flush-every operations] [--concurrent-flush-every operations]\n  [--seed integer] [--] <config.toml> [ops] [io-size]\n       maki-benchmark --help | --version";
const MAX_OPERATIONS: u64 = 1_000_000_000;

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

struct Options {
    config_path: PathBuf,
    destroy_data: bool,
    json: bool,
    fua: bool,
    ops: u64,
    io_size: usize,
    concurrency: usize,
    random: bool,
    read_percent: Option<u64>,
    working_set: Option<u64>,
    flush_every: Option<u64>,
    concurrent_flush_every: Option<u64>,
    seed: u64,
}

fn parse_args() -> Result<Options, String> {
    let mut positional = Vec::new();
    let mut options = Options {
        config_path: PathBuf::new(),
        destroy_data: false,
        json: false,
        fua: false,
        ops: 10_000,
        io_size: 4096,
        concurrency: 1,
        random: false,
        read_percent: None,
        working_set: None,
        flush_every: None,
        concurrent_flush_every: None,
        seed: 1,
    };
    let mut literal = false;
    let mut seen = std::collections::HashSet::new();
    let mut arguments = std::env::args_os().skip(1);
    while let Some(argument) = arguments.next() {
        if literal {
            positional.push(argument);
            continue;
        }
        if argument == "--" {
            literal = true;
            continue;
        }
        if !argument.as_encoded_bytes().starts_with(b"-") {
            positional.push(argument);
            continue;
        }
        let argument = argument
            .into_string()
            .map_err(|_| "option name must be UTF-8")?;
        if !seen.insert(argument.clone()) {
            return Err(format!("duplicate option: {argument}"));
        }
        match argument.as_str() {
            "--destroy-data" => options.destroy_data = true,
            "--json" => options.json = true,
            "--fua" => options.fua = true,
            "--concurrency"
            | "--access"
            | "--read-percent"
            | "--working-set"
            | "--flush-every"
            | "--concurrent-flush-every"
            | "--seed" => {
                let value = arguments
                    .next()
                    .filter(|value| !value.as_encoded_bytes().starts_with(b"-"))
                    .ok_or_else(|| format!("missing value for {argument}"))?;
                let value = value
                    .into_string()
                    .map_err(|_| format!("invalid value for {argument}"))?;
                match argument.as_str() {
                    "--concurrency" => {
                        options.concurrency =
                            value.parse().map_err(|_| "concurrency must be in 1..256")?;
                        if !(1..=256).contains(&options.concurrency) {
                            return Err("concurrency must be in 1..256".into());
                        }
                    }
                    "--access" => {
                        options.random = match value.as_str() {
                            "sequential" => false,
                            "random" => true,
                            _ => return Err("access must be sequential or random".into()),
                        }
                    }
                    "--read-percent" => {
                        let percent = value
                            .parse::<u64>()
                            .map_err(|_| "read-percent must be in 0..100")?;
                        if percent > 100 {
                            return Err("read-percent must be in 0..100".into());
                        }
                        options.read_percent = Some(percent);
                    }
                    "--working-set" => {
                        options.working_set =
                            Some(value.parse::<maki_format::config::ByteSize>()?.0)
                    }
                    "--flush-every" => {
                        let every = value
                            .parse::<u64>()
                            .map_err(|_| "flush-every must be positive")?;
                        if every == 0 {
                            return Err("flush-every must be positive".into());
                        }
                        options.flush_every = Some(every);
                    }
                    "--concurrent-flush-every" => {
                        let every = value
                            .parse::<u64>()
                            .map_err(|_| "concurrent-flush-every must be positive")?;
                        if every == 0 {
                            return Err("concurrent-flush-every must be positive".into());
                        }
                        options.concurrent_flush_every = Some(every);
                    }
                    "--seed" => {
                        options.seed = value
                            .parse()
                            .map_err(|_| "seed must be a nonnegative integer")?
                    }
                    _ => unreachable!(),
                }
            }
            _ => return Err(format!("unknown option: {argument}")),
        }
    }
    if positional.is_empty() || positional.len() > 3 {
        return Err("expected a config and at most two workload arguments".into());
    }
    if let Some(ops) = positional.get(1) {
        options.ops = ops
            .to_str()
            .ok_or("ops must be a positive integer")?
            .parse::<u64>()
            .map_err(|_| "ops must be a positive integer")?;
    }
    if options.ops == 0 || options.ops > MAX_OPERATIONS {
        return Err(format!("ops must be in 1..{MAX_OPERATIONS}"));
    }
    if let Some(size) = positional.get(2) {
        options.io_size = size
            .to_str()
            .ok_or("io-size must be a positive integer")?
            .parse::<usize>()
            .map_err(|_| "io-size must be a positive integer")?;
    }
    options.config_path = positional.remove(0).into();
    Ok(options)
}

#[derive(Serialize)]
struct OperationReport {
    elapsed_seconds: f64,
    mib_per_second: f64,
    iops: f64,
    latency: LatencyReport,
}

impl OperationReport {
    fn new(elapsed: std::time::Duration, io_size: usize, latencies: &Latencies) -> Self {
        let latency = latencies.report();
        // A positive interval also keeps output finite on a coarse timer.
        let elapsed_seconds = elapsed.as_secs_f64().max(1e-9);
        let iops = latency.samples as f64 / elapsed_seconds;
        Self {
            elapsed_seconds,
            mib_per_second: iops * io_size as f64 / (1024.0 * 1024.0),
            iops,
            latency,
        }
    }
}

#[derive(Serialize)]
struct Report {
    schema_version: u32,
    provider: String,
    operations: u64,
    io_size_bytes: usize,
    concurrency: usize,
    fua: bool,
    read_verified: bool,
    read_verification: &'static str,
    verified_read_operations: u64,
    flush_us: f64,
    write: OperationReport,
    read: OperationReport,
    flush: OperationReport,
    concurrent_flush: OperationReport,
    barrier_overlap: BarrierOverlap,
    workload: workload::Description,
    setup: workload::SetupReport,
    verification: workload::VerificationReport,
    resources: workload::ResourceReport,
}

/// Request latency split by whether a concurrent FLUSH call was in progress
/// at any time during the request's engine call.
#[derive(Serialize)]
struct BarrierOverlap {
    write_during_flush: LatencyReport,
    write_without_flush: LatencyReport,
    read_during_flush: LatencyReport,
    read_without_flush: LatencyReport,
}

fn main() -> ExitCode {
    maki_core::logging::install_default_logging();
    // Asking for help or the version is not misuse (BUG-112). Either is
    // answered only as the sole argument, before any configuration is read.
    let mut arguments = std::env::args_os().skip(1);
    let sole = match (arguments.next(), arguments.next()) {
        (Some(only), None) => only.into_string().ok(),
        _ => None,
    };
    let answer = match sole.as_deref() {
        Some("--help" | "-h") => Some(format!(
            "{USAGE}\nOverwrites a disposable volume; reports verified I/O and latency.\n\
             Text output is a summary; --json prints the complete report.\n"
        )),
        Some("--version" | "-V") => Some(format!("maki-benchmark {}\n", env!("CARGO_PKG_VERSION"))),
        _ => None,
    };
    if let Some(answer) = answer {
        // `println!` panics when the write fails. As for the report below,
        // a reader that has gone is not a failure; an answer that could not
        // be written is.
        let mut out = io::stdout().lock();
        let written = out.write_all(answer.as_bytes()).and_then(|()| out.flush());
        return match written {
            Err(error) if error.kind() != io::ErrorKind::BrokenPipe => {
                diagnostic!("error: writing the output failed: {error}");
                ExitCode::FAILURE
            }
            _ => ExitCode::SUCCESS,
        };
    }
    let options = match parse_args() {
        Ok(options) => options,
        Err(error) => {
            diagnostic!("error: {error}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    // The configuration names the provider, its endpoints and the
    // credentials sent to them: only a file no other user can write or
    // substitute is loaded (SPEC §8).
    let raw = match maki_nbdkit::config_file::read_volume_config(&options.config_path) {
        Ok(raw) => raw,
        Err(error) => {
            diagnostic!("error: {}: {error}", options.config_path.display());
            return ExitCode::FAILURE;
        }
    };
    let creation = match maki_nbdkit::daemon::VolumeCreationConfig::parse(&raw) {
        Ok(config) => config,
        Err(error) => {
            diagnostic!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let config = creation.config();
    // Validate the workload before creating or recovering any backing state.
    let io_size = options.io_size;
    let maximum_io = config.nbd.maximum_io.0;
    let working_set_bytes = options.working_set.unwrap_or_else(|| {
        let slots = config
            .volume
            .max_virtual_size
            .0
            .checked_div(io_size as u64)
            .unwrap_or(0);
        options.ops.min(slots) * io_size as u64
    });
    if let Err(error) = config.validate_fixed_io_working_set(io_size as u64, working_set_bytes) {
        diagnostic!("error: {error}");
        return ExitCode::from(2);
    }
    if let Err(error) = workload::validate_oracle_capacity(working_set_bytes / io_size as u64) {
        diagnostic!("error: {error}");
        return ExitCode::from(2);
    }
    // A refusal must not claim a remote writer or advance its fence. The actual
    // attach below validates the backing and its witness after authorization.
    let existing = match maki_nbdkit::daemon::volume_layout_present(config) {
        Ok(present) => present,
        Err(error) => {
            diagnostic!("error: cannot open the existing volume: {error}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            diagnostic!("error: cannot start runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let created = if existing {
        None
    } else {
        match runtime.block_on(creation.create_and_attach()) {
            Ok(engine) => Some(engine),
            // A plain volume may have appeared after the existing-volume
            // probe. Creation refuses other roots with the same kind (one
            // holding files of an earlier volume but no superblock), which
            // no attach can open: those keep their cause.
            Err(DaemonError::Format(FormatError::AlreadyExists(refusal))) => {
                match maki_nbdkit::daemon::volume_layout_present(config) {
                    Ok(true) => None,
                    Ok(false) => {
                        diagnostic!("error: cannot create the volume: {refusal}");
                        return ExitCode::FAILURE;
                    }
                    Err(error) => {
                        diagnostic!("error: cannot open the existing volume: {error}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            Err(error) => {
                diagnostic!("error: cannot create and attach the volume: {error}");
                return ExitCode::FAILURE;
            }
        }
    };
    let engine = match created {
        Some(engine) => engine,
        None if !options.destroy_data => {
            diagnostic!(
                "error: {} names an existing volume; the benchmark overwrites its \
                 data. Pass --destroy-data to run it anyway.",
                options.config_path.display()
            );
            return ExitCode::from(2);
        }
        None => match runtime.block_on(maki_nbdkit::daemon::attach_from_config(config)) {
            Ok(engine) => engine,
            Err(error) => {
                diagnostic!("error: cannot attach the volume: {error}");
                return ExitCode::FAILURE;
            }
        },
    };
    let slots = engine.size() / io_size as u64;
    // Recovered volumes keep their on-disk geometry even when a copied
    // configuration describes a larger new volume. Recheck before any I/O.
    let actual_block = engine.geometry().device_block_size as usize;
    if slots == 0 || io_size as u64 > maximum_io || !io_size.is_multiple_of(actual_block) {
        diagnostic!(
            "error: io-size {io_size} does not fit the attached volume: size {}, block {}, maximum I/O {}",
            engine.size(),
            actual_block,
            maximum_io
        );
        return ExitCode::from(2);
    }
    let result: Result<Report, String> = runtime.block_on(async {
        let measured = workload::run(engine, &options, working_set_bytes).await?;
        // Each recorded read has already passed the workload's comparison.
        // Keep the measured-read verdict separate from the final sweep.
        let read = OperationReport::new(measured.read_elapsed, io_size, &measured.reads);
        let verified_read_operations = read.latency.samples;
        Ok(Report {
            schema_version: 1,
            provider: config.crypto.provider.clone(),
            operations: options.ops,
            io_size_bytes: io_size,
            concurrency: options.concurrency,
            fua: options.fua,
            read_verified: verified_read_operations > 0,
            read_verification: if verified_read_operations > 0 {
                "passed"
            } else {
                "skipped"
            },
            verified_read_operations,
            flush_us: measured.final_flush_us,
            write: OperationReport::new(measured.write_elapsed, io_size, &measured.writes),
            read,
            // Barriers are issued only while writes are: a phased run's
            // read phase would dilute their rate.
            flush: OperationReport::new(measured.write_elapsed, 0, &measured.flushes),
            concurrent_flush: OperationReport::new(
                measured.write_elapsed,
                0,
                &measured.concurrent_flushes,
            ),
            barrier_overlap: BarrierOverlap {
                write_during_flush: measured.writes_during_flush.report(),
                write_without_flush: measured.writes_without_flush.report(),
                read_during_flush: measured.reads_during_flush.report(),
                read_without_flush: measured.reads_without_flush.report(),
            },
            workload: workload::Description {
                mode: if options.read_percent.is_some() {
                    "mixed"
                } else {
                    "phased"
                },
                access: if options.random {
                    "random"
                } else {
                    "sequential"
                },
                read_percent: options.read_percent,
                working_set_bytes,
                flush_every_operations: options.flush_every,
                concurrent_flush_every_operations: options.concurrent_flush_every,
                seed: options.seed,
            },
            setup: measured.setup,
            verification: measured.verification,
            resources: measured.resources,
        })
    });
    let report = match result {
        Ok(report) => report,
        Err(error) => {
            diagnostic!("error: benchmark failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    match write_report(&mut io::stdout().lock(), &report, options.json) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(error) => {
            diagnostic!(
                "error: benchmark I/O and verification completed, but writing the report \
                 failed: {error}"
            );
            ExitCode::FAILURE
        }
    }
}

fn write_report(out: &mut impl Write, report: &Report, json: bool) -> io::Result<()> {
    if json {
        serde_json::to_writer_pretty(&mut *out, report)?;
        writeln!(out)?;
    } else {
        let io_size = report.io_size_bytes;
        for (name, stats) in [("write", &report.write), ("read", &report.read)] {
            writeln!(
                out,
                "{name}: {} x {io_size}B in {:.3}s ({:.1} MiB/s, {:.0} IOPS); \
                 latency us: mean {:.1}, p50 <= {}, p95 <= {}, p99 <= {}, max {}",
                stats.latency.samples,
                stats.elapsed_seconds,
                stats.mib_per_second,
                stats.iops,
                stats.latency.mean_us,
                stats.latency.p50_upper_us,
                stats.latency.p95_upper_us,
                stats.latency.p99_upper_us,
                stats.latency.max_us,
            )?;
        }
        let rss = report
            .resources
            .process_peak_rss_bytes
            .map(|bytes| format!("{bytes}B"))
            .unwrap_or_else(|| "unavailable".into());
        writeln!(out, "concurrency: {}; access: {}; mode: {}; working set: {}B; peak pending: {}; process peak RSS: {rss}",
            report.concurrency, report.workload.access, report.workload.mode,
            report.workload.working_set_bytes, report.resources.peak_pending_operations)?;
        let read_percent = report
            .workload
            .read_percent
            .map(|percent| percent.to_string())
            .unwrap_or_else(|| "none".into());
        let flush_every = report
            .workload
            .flush_every_operations
            .map(|every| format!("{every} operations"))
            .unwrap_or_else(|| "final only".into());
        writeln!(
            out,
            "provider: {}; seed: {}; read percent: {read_percent}; FLUSH every: {flush_every}",
            report.provider, report.workload.seed,
        )?;
        if report.workload.read_percent.is_some() {
            writeln!(
                out,
                "setup (excluded from measurement): {} writes and {} FLUSH in {:.3}s",
                report.setup.writes, report.setup.flushes, report.setup.elapsed_seconds,
            )?;
        }
        writeln!(
            out,
            "FUA: {}; final FLUSH: {:.1} us (included in write throughput); read verification: {}",
            report.fua,
            report.flush_us,
            if report.read_verified {
                "passed"
            } else {
                "skipped: no read operations"
            }
        )?;
        let flush = &report.flush.latency;
        writeln!(
            out,
            "FLUSH barriers: {} issued, latency us: mean {:.1}, p99 <= {}, max {}",
            flush.samples, flush.mean_us, flush.p99_upper_us, flush.max_us,
        )?;
        if let Some(every) = report.workload.concurrent_flush_every_operations {
            let flush = &report.concurrent_flush.latency;
            let overlap = &report.barrier_overlap;
            writeln!(
                out,
                "concurrent FLUSH every {every} operations: {} issued, latency us: \
                 mean {:.1}, p99 <= {}, max {}; write p99 during FLUSH <= {} ({} writes), \
                 without <= {} ({}); read p99 during FLUSH <= {} ({} reads), without <= {} ({})",
                flush.samples,
                flush.mean_us,
                flush.p99_upper_us,
                flush.max_us,
                overlap.write_during_flush.p99_upper_us,
                overlap.write_during_flush.samples,
                overlap.write_without_flush.p99_upper_us,
                overlap.write_without_flush.samples,
                overlap.read_during_flush.p99_upper_us,
                overlap.read_during_flush.samples,
                overlap.read_without_flush.p99_upper_us,
                overlap.read_without_flush.samples,
            )?;
        }
        writeln!(out,
            "verification: {} slots written during measurement; {} slots read after a measured write; \
             final sweep passed for {} slots in {:.3}s (excluded from throughput and latency)",
            report.verification.written_slots,
            report.verification.read_after_write_verified_slots,
            report.verification.final_sweep_verified_slots,
            report.verification.final_sweep_elapsed_seconds,
        )?;
    }
    out.flush()
}
