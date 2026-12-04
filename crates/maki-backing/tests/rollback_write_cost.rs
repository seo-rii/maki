//! R5-034: every page write rebuilt the committed and working slot sets and
//! cloned the file's whole page map, and every write rebuilt all
//! reservation coordinates, so a write's cost grew with committed data: a
//! 64 KiB write into an already reserved range took about 190 ms with
//! 128 MiB committed (release build), and filling 128 MiB took minutes.
//! The slot sets are now maintained incrementally and a write into a range
//! both views already reserve skips the recount.
//!
//! The regression was work in memory, which no counting `Backing` under the
//! arena would see, so the gate times writes. What it guards is how a
//! write's cost grows with committed data, and the same host measures both
//! sides of that in one run: the median 64 KiB write with 128 MiB committed
//! must cost at most a few times the median one with 8 MiB committed (a cost
//! that grows with committed data makes that sixteen times). The absolute
//! bounds only catch a write or a fill gone slow at every size.
#![cfg(target_os = "linux")]

#[path = "support/other_filesystem.rs"]
mod other_filesystem;

use std::time::{Duration, Instant};

use maki_backing::{Backing, BackingFile, RollbackBacking};

/// Writes timed at each committed size; their median is compared.
const SAMPLES: usize = 32;
/// How many times the median write at 128 MiB may cost the one at 8 MiB.
const MAX_GROWTH: u32 = 4;

/// Writes `chunk` from `offset` until `end` and syncs.
fn fill(file: &dyn BackingFile, chunk: &[u8], offset: &mut u64, end: u64) {
    while *offset < end {
        file.write_at(*offset, chunk).unwrap();
        *offset += chunk.len() as u64;
    }
    file.sync_data().unwrap();
}

/// The median time of [`SAMPLES`] writes of `chunk` from `offset`.
fn median_write(file: &dyn BackingFile, chunk: &[u8], offset: &mut u64) -> Duration {
    let mut times: Vec<Duration> = (0..SAMPLES)
        .map(|_| {
            let started = Instant::now();
            file.write_at(*offset, chunk).unwrap();
            *offset += chunk.len() as u64;
            started.elapsed()
        })
        .collect();
    times.sort_unstable();
    times[SAMPLES / 2]
}

#[test]
#[ignore = "release gate: rollback-protected write cost at 128 MiB committed"]
fn phase_r5_rollback_write_cost_gate_full() {
    let root = tempfile::tempdir().unwrap();
    let Some(witness) = other_filesystem::tempdir(root.path()) else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), 256 << 20).unwrap();
    let file = backing.open("journal", true).unwrap();
    let chunk = vec![7u8; 64 << 10];
    file.allocate_range(0, 136 << 20).unwrap();
    let mut offset = 0u64;
    let started = Instant::now();
    fill(&*file, &chunk, &mut offset, 8 << 20);
    let mut fill_time = started.elapsed();
    let small = median_write(&*file, &chunk, &mut offset);
    let started = Instant::now();
    fill(&*file, &chunk, &mut offset, 128 << 20);
    fill_time += started.elapsed();
    let large = median_write(&*file, &chunk, &mut offset);
    eprintln!(
        "fill 128 MiB: {fill_time:?}; median 64 KiB write at 8 MiB committed: {small:?}, \
         at 128 MiB committed: {large:?}"
    );
    assert!(
        large <= small * MAX_GROWTH,
        "a 64 KiB write took {large:?} with 128 MiB committed and {small:?} with 8 MiB \
         committed: its cost grows with committed data"
    );
    assert!(
        large < Duration::from_millis(20),
        "a 64 KiB write took {large:?} with 128 MiB committed"
    );
    assert!(
        fill_time < Duration::from_secs(60),
        "filling 128 MiB took {fill_time:?}"
    );
}
