//! The advisory durable mark is written after every successful barrier and
//! every roll, and a failure to open or write it only costs the next
//! recovery its evidence. Each failure was logged as its own warning, so a
//! fault confined to `journal/durable-mark` logged one identical line per
//! FLUSH or FUA write. The writer now warns when the mark starts failing,
//! naming the segment, and says once when it is written again.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use maki_backing::Backing;
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::{geometry::Geometry, init, layout, superblock::Superblock};
use maki_test_support::crash_backing::FaultOp;
use maki_test_support::CrashableBacking;

const CT: usize = 1024;

fn backing() -> Arc<CrashableBacking> {
    let backing = Arc::new(CrashableBacking::new().with_tearing(512));
    init::create_volume(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0x2026_1203_4a11),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(512, 512, 512, CT as u32, 512 * 64, 512 * 16).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    backing
}

#[derive(Clone)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Run `run` with an INFO subscriber on this thread; returns its log text.
fn logged(run: impl FnOnce()) -> String {
    let buffer = Lines(Arc::new(Mutex::new(Vec::new())));
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, run);
    let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    text
}

fn mark_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.contains("durable mark"))
        .collect()
}

/// Fail every open (`open`) or every write (`!open`) of the mark while
/// `failing` is set.
fn fail_mark(backing: &CrashableBacking, open: bool, failing: Arc<AtomicBool>) {
    backing.set_fault_hook(Some(Arc::new(move |op| {
        let hit = match op {
            FaultOp::Open { path, .. } => open && *path == layout::JOURNAL_DURABLE_MARK,
            FaultOp::WriteAt { path, .. } => !open && *path == layout::JOURNAL_DURABLE_MARK,
            _ => false,
        };
        (hit && failing.load(Ordering::SeqCst)).then(|| io::Error::other("injected mark fault"))
    })));
}

fn check(open: bool) {
    let backing = backing();
    let mut volume = Volume::recover(
        backing.process() as Arc<dyn Backing>,
        VolumeOptions {
            journal_segment_size: 1 << 20,
        },
    )
    .unwrap();
    let failing = Arc::new(AtomicBool::new(true));
    fail_mark(&backing, open, failing.clone());
    let text = logged(|| {
        for unit in 0..20 {
            volume.write_ct(unit % 8, &[7; CT], true).unwrap();
        }
        failing.store(false, Ordering::SeqCst);
        for unit in 0..5 {
            volume.write_ct(unit, &[8; CT], true).unwrap();
        }
        failing.store(true, Ordering::SeqCst);
        for unit in 0..5 {
            volume.write_ct(unit, &[9; CT], true).unwrap();
        }
    });
    let lines = mark_lines(&text);
    // Once open, the mark's handle is kept, so a later open fault no longer
    // reaches it; a write fault starts a second episode.
    let expected = if open { 2 } else { 3 };
    assert_eq!(lines.len(), expected, "open fault: {open}\n{text}");
    assert!(lines[0].contains("WARN"), "{}", lines[0]);
    assert!(lines[0].contains("segment="), "{}", lines[0]);
    assert!(lines[0].contains("older mark or no mark"), "{}", lines[0]);
    assert!(lines[1].contains("INFO"), "{}", lines[1]);
    if !open {
        assert!(lines[2].contains("WARN"), "{}", lines[2]);
    }
}

#[test]
fn a_failing_mark_write_is_logged_once_per_episode() {
    check(false);
}

#[test]
fn a_failing_mark_open_is_logged_once_per_episode() {
    check(true);
}
