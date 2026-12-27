//! What a container's files do, held to the same rules and to the same
//! model as every other backing.

mod common;

use std::io;
use std::sync::Arc;

use common::{create, open, process, KEYS};
use maki_backing::{Backing, BackingFile, FileBacking, MemBacking, VOLUME_ALREADY_ATTACHED};
use maki_container::{ContainerBacking, Layout, CHUNK_BYTES, CONTAINER, DATA, LOCK, STAGED};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

#[path = "../../maki-backing/tests/common/namespace_parity.rs"]
mod namespace_parity;

fn memory() -> Arc<dyn Backing> {
    Arc::new(MemBacking::new())
}

fn directory(dir: &tempfile::TempDir) -> Arc<dyn Backing> {
    Arc::new(FileBacking::new(dir.path()).unwrap())
}

fn the_namespace_answers_as_a_linux_directory_does(layout: Layout) {
    namespace_parity::check("ContainerBacking", || {
        let disk = memory();
        create(layout, &disk, 8);
        Box::new(open(&disk).unwrap())
    });
}

/// Everything `backing` holds, by name.
fn contents(backing: &dyn Backing, dir: &str) -> Vec<(String, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    for name in backing.list(dir).unwrap() {
        let path = if dir.is_empty() {
            name
        } else {
            format!("{dir}/{name}")
        };
        match backing.open(&path, false) {
            Ok(file) => {
                let mut bytes = vec![0; file.len().unwrap() as usize];
                file.read_at(0, &mut bytes).unwrap();
                out.push((path, Some(bytes)));
            }
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::IsADirectory);
                out.push((path.clone(), None));
                out.extend(contents(backing, &path));
            }
        }
    }
    out
}

/// Random operations have the same results and leave the same contents as
/// on the in-memory backing, across syncs and re-attaches.
fn random_operations_match_the_in_memory_backing(layout: Layout) {
    std::thread::scope(|scope| {
        for seed in 0..8 {
            scope.spawn(move || random_operations(layout, seed));
        }
    });
}

fn random_operations(layout: Layout, seed: u64) {
    const NAMES: [&str; 5] = ["a", "b", "dir/a", "dir/b", "dir/deep/c"];
    let mut rng = StdRng::seed_from_u64(seed);
    let disk = memory();
    create(layout, &disk, 20);
    let mut container = open(&disk).unwrap();
    let model = MemBacking::new();
    for backing in [&container as &dyn Backing, &model] {
        backing.create_dir_all("dir/deep").unwrap();
    }
    for step in 0..250 {
        let name = NAMES[rng.random_range(0..NAMES.len())];
        let other = NAMES[rng.random_range(0..NAMES.len())];
        // Page and chunk edges matter, as do ranges across them.
        let edge = [0, DATA as u64, CHUNK_BYTES, 2 * CHUNK_BYTES][rng.random_range(0..4)];
        let offset = (edge + rng.random_range(0..200)).saturating_sub(100);
        let len = match rng.random_range(0..3) {
            0 => rng.random_range(0..100),
            1 => rng.random_range(0..3 * DATA),
            _ => rng.random_range(0..CHUNK_BYTES as usize),
        };
        let mut data = vec![0; len];
        rng.fill(&mut data[..]);
        let choice = rng.random_range(0..100);
        let run = |backing: &dyn Backing| -> Result<String, io::ErrorKind> {
            let done = |result: io::Result<()>| {
                result.map(|()| String::new()).map_err(|error| error.kind())
            };
            let file = |create| -> io::Result<Arc<dyn BackingFile>> { backing.open(name, create) };
            match choice {
                0..=44 => done(file(true).and_then(|file| file.write_at(offset, &data))),
                45..=59 => {
                    let mut bytes = vec![0; len];
                    done(file(false).and_then(|file| file.read_at(offset, &mut bytes)))
                        .map(|_| format!("{bytes:?}"))
                }
                60..=69 => done(file(false).and_then(|file| file.set_len(offset))),
                70..=79 => done(file(false).and_then(|file| {
                    // `MemBacking` grows a file that is punched past its
                    // end; a real file is not, and neither is this one.
                    let end = file.len()?.min(offset + len as u64);
                    file.punch_hole(offset.min(end), end - offset.min(end))
                })),
                80..=84 => {
                    done(file(false).and_then(|file| file.allocate_range(offset, len as u64)))
                }
                85..=89 => done(backing.rename(name, other)),
                90..=93 => done(backing.remove(name)),
                94..=96 => done(file(false).and_then(|file| file.sync_data())),
                _ => done(backing.sync_dir("dir")),
            }
        };
        let expected = run(&model);
        let actual = run(&container);
        assert!(
            actual == expected,
            "seed {seed} step {step} (operation {choice} on {name}, {offset}+{len}) differs"
        );
        if rng.random_ratio(1, 40) {
            container.sync_dir("").unwrap();
            drop(container);
            container = open(&disk).unwrap();
        }
    }
    assert!(
        contents(&container, "") == contents(&model, ""),
        "seed {seed}"
    );
    drop(container);
}

fn an_open_file_outlives_its_name_and_frees_its_space_afterwards(layout: Layout) {
    let disk = memory();
    create(layout, &disk, 8);
    let container = open(&disk).unwrap();
    let free = container.free_bytes().unwrap();
    let file = container.open("f", true).unwrap();
    file.write_at(0, &[1; 2 * CHUNK_BYTES as usize]).unwrap();
    container.remove("f").unwrap();
    let again = container.open("f", true).unwrap();
    assert_eq!(again.len().unwrap(), 0);
    file.sync_data().unwrap();
    let mut byte = [0];
    file.read_at(CHUNK_BYTES, &mut byte).unwrap();
    assert_eq!(byte, [1]);
    assert_ne!(container.free_bytes().unwrap(), free);
    drop(file);
    assert_eq!(container.free_bytes().unwrap(), free);

    // One still open when the process ends is freed at the next attach.
    again.write_at(0, &[2; 10]).unwrap();
    container.remove("f").unwrap();
    again.sync_data().unwrap();
    let machine_image = common::image(&*disk);
    drop((again, container));
    let restarted = process(&common::machine(&machine_image));
    let container = open(&restarted).unwrap();
    assert_eq!(container.free_bytes().unwrap(), free);
    assert!(!container.exists("f").unwrap());
}

fn space_runs_out_with_storage_full_and_a_reservation_keeps_its_space(layout: Layout) {
    let disk = memory();
    create(layout, &disk, 8);
    let container = open(&disk).unwrap();
    let free = container.free_bytes().unwrap().unwrap();
    let reserved = container.open("reserved", true).unwrap();
    reserved.allocate_range(0, 2 * CHUNK_BYTES).unwrap();
    assert_eq!(reserved.len().unwrap(), 2 * CHUNK_BYTES);
    // Discarding part of a reserved chunk does not give the rest away.
    reserved.punch_hole(0, DATA as u64).unwrap();
    assert_eq!(
        container.free_bytes().unwrap(),
        Some(free - 2 * CHUNK_BYTES)
    );
    let filler = container.open("filler", true).unwrap();
    let mut at = 0;
    let error = loop {
        match filler.write_at(at, &[3; DATA]) {
            Ok(()) => at += CHUNK_BYTES,
            Err(error) => break error,
        }
    };
    assert_eq!(error.kind(), io::ErrorKind::StorageFull);
    assert_eq!(at, free - 2 * CHUNK_BYTES);
    reserved
        .write_at(0, &vec![4; 2 * CHUNK_BYTES as usize])
        .unwrap();
    container.sync_dir("").unwrap();
}

#[test]
fn a_failed_reservation_leaves_the_space_available_after_reopen() {
    let disk = memory();
    create(Layout::Fixed, &disk, 8);
    let container = open(&disk).unwrap();
    let before = container.free_bytes().unwrap().unwrap();
    let file = container.open("empty", true).unwrap();
    let error = file.allocate_range(0, before + CHUNK_BYTES).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::StorageFull);
    assert_eq!(file.len().unwrap(), 0);
    file.sync_data().unwrap();
    drop((file, container));

    let container = open(&disk).unwrap();
    assert_eq!(container.open("empty", false).unwrap().len().unwrap(), 0);
    assert_eq!(container.free_bytes().unwrap(), Some(before));
    container
        .open("another", true)
        .unwrap()
        .write_at(0, &[9])
        .unwrap();
}

#[test]
fn a_reservation_checks_both_ends_and_counts_existing_chunks() {
    let disk = memory();
    create(Layout::Fixed, &disk, 8);
    let container = open(&disk).unwrap();
    let file = container.open("sparse", true).unwrap();
    let capacity = container.free_bytes().unwrap().unwrap();
    file.write_at(CHUNK_BYTES, &[7]).unwrap();
    let remaining = Some(capacity - CHUNK_BYTES);
    let last = u64::from(u32::MAX) * CHUNK_BYTES;
    let error = file.allocate_range(last, CHUNK_BYTES + 1).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(container.free_bytes().unwrap(), remaining);
    assert_eq!(file.len().unwrap(), CHUNK_BYTES + 1);
    file.allocate_range(last, 0).unwrap();
    let error = file.allocate_range(1, capacity).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::StorageFull);
    assert_eq!(container.free_bytes().unwrap(), remaining);
    file.allocate_range(1, capacity - 1).unwrap();
    assert_eq!(container.free_bytes().unwrap(), Some(0));
    let mut byte = [0];
    file.read_at(CHUNK_BYTES, &mut byte).unwrap();
    assert_eq!(byte, [7]);
}

#[test]
fn a_synced_parent_survives_a_failed_create_dir_all() {
    let disk = memory();
    create(Layout::Fixed, &disk, 8);
    let container = open(&disk).unwrap();
    let child = format!("parent/{}", "x".repeat(112));
    let error = container.create_dir_all(&child).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    container.create_dir_all("parent").unwrap();
    container.sync_dir("").unwrap();
    drop(container);
    assert!(open(&disk).unwrap().exists("parent").unwrap());
}

#[test]
fn review_an_unaddressable_write_does_not_replace_its_prefix() {
    let disk = memory();
    create(Layout::Fixed, &disk, 8);
    let container = open(&disk).unwrap();
    let file = container.open("sparse", true).unwrap();
    let end = (u64::from(u32::MAX) + 1) * CHUNK_BYTES;
    file.write_at(end - 1, &[42]).unwrap();
    file.sync_data().unwrap();
    let error = file.write_at(end - 1, &[1, 2]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    file.write_at(u64::MAX, &[]).unwrap();
    file.sync_data().unwrap();
    drop((file, container));

    let container = open(&disk).unwrap();
    let file = container.open("sparse", false).unwrap();
    assert_eq!(file.len().unwrap(), end);
    let mut byte = [0];
    file.read_at(end - 1, &mut byte).unwrap();
    assert_eq!(byte, [42]);
}

#[test]
fn review_a_whole_chunk_punch_reclaims_a_short_last_chunk() {
    let disk = memory();
    create(Layout::Fixed, &disk, 8);
    let container = open(&disk).unwrap();
    let file = container.open("short", true).unwrap();
    file.write_at(CHUNK_BYTES - 1, &[42, 7]).unwrap();
    let before = container.free_bytes().unwrap().unwrap();
    file.punch_hole(CHUNK_BYTES, CHUNK_BYTES).unwrap();
    file.sync_data().unwrap();
    drop((file, container));

    let container = open(&disk).unwrap();
    let file = container.open("short", false).unwrap();
    assert_eq!(file.len().unwrap(), CHUNK_BYTES + 1);
    let mut bytes = [0; 2];
    file.read_at(CHUNK_BYTES - 1, &mut bytes).unwrap();
    assert_eq!(bytes, [42, 0]);
    assert_eq!(container.free_bytes().unwrap(), Some(before + CHUNK_BYTES));
}

#[test]
fn review_a_partial_page_repair_keeps_new_file_bytes_zero() {
    use maki_test_support::intercept::{FileOp, InterceptBacking};

    let watched = Arc::new(InterceptBacking::new(MemBacking::new()));
    let disk: Arc<dyn Backing> = watched.clone();
    create(Layout::Fixed, &disk, 8);
    let container = open(&disk).unwrap();
    let file = container.open("short", true).unwrap();
    file.write_at(0, &[1; 8]).unwrap();
    file.sync_data().unwrap();
    // A second commit settles the page, so the update must read it.
    container.open("another", true).unwrap();
    container.sync_dir("").unwrap();
    watched.set_file_hook(Some(Arc::new(|op| match op {
        FileOp::ReadAt { .. } => Err(io::ErrorKind::InvalidData.into()),
        _ => Ok(()),
    })));
    file.write_at(12, &[42]).unwrap();
    watched.set_file_hook(None);
    file.set_len(16).unwrap();
    file.sync_data().unwrap();
    drop((file, container));

    let container = open(&disk).unwrap();
    let file = container.open("short", false).unwrap();
    let mut bytes = [0; 16];
    file.read_at(0, &mut bytes).unwrap();
    // Keep the damage marker in the old content only.
    assert_ne!(&bytes[..8], &[0; 8]);
    assert_eq!(&bytes[8..], &[0, 0, 0, 0, 42, 0, 0, 0]);
}

#[test]
fn a_sparse_tail_past_the_last_chunk_does_not_discard_that_chunk() {
    let disk = memory();
    create(Layout::Fixed, &disk, 8);
    let container = open(&disk).unwrap();
    let file = container.open("sparse", true).unwrap();
    let end = (u64::from(u32::MAX) + 1) * CHUNK_BYTES;
    file.write_at(end - 1, &[42]).unwrap();
    file.set_len(end + 1).unwrap();
    file.set_len(end).unwrap();
    file.set_len(end + CHUNK_BYTES * 2).unwrap();
    file.punch_hole(end + CHUNK_BYTES, CHUNK_BYTES).unwrap();
    let mut bytes = [0; 2];
    file.read_at(end - 1, &mut bytes).unwrap();
    assert_eq!(bytes, [42, 0]);
    file.punch_hole(end - CHUNK_BYTES, 2 * CHUNK_BYTES).unwrap();
    file.read_at(end - 1, &mut bytes).unwrap();
    assert_eq!(bytes, [0, 0]);
}

fn locks_exclude_like_flock_and_one_attach_excludes_another(layout: Layout) {
    let disk = memory();
    create(layout, &disk, 8);
    let container = open(&disk).unwrap();
    let kind = |result: io::Result<Box<dyn maki_backing::VolumeLock>>| {
        result.err().map(|error| error.kind())
    };
    let missing = container.try_lock_shared_existing("volume.lock");
    assert_eq!(kind(missing), Some(io::ErrorKind::NotFound));
    let exclusive = container.try_lock("volume.lock").unwrap();
    for held in [
        container.try_lock("volume.lock"),
        container.try_lock_shared_existing("volume.lock"),
    ] {
        assert_eq!(kind(held), Some(io::ErrorKind::WouldBlock));
    }
    drop(exclusive);
    let shared = [(); 2].map(|()| container.try_lock_shared_existing("volume.lock").unwrap());
    assert_eq!(
        kind(container.try_lock("volume.lock")),
        Some(io::ErrorKind::WouldBlock)
    );
    drop(shared);
    drop(container.try_lock("volume.lock").unwrap());

    let dir = tempfile::tempdir().unwrap();
    let disk = directory(&dir);
    create(layout, &disk, 8);
    let first = open(&disk).unwrap();
    for held in [
        open(&directory(&dir)),
        ContainerBacking::open_read_only(&directory(&dir), &KEYS),
    ] {
        let held = held.err().unwrap();
        assert_eq!(held.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(held.to_string(), VOLUME_ALREADY_ATTACHED);
    }
    // A file handle keeps the container attached, as it still writes to it.
    let file = first.open("f", true).unwrap();
    drop(first);
    assert!(open(&directory(&dir)).is_err());
    drop(file);
    open(&directory(&dir)).unwrap();
}

#[test]
fn a_file_only_restore_admits_readers_and_excludes_writers() {
    let dir = tempfile::tempdir().unwrap();
    let disk = directory(&dir);
    create(Layout::Fixed, &disk, 8);
    disk.remove(LOCK).unwrap();
    let before = common::image(&*disk);
    let read = || {
        let view: Arc<dyn Backing> = Arc::new(FileBacking::read_only(dir.path()).unwrap());
        ContainerBacking::open_read_only(&view, &KEYS)
    };
    let first = read().unwrap();
    let second = read().unwrap();
    assert!(!disk.exists(LOCK).unwrap());
    assert!(common::image(&*disk) == before);

    // A first writer can recreate the lock file, but no writer may
    // proceed until even the readers that arrived before it have left.
    let busy = || {
        let error = open(&directory(&dir)).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(error.to_string(), VOLUME_ALREADY_ATTACHED);
    };
    busy();
    drop(first);
    busy();
    let third = read().unwrap();
    drop(second);
    busy();
    drop(third);
    assert!(common::image(&*disk) == before);
    let writer = open(&disk).unwrap();
    assert!(disk.exists(LOCK).unwrap());
    assert_eq!(read().err().unwrap().kind(), io::ErrorKind::WouldBlock);
    drop(writer);
    read().unwrap();
}

fn a_read_only_container_answers_reads_and_refuses_every_change(layout: Layout) {
    let dir = tempfile::tempdir().unwrap();
    let disk = directory(&dir);
    create(layout, &disk, 8);
    let container = open(&disk).unwrap();
    container.create_dir_all("dir").unwrap();
    let file = container.open("dir/f", true).unwrap();
    file.write_at(0, b"content").unwrap();
    file.sync_data().unwrap();
    drop((file, container));
    let before = common::image(&*disk);

    let view = ContainerBacking::open_read_only(&disk, &KEYS).unwrap();
    assert!(view.is_read_only());
    let file = view.open("dir/f", false).unwrap();
    let mut bytes = [0; 7];
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"content");
    drop(view.try_lock_shared_existing("dir/f").unwrap());
    for (what, result) in [
        ("write_at", file.write_at(0, b"x")),
        ("set_len", file.set_len(0)),
        ("allocate_range", file.allocate_range(0, 10)),
        ("punch_hole", file.punch_hole(0, 1)),
        ("sync_data", file.sync_data()),
        ("sync_all", file.sync_all()),
        ("remove", view.remove("dir/f")),
        ("rename", view.rename("dir/f", "g")),
        ("create_dir_all", view.create_dir_all("new")),
        ("sync_dir", view.sync_dir("")),
        ("try_lock", view.try_lock("dir/f").map(drop)),
        ("open", view.open("new", true).map(drop)),
    ] {
        let kind = result.expect_err(what).kind();
        assert_eq!(kind, io::ErrorKind::ReadOnlyFilesystem, "{what}");
    }
    drop((file, view));
    assert!(common::image(&*disk) == before, "a read changed the disk");
}

#[test]
fn unsupported_batches_are_refused_before_planning_or_creation() {
    use maki_container::{Need, Shape};
    let need = Need {
        files: 30,
        chunks: 8,
    };
    for batch_pages in [4, 65, u32::MAX, 0] {
        for layout in [
            Layout::WriteOblivious { batch_pages },
            Layout::Oblivious { batch_pages },
        ] {
            let error = Shape::for_need(layout, need, common::BUFFER, None).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }
}

fn assert_shape_refused(shape: maki_container::Shape) {
    let disk = memory();
    let result = ContainerBacking::create(&disk, &KEYS, shape, common::ID, |_| Ok::<_, ()>(()));
    assert!(
        matches!(
            result,
            Err(maki_container::CreateError::Container(error)) if error.kind() == io::ErrorKind::InvalidInput
        ),
        "{shape:?}"
    );
    assert!(disk.list("").unwrap().is_empty());
}

#[test]
fn a_changed_batch_size_cannot_publish_an_unreadable_container() {
    // Even a supported batch size can need a different number of chunks
    // from the one calculated when the shape was planned.
    for batch_pages in [4, 64] {
        let mut shape = common::shape(Layout::WriteOblivious { batch_pages: 8 }, 8);
        shape.layout = Layout::WriteOblivious { batch_pages };
        assert_shape_refused(shape);
    }
}

#[test]
fn review_reject_an_off_class_size_before_creating_a_container() {
    let mut shape = common::shape(Layout::Fixed, 8);
    shape.total_pages += 1;
    let bytes = shape.total_bytes();
    assert_ne!(maki_container::size_class(bytes), bytes);
    assert_shape_refused(shape);
}

#[test]
fn review_creating_with_a_smaller_buffer_obeys_the_planners_minimum() {
    use maki_container::{Need, Shape};
    let mut shape = common::shape(Layout::Fixed, 8);
    let short = common::BUFFER - DATA as u64;
    let need = Need {
        files: 30,
        chunks: 8,
    };
    let error = Shape::for_need(Layout::Fixed, need, short, None).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    shape.write_buffer_pages -= 1;
    assert_shape_refused(shape);
}

#[test]
fn a_zero_identity_is_rejected_before_creation() {
    let disk = memory();
    let shape = common::shape(Layout::Fixed, 8);
    let result = ContainerBacking::create(&disk, &KEYS, shape, [0; 16], |_| Ok::<_, ()>(()));
    assert!(matches!(
        result,
        Err(maki_container::CreateError::Container(error)) if error.kind() == io::ErrorKind::InvalidInput
    ));
    assert!(disk.list("").unwrap().is_empty());
}

fn only_an_empty_directory_becomes_a_container(layout: Layout) {
    let disk = memory();
    disk.open("superblock.a", true).unwrap();
    let refused = |disk: &Arc<dyn Backing>| {
        ContainerBacking::create(disk, &KEYS, common::shape(layout, 8), common::ID, |_| {
            Ok::<_, io::Error>(())
        })
        .err()
        .map(|error| format!("{error:?}"))
    };
    assert!(refused(&disk).unwrap().contains("it holds superblock.a"));
    assert_eq!(disk.list("").unwrap(), ["superblock.a"]);

    // An unfinished one is started over, and a finished one never is.
    let disk = memory();
    disk.open(STAGED, true)
        .unwrap()
        .write_at(0, &[1; 99])
        .unwrap();
    assert!(maki_container::is_container(&*disk).unwrap());
    let unfinished = open(&disk).err().unwrap();
    assert!(unfinished.to_string().contains("did not finish"));
    create(layout, &disk, 8);
    assert_eq!(disk.list("").unwrap(), [CONTAINER, LOCK]);
    assert!(refused(&disk).unwrap().contains("it holds container"));

    // Content that fails leaves nothing behind.
    let disk = memory();
    let failed = ContainerBacking::create(
        &disk,
        &KEYS,
        common::shape(layout, 8),
        common::ID,
        |inner| {
            inner.open("f", true).unwrap();
            Err::<(), _>("no")
        },
    );
    assert!(matches!(
        failed,
        Err(maki_container::CreateError::Content("no"))
    ));
    assert_eq!(disk.list("").unwrap(), [LOCK]);
}

fn another_key_and_a_foreign_file_are_told_apart(layout: Layout) {
    let disk = memory();
    create(layout, &disk, 8);
    let error = ContainerBacking::open(&disk, &maki_test_support::FakeContainerKeys(8))
        .err()
        .unwrap();
    assert!(
        error.to_string().contains("check the metadata key"),
        "{error}"
    );
    let file = disk.open(CONTAINER, false).unwrap();
    file.set_len(file.len().unwrap() - 4096).unwrap();
    assert!(open(&disk).is_err());
    let len = file.len().unwrap() as usize;
    file.write_at(0, &vec![7; len]).unwrap();
    let error = open(&disk).err().unwrap();
    assert!(
        error.to_string().contains("not a Maki container"),
        "{error}"
    );
}

/// Writers keep changing one
/// chunk while readers, syncs and discards run over it.
fn concurrent_readers_never_see_a_mixed_or_failed_page(layout: Layout) {
    let disk = memory();
    create(layout, &disk, 16);
    let container = open(&disk).unwrap();
    let file = container.open("f", true).unwrap();
    file.set_len(CHUNK_BYTES).unwrap();
    let block = 3000usize;
    let blocks = CHUNK_BYTES as usize / block;
    std::thread::scope(|scope| {
        for writer in 0..3 {
            let file = file.clone();
            scope.spawn(move || {
                let mut rng = StdRng::seed_from_u64(writer);
                for _ in 0..400 {
                    // Each writer owns a third of the blocks.
                    let at = rng.random_range(0..blocks / 3) * 3 + writer as usize;
                    let fill = rng.random_range(1..=255);
                    file.write_at((at * block) as u64, &vec![fill; block])
                        .unwrap();
                    if rng.random_ratio(1, 10) {
                        file.punch_hole((at * block) as u64, block as u64).unwrap();
                    }
                    if rng.random_ratio(1, 20) {
                        file.sync_data().unwrap();
                    }
                }
            });
        }
        for reader in 0..2 {
            let file = file.clone();
            scope.spawn(move || {
                let mut rng = StdRng::seed_from_u64(100 + reader);
                let mut bytes = vec![0; 5 * block];
                for _ in 0..1500 {
                    let at = rng.random_range(0..blocks - 5);
                    file.read_at((at * block) as u64, &mut bytes).unwrap();
                }
            });
        }
    });
    // Every block is what its only writer left: one value throughout.
    file.sync_data().unwrap();
    let mut bytes = vec![0; block];
    for at in 0..blocks {
        file.read_at((at * block) as u64, &mut bytes).unwrap();
        assert!(bytes.iter().all(|byte| *byte == bytes[0]), "block {at}");
    }
}

for_each_layout! {
    fn the_namespace_answers_as_a_linux_directory_does;
    fn random_operations_match_the_in_memory_backing;
    fn an_open_file_outlives_its_name_and_frees_its_space_afterwards;
    fn space_runs_out_with_storage_full_and_a_reservation_keeps_its_space;
    fn locks_exclude_like_flock_and_one_attach_excludes_another;
    fn a_read_only_container_answers_reads_and_refuses_every_change;
    fn only_an_empty_directory_becomes_a_container;
    fn another_key_and_a_foreign_file_are_told_apart;
    fn concurrent_readers_never_see_a_mixed_or_failed_page;
}

/// The other initializer wins after the first empty-directory check but
/// before the container has taken its lock.
#[test]
fn a_directory_claimed_while_the_container_gets_its_keys_is_refused() {
    use maki_backing::{ContainerKeys, PageCipher};
    use maki_format::layout::VOLUME_LOCK;

    struct Claim<'a>(&'a dyn Backing);

    impl ContainerKeys for Claim<'_> {
        fn root(&self) -> io::Result<Arc<dyn PageCipher>> {
            drop(self.0.try_lock(VOLUME_LOCK)?);
            KEYS.root()
        }

        fn pages(&self, id: &[u8; 16]) -> io::Result<Arc<dyn PageCipher>> {
            KEYS.pages(id)
        }
    }

    let disk = memory();
    let result = ContainerBacking::create(
        &disk,
        &Claim(&*disk),
        common::shape(Layout::Fixed, 8),
        common::ID,
        |_| Ok::<_, io::Error>(()),
    );
    assert!(matches!(
        result,
        Err(maki_container::CreateError::Container(error))
            if error.kind() == io::ErrorKind::AlreadyExists
    ));
    assert!(!maki_container::is_container(&*disk).unwrap());
    assert!(disk.exists(VOLUME_LOCK).unwrap());
    // A failed creator can leave its empty lock. Unlinking by name here
    // could remove another creator's lock after a handoff.
    if disk.exists(LOCK).unwrap() {
        assert!(disk.open(LOCK, false).unwrap().is_empty().unwrap());
        drop(disk.try_lock(LOCK).unwrap());
    }
}

#[test]
fn review_read_only_open_reports_an_unfinished_creation() {
    let dir = tempfile::tempdir().unwrap();
    let disk = directory(&dir);
    disk.open(STAGED, true)
        .unwrap()
        .write_at(0, &[1; 99])
        .unwrap();
    let ro: Arc<dyn Backing> = Arc::new(FileBacking::read_only(dir.path()).unwrap());
    let inspect = || ContainerBacking::open_read_only(&ro, &KEYS).err().unwrap();

    assert!(maki_container::is_container(&*ro).unwrap());
    let expected = open(&disk).err().unwrap();
    assert!(expected.to_string().contains("did not finish"));
    let unfinished = || {
        let before = disk.list("").unwrap();
        let observed = inspect();
        assert_eq!(observed.kind(), expected.kind());
        assert_eq!(observed.to_string(), expected.to_string());
        assert_eq!(disk.list("").unwrap(), before);
    };
    unfinished();
    let creator = disk.try_lock(LOCK).unwrap();
    assert_eq!(inspect().kind(), io::ErrorKind::WouldBlock);
    drop(creator);
    unfinished();
}
