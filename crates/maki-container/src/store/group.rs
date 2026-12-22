//! Commit groups in the redo log: all pages of one commit, written before
//! any of them reaches its own place.
//!
//! Commit `n` goes to half `n % 2` of the log. The half starts with room
//! for the descriptors of a full group, followed by the group's pages in
//! rising order of their logical page. A descriptor names the group (a
//! random identity, so that an interrupted attempt at the same commit is
//! never mixed with its repetition), the group's page count, and for each
//! page its logical number and its authentication tag.

use std::io;
use std::sync::Arc;

use maki_backing::{BackingFile, PageCipher};
use rand::rngs::OsRng;
use rand::TryRngCore;

use crate::page::{self, corrupt, Data, Kind, Label, DATA, PAGE, TAG};
use crate::plan::{Shape, BATCH_PAGES, DESCRIPTOR_ENTRIES, ROOT_PAGES};

use super::{Pages, Writer};

const PREFIX: usize = 48;
const ENTRY: usize = 8 + TAG;
const _: () = assert!((DATA - PREFIX) / ENTRY == DESCRIPTOR_ENTRIES as usize);

/// What a root record keeps of its commit's group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Group {
    pub(super) id: [u8; 16],
    pub(super) pages: u32,
}

/// What the half of the log that commit `n` uses holds.
pub(super) enum Found {
    /// The whole group of commit `n`.
    Complete(Group, Pages),
    /// The descriptors of commit `n - 2`: commit `n` never got to write
    /// its own.
    Earlier,
    /// Neither: an interrupted or damaged group.
    Partial,
}

fn start(shape: &Shape, commit: u64) -> u64 {
    ROOT_PAGES / 2 + commit % 2 * shape.half_pages()
}

fn frames(shape: &Shape, commit: u64) -> u64 {
    start(shape, commit) + shape.group_pages().div_ceil(DESCRIPTOR_ENTRIES)
}

/// Write the group of commit `commit`. Nothing refers to it yet.
pub(super) fn write(
    file: &dyn BackingFile,
    cipher: &dyn PageCipher,
    shape: &Shape,
    commit: u64,
    pages: &Pages,
) -> io::Result<Group> {
    if pages.len() as u64 > shape.group_pages() {
        return Err(io::Error::other("a container commit exceeds its bound"));
    }
    let mut group = Group {
        id: [0; 16],
        pages: pages.len() as u32,
    };
    OsRng
        .try_fill_bytes(&mut group.id)
        .map_err(|error| io::Error::other(format!("no random numbers: {error}")))?;
    let mut writer = Writer::new(file, cipher);
    let mut descriptors = Vec::new();
    let mut entries = Vec::with_capacity(DATA - PREFIX);
    let first = frames(shape, commit);
    for (at, (id, data)) in pages.iter().enumerate() {
        let label = Label {
            kind: Kind::Data,
            id: *id,
            sequence: commit,
        };
        let tag = writer.put(first + at as u64, label, &data.0)?;
        entries.extend_from_slice(&id.to_le_bytes());
        entries.extend_from_slice(&tag);
        if entries.len() == ENTRY * DESCRIPTOR_ENTRIES as usize || at + 1 == pages.len() {
            descriptors.push(std::mem::take(&mut entries));
        }
    }
    writer.flush()?;
    for (at, entries) in descriptors.iter().enumerate() {
        let mut data = Data::zeroed();
        data.0[..16].copy_from_slice(&group.id);
        data.0[16..20].copy_from_slice(&group.pages.to_le_bytes());
        data.0[PREFIX..PREFIX + entries.len()].copy_from_slice(entries);
        let label = Label {
            kind: Kind::Descriptor,
            id: at as u64,
            sequence: commit,
        };
        writer.put(start(shape, commit) + at as u64, label, &data.0)?;
    }
    writer.flush()?;
    Ok(group)
}

/// `Err` of [`corrupt`] kinds as `None`; a failed read stays an error.
fn undamaged<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(None),
        Err(error) => Err(error),
    }
}

/// Read what the half of commit `commit` holds.
pub(super) fn find(
    file: &dyn BackingFile,
    cipher: &dyn PageCipher,
    shape: &Shape,
    commit: u64,
) -> io::Result<Found> {
    let mut frame = vec![0; PAGE];
    let mut group = None;
    let mut entries: Vec<(u64, [u8; TAG])> = Vec::new();
    let mut at = 0;
    loop {
        let position = start(shape, commit) + at;
        file.read_at(position * PAGE as u64, &mut frame)?;
        let Some((label, data)) = undamaged(page::open(cipher, position, &mut frame))? else {
            return Ok(Found::Partial);
        };
        if label.kind != Kind::Descriptor || label.id != at || label.sequence > commit {
            return Err(corrupt("a container commit has a page of another kind"));
        }
        if label.sequence != commit {
            let earlier = at == 0 && label.sequence + 2 == commit;
            return Ok(if earlier {
                Found::Earlier
            } else {
                Found::Partial
            });
        }
        let this = Group {
            id: data[..16].try_into().expect("sixteen bytes"),
            pages: u32::from_le_bytes(data[16..20].try_into().expect("four bytes")),
        };
        if *group.get_or_insert(this) != this {
            return Ok(Found::Partial);
        }
        let left = u64::from(this.pages) - entries.len() as u64;
        if u64::from(this.pages) > shape.group_pages() || left == 0 {
            return Err(corrupt("contradictory container commit descriptor"));
        }
        for entry in data[PREFIX..]
            .as_chunks::<ENTRY>()
            .0
            .iter()
            .take(left.min(DESCRIPTOR_ENTRIES) as usize)
        {
            entries.push((
                u64::from_le_bytes(entry[..8].try_into().expect("eight bytes")),
                entry[8..].try_into().expect("a tag"),
            ));
        }
        at += 1;
        if entries.len() as u64 == u64::from(this.pages) {
            break;
        }
    }
    let group = group.expect("at least one descriptor");
    if entries
        .last()
        .is_some_and(|(id, _)| *id >= shape.logical_pages())
        || entries.windows(2).any(|pair| pair[0].0 >= pair[1].0)
    {
        return Err(corrupt("contradictory container commit descriptor"));
    }
    let mut pages = Pages::new();
    let mut buffer = vec![0; BATCH_PAGES.min(entries.len()) * PAGE];
    let mut position = frames(shape, commit);
    for batch in entries.chunks(BATCH_PAGES) {
        let buffer = &mut buffer[..batch.len() * PAGE];
        file.read_at(position * PAGE as u64, buffer)?;
        for ((id, tag), frame) in batch.iter().zip(buffer.as_chunks_mut::<PAGE>().0) {
            if page::tag(frame) != *tag {
                return Ok(Found::Partial);
            }
            let Some((label, data)) = undamaged(page::open(cipher, position, frame))? else {
                return Ok(Found::Partial);
            };
            if (label.kind, label.id, label.sequence) != (Kind::Data, *id, commit) {
                return Err(corrupt("a container commit holds another page"));
            }
            pages.insert(*id, Arc::new(Data(*data)));
            position += 1;
        }
    }
    Ok(Found::Complete(group, pages))
}

/// Write the bytes of commit `commit`'s group again, unchanged: after a
/// restart they may be in the page cache only.
pub(super) fn rewrite(
    file: &dyn BackingFile,
    shape: &Shape,
    commit: u64,
    group: Group,
) -> io::Result<()> {
    let pages = u64::from(group.pages);
    super::rewrite(
        file,
        start(shape, commit),
        pages.div_ceil(DESCRIPTOR_ENTRIES),
    )?;
    super::rewrite(file, frames(shape, commit), pages)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{Layout, Need};
    use maki_backing::{Backing, MemBacking};
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Leaves the content readable; the tag repeats the nonce, so two seals
    /// of the same content differ.
    struct Plain(AtomicU64);

    impl PageCipher for Plain {
        fn seal(&self, position: u64, page: &mut [u8]) -> io::Result<()> {
            let nonce = self.0.fetch_add(1, Ordering::Relaxed);
            let end = page.len() - 16;
            page[..8].copy_from_slice(&nonce.to_le_bytes());
            page[end..end + 8].copy_from_slice(&nonce.to_le_bytes());
            page[end + 8..].copy_from_slice(&position.to_le_bytes());
            Ok(())
        }

        fn open(&self, position: u64, page: &mut [u8]) -> io::Result<()> {
            let end = page.len() - 16;
            if page[..8] != page[end..end + 8] || page[end + 8..] != position.to_le_bytes() {
                return Err(corrupt("wrong tag"));
            }
            Ok(())
        }
    }

    struct Log {
        file: Arc<dyn BackingFile>,
        cipher: Plain,
        shape: Shape,
    }

    impl Log {
        fn new() -> Self {
            let need = Need {
                files: 1,
                chunks: 4,
            };
            let shape = Shape::for_need(Layout::Fixed, need, 200 * DATA as u64, None).unwrap();
            let file = MemBacking::new().open("log", true).unwrap();
            file.set_len(shape.total_bytes()).unwrap();
            Self {
                file,
                cipher: Plain(AtomicU64::new(1)),
                shape,
            }
        }

        fn write(&self, commit: u64, pages: &Pages) -> Group {
            write(&*self.file, &self.cipher, &self.shape, commit, pages).unwrap()
        }

        fn find(&self, commit: u64) -> io::Result<Found> {
            find(&*self.file, &self.cipher, &self.shape, commit)
        }

        fn page(&self, position: u64) -> Vec<u8> {
            let mut page = vec![0; PAGE];
            self.file
                .read_at(position * PAGE as u64, &mut page)
                .unwrap();
            page
        }

        fn put(&self, position: u64, page: &[u8]) {
            self.file.write_at(position * PAGE as u64, page).unwrap();
        }
    }

    fn pages(ids: impl Iterator<Item = u64>, value: u8) -> Pages {
        ids.map(|id| (id, Arc::new(Data([value; DATA])))).collect()
    }

    #[test]
    fn a_group_is_found_whole_and_only_as_its_own_commit() {
        let log = Log::new();
        assert!(matches!(log.find(5), Ok(Found::Partial)));
        // More pages than one descriptor names.
        let written = pages((0..60).chain(62..190), 3);
        let group = log.write(5, &written);
        let Ok(Found::Complete(found, content)) = log.find(5) else {
            panic!("a written group is found")
        };
        assert_eq!(found, group);
        assert!(content.keys().eq(written.keys()));
        assert!(content.values().all(|data| data.0 == [3; DATA]));
        assert!(matches!(log.find(7), Ok(Found::Earlier)));
        assert!(matches!(log.find(9), Ok(Found::Partial)));
        assert!(matches!(log.find(6), Ok(Found::Partial)));
        // An older commit than the log shows cannot be the current one.
        assert!(log.find(3).is_err());
    }

    /// An attempt that failed and its repetition have the same number and
    /// the same places. A crash that keeps one page of the first under the
    /// descriptors of the second must not mix them.
    #[test]
    fn a_page_of_an_earlier_attempt_does_not_complete_a_group() {
        let log = Log::new();
        log.write(5, &pages(0..190, 1));
        let first = [
            start(&log.shape, 5) + 1,
            frames(&log.shape, 5),
            frames(&log.shape, 5) + 189,
        ];
        let kept = first.map(|position| log.page(position));
        log.write(5, &pages(0..190, 2));
        for (position, page) in first.into_iter().zip(&kept) {
            let own = log.page(position);
            log.put(position, page);
            assert!(matches!(log.find(5), Ok(Found::Partial)), "{position}");
            log.put(position, &own);
            assert!(matches!(log.find(5), Ok(Found::Complete(..))));
        }
    }

    #[test]
    fn a_group_over_the_bound_is_refused_before_it_is_written() {
        let log = Log::new();
        let before = log.page(frames(&log.shape, 5));
        let pages = pages(0..log.shape.group_pages() + 1, 1);
        assert!(write(&*log.file, &log.cipher, &log.shape, 5, &pages).is_err());
        assert_eq!(log.page(frames(&log.shape, 5)), before);
    }
}
