//! The root record: what must be known to read anything else, and which
//! commit is the container's current state.
//!
//! A root page is the public marker `MAKICTR1` followed by one frame under
//! the root key. Two generations alternate by commit number, and each is
//! stored twice, in the first and in the last pages of the file, so neither
//! a torn publication nor the loss of one page loses the current state.
//! Integers are little-endian.

use std::io;

use maki_backing::{BackingFile, PageCipher, PAGE_CIPHER_OVERHEAD};

use crate::page::{corrupt, PAGE};
use crate::plan::{Layout, Shape, ROOT_PAGES};
use crate::store::read_spare;
use crate::store::rolling::Cycle;

/// The only public bytes of a container.
pub const MAGIC: &[u8; 8] = b"MAKICTR1";
const VERSION: u32 = 1;
const NONCE_END: usize = MAGIC.len() + 12;
const CONTENT: usize = PAGE - MAGIC.len() - PAGE_CIPHER_OVERHEAD;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Root {
    /// The container's identity, which is also its volume's UUID.
    pub(crate) id: [u8; 16],
    pub(crate) shape: Shape,
    /// The number of the last commit; 0 before the first.
    pub(crate) commit: u64,
    /// The random identity of that commit's group and its size: in pages, or
    /// in batches in the write-oblivious layout. In the oblivious one every
    /// step has a root, so the number is the step's and its size 1.
    pub(crate) group: [u8; 16],
    pub(crate) group_size: u32,
    /// The last batch of the write-oblivious layout, or the last step of the
    /// oblivious one; 0 in the fixed one.
    pub(crate) written: u64,
}

/// The two pages that hold the generation of `commit`.
pub(crate) fn places(commit: u64, total_pages: u64) -> [u64; 2] {
    let side = commit % 2;
    [side, total_pages - ROOT_PAGES / 2 + side]
}

impl Root {
    pub(crate) fn encode(&self) -> [u8; CONTENT] {
        let mut out = [0; CONTENT];
        let mut at = 0;
        let mut put = |bytes: &[u8]| {
            out[at..at + bytes.len()].copy_from_slice(bytes);
            at += bytes.len();
        };
        put(&VERSION.to_le_bytes());
        let (layout, batch_pages) = self.shape.layout.code();
        put(&layout.to_le_bytes());
        put(&self.id);
        put(&self.shape.total_pages.to_le_bytes());
        put(&self.shape.write_buffer_pages.to_le_bytes());
        put(&self.shape.inode_pages.to_le_bytes());
        put(&self.shape.chunk_pages.to_le_bytes());
        put(&self.shape.chunks.to_le_bytes());
        put(&self.commit.to_le_bytes());
        put(&self.group);
        put(&self.group_size.to_le_bytes());
        put(&batch_pages.to_le_bytes());
        put(&self.written.to_le_bytes());
        out
    }

    pub(crate) fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut at = 0;
        let mut take = |len: usize| {
            let field = bytes.get(at..at + len);
            at += len;
            field.ok_or_else(|| corrupt("short container root"))
        };
        let u32_of = |field: &[u8]| u32::from_le_bytes(field.try_into().expect("four bytes"));
        let u64_of = |field: &[u8]| u64::from_le_bytes(field.try_into().expect("eight bytes"));
        let version = u32_of(take(4)?);
        let code = u32_of(take(4)?);
        let id = take(16)?.try_into().expect("sixteen bytes");
        let total_pages = u64_of(take(8)?);
        let [write_buffer_pages, inode_pages, chunk_pages, chunks] =
            [take(4)?, take(4)?, take(4)?, take(4)?].map(u32_of);
        let commit = u64_of(take(8)?);
        let group = take(16)?.try_into().expect("sixteen bytes");
        let group_size = u32_of(take(4)?);
        let batch_pages = u32_of(take(4)?);
        let written = u64_of(take(8)?);
        let layout = Layout::from_code(code, batch_pages)
            .filter(|_| version == VERSION)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported container version {version}, layout {code}"),
                )
            })?;
        let root = Self {
            id,
            shape: Shape {
                layout,
                total_pages,
                write_buffer_pages,
                inode_pages,
                chunk_pages,
                chunks,
            },
            commit,
            group,
            group_size,
            written,
        };
        if bytes[at..].iter().any(|byte| *byte != 0) {
            return Err(corrupt("container root has unknown fields"));
        }
        root.check()?;
        Ok(root)
    }

    fn check(&self) -> io::Result<()> {
        let shape = &self.shape;
        let expected = Shape::divide(
            shape.layout,
            shape.total_pages,
            shape.write_buffer_pages,
            shape.file_capacity(),
        );
        let size = u64::from(self.group_size);
        let possible = match shape.layout {
            Layout::Fixed => size <= shape.group_pages() && self.written == 0,
            // A commit of several steps has a number for each of them, and
            // no batches before its last.
            Layout::WriteOblivious { batch_pages } => {
                size <= Cycle::largest_commit(shape, u64::from(batch_pages))
                    && size <= self.written
                    && (size == 0) == (self.written == 0)
            }
            Layout::Oblivious { .. } => {
                self.commit == self.written && size == u64::from(self.written != 0)
            }
        };
        let steps = shape.layout != Layout::Fixed;
        if self.id == [0; 16]
            || expected.as_ref() != Some(shape)
            || !possible
            || (self.commit == 0 && size != 0)
            || (self.commit != 0 && size == 0 && !steps)
        {
            return Err(corrupt("contradictory container root"));
        }
        Ok(())
    }

    /// Both sealed copies of this root, in the order of [`places`].
    pub(crate) fn seal(&self, cipher: &dyn PageCipher) -> io::Result<[Vec<u8>; 2]> {
        let content = self.encode();
        let copy = |position: u64| {
            let mut page = vec![0; PAGE];
            page[..MAGIC.len()].copy_from_slice(MAGIC);
            page[NONCE_END..NONCE_END + CONTENT].copy_from_slice(&content);
            cipher.seal(position, &mut page[MAGIC.len()..])?;
            Ok::<_, io::Error>(page)
        };
        let [first, second] = places(self.commit, self.shape.total_pages);
        Ok([copy(first)?, copy(second)?])
    }
}

/// Make `root` the current one, durably.
pub(crate) fn publish(
    file: &dyn BackingFile,
    cipher: &dyn PageCipher,
    root: &Root,
) -> io::Result<()> {
    let sealed = root.seal(cipher)?;
    for (place, bytes) in places(root.commit, root.shape.total_pages)
        .into_iter()
        .zip(sealed)
    {
        file.write_at(place * PAGE as u64, &bytes)?;
    }
    file.sync_data()
}

/// Write both copies of the current root again, unchanged where they are
/// valid: after a restart they may be in the page cache only. A damaged copy
/// of the generation before is replaced, too: as long as one is there, no
/// newer commit can be missing.
pub(crate) fn repeat(
    file: &dyn BackingFile,
    cipher: &dyn PageCipher,
    roots: &Roots,
) -> io::Result<()> {
    for root in [Some(roots.current), roots.before].into_iter().flatten() {
        let sealed = root.seal(cipher)?;
        for (place, sealed) in places(root.commit, root.shape.total_pages)
            .into_iter()
            .zip(sealed)
        {
            let bytes = match read(file, cipher, place)? {
                Some((bytes, found)) if found == root => bytes,
                _ => sealed,
            };
            file.write_at(place * PAGE as u64, &bytes)?;
        }
    }
    file.sync_data()
}

/// What the four root pages of a container say.
pub(crate) struct Roots {
    pub(crate) current: Root,
    /// The generation before it, if a copy is left.
    pub(crate) before: Option<Root>,
    /// Neither copy of the other generation is a root. That is how a
    /// publication the power loss interrupted looks, and how a container
    /// looks before its first commit.
    pub(crate) other_missing: bool,
}

/// Whether `file` starts like a container: its marker is public, so a
/// missing key is told from a missing container.
pub(crate) fn has_magic(file: &dyn BackingFile) -> io::Result<bool> {
    let pages = file.len()? / PAGE as u64;
    if pages < ROOT_PAGES {
        return Ok(false);
    }
    let mut page = vec![0; PAGE];
    let mut unknown = false;
    for place in [0, 1, pages - 2, pages - 1] {
        read_spare(file, place, &mut page)?;
        let magic = &page[..MAGIC.len()];
        if magic == MAGIC {
            return Ok(true);
        }
        // The version byte of one copy may be damaged.
        unknown |= magic.starts_with(b"MAKICTR");
    }
    if unknown {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unknown container version",
        ));
    }
    Ok(false)
}

/// The root copy at physical page `place` and its sealed bytes; `None` when
/// the page is not one.
pub(crate) fn read(
    file: &dyn BackingFile,
    cipher: &dyn PageCipher,
    place: u64,
) -> io::Result<Option<(Vec<u8>, Root)>> {
    let mut sealed = vec![0; PAGE];
    read_spare(file, place, &mut sealed)?;
    if !sealed.starts_with(MAGIC) {
        return Ok(None);
    }
    let mut page = sealed.clone();
    match cipher.open(place, &mut page[MAGIC.len()..]) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::InvalidData => return Ok(None),
        Err(error) => return Err(error),
    }
    let root = Root::decode(&page[NONCE_END..NONCE_END + CONTENT])?;
    Ok(Some((sealed, root)))
}

/// Read the root pages and select the newest generation.
pub(crate) fn load(file: &dyn BackingFile, cipher: &dyn PageCipher) -> io::Result<Roots> {
    let len = file.len()?;
    let pages = len / PAGE as u64;
    if pages < ROOT_PAGES || len % PAGE as u64 != 0 {
        return Err(corrupt("the container file has been truncated"));
    }
    if !has_magic(file)? {
        return Err(corrupt("the file is not a Maki container"));
    }
    let mut found: Vec<Root> = Vec::new();
    for place in [0, 1, pages - 2, pages - 1] {
        let Some((_, root)) = read(file, cipher, place)? else {
            continue;
        };
        if root.shape.total_pages != pages {
            return Err(corrupt(format!(
                "the container has {pages} pages but was created with {}",
                root.shape.total_pages
            )));
        }
        if !places(root.commit, pages).contains(&place) {
            return Err(corrupt("container root copy in another copy's place"));
        }
        found.push(root);
    }
    let Some(current) = found.iter().max_by_key(|root| root.commit).copied() else {
        return Err(corrupt(
            "no container root opens: check the metadata key; if it is the volume's key, all \
             four root copies are damaged",
        ));
    };
    for root in &found {
        let same = root.commit == current.commit;
        if root.id != current.id
            || root.shape != current.shape
            || (same && *root != current)
            // A publication that reached one of its two places leaves the
            // generation before last in the other.
            || root.commit + 2 < current.commit
        {
            return Err(corrupt("contradictory container root copies"));
        }
    }
    let before = found.iter().find(|root| root.commit + 1 == current.commit);
    Ok(Roots {
        current,
        before: before.copied(),
        other_missing: found.iter().all(|root| root.commit == current.commit),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page::DATA;
    use crate::plan::Need;

    fn root() -> Root {
        let need = Need {
            files: 40,
            chunks: 300,
        };
        Root {
            id: *b"0123456789abcdef",
            shape: Shape::for_need(Layout::Fixed, need, 64 * DATA as u64, None).unwrap(),
            commit: 0x0102_0304_0506_0708,
            group: *b"ABCDEFGHIJKLMNOP",
            group_size: 7,
            written: 0,
        }
    }

    /// Container format 1. A change of these bytes is a change of the
    /// format and needs a new version.
    #[test]
    fn the_stored_root_is_frozen() {
        let root = root();
        let mut expected = Vec::new();
        for (field, len) in [(1u64, 4), (1, 4)] {
            expected.extend_from_slice(&field.to_le_bytes()[..len]);
        }
        expected.extend_from_slice(b"0123456789abcdef");
        // 80 MiB: 20480 pages, 64 of write buffer, 2 of files, 2 of chunks.
        for (field, len) in [(20480u64, 8), (64, 4), (2, 4), (2, 4), (317, 4)] {
            expected.extend_from_slice(&field.to_le_bytes()[..len]);
        }
        expected.extend_from_slice(&[8, 7, 6, 5, 4, 3, 2, 1]);
        expected.extend_from_slice(b"ABCDEFGHIJKLMNOP");
        expected.extend_from_slice(&7u32.to_le_bytes());
        let encoded = root.encode();
        assert_eq!(encoded[..expected.len()], expected);
        assert!(encoded[expected.len()..].iter().all(|byte| *byte == 0));
        assert_eq!(Root::decode(&encoded).unwrap(), root);
        assert_eq!(places(6, 100), [0, 98]);
        assert_eq!(places(7, 100), [1, 99]);
    }

    fn write_oblivious() -> Root {
        let layout = Layout::WriteOblivious { batch_pages: 16 };
        Root {
            shape: Shape::divide(layout, 20480, 64, 40).unwrap(),
            written: 0x1112_1314_1516_1718,
            group: *b"ABCDEFGH\0\0\0\0\0\0\0\0",
            group_size: 4,
            ..root()
        }
    }

    /// The same for the write-oblivious layout.
    #[test]
    fn the_stored_root_of_batches_is_frozen() {
        let root = write_oblivious();
        let mut expected = Vec::new();
        for (field, len) in [(1u64, 4), (2, 4)] {
            expected.extend_from_slice(&field.to_le_bytes()[..len]);
        }
        expected.extend_from_slice(b"0123456789abcdef");
        // 620 extents of 33 pages: 593 for a round of the 9475 logical
        // pages, 24 for two commits, and three that are not enough for more.
        for (field, len) in [(20480u64, 8), (64, 4), (2, 4), (1, 4), (148, 4)] {
            expected.extend_from_slice(&field.to_le_bytes()[..len]);
        }
        expected.extend_from_slice(&[8, 7, 6, 5, 4, 3, 2, 1]);
        expected.extend_from_slice(b"ABCDEFGH\0\0\0\0\0\0\0\0");
        expected.extend_from_slice(&[4, 0, 0, 0, 16, 0, 0, 0]);
        expected.extend_from_slice(&[0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]);
        let encoded = root.encode();
        assert_eq!(encoded[..expected.len()], expected);
        assert!(encoded[expected.len()..].iter().all(|byte| *byte == 0));
        assert_eq!(Root::decode(&encoded).unwrap(), root);
        for (at, what) in [
            (72, "batches of the commit"),
            (76, "batch size"),
            (88, "unknown field"),
        ] {
            let mut bytes = encoded;
            bytes[at] ^= 0x40;
            assert!(Root::decode(&bytes).is_err(), "{what}");
        }
        let mut bytes = encoded;
        bytes[80..88].copy_from_slice(&3u64.to_le_bytes());
        assert!(
            Root::decode(&bytes).is_err(),
            "fewer batches than one commit"
        );
        // Steps of a commit that has not ended count as commits.
        bytes[80..88].copy_from_slice(&9u64.to_le_bytes());
        assert!(Root::decode(&bytes).is_ok());
    }

    /// The same for the oblivious layout.
    #[test]
    fn the_stored_root_of_steps_is_frozen() {
        let layout = Layout::Oblivious { batch_pages: 16 };
        let root = Root {
            shape: Shape::divide(layout, 20480, 64, 40).unwrap(),
            written: root().commit,
            group: *b"ABCDEFGH\0\0\0\0\0\0\0\0",
            group_size: 1,
            ..root()
        };
        let mut expected = Vec::new();
        for (field, len) in [(1u64, 4), (3, 4)] {
            expected.extend_from_slice(&field.to_le_bytes()[..len]);
        }
        expected.extend_from_slice(b"0123456789abcdef");
        // 8323 logical pages and 67 of a commit belong to the 704 leaves of
        // 11 trees, twelve to each: one more chunk needs another level.
        for (field, len) in [(20480u64, 8), (64, 4), (2, 4), (1, 4), (130, 4)] {
            expected.extend_from_slice(&field.to_le_bytes()[..len]);
        }
        expected.extend_from_slice(&[8, 7, 6, 5, 4, 3, 2, 1]);
        expected.extend_from_slice(b"ABCDEFGH\0\0\0\0\0\0\0\0");
        expected.extend_from_slice(&[1, 0, 0, 0, 16, 0, 0, 0]);
        // Every step is a commit.
        expected.extend_from_slice(&[8, 7, 6, 5, 4, 3, 2, 1]);
        let encoded = root.encode();
        assert_eq!(encoded[..expected.len()], expected);
        assert!(encoded[expected.len()..].iter().all(|byte| *byte == 0));
        assert_eq!(Root::decode(&encoded).unwrap(), root);
        for (at, what) in [
            (72, "steps of the commit"),
            (76, "batch size"),
            (80, "steps"),
            (88, "unknown field"),
        ] {
            let mut bytes = encoded;
            bytes[at] ^= 0x40;
            assert!(Root::decode(&bytes).is_err(), "{what}");
        }
        let first = Root {
            commit: 0,
            written: 0,
            group: [0; 16],
            group_size: 0,
            ..root
        };
        assert_eq!(Root::decode(&first.encode()).unwrap(), first);
    }

    #[test]
    fn a_root_that_contradicts_itself_is_refused() {
        let encoded = root().encode();
        for (at, what) in [
            (0, "version"),
            (4, "layout"),
            (24, "size"),
            (32, "write buffer"),
            (36, "files"),
            (44, "chunks"),
            (74, "group pages"),
            (200, "unknown field"),
        ] {
            let mut bytes = encoded;
            bytes[at] ^= 0x40;
            assert!(Root::decode(&bytes).is_err(), "{what}");
        }
        let mut bytes = encoded;
        bytes[8..24].fill(0);
        assert!(Root::decode(&bytes).is_err(), "no identity");
        assert!(Root::decode(&encoded[..70]).is_err(), "short");
    }
}
