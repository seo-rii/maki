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
    /// The random identity of that commit's group and its page count.
    pub(crate) group: [u8; 16],
    pub(crate) group_pages: u32,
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
        put(&(self.shape.layout as u32).to_le_bytes());
        put(&self.id);
        put(&self.shape.total_pages.to_le_bytes());
        put(&self.shape.write_buffer_pages.to_le_bytes());
        put(&self.shape.inode_pages.to_le_bytes());
        put(&self.shape.chunk_pages.to_le_bytes());
        put(&self.shape.chunks.to_le_bytes());
        put(&self.commit.to_le_bytes());
        put(&self.group);
        put(&self.group_pages.to_le_bytes());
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
        let layout = u32_of(take(4)?);
        let layout = match (version, Layout::from_code(layout)) {
            (VERSION, Some(layout)) => layout,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported container version {version}, layout {layout}"),
                ))
            }
        };
        let id = take(16)?.try_into().expect("sixteen bytes");
        let shape = Shape {
            layout,
            total_pages: u64_of(take(8)?),
            write_buffer_pages: u32_of(take(4)?),
            inode_pages: u32_of(take(4)?),
            chunk_pages: u32_of(take(4)?),
            chunks: u32_of(take(4)?),
        };
        let root = Self {
            id,
            shape,
            commit: u64_of(take(8)?),
            group: take(16)?.try_into().expect("sixteen bytes"),
            group_pages: u32_of(take(4)?),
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
        if self.id == [0; 16]
            || expected.as_ref() != Some(shape)
            || u64::from(self.group_pages) > shape.group_pages()
            || (self.commit == 0) != (self.group_pages == 0)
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

/// What the four root pages of a container say.
pub(crate) struct Roots {
    pub(crate) current: Root,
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
    let mut magic = [0; MAGIC.len()];
    for place in [0, 1, pages - 2, pages - 1] {
        file.read_at(place * PAGE as u64, &mut magic)?;
        if &magic == MAGIC {
            return Ok(true);
        }
        if magic.starts_with(b"MAKICTR") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unknown container version",
            ));
        }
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
    file.read_at(place * PAGE as u64, &mut sealed)?;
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
    Ok(Roots {
        current,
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
            group_pages: 7,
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
