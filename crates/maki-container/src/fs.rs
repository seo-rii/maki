//! The namespace inside a container: files, directories, and which logical
//! pages hold them. Pure bookkeeping, without I/O.
//!
//! Two tables describe it, and both are stored in the container's first
//! logical pages: one record per file, and one per chunk of 64 pages that
//! names the chunk's file, its place in the file and which of its pages were
//! written. A page that was never written, or was discarded, reads as zeros
//! because the table says so; what its place on disk holds says nothing.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::ops::Range;

use maki_backing::path;

use crate::page::{corrupt, Data, DATA};
use crate::plan::{Shape, CHUNK_BYTES, CHUNK_PAGES};

const INODE_RECORD: usize = 128;
const NAME: usize = 112;
const CHUNK_RECORD: usize = 16;
pub(crate) const INODES_PER_PAGE: u64 = (DATA / INODE_RECORD) as u64;
pub(crate) const CHUNKS_PER_PAGE: u64 = (DATA / CHUNK_RECORD) as u64;

/// How many versions there are for all pages: see [`Fs::page_versions`].
pub(crate) const PAGE_VERSIONS: usize = 4096;

const FREE: u8 = 0;
const FILE: u8 = 1;
const DIRECTORY: u8 = 2;
/// Unlinked while a handle held it open; it is freed when the container is
/// opened again.
const UNLINKED: u8 = 3;

#[derive(Debug, Default)]
struct Inode {
    /// Empty once the file is unlinked.
    name: String,
    directory: bool,
    len: u64,
    /// The chunk that holds each `CHUNK_BYTES` of the file; absent ones
    /// read as zeros.
    chunks: BTreeMap<u32, u32>,
    handles: usize,
    lock: Lock,
}

#[derive(Debug, Default, PartialEq, Eq)]
enum Lock {
    #[default]
    Free,
    Exclusive,
    Shared(usize),
}

#[derive(Clone, Copy, Debug, Default)]
struct Chunk {
    /// The owning inode plus one; 0 is a free chunk.
    owner: u32,
    index: u32,
    present: u64,
}

/// Where a page of a file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) page: u64,
    /// Whether the page was written; one that was not reads as zeros.
    pub(crate) present: bool,
    /// The page's version when it was looked up. Every write changes it, and
    /// a page that was discarded is present again only after a write.
    version: u64,
}

pub(crate) struct Fs {
    shape: Shape,
    inodes: Vec<Option<Inode>>,
    names: HashMap<String, u32>,
    /// Sorted names, for listings.
    order: BTreeSet<String>,
    chunks: Vec<Chunk>,
    free_chunks: u32,
    /// Where the search for a free chunk starts.
    hint: u32,
    /// The version of each page is the one at its number's hash. A page
    /// shares it with others, but chance decides with which: a reader that
    /// starts again tells nobody which pages are close to each other.
    page_versions: Vec<u64>,
    hasher: RandomState,
    /// Multi-batch reads whose pages have not changed. One entry per
    /// outstanding request, irrespective of the length of the file.
    long_reads: BTreeMap<u64, (u32, Range<u64>)>,
    next_read: u64,
    /// Advances with each change to a table or a data page, even if
    /// the page was already waiting for the next commit.
    revision: u64,
    /// Metadata pages that differ from the last snapshot taken.
    changed: BTreeSet<u64>,
    /// Pages of files that were changed since then without a content, so
    /// that nothing of them is in the next commit: see [`Self::count`].
    counted: BTreeSet<(u32, u64)>,
}

fn not_found(name: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("no such file: {name}"))
}

fn chunk_index(index: u64) -> io::Result<u32> {
    u32::try_from(index)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file offset too large"))
}

/// The last chunk of a nonempty byte range with exclusive end `end`.
pub(crate) fn last_chunk(end: u64) -> io::Result<u32> {
    chunk_index((end - 1) / CHUNK_BYTES)
}

fn no_space() -> io::Error {
    io::Error::new(
        io::ErrorKind::StorageFull,
        "the container has no free chunk",
    )
}

/// Told of every discarded page that held data: the first logical page of
/// its chunk and the mask of the pages in it.
pub(crate) type Freed<'a> = &'a mut dyn FnMut(u64, u64);

/// The page of a file that `offset` lies in, and the offset in that page.
pub(crate) fn page_of(offset: u64) -> (u64, usize) {
    (offset / DATA as u64, (offset % DATA as u64) as usize)
}

impl Fs {
    pub(crate) fn new(shape: Shape) -> Self {
        let mut inodes = Vec::new();
        inodes.resize_with(shape.file_capacity() as usize, || None);
        Self {
            shape,
            inodes,
            names: HashMap::new(),
            order: BTreeSet::new(),
            chunks: vec![Chunk::default(); shape.chunks as usize],
            free_chunks: shape.chunks,
            hint: 0,
            page_versions: vec![0; PAGE_VERSIONS],
            hasher: RandomState::new(),
            long_reads: BTreeMap::new(),
            next_read: 0,
            // The first commit writes every table page: places that were
            // never written hold random bytes.
            revision: 1,
            changed: (0..shape.metadata_pages()).collect(),
            counted: BTreeSet::new(),
        }
    }

    // ---- names --------------------------------------------------------

    fn is_file(&self, name: &str) -> bool {
        self.names
            .get(name)
            .is_some_and(|inode| !self.inode(*inode).directory)
    }

    fn is_dir(&self, name: &str) -> bool {
        self.names
            .get(name)
            .is_some_and(|inode| self.inode(*inode).directory)
    }

    pub(crate) fn require_dir(&self, dir: &str) -> io::Result<()> {
        path::require_dir(dir, |name| self.is_file(name), |name| self.is_dir(name))
    }

    fn require_file_name(&self, name: &str) -> io::Result<()> {
        path::require_file_name(name, |name| self.is_file(name), |name| self.is_dir(name))
    }

    fn inode(&self, id: u32) -> &Inode {
        self.inodes[id as usize].as_ref().expect("a used inode")
    }

    fn inode_mut(&mut self, id: u32) -> &mut Inode {
        self.inodes[id as usize].as_mut().expect("a used inode")
    }

    fn inode_changed(&mut self, id: u32) {
        self.revision += 1;
        self.changed.insert(u64::from(id) / INODES_PER_PAGE);
    }

    fn version_of(&self, page: u64) -> usize {
        self.hasher.hash_one(page) as usize % PAGE_VERSIONS
    }

    /// Whether each of these pages has a version of its own.
    #[cfg(test)]
    pub(crate) fn are_apart(&self, id: u32, pages: &[u64]) -> bool {
        let places = pages.iter().filter_map(|page| self.place(id, *page));
        let versions: BTreeSet<usize> = places.map(|place| self.version_of(place.page)).collect();
        versions.len() == pages.len()
    }

    fn chunk_changed(&mut self, chunk: u32) {
        self.revision += 1;
        self.changed
            .insert(u64::from(self.shape.inode_pages) + u64::from(chunk) / CHUNKS_PER_PAGE);
    }

    fn add(&mut self, name: &str, directory: bool) -> io::Result<u32> {
        if name.len() > NAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("a name in a container has at most {NAME} bytes"),
            ));
        }
        let id = self
            .inodes
            .iter()
            .position(Option::is_none)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::StorageFull,
                    "the container has no free file record",
                )
            })? as u32;
        self.inodes[id as usize] = Some(Inode {
            name: name.to_owned(),
            directory,
            ..Inode::default()
        });
        self.names.insert(name.to_owned(), id);
        self.order.insert(name.to_owned());
        self.inode_changed(id);
        Ok(id)
    }

    pub(crate) fn open(&mut self, name: &str, create: bool) -> io::Result<u32> {
        path::validate(name, false)?;
        self.require_file_name(name)?;
        match self.names.get(name) {
            Some(id) => Ok(*id),
            None if create => self.add(name, false),
            None => Err(not_found(name)),
        }
    }

    pub(crate) fn exists(&self, name: &str) -> io::Result<bool> {
        path::validate(name, false)?;
        match self.require_dir(path::parent(name)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            result => result?,
        }
        Ok(self.names.contains_key(name))
    }

    pub(crate) fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        path::validate(dir, true)?;
        self.require_dir(dir)?;
        let prefix = match dir {
            "" => String::new(),
            dir => format!("{dir}/"),
        };
        Ok(self
            .order
            .range(prefix.clone()..)
            .take_while(|name| name.starts_with(&prefix))
            .map(|name| &name[prefix.len()..])
            .filter(|name| !name.contains('/'))
            .map(str::to_owned)
            .collect())
    }

    /// Create `dir` and its missing parents.
    pub(crate) fn create_dir_all(&mut self, dir: &str) -> io::Result<()> {
        path::validate(dir, false)?;
        let mut prefix = String::new();
        for part in dir.split('/').filter(|part| !part.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if self.is_file(&prefix) {
                return Err(io::Error::new(io::ErrorKind::NotADirectory, prefix));
            }
            if !self.is_dir(&prefix) {
                self.add(&prefix, true)?;
            }
        }
        Ok(())
    }

    /// Drop the name of `id`, and the file with it unless a handle or a
    /// lock still uses it.
    fn unlink(&mut self, id: u32, freed: Freed) {
        let name = std::mem::take(&mut self.inode_mut(id).name);
        self.names.remove(&name);
        self.order.remove(&name);
        self.inode_changed(id);
        self.release(id, freed);
    }

    /// Free `id` if nothing names or uses it.
    fn release(&mut self, id: u32, freed: Freed) {
        let inode = self.inode(id);
        if !inode.name.is_empty() || inode.handles > 0 {
            return;
        }
        self.discard(id, 0, u64::MAX, freed);
        self.inodes[id as usize] = None;
        self.inode_changed(id);
    }

    pub(crate) fn remove(&mut self, name: &str, freed: Freed) -> io::Result<()> {
        path::validate(name, false)?;
        self.require_file_name(name)?;
        let id = *self.names.get(name).ok_or_else(|| not_found(name))?;
        self.unlink(id, freed);
        Ok(())
    }

    pub(crate) fn rename(&mut self, from: &str, to: &str, freed: Freed) -> io::Result<()> {
        path::validate(from, false)?;
        path::validate(to, false)?;
        self.require_dir(path::parent(from))?;
        let Some(&id) = self.names.get(from) else {
            self.require_dir(path::parent(to))?;
            return Err(not_found(from));
        };
        if self.inode(id).directory {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a container does not rename directories",
            ));
        }
        self.require_file_name(to)?;
        if to.len() > NAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("a name in a container has at most {NAME} bytes"),
            ));
        }
        if from == to {
            return Ok(());
        }
        if let Some(replaced) = self.names.get(to) {
            self.unlink(*replaced, freed);
        }
        self.names.remove(from);
        self.order.remove(from);
        self.names.insert(to.to_owned(), id);
        self.order.insert(to.to_owned());
        self.inode_mut(id).name = to.to_owned();
        self.inode_changed(id);
        Ok(())
    }

    // ---- handles and locks --------------------------------------------

    pub(crate) fn hold(&mut self, id: u32) {
        self.inode_mut(id).handles += 1;
    }

    /// Drop one handle, and the file with the last one if it has no name.
    pub(crate) fn let_go(&mut self, id: u32, freed: Freed) {
        self.inode_mut(id).handles -= 1;
        self.release(id, freed);
    }

    /// Take the file's lock; `false` when another holder excludes it. The
    /// caller holds a handle for as long as the lock.
    pub(crate) fn lock(&mut self, id: u32, shared: bool) -> bool {
        let inode = self.inode_mut(id);
        inode.lock = match (&inode.lock, shared) {
            (Lock::Free, false) => Lock::Exclusive,
            (Lock::Free, true) => Lock::Shared(1),
            (Lock::Shared(holders), true) => Lock::Shared(holders + 1),
            _ => return false,
        };
        true
    }

    pub(crate) fn unlock(&mut self, id: u32) {
        let inode = self.inode_mut(id);
        inode.lock = match inode.lock {
            Lock::Shared(holders) if holders > 1 => Lock::Shared(holders - 1),
            _ => Lock::Free,
        };
    }

    // ---- content ------------------------------------------------------

    /// The file's name, for messages; empty once it is unlinked.
    pub(crate) fn name(&self, id: u32) -> &str {
        self.inodes[id as usize]
            .as_ref()
            .map_or("", |inode| &inode.name)
    }

    pub(crate) fn len(&self, id: u32) -> u64 {
        self.inode(id).len
    }

    fn logical(&self, chunk: u32, page: u64) -> u64 {
        self.shape.metadata_pages() + u64::from(chunk) * CHUNK_PAGES + page
    }

    /// Where page `page` of the file is; `None` in a chunk it never took.
    pub(crate) fn place(&self, id: u32, page: u64) -> Option<Place> {
        let index = u32::try_from(page / CHUNK_PAGES).ok()?;
        let chunk = *self.inode(id).chunks.get(&index)?;
        let record = &self.chunks[chunk as usize];
        let logical = self.logical(chunk, page % CHUNK_PAGES);
        Some(Place {
            page: logical,
            present: record.present & (1 << (page % CHUNK_PAGES)) != 0,
            version: self.page_versions[self.version_of(logical)],
        })
    }

    /// Check the entire nonempty byte range while holding the state lock.
    /// A failed reservation must leave existing data and free space intact.
    pub(crate) fn reserve_range(&mut self, id: u32, offset: u64, end: u64) -> io::Result<()> {
        let last = last_chunk(end)?;
        let first = chunk_index(offset / CHUNK_BYTES)?;
        let count = u64::from(last) - u64::from(first) + 1;
        let free = u64::from(self.free_chunks);
        if count > free {
            let held = self.inode(id).chunks.range(first..=last).count() as u64;
            if count - held > free {
                return Err(no_space());
            }
        }
        for index in first..=last {
            self.reserve_chunk(id, index)?;
        }
        if self.len(id) < end {
            self.set_len(id, end);
        }
        Ok(())
    }

    /// Take the chunk that page `page` of the file lies in.
    pub(crate) fn reserve(&mut self, id: u32, page: u64) -> io::Result<()> {
        self.reserve_chunk(id, chunk_index(page / CHUNK_PAGES)?)
    }

    fn reserve_chunk(&mut self, id: u32, index: u32) -> io::Result<()> {
        if self.inode(id).chunks.contains_key(&index) {
            return Ok(());
        }
        let count = self.shape.chunks;
        let free = (0..count)
            .map(|step| (self.hint + step) % count)
            .find(|chunk| self.chunks[*chunk as usize].owner == 0)
            .ok_or_else(no_space)?;
        self.hint = (free + 1) % count;
        self.free_chunks -= 1;
        self.chunks[free as usize] = Chunk {
            owner: id + 1,
            index,
            ..Chunk::default()
        };
        self.chunk_changed(free);
        self.inode_mut(id).chunks.insert(index, free);
        Ok(())
    }

    /// A long read cannot keep every page's place until its last batch.
    pub(crate) fn begin_read(&mut self, id: u32, pages: Range<u64>) -> u64 {
        let ticket = self.next_read;
        self.next_read += 1;
        self.long_reads.insert(ticket, (id, pages));
        ticket
    }

    /// Whether the whole range was unchanged through the last batch.
    pub(crate) fn finish_read(&mut self, ticket: u64) -> bool {
        self.long_reads.remove(&ticket).is_some()
    }

    /// A write counts even in a hole. For a discard, only the pages
    /// that held data count, including those in a partly freed chunk.
    fn invalidate_reads(&mut self, id: u32, base: u64, mut mask: u64) {
        while mask != 0 && !self.long_reads.is_empty() {
            let page = base + u64::from(mask.trailing_zeros());
            self.long_reads
                .retain(|_, (file, pages)| *file != id || !pages.contains(&page));
            mask &= mask - 1;
        }
    }

    /// Record that page `page` of the file, whose chunk is reserved, now
    /// holds data, and that the file reaches at least `end`.
    pub(crate) fn written(&mut self, id: u32, page: u64, end: u64) {
        self.invalidate_reads(id, page, 1);
        let index = (page / CHUNK_PAGES) as u32;
        let chunk = self.inode(id).chunks[&index];
        let bit = 1 << (page % CHUNK_PAGES);
        let record = &mut self.chunks[chunk as usize];
        if record.present & bit == 0 {
            record.present |= bit;
            self.chunk_changed(chunk);
        }
        let at = self.version_of(self.logical(chunk, page % CHUNK_PAGES));
        self.page_versions[at] += 1;
        self.revision += 1;
        if self.inode(id).len < end {
            self.set_len(id, end);
        }
    }

    pub(crate) fn set_len(&mut self, id: u32, len: u64) {
        self.inode_mut(id).len = len;
        self.inode_changed(id);
    }

    fn free(&mut self, id: u32, index: u32) {
        let chunk = self
            .inode_mut(id)
            .chunks
            .remove(&index)
            .expect("a chunk of the file");
        self.chunks[chunk as usize] = Chunk::default();
        self.free_chunks += 1;
        self.hint = self.hint.min(chunk);
        self.chunk_changed(chunk);
    }

    /// Discard the whole pages `[from, to)` of the file: they read as zeros.
    /// A chunk that lies in the range as a whole is free again; one that
    /// does not stays reserved for the file, even without data.
    pub(crate) fn discard(&mut self, id: u32, from: u64, to: u64, freed: Freed) {
        if from >= to {
            return;
        }
        while let Some(page) = self.counted.range((id, from)..(id, to)).next().copied() {
            self.counted.remove(&page);
        }
        // A sparse file can extend beyond the last addressable chunk.
        // Only the upper bound may be clipped to that chunk.
        let Ok(mut next) = u32::try_from(from / CHUNK_PAGES) else {
            return;
        };
        let end = u32::try_from((to - 1) / CHUNK_PAGES).unwrap_or(u32::MAX);
        while let Some((index, chunk)) = self
            .inode(id)
            .chunks
            .range(next..=end)
            .next()
            .map(|(index, chunk)| (*index, *chunk))
        {
            let base = u64::from(index) * CHUNK_PAGES;
            let first = from.max(base) - base;
            let last = to.min(base + CHUNK_PAGES) - base;
            let mask = (u64::MAX >> (CHUNK_PAGES - (last - first))) << first;
            let present = self.chunks[chunk as usize].present;
            if present & mask != 0 {
                self.invalidate_reads(id, base, present & mask);
                freed(self.logical(chunk, 0), present & mask);
            }
            if mask == u64::MAX {
                self.free(id, index);
            } else if present & mask != 0 {
                self.chunks[chunk as usize].present = present & !mask;
                self.chunk_changed(chunk);
            }
            if index == end {
                break;
            }
            next = index + 1;
        }
    }

    pub(crate) fn free_bytes(&self) -> u64 {
        u64::from(self.free_chunks) * CHUNK_BYTES
    }

    // ---- stored form --------------------------------------------------

    /// The disk was used for a change of page `page` of file `id`, which does
    /// not exist, as if it did. Until the next commit or until the page is
    /// discarded, that is not needed once more, or the second change would
    /// show that there was nothing to change.
    pub(crate) fn count(&mut self, id: u32, page: u64) {
        // As many pages that exist would have been committed by now.
        if self.counted.len() >= self.shape.write_buffer_pages as usize {
            self.counted.clear();
        }
        self.counted.insert((id, page));
    }

    pub(crate) fn is_counted(&self, id: u32, page: u64) -> bool {
        self.counted.contains(&(id, page))
    }

    /// A sync waits until a commit has included this revision.
    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    /// The metadata pages that changed since the last call.
    pub(crate) fn take_changed(&mut self) -> BTreeSet<u64> {
        self.counted.clear();
        std::mem::take(&mut self.changed)
    }

    /// Let the next [`Self::take_changed`] return these as well: the commit
    /// that took them failed, or what is on disk of them is damaged.
    pub(crate) fn still_changed(&mut self, pages: impl IntoIterator<Item = u64>) {
        self.changed.extend(pages);
    }

    pub(crate) fn encode(&self, page: u64) -> Data {
        let mut data = Data::zeroed();
        let inode_pages = u64::from(self.shape.inode_pages);
        if page < inode_pages {
            let first = (page * INODES_PER_PAGE) as usize;
            for (inode, record) in self.inodes[first..]
                .iter()
                .zip(data.0.as_chunks_mut::<INODE_RECORD>().0)
            {
                let Some(inode) = inode else { continue };
                record[0] = match (inode.directory, inode.name.is_empty()) {
                    (true, _) => DIRECTORY,
                    (false, false) => FILE,
                    (false, true) => UNLINKED,
                };
                record[1] = inode.name.len() as u8;
                record[8..16].copy_from_slice(&inode.len.to_le_bytes());
                record[16..16 + inode.name.len()].copy_from_slice(inode.name.as_bytes());
            }
        } else {
            let first = ((page - inode_pages) * CHUNKS_PER_PAGE) as usize;
            for (chunk, record) in self.chunks[first..]
                .iter()
                .zip(data.0.as_chunks_mut::<CHUNK_RECORD>().0)
            {
                record[..4].copy_from_slice(&chunk.owner.to_le_bytes());
                record[4..8].copy_from_slice(&chunk.index.to_le_bytes());
                record[8..].copy_from_slice(&chunk.present.to_le_bytes());
            }
        }
        data
    }

    /// Rebuild the namespace from its metadata pages, in order. Files that
    /// were unlinked while open are freed.
    pub(crate) fn decode(
        shape: Shape,
        mut read: impl FnMut(u64) -> io::Result<Data>,
    ) -> io::Result<Self> {
        let mut fs = Self::new(shape);
        fs.changed.clear();
        fs.revision = 0;
        let mut unlinked = Vec::new();
        for page in 0..u64::from(shape.inode_pages) {
            let data = read(page)?;
            for (slot, record) in data.0.as_chunks::<INODE_RECORD>().0.iter().enumerate() {
                let id = page as usize * INODES_PER_PAGE as usize + slot;
                let state = record[0];
                if state == FREE {
                    if record.iter().any(|byte| *byte != 0) {
                        return Err(corrupt("a free container file record is not empty"));
                    }
                    continue;
                }
                let name = record
                    .get(16..16 + usize::from(record[1]))
                    .and_then(|name| std::str::from_utf8(name).ok())
                    .ok_or_else(|| corrupt("invalid name in the container"))?;
                let len = u64::from_le_bytes(record[8..16].try_into().expect("eight bytes"));
                match state {
                    FILE => path::validate(name, false),
                    DIRECTORY if len == 0 => path::validate(name, false),
                    UNLINKED if name.is_empty() => {
                        unlinked.push(id as u32);
                        Ok(())
                    }
                    _ => Err(corrupt("")),
                }
                .map_err(|_| corrupt("invalid file record in the container"))?;
                if state != UNLINKED
                    && (fs.names.insert(name.to_owned(), id as u32).is_some()
                        || !fs.order.insert(name.to_owned()))
                {
                    return Err(corrupt("two files in the container share a name"));
                }
                fs.inodes[id] = Some(Inode {
                    name: name.to_owned(),
                    directory: state == DIRECTORY,
                    len,
                    ..Inode::default()
                });
            }
        }
        for name in &fs.order {
            fs.require_dir(path::parent(name))
                .map_err(|_| corrupt("a file in the container has no directory"))?;
        }
        let mut chunk = 0;
        for page in 0..u64::from(shape.chunk_pages) {
            let data = read(u64::from(shape.inode_pages) + page)?;
            for record in data.0.as_chunks::<CHUNK_RECORD>().0 {
                let owner = u32::from_le_bytes(record[..4].try_into().expect("four bytes"));
                let index = u32::from_le_bytes(record[4..8].try_into().expect("four bytes"));
                let present = u64::from_le_bytes(record[8..].try_into().expect("eight bytes"));
                if owner == 0 {
                    if index != 0 || present != 0 {
                        return Err(corrupt("a free container chunk is not empty"));
                    }
                } else {
                    let inode = fs
                        .inodes
                        .get_mut(owner as usize - 1)
                        .and_then(Option::as_mut)
                        .filter(|inode| !inode.directory && chunk < shape.chunks)
                        .ok_or_else(|| corrupt("a container chunk belongs to no file"))?;
                    if inode.chunks.insert(index, chunk).is_some() {
                        return Err(corrupt("two container chunks share a place in a file"));
                    }
                    fs.chunks[chunk as usize] = Chunk {
                        owner,
                        index,
                        present,
                    };
                    fs.free_chunks -= 1;
                }
                chunk += 1;
            }
        }
        for inode in fs.inodes.iter().flatten() {
            // Pages past the end of a file never hold data: growing it must
            // read zeros there.
            let pages = inode.len.div_ceil(DATA as u64);
            let end = inode.chunks.iter().rev().find_map(|(index, chunk)| {
                let present = fs.chunks[*chunk as usize].present;
                let top = u64::BITS - present.leading_zeros();
                (present != 0).then(|| u64::from(*index) * CHUNK_PAGES + u64::from(top))
            });
            if end.unwrap_or(0) > pages {
                return Err(corrupt("a container file has data past its end"));
            }
        }
        for id in unlinked {
            fs.release(id, &mut |_, _| {});
        }
        Ok(fs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{Layout, Need};

    fn shape() -> Shape {
        let need = Need {
            files: 40,
            chunks: 300,
        };
        Shape::for_need(Layout::Fixed, need, 64 * DATA as u64, None).unwrap()
    }

    /// A directory, a file with a gap, and one unlinked while open.
    fn example() -> Fs {
        let mut fs = Fs::new(shape());
        fs.create_dir_all("data/shards").unwrap();
        let file = fs.open("data/shards/one", true).unwrap();
        for page in [0, 3, 63, 5 * CHUNK_PAGES + 1] {
            fs.reserve(file, page).unwrap();
            fs.written(file, page, page * DATA as u64 + 9);
        }
        let gone = fs.open("gone", true).unwrap();
        fs.hold(gone);
        fs.reserve(gone, 0).unwrap();
        fs.written(gone, 0, 1);
        fs.remove("gone", &mut |_, _| {}).unwrap();
        fs
    }

    fn pages(fs: &Fs) -> Vec<Data> {
        (0..fs.shape.metadata_pages())
            .map(|page| fs.encode(page))
            .collect()
    }

    fn decode(pages: &[Data]) -> io::Result<Fs> {
        Fs::decode(shape(), |page| Ok(pages[page as usize].clone()))
    }

    /// Container format 1. A change of these bytes is a change of the
    /// format and needs a new version.
    #[test]
    fn the_stored_tables_are_frozen() {
        let fs = example();
        assert_eq!((fs.shape.inode_pages, fs.shape.chunk_pages), (2, 2));
        let pages = pages(&fs);
        let mut inode = [0; INODE_RECORD];
        inode[0] = FILE;
        inode[1] = 15;
        inode[8..16].copy_from_slice(&(321 * DATA as u64 + 9).to_le_bytes());
        inode[16..31].copy_from_slice(b"data/shards/one");
        assert_eq!(pages[0].0[2 * INODE_RECORD..3 * INODE_RECORD], inode);
        assert_eq!(pages[0].0[..2], [DIRECTORY, 4]);
        assert_eq!(pages[0].0[3 * INODE_RECORD..][..2], [UNLINKED, 0]);
        let mut chunk = [0; CHUNK_RECORD];
        chunk[0] = 3;
        chunk[4] = 5;
        chunk[8] = 2;
        assert_eq!(pages[2].0[CHUNK_RECORD..2 * CHUNK_RECORD], chunk);
        assert_eq!(pages[2].0[..8], [3, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(pages[2].0[8..16], (1u64 | 1 << 3 | 1 << 63).to_le_bytes());
        assert!(pages[2].0[3 * CHUNK_RECORD..].iter().all(|byte| *byte == 0));
        assert!(pages[1].0 == [0; DATA] && pages[3].0 == [0; DATA]);
    }

    #[test]
    fn the_tables_survive_a_round_trip_without_the_unlinked_file() {
        let fs = example();
        let mut decoded = decode(&pages(&fs)).unwrap();
        assert_eq!(decoded.list("data/shards").unwrap(), ["one"]);
        assert_eq!(decoded.list("").unwrap(), ["data"]);
        let revision = decoded.revision();
        let file = decoded.open("data/shards/one", false).unwrap();
        assert_eq!(decoded.revision(), revision);
        assert_eq!(decoded.len(file), 321 * DATA as u64 + 9);
        let present = |page| decoded.place(file, page).map(|place| place.present);
        assert_eq!(present(3), Some(true));
        assert_eq!(present(4), Some(false));
        assert_eq!(present(CHUNK_PAGES), None);
        // Two chunks for the file; the unlinked one's is free again, and
        // that change is waiting for the next commit.
        assert_eq!(decoded.free_chunks, decoded.shape.chunks - 2);
        assert!(!decoded.take_changed().is_empty());
    }

    #[test]
    fn contradictory_tables_are_refused() {
        type Damage = fn(&mut Vec<Data>);
        let cases: [(&str, Damage); 10] = [
            ("a duplicate name", |pages| {
                let (from, to) = pages[0].0.split_at_mut(3 * INODE_RECORD);
                to[..INODE_RECORD].copy_from_slice(&from[2 * INODE_RECORD..]);
            }),
            ("a missing directory", |pages| {
                pages[0].0[..INODE_RECORD].fill(0);
            }),
            ("an unknown state", |pages| pages[0].0[0] = 9),
            ("an escaping name", |pages| {
                pages[0].0[16..20].copy_from_slice(b"/../");
            }),
            ("a name past its field", |pages| pages[0].0[1] = 200),
            ("bytes in a free record", |pages| {
                pages[1].0[DATA - 100] = 1;
            }),
            ("a chunk without a file", |pages| pages[2].0[0] = 30),
            ("a chunk of a directory", |pages| pages[2].0[0] = 1),
            ("two chunks in one place", |pages| {
                pages[2].0[CHUNK_RECORD + 4] = 0;
            }),
            ("data past the end", |pages| {
                pages[0].0[2 * INODE_RECORD + 9..][..2].fill(0);
            }),
        ];
        for (what, damage) in cases {
            let mut pages = pages(&example());
            damage(&mut pages);
            let error = decode(&pages).err().unwrap_or_else(|| panic!("{what}"));
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{what}");
        }
    }

    #[test]
    fn a_full_table_and_a_long_name_are_refused() {
        let mut fs = Fs::new(shape());
        let long = "n".repeat(NAME);
        fs.open(&long, true).unwrap();
        let error = fs.open(&format!("{long}n"), true).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        for file in 1..shape().file_capacity() {
            fs.open(&file.to_string(), true).unwrap();
        }
        let error = fs.open("more", true).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
    }
}
