//! How a container of a given size is divided, and which sizes it may have.
//!
//! Everything here is arithmetic on public sizes: the physical size of a
//! container is the one number an observer always sees, so it is taken from
//! a coarse set of classes ([`size_class`]) and never from the volume.

use std::io;

use crate::fs;
use crate::page::{DATA, PAGE};
use crate::store::oblivious::Forest;
use crate::store::rolling::Cycle;

/// Logical pages that one entry of the chunk table describes.
pub(crate) const CHUNK_PAGES: u64 = 64;
/// Container data that one chunk holds: the unit in which files take space.
pub const CHUNK_BYTES: u64 = CHUNK_PAGES * DATA as u64;

/// Root copies: two generations, each stored at both ends of the file.
pub(crate) const ROOT_PAGES: u64 = 4;
/// Entries of a group descriptor (see `store::group`).
pub(crate) const DESCRIPTOR_ENTRIES: u64 = 166;

/// Physical pages that one read or write of the container file carries.
pub(crate) const BATCH_PAGES: usize = 256;

/// Which physical layout a container uses, fixed at creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Every logical page has one fixed place; a redo log makes commits
    /// atomic. Hides names, sizes, use and contents from one observation.
    /// Several observations show which places changed.
    Fixed,
    /// Every commit is a run of batches of one size at the places that
    /// follow the last one's, and each batch also moves pages that nobody
    /// wrote. Where a commit writes says nothing about what it writes;
    /// when it does and how many batches it takes still show, and so do
    /// reads.
    WriteOblivious {
        /// Pages with new content in a batch, and moved ones: one of
        /// [`BATCH_SIZES`](Self::BATCH_SIZES).
        batch_pages: u32,
    },
    /// An ORAM: every page that is read or written gets a new random place,
    /// and each read and each step of a commit uses the disk like any other.
    /// What an observer sees of reads and writes is how many there are, and
    /// when; with a pace, not that either.
    Oblivious {
        /// Pages with new content in each step of a commit, and pages that
        /// can be read between two steps of one: one of
        /// [`BATCH_SIZES`](Self::BATCH_SIZES).
        batch_pages: u32,
    },
}

impl Layout {
    pub const BATCH_SIZES: [u32; 4] = [8, 16, 32, 64];

    /// The numbers that a root stores for the layout.
    pub(crate) fn code(self) -> (u32, u32) {
        match self {
            Self::Fixed => (1, 0),
            Self::WriteOblivious { batch_pages } => (2, batch_pages),
            Self::Oblivious { batch_pages } => (3, batch_pages),
        }
    }

    /// `batch_pages`, of the layouts that have batches or steps.
    pub fn batch_pages(self) -> Option<u32> {
        match self {
            Self::Fixed => None,
            Self::WriteOblivious { batch_pages } | Self::Oblivious { batch_pages } => {
                Some(batch_pages)
            }
        }
    }

    pub(crate) fn check_batch_size(self) -> io::Result<()> {
        if let Some(pages) = self
            .batch_pages()
            .filter(|n| !Self::BATCH_SIZES.contains(n))
        {
            return Err(input(format!(
                "unsupported container batch size of {pages} pages"
            )));
        }
        Ok(())
    }

    pub(crate) fn from_code(code: u32, batch_pages: u32) -> Option<Self> {
        let batches = Self::BATCH_SIZES.contains(&batch_pages);
        match code {
            1 if batch_pages == 0 => Some(Self::Fixed),
            2 if batches => Some(Self::WriteOblivious { batch_pages }),
            3 if batches => Some(Self::Oblivious { batch_pages }),
            _ => None,
        }
    }

    /// The most chunks a container can have. The map of the write-oblivious
    /// layout numbers places with 32 bits, of which there are more than
    /// twice as many as pages; the one of the oblivious layout takes twice
    /// the memory.
    fn max_chunks(self) -> u64 {
        match self {
            Self::Fixed => 1 << 26,
            Self::WriteOblivious { .. } | Self::Oblivious { .. } => 1 << 24,
        }
    }
}

/// What a container must be able to hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Need {
    /// Files and directories.
    pub files: u64,
    /// Chunks: the sum of [`chunks_for`] over the files' full lengths.
    pub chunks: u64,
}

/// Chunks that a file of `len` bytes takes when it is fully written.
pub const fn chunks_for(len: u64) -> u64 {
    len.div_ceil(CHUNK_BYTES)
}

/// The division of a container, all of it fixed at creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub layout: Layout,
    /// Physical pages of the container file.
    pub total_pages: u64,
    /// Data pages that may wait in memory for a commit.
    pub write_buffer_pages: u32,
    pub(crate) inode_pages: u32,
    pub(crate) chunk_pages: u32,
    pub(crate) chunks: u32,
}

fn input(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl Shape {
    /// Metadata pages: the first logical pages of a container.
    pub(crate) fn metadata_pages(&self) -> u64 {
        u64::from(self.inode_pages) + u64::from(self.chunk_pages)
    }

    pub(crate) fn logical_pages(&self) -> u64 {
        self.metadata_pages() + u64::from(self.chunks) * CHUNK_PAGES
    }

    /// The most pages one commit can carry: a full write buffer and every
    /// metadata page. No commit is ever split, so each one is a snapshot.
    pub(crate) fn group_pages(&self) -> u64 {
        u64::from(self.write_buffer_pages) + self.metadata_pages()
    }

    /// Pages of one half of the fixed layout's redo log.
    pub(crate) fn half_pages(&self) -> u64 {
        self.group_pages() + self.group_pages().div_ceil(DESCRIPTOR_ENTRIES)
    }

    /// Where the fixed layout's places of the logical pages start.
    pub(crate) fn homes(&self) -> u64 {
        ROOT_PAGES / 2 + 2 * self.half_pages()
    }

    fn physical_pages(&self) -> u64 {
        match self.layout {
            Layout::Fixed => self.homes() + self.logical_pages() + ROOT_PAGES / 2,
            Layout::WriteOblivious { batch_pages } => {
                Cycle::needed_pages(self, u64::from(batch_pages))
            }
            Layout::Oblivious { batch_pages } => {
                Forest::new(self, u64::from(batch_pages)).needed_pages()
            }
        }
    }

    /// Bytes of file data this container can hold.
    pub fn capacity_bytes(&self) -> u64 {
        u64::from(self.chunks) * CHUNK_BYTES
    }

    /// Files and directories this container can hold.
    pub fn file_capacity(&self) -> u64 {
        u64::from(self.inode_pages) * fs::INODES_PER_PAGE
    }

    /// Bytes of the container file.
    pub fn total_bytes(&self) -> u64 {
        self.total_pages * PAGE as u64
    }

    /// Batches or steps of the largest commit before rounding up to the
    /// configured number at each beat.
    pub fn batches_before_padding(&self) -> u32 {
        let Some(batch) = self.layout.batch_pages() else {
            return 1;
        };
        let filled = self.group_pages().div_ceil(u64::from(batch)) as u32;
        // In the oblivious layout, earlier reads can leave the first
        // step without room for a batch of new pages.
        filled + u32::from(matches!(self.layout, Layout::Oblivious { .. }))
    }

    /// The batches that the largest commit takes in the write-oblivious
    /// layout, or its steps in the oblivious one, padded to any number of
    /// them at each beat.
    pub fn most_batches(&self) -> u32 {
        match self.layout {
            Layout::Fixed => 1,
            Layout::WriteOblivious { batch_pages } => {
                Cycle::largest_commit(self, u64::from(batch_pages)) as u32
            }
            Layout::Oblivious { batch_pages } => {
                Forest::new(self, u64::from(batch_pages)).commit as u32
            }
        }
    }

    /// What a container paced at `batches` a beat writes at each of them:
    /// the batches and both copies of the root, which every step of the
    /// oblivious layout has for itself.
    pub fn beat_bytes(&self, batches: u32) -> u64 {
        let batches = u64::from(batches);
        let pages = match self.layout {
            Layout::Fixed => 2,
            Layout::WriteOblivious { batch_pages } => {
                batches * (1 + 2 * u64::from(batch_pages)) + 2
            }
            Layout::Oblivious { batch_pages } => {
                batches * (Forest::new(self, u64::from(batch_pages)).step_pages() + 2)
            }
        };
        pages * PAGE as u64
    }

    /// What such a container reads at each beat. Only the oblivious layout
    /// reads as much every time.
    pub fn beat_read_bytes(&self, batches: u32) -> u64 {
        let Layout::Oblivious { batch_pages } = self.layout else {
            return 0;
        };
        let batch = u64::from(batch_pages);
        let forest = Forest::new(self, batch);
        u64::from(batches) * (batch + forest.trees) * forest.path() * PAGE as u64
    }

    /// The largest amount of memory an open container holds: the pages of
    /// the commit being built (and, in the fixed layout, of the last one),
    /// one batch of physical pages, the tables of files and chunks, and the
    /// map of the write-oblivious layout, four bytes for each page, or that
    /// of the oblivious one, eight bytes, with what one step reads and
    /// writes. Each concurrent read takes one more batch while it runs.
    ///
    /// `batches` are those of a [`Pace`](crate::Pace), 1 without one: that
    /// many are in memory before they are written, and so are the pages they
    /// move. With [`Cover::resident`](crate::Cover::resident) come the
    /// sealed bytes of every logical page and those of the pages of one
    /// commit, and there is no read to take more.
    pub fn memory_bound(&self, resident: bool, batches: u32) -> u64 {
        let (commits, map, held) = match self.layout {
            Layout::Fixed => (2, 0, 0),
            Layout::WriteOblivious { batch_pages } => {
                let written = u64::from(self.most_batches()) * 2 * u64::from(batch_pages);
                let held = match resident {
                    true => (self.logical_pages() + written) * (PAGE as u64 + 32),
                    false => 0,
                };
                let ahead = u64::from(batches - 1) * u64::from(batch_pages) * PAGE as u64;
                let more = self.beat_bytes(batches - 1) + ahead;
                (1, self.logical_pages() * 4, held + more)
            }
            Layout::Oblivious { batch_pages } => {
                let forest = Forest::new(self, u64::from(batch_pages));
                // The buckets of a step, sealed and what they hold, the
                // stash before and after it, and one path.
                let pages =
                    2 * forest.step_pages() + 2 * forest.stash + forest.accesses + forest.path();
                // The new places of a commit's pages, twice.
                let places = 2 * self.group_pages() * 64;
                let pages = pages * (PAGE as u64 + 128);
                (1, self.logical_pages() * 8 + places, pages)
            }
        };
        let map = map + held;
        let pages = commits * self.group_pages() + BATCH_PAGES as u64;
        // A chunk in memory: its record, its place in its file's map, and
        // that map's own overhead. And what tells which pages changed.
        let changes = fs::PAGE_VERSIONS as u64 * 8 + u64::from(self.write_buffer_pages) * 32;
        let tables = u64::from(self.chunks) * 64 + self.file_capacity() * 512 + changes;
        pages * (PAGE as u64 + 128) + tables + map
    }

    fn with_chunks(layout: Layout, total: u64, buffer: u32, inode_pages: u32, chunks: u64) -> Self {
        Self {
            layout,
            total_pages: total,
            write_buffer_pages: buffer,
            inode_pages,
            chunk_pages: chunks.div_ceil(fs::CHUNKS_PER_PAGE) as u32,
            chunks: chunks as u32,
        }
    }

    /// Divide `total_pages`: as many chunks as fit beside what the layout
    /// needs for itself.
    pub(crate) fn divide(
        layout: Layout,
        total_pages: u64,
        write_buffer_pages: u32,
        files: u64,
    ) -> Option<Self> {
        let inode_pages = u32::try_from(files.div_ceil(fs::INODES_PER_PAGE)).ok()?;
        let shape = |chunks| {
            Self::with_chunks(layout, total_pages, write_buffer_pages, inode_pages, chunks)
        };
        let fits = |chunks| shape(chunks).physical_pages() <= total_pages;
        if inode_pages == 0 || write_buffer_pages == 0 || !fits(1) {
            return None;
        }
        let (mut low, mut high) = (1, layout.max_chunks() + 1);
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            if fits(middle) {
                low = middle;
            } else {
                high = middle;
            }
        }
        Some(shape(low))
    }

    /// A caller can change the public fields after planning. Creation and
    /// reopening must agree on the division of the container.
    pub(crate) fn matches_layout(&self) -> bool {
        Self::divide(
            self.layout,
            self.total_pages,
            self.write_buffer_pages,
            self.file_capacity(),
        )
        .as_ref()
            == Some(self)
    }

    /// Recheck the public fields before creation. A changed file size or
    /// buffer can leave the division intact but fall outside the planner's
    /// bounds. Existing roots only need to agree with their division.
    pub(crate) fn check_for_creation(&self) -> io::Result<()> {
        let bytes = self
            .total_pages
            .checked_mul(PAGE as u64)
            .ok_or_else(|| input("the container size in bytes is too large".into()))?;
        let need = Need {
            files: self.file_capacity(),
            chunks: u64::from(self.chunks),
        };
        let buffer = u64::from(self.write_buffer_pages) * DATA as u64;
        if Self::for_need(self.layout, need, buffer, Some(bytes))? != *self {
            return Err(input(
                "the container layout does not match the planned shape".into(),
            ));
        }
        Ok(())
    }

    /// The shape of a container for `need`: of `size` bytes, or of the
    /// smallest class that fits when no size is given.
    pub fn for_need(
        layout: Layout,
        need: Need,
        write_buffer_bytes: u64,
        size: Option<u64>,
    ) -> io::Result<Self> {
        layout.check_batch_size()?;
        let buffer = u32::try_from(write_buffer_bytes / DATA as u64)
            .ok()
            .filter(|pages| *pages >= CHUNK_PAGES as u32)
            .ok_or_else(|| {
                input(format!(
                    "a container write buffer of {write_buffer_bytes} bytes is outside its bounds"
                ))
            })?;
        let holds = |bytes: u64| {
            Self::divide(layout, bytes / PAGE as u64, buffer, need.files)
                .filter(|shape| u64::from(shape.chunks) >= need.chunks)
        };
        let most = layout.max_chunks();
        if need.chunks > most {
            return Err(input(format!(
                "the volume needs {} container chunks, more than the {most} this layout supports",
                need.chunks
            )));
        }
        // Classes grow by at most a quarter, so this ends within a few
        // steps of the first class that could hold the data alone.
        let mut smallest = size_class((need.chunks + 1) * CHUNK_PAGES * PAGE as u64);
        while holds(smallest).is_none() {
            if smallest == LARGEST_CLASS {
                return Err(input("no container size class can hold the volume".into()));
            }
            smallest = size_class(smallest + 1);
        }
        match size {
            None => Ok(holds(smallest).expect("the class found above")),
            Some(size) if size > LARGEST_CLASS => Err(input(format!(
                "container size {size} exceeds the largest size class {LARGEST_CLASS}"
            ))),
            Some(size) if size != size_class(size) => Err(input(format!(
                "container size {size} is not a size class; the next one is {}",
                size_class(size)
            ))),
            Some(size) => holds(size).ok_or_else(|| {
                input(format!(
                    "container size {size} is too small for the volume; it needs {smallest}"
                ))
            }),
        }
    }
}

/// The last representable class before the next doubling would reach 2^64.
const LARGEST_CLASS: u64 = 7 << 61;

/// The smallest size a container may have that is at least `bytes`: four
/// classes for every doubling (4, 5, 6 and 7 times a power of two), from
/// 1 MiB up. The class is what the file's size reveals.
/// Saturates at the largest class. [`Shape::for_need`] rejects larger sizes.
pub fn size_class(bytes: u64) -> u64 {
    let bytes = bytes.min(LARGEST_CLASS);
    let mut step = 1u64 << 18;
    while step <= bytes / 8 {
        step *= 2;
    }
    let steps = bytes.div_ceil(step).max(4);
    // 8 steps are 4 of the next doubling.
    steps * step
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const LAYOUTS: [Layout; 5] = [
        Layout::Fixed,
        Layout::WriteOblivious { batch_pages: 8 },
        Layout::WriteOblivious { batch_pages: 64 },
        Layout::Oblivious { batch_pages: 8 },
        Layout::Oblivious { batch_pages: 64 },
    ];

    #[test]
    fn size_classes_are_coarse_and_stable() {
        let mut classes = Vec::new();
        let mut size = 0;
        while classes.len() < 40 {
            size = size_class(size + 1);
            assert_eq!(size_class(size), size, "a class is its own class");
            assert_eq!(size % PAGE as u64, 0);
            classes.push(size);
        }
        assert_eq!(classes[0], MIB);
        assert_eq!(&classes[..5], &[4, 5, 6, 7, 8].map(|n| n * MIB / 4));
        for pair in classes.windows(2) {
            assert!(pair[1] > pair[0] && pair[1] * 4 <= pair[0] * 5);
            for inside in [pair[0] + 1, pair[0].midpoint(pair[1]), pair[1]] {
                assert_eq!(size_class(inside), pair[1]);
            }
        }
        // Four classes for each doubling, however large.
        let doubling = |from: u64| {
            let mut count = 0;
            let mut size = from;
            while size < 2 * from {
                size = size_class(size + 1);
                count += 1;
            }
            count
        };
        assert_eq!(doubling(MIB), 4);
        assert_eq!(doubling(1 << 40), 4);
    }

    #[test]
    fn a_size_above_the_largest_class_is_refused() {
        let need = Need {
            files: 40,
            chunks: 100,
        };
        let largest = 7u64 << 61;
        assert_eq!(size_class(largest), largest);
        for size in [largest + 1, u64::MAX] {
            let error = Shape::for_need(Layout::Fixed, need, MIB, Some(size)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(size_class(size), largest);
        }
    }

    #[test]
    fn creation_checks_page_counts_before_converting_to_bytes() {
        let need = Need {
            files: 40,
            chunks: 100,
        };
        for layout in LAYOUTS {
            let mut shape = Shape::for_need(layout, need, MIB, Some(LARGEST_CLASS)).unwrap();
            shape.check_for_creation().unwrap();
            for pages in [shape.total_pages + 1, u64::MAX / PAGE as u64 + 1, u64::MAX] {
                shape.total_pages = pages;
                let error = shape.check_for_creation().unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            }
        }
    }

    #[test]
    fn a_shape_uses_the_whole_size_and_never_exceeds_it() {
        for layout in LAYOUTS {
            for (total, files) in [600, 1024, 4096, 1 << 18, 1 << 24]
                .into_iter()
                .flat_map(|total| [1, 32, 5000].map(|files| (total, files)))
            {
                let Some(shape) = Shape::divide(layout, total, 64, files) else {
                    assert!(total <= 4096, "{total} pages must hold {files} files");
                    continue;
                };
                assert!(shape.physical_pages() <= total);
                assert!(shape.file_capacity() >= files);
                assert!(
                    u64::from(shape.chunk_pages) * fs::CHUNKS_PER_PAGE >= u64::from(shape.chunks)
                );
                let more = Shape::with_chunks(
                    shape.layout,
                    total,
                    64,
                    shape.inode_pages,
                    u64::from(shape.chunks) + 1,
                );
                assert!(more.physical_pages() > total, "a chunk was left unused");
            }
        }
    }

    #[test]
    fn a_need_gets_the_smallest_class_and_a_small_size_is_refused() {
        let need = Need {
            files: 40,
            chunks: 100,
        };
        let shape = Shape::for_need(Layout::Fixed, need, MIB, None).unwrap();
        assert_eq!(size_class(shape.total_bytes()), shape.total_bytes());
        assert!(shape.capacity_bytes() >= need.chunks * CHUNK_BYTES);
        let chosen = Shape::for_need(Layout::Fixed, need, MIB, Some(64 * MIB)).unwrap();
        assert_eq!(chosen.total_bytes(), 64 * MIB);
        for (size, words) in [
            (
                64 * MIB + 4096,
                "not a size class; the next one is 83886080",
            ),
            (16 * MIB, "too small for the volume; it needs"),
        ] {
            let error = Shape::for_need(Layout::Fixed, need, MIB, Some(size)).unwrap_err();
            assert!(error.to_string().contains(words), "{error}");
        }
        assert!(Shape::for_need(Layout::Fixed, need, 4096, None).is_err());
    }

    /// Twice the pages, a descriptor for every batch, and what two of the
    /// largest commits take. The map takes four bytes for a page.
    #[test]
    fn the_write_oblivious_layout_takes_what_the_documentation_says() {
        let need = Need {
            files: 40,
            chunks: 40_000,
        };
        let size = |layout| Shape::for_need(layout, need, 8 * MIB, None).unwrap();
        let fixed = size(Layout::Fixed);
        let shape = size(Layout::WriteOblivious { batch_pages: 32 });
        let ratio = |used: u64, logical: u64| used as f64 / logical as f64;
        let least = 2.0 * (1.0 + 1.0 / 64.0);
        let used = ratio(shape.physical_pages(), shape.logical_pages());
        assert!((least..least * 1.01).contains(&used), "{used}");
        assert!(ratio(shape.total_bytes(), fixed.total_bytes()) <= 2.0);
        let map = shape.logical_pages() * 4;
        assert!(shape.memory_bound(false, 1) < fixed.memory_bound(false, 1) + map);
        // Holding it costs its size, and what one commit replaces.
        let held = shape.memory_bound(true, 1) - shape.memory_bound(false, 1);
        assert!(held > shape.logical_pages() * PAGE as u64);
        assert!(ratio(held, shape.capacity_bytes()) < 1.1);
        assert_eq!(shape.beat_bytes(3), (3 * 65 + 2) * PAGE as u64);
        // The largest: 4 TiB of files, with places that 32 bits number.
        let most = Layout::WriteOblivious { batch_pages: 64 };
        let shape = Shape::divide(most, 1 << 32, 2048, 100).unwrap();
        assert_eq!(shape.chunks, 1 << 24);
        assert!(Cycle::new(&shape, 64).slots() < u64::from(u32::MAX));
        let chunks = (1 << 24) + 1;
        let error = Shape::for_need(most, Need { files: 1, chunks }, MIB, None).unwrap_err();
        assert!(
            error.to_string().contains("more than the 16777216"),
            "{error}"
        );
    }

    /// Buckets twice, one of them for the step that is being made, 1.7 times
    /// what belongs to a leaf at the leaves, and a descriptor for each 374
    /// pages in two copies. The map takes eight bytes for a page.
    #[test]
    fn the_oblivious_layout_takes_what_the_documentation_says() {
        let shape = |batch_pages, gib: u64| {
            let need = Need {
                files: 1000,
                chunks: chunks_for(gib << 30),
            };
            let layout = Layout::Oblivious { batch_pages };
            Shape::for_need(layout, need, 8 * MIB, None).unwrap()
        };
        let ratio = |used: u64, held: u64| used as f64 / held as f64;
        for batch_pages in Layout::BATCH_SIZES {
            for gib in [1, 16, 1024] {
                let shape = shape(batch_pages, gib);
                let used = ratio(shape.physical_pages(), shape.logical_pages());
                assert!((2.05..2.3).contains(&used), "{batch_pages}, {gib}: {used}");
                let class = ratio(shape.total_bytes(), shape.capacity_bytes());
                assert!(class < 2.7, "{batch_pages}, {gib}: {class}");
                let new = u64::from(batch_pages) * PAGE as u64;
                let written = ratio(shape.beat_bytes(1), new);
                let read = ratio(shape.beat_read_bytes(1), new);
                assert!((35.0..95.0).contains(&written), "{written}");
                assert!((85.0..195.0).contains(&read), "{read}");
                assert_eq!(shape.beat_bytes(3), 3 * shape.beat_bytes(1));
                assert_eq!(shape.beat_read_bytes(3), 3 * shape.beat_read_bytes(1));
            }
        }
        // What does not grow with the volume is a write buffer and a few
        // times what a step writes.
        let map = |shape: &Shape| shape.logical_pages() * 8 + u64::from(shape.chunks) * 64;
        for (batch_pages, most) in [(8, 20 * MIB), (64, 60 * MIB)] {
            for gib in [1, 16] {
                let shape = shape(batch_pages, gib);
                let rest = shape.memory_bound(false, 1) - map(&shape);
                assert!(
                    (12 * MIB..most).contains(&rest),
                    "{batch_pages}, {gib}: {rest}"
                );
                assert_eq!(shape.memory_bound(false, 8), shape.memory_bound(false, 1));
            }
        }
        let layout = Layout::Oblivious { batch_pages: 8 };
        assert_eq!(
            Shape::divide(layout, 1 << 33, 2048, 100).unwrap().chunks,
            1 << 24
        );
    }
}
