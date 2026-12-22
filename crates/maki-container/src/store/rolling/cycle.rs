//! The schedule of the write-oblivious layout: which batch goes where, which
//! pages it moves and which part of the map it repeats. All of it follows
//! from the batch's number, so none of it depends on what is written.

use std::ops::Range;

use crate::plan::{Shape, ROOT_PAGES};

/// Map entries that one descriptor repeats.
pub(crate) const SLICE: u64 = 900;
/// Batches that a commit may take beyond those its pages fill: enough to
/// pad it with dummies to a multiple of up to eight batches, so that how
/// many it takes can say less. Containers are laid out for it from the
/// start; their size never changes.
const PADDING: u64 = 7;
/// The slot of a page that was never written.
pub(crate) const NOWHERE: u32 = u32::MAX;

/// Batches have the numbers 1, 2, 3 and so on. Batch `b` is written to
/// extent `b mod extents`: a descriptor, then `batch` pages with new content,
/// then the `batch` logical pages of group `b mod round`, moved from where
/// they were.
///
/// A place that holds a page's present content is one of the last `round`
/// batches', or of the commit's that wrote the page. Everything older is
/// free, so no search for free space and no choice of a victim is needed.
///
/// A *slot* numbers the `2 * batch` pages of every extent after its
/// descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cycle {
    /// New pages, and as many moved ones, in a batch.
    pub(crate) batch: u64,
    /// Logical pages.
    pub(crate) logical: u64,
    /// Batches after which every logical page was moved once.
    pub(crate) round: u64,
    /// Batches whose descriptors repeat the whole map.
    pub(crate) slices: u64,
    /// The most batches one commit takes.
    pub(crate) commit: u64,
    /// Batches after which a place is used again.
    pub(crate) extents: u64,
}

impl Cycle {
    /// Physical pages of one batch.
    pub(crate) const fn extent_pages(batch: u64) -> u64 {
        1 + 2 * batch
    }

    /// Physical pages that a container of `shape` needs in this layout.
    pub(crate) fn needed_pages(shape: &Shape, batch: u64) -> u64 {
        ROOT_PAGES + Self::needed_extents(shape, batch) * Self::extent_pages(batch)
    }

    /// The present content of a page is at most a round old when the move
    /// that replaces it starts, one commit older when the page was written
    /// at the start of the commit that also moved it, and must survive the
    /// commit of its next move.
    fn needed_extents(shape: &Shape, batch: u64) -> u64 {
        shape.logical_pages().div_ceil(batch) + 2 * Self::largest_commit(shape, batch)
    }

    /// Batches of the largest commit, padded.
    pub(crate) fn largest_commit(shape: &Shape, batch: u64) -> u64 {
        shape.group_pages().div_ceil(batch) + PADDING
    }

    pub(crate) fn new(shape: &Shape, batch: u64) -> Self {
        let logical = shape.logical_pages();
        let fit = (shape.total_pages - ROOT_PAGES) / Self::extent_pages(batch);
        Self {
            batch,
            logical,
            round: logical.div_ceil(batch),
            slices: logical.div_ceil(SLICE),
            commit: Self::largest_commit(shape, batch),
            extents: fit.min(u64::from(NOWHERE) / (2 * batch)),
        }
    }

    pub(crate) fn slots(&self) -> u64 {
        self.extents * 2 * self.batch
    }

    /// The first physical page of `batch`, its descriptor's.
    pub(crate) fn position(&self, batch: u64) -> u64 {
        ROOT_PAGES / 2 + batch % self.extents * Self::extent_pages(self.batch)
    }

    /// The slot of the `at`-th page after the descriptor.
    pub(crate) fn slot(&self, batch: u64, at: u64) -> u32 {
        (batch % self.extents * 2 * self.batch + at) as u32
    }

    /// The physical page of a slot.
    pub(crate) fn page(&self, slot: u32) -> u64 {
        let (extent, at) = (
            u64::from(slot) / (2 * self.batch),
            u64::from(slot) % (2 * self.batch),
        );
        ROOT_PAGES / 2 + extent * Self::extent_pages(self.batch) + 1 + at
    }

    /// The last batch up to `written` that was written to the slot's extent.
    pub(crate) fn batch_of(&self, slot: u32, written: u64) -> u64 {
        let extent = u64::from(slot) / (2 * self.batch);
        let ago = (written % self.extents + self.extents - extent) % self.extents;
        written.saturating_sub(ago)
    }

    /// The logical pages that `batch` moves. The last group of a round may
    /// name pages that do not exist.
    pub(crate) fn moved(&self, batch: u64) -> Range<u64> {
        let first = batch % self.round * self.batch;
        first..first + self.batch
    }

    /// Where the last of the batches in `range` that moves page `id` puts
    /// it.
    pub(crate) fn last_move(&self, id: u64, range: Range<u64>) -> Option<u32> {
        let last = range.end.checked_sub(1)?;
        let group = id / self.batch;
        let ago = (last % self.round + self.round - group) % self.round;
        let batch = last
            .checked_sub(ago)
            .filter(|batch| range.contains(batch))?;
        Some(self.slot(batch, self.batch + id % self.batch))
    }

    /// The logical pages whose places the descriptor of `batch` repeats.
    pub(crate) fn slice(&self, batch: u64) -> Range<u64> {
        let first = batch % self.slices * SLICE;
        first..(first + SLICE).min(self.logical)
    }

    /// The first batch that no attempt at the commit after `written` can
    /// have overwritten.
    pub(crate) fn oldest(&self, written: u64) -> u64 {
        (written + self.commit + 1)
            .saturating_sub(self.extents)
            .max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::Layout;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    fn cycles() -> Vec<Cycle> {
        let mut cycles = Vec::new();
        for batch in [8, 16, 32, 64] {
            for (total, buffer) in [(4096, 64), (8192, 1000), (40_000, 64)] {
                let layout = Layout::WriteOblivious {
                    batch_pages: batch as u32,
                };
                let shape = Shape::divide(layout, total, buffer, 30).unwrap();
                cycles.push(Cycle::new(&shape, batch));
            }
        }
        cycles
    }

    #[test]
    fn slots_batches_and_pages_agree() {
        for cycle in cycles() {
            let mut rng = StdRng::seed_from_u64(1);
            for _ in 0..2000 {
                let batch = rng.random_range(1..10 * cycle.extents);
                let at = rng.random_range(0..2 * cycle.batch);
                let slot = cycle.slot(batch, at);
                assert!(u64::from(slot) < cycle.slots());
                assert_eq!(cycle.page(slot), cycle.position(batch) + 1 + at);
                for later in [0, 1, cycle.extents - 1] {
                    assert_eq!(cycle.batch_of(slot, batch + later), batch);
                }
                let id = rng.random_range(0..cycle.logical);
                let first = batch.saturating_sub(rng.random_range(0..2 * cycle.round));
                let naive = (first..batch)
                    .rev()
                    .find(|batch| cycle.moved(*batch).contains(&id))
                    .map(|batch| cycle.slot(batch, cycle.batch + id % cycle.batch));
                assert_eq!(cycle.last_move(id, first..batch), naive);
            }
        }
    }

    /// Every descriptor of a run of `slices` together repeats the map, and
    /// twice that many are always there, so one damaged one is replaced.
    #[test]
    fn the_map_is_repeated_twice_before_it_is_overwritten() {
        for cycle in cycles() {
            for start in [1, 7, cycle.slices + 1] {
                let ids: u64 = (start..start + cycle.slices)
                    .map(|batch| cycle.slice(batch))
                    .map(|slice| slice.end - slice.start)
                    .sum();
                assert_eq!(ids, cycle.logical);
            }
            let written = 5 * cycle.extents;
            assert!(written + 1 - cycle.oldest(written) >= 2 * cycle.slices + cycle.commit);
        }
    }

    /// The rule the layout stands on: no batch is written over a place that
    /// the durable state still needs, whatever is written, however large
    /// the commits are, and also when attempts are repeated.
    #[test]
    fn no_batch_overwrites_a_present_page() {
        for cycle in cycles() {
            let mut rng = StdRng::seed_from_u64(cycle.batch);
            // Where each page is, as the number of the batch.
            let mut place: Vec<Option<u64>> = vec![None; cycle.logical as usize];
            let mut written = 0;
            while written < 4 * cycle.extents {
                let batches = match rng.random_range(0..3) {
                    0 => 1,
                    1 => cycle.commit,
                    _ => rng.random_range(1..=cycle.commit),
                };
                let oldest = place.iter().flatten().min();
                assert!(oldest.is_none_or(|held| held + cycle.extents > written + batches));
                let mut next = place.clone();
                for batch in written + 1..=written + batches {
                    for id in cycle.moved(batch) {
                        if let Some(Some(held)) = next.get_mut(id as usize) {
                            *held = batch;
                        }
                    }
                }
                for batch in written + 1..=written + batches {
                    for _ in 0..cycle.batch {
                        // A few pages are written often, the others seldom.
                        let all = rng.random_bool(0.5);
                        let id = rng.random_range(0..if all { cycle.logical } else { 9 });
                        next[id as usize] = Some(batch);
                    }
                }
                place = next;
                written += batches;
            }
        }
    }
}
