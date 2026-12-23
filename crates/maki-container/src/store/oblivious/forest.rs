//! The schedule and the places of the oblivious layout. Which buckets a step
//! replaces, where it writes them and which path a leaf means follows from
//! numbers alone, so none of it depends on what the container holds.
//!
//! The pages are in the buckets of `trees` binary trees of `levels` levels.
//! Each page belongs to one random leaf and is in a bucket on the path from
//! that leaf to its tree's root, or in the stash. Step `s` replaces, in every
//! tree, the buckets on the path to the leaf whose number is `s` with its bits
//! reversed: at depth `d` each bucket is replaced once in `2^d` steps, always
//! in the same order.
//!
//! The buckets of depth `d` that step `s` writes, one of every tree, are one
//! run in slot `s mod (2^d + 1)` of that depth. The slot holds what step
//! `s - 2^d - 1` wrote, which step `s - 1` replaced, so the state before the
//! step is whole until the step after it begins.

use std::ops::Range;

use crate::plan::{Shape, ROOT_PAGES};

/// Pages of a bucket above the leaves.
pub(crate) const BUCKET: u64 = 4;
/// Pages that are read or written for each path that is replaced, on
/// average: with buckets of four, the most for which the stash stays small.
const PER_PATH: u64 = 3;
/// The most pages that may belong to one leaf, on average.
const LEAF_LOAD: u64 = 12;
/// Map entries that one descriptor repeats.
pub(crate) const SLICE: u64 = 374;
/// Steps that a commit may take beyond those its pages fill: one whose reads
/// left no room for them, and enough to pad it to a multiple of eight.
const PADDING: u64 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Forest {
    /// Pages that one step takes up: read since the last one, and new.
    pub(crate) accesses: u64,
    pub(crate) trees: u64,
    /// At least one.
    pub(crate) levels: u32,
    /// Pages of a bucket at the leaves.
    pub(crate) leaf_bucket: u64,
    /// Pages that belong to no bucket for now, at most.
    pub(crate) stash: u64,
    /// Logical pages.
    pub(crate) logical: u64,
    /// Steps whose descriptors repeat the whole map.
    pub(crate) slices: u64,
    /// The most steps of one commit.
    pub(crate) commit: u64,
    /// The most pages that belong to leaves.
    live: u64,
}

impl Forest {
    pub(crate) fn new(shape: &Shape, batch: u64) -> Self {
        let accesses = 2 * batch;
        let trees = accesses.div_ceil(PER_PATH);
        // A commit's new pages are there beside the old ones until it is
        // whole.
        let live = shape.logical_pages() + shape.group_pages();
        let mut levels = 1;
        while live > LEAF_LOAD * (trees << (levels - 1)) {
            levels += 1;
        }
        let leaves = trees << (levels - 1);
        Self {
            accesses,
            trees,
            levels,
            leaf_bucket: leaf_bucket(live, leaves),
            stash: 60 + trees,
            logical: shape.logical_pages(),
            slices: shape.logical_pages().div_ceil(SLICE),
            commit: shape.group_pages().div_ceil(batch) + PADDING,
            live,
        }
    }

    /// Physical pages that the layout needs.
    pub(crate) fn needed_pages(&self) -> u64 {
        ROOT_PAGES + 2 * self.ring() + 2 * self.stash + self.level_start(self.levels)
    }

    pub(crate) fn leaves(&self) -> u32 {
        (self.trees << (self.levels - 1)) as u32
    }

    /// Descriptors that are kept: those that restore the map, and those of a
    /// commit that began before them.
    pub(crate) fn ring(&self) -> u64 {
        self.slices + self.commit + 1
    }

    pub(crate) fn bucket(&self, depth: u32) -> u64 {
        if depth + 1 == self.levels {
            self.leaf_bucket
        } else {
            BUCKET
        }
    }

    /// Pages of one path.
    pub(crate) fn path(&self) -> u64 {
        u64::from(self.levels - 1) * BUCKET + self.leaf_bucket
    }

    /// Pages that a step writes, both copies of its descriptor included.
    pub(crate) fn step_pages(&self) -> u64 {
        self.trees * self.path() + self.stash + 2
    }

    /// Pages of all slots above `depth`.
    fn level_start(&self, depth: u32) -> u64 {
        (0..depth)
            .map(|depth| ((1 << depth) + 1) * self.trees * self.bucket(depth))
            .sum()
    }

    fn trees_start(&self) -> u64 {
        ROOT_PAGES / 2 + self.ring() + 2 * self.stash
    }

    /// The places of the two copies of the descriptor of `step`.
    pub(crate) fn descriptors(&self, step: u64) -> [u64; 2] {
        let at = step % self.ring();
        let second = self.trees_start() + self.level_start(self.levels);
        [ROOT_PAGES / 2 + at, second + at]
    }

    /// Where `step` writes the stash.
    pub(crate) fn stash_place(&self, step: u64) -> Range<u64> {
        let first = ROOT_PAGES / 2 + self.ring() + step % 2 * self.stash;
        first..first + self.stash
    }

    /// Where `step`, which may be one before the first, writes its buckets of
    /// `depth`: those of all trees in one run.
    pub(crate) fn run(&self, depth: u32, step: i64) -> Range<u64> {
        let slot = step.rem_euclid((1 << depth) + 1) as u64;
        let pages = self.trees * self.bucket(depth);
        let first = self.trees_start() + self.level_start(depth) + slot * pages;
        first..first + pages
    }

    /// The step before `step` that wrote the buckets of `depth` which it
    /// replaces. Below 1: none did.
    pub(crate) fn replaced(depth: u32, step: u64) -> i64 {
        step as i64 - (1 << depth)
    }

    /// The leaf, within each tree, whose path `step` replaces.
    fn target(&self, step: u64) -> u32 {
        reversed(
            step as u32 & ((1 << (self.levels - 1)) - 1),
            self.levels - 1,
        )
    }

    /// The bucket of `depth` on the path of `leaf`, as of `step`: the step
    /// that wrote it last, and its places.
    pub(crate) fn on_path(&self, leaf: u32, depth: u32, step: u64) -> (i64, Range<u64>) {
        let (tree, local) = self.split(leaf);
        let node = local >> (self.levels - 1 - depth);
        // Which step of `2^depth` replaces it.
        let turn = u64::from(reversed(node, depth));
        let ago = step.wrapping_sub(turn) & ((1 << depth) - 1);
        let written = step as i64 - ago as i64;
        let pages = self.bucket(depth);
        let first = self.run(depth, written).start + u64::from(tree) * pages;
        (written, first..first + pages)
    }

    /// How deep a page of `leaf` may go on the paths that `step` replaces:
    /// the tree, and the depth of the last bucket that both paths share.
    pub(crate) fn reach(&self, leaf: u32, step: u64) -> (u32, u32) {
        let (tree, local) = self.split(leaf);
        let differ = u32::BITS - (local ^ self.target(step)).leading_zeros();
        (tree, self.levels - 1 - differ)
    }

    /// The tree of a leaf, and its number there.
    fn split(&self, leaf: u32) -> (u32, u32) {
        let shift = self.levels - 1;
        (leaf >> shift, leaf & ((1 << shift) - 1))
    }

    /// The map entries that the descriptor of `step` repeats.
    pub(crate) fn slice(&self, step: u64) -> Range<u64> {
        let first = step % self.slices * SLICE;
        first..(first + SLICE).min(self.logical)
    }
}

/// How many pages a bucket at the leaves must hold for the stash to stay
/// small when `live` pages belong to `leaves` leaves at random: 1.699 times
/// the average, which is `(e^t - 1) / t` for the `t` that suits the buckets
/// above. `the_stash_has_room` in the tests has the calculation.
fn leaf_bucket(live: u64, leaves: u64) -> u64 {
    (1699 * live).div_ceil(1000 * leaves)
}

/// The lowest `bits` bits of `number` in the opposite order.
fn reversed(number: u32, bits: u32) -> u32 {
    if bits == 0 {
        return 0;
    }
    number.reverse_bits() >> (u32::BITS - bits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{Layout, Need};
    use std::collections::BTreeMap;

    fn forest(batch: u32, chunks: u64) -> Forest {
        let need = Need { files: 30, chunks };
        let layout = Layout::Oblivious { batch_pages: batch };
        let shape = Shape::for_need(layout, need, 64 * 4032, None).unwrap();
        let forest = Forest::new(&shape, u64::from(batch));
        assert!(forest.needed_pages() <= shape.total_pages);
        forest
    }

    /// The probability that a step leaves more pages than the stash holds
    /// is below 2^-80, whatever is read and written.
    ///
    /// This is the argument of Path ORAM (Stefanov et al., 2013) and Ring
    /// ORAM (Ren et al., 2015). The stash overflows only if in some set of
    /// buckets, one connected part from the root on of each tree, the pages
    /// that could be there are more than the places by the stash's size `r`.
    /// After a step that replaced a path of every tree in this order, a
    /// bucket above the leaves can have half of the pages that came since the
    /// path before, 1.5 on average, and one at the leaves those that belong
    /// to it. Where each page belongs is independent of all others, so
    /// Chernoff's bound gives such a set the probability `e^(-t r)` times one
    /// factor for each of its buckets, and the sum over all sets is a product
    /// over the trees of a recursion over their levels.
    #[test]
    fn the_stash_has_room() {
        let t: f64 = 0.98;
        let grow = t.exp() - 1.0;
        for batch in Layout::BATCH_SIZES {
            for chunks in [1, 5, 60, 77, 150, 300, 1000, 60_000, 3_000_000] {
                let forest = forest(batch, chunks);
                let accesses = forest.accesses as f64 / forest.trees as f64;
                assert!(accesses <= PER_PATH as f64);
                let live = forest.leaf_load();
                let above = (accesses / 2.0 * grow - t * BUCKET as f64).exp();
                let mut sum = (live * grow - t * forest.leaf_bucket as f64).exp();
                for _ in 1..forest.levels {
                    sum = above * (1.0 + sum).powi(2);
                }
                let sets = forest.trees as f64 * (1.0 + sum).ln();
                let bits = (t * forest.stash as f64 - sets) / 2f64.ln();
                assert!(bits > 80.0, "{forest:?}: 2^-{bits}");
            }
        }
    }

    impl Forest {
        /// The most pages that can belong to one leaf, on average.
        fn leaf_load(&self) -> f64 {
            self.live as f64 / f64::from(self.leaves())
        }
    }

    /// Follow every step: it writes where nothing of the state before it is,
    /// all buckets are replaced in turn, and a path is found where the steps
    /// put it.
    #[test]
    fn a_step_leaves_the_state_before_it_whole() {
        let forest = forest(8, 60);
        assert!(forest.levels >= 5);
        let leaves = forest.leaves();
        // What each place holds, by the step that wrote it, and the present
        // place of every bucket, by depth and a leaf under it.
        let mut written: BTreeMap<u64, u64> = BTreeMap::new();
        let mut buckets: BTreeMap<(u32, u32), (u64, Range<u64>)> = BTreeMap::new();
        for step in 1..=5 << forest.levels {
            let mut places: Vec<Range<u64>> = Vec::new();
            for depth in 0..forest.levels {
                let run = forest.run(depth, step as i64);
                let pages = forest.bucket(depth);
                for tree in 0..forest.trees {
                    let under = forest.levels - 1 - depth;
                    let node = forest.target(step) >> under << under;
                    let leaf = (tree as u32) << (forest.levels - 1) | node;
                    let first = run.start + tree * pages;
                    let before = buckets.insert((depth, leaf), (step, first..first + pages));
                    let expected = Forest::replaced(depth, step);
                    assert_eq!(before.map_or(0, |(step, _)| step as i64), expected.max(0));
                }
                places.push(run);
            }
            places.push(forest.stash_place(step));
            places.extend(forest.descriptors(step).map(|place| place..place + 1));
            for place in places.into_iter().flatten() {
                assert!((ROOT_PAGES / 2..forest.needed_pages() - ROOT_PAGES / 2).contains(&place));
                let before = written.insert(place, step);
                assert_ne!(before, Some(step), "{place} is written twice");
            }
            for leaf in (0..leaves).step_by(7) {
                for depth in 0..forest.levels {
                    let under = forest.levels - 1 - depth;
                    let expected = buckets.get(&(depth, leaf >> under << under));
                    let (by, place) = forest.on_path(leaf, depth, step);
                    match expected {
                        None => assert!(by < 1, "{by}"),
                        Some((step, expected)) => {
                            assert_eq!((by, &place), (*step as i64, expected));
                            // Nothing was written over it.
                            assert!(place.clone().all(|place| written[&place] == *step));
                        }
                    }
                }
            }
            // The next step leaves all of it.
            for depth in 0..forest.levels {
                let next = forest.run(depth, step as i64 + 1);
                for holds in next.filter_map(|place| written.get(&place)) {
                    assert!(*holds as i64 <= step as i64 - (1 << depth));
                }
            }
        }
    }

    #[test]
    fn a_page_goes_as_deep_as_its_path_is_replaced() {
        let forest = forest(16, 200);
        for step in [1, 2, 77, 1000] {
            for leaf in 0..forest.leaves() {
                let (tree, depth) = forest.reach(leaf, step);
                assert!(u64::from(tree) < forest.trees);
                for at in 0..forest.levels {
                    let (by, _) = forest.on_path(leaf, at, step);
                    assert_eq!(by == step as i64, at <= depth, "{leaf} {step} {at}");
                }
            }
        }
    }

    /// The whole map is repeated within `slices` steps.
    #[test]
    fn descriptors_repeat_the_map_in_turn() {
        let forest = forest(8, 60);
        let mut seen = vec![0; forest.logical as usize];
        for step in 100..100 + forest.slices {
            for id in forest.slice(step) {
                seen[id as usize] += 1;
            }
        }
        assert!(seen.iter().all(|times| *times == 1));
        assert!(forest.ring() > forest.slices + forest.commit);
    }
}
