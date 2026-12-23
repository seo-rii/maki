//! What a step says about itself.
//!
//! Every page of a step names it: the step's number is the page's sequence,
//! and its origin has the random stamp of the attempt that wrote it and, for
//! a logical page, the *version* of the copy. A copy is present as long as
//! the map has its version; that is how the copies that a read or a write
//! left behind in the trees are told from the present one.
//!
//! The descriptor has what must be known to find pages again: which pages
//! the step took up, the leaf that each belongs to from then on, and a slice
//! of the map. Integers are little-endian.

use std::io;

use crate::page::{corrupt, Data, DATA};

use super::forest::{Forest, SLICE};

/// The leaf of a page that was never written, and the page of an unused
/// place in the descriptor.
pub(super) const NOWHERE: u32 = u32::MAX;
/// Set in the leaf of a page with new content.
const WRITTEN: u32 = 1 << 31;

const TAKEN: usize = 8;
const SLICE_START: usize = TAKEN + 8 * 128;
const _: () = assert!(SLICE_START + 8 * SLICE as usize <= DATA);

/// Where a logical page is: on the path of `leaf`, or in the stash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) leaf: u32,
    /// Which of its copies is the present one, see [`version`].
    pub(super) version: u32,
}

impl Entry {
    pub(super) const NEVER: Self = Self {
        leaf: NOWHERE,
        version: 0,
    };

    pub(super) fn exists(self) -> bool {
        self.leaf != NOWHERE
    }
}

/// The version of a page that `step` took up. A step can take up the present
/// content of a page and new content of it that is not present yet. Every
/// copy that is not present is gone from the trees after as many steps as
/// there are leaves, long before the numbers start over. A page whose present
/// copy has the version that is next is left to the step after it.
pub(super) fn version(step: u64, written: bool) -> u32 {
    (step as u32) << 1 | u32::from(written)
}

/// Which attempt at a step wrote a page, and the version of a logical page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Origin {
    pub(super) stamp: [u8; 8],
    pub(super) version: u32,
}

impl Origin {
    pub(super) fn encode(self) -> [u8; 16] {
        let mut out = [0; 16];
        out[..8].copy_from_slice(&self.stamp);
        out[8..12].copy_from_slice(&self.version.to_le_bytes());
        out
    }

    pub(super) fn decode(bytes: &[u8; 16]) -> io::Result<Self> {
        if bytes[12..] != [0; 4] {
            return Err(corrupt("a container page has unknown fields"));
        }
        Ok(Self {
            stamp: bytes[..8].try_into().expect("eight bytes"),
            version: u32::from_le_bytes(bytes[8..12].try_into().expect("four bytes")),
        })
    }
}

/// A page that a step took up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Taken {
    pub(super) id: u32,
    pub(super) leaf: u32,
    /// With new content, which is the page's once its commit is complete.
    /// Without, it was read.
    pub(super) written: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Descriptor {
    /// The first step of a commit. New content of an earlier one that was not
    /// completed is nobody's.
    pub(super) begins: bool,
    /// The last step of a commit, which makes all its new content present.
    pub(super) completes: bool,
    pub(super) taken: Vec<Taken>,
    /// The part of the map that it is the step's turn to repeat, as of the
    /// end of the step.
    pub(super) slice: Vec<Entry>,
}

impl Descriptor {
    pub(super) fn encode(&self) -> Data {
        let mut data = Data::zeroed();
        data.0[0] = u8::from(self.begins) | u8::from(self.completes) << 1;
        data.0[4..8].copy_from_slice(&(self.taken.len() as u32).to_le_bytes());
        let mut put = |start: usize, pairs: &mut dyn Iterator<Item = (u32, u32)>| {
            for ((first, second), bytes) in pairs.zip(data.0[start..].as_chunks_mut::<8>().0) {
                bytes[..4].copy_from_slice(&first.to_le_bytes());
                bytes[4..].copy_from_slice(&second.to_le_bytes());
            }
        };
        let taken = self.taken.iter();
        put(
            TAKEN,
            &mut taken.map(|page| (page.id, page.leaf | (WRITTEN * u32::from(page.written)))),
        );
        let slice = self.slice.iter();
        put(
            SLICE_START,
            &mut slice.map(|entry| (entry.leaf, entry.version)),
        );
        data
    }

    /// The descriptor of `step` from its page.
    pub(super) fn decode(forest: &Forest, step: u64, data: &[u8; DATA]) -> io::Result<Self> {
        let pairs = |start: usize, count: usize| {
            let pairs = data[start..].as_chunks::<8>().0.iter().take(count);
            pairs.map(|bytes| {
                let word =
                    |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("a word"));
                (word(0), word(4))
            })
        };
        let count = u32::from_le_bytes(data[4..8].try_into().expect("four bytes"));
        let count = (count as usize).min(forest.accesses as usize);
        let slice = forest.slice(step);
        let descriptor = Self {
            begins: data[0] & 1 != 0,
            completes: data[0] & 2 != 0,
            taken: pairs(TAKEN, count)
                .map(|(id, leaf)| Taken {
                    id,
                    leaf: leaf & !WRITTEN,
                    written: leaf & WRITTEN != 0,
                })
                .collect(),
            slice: pairs(SLICE_START, (slice.end - slice.start) as usize)
                .map(|(leaf, version)| Entry { leaf, version })
                .collect(),
        };
        // What is not used is zero: a later format says more there.
        if descriptor.encode().0 != *data {
            return Err(corrupt("a container step has unknown fields"));
        }
        let leaves = forest.leaves();
        let known = |page: &Taken| u64::from(page.id) < forest.logical && page.leaf < leaves;
        let possible = |entry: &Entry| entry.leaf < leaves || *entry == Entry::NEVER;
        if !descriptor.taken.iter().all(known) || !descriptor.slice.iter().all(possible) {
            return Err(corrupt("contradictory container step"));
        }
        Ok(descriptor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{Layout, Need, Shape};

    fn forest() -> Forest {
        let need = Need {
            files: 30,
            chunks: 40,
        };
        let layout = Layout::Oblivious { batch_pages: 8 };
        let shape = Shape::for_need(layout, need, 64 * DATA as u64, None).unwrap();
        Forest::new(&shape, 8)
    }

    fn descriptor(forest: &Forest) -> Descriptor {
        let entry = |id: u64| match id % 3 {
            0 => Entry::NEVER,
            _ => Entry {
                leaf: id as u32 % forest.leaves(),
                version: 0x0a0b_0c00 + id as u32,
            },
        };
        Descriptor {
            begins: false,
            completes: true,
            taken: vec![
                Taken {
                    id: 0x0123,
                    leaf: 5,
                    written: true,
                },
                Taken {
                    id: 7,
                    leaf: 0x21,
                    written: false,
                },
            ],
            slice: forest.slice(3).map(entry).collect(),
        }
    }

    /// Container format 1. A change of these bytes is a change of the
    /// format and needs a new version.
    #[test]
    fn the_stored_descriptor_is_frozen() {
        let forest = forest();
        let data = descriptor(&forest).encode();
        let mut expected = [0; DATA];
        expected[0] = 2;
        expected[4] = 2;
        expected[8..16].copy_from_slice(&[0x23, 1, 0, 0, 5, 0, 0, 0x80]);
        expected[16..24].copy_from_slice(&[7, 0, 0, 0, 0x21, 0, 0, 0]);
        for (at, id) in forest.slice(3).enumerate() {
            let leaf = match id % 3 {
                0 => u32::MAX,
                _ => id as u32 % forest.leaves(),
            };
            let version = match id % 3 {
                0 => 0,
                _ => 0x0a0b_0c00 + id as u32,
            };
            let at = 1032 + 8 * at;
            expected[at..at + 4].copy_from_slice(&leaf.to_le_bytes());
            expected[at + 4..at + 8].copy_from_slice(&version.to_le_bytes());
        }
        assert!(data.0 == expected);
        let origin = Origin {
            stamp: *b"ABCDEFGH",
            version: 0x0102_0304,
        };
        assert_eq!(&origin.encode(), b"ABCDEFGH\x04\x03\x02\x01\0\0\0\0");
        assert_eq!(Origin::decode(&origin.encode()).unwrap(), origin);
        assert_eq!((version(9, false), version(9, true)), (18, 19));
        assert_eq!(version((1 << 33) + 9, true), 19);
    }

    #[test]
    fn contradictory_descriptors_are_refused() {
        let forest = forest();
        let good = descriptor(&forest);
        let decode = |data: &Data| Descriptor::decode(&forest, 3, &data.0);
        assert_eq!(decode(&good.encode()).unwrap(), good);
        let refused = |change: &dyn Fn(&mut Descriptor)| {
            let mut bad = good.clone();
            change(&mut bad);
            decode(&bad.encode()).unwrap_err();
        };
        refused(&|bad| bad.taken[0].id = forest.logical as u32);
        refused(&|bad| bad.taken[1].leaf = forest.leaves());
        refused(&|bad| bad.slice[4].leaf = forest.leaves());
        refused(&|bad| bad.slice[0].version = 1);
        refused(&|bad| bad.taken = vec![bad.taken[0]; forest.accesses as usize + 1]);
        for at in [0, 1, 1031, DATA - 1] {
            let mut data = good.encode();
            data.0[at] ^= 0x10;
            decode(&data).unwrap_err();
        }
        assert!(Origin::decode(&[1; 16]).is_err());
    }
}
