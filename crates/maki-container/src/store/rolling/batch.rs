//! What a batch says about itself.
//!
//! Every page of a batch names it: the batch's number is the page's
//! sequence, and its origin tells which attempt wrote it and which part of
//! a commit it is. The descriptor adds what must be known to find pages
//! again: the logical pages of the new content, and a slice of the map.
//! Integers are little-endian.

use std::io;

use crate::page::{corrupt, Data, DATA};

use super::cycle::{Cycle, NOWHERE, SLICE};

const NEW: usize = 32;
const SLICE_START: usize = DATA - 4 * SLICE as usize;
const _: () = assert!(NEW + 4 * 64 <= SLICE_START);

/// Which attempt at which part of a commit wrote a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Origin {
    /// Random, so that the pages of an interrupted attempt are never taken
    /// for those of its repetition at the same places.
    pub(super) stamp: [u8; 8],
    /// The batch's place in its commit, which has `batches` of them.
    pub(super) index: u32,
    pub(super) batches: u32,
}

impl Origin {
    pub(super) fn encode(self) -> [u8; 16] {
        let mut out = [0; 16];
        out[..8].copy_from_slice(&self.stamp);
        out[8..12].copy_from_slice(&self.index.to_le_bytes());
        out[12..].copy_from_slice(&self.batches.to_le_bytes());
        out
    }

    pub(super) fn decode(bytes: &[u8; 16]) -> io::Result<Self> {
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("a word"));
        let origin = Self {
            stamp: bytes[..8].try_into().expect("eight bytes"),
            index: word(8),
            batches: word(12),
        };
        if origin.index >= origin.batches {
            return Err(corrupt("contradictory container batch"));
        }
        Ok(origin)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Descriptor {
    pub(super) origin: Origin,
    /// The commit the batch belongs to.
    pub(super) commit: u64,
    /// The logical page of each new page; [`NOWHERE`] for a dummy.
    pub(super) new: Vec<u32>,
    /// Where the pages of the batch's slice were before the batch, and
    /// before its own commit. `None` when the descriptor was damaged and the
    /// rest was taken from the batch's other pages.
    pub(super) slice: Option<Vec<u32>>,
}

impl Descriptor {
    pub(super) fn encode(&self) -> Data {
        let mut data = Data::zeroed();
        data.0[..8].copy_from_slice(&self.commit.to_le_bytes());
        let mut put = |start: usize, words: &[u32]| {
            for (word, bytes) in words.iter().zip(data.0[start..].as_chunks_mut::<4>().0) {
                *bytes = word.to_le_bytes();
            }
        };
        put(NEW, &self.new);
        put(SLICE_START, self.slice.as_deref().unwrap_or_default());
        data
    }

    /// The descriptor of `batch` from its page.
    pub(super) fn decode(
        cycle: &Cycle,
        batch: u64,
        origin: Origin,
        data: &[u8; DATA],
    ) -> io::Result<Self> {
        let words = |start: usize, count: usize| -> Vec<u32> {
            let bytes = &data[start..start + 4 * count];
            let words = bytes.as_chunks::<4>().0.iter();
            words.map(|bytes| u32::from_le_bytes(*bytes)).collect()
        };
        let slice = cycle.slice(batch);
        let descriptor = Self {
            origin,
            commit: u64::from_le_bytes(data[..8].try_into().expect("eight bytes")),
            new: words(NEW, cycle.batch as usize),
            slice: Some(words(SLICE_START, (slice.end - slice.start) as usize)),
        };
        // What is not used is zero: a later format says more there.
        if descriptor.encode().0 != *data {
            return Err(corrupt("a container batch has unknown fields"));
        }
        descriptor.check(cycle)?;
        Ok(descriptor)
    }

    pub(super) fn check(&self, cycle: &Cycle) -> io::Result<()> {
        let below = |limit: u64| move |word: &u32| *word == NOWHERE || u64::from(*word) < limit;
        let slice = self.slice.as_deref().unwrap_or_default();
        if self.commit == 0
            || u64::from(self.origin.batches) > cycle.commit
            || !self.new.iter().all(below(cycle.logical))
            || !slice.iter().all(below(cycle.slots()))
        {
            return Err(corrupt("contradictory container batch"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{Layout, Shape};

    fn cycle() -> Cycle {
        let layout = Layout::WriteOblivious { batch_pages: 8 };
        Cycle::new(&Shape::divide(layout, 4096, 64, 30).unwrap(), 8)
    }

    fn descriptor(cycle: &Cycle) -> Descriptor {
        let slice = cycle.slice(1);
        Descriptor {
            origin: Origin {
                stamp: *b"ABCDEFGH",
                index: 2,
                batches: 3,
            },
            commit: 0x0102_0304_0506_0708,
            new: vec![5, 6, 0x0304, NOWHERE, NOWHERE, NOWHERE, NOWHERE, NOWHERE],
            slice: Some((0..(slice.end - slice.start) as u32).collect()),
        }
    }

    /// Container format 1, layout 2. A change of these bytes is a change of
    /// the format and needs a new version.
    #[test]
    fn the_stored_descriptor_is_frozen() {
        let cycle = cycle();
        assert_eq!((cycle.logical, cycle.slices), (1730, 2));
        let descriptor = descriptor(&cycle);
        let mut expected = vec![8, 7, 6, 5, 4, 3, 2, 1];
        expected.resize(32, 0);
        expected.extend_from_slice(&[5, 0, 0, 0, 6, 0, 0, 0, 4, 3, 0, 0]);
        expected.resize(32 + 8 * 4, 0xff);
        expected.resize(432, 0);
        for entry in 0..830u32 {
            expected.extend_from_slice(&entry.to_le_bytes());
        }
        expected.resize(DATA, 0);
        let encoded = descriptor.encode();
        assert!(encoded.0[..] == expected);
        let origin = descriptor.origin.encode();
        assert_eq!(&origin, b"ABCDEFGH\x02\0\0\0\x03\0\0\0");
        let decoded = Origin::decode(&origin).unwrap();
        let decoded = Descriptor::decode(&cycle, 1, decoded, &encoded.0).unwrap();
        assert_eq!(decoded, descriptor);
    }

    #[test]
    fn a_contradictory_descriptor_is_refused() {
        let cycle = cycle();
        let whole = descriptor(&cycle);
        assert!(whole.check(&cycle).is_ok());
        let changes: [fn(&Cycle, &mut Descriptor); 4] = [
            |_, bad| bad.commit = 0,
            |cycle, bad| bad.origin.batches = cycle.commit as u32 + 1,
            |cycle, bad| bad.new[1] = cycle.logical as u32,
            |cycle, bad| bad.slice.as_mut().unwrap()[7] = cycle.slots() as u32,
        ];
        for change in changes {
            let mut bad = whole.clone();
            change(&cycle, &mut bad);
            assert!(bad.check(&cycle).is_err(), "{bad:?}");
            assert!(Descriptor::decode(&cycle, 1, bad.origin, &bad.encode().0).is_err());
        }
        // Beside the fields, and after the last entry of a short slice.
        for at in [8, 31, 64, 431, DATA - 1] {
            let mut data = whole.encode();
            data.0[at] = 1;
            let error = Descriptor::decode(&cycle, 1, whole.origin, &data.0).unwrap_err();
            assert!(error.to_string().contains("unknown fields"), "{at}");
        }
        assert!(Origin::decode(b"ABCDEFGH\x03\0\0\0\x03\0\0\0").is_err());
    }
}
