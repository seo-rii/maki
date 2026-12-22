//! [`FakeContainerKeys`] — container page encryption that is fast in debug
//! builds and no protection at all. What it authenticates is what the real
//! cipher does: the content, its position and its key.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use maki_backing::{ContainerKeys, PageCipher};

/// Keys derived from one number.
pub struct FakeContainerKeys(pub u64);

struct FakePageCipher(u64);

static NONCE: AtomicU64 = AtomicU64::new(1);

fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

impl FakePageCipher {
    /// Encrypt or decrypt `content` and return a tag over its plaintext.
    fn apply(&self, position: u64, nonce: &[u8], content: &mut [u8], sealing: bool) -> [u8; 16] {
        let nonce = u64::from_le_bytes(nonce[..8].try_into().unwrap());
        let seed = mix(self.0 ^ mix(position) ^ mix(nonce).rotate_left(17));
        let mut sum = [seed, !seed];
        for (at, chunk) in content.chunks_mut(8).enumerate() {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            let input = u64::from_le_bytes(word);
            let output = input ^ mix(seed.wrapping_add(at as u64));
            // A short last word: only the bytes that exist count.
            let plain = if sealing { input } else { output };
            let plain = plain & (u64::MAX >> (64 - 8 * chunk.len()));
            sum[0] = mix(sum[0] ^ plain);
            sum[1] = sum[1].rotate_left(9).wrapping_add(sum[0]);
            chunk.copy_from_slice(&output.to_le_bytes()[..chunk.len()]);
        }
        let mut tag = [0; 16];
        tag[..8].copy_from_slice(&mix(sum[0]).to_le_bytes());
        tag[8..].copy_from_slice(&mix(sum[1]).to_le_bytes());
        tag
    }
}

impl PageCipher for FakePageCipher {
    fn seal(&self, position: u64, page: &mut [u8]) -> io::Result<()> {
        let end = page.len() - 16;
        let nonce = mix(NONCE.fetch_add(1, Ordering::Relaxed));
        page[..8].copy_from_slice(&nonce.to_le_bytes());
        page[8..12].copy_from_slice(&(mix(nonce) as u32).to_le_bytes());
        let (nonce, rest) = page.split_at_mut(12);
        let tag = self.apply(position, nonce, &mut rest[..end - 12], true);
        page[end..].copy_from_slice(&tag);
        Ok(())
    }

    fn open(&self, position: u64, page: &mut [u8]) -> io::Result<()> {
        let end = page.len() - 16;
        let (nonce, rest) = page.split_at_mut(12);
        let tag = self.apply(position, nonce, &mut rest[..end - 12], false);
        // The last four bytes of the nonce follow from the others here, so
        // that damage to any byte of the page is found.
        let whole = u64::from_le_bytes(nonce[..8].try_into().unwrap());
        if page[end..] != tag || page[8..12] != (mix(whole) as u32).to_le_bytes() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "wrong tag"));
        }
        Ok(())
    }
}

impl ContainerKeys for FakeContainerKeys {
    fn root(&self) -> io::Result<Arc<dyn PageCipher>> {
        Ok(Arc::new(FakePageCipher(mix(self.0))))
    }

    fn pages(&self, container: &[u8; 16]) -> io::Result<Arc<dyn PageCipher>> {
        let id = u128::from_le_bytes(*container);
        Ok(Arc::new(FakePageCipher(mix(mix(self.0)
            ^ (id as u64)
            ^ ((id >> 64) as u64).rotate_left(7)))))
    }
}
