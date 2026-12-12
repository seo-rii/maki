//! Caller-side provider-contract enforcement (SPEC §44).
//!
//! Maki never trusts a provider's batch result shape. `CheckedProvider`
//! wraps any provider and verifies count, order, unit indices, and size
//! limits on every call; a violation is `CryptoError::Contract`
//! (ProviderFatal). It is never retried against the endpoint that sent it; in
//! an `EndpointSet` it charges that endpoint's breaker, and a retry-safe
//! request fails over to the other validated endpoints, failing only once
//! every one of them has broken the contract for it (R5-005).

use std::cmp::Ordering;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::OnceCell;
use zeroize::Zeroize;

use crate::error::CryptoError;
use crate::provider::{
    private::{SelfTestCaller, ValidationCaller},
    CryptoProvider,
};
use crate::types::{CiphertextUnit, CryptoCapabilities, CryptoContext, PlaintextUnit};

pub struct CheckedProvider {
    inner: Arc<dyn CryptoProvider>,
    caps: OnceCell<CryptoCapabilities>,
    /// The volume's unit size when known: every decrypted plaintext must
    /// be exactly this long, not merely a size the provider supports.
    unit_size: Option<u32>,
}

/// Bound the complete wrapper call, including synchronous work in its final poll.
pub(crate) async fn within_budget<T>(
    limit: Option<std::time::Duration>,
    operation: impl std::future::Future<Output = Result<T, CryptoError>>,
) -> Result<T, CryptoError> {
    let Some(limit) = limit else {
        return operation.await;
    };
    if limit.is_zero() {
        return Err(crate::endpoint::deadline_error());
    }
    let start = tokio::time::Instant::now();
    let observer = crate::endpoint::DispatchObserver::wrapper(start, limit);
    let result = match &observer {
        Some(caller) => {
            let observed = crate::endpoint::observe_dispatch(vec![caller.clone()], operation);
            tokio::time::timeout(limit, observed).await
        }
        None => tokio::time::timeout(limit, operation).await,
    };
    match result {
        Ok(output) if start.elapsed() < limit => output,
        _ => Err(
            observer.map_or_else(crate::endpoint::deadline_error, |caller| {
                caller.wrapper_expired()
            }),
        ),
    }
}

impl CheckedProvider {
    pub fn new(inner: Arc<dyn CryptoProvider>) -> Self {
        Self {
            inner,
            caps: OnceCell::new(),
            unit_size: None,
        }
    }

    /// Advertise and accept the volume's `unit_size`, and check that decrypted
    /// results have that same size. A provider declaring several sizes could otherwise
    /// return a shorter or longer unit that the engine would slice out of
    /// range or silently re-encrypt at the wrong length.
    pub fn pinned(inner: Arc<dyn CryptoProvider>, unit_size: u32) -> Self {
        Self {
            inner,
            caps: OnceCell::new(),
            unit_size: Some(unit_size),
        }
    }

    async fn caps(&self) -> Result<&CryptoCapabilities, CryptoError> {
        self.caps
            .get_or_try_init(|| async {
                let caps = self.inner.capabilities().await?;
                if self
                    .unit_size
                    .is_some_and(|size| !caps.supported_plaintext_sizes.contains(&size))
                {
                    return Err(CryptoError::Contract(
                        "provider does not support the pinned volume unit size".into(),
                    ));
                }
                Ok(caps)
            })
            .await
    }

    /// The checks every decrypt result passes, the self-test's probe included.
    fn checked_decrypt(
        &self,
        items: &[CiphertextUnit],
        out: Vec<PlaintextUnit>,
        caps: &CryptoCapabilities,
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        validate_decrypt_result(items, &out, caps)?;
        if let Some(unit_size) = self.unit_size {
            if let Some(pt) = out.iter().find(|pt| pt.data.len() != unit_size as usize) {
                return Err(CryptoError::Contract(format!(
                    "decrypt of unit {} returned {} bytes, volume unit size is {unit_size}",
                    pt.unit_index,
                    pt.data.len()
                )));
            }
        }
        Ok(out)
    }
}

/// An encrypt response is untrusted until the entire batch passes validation.
/// In particular, its purported ciphertext may still contain plaintext. Own all
/// returned buffers through validation, including earlier and extra items.
struct PendingEncryptResult(Vec<CiphertextUnit>);

impl Drop for PendingEncryptResult {
    fn drop(&mut self) {
        for unit in &mut self.0 {
            // Vec::zeroize also erases spare capacity: a provider may have
            // shortened its buffer after writing sensitive bytes into it.
            unit.data.zeroize();
        }
    }
}

/// Validate an owned encrypt response, erasing every payload on rejection.
/// Successful validation transfers the existing allocations without copying.
pub(crate) fn validate_owned_encrypt_result(
    provider: &dyn CryptoProvider,
    items: &[PlaintextUnit],
    out: Vec<CiphertextUnit>,
    caps: &CryptoCapabilities,
) -> Result<Vec<CiphertextUnit>, CryptoError> {
    let mut pending = PendingEncryptResult(out);
    check_encrypt_result(
        items,
        &pending.0,
        caps,
        !provider.checks_plaintext_echo(ValidationCaller),
    )?;
    Ok(std::mem::take(&mut pending.0))
}

/// Validate an encrypt result against its inputs and the provider contract.
/// This borrowed checker does not own or erase buffers. Internal response
/// owners use `validate_owned_encrypt_result` to guard rejection paths.
pub fn validate_encrypt_result(
    items: &[PlaintextUnit],
    out: &[CiphertextUnit],
    caps: &CryptoCapabilities,
) -> Result<(), CryptoError> {
    check_encrypt_result(items, out, caps, true)
}

fn check_encrypt_result(
    items: &[PlaintextUnit],
    out: &[CiphertextUnit],
    caps: &CryptoCapabilities,
    scan_plaintext: bool,
) -> Result<(), CryptoError> {
    if out.len() != items.len() {
        return Err(CryptoError::Contract(format!(
            "encrypt returned {} results for {} items",
            out.len(),
            items.len()
        )));
    }
    for (i, (item, ct)) in items.iter().zip(out.iter()).enumerate() {
        if ct.unit_index != item.unit_index {
            return Err(CryptoError::Contract(format!(
                "encrypt result {i} has unit_index {} but item has {}",
                ct.unit_index, item.unit_index
            )));
        }
        if ct.data.is_empty() {
            return Err(CryptoError::Contract(format!(
                "encrypt result {i} is empty"
            )));
        }
        if ct.data.len() > caps.max_ciphertext_size as usize {
            return Err(CryptoError::Contract(format!(
                "encrypt result {i} is {} bytes, exceeding max_ciphertext_size {}",
                ct.data.len(),
                caps.max_ciphertext_size
            )));
        }
        // A pass-through answer would be persisted as "ciphertext". Checked on
        // every call, not only by the attach self-test: an endpoint can start
        // echoing later (a stub backend behind a load balancer), and framing
        // (a nonce before it, a tag after it, or both, as an integrity-only
        // profile produces) must not hide the echo (BUG-105). A real cipher
        // reproduces a whole unit of plaintext with negligible probability.
        // The error charges the endpoint that answered.
        let plain = item.data.expose();
        if scan_plaintext
            && !plain.is_empty()
            && contains_plaintext(&ct.data, plain, |a, b| a.cmp(&b))
        {
            return Err(CryptoError::Contract(format!(
                "encrypt result {i} carries its plaintext: the provider is not encrypting"
            )));
        }
    }
    Ok(())
}

/// Validate a decrypt result against its inputs and the provider contract.
pub fn validate_decrypt_result(
    items: &[CiphertextUnit],
    out: &[PlaintextUnit],
    caps: &CryptoCapabilities,
) -> Result<(), CryptoError> {
    if out.len() != items.len() {
        return Err(CryptoError::Contract(format!(
            "decrypt returned {} results for {} items",
            out.len(),
            items.len()
        )));
    }
    for (i, (item, pt)) in items.iter().zip(out.iter()).enumerate() {
        if pt.unit_index != item.unit_index {
            return Err(CryptoError::Contract(format!(
                "decrypt result {i} has unit_index {} but item has {}",
                pt.unit_index, item.unit_index
            )));
        }
        if !caps.accepts_plaintext_size(pt.data.len()) {
            return Err(CryptoError::Contract(format!(
                "decrypt result {i} has unsupported plaintext size {}",
                pt.data.len()
            )));
        }
        // The decrypt side of the echo check above: on a length-preserving
        // profile without integrity, an endpoint that echoes its request
        // returns the stored ciphertext as a unit-sized "plaintext", which a
        // read would serve and a partial write re-encrypt. A real cipher has
        // a fixed point over a whole unit with negligible probability. The
        // error charges the endpoint that answered.
        if pt.data.expose() == item.data.as_slice() {
            return Err(CryptoError::Contract(format!(
                "decrypt result {i} is its ciphertext: the provider is not decrypting"
            )));
        }
    }
    Ok(())
}

#[async_trait]
impl CryptoProvider for CheckedProvider {
    fn checks_plaintext_echo(&self, _: ValidationCaller) -> bool {
        true
    }

    fn max_operation_time(&self) -> Option<std::time::Duration> {
        self.inner.max_operation_time()
    }

    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        let mut caps = self.caps().await?.clone();
        if let Some(size) = self.unit_size {
            caps.supported_plaintext_sizes = vec![size];
        }
        Ok(caps)
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        within_budget(self.max_operation_time(), async {
            let caps = self.caps().await?;
            if self
                .unit_size
                .is_some_and(|size| items.iter().any(|item| item.data.len() != size as usize))
            {
                return Err(CryptoError::NonRetryableRequest(
                    "plaintext does not match the volume unit size".into(),
                ));
            }
            let out = self.inner.encrypt_batch(context, items).await?;
            validate_owned_encrypt_result(self.inner.as_ref(), items, out, caps)
        })
        .await
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        within_budget(self.max_operation_time(), async {
            let caps = self.caps().await?;
            let out = self.inner.decrypt_batch(context, items).await?;
            self.checked_decrypt(items, out, caps)
        })
        .await
    }

    async fn decrypt_compatibility_probe(
        &self,
        caller: SelfTestCaller,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        within_budget(self.max_operation_time(), async {
            let caps = self.caps().await?;
            let out = self
                .inner
                .decrypt_compatibility_probe(caller, context, items)
                .await?;
            self.checked_decrypt(items, out, caps)
        })
        .await
    }
}

/// Bytes of the needle the prefilter compares at each alignment.
const PREFILTER_LENGTH: usize = 16;
/// The prefilter runs when the haystack is at most this much longer than the
/// needle.
const PREFILTER_MAX_EXTRA: usize = 256;

// Search for the plaintext without deriving any table from it. A failure
// table (KMP) or a shift table is a function of the unit's bytes that would
// sit in ordinary heap memory, neither page-locked under `secure-buffers` nor
// erased when freed; for a two-valued unit (an allocation bitmap) a KMP table
// reproduces the plaintext exactly. Crochemore-Perrin two-way matching needs
// only a critical factorization of the needle: its state is a few positions,
// in registers or on the stack like a cipher's own temporaries. It stays
// linear in the worst case (at most 2n + 5m comparisons for an n-byte
// haystack and an m-byte needle), so a provider cannot make the check
// quadratic with a periodic answer.
//
// Its preprocessing alone reads the whole needle twice, while the answers a
// cipher gives leave only a few alignments: one for a unit-sized ciphertext,
// a few dozen for a nonce and a tag around it. When there are at most
// `PREFILTER_MAX_EXTRA + 1`, the needle's first `PREFILTER_LENGTH` bytes are
// compared at each of them first, and the two-way search runs only if one
// matches: an occurrence starts with that prefix, so none is missed. For a
// real ciphertext the first byte usually differs already. The prefilter keeps
// no state either and adds at most `PREFILTER_LENGTH` comparisons per
// alignment to the linear bound.
//
// Byte comparisons are injectable so adversarial-work regressions measure
// the algorithm's actual work without depending on clocks or CPU speed.
fn contains_plaintext(
    haystack: &[u8],
    needle: &[u8],
    mut compare: impl FnMut(u8, u8) -> Ordering,
) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    if haystack.len() - needle.len() <= PREFILTER_MAX_EXTRA {
        let prefix = &needle[..needle.len().min(PREFILTER_LENGTH)];
        let first = (0..=haystack.len() - needle.len()).find(|&position| {
            prefix
                .iter()
                .zip(&haystack[position..])
                .all(|(&a, &b)| compare(a, b) == Ordering::Equal)
        });
        match first {
            None => return false,
            Some(_) if prefix.len() == needle.len() => return true,
            Some(_) => {}
        }
    }
    // The later of the maximal suffixes under the two byte orders splits
    // needle = u v at a critical position (Crochemore and Rytter, "Text
    // Algorithms", ch. 13), with `period` the period of v.
    let (less, less_period) = maximal_suffix(needle, Ordering::Less, &mut compare);
    let (greater, greater_period) = maximal_suffix(needle, Ordering::Greater, &mut compare);
    let (critical, period) = if less > greater {
        (less, less_period)
    } else {
        (greater, greater_period)
    };
    let mut equal = |a, b| compare(a, b) == Ordering::Equal;
    // When u is a suffix of v's first period, `period` is the needle's exact
    // period: after a mismatch in u the next attempt reuses the overlap
    // (`memory`). Otherwise max(|u|, |v|) + 1 is a shift that cannot skip an
    // occurrence, and nothing is remembered.
    let periodic = (0..critical).all(|i| equal(needle[i], needle[period + i]));
    let shift = if periodic {
        period
    } else {
        critical.max(needle.len() - critical) + 1
    };
    let mut position = 0;
    let mut memory = 0;
    'search: while position + needle.len() <= haystack.len() {
        // v from left to right, then u from right to left.
        for i in critical.max(memory)..needle.len() {
            if !equal(needle[i], haystack[position + i]) {
                position += i - critical + 1;
                memory = 0;
                continue 'search;
            }
        }
        for i in (memory..critical).rev() {
            if !equal(needle[i], haystack[position + i]) {
                position += shift;
                if periodic {
                    memory = needle.len() - period;
                }
                continue 'search;
            }
        }
        return true;
    }
    false
}

/// The start and period of the maximal suffix of `needle`: for the natural
/// byte order when `smaller` is `Less` (a byte comparing `Less` makes the
/// later suffix the smaller one), for the reversed order when it is
/// `Greater`. Fewer than 2m comparisons.
fn maximal_suffix(
    needle: &[u8],
    smaller: Ordering,
    compare: &mut impl FnMut(u8, u8) -> Ordering,
) -> (usize, usize) {
    let (mut left, mut right, mut offset, mut period) = (0, 1, 0, 1);
    while let Some(&byte) = needle.get(right + offset) {
        match compare(byte, needle[left + offset]) {
            Ordering::Equal if offset + 1 == period => {
                right += period;
                offset = 0;
            }
            Ordering::Equal => offset += 1,
            order if order == smaller => {
                right += offset + 1;
                offset = 0;
                period = right - left;
            }
            _ => {
                left = right;
                right += 1;
                offset = 0;
                period = 1;
            }
        }
    }
    (left, period)
}

#[cfg(test)]
mod substring_tests {
    use super::{contains_plaintext, PREFILTER_LENGTH, PREFILTER_MAX_EXTRA};

    fn search(haystack: &[u8], needle: &[u8]) -> bool {
        contains_plaintext(haystack, needle, |a, b| a.cmp(&b))
    }

    /// The search's answer and the number of byte comparisons it made.
    fn comparisons(haystack: &[u8], needle: &[u8]) -> (bool, usize) {
        let mut count = 0;
        let found = contains_plaintext(haystack, needle, |a, b| {
            count += 1;
            a.cmp(&b)
        });
        (found, count)
    }

    /// Linear work: two comparisons per haystack byte and five per needle
    /// byte cover preprocessing and every near match, plus the prefilter's
    /// at most `PREFILTER_LENGTH` comparisons per alignment where there are
    /// few alignments.
    fn bound(haystack: &[u8], needle: &[u8]) -> usize {
        2 * haystack.len() + 5 * needle.len() + prefilter_bound(haystack, needle)
    }

    fn prefilter_bound(haystack: &[u8], needle: &[u8]) -> usize {
        match haystack.len().checked_sub(needle.len()) {
            Some(extra) if extra <= PREFILTER_MAX_EXTRA => {
                needle.len().min(PREFILTER_LENGTH) * (extra + 1)
            }
            _ => 0,
        }
    }

    fn expected(haystack: &[u8], needle: &[u8]) -> bool {
        needle.is_empty()
            || haystack
                .windows(needle.len())
                .any(|window| window == needle)
    }

    /// Every string of `length` letters drawn from `0..letters`.
    fn strings(letters: usize, length: usize) -> Vec<Vec<u8>> {
        (0..letters.pow(length as u32))
            .map(|mut n| {
                (0..length)
                    .map(|_| {
                        let letter = (n % letters) as u8;
                        n /= letters;
                        letter
                    })
                    .collect()
            })
            .collect()
    }

    /// xorshift64: deterministic and dependency-free.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % bound as u64) as usize
        }
    }

    #[test]
    fn f03_search_matches_slice_windows_exhaustively() {
        for haystack_length in 0..=8 {
            for bits in 0..1usize << haystack_length {
                let haystack: Vec<_> = (0..haystack_length)
                    .map(|i| ((bits >> i) & 1) as u8)
                    .collect();
                for needle_length in 0..=5 {
                    for bits in 0..1usize << needle_length {
                        let needle: Vec<_> = (0..needle_length)
                            .map(|i| ((bits >> i) & 1) as u8)
                            .collect();
                        assert_eq!(search(&haystack, &needle), expected(&haystack, &needle));
                    }
                }
            }
        }
    }

    #[test]
    fn search_matches_slice_windows_over_three_letters_exhaustively() {
        let needles: Vec<_> = (0..=5).flat_map(|length| strings(3, length)).collect();
        for haystack in (0..=7).flat_map(|length| strings(3, length)) {
            for needle in &needles {
                assert_eq!(
                    search(&haystack, needle),
                    expected(&haystack, needle),
                    "{needle:?} in {haystack:?}"
                );
            }
        }
    }

    #[test]
    fn search_matches_slice_windows_for_periodic_and_planted_needles() {
        // Periodic needles, exact or with one changed byte, planted whole or
        // nearly whole in periodic or random text: the cases where a search
        // that shifts too far or remembers too much would miss an echo.
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for _ in 0..20_000 {
            let letters = 2 + rng.below(3);
            let root: Vec<u8> = (0..1 + rng.below(6))
                .map(|_| rng.below(letters) as u8)
                .collect();
            let needle_length = 1 + rng.below(48);
            let mut needle: Vec<u8> = root.iter().copied().cycle().take(needle_length).collect();
            if rng.below(2) == 0 {
                needle[rng.below(needle_length)] = rng.below(letters) as u8;
            }
            let haystack_length = rng.below(2 * needle_length + 32);
            let mut haystack: Vec<u8> = if rng.below(2) == 0 {
                let skip = rng.below(root.len());
                root.iter()
                    .copied()
                    .cycle()
                    .skip(skip)
                    .take(haystack_length)
                    .collect()
            } else {
                (0..haystack_length)
                    .map(|_| rng.below(letters) as u8)
                    .collect()
            };
            if haystack_length >= needle_length && rng.below(3) != 0 {
                let at = rng.below(haystack_length - needle_length + 1);
                haystack[at..at + needle_length].copy_from_slice(&needle);
                if rng.below(2) == 0 {
                    haystack[at + rng.below(needle_length)] = rng.below(letters) as u8;
                }
            }
            let (found, count) = comparisons(&haystack, &needle);
            assert_eq!(
                found,
                expected(&haystack, &needle),
                "{needle:?} in {haystack:?}"
            );
            assert!(
                count <= bound(&haystack, &needle),
                "{count} comparisons for {needle:?} in {haystack:?}"
            );
        }
    }

    fn assert_linear(haystack: &[u8], needle: &[u8], case: &str) {
        let (found, count) = comparisons(haystack, needle);
        assert_eq!(
            found,
            expected(haystack, needle),
            "{case}, needle length {}",
            needle.len()
        );
        assert!(
            count <= bound(haystack, needle),
            "{case}: {count} comparisons for a {}-byte needle in {} bytes",
            needle.len(),
            haystack.len()
        );
    }

    #[test]
    fn f03_repeated_prefix_near_matches_have_linear_comparison_cost() {
        for length in [64, 256, 1024] {
            let haystack = vec![b'a'; length * 8];
            let mut needle = vec![b'a'; length];
            needle[length - 1] = b'b';
            assert_linear(&haystack, &needle, "a^(m-1) b in a^n");
        }
    }

    #[test]
    fn f03_periodic_near_matches_have_linear_comparison_cost() {
        let haystack: Vec<_> = b"abab".iter().copied().cycle().take(8192).collect();
        let mut needle: Vec<_> = b"abab".iter().copied().cycle().take(1024).collect();
        needle[1023] = b'c';
        assert_linear(&haystack, &needle, "(ab)^k c in (ab)^n");
    }

    /// The Fibonacci word: aperiodic, yet every prefix has long borders.
    fn fibonacci(length: usize) -> Vec<u8> {
        let (mut previous, mut word) = (vec![b'b'], vec![b'a']);
        while word.len() < length {
            let next = [&word[..], &previous[..]].concat();
            previous = std::mem::replace(&mut word, next);
        }
        word.truncate(length);
        word
    }

    #[test]
    fn adversarial_near_matches_have_linear_comparison_cost() {
        let flip = |mut bytes: Vec<u8>, at: usize| {
            bytes[at] = if bytes[at] == b'a' { b'b' } else { b'a' };
            bytes
        };
        for length in [64, 256, 1024, 4096] {
            let n = length * 8;
            let a = |count: usize| vec![b'a'; count];
            let run = |count: usize, period: usize| -> Vec<u8> {
                (0..count)
                    .map(|i| if i % period == period - 1 { b'b' } else { b'a' })
                    .collect()
            };
            let cases: [(&str, Vec<u8>, Vec<u8>); 8] = [
                ("b a^(m-1) in a^n", flip(a(length), 0), a(n)),
                (
                    "a^(m/2) b a^(m/2-1) in a^n",
                    flip(a(length), length / 2),
                    a(n),
                ),
                ("a^m in (a^(m-1) b)^*", a(length), run(n, length)),
                (
                    "(aaab)^k, last flipped, in (aaab)^*",
                    flip(run(length, 4), length - 1),
                    run(n, 4),
                ),
                (
                    "Fibonacci prefix, last flipped, in the Fibonacci word",
                    flip(fibonacci(length), length - 1),
                    fibonacci(n),
                ),
                (
                    "Fibonacci prefix, first flipped, in the Fibonacci word",
                    flip(fibonacci(length), 0),
                    fibonacci(n),
                ),
                (
                    "a^(m-1) b at the end of a^n",
                    flip(a(length), length - 1),
                    flip(a(n), n - 1),
                ),
                (
                    "Fibonacci prefix at the end of a near copy",
                    fibonacci(length),
                    [
                        flip(fibonacci(n - length), n - length - 1),
                        fibonacci(length),
                    ]
                    .concat(),
                ),
            ];
            for (case, needle, haystack) in &cases {
                assert_linear(haystack, needle, case);
            }
        }
    }

    /// The shapes local and remote ciphers produce: a unit-sized ciphertext
    /// (XTS) or one framed by a nonce and a tag, so only a few alignments
    /// are possible. Their check must cost a few comparisons per alignment,
    /// not a preprocessing pass over the whole unit.
    #[test]
    fn a_ciphertext_with_few_alignments_is_checked_in_a_few_comparisons_per_alignment() {
        let mut rng = Rng(0xD1B5_4A32_D192_ED03);
        let random = |rng: &mut Rng, length: usize| -> Vec<u8> {
            (0..length).map(|_| rng.below(256) as u8).collect()
        };
        for overhead in [0, 16, 28, 60, PREFILTER_MAX_EXTRA] {
            let needles = [
                ("random", random(&mut rng, 4096)),
                ("all-zero", vec![0; 4096]),
                ("all-ones", vec![0xFF; 4096]),
            ];
            for (case, needle) in &needles {
                let haystack = random(&mut rng, 4096 + overhead);
                let (found, count) = comparisons(&haystack, needle);
                assert!(!found, "{case} unit found in a random ciphertext");
                assert!(
                    count <= PREFILTER_LENGTH * (overhead + 1),
                    "{case} unit, {overhead} bytes of framing: {count} comparisons"
                );
            }
        }
    }

    /// An echo is still found when the prefilter matches, wherever the
    /// framing puts it, and a prefix match alone is not an echo.
    #[test]
    fn a_framed_echo_is_found_and_a_matching_prefix_alone_is_not() {
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        let needle: Vec<u8> = (0..4096).map(|_| rng.below(256) as u8).collect();
        for overhead in [
            0,
            1,
            12,
            28,
            60,
            PREFILTER_MAX_EXTRA,
            PREFILTER_MAX_EXTRA + 1,
        ] {
            for at in [0, overhead / 2, overhead] {
                let mut haystack: Vec<u8> =
                    (0..4096 + overhead).map(|_| rng.below(256) as u8).collect();
                haystack[at..at + 4096].copy_from_slice(&needle);
                assert_linear(&haystack, &needle, "framed echo");
                let last = at + 4095;
                haystack[last] ^= 1;
                assert_linear(&haystack, &needle, "echo with its last byte changed");
            }
        }
    }
}
