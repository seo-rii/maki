//! MAKI-015 (partial): decoded response allocations must be wiped on every
//! error path. JSON/base64 strings and transport-private buffers are outside
//! this regression's scope.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use super::*;

const PAYLOAD_LEN: usize = 257;
const OLD_DECODE_CAPACITY: usize = 258;
const FILL: u8 = 0xA5;

#[derive(Clone, Copy, Default, Debug)]
pub(super) struct Inspection {
    address: usize,
    sizes: [usize; 2],
    plain_allocations: bool,
    initialized_len: Option<usize>,
    pub(super) allocated: usize,
    pub(super) freed: usize,
    pub(super) all_zero: bool,
    plaintext_prefix: bool,
}

thread_local! {
    static INSPECTION: Cell<Option<Inspection>> = const { Cell::new(None) };
}

struct InspectDecodedAllocation;

// SAFETY: all operations delegate to System. Observed allocations are either
// initialized in alloc_zeroed or explicitly registered with a live byte slice.
// Only that initialized range is read before System.dealloc, never after freeing.
// The observer is thread-local and performs no allocation itself.
unsafe impl GlobalAlloc for InspectDecodedAllocation {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let selected = INSPECTION
            .try_with(|cell| {
                cell.get().is_some_and(|inspection| {
                    inspection.plain_allocations && inspection.sizes.contains(&layout.size())
                })
            })
            .unwrap_or(false);
        if selected {
            // Initialize the complete new allocation before Rust constructs
            // its String, permitting a defined pre-deallocation observation.
            unsafe { self.alloc_zeroed(layout) }
        } else {
            unsafe { System.alloc(layout) }
        }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            let _ = INSPECTION.try_with(|cell| {
                if let Some(mut inspection) = cell.get() {
                    if inspection.sizes.contains(&layout.size()) {
                        inspection.allocated += 1;
                        inspection.address = pointer as usize;
                        cell.set(Some(inspection));
                    }
                }
            });
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        let _ = INSPECTION.try_with(|cell| {
            if let Some(mut inspection) = cell.get() {
                if inspection.address == pointer as usize {
                    // SAFETY: this allocation remains live. Its registered byte
                    // slice, or its full zero-initialized capacity, is readable.
                    let initialized = inspection.initialized_len.unwrap_or(layout.size());
                    let bytes = unsafe { std::slice::from_raw_parts(pointer, initialized) };
                    inspection.all_zero &= bytes.iter().all(|byte| *byte == 0);
                    inspection.plaintext_prefix |= bytes.iter().take(64).all(|byte| *byte == FILL);
                    inspection.freed += 1;
                    inspection.address = 0;
                    cell.set(Some(inspection));
                }
            }
        });
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: InspectDecodedAllocation = InspectDecodedAllocation;

pub(super) struct Watch;

impl Watch {
    fn start() -> Self {
        Self::sizes([PAYLOAD_LEN, OLD_DECODE_CAPACITY])
    }

    pub(super) fn sizes(sizes: [usize; 2]) -> Self {
        INSPECTION.with(|cell| {
            assert!(cell
                .replace(Some(Inspection {
                    sizes,
                    all_zero: true,
                    ..Inspection::default()
                }))
                .is_none());
        });
        Self
    }

    pub(super) fn finish(self) -> Inspection {
        INSPECTION.with(|cell| cell.replace(None).unwrap())
    }

    pub(super) fn plain_sizes(sizes: [usize; 2]) -> Self {
        let watch = Self::sizes(sizes);
        INSPECTION.with(|cell| {
            let mut inspection = cell.get().unwrap();
            inspection.plain_allocations = true;
            cell.set(Some(inspection));
        });
        watch
    }

    pub(super) fn initialized(bytes: &[u8]) -> Self {
        let watch = Self::sizes([0, 0]);
        INSPECTION.with(|cell| {
            let mut inspection = cell.get().unwrap();
            inspection.address = bytes.as_ptr() as usize;
            inspection.initialized_len = Some(bytes.len());
            inspection.allocated = 1;
            cell.set(Some(inspection));
        });
        watch
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        INSPECTION.with(|cell| cell.set(None));
    }
}

pub(super) fn provider() -> WsCryptoProvider {
    WsCryptoProvider::new(WsProviderSpec {
        url: "ws://127.0.0.1:9/".into(),
        capabilities: CryptoCapabilities {
            provider_id: "decoded-response-test".into(),
            crypto_compatibility_id: "decoded-response-test".into(),
            supported_plaintext_sizes: vec![PAYLOAD_LEN as u32],
            max_ciphertext_size: PAYLOAD_LEN as u32,
            stateless: true,
            retry_safe: true,
            batch: maki_crypto::BatchCapability {
                supported: true,
                max_items: 8,
                max_bytes: 4096,
            },
            integrity: maki_crypto::Capability::Absent,
            context_binding: maki_crypto::Capability::Absent,
            replay_protection: maki_crypto::Capability::Absent,
        },
        timeout: Duration::from_secs(1),
        max_frame_bytes: 4096,
        tls: None,
    })
}

fn assert_released_and_wiped(inspection: Inspection) {
    assert_eq!(
        inspection.allocated, 1,
        "decoder allocation was not observed"
    );
    assert_eq!(inspection.freed, 1, "decoder allocation was not released");
    assert_eq!(inspection.address, 0);
    assert!(
        inspection.all_zero,
        "decoded plaintext survived: {inspection:?}"
    );
}

#[test]
fn later_item_failure_wipes_previously_decoded_plaintext() {
    let first = b64(&[FILL; PAYLOAD_LEN]);
    for later in [
        json!({"unit": 99, "data": "AA=="}),
        json!({"unit": 2}),
        json!({"unit": 2, "data": "!"}),
    ] {
        let response = json!({"items": [
            {"unit": 1, "data": first},
            later,
        ]});
        let response = response::parse(&response.to_string(), 2).unwrap();
        let watch = Watch::start();
        let result = response::decode(&response, &[(1, &[]), (2, &[])]);
        let inspection = watch.finish();
        assert!(matches!(result, Err(CryptoError::Contract(_))));
        assert_released_and_wiped(inspection);
    }
}

#[test]
fn invalid_base64_wipes_bytes_decoded_before_the_error() {
    let mut encoded = b64(&[FILL; PAYLOAD_LEN]).into_bytes();
    let invalid = encoded.len() - 12;
    encoded[invalid] = b'!';
    let encoded = String::from_utf8(encoded).unwrap();
    // Establish that this malformed input actually emits plaintext before
    // the pinned decoder detects the late invalid symbol.
    let mut partial = [0; OLD_DECODE_CAPACITY];
    assert!(base64::engine::general_purpose::STANDARD
        .decode_slice(&encoded, &mut partial)
        .is_err());
    assert_eq!(&partial[..64], &[FILL; 64]);
    let response = json!({"items": [{"unit": 1, "data": encoded}]});
    let response = response::parse(&response.to_string(), 1).unwrap();
    let watch = Watch::start();
    let result = response::decode(&response, &[(1, &[])]);
    let inspection = watch.finish();
    assert!(matches!(result, Err(CryptoError::Contract(_))));
    assert_released_and_wiped(inspection);
}

// These byte assertions work before and after the raw-output API is guarded,
// keeping the regression runnable against the original implementation.
trait PayloadBytes {
    fn bytes(&self) -> &[u8];
}

impl PayloadBytes for Vec<u8> {
    fn bytes(&self) -> &[u8] {
        self
    }
}

impl PayloadBytes for SecretBuffer {
    fn bytes(&self) -> &[u8] {
        self.expose()
    }
}

#[test]
fn valid_standard_padding_preserves_exact_payload_bytes_and_lengths() {
    for len in [0, 1, 2, 3, 4, 63, 64, 255, 256, 257, 258] {
        let expected: Vec<u8> = (0..len).map(|index| index as u8).collect();
        let response = json!({"items": [{"unit": 1, "data": b64(&expected)}]});
        let response = response::parse(&response.to_string(), 1).unwrap();
        let result = response::decode(&response, &[(1, &[])]).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].bytes(), expected, "decoded length {len}");
    }
}

#[test]
fn invalid_standard_alphabet_padding_and_trailing_bits_still_fail() {
    for encoded in [
        "=", "====", "AA=", "A===", "AA==AA==", "AA====", "AA======", "YQ", "YWI", "YQ==\n",
        "YQ-_", "YR==", "YWJ=", "💥",
    ] {
        assert!(base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .is_err());
        let response = json!({"items": [{"unit": 1, "data": encoded}]});
        let response = response::parse(&response.to_string(), 1).unwrap();
        assert!(
            matches!(
                response::decode(&response, &[(1, &[])]),
                Err(CryptoError::Contract(_))
            ),
            "invalid STANDARD input was accepted: {encoded:?}"
        );
    }
}

/// The base64 crate's error text names the offending symbol and its offset
/// ("Invalid symbol 45, offset 4."), and the payload of a decrypt response
/// is the unit's plaintext: a refusal carries a fixed message per cause
/// instead, so no payload symbol or position reaches the logs.
#[test]
fn a_base64_decode_failure_names_its_cause_without_the_payload() {
    let cases = [
        // base64url symbols: `-` is 45 at offset 4, `_` is 95 at offset 9.
        (
            "AAAA-AAAA_A=",
            "bad base64: a symbol outside the base64 alphabet, or misplaced padding",
        ),
        // `B` (66) leaves non-zero bits after the last decoded byte.
        (
            "AAB=",
            "bad base64: non-zero trailing bits in the last base64 symbol",
        ),
        // Padding (61) where a symbol must be.
        (
            "A=AA",
            "bad base64: a symbol outside the base64 alphabet, or misplaced padding",
        ),
    ];
    for (encoded, expected) in cases {
        let response = json!({"items": [{"unit": 1, "data": encoded}]});
        let response = response::parse(&response.to_string(), 1).unwrap();
        let message = match response::decode(&response, &[(1, &[])]) {
            Err(CryptoError::Contract(message)) => message,
            other => panic!("{encoded:?}: {other:?}"),
        };
        assert_eq!(message, expected, "{encoded:?}");
        for leak in ["offset", "45", "95", "66", "61", "symbol 4", "4."] {
            assert!(
                !message.contains(leak),
                "{encoded:?} names a payload byte or position: {message}"
            );
        }
    }
}

#[test]
fn items_beyond_the_kept_count_are_counted_and_refused() {
    let requested: [(u64, &[u8]); 2] = [(1, &[]), (2, &[])];
    let wire = r#"{"items":[{"unit":1,"data":"YQ=="},{"unit":2,"data":"Yg=="},{}]}"#;
    let response = response::parse(wire, 2).unwrap();
    let (length, kept) = response.get("items").unwrap().as_array().unwrap();
    assert_eq!((length, kept.len()), (3, 2));
    assert!(matches!(
        response::decode(&response, &requested),
        Err(CryptoError::Contract(message)) if message == "response has 3 item(s), expected 2"
    ));
    // A frame parsed while no registered request had this request's item
    // count cannot have been its answer: refuse it rather than lose items.
    let wire = r#"{"items":[{"unit":1,"data":"YQ=="},{"unit":2,"data":"Yg=="}]}"#;
    let response = response::parse(wire, 1).unwrap();
    assert!(matches!(
        response::decode(&response, &requested),
        Err(CryptoError::Contract(message))
            if message == "response arrived before its request was sent"
    ));
    let response = response::parse(wire, 2).unwrap();
    let output = response::decode(&response, &requested).unwrap();
    assert_eq!(output[0].expose(), b"a");
    assert_eq!(output[1].expose(), b"b");
}
