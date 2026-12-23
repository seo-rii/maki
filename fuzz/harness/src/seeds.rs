//! The committed seed corpus: what `fuzz/seeds/<target>/` holds.
//!
//! The valid inputs are the code's own encodings (a Maki encoder's output,
//! or, where Maki has no encoder because the bytes come from another
//! program, the bytes that program sends). Around them are a few inputs cut
//! short or changed. A seed's name says what its target must do with it:
//! `valid-*` is accepted, `refused-*` is refused, and a `noise-*` input
//! (a valid one with bytes changed at random) only must not crash.
//!
//! The generator is deterministic. `MAKI_FUZZ_WRITE_SEEDS=1 cargo test -p
//! maki-fuzz-harness --test review_fuzz_corpus` writes its output to
//! `fuzz/seeds`; without the variable that test checks that the committed
//! files hold it.

use maki_format::ab::AbRecord;
use maki_format::allocation::AllocationMap;
use maki_format::canary::{canary_plaintext, KeyCanary, CANARY_UNIT_INDEX};
use maki_format::catalog::ShardCatalog;
use maki_format::checkpoint::CheckpointState;
use maki_format::config::MAX_GRPC_METHOD_PATH_BYTES;
use maki_format::durable_proof::DurableProof;
use maki_format::geometry::Geometry;
use maki_format::journal::{
    encode_record, DurableMark, JournalRecord, SegmentHeader, MAX_PAYLOAD, RECORD_HEADER_SIZE,
};
use maki_format::slot::SlotHeader;
use maki_format::superblock::{MetadataEnvelope, Superblock, VolumeSuperblock};
use uuid::Uuid;

/// One seed: its target, its file name and its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seed {
    pub target: &'static str,
    pub name: String,
    pub bytes: Vec<u8>,
}

/// What a target must do with a seed, by the seed's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    Accepted,
    Refused,
    Either,
}

impl Expect {
    /// The expectation a seed's file name states; `None` for a name that
    /// states none.
    pub fn of(name: &str) -> Option<Self> {
        if name.starts_with("valid-") {
            Some(Self::Accepted)
        } else if name.starts_with("refused-") {
            Some(Self::Refused)
        } else if name.starts_with("noise-") {
            Some(Self::Either)
        } else {
            None
        }
    }
}

/// Targets whose committed seeds are in a little-endian host's byte order:
/// the kernel's netlink answers are in the host's. On a big-endian host the
/// generator writes none of them, the committed files are not compared with
/// its output, and the replay runs its own seeds, in that host's byte
/// order, instead.
pub const LITTLE_ENDIAN: [&str; 1] = ["nbd_netlink"];

/// Every seed, in a fixed order.
pub fn all() -> Vec<Seed> {
    let mut seeds = Vec::new();
    let mut add = |target: &'static str, found: Vec<(String, Vec<u8>)>| {
        seeds.extend(found.into_iter().map(|(name, bytes)| Seed {
            target,
            name,
            bytes,
        }));
    };
    add("format_decoders", format_decoders());
    add("format_records", format_records());
    add("journal_scan", journal_scan());
    add("config_parse", config_parse());
    add("endpoint_url", endpoint_url());
    add("probe_parsers", probe_parsers());
    // The helper's code is Linux's. The netlink seeds are in the host's
    // byte order: only a little-endian host's are committed
    // (`LITTLE_ENDIAN`).
    #[cfg(target_os = "linux")]
    add("nbd_handshake", crate::nbd::handshake_seeds());
    #[cfg(target_os = "linux")]
    add("nbd_netlink", crate::nbd::netlink_seeds());
    add("backing_records", maki_backing::fuzzing::seeds());
    add("witness_rpc", maki_witness::fuzzing::rpc_seeds());
    add("witness_etcd", maki_witness::fuzzing::etcd_seeds());
    add("http_response", maki_crypto_http::fuzzing::seeds());
    add(
        "websocket_response",
        maki_crypto_websocket::fuzzing::seeds(),
    );
    add(
        "websocket_frames",
        maki_crypto_websocket::fuzzing::frame_seeds(),
    );
    add("grpc_response", maki_crypto_grpc::fuzzing::seeds());
    #[cfg(target_os = "linux")]
    add("helper_reports", crate::nbd::report_seeds());
    #[cfg(target_os = "linux")]
    add("helper_sysfs", crate::nbd::sysfs_seeds());
    seeds
}

/// xorshift64*: reproducible noise.
pub(crate) struct Noise(u64);

impl Noise {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub(crate) fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }

    /// `bytes` with one to four bytes changed, past the first `keep`.
    pub(crate) fn changed(&mut self, bytes: &[u8], keep: usize) -> Vec<u8> {
        let mut changed = bytes.to_vec();
        if changed.len() > keep {
            for _ in 0..1 + self.below(4) {
                let at = keep + self.below(changed.len() - keep);
                changed[at] ^= 1 + (self.next() % 255) as u8;
            }
        }
        changed
    }
}

/// `prefix` followed by `body`.
pub(crate) fn framed(prefix: &[u8], body: &[u8]) -> Vec<u8> {
    [prefix, body].concat()
}

const VOLUME: Uuid = Uuid::from_u128(0x4d41_4b49_0000_4000_8000_0000_0000_f00d);

fn superblock() -> Superblock {
    Superblock {
        generation: 3,
        volume_uuid: VOLUME,
        provider_type: "remote-http".into(),
        crypto_compatibility_id: "vendor-v1".into(),
        key_identity: "key".into(),
        geometry: Geometry::compute(4096, 4096, 512, 4384, 1 << 30, 64 << 20)
            .expect("the sample geometry"),
        format_version: 1,
        created_unix: 1_700_000_000,
    }
}

/// Each record `format_decoders` and `format_records` select, by its
/// selector byte: its name and its encoding.
fn records() -> Vec<(u8, &'static str, Vec<u8>)> {
    let mut map = AllocationMap::new(4096);
    map.set(1, true);
    map.set(4000, true);
    let mut catalog = ShardCatalog::new();
    catalog.insert(0);
    catalog.insert(5);
    let mut checkpoint = CheckpointState::default();
    checkpoint.checkpoint_sequence = 77;
    let proof = DurableProof {
        generation: 4,
        volume_uuid: VOLUME,
        durable_sequence: 120,
        segment_index: 2,
        durable_size: 8240,
    };
    vec![
        (0, "superblock", superblock().encode()),
        (
            1,
            "segment-header",
            SegmentHeader {
                segment_index: 7,
                volume_uuid: VOLUME,
                base_sequence: 99,
            }
            .encode(),
        ),
        (
            2,
            "durable-mark",
            DurableMark {
                segment_index: 7,
                durable_size: 12345,
            }
            .encode()
            .to_vec(),
        ),
        (
            3,
            "key-canary",
            KeyCanary {
                generation: 1,
                volume_uuid: VOLUME,
                unit_index: CANARY_UNIT_INDEX,
                ciphertext: canary_plaintext(&VOLUME, 128),
            }
            .encode(),
        ),
        (
            4,
            "slot-header",
            SlotHeader {
                unit_index: 42,
                write_sequence: 1000,
                ciphertext_len: 4384,
                flags: 0,
                ciphertext_crc: 0xDEAD_BEEF,
            }
            .encode()
            .to_vec(),
        ),
        (5, "allocation-map", AbRecord::encode(&map)),
        (6, "shard-catalog", AbRecord::encode(&catalog)),
        (7, "checkpoint-state", AbRecord::encode(&checkpoint)),
        (8, "durable-proof", AbRecord::encode(&proof)),
        (
            9,
            "volume-superblock",
            VolumeSuperblock {
                superblock: superblock(),
                metadata_envelope: MetadataEnvelope::V3,
            }
            .encode(),
        ),
    ]
}

/// Raw images: a flipped byte is caught by the record's CRC-32.
fn format_decoders() -> Vec<(String, Vec<u8>)> {
    let mut noise = Noise::new(0xdec0_de00);
    let mut seeds = Vec::new();
    for (selector, name, image) in records() {
        let mut flipped = image.clone();
        let at = noise.below(flipped.len());
        flipped[at] ^= 0x10;
        seeds.push((format!("valid-{name}"), framed(&[selector], &image)));
        seeds.push((
            format!("refused-{name}-bit-flip"),
            framed(&[selector], &flipped),
        ));
        seeds.push((
            format!("refused-{name}-truncated"),
            framed(&[selector], &image[..image.len() / 2]),
        ));
    }
    seeds
}

/// The same images; this target repairs the CRC-32, so a changed byte may
/// be accepted.
fn format_records() -> Vec<(String, Vec<u8>)> {
    let mut noise = Noise::new(0x5eed_0f0f);
    let mut seeds = Vec::new();
    for (selector, name, image) in records() {
        seeds.push((format!("valid-{name}"), framed(&[selector], &image)));
        seeds.push((
            format!("noise-{name}"),
            framed(&[selector], &noise.changed(&image, 0)),
        ));
        seeds.push((
            format!("refused-{name}-truncated"),
            framed(&[selector], &image[..image.len() / 2]),
        ));
    }
    seeds
}

/// A segment body of records `first..first + count`.
fn journal_records(first: u64, count: u64) -> (Vec<u8>, Vec<usize>) {
    let mut body = Vec::new();
    let mut ends = Vec::new();
    for sequence in first..first + count {
        body.extend(
            encode_record(&JournalRecord {
                sequence,
                unit_index: sequence * 3,
                payload: (0..40 + sequence as usize).map(|i| i as u8).collect(),
            })
            .expect("a sample journal record"),
        );
        ends.push(body.len());
    }
    (body, ends)
}

/// A record of `payload_len` bytes at `sequence`, which `encode_record`
/// refuses to write at `u64::MAX`: the target repairs its CRCs.
fn raw_record(sequence: u64, unit: u64, payload_len: usize) -> Vec<u8> {
    let mut record = encode_record(&JournalRecord {
        sequence: 0,
        unit_index: unit,
        payload: (0..payload_len).map(|i| (i % 251) as u8).collect(),
    })
    .expect("a sample journal record");
    record[4..12].copy_from_slice(&sequence.to_le_bytes());
    record
}

fn journal_scan() -> Vec<(String, Vec<u8>)> {
    use crate::journal::{
        repair_records, Input, REPAIR_ALL, REQUIRED_BOUNDARY, SCANNER_READ_CHUNK,
    };

    let (body, ends) = journal_records(10, 3);
    let input = |body: &[u8]| Input::new(10, body.to_vec());
    let durable = |body: &[u8], durable: usize| Input {
        durable: durable as u32,
        ..input(body)
    };
    let mut zero_tail = body.clone();
    zero_tail.extend_from_slice(&[0; 64]);
    let mut damaged = body.clone();
    damaged[ends[0] + 40] ^= 0x01;
    let (gap, _) = journal_records(13, 1);
    let mut noise = Noise::new(0x0005_ca75);
    let boundary = |sequence: u64, durable_end: usize, back: u8| Input {
        flags: 1 | REQUIRED_BOUNDARY,
        boundary_record: (sequence - 10) as u8,
        boundary_back: back,
        ..durable(&body, durable_end)
    };
    // The sample records name units 30, 33 and 36 and carry 50 to 52 bytes.
    let mut oversized = body.clone();
    oversized.extend(raw_record(13, 0, 600));
    let mut beyond_cap = raw_record(10, 0, 0);
    beyond_cap[20..24].copy_from_slice(&(MAX_PAYLOAD + 1).to_le_bytes());
    let header_crc = crc32fast::hash(&beyond_cap[..28]);
    beyond_cap[28..32].copy_from_slice(&header_crc.to_le_bytes());
    let at_maximum = |body: Vec<u8>| Input {
        repair: REPAIR_ALL,
        ..Input::new(u64::MAX, body)
    };
    // One payload one byte longer than the scanner's read chunk, under a
    // geometry that allows it.
    let mut long = raw_record(10, 1, SCANNER_READ_CHUNK + 1);
    repair_records(&mut long, REPAIR_ALL);
    let long_input = |body: &[u8]| Input {
        flags: 2,
        repair: REPAIR_ALL,
        ..Input::new(10, body.to_vec())
    };
    let mut long_damaged = long.clone();
    long_damaged[RECORD_HEADER_SIZE + SCANNER_READ_CHUNK] ^= 0x01;
    let inputs = vec![
        ("valid-three-records", input(&body)),
        ("valid-three-records-durable", durable(&body, body.len())),
        (
            "valid-three-records-checkpointed",
            Input {
                checkpoint: 2,
                ..input(&body)
            },
        ),
        ("valid-zero-tail", input(&zero_tail)),
        ("refused-torn-tail", input(&body[..ends[2] - 5])),
        (
            "refused-damage-in-durable-prefix",
            durable(&damaged, damaged.len()),
        ),
        (
            "refused-sequence-gap",
            input(&[&body[..ends[1]], gap.as_slice()].concat()),
        ),
        ("valid-required-boundary", boundary(11, ends[1], 0)),
        (
            "valid-required-boundary-before-the-mark",
            boundary(11, ends[2], (ends[2] - ends[1]) as u8),
        ),
        (
            "refused-required-boundary-misplaced",
            boundary(11, ends[2], 0),
        ),
        (
            "refused-required-boundary-missing",
            boundary(15, ends[2], 0),
        ),
        (
            "refused-unit-beyond-the-device",
            Input {
                units: 30 - 1,
                ..input(&body)
            },
        ),
        (
            "refused-payload-beyond-the-ciphertext-size",
            Input {
                flags: 0,
                repair: REPAIR_ALL,
                ..input(&oversized)
            },
        ),
        ("refused-payload-length-beyond-the-cap", input(&beyond_cap)),
        (
            "refused-sequence-at-the-maximum",
            at_maximum(raw_record(u64::MAX, 1, 40)),
        ),
        (
            "refused-record-after-the-maximum",
            at_maximum([raw_record(u64::MAX, 1, 40), raw_record(0, 1, 40)].concat()),
        ),
        ("valid-payload-across-read-chunks", long_input(&long)),
        (
            "valid-payload-across-read-chunks-checkpointed",
            Input {
                checkpoint: 1,
                ..long_input(&long)
            },
        ),
        (
            "refused-payload-across-read-chunks-torn",
            Input {
                repair: 0,
                ..long_input(&long_damaged)
            },
        ),
        (
            "noise-three-records",
            Input {
                durable: 70,
                ..input(&noise.changed(&body, 0))
            },
        ),
    ];
    inputs
        .into_iter()
        .map(|(name, input)| (name.into(), input.encode()))
        .collect()
}

/// A local-provider volume: the smallest configuration that validates. The
/// key is a credential reference; a configuration never holds a literal
/// (SPEC §9).
const LOCAL_CONFIG: &str = r#"config_schema_version = 1

[volume]
name = "seed"
max_virtual_size = "1GiB"
device_block_size = 4096
crypto_unit_size = 4096
shard_logical_size = "64MiB"

[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-aes-gcm-siv-v1"
key = { source = "credential", name = "crypto-token" }

[crypto.capabilities]
mode = "declared"
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384

[backing]
root = "/var/lib/maki/seed"
"#;

/// The volume section every configuration seed shares.
const VOLUME_CONFIG: &str = r#"config_schema_version = 1

[volume]
name = "seed"
max_virtual_size = "1GiB"
device_block_size = 4096
crypto_unit_size = 4096
shard_logical_size = "64MiB"
"#;

/// What a remote provider declares: the contract the documented vendor
/// sample (packaging/examples/postgres-prod.toml) declares.
const REMOTE_CAPABILITIES: &str = r#"
[crypto.capabilities]
mode = "declared"
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
stateless = true
retry_safe = true
integrity = "contractual"
context_binding = "contractual"
replay_protection = "none"
"#;

/// A transport's TLS section (`transport` is `http`, `websocket` or
/// `grpc`) holding `fields`. The target validates the document alone
/// (`validate_document`), which opens no CA or certificate file; the TLS
/// seeds are refused by rules about the text.
fn tls(transport: &str, fields: &str) -> String {
    format!("\n[crypto.{transport}.tls]\n{fields}")
}

/// A client key, a credential reference, without its certificate.
const CLIENT_KEY: &str = "client_key = { source = \"credential\", name = \"crypto-client-key\" }\n";

/// One direction of the HTTP provider's batch mapping (`encrypt` or
/// `decrypt`), as in the vendor sample.
fn http_operation(operation: &str) -> String {
    format!(
        r#"
[crypto.http.{operation}]
method = "POST"
path = "/v1/{operation}"

[crypto.http.{operation}.headers]
Authorization = {{ source = "credential", name = "crypto-token", format = "Bearer {{}}" }}

[crypto.http.{operation}.body]
type = "json"
items_path = "/items"

[crypto.http.{operation}.body.fields]
"/volume" = {{ source = "volume_id" }}
"/profile" = {{ source = "compatibility_id" }}
"/format" = {{ source = "format_version" }}

[crypto.http.{operation}.body.item_fields]
"/unit" = {{ source = "unit_index" }}
"/data" = {{ source = "payload", encoding = "base64" }}

[crypto.http.{operation}.response]
type = "json"
items_path = "/items"
item_index_path = "/unit"
data_path = "/data"
encoding = "base64"
"#
    )
}

/// The resource limits and batching of the vendor sample.
const LIMITS: &str = r#"
[crypto.batch]
target_items = 64
target_bytes = "256KiB"
max_items = 128
max_bytes = "1MiB"
max_wait = "150us"

[limits]
max_active_callbacks = 64
max_plaintext_bytes = "128MiB"
max_ciphertext_bytes = "160MiB"
max_pending_crypto_items = 4096
max_pending_crypto_bytes = "128MiB"
max_crypto_inflight_batches = 32
max_crypto_inflight_bytes = "32MiB"
max_inflight_per_endpoint = 8
max_inflight_bytes_per_endpoint = "8MiB"
max_journal_pending_bytes = "64MiB"
"#;

const BACKING: &str = r#"
[backing]
root = "/var/lib/maki/seed"
"#;

/// A remote-http volume with two endpoints, both mappings, the sample's
/// limits and `tls`.
fn remote_http(tls: &str) -> String {
    format!(
        r#"{VOLUME_CONFIG}
[crypto]
provider = "remote-http"
crypto_compatibility_id = "vendor-profile-v1"
availability_policy = "stall"
{REMOTE_CAPABILITIES}
[[crypto.http.endpoint]]
name = "crypto-a"
url = "https://crypto-a.internal"

[[crypto.http.endpoint]]
name = "crypto-b"
url = "https://192.0.2.10:8443"
{tls}{encrypt}{decrypt}{LIMITS}{BACKING}"#,
        encrypt = http_operation("encrypt"),
        decrypt = http_operation("decrypt"),
    )
}

/// A remote-websocket volume with `tls`.
fn remote_websocket(tls: &str) -> String {
    format!(
        r#"{VOLUME_CONFIG}
[crypto]
provider = "remote-websocket"
crypto_compatibility_id = "vendor-profile-v1"
{REMOTE_CAPABILITIES}
[crypto.websocket]
timeout = "5s"
max_frame_bytes = "1MiB"

[[crypto.websocket.endpoint]]
name = "primary"
url = "wss://crypto.example:8443"
{tls}{BACKING}"#
    )
}

/// A remote-grpc volume with a credential in its metadata, `encrypt_path`
/// as its method path and `tls`.
fn remote_grpc(encrypt_path: &str, tls: &str) -> String {
    format!(
        r#"{VOLUME_CONFIG}
[crypto]
provider = "remote-grpc"
crypto_compatibility_id = "vendor-profile-v1"
{REMOTE_CAPABILITIES}
[crypto.grpc]
timeout = "5s"
max_message_bytes = "4MiB"
encrypt_path = "{encrypt_path}"
decrypt_path = "/maki.CryptoService/DecryptBatch"

[crypto.grpc.metadata]
authorization = {{ source = "credential", name = "crypto-token", format = "Bearer {{}}" }}

[[crypto.grpc.endpoint]]
name = "primary"
url = "https://crypto.example:7443"
{tls}{BACKING}"#
    )
}

/// A gRPC method path of `len` bytes.
fn method_path(len: usize) -> String {
    format!("/{}", "a".repeat(len - 1))
}

/// The local-provider volume with rollback protection: `witness` is the
/// section that selects its witness. The capacity (at most 1 GiB) must
/// exceed the checkpoint and emergency reserves and hold the journal's
/// bound after them, so all three are lowered.
fn rollback(witness: &str) -> String {
    format!(
        "{LOCAL_CONFIG}checkpoint_reserve_bytes = \"256MiB\"\n\
         journal_emergency_reserve_bytes = \"64MiB\"\n\
         journal_segment_size = \"64MiB\"\n\
         journal_max_bytes = \"512MiB\"\n\n\
         [backing.rollback_protection]\ncapacity = \"1GiB\"\n{witness}"
    )
}

/// A remote witness behind two frontends. Its TLS files must be absolute
/// paths, which `Path::is_absolute` decides by the host's rules, so a Unix
/// path is refused on Windows, where the replay runs too: every seed of it
/// is refused on both, by a rule that does not depend on the host.
fn remote_witness(storage_identity: &str, ca_file: &str) -> String {
    rollback(&format!(
        r#"
[backing.rollback_protection.remote]
addresses = ["192.0.2.10:9443", "192.0.2.11:9443"]
{storage_identity}server_name = "witness.example.test"
timeout_ms = 5000
ca_file = "{ca_file}"
client_cert_file = "/etc/maki/writer.cert.pem"
client_key_file = "/etc/maki/witness/writer.key.pem"
"#
    ))
}

fn config_parse() -> Vec<(String, Vec<u8>)> {
    let literal_key = LOCAL_CONFIG.replace(
        r#"key = { source = "credential", name = "crypto-token" }"#,
        r#"key = "not-a-real-key""#,
    );
    let mut noise = Noise::new(0x00c0_f1a5);
    let http = remote_http("");
    let websocket = remote_websocket("");
    let encrypt_path = "/maki.CryptoService/EncryptBatch";
    let grpc = remote_grpc(encrypt_path, "");
    let identity = "storage_identity = \"01234567-89ab-cdef-0123-456789abcdef\"\n";
    let mut seeds = vec![
        ("valid-local-provider".into(), LOCAL_CONFIG.into()),
        (
            "refused-unknown-field".into(),
            LOCAL_CONFIG
                .replace("[backing]\n", "[backing]\nnot_a_setting = 1\n")
                .into(),
        ),
        ("refused-literal-key".into(), literal_key.into()),
        (
            "refused-block-size".into(),
            LOCAL_CONFIG
                .replace("device_block_size = 4096", "device_block_size = 3000")
                .into(),
        ),
        (
            "refused-not-toml".into(),
            LOCAL_CONFIG.replace(" = ", " ").into(),
        ),
        (
            "noise-local-provider".into(),
            noise.changed(LOCAL_CONFIG.as_bytes(), 0),
        ),
        ("valid-remote-http".into(), http.clone().into()),
        (
            "refused-remote-http-without-decrypt".into(),
            http.replace(&http_operation("decrypt"), "").into(),
        ),
        (
            "refused-remote-http-literal-token".into(),
            http.replacen(
                r#"{ source = "credential", name = "crypto-token", format = "Bearer {}" }"#,
                r#""Bearer not-a-real-token""#,
                1,
            )
            .into(),
        ),
        (
            "valid-remote-http-constant-fields".into(),
            http.replace(
                r#""/format" = { source = "format_version" }"#,
                "\"/format\" = { source = \"format_version\" }\n\
                 \"/key/id\" = { source = \"constant\", value = \"volume-key-7\" }\n\
                 \"/tag_bits\" = { source = \"constant\", value = 128 }\n\
                 \"/wrap\" = { source = \"constant\", value = false }",
            )
            .into(),
        ),
        (
            "refused-remote-http-constant-secret".into(),
            http.replacen(
                r#""/format" = { source = "format_version" }"#,
                r#""/api_key" = { source = "constant", value = "not-a-real-key" }"#,
                1,
            )
            .into(),
        ),
        (
            "refused-remote-http-relative-ca-file".into(),
            remote_http(&tls("http", "ca_file = \"crypto-ca.pem\"\n")).into(),
        ),
        (
            "refused-remote-http-plain-endpoint-with-tls".into(),
            remote_http(&tls("http", ""))
                .replace("https://crypto-a.internal", "http://crypto-a.internal")
                .into(),
        ),
        (
            "noise-remote-http".into(),
            noise.changed(http.as_bytes(), 0),
        ),
        ("valid-remote-websocket".into(), websocket.clone().into()),
        (
            "refused-remote-websocket-key-without-certificate".into(),
            remote_websocket(&tls("websocket", CLIENT_KEY)).into(),
        ),
        (
            "noise-remote-websocket".into(),
            noise.changed(websocket.as_bytes(), 0),
        ),
        ("valid-remote-grpc".into(), grpc.clone().into()),
        (
            "refused-remote-grpc-method-path-with-fragment".into(),
            remote_grpc("/maki.CryptoService/EncryptBatch#x", "").into(),
        ),
        (
            "refused-remote-grpc-tls-server-name".into(),
            remote_grpc(
                encrypt_path,
                &tls("grpc", "server_name = \"crypto.example\"\n"),
            )
            .into(),
        ),
        (
            "noise-remote-grpc".into(),
            noise.changed(grpc.as_bytes(), 0),
        ),
        (
            "valid-local-witness".into(),
            rollback("witness_root = \"/var/lib/maki-witness/seed\"\n").into(),
        ),
        (
            "refused-local-witness-inside-the-root".into(),
            rollback("witness_root = \"/var/lib/maki/seed/witness\"\n").into(),
        ),
        (
            "refused-remote-witness-relative-ca-file".into(),
            remote_witness(identity, "witness-ca.pem").into(),
        ),
        (
            "refused-remote-witness-set-without-storage-identity".into(),
            remote_witness("", "/etc/maki/witness-ca.pem").into(),
        ),
    ];
    // The longest method path the gRPC client can send, and one byte more.
    for (name, len) in [
        (
            "valid-remote-grpc-method-path-at-the-limit",
            MAX_GRPC_METHOD_PATH_BYTES,
        ),
        (
            "refused-remote-grpc-method-path-beyond-the-limit",
            MAX_GRPC_METHOD_PATH_BYTES + 1,
        ),
    ] {
        seeds.push((name.into(), remote_grpc(&method_path(len), "").into()));
    }
    seeds
}

fn endpoint_url() -> Vec<(String, Vec<u8>)> {
    [
        ("valid-https", "https://crypto.internal:8443/v1"),
        ("valid-ipv6", "https://[::1]:8443/v1"),
        ("valid-loopback", "http://127.0.0.1:7000"),
        ("refused-no-scheme", "crypto.internal:8443"),
        ("refused-userinfo", "https://user:secret@crypto.internal"),
        ("refused-port", "https://crypto.internal:99999"),
        ("refused-unclosed-ipv6", "https://[::1:8443"),
    ]
    .into_iter()
    .map(|(name, url)| (name.to_string(), url.as_bytes().to_vec()))
    .collect()
}

/// A mount table as `/proc/self/mountinfo` shows it, with the mount the
/// target looks for, and sysfs device names.
const MOUNTINFO: &str = "\
22 1 252:1 / / rw,relatime shared:1 - xfs /dev/vda1 rw,attr2,inode64
36 22 253:3 / /mnt/target rw,nosuid,nodev,noatime shared:40 - xfs /dev/mapper/maki--vg-data rw,attr2,inode64,logbufs=8
37 22 0:5 / /dev rw,nosuid shared:2 - devtmpfs devtmpfs rw,size=4096k,mode=755
";

fn probe_parsers() -> Vec<(String, Vec<u8>)> {
    let mut noise = Noise::new(0x9b0b_e000);
    let without = MOUNTINFO
        .lines()
        .filter(|line| !line.contains("/mnt/target"))
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    vec![
        ("valid-mountinfo".into(), MOUNTINFO.into()),
        (
            "valid-mountinfo-escaped-and-not-utf8".into(),
            [
                MOUNTINFO.as_bytes(),
                &b"38 22 0:6 / /mnt/space\\040name rw - tmpfs \xff\xfe rw\n"[..],
            ]
            .concat(),
        ),
        ("refused-mountinfo-without-target".into(), without.into()),
        (
            "refused-device-names".into(),
            "nbd0,nbd1\nnbd1,dm-0\ndm-0,nbd0\n/dev/nbd12\n/dev/nbd01\nnbd4294967296\n".into(),
        ),
        (
            "noise-mountinfo".into(),
            noise.changed(MOUNTINFO.as_bytes(), 0),
        ),
    ]
}
