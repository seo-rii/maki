//! The fuzz harness's way into the WebSocket provider's reading of what its
//! peer sends (`fuzz/harness`, targets `websocket_response` and
//! `websocket_frames`). Built only with the `fuzzing` feature, which only
//! the harness enables: nothing here is part of the provider.
//!
//! [`stream`] (`websocket_frames`) reads a connection's bytes through
//! tungstenite's frame codec; [`message`] (`websocket_response`) starts
//! from one message tungstenite has read.
//!
//! An input of [`message`] is one message. Its first byte selects the message's type (its
//! low three bits: text, binary, ping, pong, close, and text again for the
//! other three), how many units the request it may answer carries (bits
//! 3-4: one to four, units 20 upwards) and whether a request of two more
//! items is registered on the connection as well (bit 5), which makes the
//! reader keep that many items. The rest is the payload: a text message
//! that is not UTF-8 never reaches the reader (tungstenite refuses it).
//! The message goes through the connection reader's own `receive`, and a
//! response through the provider's `response::decode`.
//!
//! The frame parser keeps only what the response handling reads, and
//! claims to accept exactly the documents serde_json accepts and to answer
//! every read as the complete document does. The target holds it to that
//! against `serde_json::Value`.

use base64::Engine as _;
use maki_crypto::CryptoError;
use serde_json::Value as Document;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocket};
use tokio_tungstenite::tungstenite::{Bytes, Error as TungsteniteError, Message, Utf8Bytes};

use crate::connection::{receive, Received};
use crate::response;

pub const TEXT: u8 = 0;
pub const BINARY: u8 = 1;
pub const PING: u8 = 2;
pub const PONG: u8 = 3;
pub const CLOSE: u8 = 4;
/// Bits 3-4: the request carries one to four units.
pub const UNITS_SHIFT: u8 = 3;
/// A request of two more items is registered as well.
pub const LARGER: u8 = 0x20;
/// The first unit of the request.
pub const FIRST_UNIT: u64 = 20;

/// Feed the message in `data` to the reader, and a response to the
/// provider, and return whether the provider accepted the response as the
/// results of the request. Panics where the frame parser disagrees with
/// serde_json, or where an accepted result is not the one the frame holds.
pub fn message(data: &[u8]) -> bool {
    let Some((&selector, payload)) = data.split_first() else {
        return false;
    };
    let kind = match selector & 7 {
        5..=7 => TEXT,
        kind => kind,
    };
    let count = 1 + usize::from((selector >> UNITS_SHIFT) & 3);
    let items = count + if selector & LARGER != 0 { 2 } else { 0 };
    let bytes = Bytes::copy_from_slice(payload);
    let text = std::str::from_utf8(payload).ok();
    let message = match kind {
        TEXT => match Utf8Bytes::try_from(bytes) {
            Ok(text) => Message::Text(text),
            Err(_) => return false,
        },
        BINARY => Message::Binary(bytes),
        PING => Message::Ping(bytes),
        PONG => Message::Pong(bytes),
        _ => Message::Close(text.map(|reason| CloseFrame {
            code: CloseCode::Normal,
            reason: Utf8Bytes::from(reason.to_string()),
        })),
    };
    // A frame serde_json's `Value` reads otherwise has no reference.
    let reference = text
        .filter(|text| !reads_raw_value(text.as_bytes()))
        .map(serde_json::from_str::<Document>);
    if kind == TEXT {
        if let (Some(text), Some(reference)) = (text, &reference) {
            agrees(text, items, reference);
        }
    }
    let received = match receive(message, || items) {
        Ok(received) => received,
        Err(error) => {
            match kind {
                CLOSE => assert!(matches!(error, CryptoError::Retryable(_)), "{error:?}"),
                _ => assert!(matches!(error, CryptoError::Contract(_)), "{error:?}"),
            }
            return false;
        }
    };
    let (id, frame) = match received {
        Received::Control => {
            assert!(
                matches!(kind, PING | PONG),
                "a message of type {kind} skipped"
            );
            return false;
        }
        Received::Response(id, frame) => (id, frame),
    };
    assert_eq!(kind, TEXT, "a response from a message of type {kind}");
    let reference = reference.map(|reference| reference.expect("serde_json accepts a response"));
    if let Some(reference) = &reference {
        assert_eq!(reference["id"].as_u64(), Some(id), "the response id");
    }
    let value = match frame {
        Ok(value) => value,
        Err(error) => {
            assert!(matches!(error, CryptoError::Contract(_)), "{error:?}");
            if let Some(reference) = &reference {
                assert!(
                    matches!(
                        reference["error"]["class"].as_str(),
                        Some("integrity" | "unsupported-context")
                    ),
                    "an envelope refused for another class"
                );
            }
            return false;
        }
    };
    let requested: Vec<(u64, &[u8])> = (0..count as u64)
        .map(|i| (FIRST_UNIT + i, &[][..]))
        .collect();
    let results = response::decode(&value, &requested);
    // The attach self-test trusts a cryptographic refusal only from an
    // unambiguous envelope: the reader refuses any other.
    if matches!(
        results,
        Err(CryptoError::Integrity(_) | CryptoError::UnsupportedContext(_))
    ) {
        assert!(
            value.valid_probe_envelope(),
            "a refusal delivered from an ambiguous envelope"
        );
    }
    let Some(reference) = reference else {
        return results.is_ok();
    };
    match &results {
        Ok(results) => {
            assert!(
                reference.get("error").is_none_or(Document::is_null),
                "a refusal read as results"
            );
            let items = reference["items"]
                .as_array()
                .expect("accepted results have their items");
            assert_eq!((results.len(), items.len()), (count, count));
            for ((result, item), (unit, _)) in results.iter().zip(items).zip(&requested) {
                assert_eq!(
                    item["unit"].as_u64(),
                    Some(*unit),
                    "a result of another unit"
                );
                assert_eq!(
                    base64::engine::general_purpose::STANDARD.encode(result.expose()),
                    item["data"]
                        .as_str()
                        .expect("an accepted item has its data"),
                    "a result is not its own encoding"
                );
            }
        }
        Err(CryptoError::Integrity(_)) => {
            assert_eq!(reference["error"]["class"].as_str(), Some("integrity"));
            assert!(matches!(
                reference["error"]["reason"].as_str(),
                Some("auth-tag-mismatch" | "context-mismatch")
            ));
        }
        Err(CryptoError::UnsupportedContext(_)) => {
            assert_eq!(
                reference["error"]["class"].as_str(),
                Some("unsupported-context")
            );
        }
        Err(_) => {}
    }
    results.is_ok()
}

/// Whether serde_json's `Value` reads some object of `json` as something
/// else. With the `raw_value` feature, which the witness enables and
/// feature unification spreads, `Value` reads an object whose first key,
/// decoded, is serde_json's private raw-value token as the JSON text of
/// that key's string value. The walk decodes keys as `Value` does (an
/// escaped token is the token) and stops where the document stops parsing,
/// which is where `Value` stops before it meets one.
fn reads_raw_value(json: &[u8]) -> bool {
    use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
    use std::cell::Cell;

    const TOKEN: &str = "$serde_json::private::RawValue";

    struct Walk<'a>(&'a Cell<bool>);

    impl<'de> DeserializeSeed<'de> for Walk<'_> {
        type Value = ();

        fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Walk<'_> {
        type Value = ();

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a JSON value")
        }

        fn visit_bool<E>(self, _: bool) -> Result<(), E> {
            Ok(())
        }

        fn visit_i64<E>(self, _: i64) -> Result<(), E> {
            Ok(())
        }

        fn visit_u64<E>(self, _: u64) -> Result<(), E> {
            Ok(())
        }

        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }

        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }

        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<(), A::Error> {
            while sequence.next_element_seed(Walk(self.0))?.is_some() {}
            Ok(())
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut first = true;
            while let Some(key) = map.next_key::<String>()? {
                if first && key == TOKEN {
                    self.0.set(true);
                }
                first = false;
                map.next_value_seed(Walk(self.0))?;
            }
            Ok(())
        }
    }

    let found = Cell::new(false);
    let _ = Walk(&found).deserialize(&mut serde_json::Deserializer::from_slice(json));
    found.get()
}

/// The frame parser accepts what serde_json accepts and reads the id, the
/// error and the kept items as the complete document has them.
fn agrees(text: &str, items: usize, reference: &serde_json::Result<Document>) {
    let parsed = response::parse(text, items);
    let (parsed, reference) = match (parsed, reference) {
        (Ok(parsed), Ok(reference)) => (parsed, reference),
        (Err(_), Err(_)) => return,
        (parsed, reference) => panic!(
            "the frame parser {} a frame serde_json {}",
            if parsed.is_ok() { "accepts" } else { "refuses" },
            if reference.is_ok() {
                "accepts"
            } else {
                "refuses"
            }
        ),
    };
    if !reference.is_object() {
        assert!(parsed.get("id").is_none());
        return;
    }
    assert_eq!(
        parsed.get("id").and_then(response::Value::as_u64),
        reference["id"].as_u64()
    );
    let error = parsed.get("error");
    assert_eq!(
        error.is_some_and(response::Value::is_null),
        reference.get("error").is_some_and(Document::is_null),
        "a null error"
    );
    for field in ["class", "reason"] {
        assert_eq!(
            error
                .and_then(|error| error.get(field))
                .and_then(response::Value::as_str),
            reference["error"][field].as_str(),
            "error.{field}"
        );
    }
    let kept = parsed.get("items").and_then(response::Value::as_array);
    let expected = reference["items"].as_array();
    assert_eq!(
        kept.map(|(length, _)| length),
        expected.map(Vec::len),
        "the items' count"
    );
    if let (Some((_, kept)), Some(expected)) = (kept, expected) {
        assert_eq!(kept.len(), expected.len().min(items), "the kept items");
        for (item, expected) in kept.iter().zip(expected) {
            assert_eq!(
                item.get("unit").and_then(response::Value::as_u64),
                expected["unit"].as_u64()
            );
            assert_eq!(
                item.get("data").and_then(response::Value::as_str),
                expected["data"].as_str()
            );
        }
    }
}

/// `selector` followed by `payload`.
fn input(selector: u8, payload: &[u8]) -> Vec<u8> {
    [&[selector][..], payload].concat()
}

/// The selector of a text message answering a request of `count` units.
fn text(count: u8) -> u8 {
    TEXT | ((count - 1) << UNITS_SHIFT)
}

/// The committed seeds of `websocket_response`: the frames a provider that
/// speaks Maki's WebSocket protocol sends, and messages the reader must
/// refuse. A seed's name says what [`message`] returns for it (`valid-`
/// true, `refused-` false, `noise-` either).
pub fn seeds() -> Vec<(String, Vec<u8>)> {
    let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, bytes: Vec<u8>| seeds.push((name.to_string(), bytes));
    let b64 = |i: u64| {
        base64::engine::general_purpose::STANDARD
            .encode((0..40u8).map(|b| b ^ i as u8).collect::<Vec<_>>())
    };
    let response = |units: &[u64]| -> String {
        let items: Vec<String> = units
            .iter()
            .map(|unit| format!(r#"{{"unit":{unit},"data":"{}"}}"#, b64(*unit)))
            .collect();
        format!(r#"{{"id":5,"items":[{}]}}"#, items.join(","))
    };
    add("valid-one-item", input(text(1), response(&[20]).as_bytes()));
    let three = response(&[20, 21, 22]);
    add("valid-three-items", input(text(3), three.as_bytes()));
    add(
        "valid-three-items-larger-request-registered",
        input(text(3) | LARGER, three.as_bytes()),
    );
    add(
        "valid-unread-members",
        input(
            text(1),
            format!(
                r#"{{"trace":{{"a":[1,2.5,-0,null]}},"id":5,"items":[{{"unit":20,"data":"{}","note":"x"}}],"id":5}}"#,
                b64(20)
            )
            .as_bytes(),
        ),
    );
    add(
        "refused-fewer-items",
        input(text(3), response(&[20, 21]).as_bytes()),
    );
    add("refused-more-items", input(text(2), three.as_bytes()));
    add(
        "refused-more-items-larger-request-registered",
        input(text(2) | LARGER, three.as_bytes()),
    );
    add(
        "refused-reordered-items",
        input(text(2), response(&[21, 20]).as_bytes()),
    );
    add(
        "refused-item-without-data",
        input(text(1), br#"{"id":5,"items":[{"unit":20}]}"#),
    );
    add(
        "refused-item-not-base64",
        input(text(1), br#"{"id":5,"items":[{"unit":20,"data":"a!=="}]}"#),
    );
    add(
        "refused-item-unpadded-base64",
        input(text(1), br#"{"id":5,"items":[{"unit":20,"data":"YQ"}]}"#),
    );
    for (name, error) in [
        ("throttled", r#"{"class":"throttled","reason":"slow down"}"#),
        ("retryable", r#"{"class":"retryable","reason":"restart"}"#),
        ("bad-request", r#"{"class":"bad-request","reason":"no"}"#),
        (
            "integrity",
            r#"{"class":"integrity","reason":"auth-tag-mismatch"}"#,
        ),
        (
            "unsupported-context",
            r#"{"class":"unsupported-context","reason":"unsupported-format-version"}"#,
        ),
        (
            "integrity-unknown-reason",
            r#"{"class":"integrity","reason":"other"}"#,
        ),
        (
            "integrity-duplicate-class",
            r#"{"class":"throttled","class":"integrity","reason":"context-mismatch"}"#,
        ),
        ("integrity-without-reason", r#"{"class":"integrity"}"#),
        ("unknown-class", r#"{"class":"teapot","reason":"x"}"#),
    ] {
        add(
            &format!("refused-error-{name}"),
            input(text(1), format!(r#"{{"id":5,"error":{error}}}"#).as_bytes()),
        );
    }
    add(
        "refused-error-integrity-duplicate-id",
        input(
            text(1),
            br#"{"id":5,"id":5,"error":{"class":"integrity","reason":"auth-tag-mismatch"}}"#,
        ),
    );
    add(
        "refused-error-unsupported-context-duplicate-id",
        input(
            text(1),
            br#"{"id":1,"id":1,"error":{"class":"unsupported-context","reason":"unsupported-format-version"}}"#,
        ),
    );
    // serde_json's `Value` would read this as `{"id":7,"items":[]}`; the
    // reader finds an object without an id.
    add(
        "refused-raw-value-token-escaped",
        input(
            text(1),
            br#"{"\u0024serde_json::private::RawValue":"{\"id\":7,\"items\":[]}"}"#,
        ),
    );
    add(
        "refused-id-a-string",
        input(text(1), br#"{"id":"5","items":[]}"#),
    );
    add(
        "refused-id-negative",
        input(text(1), br#"{"id":-5,"items":[]}"#),
    );
    add("refused-without-id", input(text(1), br#"{"items":[]}"#));
    add("refused-not-json", input(text(1), br#"{"id":5,"items":[}"#));
    add("refused-not-an-object", input(text(1), b"[5]"));
    add("refused-text-not-utf8", input(text(1), b"{\"id\":5\xff}"));
    add("refused-binary", input(BINARY, response(&[20]).as_bytes()));
    add("refused-ping", input(PING, b"keepalive"));
    add("refused-pong", input(PONG, b""));
    add("refused-close", input(CLOSE, b"going away"));
    let mut noise = three.clone().into_bytes();
    noise[30] ^= 0x01;
    add("noise-three-items", input(text(3), &noise));
    seeds
}

/// Bits 0-2 of the first byte of a [`stream`] input: the frame and message
/// limit is `16 << bits` bytes.
pub const LIMIT_MASK: u8 = 7;
/// Bits 3-5 of the first byte: the read buffer starts at `16 << bits`
/// bytes.
pub const READ_BUFFER_SHIFT: u8 = 3;
/// Every other read of the connection's bytes would block.
pub const BLOCK_READS: u8 = 0x40;
/// Every other write to the connection would block.
pub const BLOCK_WRITES: u8 = 0x80;

/// The connection's bytes as tokio-tungstenite hands them to tungstenite:
/// reads of at most `chunk` bytes, a `WouldBlock` before every other read
/// where `block_reads` is set (the stream is not ready, as tokio's `Pending`
/// becomes), and the end of the stream after the input. Writes (the pongs
/// and the close reply tungstenite sends by itself) are taken and dropped,
/// every other one refused with `WouldBlock` where `block_writes` is set.
struct Wire<'a> {
    input: &'a [u8],
    chunk: usize,
    block_reads: bool,
    block_writes: bool,
    read_blocked: bool,
    write_blocked: bool,
}

impl std::io::Read for Wire<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.block_reads {
            self.read_blocked = !self.read_blocked;
            if self.read_blocked {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
        }
        let n = self.input.len().min(self.chunk).min(buf.len());
        let (read, rest) = self.input.split_at(n);
        buf[..n].copy_from_slice(read);
        self.input = rest;
        Ok(n)
    }
}

impl std::io::Write for Wire<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.block_writes {
            self.write_blocked = !self.write_blocked;
            if self.write_blocked {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Read the bytes of a connection, as the server sends them, through the
/// tungstenite that production links (the vendored, patched one: its frame
/// codec reads into the spare capacity of its buffer), configured as the
/// provider configures it (`websocket_config`) with the limit the input
/// selects, and hand every message to the connection reader's `receive`,
/// as the reader task does, until the connection ends or fails. Returns
/// whether the reader read a response.
///
/// The first input byte selects the frame and message limit (bits 0-2),
/// the size the read buffer starts at (bits 3-5), and whether reads
/// ([`BLOCK_READS`]) and writes ([`BLOCK_WRITES`]) alternate with
/// `WouldBlock`. The second is the largest read (`0` for no limit beyond
/// the buffer's). The rest is what the server sends. Production's read
/// buffer starts at tungstenite's 128 KiB and its limit is 8 MiB by
/// default; the small sizes here make a frame longer than the buffer, the
/// buffer's growth and its reuse after a frame was split off reachable in
/// inputs of a few KiB.
///
/// Panics where tungstenite delivers a message beyond the limit or a
/// control message beyond 125 bytes, or reads on without consuming input.
pub fn stream(data: &[u8]) -> bool {
    let [selector, chunk, ref server @ ..] = *data else {
        return false;
    };
    let limit = 16usize << (selector & LIMIT_MASK);
    let read_buffer = 16usize << ((selector >> READ_BUFFER_SHIFT) & 7);
    let wire = Wire {
        input: server,
        chunk: if chunk == 0 {
            usize::MAX
        } else {
            usize::from(chunk)
        },
        block_reads: selector & BLOCK_READS != 0,
        block_writes: selector & BLOCK_WRITES != 0,
        read_blocked: false,
        write_blocked: false,
    };
    let config = crate::websocket_config(limit).read_buffer_size(read_buffer);
    let mut socket = WebSocket::from_raw_socket(wire, Role::Client, Some(config));
    let mut responded = false;
    // A message takes at least two input bytes and a read that would block
    // is followed by one that does not: no connection takes more calls.
    let mut calls_left = 2 * server.len() + 8;
    loop {
        assert!(calls_left > 0, "the reader reads on without input");
        calls_left -= 1;
        let message = match socket.read() {
            Ok(message) => message,
            Err(TungsteniteError::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                continue
            }
            // The reader task ends the connection here.
            Err(_) => return responded,
        };
        match &message {
            Message::Text(_) | Message::Binary(_) => {
                assert!(message.len() <= limit, "a message beyond the limit");
            }
            Message::Ping(_) | Message::Pong(_) => {
                assert!(message.len() <= 125, "a control message beyond 125 bytes");
            }
            _ => {}
        }
        match receive(message, || 1) {
            Ok(Received::Response(..)) => responded = true,
            Ok(Received::Control) => {}
            Err(_) => return responded,
        }
    }
}

/// A frame the server sends: `first` is its first byte (FIN, the reserved
/// bits and the opcode), `mask` masks it.
fn server_frame(first: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut frame = vec![first];
    let masked = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        len @ 0..=125 => frame.push(masked | len as u8),
        len @ 126..=0xffff => {
            frame.push(masked | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            frame.push(masked | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    match mask {
        Some(mask) => {
            frame.extend_from_slice(&mask);
            frame.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
        }
        None => frame.extend_from_slice(payload),
    }
    frame
}

const FIN: u8 = 0x80;
const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xa;

/// The selector of a [`stream`] input whose limit is `16 << limit` bytes
/// and whose read buffer starts at `16 << read_buffer` bytes.
fn stream_selector(limit: u8, read_buffer: u8) -> u8 {
    limit | (read_buffer << READ_BUFFER_SHIFT)
}

/// The committed seeds of `websocket_frames`: what a server speaking Maki's
/// WebSocket protocol sends on a connection, in whole reads and in small
/// ones, and frames and messages tungstenite or the reader must refuse. A
/// seed's name says what [`stream`] returns for it (`valid-` true,
/// `refused-` false, `noise-` either).
pub fn frame_seeds() -> Vec<(String, Vec<u8>)> {
    let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, selector: u8, chunk: u8, frames: &[Vec<u8>]| {
        let mut input = vec![selector, chunk];
        input.extend(frames.concat());
        seeds.push((name.to_string(), input));
    };
    let response = format!(
        r#"{{"id":5,"items":[{{"unit":20,"data":"{}"}}]}}"#,
        base64::engine::general_purpose::STANDARD.encode([7u8; 40])
    );
    let text = |payload: &[u8]| server_frame(FIN | OP_TEXT, payload, None);
    let close = server_frame(FIN | OP_CLOSE, &1000u16.to_be_bytes(), None);
    let ping = |payload: &[u8]| server_frame(FIN | OP_PING, payload, None);
    // A limit of 2 KiB (16 << 7) and a read buffer of as much.
    let wide = stream_selector(7, 7);

    add(
        "valid-response",
        wide,
        0,
        &[text(response.as_bytes()), close.clone()],
    );
    add(
        "valid-response-read-byte-by-byte-blocking",
        wide | BLOCK_READS | BLOCK_WRITES,
        1,
        &[ping(b"p"), text(response.as_bytes()), close.clone()],
    );
    add(
        "valid-two-responses-in-one-read",
        wide,
        0,
        &[text(br#"{"id":4,"items":[]}"#), text(response.as_bytes())],
    );
    add(
        "valid-response-in-fragments-around-control-frames",
        wide | BLOCK_WRITES,
        7,
        &[
            server_frame(OP_TEXT, br#"{"id":"#, None),
            ping(b"keepalive"),
            server_frame(OP_CONTINUATION, b"5,", None),
            server_frame(FIN | OP_PONG, b"", None),
            server_frame(FIN | OP_CONTINUATION, br#""items":[]}"#, None),
            close.clone(),
        ],
    );
    // A read buffer of 16 bytes: pings split off it, then a frame longer
    // than it grows it.
    let pings: Vec<Vec<u8>> = (0..12u8).map(|i| ping(&[i; 5])).collect();
    add(
        "valid-response-beyond-a-small-read-buffer",
        stream_selector(7, 0) | BLOCK_READS,
        5,
        &[pings.concat(), text(response.as_bytes()), close.clone()],
    );
    // A limit of 256 bytes (16 << 4).
    let at_limit = format!("{response:<256}");
    add(
        "valid-response-at-the-limit",
        stream_selector(4, 7),
        0,
        &[text(at_limit.as_bytes())],
    );
    let beyond = format!("{response:<257}");
    add(
        "refused-frame-beyond-the-limit",
        stream_selector(4, 7),
        0,
        &[text(beyond.as_bytes())],
    );
    add(
        "refused-fragments-beyond-the-limit",
        stream_selector(4, 2),
        0,
        &[
            server_frame(OP_TEXT, &at_limit.as_bytes()[..200], None),
            server_frame(OP_CONTINUATION, &at_limit.as_bytes()[200..], None),
            server_frame(FIN | OP_CONTINUATION, b" ", None),
        ],
    );
    add(
        "refused-fragments-one-byte-beyond-the-limit",
        stream_selector(4, 2),
        0,
        &[
            server_frame(OP_TEXT, &beyond.as_bytes()[..200], None),
            server_frame(FIN | OP_CONTINUATION, &beyond.as_bytes()[200..], None),
        ],
    );
    add(
        "refused-length-beyond-any-limit",
        wide,
        0,
        &[
            vec![FIN | OP_TEXT, 127],
            (u64::MAX >> 1).to_be_bytes().to_vec(),
        ],
    );
    add(
        "refused-masked-frame",
        wide,
        0,
        &[server_frame(
            FIN | OP_TEXT,
            response.as_bytes(),
            Some([1, 2, 3, 4]),
        )],
    );
    add(
        "refused-reserved-bit",
        wide,
        0,
        &[server_frame(
            FIN | 0x40 | OP_TEXT,
            response.as_bytes(),
            None,
        )],
    );
    add(
        "refused-reserved-data-opcode",
        wide,
        0,
        &[server_frame(FIN | 0x3, response.as_bytes(), None)],
    );
    add(
        "refused-reserved-control-opcode",
        wide,
        0,
        &[
            server_frame(FIN | 0xb, b"", None),
            text(response.as_bytes()),
        ],
    );
    add(
        "refused-fragmented-ping",
        wide,
        0,
        &[server_frame(OP_PING, b"p", None), text(response.as_bytes())],
    );
    add(
        "refused-ping-beyond-125-bytes",
        wide,
        0,
        &[ping(&[b'p'; 126]), text(response.as_bytes())],
    );
    add(
        "refused-continuation-without-a-start",
        wide,
        0,
        &[server_frame(
            FIN | OP_CONTINUATION,
            response.as_bytes(),
            None,
        )],
    );
    add(
        "refused-text-inside-a-fragmented-message",
        wide,
        0,
        &[
            server_frame(OP_TEXT, br#"{"id":"#, None),
            text(response.as_bytes()),
        ],
    );
    add(
        "refused-binary-message",
        wide,
        0,
        &[server_frame(FIN | OP_BINARY, response.as_bytes(), None)],
    );
    add(
        "refused-text-not-utf8",
        wide,
        0,
        &[text(b"{\"id\":5,\"x\":\"\xc3\"}")],
    );
    add(
        "refused-fragments-not-utf8",
        wide,
        3,
        &[
            server_frame(OP_TEXT, b"{\"id\":5,\"x\":\"\xe2\x82", None),
            server_frame(FIN | OP_CONTINUATION, b"\"}", None),
        ],
    );
    let mut cut = text(response.as_bytes());
    cut.pop();
    add("refused-frame-cut-short", wide, 9, &[cut]);
    add(
        "refused-close-before-a-response",
        wide,
        0,
        &[close.clone(), text(response.as_bytes())],
    );
    add(
        "refused-close-of-one-byte",
        wide,
        0,
        &[server_frame(FIN | OP_CLOSE, b"x", None)],
    );
    add("refused-no-bytes", wide, 0, &[]);
    let mut noise = [ping(b"p"), text(response.as_bytes()), close].concat();
    noise[12] ^= 0x10;
    noise[3] ^= 0x01;
    add("noise-response", wide | BLOCK_READS, 4, &[noise]);
    seeds
}

#[cfg(test)]
mod tests {
    use super::{input, message, reads_raw_value, text};

    /// A null `error` beside the items is a success, which the oracle checks
    /// against serde_json's reading, where that member is present.
    #[test]
    fn a_null_error_beside_items_is_accepted_and_checked() {
        let frame = br#"{"id":5,"items":[{"unit":20,"data":"YQ=="}],"error":null}"#;
        assert!(message(&input(text(1), frame)));
        let refused = br#"{"id":5,"items":[{"unit":20,"data":"YQ=="}],"error":false}"#;
        assert!(!message(&input(text(1), refused)));
    }

    /// The oracle skips exactly the documents serde_json's `Value` reads
    /// otherwise: an object whose first key decodes to the raw-value token,
    /// at any depth. Every other document is compared, so a classifier that
    /// skipped everything would leave the target without its oracle.
    #[test]
    fn only_a_first_key_that_decodes_to_the_token_skips_the_reference() {
        for flagged in [
            r#"{"$serde_json::private::RawValue":"1"}"#,
            r#"{"\u0024serde_json::private::RawValue":"1"}"#,
            r#"{"$s\u0065rde_json::private::RawValue":"1"}"#,
            r#"{"$serde_json\u003a:private::RawValue":"1"}"#,
            r#"{"id":5,"trace":{"$serde_json::private::RawValue":"[1]"}}"#,
            r#"[1,{"$serde_json::private::RawValue":"{}"}]"#,
        ] {
            assert!(reads_raw_value(flagged.as_bytes()), "{flagged}");
        }
        for compared in [
            r#"{"id":1,"$serde_json::private::RawValue":"1"}"#,
            r#"{"id":1,"note":"$serde_json::private::RawValue"}"#,
            r#"{"$serde_json::private::RawValueX":"1"}"#,
            r#"["$serde_json::private::RawValue"]"#,
            r#"{"id":5,"items":[{"unit":20,"data":"YQ=="}],"error":null}"#,
            "",
            "[",
        ] {
            assert!(!reads_raw_value(compared.as_bytes()), "{compared}");
        }
        // The token as a second key is a member like any other, with the
        // `raw_value` feature or without it (the harness turns it on
        // through the witness; this crate's own tests do not).
        let second: serde_json::Value =
            serde_json::from_str(r#"{"id":1,"$serde_json::private::RawValue":"1"}"#).unwrap();
        assert_eq!(second["$serde_json::private::RawValue"], "1");
    }
}
