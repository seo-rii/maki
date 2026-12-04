use super::decoded_response_tests::Watch;
use super::*;
use tokio_tungstenite::tungstenite::Message;

const SECRET_LEN: usize = 347;

/// The first kept item's `data`.
fn first_data(value: &response::Value) -> Option<&str> {
    value
        .get("items")?
        .as_array()?
        .1
        .first()?
        .get("data")?
        .as_str()
}

#[test]
fn original_frame_is_erased_before_the_owned_response_tree_is_returned() {
    let secret = "Q".repeat(SECRET_LEN);
    for wire in [
        json!({"id": 7, "items": [{"unit": 0, "data": secret}]}).to_string(),
        json!({"items": [{"data": secret}]}).to_string(),
        format!(
            "{{\"id\":7,\"id\":8,\"error\":{{\"class\":\"integrity\",\"reason\":\"{secret}\"}}}}"
        ),
    ] {
        let frame = response::own_message(Message::Text(wire.into()));
        let watch = Watch::initialized(frame.expose());
        let value = frame.parse(1).unwrap();
        let inspection = watch.finish();
        assert_eq!(inspection.freed, 1, "source frame retained: {inspection:?}");
        assert!(inspection.all_zero, "source frame survived: {inspection:?}");
        let text = first_data(&value)
            .or_else(|| value.get("error")?.get("reason")?.as_str())
            .unwrap();
        assert_eq!(text, secret);
        if value.get("error").is_some() {
            assert!(!value.valid_probe_envelope());
        }
        let watch = Watch::initialized(text.as_bytes());
        drop(value);
        let inspection = watch.finish();
        assert_eq!(inspection.freed, 1);
        assert!(inspection.all_zero, "owned tree survived: {inspection:?}");
    }
}

#[test]
fn original_frame_is_erased_before_a_json_error_is_returned() {
    let wire = format!("{{\"unknown\":\"{}\",\"broken\":", "Q".repeat(SECRET_LEN));
    let frame = response::own_message(Message::Text(wire.into()));
    let watch = Watch::initialized(frame.expose());
    let result = frame.parse(1);
    let inspection = watch.finish();
    assert!(result.is_err());
    assert_eq!(
        inspection.freed, 1,
        "rejected frame retained: {inspection:?}"
    );
    assert!(
        inspection.all_zero,
        "rejected frame survived: {inspection:?}"
    );
}

#[test]
fn original_frame_copy_is_erased_while_a_shared_source_survives_parsing() {
    let secret = "Q".repeat(SECRET_LEN);
    let wire = json!({"id": 7, "items": [{"unit": 0, "data": secret}]}).to_string();
    let source = tokio_tungstenite::tungstenite::Bytes::from(wire.clone());
    let frame = response::own_message(Message::Binary(source.clone()));
    let watch = Watch::initialized(frame.expose());
    let value = frame.parse(1).unwrap();
    let inspection = watch.finish();
    assert_eq!(
        inspection.freed, 1,
        "shared frame copy retained: {inspection:?}"
    );
    assert!(
        inspection.all_zero,
        "shared frame copy survived: {inspection:?}"
    );
    assert_eq!(source.as_ref(), wire.as_bytes());
    assert_eq!(first_data(&value), Some(secret.as_str()));
}

#[test]
fn response_value_strings_are_wiped_when_the_response_is_dropped() {
    let secret = "Q".repeat(SECRET_LEN);
    let wire = json!({"id": 1, "error": {"class": "bad-request", "reason": secret}}).to_string();
    let value = response::parse(&wire, 1).unwrap();
    let bytes = value
        .get("error")
        .unwrap()
        .get("reason")
        .unwrap()
        .as_str()
        .unwrap()
        .as_bytes();
    let watch = Watch::initialized(bytes);
    drop(value);
    let inspection = watch.finish();
    assert_eq!(inspection.freed, 1);
    assert!(
        inspection.all_zero,
        "response string survived: {inspection:?}"
    );
}

#[test]
fn malformed_json_wipes_strings_created_before_the_error() {
    let secret = "Q".repeat(SECRET_LEN);
    let wires = [
        (
            format!("{{\"error\":{{\"reason\":\"{secret}\"}},\"broken\":"),
            SECRET_LEN,
        ),
        (
            format!("{{\"items\":[{{\"data\":\"{secret}\"}},"),
            SECRET_LEN,
        ),
    ];
    for (wire, size) in wires {
        let watch = Watch::plain_sizes([size, 0]);
        let result = response::parse(&wire, 1);
        let inspection = watch.finish();
        assert!(result.is_err());
        assert_eq!(inspection.allocated, 1);
        assert_eq!(inspection.freed, 1);
        assert!(inspection.all_zero, "partial JSON survived: {inspection:?}");
    }
}

/// The keys the response handling reads are protocol constants: they are
/// matched where they lie in the guarded frame and never copied, neither into
/// a complete tree nor before a malformed value fails the parse.
#[test]
fn read_keys_are_never_copied() {
    let wires = [
        (
            r#"{"id":1,"error":{"class":"x","reason":"y"}}"#,
            ["id", "reason"],
        ),
        (
            r#"{"error":{"class":"x","reason":"y"}}"#,
            ["error", "class"],
        ),
        (
            r#"{"id":1,"items":[{"unit":0,"data":"AAAAAAAA"}]}"#,
            ["unit", "items"],
        ),
        (
            r#"{"id":1,"items":[{"unit":0,"data":"AAAAAAAA","data":"AAAAAAAA"}]}"#,
            ["data", "items"],
        ),
        (r#"{"error":"#, ["error", "error"]),
        (r#"{"id":1,"items":[{"unit":"#, ["unit", "items"]),
    ];
    for (wire, keys) in wires {
        let watch = Watch::plain_sizes(keys.map(str::len));
        let result = response::parse(wire, 1);
        drop(result);
        let inspection = watch.finish();
        assert_eq!(
            inspection.allocated, 0,
            "a read key was copied from {wire}: {inspection:?}"
        );
    }
}

/// Strings and keys the response handling does not read are validated but
/// never copied out of the guarded frame, so nothing about them needs erasing.
#[test]
fn unread_strings_and_keys_are_never_copied() {
    let secret = "Q".repeat(SECRET_LEN);
    let wires = [
        format!(r#"{{"id":1,"unknown":"{secret}"}}"#),
        format!(r#"{{"id":1,"{secret}":0}}"#),
        format!(r#"{{"id":"{secret}"}}"#),
        format!(r#"{{"data":"{secret}"}}"#),
        format!(r#"{{"id":1,"error":{{"class":"bad-request","message":"{secret}"}}}}"#),
        format!(r#"{{"id":1,"error":{{"class":"bad-request","{secret}":"x"}}}}"#),
        format!(r#"{{"id":1,"items":[{{"unit":0,"data":"AA=="}},{{"data":"{secret}"}}]}}"#),
        format!(r#"{{"id":1,"items":[{{"unit":0,"data":"AA==","note":"{secret}"}}]}}"#),
        format!(r#"{{"id":1,"items":[{{"unit":0,"data":["{secret}"]}}]}}"#),
        format!(r#"{{"id":1,"items":[["{secret}"]]}}"#),
        // Malformed after an unread string: nothing to erase either.
        format!(r#"{{"first":"{secret}","broken":"#),
        format!(r#"{{"{secret}":0,"broken":"#),
    ];
    for wire in wires {
        let watch = Watch::plain_sizes([SECRET_LEN, 0]);
        let result = response::parse(&wire, 1);
        drop(result);
        let inspection = watch.finish();
        assert_eq!(
            inspection.allocated, 0,
            "an unread string was copied: {inspection:?}"
        );
    }
}

#[test]
fn provider_owned_incoming_frame_is_wiped_on_drop() {
    let text = tokio_tungstenite::tungstenite::Utf8Bytes::from("Q".repeat(SECRET_LEN));
    let frame = response::own_message(Message::Text(text));
    let watch = Watch::initialized(frame.expose());
    drop(frame);
    let inspection = watch.finish();
    assert_eq!(inspection.freed, 1);
    assert!(
        inspection.all_zero,
        "incoming frame survived: {inspection:?}"
    );
}

#[test]
fn invalid_utf8_payload_is_wiped_when_its_parse_refuses_it() {
    // Taking ownership does not scan the payload: only a text frame is
    // parsed, and tungstenite has validated its UTF-8 already. A frame that
    // is not UTF-8 all the same is refused by the parse, never a panic.
    let bytes = tokio_tungstenite::tungstenite::Bytes::from(vec![0xff; SECRET_LEN]);
    let watch = Watch::initialized(&bytes);
    let frame = response::own_message(Message::Binary(bytes));
    assert_eq!(frame.expose(), &[0xff; SECRET_LEN][..]);
    assert!(frame.parse(1).is_err());
    let inspection = watch.finish();
    assert_eq!(inspection.freed, 1);
    assert!(
        inspection.all_zero,
        "invalid UTF-8 payload survived: {inspection:?}"
    );
}

#[test]
fn unique_payload_is_adopted_without_a_copy() {
    let bytes = tokio_tungstenite::tungstenite::Bytes::from(vec![b'Q'; SECRET_LEN]);
    let address = bytes.as_ptr();
    let frame = response::own_message(Message::Binary(bytes));
    assert_eq!(frame.expose().as_ptr(), address);
}

#[test]
fn shared_payload_is_copied_and_only_the_owned_copy_is_wiped() {
    let source = tokio_tungstenite::tungstenite::Bytes::from(vec![b'Q'; SECRET_LEN]);
    let frame = response::own_message(Message::Binary(source.clone()));
    assert_ne!(frame.expose().as_ptr(), source.as_ptr());
    assert_eq!(frame.expose(), source.as_ref());
    let watch = Watch::initialized(frame.expose());
    drop(frame);
    let inspection = watch.finish();
    assert_eq!(inspection.freed, 1);
    assert!(inspection.all_zero);
    assert!(source.iter().all(|byte| *byte == b'Q'));
}

#[test]
fn all_message_payload_kinds_preserve_text_conversion_behavior() {
    use tokio_tungstenite::tungstenite::{protocol::CloseFrame, Bytes};
    let wire = r#"{"id":7}"#;
    for message in [
        Message::Text(wire.into()),
        Message::Binary(Bytes::copy_from_slice(wire.as_bytes())),
        Message::Ping(Bytes::copy_from_slice(wire.as_bytes())),
        Message::Pong(Bytes::copy_from_slice(wire.as_bytes())),
        Message::Close(Some(CloseFrame {
            code: 1000.into(),
            reason: wire.into(),
        })),
        Message::Close(None),
    ] {
        let expected = message.clone().into_text().unwrap();
        let frame = response::own_message(message);
        assert_eq!(frame.expose(), expected.as_bytes());
    }
    for message in [
        Message::Binary(vec![0xff].into()),
        Message::Ping(vec![0xff].into()),
        Message::Pong(vec![0xff].into()),
    ] {
        let expected = message.clone().into_data();
        let frame = response::own_message(message);
        assert_eq!(frame.expose(), expected.as_ref());
    }
}

#[test]
fn owned_string_deserializer_transfers_the_original_allocation() {
    use serde::de::value::{Error, StringDeserializer};
    let string = "Q".repeat(SECRET_LEN);
    let address = string.as_ptr();
    let deserializer = StringDeserializer::<Error>::new(string);
    let value = response::deserialize_string(deserializer, true).unwrap();
    assert_eq!(value.as_str().unwrap().as_ptr(), address);
    let watch = Watch::initialized(value.as_str().unwrap().as_bytes());
    drop(value);
    let inspection = watch.finish();
    assert_eq!(inspection.freed, 1);
    assert!(inspection.all_zero);
    // An owned string nothing reads is adopted too, and erased at once.
    let string = "Q".repeat(SECRET_LEN);
    let watch = Watch::initialized(string.as_bytes());
    let value = response::deserialize_string(StringDeserializer::<Error>::new(string), false);
    let inspection = watch.finish();
    assert!(value.unwrap().as_str().is_none());
    assert_eq!(inspection.freed, 1);
    assert!(inspection.all_zero);
}

#[test]
fn cancelled_response_receiver_wipes_the_rejected_tree() {
    let wire = json!({"id": 1, "items": [{"unit": 0, "data": "Q".repeat(SECRET_LEN)}]}).to_string();
    let value = response::parse(&wire, 1).unwrap();
    let string = first_data(&value).unwrap();
    let watch = Watch::initialized(string.as_bytes());
    let (tx, rx) = oneshot::channel();
    drop(rx);
    drop(tx.send(value));
    let inspection = watch.finish();
    assert_eq!(inspection.freed, 1);
    assert!(inspection.all_zero);
}

#[test]
fn escaped_strings_keys_and_duplicate_values_keep_their_wire_meaning() {
    let value = response::parse(
        r#"{
        "i\u0064": 1, "id": 2,
        "items": [], "it\u0065ms": [{"unit": 3, "data": "Y\u0051=="}],
        "error": {"cl\u0061ss": "x"}, "\u0065rror": {"reason": "secret\nvalue"},
        "unknown": {"\u0073ecret-key": [null, true, -1, 1.25, "secret\nvalue"]}
    }"#,
        1,
    )
    .unwrap();
    assert_eq!(value.get("id").unwrap().as_u64(), Some(2));
    let error = value.get("error").unwrap();
    assert!(error.get("class").is_none());
    assert_eq!(error.get("reason").unwrap().as_str(), Some("secret\nvalue"));
    // Members nothing reads are validated, not kept.
    assert!(value.get("unknown").is_none());
    let value = response::parse(
        r#"{"i\u0064": 1, "id": 2, "items": [], "it\u0065ms": [{"unit": 3, "data": "Y\u0051=="}]}"#,
        1,
    )
    .unwrap();
    let output = response::decode(&value, &[(3, &[])]).unwrap();
    assert_eq!(output[0].expose(), b"a");
    assert_eq!(format!("{value:?}"), "ResponseValue(redacted)");
}

#[test]
fn probe_envelope_shape_matches_the_previous_derived_parser() {
    // These fixtures reproduce the previous strict parser solely as a
    // differential oracle; production no longer builds its String fields or
    // errors containing Unexpected::Str when a field has the wrong type.
    #[derive(serde::Deserialize)]
    struct Envelope {
        #[serde(rename = "id")]
        _id: u64,
        #[serde(rename = "error")]
        _error: ErrorFields,
    }
    #[derive(serde::Deserialize)]
    struct ErrorFields {
        #[serde(rename = "class")]
        _class: String,
        #[serde(rename = "reason")]
        _reason: String,
    }
    let fields = r#"{"class":"integrity","reason":"auth-tag-mismatch"}"#;
    let mut wires = vec![
        format!(r#"{{"id":1,"error":{fields}}}"#),
        format!(r#"{{"id":"secret","id":1,"error":{fields}}}"#),
        format!(r#"{{"id":1,"error":"secret","error":{fields}}}"#),
        format!(r#"{{"id":1,"error":{fields},"error":{fields}}}"#),
        format!(r#"{{"id":1,"i\u0064":1,"error":{fields}}}"#),
        format!(r#"{{"id":1,"error":{fields},"unknown":"secret","unknown":{{"nested":[null,true]}}}}"#),
        format!(r#"{{"id":1,"error":{fields},"class":0,"class":1}}"#),
        r#"{"id":1,"error":{"class":"secret","class":"integrity","reason":"auth-tag-mismatch"}}"#.into(),
        r#"{"id":1,"error":{"class":false,"class":"integrity","reason":"auth-tag-mismatch"}}"#.into(),
        r#"{"id":1,"error":{"class":"integrity","reason":"secret","reason":"auth-tag-mismatch"}}"#.into(),
        r#"{"id":1,"error":{"cl\u0061ss":"integrity","re\u0061son":"auth-tag-mismatch"}}"#.into(),
        r#"{"id":1,"error":{"class":"integrity","reason":"auth-tag-mismatch","id":0,"id":1,"unknown":0,"unknown":1}}"#.into(),
        r#"{"id":1,"error":{"class":"integrity"}}"#.into(),
        r#"{"id":1,"error":{"reason":"auth-tag-mismatch"}}"#.into(),
        r#"{"id":1,"error":{"class":"integrity","reason":false}}"#.into(),
        r#"{"id":1,"error":null}"#.into(),
        r#"{"id":1}"#.into(),
        format!(r#"{{"error":{fields}}}"#),
    ];
    for id in [
        "0",
        "-0",
        "-1",
        "1.0",
        "1e0",
        "18446744073709551615",
        "18446744073709551616",
        "null",
        "true",
        r#""secret""#,
    ] {
        wires.push(format!(r#"{{"id":{id},"error":{fields}}}"#));
    }
    for wire in wires {
        let old = serde_json::from_str::<Envelope>(&wire).is_ok();
        let value = response::parse(&wire, 1).unwrap();
        assert_eq!(value.valid_probe_envelope(), old, "shape: {wire}");
    }
}

#[test]
fn guarded_json_keeps_the_default_recursion_and_syntax_limits() {
    let nested = |open: &str, close: &str| format!("{}0{}", open.repeat(130), close.repeat(130));
    for wire in [
        nested("[", "]"),
        format!(r#"{{"id":1,"pad":{}}}"#, nested("[", "]")),
        format!(r#"{{"id":1,"pad":{}}}"#, nested(r#"{"a":"#, "}")),
        format!(r#"{{"id":1,"items":[{{"unit":0}},{}]}}"#, nested("[", "]")),
        format!(r#"{{"id":1,"error":{{"class":{}}}}}"#, nested("[", "]")),
        r#"{"secret":"value"} trailing"#.into(),
        r#"{"secret":"\uD800"}"#.into(),
        r#"{"id":1,"\uD800":0}"#.into(),
        r#"{"id":1,"items":[{"unit":0},{"data":"\uD800"}]}"#.into(),
        r#"{"id":1,"pad":[1,]}"#.into(),
        r#"{"id":1,"pad":[1e999]}"#.into(),
        "1e10000".into(),
    ] {
        assert!(serde_json::from_str::<serde_json::Value>(&wire).is_err());
        assert!(
            response::parse(&wire, 1).is_err(),
            "accepted: {}",
            &wire[..20]
        );
    }
}

#[test]
fn adopting_a_unique_slice_wipes_its_original_initialized_capacity() {
    let bytes = tokio_tungstenite::tungstenite::Bytes::from(vec![b'Q'; SECRET_LEN]);
    let address = bytes.as_ptr();
    // Register the original initialized allocation, including the prefix and
    // suffix that will be outside the subsequently exposed slice.
    let watch = Watch::initialized(&bytes);
    let slice = bytes.slice(23..SECRET_LEN - 29);
    drop(bytes);
    let frame = response::own_message(Message::Binary(slice));
    assert_eq!(frame.expose().as_ptr(), address);
    assert_eq!(frame.expose().len(), SECRET_LEN - 23 - 29);
    assert!(frame.expose().iter().all(|byte| *byte == b'Q'));
    drop(frame);
    let inspection = watch.finish();
    assert_eq!(inspection.freed, 1);
    assert!(
        inspection.all_zero,
        "sliced source capacity survived: {inspection:?}"
    );
}

#[test]
fn replacing_a_duplicate_field_wipes_its_previous_string() {
    let wire = format!(
        r#"{{"items":[{{"data":"{}","data":false}}]}}"#,
        "Q".repeat(SECRET_LEN)
    );
    let watch = Watch::plain_sizes([SECRET_LEN, 0]);
    let value = response::parse(&wire, 1).unwrap();
    let inspection = watch.finish();
    assert!(first_data(&value).is_none());
    assert_eq!(inspection.allocated, 1);
    assert_eq!(inspection.freed, 1);
    assert!(inspection.all_zero);
}

/// Parse `wire` with page locking on, and return the value and the page
/// locks the parse attempted.
fn parse_counting_page_locks(wire: &str) -> (response::Value, u64) {
    use maki_crypto::secret::{page_lock_attempts, page_locking_enabled, set_page_locking};

    let previous = page_locking_enabled();
    set_page_locking(true);
    let before = page_lock_attempts();
    let value = response::parse(wire, 1);
    let attempts = page_lock_attempts() - before;
    set_page_locking(previous);
    (value.unwrap(), attempts)
}

/// A frame can repeat a read member as often as `max_frame_bytes` allows;
/// only the last occurrence counts. Each fresh guarded string is a page lock
/// (an `mlock`, and a `munlock` at release, under one process-wide lock), so
/// a later occurrence reuses the strings that replaced values gave back.
#[test]
fn repeated_read_members_reuse_their_guarded_strings() {
    const REPEATS: usize = 20_000;
    // One lock per kept string of the first occurrence; the margin absorbs
    // other tests' buffers created meanwhile, far below one per repeat.
    let bound = REPEATS as u64 / 10;

    let wire = format!(
        r#"{{"id":1,"items":[{{"unit":7,"data":"QUJDRA=="{}, "data":"Qg=="}}]}}"#,
        r#","data":"QQ==""#.repeat(REPEATS)
    );
    let (value, attempts) = parse_counting_page_locks(&wire);
    assert!(attempts < bound, "{attempts} page locks for repeated data");
    assert_eq!(first_data(&value), Some("Qg=="));

    let wire = format!(
        r#"{{"id":1,{}"items":[{{"unit":7,"data":"Qg=="}}]}}"#,
        r#""items":[{"unit":7,"data":"QUJDRA=="}],"#.repeat(REPEATS)
    );
    let (value, attempts) = parse_counting_page_locks(&wire);
    assert!(attempts < bound, "{attempts} page locks for repeated items");
    assert_eq!(first_data(&value), Some("Qg=="));
    let output = response::decode(&value, &[(7, &[])]).unwrap();
    assert_eq!(output[0].expose(), b"B");

    let wire = format!(
        r#"{{"id":1,{}"error":{{"class":"integrity","reason":"x"}}}}"#,
        r#""error":{"class":"retryable","reason":"slow down"},"#.repeat(REPEATS)
    );
    let (value, attempts) = parse_counting_page_locks(&wire);
    assert!(
        attempts < bound,
        "{attempts} page locks for repeated errors"
    );
    let error = value.get("error").unwrap();
    assert_eq!(error.get("class").unwrap().as_str(), Some("integrity"));
    assert_eq!(error.get("reason").unwrap().as_str(), Some("x"));
    assert!(!value.valid_probe_envelope());

    // An occurrence that keeps no string in between (another type) must not
    // cost the next one a new allocation either.
    let wire = format!(
        r#"{{"id":1,{}"items":[{{"unit":7{}, "data":"Qg=="}}]}}"#,
        r#""error":{"class":"retryable","reason":"slow down"},"error":0,"#.repeat(REPEATS / 2)
            + &r#""items":[{"unit":7,"data":"QUJDRA=="}],"items":[0],"#.repeat(REPEATS / 2),
        r#","data":"QQ==","data":0"#.repeat(REPEATS)
    );
    let (value, attempts) = parse_counting_page_locks(&wire);
    assert!(
        attempts < bound,
        "{attempts} page locks for alternating members"
    );
    assert!(value.get("error").unwrap().as_str().is_none());
    assert_eq!(first_data(&value), Some("Qg=="));
}

/// A later occurrence replaces the whole value: members only an earlier
/// occurrence had are gone, and a shorter string keeps no byte of the one
/// it replaces.
#[test]
fn reused_strings_keep_only_the_last_occurrence() {
    let value = response::parse(
        r#"{"error":{"class":"integrity","reason":"longer"},"error":{"reason":"r"},
            "items":[{"unit":1,"data":"QUJDRA=="},{"unit":2,"data":"QQ=="}],
            "items":[{"data":"Qg=="}]}"#,
        2,
    )
    .unwrap();
    let error = value.get("error").unwrap();
    assert!(error.get("class").is_none());
    assert_eq!(error.get("reason").unwrap().as_str(), Some("r"));
    let (length, items) = value.get("items").unwrap().as_array().unwrap();
    assert_eq!((length, items.len()), (1, 1));
    assert!(items[0].get("unit").is_none());
    assert_eq!(items[0].get("data").unwrap().as_str(), Some("Qg=="));
}
