//! The fuzz harness's way into the gRPC provider's reading of a response
//! (`fuzz/harness`, target `grpc_response`). Built only with the `fuzzing`
//! feature, which only the harness enables: nothing here is part of the
//! provider.
//!
//! An input is one response, or a part of one. Its first byte selects the
//! part (modulo 3):
//!
//! - [`HEADERS`]: the initial headers. Two bytes give the HTTP status
//!   (100 to 599), the rest are header lines (`name:value`). They go
//!   through `initial_headers`, and where they carry a trailers-only status,
//!   through tonic's own reading of it (`Status::from_header_map`) to
//!   `map_status`.
//! - [`BODY`]: the body. Records follow: a byte below [`FAILURE`] is a
//!   DATA frame of that many bytes, which follow it; [`FAILURE`] ends the
//!   body with a transport failure, a status of the code the next byte
//!   selects among those tonic makes of an HTTP/2 error; any other ends the
//!   body with trailers, whose header lines are the rest of the input. The
//!   provider's `BoundedResponseBody` (a message limit of [`LIMIT`] bytes)
//!   is first polled to its end over these frames, which gives what a call
//!   must return: success only for one whole message, decoded as the
//!   response to a request of [`UNITS`] and echoing them, with OK trailers;
//!   otherwise a contract violation for what the body refused or a message
//!   that does not decode, the class of the transport failure, or that of
//!   the trailers' status as tonic reads it (`map_status`). Then tonic's own
//!   client (`Grpc::unary`) makes the call as the provider does, over the
//!   provider's `BoundedResponseChannel` and `ResponseCodec` answered with
//!   the same frames, followed by the echo check, and must return that.
//! - [`MESSAGE`]: one message's protobuf bytes, after a byte that gives the
//!   number of items requested (one to four, units 30 upwards), through
//!   `decode_response` and the echo check (`echoed`).

use std::collections::VecDeque;
use std::future::Future as _;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use http_body::Body as _;
use maki_crypto::{CryptoError, SecretBuffer};
use prost::Message as _;
use tonic::codegen::http::uri::PathAndQuery;
use tonic::codegen::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use tonic::codegen::Bytes;

use crate::protected::{WireItem, WireRequest, WireResponse};
use crate::{
    decode_response, echoed, initial_headers, map_status, Answered, BoundedResponseBody,
    BoundedResponseChannel, ReceiveContractError, ResponseCodec, ResponseFraming,
};

pub const HEADERS: u8 = 0;
pub const BODY: u8 = 1;
pub const MESSAGE: u8 = 2;
/// The largest message the target's provider accepts.
pub const LIMIT: usize = 256;
/// The units of the request a body answers.
pub const UNITS: [u64; 2] = [30, 31];

/// Read the part of a response `data` selects, and return whether the
/// provider accepted it: headers after which it reads the body, a body of
/// one message with OK trailers whose items answer the request, a message
/// whose items do. Panics where a status is classified from anything but
/// its code and the allowlisted metadata, where the body passes on what its
/// framing refused, or where tonic's call over the provider's channel
/// returns anything but what the frames the body passed call for.
pub fn response(data: &[u8]) -> bool {
    let Some((&selector, rest)) = data.split_first() else {
        return false;
    };
    match selector % 3 {
        HEADERS => headers(rest),
        BODY => body(rest),
        _ => {
            let Some((&count, message)) = rest.split_first() else {
                return false;
            };
            let expected: Vec<u64> = (0..1 + u64::from(count % 4)).map(|i| 30 + i).collect();
            items(message, &expected).is_some()
        }
    }
}

/// Header lines as `name:value`; lines that are not a header are skipped.
fn header_map(lines: &[u8]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for line in lines.split(|byte| *byte == b'\n') {
        let Some(at) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(&line[..at]),
            HeaderValue::from_bytes(&line[at + 1..]),
        ) {
            headers.append(name, value);
        }
    }
    headers
}

/// The error a status read from `headers` maps to, checked against what
/// the headers allow.
fn classified(headers: &HeaderMap) -> Option<CryptoError> {
    let status = tonic::Status::from_header_map(headers)?;
    let error = map_status(&status);
    let reasons: Vec<&[u8]> = headers
        .get_all("maki-crypto-error")
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    if matches!(
        error,
        CryptoError::Integrity(_) | CryptoError::UnsupportedContext(_)
    ) {
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(
            matches!(
                reasons.as_slice(),
                [b"auth-tag-mismatch"
                    | b"context-mismatch"
                    | b"unsupported-format-version"
                    | b"unsupported-compatibility-id"]
            ),
            "a refusal read from {reasons:?}"
        );
    }
    // Nothing a peer sends carries the provider's own provenance.
    assert!(
        !matches!(error, CryptoError::Contract(_)),
        "a remote status read as a local contract violation"
    );
    Some(error)
}

fn headers(data: &[u8]) -> bool {
    let [high, low, lines @ ..] = data else {
        return false;
    };
    let status = StatusCode::from_u16(100 + u16::from_be_bytes([*high, *low]) % 500)
        .expect("a three-digit status");
    let mut headers = header_map(lines);
    match initial_headers(status, &mut headers, &Default::default()) {
        Ok(()) => {
            assert!(headers.get("grpc-message").is_none());
            assert!(headers.get("grpc-status-details-bin").is_none());
            // A trailers-only answer: tonic reads its status from these
            // headers, and it is never a success.
            if let Some(error) = classified(&headers) {
                drop(error);
                assert_ne!(headers["grpc-status"], "0");
            }
            true
        }
        Err(status) => {
            drop(status);
            false
        }
    }
}

/// The record that ends a body with a transport failure.
pub const FAILURE: u8 = 0x80;

/// The codes tonic gives a transport failure inside a body: those it makes
/// of an HTTP/2 error, and `Unknown` for any other.
const TRANSPORT_CODES: [tonic::Code; 6] = [
    tonic::Code::Unknown,
    tonic::Code::Unavailable,
    tonic::Code::Internal,
    tonic::Code::Cancelled,
    tonic::Code::ResourceExhausted,
    tonic::Code::PermissionDenied,
];

/// One record of a body input.
#[derive(Clone)]
enum Record {
    Data(Bytes),
    /// A transport failure inside the body, as tonic hands it on.
    Failure(tonic::Code),
    Trailers(HeaderMap),
}

fn records(mut data: &[u8]) -> Vec<Record> {
    let mut records = Vec::new();
    while let Some((&tag, rest)) = data.split_first() {
        match tag {
            0..FAILURE => {
                let (chunk, rest) = rest.split_at(usize::from(tag).min(rest.len()));
                records.push(Record::Data(Bytes::copy_from_slice(chunk)));
                data = rest;
            }
            FAILURE => {
                let code = rest.first().map_or(tonic::Code::Unknown, |byte| {
                    TRANSPORT_CODES[usize::from(*byte) % TRANSPORT_CODES.len()]
                });
                records.push(Record::Failure(code));
                break;
            }
            _ => {
                records.push(Record::Trailers(header_map(rest)));
                break;
            }
        }
    }
    records
}

/// A body's frames, delivered as they arrived.
struct Frames(VecDeque<Record>);

impl http_body::Body for Frames {
    type Data = Bytes;
    type Error = tonic::Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        Poll::Ready(match self.0.pop_front() {
            None => None,
            Some(Record::Data(bytes)) => Some(Ok(http_body::Frame::data(bytes))),
            Some(Record::Failure(code)) => Some(Err(tonic::Status::new(code, "transport failure"))),
            Some(Record::Trailers(trailers)) => Some(Ok(http_body::Frame::trailers(trailers))),
        })
    }
}

/// The transport's body of `records`, as tonic's channel hands it on.
fn transport(records: &[Record]) -> tonic::body::Body {
    tonic::body::Body::new(Frames(records.iter().cloned().collect()))
}

/// How the provider's body ended.
enum End {
    /// The body refused what it read: a receive contract violation.
    Refused,
    /// The transport failed, with this status.
    Failed(tonic::Status),
    /// The body passed these trailers.
    Trailers(HeaderMap),
}

/// Poll the provider's body over `records` to its end, taking every frame it
/// passes: the message bytes it passed and how it ended.
fn read(records: &[Record]) -> (Vec<u8>, End) {
    let mut body = BoundedResponseBody {
        inner: transport(records),
        framing: ResponseFraming::new(LIMIT),
        finished: false,
        answered: Default::default(),
    };
    let mut context = Context::from_waker(Waker::noop());
    let mut message = Vec::new();
    let mut end = None;
    loop {
        let frame = match Pin::new(&mut body).poll_frame(&mut context) {
            Poll::Ready(frame) => frame,
            Poll::Pending => panic!("a body of ready frames is pending"),
        };
        if frame.is_some() {
            assert!(end.is_none(), "a frame after the body ended");
        }
        match frame {
            None => break,
            Some(Err(status)) => {
                if std::error::Error::source(&status)
                    .is_some_and(|source| source.is::<ReceiveContractError>())
                {
                    assert!(matches!(map_status(&status), CryptoError::Contract(_)));
                    end = Some(End::Refused);
                } else {
                    // Passed on as the transport failed, never as a refusal.
                    assert!(
                        matches!(records.last(), Some(Record::Failure(code)) if *code == status.code()),
                        "a refusal without the provider's own provenance: {status:?}"
                    );
                    end = Some(End::Failed(status));
                }
            }
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => message.extend_from_slice(&data),
                Err(frame) => {
                    let found = frame.into_trailers().expect("data or trailers");
                    end = Some(End::Trailers(found));
                }
            },
        }
        if end.is_some() {
            assert!(body.is_end_stream(), "a finished body that does not say so");
        }
    }
    let end = end.expect("a body that ends passes its trailers, refuses or fails");
    (message, end)
}

/// A transport that answers its one call with a response made up in advance.
struct Canned(Option<tonic::codegen::http::Response<tonic::body::Body>>);

impl tonic::codegen::Service<tonic::codegen::http::Request<tonic::body::Body>> for Canned {
    type Response = tonic::codegen::http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: tonic::codegen::http::Request<tonic::body::Body>) -> Self::Future {
        std::future::ready(Ok(self.0.take().expect("one call")))
    }
}

/// A call as the provider makes it (`send`), through tonic's own client over
/// the provider's bounded channel and codec, answered with a body of
/// `records`: its items, or the error, and whether the peer answered.
fn exchange(records: &[Record]) -> (Result<Vec<WireItem>, CryptoError>, bool) {
    let mut response = tonic::codegen::http::Response::new(transport(records));
    response
        .headers_mut()
        .insert("content-type", HeaderValue::from_static("application/grpc"));
    let answered = Answered::default();
    let mut grpc = tonic::client::Grpc::new(BoundedResponseChannel {
        inner: Canned(Some(response)),
        limit: LIMIT,
        answered: answered.clone(),
    })
    .max_decoding_message_size(LIMIT)
    .max_encoding_message_size(LIMIT);
    let codec = ResponseCodec {
        inner: Default::default(),
        requested: UNITS.len(),
    };
    let result = {
        let call = grpc.unary(
            tonic::Request::new(WireRequest::default()),
            PathAndQuery::from_static("/maki.CryptoService/DecryptBatch"),
            codec,
        );
        let mut call = std::pin::pin!(call);
        match call.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => result,
            Poll::Pending => panic!("a call answered with ready frames is pending"),
        }
    };
    let result = result
        .map_err(|status| map_status(&status))
        .and_then(|response| echoed(response.into_inner().items, &UNITS));
    (result, answered.get())
}

fn contract() -> CryptoError {
    CryptoError::Contract(String::new())
}

fn body(data: &[u8]) -> bool {
    let records = records(data);
    let (message, end) = read(&records);
    // What passed is a prefix of one message within the limit.
    let length = message.get(..5).map(|header| {
        assert_eq!(header[0], 0, "a compressed message");
        let length = u32::from_be_bytes(header[1..].try_into().expect("a message header")) as usize;
        assert!(length <= LIMIT, "a message of {length} bytes passed");
        assert!(message.len() <= 5 + length, "more than one message passed");
        length
    });
    let whole = length.is_some_and(|length| message.len() == 5 + length);
    // A reader of what passed expects this. Tonic decodes a whole message
    // before it reads further, so a message that does not decode is refused
    // however the body ends; the items are checked against the request only
    // after an OK status.
    let expected = if whole && decode_response(&message[5..], UNITS.len()).is_err() {
        Some(contract())
    } else {
        match &end {
            End::Refused => Some(contract()),
            End::Failed(status) => Some(map_status(status)),
            End::Trailers(trailers) => {
                assert!(trailers.get("grpc-message").is_none());
                assert!(trailers.get("grpc-status-details-bin").is_none());
                assert!(
                    message.is_empty() || whole,
                    "trailers passed inside a message"
                );
                let error = classified(trailers).expect("passed trailers carry a status");
                if trailers["grpc-status"] != "0" {
                    Some(error)
                } else {
                    assert!(whole, "a success without a message");
                    items(&message[5..], &UNITS).is_none().then(contract)
                }
            }
        }
    };
    // Tonic's client over the provider's channel must agree.
    let (result, answered) = exchange(&records);
    match (&expected, &result) {
        (None, Ok(items)) => {
            for (item, unit) in items.iter().zip(UNITS) {
                assert_eq!(item.unit_index, unit);
            }
        }
        (Some(expected), Err(error)) => assert_eq!(
            std::mem::discriminant(expected),
            std::mem::discriminant(error),
            "the call failed as {error:?}, where {expected:?} was expected"
        ),
        (None, Err(error)) => panic!("the call failed as {error:?} where it should succeed"),
        (Some(expected), Ok(_)) => panic!("the call succeeded where {expected:?} was expected"),
    }
    // Only a status the trailers carry is the peer's answer, and a success
    // is one.
    if answered {
        assert!(
            matches!(end, End::Trailers(_)),
            "an answer without trailers"
        );
    }
    if result.is_ok() {
        assert!(answered, "a success that is not the peer's answer");
    }
    result.is_ok()
}

/// The items of one message as the provider reads them for a request of
/// `expected` units.
fn items(message: &[u8], expected: &[u64]) -> Option<Vec<WireItem>> {
    let response = match decode_response(message, expected.len()) {
        Ok(response) => response,
        Err(status) => {
            assert!(matches!(map_status(&status), CryptoError::Contract(_)));
            return None;
        }
    };
    assert!(
        response.items.len() <= expected.len(),
        "an extra item decoded"
    );
    let again = response.encode_to_vec();
    let back = decode_response(again.as_slice(), expected.len())
        .expect("a decoded response decodes again");
    assert_eq!(back, response, "a response changed in a round trip");
    let items = echoed(response.items, expected).ok()?;
    for (item, unit) in items.iter().zip(expected) {
        assert_eq!(item.unit_index, *unit);
    }
    Some(items)
}

fn item(unit: u64, data: &[u8]) -> WireItem {
    WireItem {
        unit_index: unit,
        data: SecretBuffer::from_slice(data),
    }
}

fn message(items: Vec<WireItem>) -> Vec<u8> {
    WireResponse { items }.encode_to_vec()
}

/// A message as a gRPC body frames it.
fn framed(message: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0];
    bytes.extend_from_slice(&(message.len() as u32).to_be_bytes());
    bytes.extend_from_slice(message);
    bytes
}

/// `bytes` as DATA records of at most `chunk` bytes.
fn data(bytes: &[u8], chunk: usize) -> Vec<u8> {
    let mut records = Vec::new();
    for part in bytes.chunks(chunk) {
        records.push(part.len() as u8);
        records.extend_from_slice(part);
    }
    records
}

fn trailers(lines: &str) -> Vec<u8> {
    [&[0xff][..], lines.as_bytes()].concat()
}

/// `selector` followed by `parts`.
fn input(selector: u8, parts: &[&[u8]]) -> Vec<u8> {
    [&[selector][..], &parts.concat()].concat()
}

/// The committed seeds of `grpc_response`: what a server that speaks the
/// documented contract sends, through tonic's framing, and the shapes the
/// provider must refuse. A seed's name says what [`response`] returns for
/// it (`valid-` true, `refused-` false, `noise-` either).
pub fn seeds() -> Vec<(String, Vec<u8>)> {
    let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, bytes: Vec<u8>| seeds.push((name.to_string(), bytes));
    let payload = |i: u8| -> Vec<u8> { (0..32).map(|b| b ^ i).collect() };
    let status = |code: u16, lines: &str| -> Vec<u8> {
        input(HEADERS, &[&(code - 100).to_be_bytes(), lines.as_bytes()])
    };
    add(
        "valid-headers",
        status(200, "content-type:application/grpc"),
    );
    add(
        "valid-headers-trailers-only-error",
        status(
            200,
            "content-type:application/grpc\ngrpc-status:14\ngrpc-message:upstream%20down",
        ),
    );
    add(
        "valid-headers-integrity",
        status(
            200,
            "grpc-status:9\nmaki-crypto-error:auth-tag-mismatch\ngrpc-status-details-bin:!!",
        ),
    );
    add(
        "refused-headers-initial-success",
        status(200, "content-type:application/grpc\ngrpc-status:0"),
    );
    add(
        "refused-headers-two-statuses",
        status(200, "grpc-status:14\ngrpc-status:0"),
    );
    add(
        "refused-headers-invalid-status",
        status(200, "grpc-status:017"),
    );
    add(
        "refused-headers-intermediary",
        status(502, "content-type:text/html"),
    );
    add(
        "valid-headers-error-on-http-error",
        status(503, "grpc-status:8"),
    );

    let two = message(vec![item(30, &payload(1)), item(31, &payload(2))]);
    let ok = trailers("grpc-status:0");
    add("valid-body", input(BODY, &[&data(&framed(&two), 100), &ok]));
    add(
        "valid-body-split-header",
        input(BODY, &[&data(&framed(&two), 3), &ok]),
    );
    add(
        "valid-body-unknown-field-and-status-text",
        input(
            BODY,
            &[
                &data(
                    &framed(
                        &[
                            two.clone(),
                            vec![0x22, 3, b'a', b'b', b'c'],
                            vec![0x28, 0x05],
                        ]
                        .concat(),
                    ),
                    64,
                ),
                &trailers("grpc-status:0\ngrpc-message:%ff\ngrpc-status-details-bin:not base64!"),
            ],
        ),
    );
    add(
        "refused-body-error-status",
        input(
            BODY,
            &[
                &data(&framed(&two), 100),
                &trailers("grpc-status:9\nmaki-crypto-error:context-mismatch"),
            ],
        ),
    );
    add(
        "refused-body-two-messages",
        input(
            BODY,
            &[&data(&[framed(&two), framed(&two)].concat(), 100), &ok],
        ),
    );
    add(
        "refused-body-ends-inside-message",
        input(BODY, &[&data(&framed(&two)[..20], 100), &ok]),
    );
    add(
        "refused-body-without-trailers",
        input(BODY, &[&data(&framed(&two), 100)]),
    );
    add("refused-body-success-without-message", input(BODY, &[&ok]));
    add(
        "refused-body-transport-failure-first",
        input(BODY, &[&[FAILURE]]),
    );
    add(
        "refused-body-transport-failure-inside-message",
        input(BODY, &[&data(&framed(&two)[..20], 100), &[FAILURE, 1]]),
    );
    add(
        "refused-body-transport-failure-after-message",
        input(BODY, &[&data(&framed(&two), 100), &[FAILURE, 4]]),
    );
    add(
        "refused-body-compressed",
        input(
            BODY,
            &[&data(&[&[1][..], &framed(&two)[1..]].concat(), 100), &ok],
        ),
    );
    add(
        "refused-body-beyond-limit",
        input(
            BODY,
            &[
                &data(&framed(&message(vec![item(30, &[7; LIMIT])])), 100),
                &ok,
            ],
        ),
    );
    add(
        "refused-body-missing-status",
        input(BODY, &[&data(&framed(&two), 100), &trailers("x-other:1")]),
    );
    add(
        "refused-body-items-swapped",
        input(
            BODY,
            &[
                &data(
                    &framed(&message(vec![item(31, &payload(1)), item(30, &payload(2))])),
                    100,
                ),
                &ok,
            ],
        ),
    );

    let count = |n: u8| [n - 1];
    let units =
        |n: u64| -> Vec<WireItem> { (0..n).map(|i| item(30 + i, &payload(i as u8))).collect() };
    add(
        "valid-message-one",
        input(MESSAGE, &[&count(1), &message(units(1))]),
    );
    add(
        "valid-message-four",
        input(MESSAGE, &[&count(4), &message(units(4))]),
    );
    add(
        "valid-message-empty-payload",
        input(MESSAGE, &[&count(1), &message(vec![item(30, &[])])]),
    );
    add(
        "refused-message-fewer-items",
        input(MESSAGE, &[&count(3), &message(units(2))]),
    );
    add(
        "refused-message-extra-item",
        input(MESSAGE, &[&count(2), &message(units(3))]),
    );
    add(
        "refused-message-wrong-unit",
        input(MESSAGE, &[&count(1), &message(vec![item(29, &payload(0))])]),
    );
    let whole = message(units(2));
    add(
        "refused-message-cut",
        input(MESSAGE, &[&count(2), &whole[..whole.len() - 3]]),
    );
    add(
        "refused-message-length-beyond-message",
        input(
            MESSAGE,
            &[&count(1), &[0x0a, 0x10, 0x08, 0x1e, 0x12, 0x7f, 0x00]],
        ),
    );
    add(
        "refused-message-invalid-wire-type",
        input(MESSAGE, &[&count(1), &[0x0f, 0x00]]),
    );
    let mut noise = whole.clone();
    noise[3] ^= 0x40;
    add("noise-message-two", input(MESSAGE, &[&count(2), &noise]));
    seeds
}
