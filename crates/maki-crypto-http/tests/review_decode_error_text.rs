//! A response payload that fails to decode is refused with a fixed message
//! per cause. The base64 crate's own text names the offending byte and its
//! offset ("Invalid symbol 45, offset 4."), and the payload of a decrypt
//! response is the unit's plaintext: a response in the other base64
//! alphabet put the position and value of a plaintext sextet into an error
//! that reaches the logs. The hex decoder already used fixed messages.

use maki_crypto::CryptoError;
use maki_crypto_http::PayloadEncoding;

fn refusal(encoding: PayloadEncoding, input: &str) -> String {
    match encoding.decode(input) {
        Ok(_) => panic!("{input:?} decoded as {encoding:?}"),
        Err(CryptoError::Contract(message)) => message,
        Err(other) => panic!("{input:?} as {encoding:?}: {other:?}"),
    }
}

#[test]
fn a_base64_decode_failure_names_its_cause_without_the_payload() {
    let cases = [
        // Padded base64url answered for a `base64` mapping: `-` is 45 and
        // `_` is 95, at offset 4 and 9.
        (
            PayloadEncoding::Base64,
            "AAAA-AAAA_A=",
            "payload decode failed: a symbol outside the base64 alphabet, or misplaced padding",
        ),
        // Standard base64 answered for a `base64url` mapping: `+` is 43.
        (
            PayloadEncoding::Base64Url,
            "AAAAAA+A",
            "payload decode failed: a symbol outside the base64 alphabet, or misplaced padding",
        ),
        // `B` leaves non-zero bits after the last decoded byte.
        (
            PayloadEncoding::Base64,
            "AAB=",
            "payload decode failed: non-zero trailing bits in the last base64 symbol",
        ),
        (
            PayloadEncoding::Base64Url,
            "AAB",
            "payload decode failed: non-zero trailing bits in the last base64 symbol",
        ),
        // Padding where a symbol must be.
        (
            PayloadEncoding::Base64,
            "A=AA",
            "payload decode failed: a symbol outside the base64 alphabet, or misplaced padding",
        ),
    ];
    for (encoding, input, expected) in cases {
        let message = refusal(encoding, input);
        assert_eq!(message, expected, "{input:?} as {encoding:?}");
        for leak in ["offset", "45", "95", "43", "66", "61", "symbol 4", "4."] {
            assert!(
                !message.contains(leak),
                "{input:?} as {encoding:?} names a payload byte or position: {message}"
            );
        }
    }
}

/// The messages that never carried payload detail stay as they were.
#[test]
fn length_and_hex_refusals_keep_their_fixed_messages() {
    assert_eq!(
        refusal(PayloadEncoding::Base64, "AAAAA"),
        "payload decode failed: invalid base64 length"
    );
    assert_eq!(
        refusal(PayloadEncoding::Base64Url, "AAAAA"),
        "payload decode failed: invalid base64url length"
    );
    assert_eq!(
        refusal(PayloadEncoding::HexLower, "0g"),
        "payload decode failed: invalid hex digit"
    );
}
