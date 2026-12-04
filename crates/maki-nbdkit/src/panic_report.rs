//! What the plugin's panic boundaries report about a panic they caught:
//! its message, and how many they have caught. The boundaries are the
//! adapter's engine calls, the shim's nbdkit callbacks and startup; each
//! logs or returns the message and counts the panic, which `maki status`
//! (`panics_caught_total`) and `maki metrics` (`maki_panics_caught_total`)
//! report, so a caught panic can be alerted on without reading the log.

use std::any::Any;
use std::sync::atomic::{AtomicU64, Ordering};

static CAUGHT: AtomicU64 = AtomicU64::new(0);

/// Count a panic a boundary caught and render its payload as text: the
/// `&str` or `String` that `panic!` gives, or a fixed text for any other
/// payload (`std::panic::panic_any`). The payload is taken by value: a
/// reference to the `Box` would itself coerce to `&dyn Any` and never
/// downcast to the message.
pub(crate) fn caught(payload: Box<dyn Any + Send>) -> String {
    CAUGHT.fetch_add(1, Ordering::Relaxed);
    match payload.downcast::<String>() {
        Ok(message) => *message,
        Err(payload) => match payload.downcast_ref::<&'static str>() {
            Some(message) => (*message).to_string(),
            None => "panic payload is not a string".to_string(),
        },
    }
}

/// Panics the plugin's boundaries have caught since the process started.
pub(crate) fn caught_total() -> u64 {
    CAUGHT.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(body: impl FnOnce() + std::panic::UnwindSafe) -> Box<dyn Any + Send> {
        std::panic::catch_unwind(body).expect_err("the body panics")
    }

    #[test]
    fn every_payload_is_rendered_and_counted() {
        let before = caught_total();
        assert_eq!(caught(payload(|| panic!("literal"))), "literal");
        let value = 3;
        assert_eq!(
            caught(payload(move || panic!("formatted {value}"))),
            "formatted 3"
        );
        assert_eq!(
            caught(payload(|| std::panic::panic_any(7u32))),
            "panic payload is not a string"
        );
        // Other tests may catch panics meanwhile: the count is process-wide.
        assert!(caught_total() >= before + 3);
    }
}
