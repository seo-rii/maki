//! Thread-local log capture for integration tests that share tracing callsites.
//! Each test binary owns one capture. Every fixture installs its subscriber
//! before any test or engine worker can register a callsite on another thread.

use std::cell::RefCell;
use std::io::{self, Write};
use std::sync::Once;

thread_local! {
    static CAPTURE: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

struct Lines;

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        CAPTURE.with_borrow_mut(|buffer| {
            if let Some(buffer) = buffer {
                buffer.extend_from_slice(bytes);
            }
        });
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct LogCapture {
    level: tracing::Level,
    installed: Once,
}

impl LogCapture {
    pub const fn new(level: tracing::Level) -> Self {
        Self {
            level,
            installed: Once::new(),
        }
    }

    pub fn install(&self) {
        self.installed.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(self.level)
                .with_writer(|| Lines)
                .finish();
            tracing::subscriber::set_global_default(subscriber).unwrap();
        });
    }

    pub fn capture<T>(&self, run: impl FnOnce() -> T) -> (T, String) {
        self.install();
        let previous = CAPTURE.replace(Some(Vec::new()));
        let value = run();
        let bytes = CAPTURE.replace(previous).unwrap();
        (value, String::from_utf8(bytes).unwrap())
    }
}
