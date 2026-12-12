//! Shared directly by the binaries so the privileged helper retains its
//! std-only output path without linking any other workspace crate.
use std::io::{self, Write};

/// A diagnostic that cannot be delivered must not mask the command's
/// exit status with a panic.
macro_rules! diagnostic {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($arg)*);
    }};
}
pub(crate) use diagnostic;

pub(crate) fn print_stdout(text: &str) -> io::Result<()> {
    write_output(io::stdout().lock(), |out| out.write_all(text.as_bytes()))
}

/// A reader such as `head` may leave once it has its answer. The command
/// decides how any other output error affects its verdict, especially
/// after a durable state change.
pub(crate) fn write_output<W: Write>(
    mut out: W,
    write: impl FnOnce(&mut W) -> io::Result<()>,
) -> io::Result<()> {
    match write(&mut out).and_then(|()| out.flush()) {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingWriter {
        on_flush: bool,
        kind: io::ErrorKind,
    }

    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.on_flush {
                Ok(buf.len())
            } else {
                Err(self.kind.into())
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(self.kind.into())
        }
    }

    #[test]
    fn broken_pipe_is_ignored_on_write_and_flush() {
        for on_flush in [false, true] {
            for kind in [io::ErrorKind::BrokenPipe, io::ErrorKind::Other] {
                let result =
                    write_output(FailingWriter { on_flush, kind }, |out| out.write_all(b"ok"));
                if kind == io::ErrorKind::BrokenPipe {
                    result.unwrap();
                } else {
                    assert_eq!(result.unwrap_err().kind(), kind);
                }
            }
        }
    }
}
