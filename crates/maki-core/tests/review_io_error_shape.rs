//! An I/O error has one shape in maki-core's errors. maki-format wraps the
//! I/O errors of its stores in `FormatError::Io`; converting one into a
//! `CoreError` or a `RecoveryError` yields the `Io` variant, never
//! `Format(FormatError::Io(_))`, so a consumer that classifies errors (the
//! adapter's errno, the deep check's inconclusive verdict) matches one arm
//! and cannot mistake a storage failure for a format verdict.

use std::io;

use maki_core::error::CoreError;
use maki_core::recovery::RecoveryError;
use maki_format::FormatError;

fn storage_full() -> FormatError {
    FormatError::Io(io::Error::new(io::ErrorKind::StorageFull, "ENOSPC"))
}

#[test]
fn a_wrapped_io_error_becomes_the_core_io_variant() {
    match CoreError::from(storage_full()) {
        CoreError::Io(error) => assert_eq!(error.kind(), io::ErrorKind::StorageFull),
        other => panic!("expected CoreError::Io, got {other:?}"),
    }
    let through_question_mark = || -> Result<(), CoreError> { Err(storage_full())? };
    assert!(matches!(through_question_mark(), Err(CoreError::Io(_))));
}

#[test]
fn a_wrapped_io_error_becomes_the_recovery_io_variant() {
    match RecoveryError::from(storage_full()) {
        RecoveryError::Io(error) => assert_eq!(error.kind(), io::ErrorKind::StorageFull),
        other => panic!("expected RecoveryError::Io, got {other:?}"),
    }
    let through_question_mark = || -> Result<(), RecoveryError> { Err(storage_full())? };
    assert!(matches!(through_question_mark(), Err(RecoveryError::Io(_))));
    // A core error carried into recovery keeps the same shape.
    assert!(matches!(
        RecoveryError::from(CoreError::from(storage_full())),
        RecoveryError::Io(_)
    ));
}

#[test]
fn other_format_errors_stay_format_errors() {
    assert!(matches!(
        CoreError::from(FormatError::BadChecksum("map".into())),
        CoreError::Format(FormatError::BadChecksum(_))
    ));
    assert!(matches!(
        RecoveryError::from(FormatError::BadChecksum("map".into())),
        RecoveryError::Format(FormatError::BadChecksum(_))
    ));
}
