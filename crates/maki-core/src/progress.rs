//! The observer of completed recovery work. It sits beside the modules that
//! report through it (recovery, the journal's verified rewrite and the slot
//! store's open and metadata passes) rather than in any one of them;
//! [`crate::recovery`] re-exports it under its public name.

/// Observes completed, bounded recovery work, without claiming that a new
/// checkpoint is durable. Recovery borrows the callback; neither the ready
/// volume nor its normal I/O path retains it.
pub type RecoveryProgress<'a> = dyn Fn() + Send + Sync + 'a;
