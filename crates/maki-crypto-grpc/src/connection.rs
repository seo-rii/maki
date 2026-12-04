//! An established channel can remain TCP-open while no longer making RPC
//! progress. Retire it on a retryable failure the peer did not answer (an
//! HTTP/2 reset, a lost connection), a timeout or caller cancellation. A
//! status the peer answered, a retryable one included (`Unavailable` from a
//! server shedding load, a proxy's 503), completed the call over a working
//! connection and keeps the channel: retiring it would add a TCP connection
//! and TLS handshake per answer to an endpoint that is already struggling.
//! A server that wants its clients to reconnect elsewhere closes the
//! connection (GOAWAY).
//! Preserve payload-free unfinished connection attempts: their separate bound
//! allows a slow successful handshake to outlive one RPC deadline. A channel
//! with no completed RPC is still retired after that initial progress window,
//! covering a completed handshake followed by a silent first RPC. A TLS
//! failure inside a call retires the channel at once, inside that window
//! too: kept, it would hand the next call to tonic's own reconnect, with the
//! request queued while the handshake fails again.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use tonic::transport::{Channel, Endpoint};

use maki_crypto::CryptoError;

/// The TCP connector, with the provider's resolver.
type HttpConnector = hyper_util::client::legacy::connect::HttpConnector<crate::Resolver>;

#[derive(Clone)]
enum ConnectionState {
    Connecting,
    Ready(Channel),
    Failed(ConnectionFailure),
}

/// The shared worker retains only an allowlisted failure category, and for
/// a transport failure the text of the deepest I/O error under it. The
/// transport error itself, and every other link of its chain, may contain
/// an endpoint URL or other peer text.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ConnectionFailure {
    Tls,
    /// The cause, as `io_cause` finds it.
    Transport(Option<Arc<str>>),
    Timeout,
}

impl ConnectionFailure {
    fn classify(error: &(dyn std::error::Error + 'static)) -> Self {
        // The typed rustls error, inside an io::Error too; never classify by
        // parsing an untrusted error message.
        if maki_crypto::tls_trust::endpoint_tls_error(error).is_some() {
            Self::Tls
        } else {
            Self::Transport(io_cause(error))
        }
    }

    fn into_crypto_error(self) -> CryptoError {
        match self {
            Self::Tls => {
                CryptoError::EndpointFatal("grpc TLS authentication or protocol failure".into())
            }
            Self::Transport(None) => CryptoError::Retryable("grpc connection failed".into()),
            Self::Transport(Some(cause)) => {
                CryptoError::Retryable(format!("grpc connection failed: {cause}"))
            }
            Self::Timeout => CryptoError::Retryable("grpc connection timed out".into()),
        }
    }
}

/// What a failed connection attempt shows of its cause: the text of the
/// deepest I/O error in its chain, the operating system's (a refused
/// connection) or the resolver's (a name that does not resolve), as the
/// HTTP transport shows it. No other link is shown: tonic's and
/// hyper-util's wrappers say only that the transport or the TCP connect
/// failed, and an unknown type may carry the URL. An I/O error that holds a
/// rustls error displays rustls's text, which can name what the peer's
/// certificate presents, so with one anywhere in the chain nothing is shown.
fn io_cause(error: &(dyn std::error::Error + 'static)) -> Option<Arc<str>> {
    let mut io = None;
    for cause in maki_crypto::error::causes(error) {
        if cause.is::<rustls::Error>() {
            return None;
        }
        if cause.is::<std::io::Error>() {
            io = Some(cause);
        }
    }
    io.map(|io| io.to_string().into())
}

/// The endpoint failure for a TLS error anywhere in `error`'s chain, the
/// connection attempt's classification applied to a failed call.
pub(super) fn tls_failure(error: &(dyn std::error::Error + 'static)) -> Option<CryptoError> {
    matches!(ConnectionFailure::classify(error), ConnectionFailure::Tls)
        .then(|| ConnectionFailure::Tls.into_crypto_error())
}

struct CachedChannel {
    state: watch::Receiver<ConnectionState>,
    worker: JoinHandle<()>,
    established: AtomicBool,
    started: Instant,
}

impl CachedChannel {
    fn new(endpoint: &Endpoint, connector: &HttpConnector, timeout: Duration) -> Arc<Self> {
        let (state, receiver) = watch::channel(ConnectionState::Connecting);
        let endpoint = endpoint.clone();
        let connector = connector.clone();
        // Channel::ready() only reserves a slot in tonic's tower buffer. A
        // lazy channel can transfer the whole RPC body into that buffer while
        // TLS is still pending, beyond the caller's cancellation lifetime.
        // Establish the connection without a request body; every caller owns
        // its plaintext until this shared attempt has completed.
        let worker = tokio::spawn(async move {
            let connected =
                tokio::time::timeout(timeout, endpoint.connect_with_connector(connector)).await;
            let failure = match connected {
                Ok(Ok(channel)) => {
                    state.send_replace(ConnectionState::Ready(channel));
                    return;
                }
                Ok(Err(error)) => ConnectionFailure::classify(&error),
                Err(_) => ConnectionFailure::Timeout,
            };
            // The message every waiter receives, which holds no URL.
            tracing::debug!(
                "gRPC connection attempt failed: {}",
                failure.clone().into_crypto_error()
            );
            state.send_replace(ConnectionState::Failed(failure));
        });
        Arc::new(Self {
            state: receiver,
            worker,
            established: AtomicBool::new(false),
            started: Instant::now(),
        })
    }
}

impl Drop for CachedChannel {
    fn drop(&mut self) {
        // An idle provider may preserve this bounded, payload-free worker,
        // but destroying/retiring the cache must not leave it detached.
        self.worker.abort();
    }
}

pub(super) struct ConnectionCache {
    endpoint: Endpoint,
    connector: HttpConnector,
    current: Mutex<Option<Arc<CachedChannel>>>,
    initial_progress_timeout: Duration,
}

impl ConnectionCache {
    pub(super) fn new(
        endpoint: Endpoint,
        connector: HttpConnector,
        initial_progress_timeout: Duration,
    ) -> Self {
        Self {
            endpoint,
            connector,
            // Start the connection/progress clock when the first RPC starts,
            // not when a possibly long-idle provider is constructed.
            current: Mutex::new(None),
            initial_progress_timeout,
        }
    }

    /// The connector every connection of this cache is dialed with.
    #[cfg(test)]
    pub(super) fn connector(&self) -> HttpConnector {
        self.connector.clone()
    }

    /// The cached channel slot. Every section under the lock only reads or
    /// replaces it, so a panic there (none is known) cannot leave it
    /// inconsistent: a poisoned lock is taken all the same, never turned
    /// into a panic of every later call, or into an abort when
    /// `Exchange::drop` runs while another panic unwinds.
    fn slot(&self) -> MutexGuard<'_, Option<Arc<CachedChannel>>> {
        self.current.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn exchange(&self) -> Exchange<'_> {
        let mut current = self.slot();
        // A payload-free attempt can finish after its final waiter left.
        // A later caller must reconnect rather than inherit that stale error.
        if current
            .as_ref()
            .is_some_and(|channel| matches!(*channel.state.borrow(), ConnectionState::Failed(_)))
        {
            *current = None;
        }
        let channel = current
            .get_or_insert_with(|| {
                CachedChannel::new(
                    &self.endpoint,
                    &self.connector,
                    self.initial_progress_timeout,
                )
            })
            .clone();
        Exchange {
            cache: self,
            channel,
            finished: false,
            retired: false,
        }
    }
}

pub(super) struct Exchange<'a> {
    cache: &'a ConnectionCache,
    channel: Arc<CachedChannel>,
    finished: bool,
    /// Retire the channel whatever its progress (see `Exchange::retire`).
    retired: bool,
}

impl Exchange<'_> {
    pub(super) async fn channel(&self) -> Result<Channel, CryptoError> {
        let mut state = self.channel.state.clone();
        loop {
            let observed = state.borrow_and_update().clone();
            match observed {
                ConnectionState::Ready(channel) => return Ok(channel),
                ConnectionState::Failed(failure) => return Err(failure.into_crypto_error()),
                ConnectionState::Connecting => {}
            }
            if state.changed().await.is_err() {
                return Err(CryptoError::Retryable(
                    "grpc connection worker stopped".into(),
                ));
            }
        }
    }

    pub(super) fn succeeded(&mut self) {
        self.channel.established.store(true, Ordering::Release);
        self.finished = true;
    }

    /// A status the peer answered, or another error that is not retryable,
    /// needs no reconnect.
    pub(super) fn preserve(&mut self) {
        // An application error still proves the transport connected. Future
        // failures must not receive the unfinished-handshake grace period.
        self.succeeded();
    }

    /// A TLS failure ended the call: tonic's reconnect inside the channel
    /// failed its handshake, so no connection is left under it, and the next
    /// call would reconnect the same way with its request queued in tonic.
    /// Retire the channel also when no RPC has completed on it and its
    /// initial progress window is still open, so the next call opens a
    /// connection through the payload-free attempt, whose failure proves its
    /// request unsent. As for any other failure, only the cached channel
    /// this exchange used is retired, never a replacement (see `Drop`).
    pub(super) fn retire(&mut self) {
        self.retired = true;
    }
}

impl Drop for Exchange<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let failed = matches!(*self.channel.state.borrow(), ConnectionState::Failed(_));
        let established = self.channel.established.load(Ordering::Acquire);
        if !self.retired
            && !failed
            && !established
            && self.channel.started.elapsed() < self.cache.initial_progress_timeout
        {
            return;
        }
        let mut current = self.cache.slot();
        // Concurrent RPCs may still reference an older channel. A late error
        // or cancellation must never evict a replacement another RPC opened.
        if current
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &self.channel))
        {
            *current = None;
            drop(current);
            let why = if self.retired {
                "a TLS failure ended a call"
            } else if failed {
                "its connection attempt failed"
            } else if established {
                "a call failed, timed out or was cancelled"
            } else {
                "no call completed within its initial progress window"
            };
            tracing::debug!("gRPC channel retired, the next call reconnects: {why}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("transport wrapper with https://credentials@private.invalid")]
    struct WrappedFailure(#[source] Box<dyn std::error::Error + Send + Sync>);

    #[test]
    fn typed_tls_errors_survive_nested_transport_and_io_wrappers() {
        let tls = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
        let error = WrappedFailure(Box::new(std::io::Error::other(std::io::Error::other(tls))));
        let failure = ConnectionFailure::classify(&error);
        assert_eq!(failure, ConnectionFailure::Tls);
        // Cloneable worker state carries no original URL, certificate or peer
        // text, even when several waiters observe the same failed handshake.
        for observed in [failure.clone(), failure] {
            let error = observed.into_crypto_error();
            assert_eq!(error.class(), maki_crypto::ErrorClass::EndpointFatal);
            assert_eq!(
                error.to_string(),
                "endpoint fatal: grpc TLS authentication or protocol failure"
            );
        }
    }

    /// rustls refuses a write once this side's TLS 1.2 keys reach their
    /// record limit: that ends the connection, not the endpoint.
    #[test]
    fn a_write_refused_at_the_tls12_record_limit_is_not_a_tls_failure() {
        let error = WrappedFailure(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::EncryptError,
        )));
        assert_eq!(
            ConnectionFailure::classify(&error),
            ConnectionFailure::Transport(None)
        );
        assert!(tls_failure(&error).is_none());
    }

    #[test]
    fn untrusted_tls_error_text_does_not_change_transport_classification() {
        let error = WrappedFailure(Box::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "invalid peer certificate: UnknownIssuer",
        )));
        assert!(matches!(
            ConnectionFailure::classify(&error),
            ConnectionFailure::Transport(_)
        ));
        assert_eq!(
            ConnectionFailure::classify(&error)
                .into_crypto_error()
                .class(),
            maki_crypto::ErrorClass::Retryable
        );
        assert_eq!(
            ConnectionFailure::Timeout.into_crypto_error().class(),
            maki_crypto::ErrorClass::Retryable
        );
    }

    /// A failed connect names its cause: the deepest I/O error's text (the
    /// operating system's, or the resolver's), never a wrapper's, which may
    /// hold the endpoint URL.
    #[test]
    fn a_failed_connect_names_the_io_error_under_its_wrappers() {
        for (cause, shown) in [
            (
                std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
                "connection refused",
            ),
            // The shape of a failed name lookup under hyper-util's
            // `ConnectError("dns error", ..)`.
            (
                std::io::Error::other(
                    "failed to lookup address information: Name or service not known",
                ),
                "failed to lookup address information: Name or service not known",
            ),
        ] {
            let error = WrappedFailure(Box::new(WrappedFailure(Box::new(cause))));
            let failure = ConnectionFailure::classify(&error);
            let error = failure.clone().into_crypto_error();
            assert_eq!(error.class(), maki_crypto::ErrorClass::Retryable);
            assert_eq!(
                error.to_string(),
                format!("retryable: grpc connection failed: {shown}")
            );
            assert!(!format!("{error:?}").contains("private.invalid"));
        }
    }

    /// An I/O error that holds a rustls error displays rustls's text, which
    /// can name what the peer's certificate presents: with one anywhere in
    /// the chain no cause is shown, also when it does not fail the endpoint.
    #[test]
    fn a_failed_connect_shows_no_cause_under_a_rustls_error() {
        let error = WrappedFailure(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::EncryptError,
        )));
        assert_eq!(
            ConnectionFailure::classify(&error)
                .into_crypto_error()
                .to_string(),
            "retryable: grpc connection failed"
        );
    }

    /// With no I/O error in the chain the message stays as it was.
    #[test]
    fn a_failed_connect_without_an_io_error_shows_no_cause() {
        #[derive(Debug, thiserror::Error)]
        #[error("https://credentials@private.invalid")]
        struct Leaf;
        let error = WrappedFailure(Box::new(Leaf));
        assert_eq!(
            ConnectionFailure::classify(&error)
                .into_crypto_error()
                .to_string(),
            "retryable: grpc connection failed"
        );
    }

    fn cache() -> ConnectionCache {
        ConnectionCache::new(
            Endpoint::from_static("http://127.0.0.1:1"),
            HttpConnector::new_with_resolver(crate::Resolver::new()),
            Duration::from_secs(4),
        )
    }

    /// The cache's lock guards a plain slot that no panic can leave
    /// inconsistent. A panic while it was held must neither turn every later
    /// call on the endpoint into a panic nor make `Exchange::drop` panic,
    /// which would abort the process while another panic unwinds.
    #[tokio::test]
    async fn a_poisoned_cache_lock_still_serves_and_retires_channels() {
        let cache = cache();
        let held = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _slot = cache.current.lock();
            panic!("simulated panic under the connection lock");
        }));
        assert!(held.is_err());
        assert!(cache.current.is_poisoned());
        let mut failed = cache.exchange();
        let old = failed.channel.clone();
        failed.retire();
        drop(failed);
        assert!(!Arc::ptr_eq(&cache.exchange().channel, &old));
    }

    #[tokio::test]
    async fn cancelling_unestablished_exchange_preserves_connection_attempt() {
        let cache = cache();
        let pending = cache.exchange();
        let original = pending.channel.clone();
        drop(pending);
        assert!(Arc::ptr_eq(&cache.exchange().channel, &original));
    }

    #[tokio::test]
    async fn a_failed_payload_free_attempt_is_not_reused_by_the_next_caller() {
        let cache = cache();
        let pending = cache.exchange();
        let original = pending.channel.clone();
        let mut state = original.state.clone();
        drop(pending);
        loop {
            let observed = state.borrow_and_update().clone();
            if matches!(observed, ConnectionState::Failed(_)) {
                break;
            }
            state.changed().await.unwrap();
        }
        assert!(!Arc::ptr_eq(&cache.exchange().channel, &original));
    }

    #[tokio::test(start_paused = true)]
    async fn no_successful_rpc_cannot_preserve_a_channel_forever() {
        let cache = cache();
        let first = cache.exchange();
        let old = first.channel.clone();
        tokio::time::advance(Duration::from_secs(4)).await;
        drop(first);
        assert!(!Arc::ptr_eq(&cache.exchange().channel, &old));
    }

    #[tokio::test]
    async fn a_retired_exchange_retires_a_channel_inside_its_progress_window() {
        let cache = cache();
        let mut failed = cache.exchange();
        let old = failed.channel.clone();
        failed.retire();
        drop(failed);
        assert!(!Arc::ptr_eq(&cache.exchange().channel, &old));
    }

    #[tokio::test]
    async fn a_late_retired_exchange_cannot_evict_a_replacement() {
        let cache = cache();
        // Two calls on a channel no RPC has completed on; the first one's
        // TLS failure retires it, and the next call opens a replacement.
        let mut late = cache.exchange();
        let mut first = cache.exchange();
        first.retire();
        drop(first);
        let replacement = cache.exchange();
        let new_channel = replacement.channel.clone();
        assert!(!Arc::ptr_eq(&late.channel, &new_channel));
        // The second call's TLS failure on the old channel arrives later.
        late.retire();
        drop(late);
        assert!(Arc::ptr_eq(&cache.exchange().channel, &new_channel));
    }

    #[tokio::test]
    async fn late_cancelled_exchange_cannot_evict_a_healthy_replacement() {
        let cache = cache();
        let mut completed = cache.exchange();
        completed.succeeded();
        let old_request = cache.exchange();
        let failed_request = cache.exchange();
        drop(failed_request);
        let mut replacement = cache.exchange();
        replacement.succeeded();
        let new_channel = replacement.channel.clone();
        assert!(!Arc::ptr_eq(&old_request.channel, &new_channel));
        drop(old_request);
        assert!(Arc::ptr_eq(&cache.exchange().channel, &new_channel));
    }
}
