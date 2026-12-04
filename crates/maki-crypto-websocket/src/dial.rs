//! The TCP connection under a WebSocket: the endpoint host's addresses and
//! the race between their two families. TLS and the upgrade run over the
//! stream this returns (`WsCryptoProvider::open_websocket`).

use std::net::SocketAddr;

use futures_util::future::BoxFuture;
use maki_crypto::remote::OTHER_FAMILY_DELAY;
use tokio::net::TcpStream;

/// Where a connection's TCP stream comes from: the addresses the endpoint's
/// host resolves to, and a connection to one of them. The provider resolves
/// and dials itself, and runs TLS and the upgrade over the stream it gets.
/// Production uses the system resolver and a direct connection (no proxy is
/// read); tests substitute both to give a name addresses that never answer.
pub(crate) trait Dialer: Send + Sync {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> BoxFuture<'static, std::io::Result<Vec<SocketAddr>>>;
    fn dial(&self, address: SocketAddr) -> BoxFuture<'static, std::io::Result<TcpStream>>;
}

pub(crate) struct SystemDialer;

impl Dialer for SystemDialer {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> BoxFuture<'static, std::io::Result<Vec<SocketAddr>>> {
        let host = host.to_owned();
        // An IP literal is parsed without a lookup; a name goes to the
        // system resolver on a blocking thread.
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host.as_str(), port))
                .await?
                .collect())
        })
    }

    fn dial(&self, address: SocketAddr) -> BoxFuture<'static, std::io::Result<TcpStream>> {
        Box::pin(TcpStream::connect(address))
    }
}

/// Dial the resolved `addresses`, racing the two families as hyper-util's
/// connector does for the gRPC transport. The family of the first address
/// goes first, the other family starts [`OTHER_FAMILY_DELAY`] later
/// (hyper-util's delay), or once half of what is left of `deadline` has
/// passed if that is sooner, or at once when the first family has failed
/// outright, and each family's addresses are dialed in turn (`dial_in_turn`).
/// Unlike that connector, which waits the 300 ms whatever its timeout, gives
/// every address a fixed `timeout / n` and keeps a family's first error, the
/// other family always has at least half of what is left, a family shares out
/// what is left of `deadline`, its last address has the rest, and the last
/// error is returned. The first stream that connects wins; the other family's
/// attempt is dropped, which closes its socket. Only the TCP connect is
/// raced: TLS and the upgrade run on the stream that won, and their failure
/// is never retried at another address.
pub(crate) async fn dial_addresses(
    dialer: &dyn Dialer,
    addresses: Vec<SocketAddr>,
    deadline: Option<tokio::time::Instant>,
) -> std::io::Result<TcpStream> {
    use futures_util::future::{select, Either};

    let first_is_ipv6 = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let (first, other): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|address| address.is_ipv6() == first_is_ipv6);
    if other.is_empty() {
        return dial_in_turn(dialer, first, deadline).await;
    }
    let first = std::pin::pin!(dial_in_turn(dialer, first, deadline));
    // Not polled, so not dialed, before the delay or the first family's end.
    let other = std::pin::pin!(dial_in_turn(dialer, other, deadline));
    // With less than 600 ms left, a fixed 300 ms would leave the other
    // family less than half of it, or none: start it halfway instead.
    let delay = deadline.map_or(OTHER_FAMILY_DELAY, |deadline| {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        OTHER_FAMILY_DELAY.min(left / 2)
    });
    let delay = std::pin::pin!(tokio::time::sleep(delay));
    let (result, rest) = match select(first, delay).await {
        Either::Left((result, _delay)) => (result, Either::Right(other)),
        Either::Right(((), first)) => match select(first, other).await {
            Either::Left((result, other)) => (result, Either::Right(other)),
            Either::Right((result, first)) => (result, Either::Left(first)),
        },
    };
    match result {
        // Returning drops the attempt still pending.
        Ok(socket) => Ok(socket),
        Err(_) => rest.await,
    }
}

/// Dial `addresses` in the resolver's order, one at a time, and return the
/// first stream that connects, or the last failure. Each address but the
/// last may take an equal share of the time left to `deadline`, so one that
/// never answers leaves the others their time; the last has what remains,
/// bounded by the connect deadline itself. An address that fails sooner
/// leaves its time to those after it, and one whose share runs out is
/// dropped.
async fn dial_in_turn(
    dialer: &dyn Dialer,
    addresses: Vec<SocketAddr>,
    deadline: Option<tokio::time::Instant>,
) -> std::io::Result<TcpStream> {
    let mut last_error = None;
    let mut left = addresses.len();
    for address in addresses {
        let attempt = dialer.dial(address);
        left -= 1;
        let result = match deadline {
            Some(deadline) if left > 0 => {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let share = remaining / u32::try_from(left + 1).unwrap_or(u32::MAX);
                tokio::time::timeout(share, attempt)
                    .await
                    .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
            }
            _ => attempt.await,
        };
        match result {
            Ok(socket) => return Ok(socket),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "could not resolve to any address",
        )
    }))
}
