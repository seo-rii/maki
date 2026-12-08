//! Loopback addresses for tests of remote transports.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::task::JoinSet;

/// An endpoint that refuses every connection for as long as it lives: its
/// socket is bound to a `127.0.0.1` port and never listens.
///
/// The bound socket also keeps the port. A listener dropped once its address
/// was taken frees it, and the kernel may give it to the next `127.0.0.1:0`
/// bind of any test running in the same process, whose server then serves
/// what was meant to be refused. Hold the guard for the whole test.
///
/// Linux refuses a connect to such a socket; macOS drops the SYN, so there
/// the endpoint goes unanswered rather than refused.
#[derive(Debug)]
pub struct ClosedPort {
    address: SocketAddr,
    _socket: tokio::net::TcpSocket,
}

impl ClosedPort {
    /// Bind a fresh loopback port (no runtime needed).
    pub fn new() -> Self {
        let socket = tokio::net::TcpSocket::new_v4().expect("create a TCP socket");
        socket
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("bind a loopback port");
        Self {
            address: socket.local_addr().expect("read the bound address"),
            _socket: socket,
        }
    }

    /// The refused address.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// `scheme://address`, for an endpoint URL.
    pub fn url(&self, scheme: &str) -> String {
        format!("{scheme}://{}", self.address)
    }
}

impl Default for ClosedPort {
    fn default() -> Self {
        Self::new()
    }
}

/// A loopback peer that accepts connections and holds them open in silence.
/// Dropping it aborts the accept loop and releases the streams it owns.
pub struct SilentPeer {
    address: SocketAddr,
    accepts: Arc<AtomicUsize>,
    _server: JoinSet<()>,
}

impl SilentPeer {
    pub async fn bind() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counted = accepts.clone();
        let mut server = JoinSet::new();
        server.spawn(async move {
            let mut streams = Vec::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                streams.push(stream);
                counted.fetch_add(1, Ordering::Relaxed);
            }
        });
        Self {
            address,
            accepts,
            _server: server,
        }
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn accepts(&self) -> usize {
        self.accepts.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn dropping_a_silent_peer_closes_its_accepted_streams() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let peer = SilentPeer::bind().await;
            let mut client = tokio::net::TcpStream::connect(peer.address())
                .await
                .unwrap();
            while peer.accepts() == 0 {
                tokio::task::yield_now().await;
            }
            drop(peer);
            assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        })
        .await
        .expect("the peer kept an accepted stream open");
    }
}
