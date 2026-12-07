//! Loopback addresses for tests of remote transports.

use std::net::SocketAddr;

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
