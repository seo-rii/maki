//! Identity-pinned endpoint failover for one shared freshness authority.
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::{Client, ClientOptions};
use maki_backing::remote_witness::{Record, Request, Rpc};

/// Each call tries every configured frontend at most once, sharing one deadline.
/// The operation, including its idempotency key and predecessor, stays identical.
pub struct FailoverClient {
    endpoints: Vec<Client>,
    identity: [u8; 16],
    timeout: Duration,
    // A routing hint only: no authoritative records or outcomes are cached.
    preferred: AtomicUsize,
}
impl FailoverClient {
    /// `timeout_ms` bounds the whole call, every attempt included. Each
    /// attempt gets an equal share of the time left among the frontends not
    /// yet tried, capped by that endpoint's own `ClientOptions::timeout_ms`.
    /// The volume configuration has one `timeout_ms`, which the daemon passes
    /// as both (`maki_nbdkit::daemon::remote_witness_client`): there the
    /// share alone decides, and the cap matters only to a caller that gives
    /// an endpoint less time than the call.
    pub fn new(
        endpoints: Vec<ClientOptions>,
        identity: [u8; 16],
        timeout_ms: u64,
    ) -> io::Result<Self> {
        let timeout = crate::timeout(timeout_ms)?;
        let mut addresses = HashSet::new();
        if endpoints.is_empty()
            || endpoints.len() > 8
            || identity == [0; 16]
            || endpoints
                .iter()
                .any(|endpoint| endpoint.address.port() == 0 || !addresses.insert(endpoint.address))
        {
            return Err(crate::invalid(
                "failover requires 1..=8 unique endpoints and a nonzero authority identity",
            ));
        }
        let mut configs: HashMap<crate::TlsFiles, crate::ClientTls> = HashMap::new();
        let endpoints = endpoints
            .into_iter()
            .map(|options| {
                Client::with_tls(options, |files| {
                    if let Some(config) = configs.get(files) {
                        return Ok(config.clone());
                    }
                    let config = Client::tls_config(files)?;
                    configs.insert(files.clone(), config.clone());
                    Ok(config)
                })
            })
            .collect::<io::Result<_>>()?;
        Ok(Self {
            endpoints,
            identity,
            timeout,
            preferred: AtomicUsize::new(0),
        })
    }
}
impl Rpc for FailoverClient {
    fn call(&self, request: &Request) -> io::Result<Record> {
        if request
            .expected
            .as_ref()
            .is_some_and(|expected| expected.identity != self.identity)
        {
            return Err(crate::corrupt(
                "request differs from pinned witness identity",
            ));
        }
        let deadline = Instant::now() + self.timeout;
        let mut last = io::Error::new(io::ErrorKind::TimedOut, "witness endpoints unavailable");
        let preferred = self.preferred.load(Ordering::Acquire);
        for attempt in 0..self.endpoints.len() {
            let index = (preferred + attempt) % self.endpoints.len();
            let endpoint = &self.endpoints[index];
            let remaining = crate::remaining(deadline)?;
            let attempt_end = attempt_deadline(
                deadline,
                remaining,
                self.endpoints.len() - attempt,
                endpoint.timeout,
            );
            match endpoint.call_until::<_, Record>(request, attempt_end) {
                Ok(record) => {
                    record.validate()?;
                    if record.identity != self.identity {
                        return Err(crate::corrupt(
                            "response differs from pinned witness identity",
                        ));
                    }
                    self.preferred.store(index, Ordering::Release);
                    return Ok(record);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::InvalidInput
                            | io::ErrorKind::InvalidData
                            | io::ErrorKind::PermissionDenied
                            | io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Err(error)
                }
                Err(error) => last = error,
            }
        }
        Err(last)
    }
}

/// Divide the time left between untried endpoints and enforce this endpoint's
/// own limit. Anchor the deadline to when the remaining budget was sampled.
fn attempt_deadline(
    deadline: Instant,
    remaining: Duration,
    untried: usize,
    endpoint_timeout: Duration,
) -> Instant {
    let start = deadline - remaining;
    start + (remaining / untried as u32).min(endpoint_timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_attempt_obeys_the_smaller_of_its_own_timeout_and_its_share() {
        let start = Instant::now();
        let remaining = Duration::from_secs(8);
        let deadline = start + remaining;
        for (untried, timeout, expected) in [(2, 30, 4), (2, 1, 1), (1, 2, 2), (1, 30, 8)] {
            assert_eq!(
                attempt_deadline(deadline, remaining, untried, Duration::from_secs(timeout)),
                start + Duration::from_secs(expected)
            );
        }
    }
}
