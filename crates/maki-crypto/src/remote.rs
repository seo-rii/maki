//! Rules every remote crypto transport (HTTP, WebSocket, gRPC) shares
//! beyond its wire format. Each transport keeps only its own wrapping: the
//! status, header or JSON member that carries a token, and how it dials.

use std::io::{self, Write};
use std::time::Duration;

use crate::{ContextField, CryptoError, SecretBuffer};

/// The error a provider's refusal reason token names (SPEC §18): the gRPC
/// `maki-crypto-error` metadata value, the HTTP `maki-crypto-error` header
/// on status 422 or the WebSocket error's `reason`. Only these four exact
/// tokens are evidence; any other value names nothing, and the remote
/// message is never shown.
pub fn refusal_reason(token: &[u8]) -> Option<CryptoError> {
    match token {
        b"auth-tag-mismatch" => Some(CryptoError::Integrity(
            "remote crypto provider rejected the authentication tag".into(),
        )),
        b"context-mismatch" => Some(CryptoError::Integrity(
            "remote crypto provider rejected the crypto context".into(),
        )),
        b"unsupported-format-version" => {
            Some(CryptoError::UnsupportedContext(ContextField::FormatVersion))
        }
        b"unsupported-compatibility-id" => Some(CryptoError::UnsupportedContext(
            ContextField::CompatibilityId,
        )),
        _ => None,
    }
}

/// How long the family of the first resolved address has before the other
/// family is dialed: hyper-util's delay, which the HTTP and gRPC
/// connectors keep and the WebSocket dialer follows. Each transport may
/// start the other family sooner when its deadline is near.
pub const OTHER_FAMILY_DELAY: Duration = Duration::from_millis(300);

/// A URI host without the brackets that enclose an IPv6 literal, as a
/// resolver and a TLS server name take it.
pub fn unbracketed_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

/// A counting writer for the envelope and any arithmetically sized payloads.
/// Both must fit in a single allocation and within the transport's limit.
pub struct RequestLength {
    bytes: usize,
    limit: usize,
}

impl RequestLength {
    pub fn new(limit: usize) -> Self {
        Self {
            bytes: 0,
            limit: limit.min(isize::MAX as usize),
        }
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn add_bytes(&mut self, count: usize) -> io::Result<()> {
        self.bytes = self
            .bytes
            .checked_add(count)
            .filter(|next| *next <= self.limit)
            .ok_or_else(|| io::Error::other("serialized request size overflow"))?;
        Ok(())
    }
}

impl Write for RequestLength {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.add_bytes(bytes.len())?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The request's final allocation is guarded before the first write.
/// A failure drops that owner, including any partially encoded payload.
pub struct FixedRequestWriter {
    output: SecretBuffer,
    length: usize,
}

impl FixedRequestWriter {
    pub fn new(length: usize) -> Result<Self, CryptoError> {
        let output = SecretBuffer::with_capacity(length).map_err(|_| {
            CryptoError::NonRetryableRequest(format!(
                "serialized request of {length} bytes cannot be allocated"
            ))
        })?;
        Ok(Self { output, length })
    }

    /// No short output can become a request.
    pub fn finish(self) -> Option<SecretBuffer> {
        (self.output.len() == self.length).then_some(self.output)
    }
}

impl Write for FixedRequestWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // The allocator may return more capacity than requested.
        if bytes.len() > self.length - self.output.len() {
            return Err(io::Error::other("serialized request size changed"));
        }
        self.output
            .try_extend_from_slice(bytes)
            .map_err(|_| io::Error::other("serialized request size changed"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guarded_writer_requires_exact_length_and_never_grows() {
        let mut writer = FixedRequestWriter::new(3).unwrap();
        writer.write_all(&[1, 2]).unwrap();
        assert!(writer.finish().is_none());

        let mut writer = FixedRequestWriter::new(3).unwrap();
        let allocation = writer.output.expose().as_ptr();
        writer.write_all(&[1, 2]).unwrap();
        assert!(writer.write_all(&[3, 4]).is_err());
        writer.write_all(&[3]).unwrap();
        let result = writer.finish().unwrap();
        assert_eq!(result.expose(), [1, 2, 3]);
        assert_eq!(result.expose().as_ptr(), allocation);
    }
}
