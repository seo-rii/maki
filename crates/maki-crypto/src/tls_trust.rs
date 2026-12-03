//! The TLS roots every remote crypto transport trusts (SPEC §18).
//!
//! HTTP, WebSocket and gRPC verify a server's certificate chain against one
//! set of roots, the union of:
//!
//! - the host's trust store: the system CA bundle, or the files that
//!   `SSL_CERT_FILE` and `SSL_CERT_DIR` name when either is set. It is read
//!   best effort: a missing or unreadable store adds nothing, and a
//!   certificate in it that does not parse is skipped, because system
//!   bundles carry old or malformed entries. A private CA installed there is
//!   trusted by every transport.
//! - the public roots compiled into the binary ([`COMPILED_IN_ROOTS`], the
//!   webpki-roots set), so an image without a system bundle still reaches a
//!   public endpoint. They also make the set never empty: a transport is
//!   always built, and an endpoint none of the roots vouches for is refused
//!   at the handshake.
//! - the configured CA bundle (`ca_file`), which adds to the other two and is
//!   parsed strictly: every member must be a valid certificate and a bundle
//!   without one is refused, so a valid root cannot hide a damaged one.
//!
//! The store is read when [`trusted_roots`] is called; each transport says
//! when it calls it. The remote witness client is not a crypto transport and
//! does not use this: it trusts only its configured CA (maki-witness).
//!
//! [`is_endpoint_tls_failure`] is the transports' one rule for which rustls
//! errors are failures of the endpoint, and [`endpoint_tls_error`] the one
//! way they find such an error in a failure. [`client_config`] is the rustls
//! client configuration the HTTP and WebSocket transports build themselves
//! (gRPC hands its roots and identity to tonic).

use std::sync::Arc;

use rustls::pki_types::{pem::PemObject as _, CertificateDer, PrivateKeyDer, TrustAnchor};
use rustls::{ClientConfig, RootCertStore};

/// Whether a rustls error that reached a transport is a failure of the
/// endpoint, which the transport classifies as `EndpointFatal` (SPEC §18).
///
/// Every rustls error is, except `EncryptError`: rustls raises it on a write
/// when this side's TLS 1.2 traffic keys have encrypted as many records as
/// the cipher suite's confidentiality limit allows (2^24 for AES-GCM). That
/// limit is local and ends only its connection, which rustls closes with a
/// `close_notify`; the endpoint is as healthy as before, and a new
/// connection has fresh keys. Nothing the peer sends raises it.
pub fn is_endpoint_tls_failure(error: &rustls::Error) -> bool {
    !matches!(error, rustls::Error::EncryptError)
}

/// The first rustls error in `error`'s chain that is a failure of the
/// endpoint ([`is_endpoint_tls_failure`]), looking inside every `io::Error`
/// on the way ([`crate::error::causes`]): a TLS stream reports its rustls
/// error inside one, whose `source()` skips it.
pub fn endpoint_tls_error<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a rustls::Error> {
    crate::error::causes(error).find_map(|cause| {
        cause
            .downcast_ref::<rustls::Error>()
            .filter(|error| is_endpoint_tls_failure(error))
    })
}

/// Why [`client_config`] refused to build a configuration. The rustls
/// error describes the local configuration, never a peer.
#[derive(Debug, thiserror::Error)]
pub enum ClientConfigError {
    #[error("bad TLS protocol configuration: {0}")]
    Protocol(rustls::Error),
    #[error("bad client identity: {0}")]
    Identity(rustls::Error),
}

/// A rustls client configuration that trusts `roots` ([`trusted_roots`]):
/// the crypto provider an embedder installed for the process, else ring
/// (never left for rustls to infer from crate features, which panics when
/// both backends are linked, and never installed as process state); TLS 1.2
/// and 1.3; and the client certificate chain and key of `identity`, if any.
/// Certificate and host-name verification are rustls's own; nothing here
/// relaxes them. ALPN is left to the caller.
pub fn client_config(
    roots: RootCertStore,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, ClientConfigError> {
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()));
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(ClientConfigError::Protocol)?
        .with_root_certificates(roots);
    match identity {
        Some((certificates, key)) => builder
            .with_client_auth_cert(certificates, key)
            .map_err(ClientConfigError::Identity),
        None => Ok(builder.with_no_client_auth()),
    }
}

/// The public roots compiled into the binary (webpki-roots).
pub const COMPILED_IN_ROOTS: &[TrustAnchor<'static>] = webpki_roots::TLS_SERVER_ROOTS;

/// Why a configured CA bundle is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CaBundleError {
    #[error("custom TLS CA bundle is not valid PEM")]
    Encoding,
    #[error("custom TLS CA bundle contains no certificates")]
    NoCertificates,
    #[error("custom TLS CA bundle holds an invalid certificate")]
    InvalidCertificate,
}

/// The roots a remote transport trusts: the certificates of `ca_pem` (the
/// configured `ca_file`), the host's trust store and [`COMPILED_IN_ROOTS`].
pub fn trusted_roots(ca_pem: Option<&[u8]>) -> Result<RootCertStore, CaBundleError> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = ca_pem {
        add_ca_bundle(&mut roots, pem)?;
    }
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    roots.extend(COMPILED_IN_ROOTS.iter().cloned());
    Ok(roots)
}

fn add_ca_bundle(roots: &mut RootCertStore, pem: &[u8]) -> Result<(), CaBundleError> {
    let certificates = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CaBundleError::Encoding)?;
    if certificates.is_empty() {
        return Err(CaBundleError::NoCertificates);
    }
    for certificate in certificates {
        roots
            .add(certificate)
            .map_err(|_| CaBundleError::InvalidCertificate)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Wrapper(Box<dyn std::error::Error + Send + Sync + 'static>);

    impl std::fmt::Display for Wrapper {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("wrapper")
        }
    }

    impl std::error::Error for Wrapper {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&*self.0)
        }
    }

    fn roots() -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.extend(COMPILED_IN_ROOTS.iter().cloned());
        roots
    }

    #[test]
    fn a_tls_error_is_found_inside_io_errors_and_sources() {
        let error = Wrapper(Box::new(std::io::Error::other(Wrapper(Box::new(
            std::io::Error::other(rustls::Error::DecryptError),
        )))));
        assert!(matches!(
            endpoint_tls_error(&error),
            Some(rustls::Error::DecryptError)
        ));
        assert!(endpoint_tls_error(&rustls::Error::NoCertificatesPresented).is_some());
    }

    #[test]
    fn the_record_limit_is_not_an_endpoint_failure() {
        let error = std::io::Error::other(rustls::Error::EncryptError);
        assert!(endpoint_tls_error(&error).is_none());
        // One further down still is.
        let error = std::io::Error::other(Wrapper(Box::new(rustls::Error::DecryptError)));
        assert!(endpoint_tls_error(&error).is_some());
    }

    #[test]
    fn an_error_without_tls_holds_none() {
        let error = Wrapper(Box::new(std::io::Error::other("handshake")));
        assert!(endpoint_tls_error(&error).is_none());
    }

    #[test]
    fn a_configuration_without_identity_offers_no_certificate_and_no_alpn() {
        let config = client_config(roots(), None).unwrap();
        assert!(config.alpn_protocols.is_empty());
        assert!(!config.client_auth_cert_resolver.has_certs());
    }

    #[test]
    fn an_identity_whose_key_rustls_refuses_is_an_identity_error() {
        let certificate = CertificateDer::from(vec![0x30, 0x00]);
        let key = PrivateKeyDer::Pkcs8(vec![0x30, 0x00].into());
        let error = client_config(roots(), Some((vec![certificate], key))).unwrap_err();
        assert!(matches!(error, ClientConfigError::Identity(_)));
        assert!(error.to_string().starts_with("bad client identity: "));
    }
}
