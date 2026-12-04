//! TLS for a WebSocket connection: the connector a WSS URL is opened with,
//! the roots it trusts, the refusal of plaintext to a remote host, and what
//! counts as a TLS failure of the endpoint.

use std::sync::Arc;

use maki_crypto::CryptoError;
use rustls::pki_types::pem::PemObject as _;
use tokio_tungstenite::Connector;

use crate::{WsProviderSpec, WsTlsOptions};

pub(crate) fn connector(spec: &WsProviderSpec) -> Result<Option<Connector>, String> {
    let is_wss = is_wss(&spec.url);
    if spec.tls.is_some() && !is_wss {
        return Err("websocket TLS options require a wss:// URL".into());
    }
    if !is_wss {
        // Block plaintext never crosses the network in clear, whoever
        // built this provider: configuration validation refuses such an
        // endpoint too, as the gRPC provider does itself.
        if plaintext_to_a_remote_host(&spec.url) {
            return Err("plaintext ws:// endpoints are permitted only on loopback".into());
        }
        return Ok(None);
    }
    // Always supply our own WSS connector, including the default-root
    // case. Without a process default, the dependency's fallback infers
    // a provider from crate features and panics if both backends exist.
    let default_tls = WsTlsOptions::default();
    let tls = spec.tls.as_ref().unwrap_or(&default_tls);
    if tls.client_cert_pem.is_some() != tls.client_key_pem.is_some() {
        return Err("client certificate and private key must be configured together".into());
    }

    let roots = trusted_roots(tls)?;

    let identity = match (&tls.client_cert_pem, &tls.client_key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            let certificates = rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| format!("bad client certificate: {error}"))?;
            if certificates.is_empty() {
                return Err("bad client certificate: PEM contains no certificates".into());
            }
            let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.expose())
                .map_err(|error| format!("bad client private key: {error}"))?;
            Some((certificates, key))
        }
        (None, None) => None,
        _ => unreachable!("certificate/key pairing checked above"),
    };
    // An embedder's installed crypto provider, else ring, without
    // installing process state (`tls_trust::client_config`).
    let config = maki_crypto::tls_trust::client_config(roots, identity)
        .map_err(|error| error.to_string())?;
    Ok(Some(Connector::Rustls(Arc::new(config))))
}

/// A TLS authentication or protocol failure of the connection: an endpoint
/// failure, in the connection attempt and on an established connection.
pub(crate) fn tls_failure() -> CryptoError {
    CryptoError::EndpointFatal("websocket TLS authentication or protocol failure".into())
}

/// Whether a rustls error that fails the endpoint is in `error`'s chain
/// (`tls_trust::endpoint_tls_error`: not a write refused at the TLS 1.2
/// record limit, which ends only its connection, and looked for inside each
/// `io::Error` too, which is how the TLS stream reports one). An error's
/// text never decides.
pub(crate) fn holds_tls_error(error: &(dyn std::error::Error + 'static)) -> bool {
    maki_crypto::tls_trust::endpoint_tls_error(error).is_some()
}

/// The roots this transport trusts: the host's trust store, the compiled-in
/// public roots and the configured `ca_file`, the same for every remote
/// transport (`maki_crypto::tls_trust`). Read when the connector is built:
/// once with a TLS section, for every new connection without one.
pub(crate) fn trusted_roots(tls: &WsTlsOptions) -> Result<rustls::RootCertStore, String> {
    maki_crypto::tls_trust::trusted_roots(tls.ca_pem.as_deref()).map_err(|error| error.to_string())
}

pub(crate) fn is_wss(url: &str) -> bool {
    url.split_once("://")
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("wss"))
}

/// Whether `url` is a plaintext `ws://` URL whose host is neither
/// `localhost` nor a loopback address, the only hosts configuration
/// validation allows plaintext to. A URL that does not parse or names no
/// host is left to the handshake, which refuses it before any I/O.
fn plaintext_to_a_remote_host(url: &str) -> bool {
    use tokio_tungstenite::tungstenite::http::Uri;

    let Ok(uri) = url.parse::<Uri>() else {
        return false;
    };
    let plaintext = uri
        .scheme_str()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("ws"));
    let Some(host) = uri.host().filter(|_| plaintext) else {
        return false;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    !(host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback()))
}
