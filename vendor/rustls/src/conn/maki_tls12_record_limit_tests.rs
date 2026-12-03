//! Verify that a TLS 1.2 write at the record limit fails instead of being
//! reported as written.

#[macro_rules_attribute::apply(test_for_each_provider)]
mod tests {
    use alloc::{boxed::Box, vec, vec::Vec};
    use std::io::{self, Read, Write};

    use crate::client::ClientConnectionData;
    use crate::conn::{ConnectionCommon, SideData};
    use crate::crypto::CryptoProvider;
    use crate::pki_types::pem::PemObject;
    use crate::pki_types::{CertificateDer, PrivateKeyDer};
    use crate::server::ServerConnectionData;
    use crate::sync::Arc;
    use crate::{
        CipherSuiteCommon, ClientConfig, ClientConnection, Error, ProtocolVersion, RootCertStore,
        ServerConfig, ServerConnection, SupportedCipherSuite, Tls12CipherSuite, version,
    };

    /// The provider's TLS 1.2 suites, each allowed `limit` records.
    fn limited_provider(limit: u64) -> Arc<CryptoProvider> {
        let mut provider = super::provider::default_provider();
        provider.cipher_suites = provider
            .cipher_suites
            .iter()
            .filter_map(|suite| match suite {
                SupportedCipherSuite::Tls12(suite) => Some(SupportedCipherSuite::Tls12(Box::leak(
                    Box::new(Tls12CipherSuite {
                        common: CipherSuiteCommon {
                            suite: suite.common.suite,
                            hash_provider: suite.common.hash_provider,
                            confidentiality_limit: limit,
                        },
                        prf_provider: suite.prf_provider,
                        kx: suite.kx,
                        sign: suite.sign,
                        aead_alg: suite.aead_alg,
                    }),
                ))),
                SupportedCipherSuite::Tls13(_) => None,
            })
            .collect();
        assert!(!provider.cipher_suites.is_empty());
        Arc::new(provider)
    }

    /// Deliver everything `from` has to send to `to`, and process it.
    fn transfer<A: SideData, B: SideData>(
        from: &mut ConnectionCommon<A>,
        to: &mut ConnectionCommon<B>,
    ) {
        let mut wire = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut wire).unwrap();
        }
        let mut wire = wire.as_slice();
        while !wire.is_empty() {
            to.read_tls(&mut wire).unwrap();
        }
        to.process_new_packets().unwrap();
    }

    fn to_server(client: &mut ClientConnection, server: &mut ServerConnection) {
        transfer::<ClientConnectionData, ServerConnectionData>(client, server);
    }

    fn to_client(server: &mut ServerConnection, client: &mut ClientConnection) {
        transfer::<ServerConnectionData, ClientConnectionData>(server, client);
    }

    /// A TLS 1.2 client and server whose traffic keys allow `limit` records
    /// in each direction, after their handshake.
    fn connected_pair(limit: u64) -> (ClientConnection, ServerConnection) {
        let provider = limited_provider(limit);
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.cert.der().to_vec())],
                PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap(),
            )
            .unwrap();
        let mut client =
            ClientConnection::new(Arc::new(client_config), "localhost".try_into().unwrap())
                .unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
        for _ in 0..8 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            to_server(&mut client, &mut server);
            to_client(&mut server, &mut client);
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
        (client, server)
    }

    fn assert_encrypt_error(result: io::Result<usize>) {
        let error = result.expect_err("a write beyond the record limit must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let inner = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Error>());
        assert_eq!(inner, Some(&Error::EncryptError));
    }

    /// Write records until the limit refuses one, delivering each to the
    /// server, and return how many were written.
    fn write_until_refused(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
        vectored: bool,
    ) -> usize {
        let payload = b"one record";
        for written in 0..16 {
            let result = if vectored {
                client.writer().write_vectored(&[io::IoSlice::new(payload)])
            } else {
                client.writer().write(payload)
            };
            if result.is_err() {
                assert_encrypt_error(result);
                return written;
            }
            assert_eq!(result.unwrap(), payload.len());
            to_server(client, server);
            let mut received = vec![0; payload.len()];
            server.reader().read_exact(&mut received).unwrap();
            assert_eq!(&received, payload);
        }
        panic!("the record limit never refused a write");
    }

    #[test]
    fn maki_tls12_write_at_the_record_limit_fails_and_closes() {
        for vectored in [false, true] {
            let (mut client, mut server) = connected_pair(4);
            // The client's Finished took the first sequence number.
            assert_eq!(write_until_refused(&mut client, &mut server, vectored), 3);
            // Nothing of the refused write is sent: the server receives only
            // the close_notify, and every later write fails too.
            to_server(&mut client, &mut server);
            let mut rest = Vec::new();
            assert_eq!(server.reader().read_to_end(&mut rest).unwrap(), 0);
            assert_encrypt_error(client.writer().write(b"later"));
            assert!(!client.wants_write());
        }
    }

    #[test]
    fn maki_tls12_write_crossing_the_record_limit_sends_none_of_it() {
        let (mut client, mut server) = connected_pair(4);
        // Three records fit below the limit; a write of four does not.
        let payload = vec![0x5a; 3 * 16384 + 1];
        assert_encrypt_error(client.writer().write(&payload));
        to_server(&mut client, &mut server);
        let mut rest = Vec::new();
        assert_eq!(server.reader().read_to_end(&mut rest).unwrap(), 0);
    }
}
