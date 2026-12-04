//! Verify which of a connection's byte queues erase what they release: the
//! two plaintext queues do, the queue of encoded TLS records does not.

#[macro_rules_attribute::apply(test_for_each_provider)]
mod tests {
    use alloc::vec::Vec;
    use std::io::{self, Read, Write};

    use crate::sync::Arc;
    use crate::{ClientConfig, ClientConnection, RootCertStore};

    fn client() -> ClientConnection {
        let config =
            ClientConfig::builder_with_provider(Arc::new(super::provider::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
        ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap()
    }

    /// Accepts at most `limit` bytes in total, then reports that it would block.
    struct ShortWriter {
        written: Vec<u8>,
        limit: usize,
    }

    impl Write for ShortWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let room = self.limit - self.written.len();
            if room == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let taken = buf.len().min(room);
            self.written
                .extend_from_slice(&buf[..taken]);
            Ok(taken)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn maki_received_plaintext_is_erased_as_it_is_read() {
        let mut client = client();
        let chunk = b"secret received record".to_vec();
        let watch = maki_test_allocator::watch(chunk.as_ptr());
        client
            .core
            .common_state
            .received_plaintext
            .append(chunk);

        let mut prefix = [0; 6];
        client
            .reader()
            .read_exact(&mut prefix)
            .unwrap();
        assert_eq!(&prefix, b"secret");
        assert_eq!(
            &client
                .core
                .common_state
                .received_plaintext
                .peek()
                .unwrap()[..6],
            &[0; 6]
        );

        let mut rest = [0; 16];
        client
            .reader()
            .read_exact(&mut rest)
            .unwrap();
        assert_eq!(&rest, b" received record");
        watch.assert_zeroized();
    }

    #[test]
    fn maki_buffered_sendable_plaintext_is_erased_at_release() {
        let mut client = client();
        assert!(client.is_handshaking());
        client
            .writer()
            .write_all(b"secret written before the handshake")
            .unwrap();
        let watch = maki_test_allocator::watch(
            client
                .sendable_plaintext
                .peek()
                .unwrap()
                .as_ptr(),
        );
        drop(client);
        watch.assert_zeroized();
    }

    #[test]
    fn maki_encoded_tls_records_are_written_out_without_erasure() {
        let mut client = client();
        // The client hello is queued as an encoded record when the connection
        // is created; such records go to the transport exactly as they are.
        let record = client
            .core
            .common_state
            .sendable_tls
            .peek()
            .unwrap()
            .to_vec();
        let watch = maki_test_allocator::watch(
            client
                .core
                .common_state
                .sendable_tls
                .peek()
                .unwrap()
                .as_ptr(),
        );

        let mut short = ShortWriter {
            written: Vec::new(),
            limit: 5,
        };
        assert_eq!(client.write_tls(&mut short).unwrap(), 5);
        assert_eq!(
            client
                .core
                .common_state
                .sendable_tls
                .peek()
                .unwrap(),
            &record[..],
            "a partly written record must keep its written prefix"
        );

        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        assert_eq!(&wire[..record.len() - 5], &record[5..]);
        watch.assert_released_unerased();
    }
}
