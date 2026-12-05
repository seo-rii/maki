//! O-04, in its own binary: the test lowers the process-wide descriptor
//! limit, which must not race the other control-socket tests. Linux only,
//! like its one test: it counts descriptors in `/proc/self/fd`.

#![cfg(target_os = "linux")]

#[path = "support/short_dir.rs"]
mod short_dir;

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};

use maki_control::server::ControlBackend;
use maki_control::uds::{bind_control_socket, serve};

struct Fake;

#[async_trait]
impl ControlBackend for Fake {
    async fn status(&self) -> Value {
        json!({"state": "ready"})
    }
    async fn metrics(&self) -> Value {
        json!({})
    }
    async fn checkpoint(&self) -> Result<u64, String> {
        Ok(1)
    }
    async fn reload(&self, _section: &str, _payload: &Value) -> Result<(), String> {
        Ok(())
    }
}

/// Sends the message of every WARN event to the test.
#[cfg(target_os = "linux")]
struct Warnings(tokio::sync::mpsc::UnboundedSender<String>);

#[cfg(target_os = "linux")]
impl tracing::Subscriber for Warnings {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::WARN
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        if *event.metadata().level() == tracing::Level::WARN {
            let mut message = Message(String::new());
            event.record(&mut message);
            let _ = self.0.send(message.0);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// O-04: an `accept` failure (descriptor exhaustion during a client burst)
/// must not end the server loop, which would unlink the socket and leave
/// the daemon without a control plane for the rest of its life.
///
/// The exhaustion is exact, not a burst that may or may not reach it: the
/// test fills the descriptor table under a lowered limit, frees one slot
/// and connects once, so the client's socket takes the last slot and the
/// server's `accept` of that pending connection fails with EMFILE. The
/// runtime is single-threaded, so nothing else opens a descriptor in
/// between, and the test requires the server's warning for that failure
/// before it releases the table. The same connection must then be served.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread")]
async fn accept_errors_do_not_kill_the_control_server() {
    let (warnings, mut warned) = tokio::sync::mpsc::unbounded_channel();
    let _capture = tracing::subscriber::set_default(Warnings(warnings));
    let dir = short_dir::tempdir().unwrap();
    let path = dir.path().join("control.sock");
    let listener = bind_control_socket(&path, None).unwrap();
    let server = tokio::spawn(serve(listener, Arc::new(Fake)));
    // Let the server reach its first `accept`, which then waits for a client.
    tokio::task::yield_now().await;

    let mut original = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: plain libc call with a valid pointer.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut original) },
        0
    );
    // A small limit keeps the fill short; the fill, not this count, makes
    // the table exactly full.
    let highest = std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u64>().ok())
        .max()
        .unwrap();
    let squeezed = libc::rlimit {
        rlim_cur: (highest + 32).min(original.rlim_max),
        rlim_max: original.rlim_max,
    };
    // SAFETY: plain libc call with a valid pointer.
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &squeezed) },
        0
    );
    let mut fillers = Vec::new();
    let exhausted = loop {
        match std::fs::File::open("/dev/null") {
            Ok(file) => fillers.push(file),
            Err(error) => break error,
        }
        assert!(fillers.len() < 4096, "the descriptor table never filled");
    };
    let restore = |fillers: Vec<std::fs::File>| {
        // SAFETY: plain libc call with a valid pointer.
        unsafe {
            libc::setrlimit(libc::RLIMIT_NOFILE, &original);
        }
        drop(fillers);
    };
    if exhausted.raw_os_error() != Some(libc::EMFILE) {
        restore(fillers);
        panic!("filling the descriptor table failed otherwise: {exhausted}");
    }
    // One free slot: the client's socket takes it, the server's accept of
    // the pending connection has none.
    fillers.pop();
    let client = tokio::net::UnixStream::connect(&path).await;
    let warning = match client {
        Ok(_) => tokio::time::timeout(std::time::Duration::from_secs(10), warned.recv()).await,
        Err(_) => Ok(None),
    };
    restore(fillers);
    let client = client.expect("the client could not connect on the last free descriptor");
    let warning = warning
        .expect("the server never reported a failed accept")
        .expect("the warning channel closed");
    assert!(
        warning.contains("control socket accept failed (retrying)")
            && warning.contains(&format!("(os error {})", libc::EMFILE)),
        "unexpected warning: {warning}"
    );

    // The connection whose accept failed is served once descriptors are free.
    let (mut rd, mut wr) = tokio::io::split(client);
    maki_control::protocol::send_command(&mut wr, &maki_control::protocol::Request::new("status"))
        .await
        .expect("the pending connection was dropped: the server loop died");
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        maki_control::protocol::read_response(&mut rd),
    )
    .await
    .expect("no response: the server loop died")
    .expect("the pending connection was dropped: the server loop died");
    assert_eq!(response["ok"], json!(true));
    assert!(!server.is_finished(), "the server loop ended");
    assert!(path.exists(), "socket unlinked: the server loop died");

    // And so is a new one.
    let stream = tokio::net::UnixStream::connect(&path)
        .await
        .expect("control socket no longer accepts");
    let (mut rd, mut wr) = tokio::io::split(stream);
    maki_control::protocol::send_command(&mut wr, &maki_control::protocol::Request::new("status"))
        .await
        .unwrap();
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        maki_control::protocol::read_response(&mut rd),
    )
    .await
    .expect("no response: the server loop died")
    .unwrap();
    assert_eq!(response["ok"], json!(true));
    server.abort();
}
