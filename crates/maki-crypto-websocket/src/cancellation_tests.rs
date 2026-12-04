use super::connection::{ConnectionCancellation, Pending, RequestOwners};
use super::*;
use std::sync::atomic::AtomicUsize;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Bytes;
use tokio_tungstenite::tungstenite::Message;

struct ObservedFrame {
    bytes: Vec<u8>,
    drops: Arc<AtomicUsize>,
}

impl AsRef<[u8]> for ObservedFrame {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for ObservedFrame {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn cancelled_queued_frame_drops_while_a_live_sibling_keeps_its_connection() {
    let task = tokio::spawn(std::future::pending::<()>());
    let cancellation = ConnectionCancellation {
        task: task.abort_handle(),
        pending: Pending::default(),
        dead_generation: Arc::new(AtomicU64::new(0)),
        generation: 1,
        owners: Arc::new(parking_lot::Mutex::new(RequestOwners {
            accepting: true,
            active: 0,
        })),
    };
    let (sender, mut receiver) = mpsc::channel(2);
    let drops = Arc::new(AtomicUsize::new(0));
    let queued = Arc::new(parking_lot::Mutex::new(Some(Message::Binary(
        Bytes::from_owner(ObservedFrame {
            bytes: vec![0x51; 128],
            drops: drops.clone(),
        }),
    ))));
    let (cancelled_handed_over, sibling_handed_over) =
        (AtomicBool::new(true), AtomicBool::new(true));
    assert!(cancellation.register());
    let cancelled = PendingRequest {
        id: 1,
        cancellation: cancellation.clone(),
        queued: queued.clone(),
        handed_over: &cancelled_handed_over,
        _sender: sender.clone(),
        completed: false,
    };
    assert!(cancellation.register());
    let sibling = PendingRequest {
        id: 2,
        cancellation: cancellation.clone(),
        queued: Arc::new(parking_lot::Mutex::new(None)),
        handed_over: &sibling_handed_over,
        _sender: sender.clone(),
        completed: true,
    };
    sender.try_send(queued).unwrap();
    drop(cancelled);
    assert_eq!(
        drops.load(Ordering::SeqCst),
        1,
        "queue retained cancelled payload"
    );
    assert!(receiver.try_recv().unwrap().lock().is_none());
    assert!(
        !cancelled_handed_over.load(Ordering::SeqCst),
        "a frame erased from the queue still counts as possibly sent"
    );
    assert!(
        !cancellation.register(),
        "new callers joined a draining connection"
    );
    assert!(!task.is_finished(), "live sibling lost its connection task");
    drop(sibling);
    assert!(
        sibling_handed_over.load(Ordering::SeqCst),
        "a frame the writer took counts as unsent"
    );
    assert!(task.await.unwrap_err().is_cancelled());
}
