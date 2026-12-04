//! An in-process remote witness authority, and the inspection the tests
//! send it.
//!
//! [`StoreRpc`] is the witness server's handler without its transport: a
//! [`StateStore`] answering in one role. A test that needs faults (a reply
//! lost after the store applied the request, an authority that stops
//! answering) keeps its own [`Rpc`], since how it fails decides what the
//! test proves.

use std::io;
use std::sync::{Arc, Mutex};

use maki_backing::remote_witness::{Action, Record, Request, Role, Rpc, StateStore};
use maki_backing::MemBacking;

/// A state store answering in one role.
pub struct StoreRpc {
    pub store: Arc<Mutex<StateStore>>,
    pub role: Role,
}

impl StoreRpc {
    /// `store`, answering as `role`.
    #[allow(dead_code)] // not every test target uses it
    pub fn new(store: Arc<Mutex<StateStore>>, role: Role) -> Arc<Self> {
        Arc::new(Self { store, role })
    }

    /// A new authority of `identity`, its state in memory, answering as
    /// `role`.
    #[allow(dead_code)] // not every test target uses it
    pub fn in_memory(identity: [u8; 16], role: Role) -> Arc<Self> {
        let store = StateStore::create_backing(Arc::new(MemBacking::new()), identity).unwrap();
        Self::new(Arc::new(Mutex::new(store)), role)
    }
}

impl Rpc for StoreRpc {
    fn call(&self, request: &Request) -> io::Result<Record> {
        self.store.lock().unwrap().handle(self.role, request)
    }
}

/// The authority's record, as an unauthenticated Inspect reads it.
#[allow(dead_code)] // not every test target uses it
pub fn inspect(rpc: &dyn Rpc) -> Record {
    rpc.call(&Request {
        authorization: None,
        operation_id: *uuid::Uuid::new_v4().as_bytes(),
        expected: None,
        action: Action::Inspect,
    })
    .unwrap()
}
