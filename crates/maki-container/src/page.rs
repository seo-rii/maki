//! The physical page: the unit of every container read and write.
//!
//! ```text
//! nonce[12] || AES-256-GCM-SIV( header[36] || data[4032] ) || tag[16]
//! ```
//!
//! The header names what the page holds, so a page read from the wrong
//! place, or an older page of the same place where the caller knows the
//! sequence, is refused after it has been authenticated.

use std::io;

use maki_backing::PageCipher;

/// Bytes of a physical page.
pub const PAGE: usize = 4096;
const NONCE: usize = 12;
pub(crate) const TAG: usize = 16;
const HEADER: usize = 36;
/// Bytes of container data that one page carries.
pub const DATA: usize = PAGE - NONCE - HEADER - TAG;

const _: () = assert!(NONCE + TAG == maki_backing::PAGE_CIPHER_OVERHEAD);

/// What a page's header says it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Kind {
    /// The content of logical page `id`.
    Data = 1,
    /// The `id`-th descriptor of the commit group `sequence`.
    Descriptor = 2,
    /// Nothing; written so that a batch always has the same number of pages.
    Dummy = 3,
    /// Logical page `id`, whose content was damaged when it was moved.
    Lost = 4,
}

/// The authenticated identity of a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Label {
    pub(crate) kind: Kind,
    pub(crate) id: u64,
    /// The commit or batch that sealed the page.
    pub(crate) sequence: u64,
    /// More about where it comes from, for the layout that wrote it.
    pub(crate) origin: [u8; 16],
}

/// The data of one logical page.
#[derive(Clone)]
pub(crate) struct Data(pub(crate) [u8; DATA]);

impl Data {
    pub(crate) const fn zeroed() -> Self {
        Self([0; DATA])
    }
}

pub(crate) fn corrupt(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Seal `data` for the physical page `position` into `frame`.
pub(crate) fn seal(
    cipher: &dyn PageCipher,
    position: u64,
    label: Label,
    data: &[u8; DATA],
    frame: &mut [u8],
) -> io::Result<()> {
    debug_assert_eq!(frame.len(), PAGE);
    let header = &mut frame[NONCE..NONCE + HEADER];
    header.fill(0);
    header[..8].copy_from_slice(&label.id.to_le_bytes());
    header[8..16].copy_from_slice(&label.sequence.to_le_bytes());
    header[16..20].copy_from_slice(&(label.kind as u32).to_le_bytes());
    header[20..].copy_from_slice(&label.origin);
    frame[NONCE + HEADER..PAGE - TAG].copy_from_slice(data);
    cipher.seal(position, frame)
}

/// Authenticate the physical page `position`, whose bytes are in `frame`,
/// and decrypt it in place: what it says it is, and its data.
pub(crate) fn open<'a>(
    cipher: &dyn PageCipher,
    position: u64,
    frame: &'a mut [u8],
) -> io::Result<(Label, &'a [u8; DATA])> {
    debug_assert_eq!(frame.len(), PAGE);
    cipher.open(position, frame)?;
    let header = &frame[NONCE..NONCE + HEADER];
    let word = |at: usize| u64::from_le_bytes(header[at..at + 8].try_into().expect("eight bytes"));
    let kind = match u32::from_le_bytes(header[16..20].try_into().expect("four bytes")) {
        1 => Kind::Data,
        2 => Kind::Descriptor,
        3 => Kind::Dummy,
        4 => Kind::Lost,
        _ => return Err(corrupt("container page of an unknown kind")),
    };
    let label = Label {
        kind,
        id: word(0),
        sequence: word(8),
        origin: header[20..].try_into().expect("sixteen bytes"),
    };
    let data = frame[NONCE + HEADER..PAGE - TAG]
        .try_into()
        .expect("a page's data");
    Ok((label, data))
}

/// The authentication tag of a sealed page.
pub(crate) fn tag(frame: &[u8]) -> [u8; TAG] {
    frame[PAGE - TAG..PAGE].try_into().expect("a page's tag")
}
