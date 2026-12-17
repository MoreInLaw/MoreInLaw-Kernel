//! The part of MoreInLaw that every organization's copy must share to stay listed and trusted
//! by the others. A copy that changes these rules still runs, but the rest of the network stops
//! seeing it.
//!
//! Everything here is a pure function of its arguments: no database, no network, no
//! environment. The backend supplies those and calls in. `README.md` says what belongs here.

// Security: disallow `unsafe` across the entire kernel so every parser and check on untrusted
// network input stays memory-safe.
#![forbid(unsafe_code)]

pub mod api;
pub mod badge;
pub mod calendar;
pub mod count;
pub mod directory;
pub mod lists;
pub mod manifest;
pub mod nip98;
pub mod params;
pub mod proof;
pub mod registration;
pub mod roster;

/// Re-exported so a caller signs and parses with the exact `nostr` version the rules were
/// written against.
pub use nostr;

/// This crate's version, so a Host can report which kernel it runs in `GET /api/host_identity`.
pub const KERNEL_VERSION: &str = env!("CARGO_PKG_VERSION");
