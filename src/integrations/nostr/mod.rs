//! Nostr protocol integration for lotl
//!
//! This module provides Nostr-specific functionality including:
//! - Nostr key derivation and proof of ownership
//! - Sessions and messages carried in Nostr events
//! - Announcements that publish or withdraw a prekey bundle
//! - Envelopes that hide the sender of a message from relays
//! - Database storage for Nostr identity mappings
//! - Configuration types

mod announcement;
mod envelope;
pub mod identity;
mod savepoint;
mod session;
pub mod storage;
mod sync;
pub mod types;
mod wire;

pub use envelope::NOSTR_TIMESTAMP_JITTER;
pub use identity::{derive_nostr_keypair, NostrIdentityBinding};
pub use storage::{
    get_fingerprint_by_nostr_pubkey, get_nostr_pubkey, init_nostr_tables, store_nostr_identity,
};
pub use types::{
    NostrAnnouncement, NostrBundleAnnouncement, NostrBundleInfo, NostrConfig, NostrDecryptResult,
    NostrKeys, NostrPublishedBundle, NostrReceiveResult, NostrUnwrapResult,
    NostrVersionRequirement,
};
