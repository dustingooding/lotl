//! Nostr protocol integration for lotl
//!
//! This module provides Nostr-specific functionality including:
//! - Nostr key derivation and proof of ownership
//! - Sessions and messages carried in Nostr events
//! - Database storage for Nostr identity mappings
//! - Configuration types

pub mod identity;
mod session;
pub mod storage;
pub mod types;
mod wire;

pub use identity::{derive_nostr_keypair, NostrIdentityBinding};
pub use storage::{
    get_fingerprint_by_nostr_pubkey, get_nostr_pubkey, init_nostr_tables, store_nostr_identity,
};
pub use types::{NostrBundleInfo, NostrConfig, NostrDecryptResult, NostrKeys};
