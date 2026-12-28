//! Tests for where a message subscription starts
#![cfg(feature = "nostr")]

mod common;

use common::{now_ms, Peer, TestResult};
use lotl::NOSTR_TIMESTAMP_JITTER;

#[tokio::test]
async fn first_subscription_asks_for_everything() -> TestResult {
    let alice = Peer::new().await;

    assert_eq!(alice.lotl.nostr_subscription_start()?, None);
    Ok(())
}

#[tokio::test]
async fn subscription_reaches_back_before_the_last_sync() -> TestResult {
    let mut alice = Peer::new().await;
    let jitter = NOSTR_TIMESTAMP_JITTER.as_secs();

    for synced_at in [1_700_000_000, 1_700_000_500, 1_600_000_000] {
        alice.lotl.record_nostr_sync(synced_at)?;
        alice.restart().await;
        assert_eq!(alice.lotl.nostr_subscription_start()?, Some(synced_at - jitter));
    }
    Ok(())
}

#[tokio::test]
async fn sync_recorded_shortly_after_1970_starts_at_zero() -> TestResult {
    let alice = Peer::new().await;

    alice.lotl.record_nostr_sync(5)?;

    assert_eq!(alice.lotl.nostr_subscription_start()?, Some(0));
    Ok(())
}

#[tokio::test]
async fn sync_recorded_while_the_clock_ran_ahead_does_not_hide_messages() -> TestResult {
    let alice = Peer::new().await;
    let now = now_ms() / 1000;

    alice.lotl.record_nostr_sync(now + 1_000_000)?;

    let start = alice.lotl.nostr_subscription_start()?.unwrap();
    assert!(start <= now_ms() / 1000 - NOSTR_TIMESTAMP_JITTER.as_secs());
    Ok(())
}
