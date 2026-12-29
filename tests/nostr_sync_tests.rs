//! Tests for where the message subscription on each relay starts
#![cfg(feature = "nostr")]

mod common;

use common::{now_ms, Peer, TestResult};
use lotl::{NostrHistoryPager, NOSTR_TIMESTAMP_JITTER};
use std::collections::BTreeSet;

const RELAY: &str = "wss://relay.example";
const OTHER_RELAY: &str = "wss://other.example";

#[tokio::test]
async fn first_subscription_asks_for_everything() -> TestResult {
    let alice = Peer::new().await;

    assert_eq!(alice.lotl.nostr_subscription_start(RELAY)?, None);
    Ok(())
}

#[tokio::test]
async fn subscription_reaches_back_before_the_last_sync() -> TestResult {
    let mut alice = Peer::new().await;
    let jitter = NOSTR_TIMESTAMP_JITTER.as_secs();

    for synced_at in [1_700_000_000, 1_700_000_500, 1_600_000_000] {
        alice.lotl.record_nostr_sync(RELAY, synced_at)?;
        alice.restart().await;
        assert_eq!(alice.lotl.nostr_subscription_start(RELAY)?, Some(synced_at - jitter));
    }
    Ok(())
}

#[tokio::test]
async fn sync_with_one_relay_does_not_affect_another() -> TestResult {
    let alice = Peer::new().await;
    let jitter = NOSTR_TIMESTAMP_JITTER.as_secs();

    alice.lotl.record_nostr_sync(RELAY, 1_700_000_000)?;
    assert_eq!(alice.lotl.nostr_subscription_start(OTHER_RELAY)?, None);

    alice.lotl.record_nostr_sync(OTHER_RELAY, 1_600_000_000)?;
    assert_eq!(alice.lotl.nostr_subscription_start(RELAY)?, Some(1_700_000_000 - jitter));
    assert_eq!(alice.lotl.nostr_subscription_start(OTHER_RELAY)?, Some(1_600_000_000 - jitter));
    Ok(())
}

#[tokio::test]
async fn different_spellings_of_a_url_mean_the_same_relay() -> TestResult {
    let alice = Peer::new().await;
    alice.lotl.record_nostr_sync("wss://relay.example/Inbox", 1_700_000_000)?;

    for same in [
        "WSS://Relay.Example/Inbox",
        "wss://relay.example:443/Inbox",
        "wss://relay.example/Inbox/",
        " wss://relay.example/Inbox#top ",
    ] {
        assert!(alice.lotl.nostr_subscription_start(same)?.is_some(), "{same}");
    }
    for different in [
        "ws://relay.example/Inbox",
        "wss://relay.example:8443/Inbox",
        "wss://relay.example/inbox",
        "wss://relay.example",
        "wss://relay.example/Inbox?user=1",
    ] {
        assert_eq!(alice.lotl.nostr_subscription_start(different)?, None, "{different}");
    }

    alice.lotl.record_nostr_sync("ws://relay.example:80/", 1_700_000_000)?;
    assert!(alice.lotl.nostr_subscription_start("ws://relay.example")?.is_some());
    Ok(())
}

#[tokio::test]
async fn url_that_is_not_a_relay_is_rejected() {
    let alice = Peer::new().await;

    for url in ["", "relay.example", "https://relay.example", "wss://"] {
        assert!(alice.lotl.record_nostr_sync(url, 1_700_000_000).is_err(), "{url}");
        assert!(alice.lotl.nostr_subscription_start(url).is_err(), "{url}");
        assert!(alice.lotl.nostr_announcement_for_relay(url, &alice.nostr).is_err(), "{url}");
        assert!(alice.lotl.record_nostr_announcement_accepted(url, "event").is_err(), "{url}");
    }
}

#[tokio::test]
async fn sync_recorded_shortly_after_1970_starts_at_zero() -> TestResult {
    let alice = Peer::new().await;

    alice.lotl.record_nostr_sync(RELAY, 5)?;

    assert_eq!(alice.lotl.nostr_subscription_start(RELAY)?, Some(0));
    Ok(())
}

#[tokio::test]
async fn sync_recorded_while_the_clock_ran_ahead_does_not_hide_messages() -> TestResult {
    let alice = Peer::new().await;
    let now = now_ms() / 1000;

    alice.lotl.record_nostr_sync(RELAY, now + 1_000_000)?;

    let start = alice.lotl.nostr_subscription_start(RELAY)?.unwrap();
    assert!(start <= now_ms() / 1000 - NOSTR_TIMESTAMP_JITTER.as_secs());
    Ok(())
}

/// A relay that delivers only the newest events that match, like most relays
struct LimitedRelay {
    events: Vec<(u64, String)>,
    limit: usize,
}

impl LimitedRelay {
    fn new(dates: &[u64], limit: usize) -> Self {
        let mut events: Vec<_> =
            dates.iter().enumerate().map(|(i, date)| (*date, event(i, *date))).collect();
        events.sort_by(|a, b| b.cmp(a));
        Self { events, limit }
    }

    fn request(&self, since: Option<u64>, until: Option<u64>) -> Vec<String> {
        let matches = |date: u64| {
            since.is_none_or(|since| date >= since) && until.is_none_or(|until| date <= until)
        };
        let matching = self.events.iter().filter(|(date, _)| matches(*date));
        matching.take(self.limit).map(|(_, event)| event.clone()).collect()
    }

    /// Returns all events that the pager finds
    fn fetch_all(&self, since: Option<u64>) -> BTreeSet<String> {
        let mut pager = NostrHistoryPager::new(since);
        let mut until = None;
        let mut found = BTreeSet::new();
        for _ in 0..50 {
            let page = self.request(since, until);
            found.extend(page.iter().cloned());
            until = pager.next_until(&page);
            match until {
                None => return found,
                Some(until) => assert!(since.is_none_or(|since| until >= since)),
            }
        }
        panic!("The pager never finished");
    }
}

fn event(number: usize, created_at: u64) -> String {
    let key = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let (id, signature) = (format!("{number:064x}"), "0".repeat(128));
    format!(
        r#"{{"id":"{id}","pubkey":"{key}","created_at":{created_at},"kind":1059,"tags":[],"content":"","sig":"{signature}"}}"#
    )
}

#[test]
fn pager_finds_every_event_of_a_relay_with_a_limit() {
    for dates in [
        &[][..],
        &[0],
        &[100],
        &[100, 90, 80, 70, 60, 50, 40],
        // The limit cuts through a second
        &[100, 90, 90, 80, 80, 70],
        // A whole page within one second, with older events behind it
        &[100, 90, 90, 90, 80, 70],
    ] {
        let relay = LimitedRelay::new(dates, 3);
        assert_eq!(relay.fetch_all(None).len(), dates.len(), "{dates:?}");
    }
}

#[test]
fn pager_stops_at_the_start_of_the_subscription() {
    let relay = LimitedRelay::new(&[100, 90, 80, 70, 60], 2);

    assert_eq!(relay.fetch_all(Some(80)).len(), 3);
}

#[test]
fn pager_finishes_if_a_relay_ignores_until() {
    let page = [event(1, 100), event(2, 90)];
    let mut pager = NostrHistoryPager::new(None);

    assert_eq!(pager.next_until(&page), Some(90));
    assert_eq!(pager.next_until(&page), Some(89));
    assert_eq!(pager.next_until(&page), None);
}

#[test]
fn pager_ignores_malformed_events() {
    let mut pager = NostrHistoryPager::new(None);

    assert_eq!(pager.next_until(&["{}".to_string(), event(1, 100)]), Some(100));
    assert_eq!(pager.next_until(&["{}".to_string()]), None);
}
