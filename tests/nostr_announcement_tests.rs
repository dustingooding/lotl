//! Tests for publishing, withdrawing and checking prekey bundles
#![cfg(feature = "nostr")]

mod common;

use base64::{engine::general_purpose::STANDARD, Engine};
use common::{age_first_prekeys, now_ms, Peer, TestResult};
use lotl::{NostrAnnouncement, NostrBundleState, NostrPublishedBundle, NostrVersionRequirement};
use nostr::{Event, EventBuilder, JsonUtil, Keys, Kind, Tag, Timestamp};

fn requirement() -> NostrVersionRequirement {
    NostrVersionRequirement { tag: "app_version".into(), minimum: "0.6.0".into() }
}

fn version_tags(version: &str) -> Vec<Vec<String>> {
    vec![vec!["app_version".into(), version.into()]]
}

async fn announce(peer: &mut Peer) -> String {
    announce_version(peer, "0.6.0").await
}

async fn announce_version(peer: &mut Peer, version: &str) -> String {
    let announcement =
        peer.lotl.announce_nostr_bundle(&version_tags(version), &peer.nostr).await.unwrap();
    announcement.event_json
}

fn withdraw(peer: &Peer) -> String {
    peer.lotl.withdraw_nostr_bundle(&version_tags("0.6.0"), &peer.nostr).unwrap()
}

fn try_read(peer: &Peer, event: &str) -> lotl::error::Result<NostrAnnouncement> {
    peer.lotl.read_nostr_announcement(event, &requirement(), &peer.nostr)
}

fn read(peer: &Peer, event: &str) -> NostrAnnouncement {
    try_read(peer, event).unwrap()
}

fn read_bundle(peer: &Peer, event: &str) -> NostrPublishedBundle {
    match read(peer, event) {
        NostrAnnouncement::Published(bundle) => bundle,
        other => panic!("expected a bundle, got {other:?}"),
    }
}

fn keys_of(peer: &Peer) -> Keys {
    Keys::new(peer.lotl.derive_nostr_keypair(&peer.nostr).unwrap().secret_key)
}

fn tag(parts: &[&str]) -> Tag {
    Tag::parse(parts).unwrap()
}

/// Signs an announcement that lotl itself would not create
fn sign(keys: &Keys, content: &str, version: &str, created_at: u64) -> String {
    let tags = [tag(&["d", "lotl_prekey_bundle_v1"]), tag(&["app_version", version])];
    EventBuilder::new(Kind::ApplicationSpecificData, content, tags)
        .custom_created_at(Timestamp::from(created_at))
        .to_event(keys)
        .unwrap()
        .as_json()
}

fn event_id(event: &str) -> String {
    Event::from_json(event).unwrap().id.to_hex()
}

fn created_at(event: &str) -> u64 {
    Event::from_json(event).unwrap().created_at.as_u64()
}

#[tokio::test]
async fn announcement_is_a_signed_event_with_the_tags_of_the_app() -> TestResult {
    let mut alice = Peer::new().await;
    let tags = [vec!["rdx".to_string(), "abc".to_string()], vec!["flag".to_string()]];

    let announcement = alice.lotl.announce_nostr_bundle(&tags, &alice.nostr).await?;

    let event = Event::from_json(&announcement.event_json)?;
    event.verify()?;
    assert_eq!(event.kind, Kind::Custom(30078));
    assert_eq!(event.pubkey.to_hex(), alice.pubkey);
    assert_eq!(STANDARD.decode(&event.content)?, announcement.bundle.bytes);
    let tags: Vec<_> = event.tags.iter().map(|tag| tag.as_slice()).collect();
    assert_eq!(tags, [&["d", "lotl_prekey_bundle_v1"][..], &["rdx", "abc"], &["flag"]]);
    Ok(())
}

#[tokio::test]
async fn announced_bundle_opens_a_session() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let event = announce(&mut bob).await;

    let bundle = read_bundle(&alice, &event);

    assert_eq!(bundle.author, bob.pubkey);
    assert_eq!(bundle.fingerprint, bob.lotl.get_fingerprint()?);
    assert_eq!(bundle.event_id, Event::from_json(&event)?.id.to_hex());
    assert!(alice.lotl.list_contacts()?.is_empty());

    alice.lotl.process_nostr_bundle(&bundle.bytes, None, &alice.nostr).await?;
    let message = alice.wrap(&bundle.fingerprint, b"hello").await;
    assert_eq!(bob.receive(&message).await.plaintext, b"hello");
    Ok(())
}

#[tokio::test]
async fn app_cannot_replace_the_bundle_tag() {
    let mut alice = Peer::new().await;

    for tags in [vec![vec!["d".to_string(), "other".to_string()]], vec![vec![]]] {
        assert!(alice.lotl.announce_nostr_bundle(&tags, &alice.nostr).await.is_err());
        assert!(alice.lotl.withdraw_nostr_bundle(&tags, &alice.nostr).is_err());
    }
}

#[tokio::test]
async fn withdrawal_replaces_the_bundle_even_within_the_same_second() {
    let (alice, mut bob) = (Peer::new().await, Peer::new().await);

    for _ in 0..5 {
        let bundle = announce(&mut bob).await;
        let withdrawal = withdraw(&bob);

        assert!(created_at(&withdrawal) > created_at(&bundle));
        read_bundle(&alice, &bundle);
        match read(&alice, &withdrawal) {
            NostrAnnouncement::Withdrawn { author } => assert_eq!(author, bob.pubkey),
            other => panic!("expected a withdrawal, got {other:?}"),
        }
        assert!(matches!(read(&alice, &bundle), NostrAnnouncement::Outdated));
    }
}

#[tokio::test]
async fn withdrawal_counts_whatever_the_version() {
    let (alice, bob) = (Peer::new().await, Peer::new().await);
    let withdrawal = bob.lotl.withdraw_nostr_bundle(&[], &bob.nostr).unwrap();

    assert!(matches!(read(&alice, &withdrawal), NostrAnnouncement::Withdrawn { .. }));
}

#[tokio::test]
async fn old_bundle_stays_outdated_after_a_restart() {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let old = announce(&mut bob).await;
    let new = announce(&mut bob).await;
    read_bundle(&alice, &new);

    alice.restart().await;

    assert!(matches!(read(&alice, &old), NostrAnnouncement::Outdated));
    read_bundle(&alice, &new);
}

#[tokio::test]
async fn events_with_the_same_date_are_ordered_like_relays_order_them() {
    let (alice, bob) = (Peer::new().await, Peer::new().await);
    let keys = keys_of(&bob);
    let mut events = ["0.6.0", "0.6.1"].map(|version| sign(&keys, "", version, 1_000));
    events.sort_by_key(|event| Event::from_json(event).unwrap().id.to_hex());
    let [kept_by_relays, dropped_by_relays] = events;

    assert!(matches!(read(&alice, &dropped_by_relays), NostrAnnouncement::Withdrawn { .. }));
    assert!(matches!(read(&alice, &kept_by_relays), NostrAnnouncement::Withdrawn { .. }));
    assert!(matches!(read(&alice, &dropped_by_relays), NostrAnnouncement::Outdated));
}

#[tokio::test]
async fn forged_withdrawal_is_rejected_and_changes_nothing() -> TestResult {
    let (alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bundle = announce(&mut bob).await;
    let mut forged = Event::from_json(withdraw(&bob))?;
    forged.created_at = Timestamp::from(forged.created_at.as_u64() + 100);

    assert!(try_read(&alice, &forged.as_json()).is_err());

    read_bundle(&alice, &bundle);
    Ok(())
}

#[tokio::test]
async fn bundle_published_under_someone_elses_key_is_rejected() -> TestResult {
    let (alice, mut bob, mallory) = (Peer::new().await, Peer::new().await, Peer::new().await);
    let bundle = Event::from_json(announce(&mut bob).await)?;
    let created_at = bundle.created_at.as_u64();

    let republished = sign(&keys_of(&mallory), &bundle.content, "0.6.0", created_at);

    assert!(try_read(&alice, &republished).is_err());
    Ok(())
}

#[tokio::test]
async fn unusable_bundle_is_an_error() {
    let (alice, bob) = (Peer::new().await, Peer::new().await);

    for content in ["not base64!", "AAAA"] {
        assert!(try_read(&alice, &sign(&keys_of(&bob), content, "0.6.0", 1_000)).is_err());
    }
}

#[tokio::test]
async fn own_announcement_is_recognized() {
    let mut alice = Peer::new().await;
    let event = announce(&mut alice).await;

    assert!(matches!(read(&alice, &event), NostrAnnouncement::Ours));
}

#[tokio::test]
async fn versions_are_compared_as_numbers() {
    let alice = Peer::new().await;

    for (version, is_accepted) in [
        ("0.6.0", true),
        ("0.6.1", true),
        ("0.10.0", true),
        ("1.0.0", true),
        ("0.6.0+build", true),
        ("0.7.0-rc.1", true),
        ("0.6.0-rc.1", false),
        ("0.5.9", false),
        ("0.6", false),
        ("latest", false),
    ] {
        let mut bob = Peer::new().await;
        let event = announce_version(&mut bob, version).await;
        match read(&alice, &event) {
            NostrAnnouncement::Published(_) => assert!(is_accepted, "{version}"),
            NostrAnnouncement::Incompatible { author, version: found } => {
                assert!(!is_accepted, "{version}");
                assert_eq!((author, found.as_deref()), (bob.pubkey, Some(version)));
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[tokio::test]
async fn announcement_without_a_version_is_incompatible() -> TestResult {
    let (alice, mut bob) = (Peer::new().await, Peer::new().await);
    let event = bob.lotl.announce_nostr_bundle(&[], &bob.nostr).await?.event_json;

    let result = read(&alice, &event);

    assert!(matches!(result, NostrAnnouncement::Incompatible { version: None, .. }));
    Ok(())
}

#[tokio::test]
async fn incompatible_announcement_replaces_an_older_bundle() {
    let (alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bundle = announce(&mut bob).await;
    let downgrade = announce_version(&mut bob, "0.5.0").await;

    assert!(matches!(read(&alice, &downgrade), NostrAnnouncement::Incompatible { .. }));

    assert!(matches!(read(&alice, &bundle), NostrAnnouncement::Outdated));
}

#[tokio::test]
async fn malformed_minimum_version_is_reported() {
    let (alice, mut bob) = (Peer::new().await, Peer::new().await);
    let event = announce(&mut bob).await;
    let requirement = NostrVersionRequirement { tag: "app_version".into(), minimum: "six".into() };

    let result = alice.lotl.read_nostr_announcement(&event, &requirement, &alice.nostr);

    assert!(matches!(result, Err(lotl::Error::InvalidConfig(_))));
}

#[tokio::test]
async fn other_events_are_not_bundles() -> TestResult {
    let alice = Peer::new().await;
    let keys = Keys::generate();
    let other_tag = [tag(&["d", "settings"])];
    let bundle_tag = [tag(&["d", "lotl_prekey_bundle_v1"])];

    for event in [
        EventBuilder::new(Kind::ApplicationSpecificData, "", other_tag).to_event(&keys)?,
        EventBuilder::new(Kind::ApplicationSpecificData, "", []).to_event(&keys)?,
        EventBuilder::new(Kind::TextNote, "", bundle_tag).to_event(&keys)?,
    ] {
        assert!(matches!(read(&alice, &event.as_json()), NostrAnnouncement::NotLotl));
    }
    assert!(try_read(&alice, "not json").is_err());
    Ok(())
}

const RELAY: &str = "wss://relay.example";
const OTHER_RELAY: &str = "wss://other.example";

fn pending(peer: &Peer, relay: &str) -> Option<String> {
    peer.lotl.nostr_announcement_for_relay(relay, &peer.nostr).unwrap()
}

fn accept(peer: &Peer, relay: &str, event: &str) {
    peer.lotl.record_nostr_announcement_accepted(relay, &event_id(event)).unwrap();
}

fn state(peer: &Peer) -> NostrBundleState {
    peer.lotl.nostr_bundle_state(&peer.nostr).unwrap()
}

#[tokio::test]
async fn user_who_never_published_has_nothing_to_announce() -> TestResult {
    let mut alice = Peer::new().await;
    alice.lotl.perform_key_maintenance().await?;
    alice.restart().await;

    assert_eq!(state(&alice), NostrBundleState::NeverAnnounced);
    assert_eq!(pending(&alice, RELAY), None);
    Ok(())
}

#[tokio::test]
async fn each_relay_gets_the_same_event_until_it_accepts_it() {
    let mut alice = Peer::new().await;
    let event = announce(&mut alice).await;
    assert_eq!(state(&alice), NostrBundleState::Current);

    assert_eq!(pending(&alice, RELAY).as_ref(), Some(&event));
    accept(&alice, RELAY, &event);
    alice.restart().await;

    assert_eq!(pending(&alice, RELAY), None);
    assert_eq!(pending(&alice, "WSS://relay.example:443/"), None);
    assert_eq!(pending(&alice, OTHER_RELAY).as_ref(), Some(&event));
    assert_eq!(state(&alice), NostrBundleState::Current);
}

#[tokio::test]
async fn late_acceptance_of_a_replaced_announcement_is_ignored() {
    let mut alice = Peer::new().await;
    let old = announce(&mut alice).await;
    let new = announce(&mut alice).await;

    accept(&alice, RELAY, &old);

    assert_eq!(pending(&alice, RELAY), Some(new));
}

#[tokio::test]
async fn withdrawal_goes_to_every_relay_and_stays_final() -> TestResult {
    let mut alice = Peer::new().await;
    age_first_prekeys(&mut alice, 8).await?;
    let bundle = announce(&mut alice).await;
    accept(&alice, RELAY, &bundle);

    let withdrawal = withdraw(&alice);
    accept(&alice, RELAY, &withdrawal);
    assert!(alice.lotl.perform_key_maintenance().await?.signed_pre_key_rotated);
    alice.restart().await;

    assert_eq!(state(&alice), NostrBundleState::Withdrawn);
    assert_eq!(pending(&alice, RELAY), None);
    assert_eq!(pending(&alice, OTHER_RELAY), Some(withdrawal));

    let bundle = announce(&mut alice).await;
    assert_eq!(state(&alice), NostrBundleState::Current);
    assert_eq!(pending(&alice, RELAY), Some(bundle));
    Ok(())
}

#[tokio::test]
async fn every_relay_needs_a_new_bundle_after_key_rotation() -> TestResult {
    let mut alice = Peer::new().await;
    age_first_prekeys(&mut alice, 8).await?;
    let old = announce(&mut alice).await;
    accept(&alice, RELAY, &old);

    assert!(alice.lotl.perform_key_maintenance().await?.signed_pre_key_rotated);
    alice.restart().await;
    assert!(!alice.lotl.perform_key_maintenance().await?.signed_pre_key_rotated);

    assert_eq!(state(&alice), NostrBundleState::NeedsReplacing);
    assert_eq!(pending(&alice, OTHER_RELAY), None);

    let new = announce(&mut alice).await;
    assert_eq!(state(&alice), NostrBundleState::Current);
    assert_eq!(pending(&alice, RELAY).as_ref(), Some(&new));
    assert_eq!(pending(&alice, OTHER_RELAY), Some(new));
    Ok(())
}

#[tokio::test]
async fn new_identity_has_announced_nothing() {
    let mut alice = Peer::new().await;
    announce(&mut alice).await;

    alice.nostr.derivation_context = "another key".to_string();

    assert_eq!(state(&alice), NostrBundleState::NeverAnnounced);
    assert_eq!(pending(&alice, RELAY), None);
}

#[tokio::test]
async fn failed_withdrawal_leaves_the_bundle_announced() {
    let mut alice = Peer::new().await;
    let bundle = announce(&mut alice).await;
    alice.execute(
        "CREATE TRIGGER reject BEFORE INSERT ON nostr_own_announcements
         BEGIN SELECT RAISE(ABORT, 'disk full'); END",
    );

    assert!(alice.lotl.withdraw_nostr_bundle(&[], &alice.nostr).is_err());

    assert_eq!(pending(&alice, RELAY), Some(bundle));
}

const OWN_BUNDLES_TABLE_OF_0_5_1: &str = "CREATE TABLE nostr_own_bundles (
    bundle_tag TEXT PRIMARY KEY,
    author TEXT NOT NULL,
    event_id TEXT NOT NULL,
    signed_pre_key_id INTEGER NOT NULL,
    kyber_pre_key_id INTEGER NOT NULL,
    is_accepted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE nostr_message_sync (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    synced_at INTEGER NOT NULL
);
INSERT INTO nostr_message_sync VALUES (1, 1700000000);
DROP TABLE nostr_own_announcements;
DROP TABLE nostr_relay_announcements;
DROP TABLE nostr_relay_syncs;";

#[tokio::test]
async fn bundle_announced_with_0_5_1_is_replaced_after_the_update() -> TestResult {
    let mut alice = Peer::new().await;
    let id = event_id(&announce(&mut alice).await);
    alice.execute(OWN_BUNDLES_TABLE_OF_0_5_1);
    alice.execute(&format!(
        "INSERT INTO nostr_own_bundles
         VALUES ('lotl_prekey_bundle_v1', '{}', '{id}', 1, 1, 1)",
        alice.pubkey
    ));

    for _ in 0..2 {
        alice.restart().await;
        assert_eq!(state(&alice), NostrBundleState::NeedsReplacing);
        assert_eq!(pending(&alice, RELAY), None);
        assert_eq!(alice.lotl.nostr_subscription_start(RELAY)?, None);
    }

    let event = announce(&mut alice).await;
    alice.restart().await;
    assert_eq!(pending(&alice, RELAY), Some(event));
    Ok(())
}

#[tokio::test]
async fn bundle_withdrawn_with_0_5_1_stays_withdrawn_after_the_update() {
    let mut alice = Peer::new().await;
    announce(&mut alice).await;
    withdraw(&alice);
    alice.execute(OWN_BUNDLES_TABLE_OF_0_5_1);

    alice.restart().await;

    assert_eq!(state(&alice), NostrBundleState::Withdrawn);
    assert_eq!(pending(&alice, RELAY), None);
}

#[tokio::test]
async fn announcement_from_a_wrong_clock_is_dated_again() {
    let mut alice = Peer::new().await;

    for is_withdrawal in [false, true] {
        let event = if is_withdrawal { withdraw(&alice) } else { announce(&mut alice).await };
        let wrong = date_a_year_ahead(&alice, &event);

        let corrected = pending(&alice, RELAY).unwrap();
        assert!(created_at(&corrected) <= now_ms() / 1000 + 5);
        assert_eq!(pending(&alice, OTHER_RELAY).as_ref(), Some(&corrected));

        let (wrong, corrected) =
            (Event::from_json(wrong).unwrap(), Event::from_json(corrected).unwrap());
        corrected.verify().unwrap();
        assert_eq!((corrected.content, corrected.tags), (wrong.content, wrong.tags));
    }
}

#[tokio::test]
async fn announcement_from_a_wrong_clock_is_kept_if_a_relay_accepted_it() {
    let mut alice = Peer::new().await;
    let event = announce(&mut alice).await;
    let wrong = date_a_year_ahead(&alice, &event);

    accept(&alice, RELAY, &wrong);

    assert_eq!(pending(&alice, RELAY), None);
    assert_eq!(pending(&alice, OTHER_RELAY), Some(wrong));
}

/// Replaces the last announcement by one that was created while the clock was a year ahead
fn date_a_year_ahead(peer: &Peer, event: &str) -> String {
    let event = Event::from_json(event).unwrap();
    let date = date_last_announcement_a_year_ahead(peer);
    let wrong = EventBuilder::new(event.kind, event.content, event.tags)
        .custom_created_at(Timestamp::from(date))
        .to_event(&keys_of(peer))
        .unwrap();
    let conn = peer.lotl.connection();
    let conn = conn.lock().unwrap();
    let id = wrong.id.to_hex();
    conn.execute("UPDATE nostr_bundle_announcements SET event_id = ?1", [&id]).unwrap();
    conn.execute(
        "UPDATE nostr_own_announcements SET event_id = ?1, event_json = ?2",
        [&id, &wrong.as_json()],
    )
    .unwrap();
    wrong.as_json()
}

/// Makes the last announcement look as if the clock had been a year ahead
fn date_last_announcement_a_year_ahead(peer: &Peer) -> u64 {
    let date = now_ms() / 1000 + 365 * 24 * 60 * 60;
    peer.execute(&format!("UPDATE nostr_bundle_announcements SET created_at = {date}"));
    date
}

#[tokio::test]
async fn unaccepted_announcement_from_a_wrong_clock_is_ignored() {
    let mut alice = Peer::new().await;
    announce(&mut alice).await;
    date_last_announcement_a_year_ahead(&alice);

    for event in [announce(&mut alice).await, withdraw(&alice)] {
        assert!(created_at(&event) <= now_ms() / 1000 + 5);
    }
}

#[tokio::test]
async fn accepted_announcement_from_a_wrong_clock_is_still_replaced() {
    let mut alice = Peer::new().await;

    for is_withdrawal in [false, true] {
        let event = if is_withdrawal { withdraw(&alice) } else { announce(&mut alice).await };
        let date = date_last_announcement_a_year_ahead(&alice);
        accept(&alice, RELAY, &event);

        assert_eq!(created_at(&announce(&mut alice).await), date + 1);
        assert_eq!(created_at(&announce(&mut alice).await), date + 2);
        alice.execute("DELETE FROM nostr_accepted_announcements");
    }
}
