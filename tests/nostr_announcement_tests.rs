//! Tests for publishing, withdrawing and checking prekey bundles
#![cfg(feature = "nostr")]

mod common;

use base64::{engine::general_purpose::STANDARD, Engine};
use common::{age_first_prekeys, now_ms, Peer, TestResult};
use lotl::{NostrAnnouncement, NostrPublishedBundle, NostrVersionRequirement};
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

#[tokio::test]
async fn bundle_is_current_once_a_relay_accepted_it() -> TestResult {
    let mut alice = Peer::new().await;
    assert!(!alice.lotl.is_nostr_bundle_current(&alice.nostr)?);

    let superseded = event_id(&announce(&mut alice).await);
    let latest = event_id(&announce(&mut alice).await);
    alice.lotl.record_nostr_announcement_accepted(&superseded)?;
    assert!(!alice.lotl.is_nostr_bundle_current(&alice.nostr)?);

    alice.lotl.record_nostr_announcement_accepted(&latest)?;
    alice.restart().await;
    assert!(alice.lotl.is_nostr_bundle_current(&alice.nostr)?);

    withdraw(&alice);
    assert!(!alice.lotl.is_nostr_bundle_current(&alice.nostr)?);
    Ok(())
}

#[tokio::test]
async fn bundle_stays_stale_after_rotation_until_a_relay_accepts_a_new_one() -> TestResult {
    let mut alice = Peer::new().await;
    age_first_prekeys(&mut alice, 8).await?;
    let old = event_id(&announce(&mut alice).await);
    alice.lotl.record_nostr_announcement_accepted(&old)?;

    assert!(alice.lotl.perform_key_maintenance().await?.signed_pre_key_rotated);
    alice.restart().await;
    assert!(!alice.lotl.perform_key_maintenance().await?.signed_pre_key_rotated);
    assert!(!alice.lotl.is_nostr_bundle_current(&alice.nostr)?);

    let new = event_id(&announce(&mut alice).await);
    assert!(!alice.lotl.is_nostr_bundle_current(&alice.nostr)?);
    alice.lotl.record_nostr_announcement_accepted(&new)?;
    assert!(alice.lotl.is_nostr_bundle_current(&alice.nostr)?);
    Ok(())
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
async fn accepted_announcement_from_a_wrong_clock_is_still_replaced() -> TestResult {
    let mut alice = Peer::new().await;

    for is_withdrawal in [false, true] {
        let event = if is_withdrawal { withdraw(&alice) } else { announce(&mut alice).await };
        let date = date_last_announcement_a_year_ahead(&alice);
        alice.lotl.record_nostr_announcement_accepted(&event_id(&event))?;

        assert_eq!(created_at(&announce(&mut alice).await), date + 1);
        assert_eq!(created_at(&announce(&mut alice).await), date + 2);
        alice.execute("DELETE FROM nostr_accepted_announcements");
    }
    Ok(())
}
