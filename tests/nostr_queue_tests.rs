//! Tests for messages that wait until a relay accepts them
#![cfg(feature = "nostr")]

mod common;

use common::{establish_session, now_ms, Peer, TestResult};
use lotl::message_history::{
    get_message, get_received_messages, store_outgoing_message, update_delivery_status,
    DeliveryStatus,
};
use lotl::{NostrOutgoingEvent, NostrQueueUpdate, NostrReceiveResult, NOSTR_MAX_QUEUED_LENGTH};
use nostr::{Event, JsonUtil};

const HOUR_MS: u64 = 60 * 60 * 1000;

fn queue(sender: &Peer, recipient: &Peer, text: &[u8]) -> i64 {
    sender.lotl.queue_nostr_message(&recipient.pubkey, text, None).unwrap()
}

async fn prepare(peer: &mut Peer) -> NostrQueueUpdate {
    prepare_except(peer, &[]).await
}

async fn prepare_except(peer: &mut Peer, on_hold: &[String]) -> NostrQueueUpdate {
    peer.lotl.prepare_queued_nostr_messages(on_hold, &peer.nostr).await.unwrap()
}

/// Prepares the queue, which must hold a single message
async fn prepare_one(peer: &mut Peer) -> NostrOutgoingEvent {
    let update = prepare(peer).await;
    assert!(update.failed.is_empty());
    let [event] = <[_; 1]>::try_from(update.ready).expect("expected one event");
    event
}

async fn receive(peer: &mut Peer, event: &NostrOutgoingEvent) -> NostrReceiveResult {
    peer.lotl.receive_from_nostr(&event.event_json, &peer.nostr).await.unwrap()
}

async fn receive_text(peer: &mut Peer, event: &NostrOutgoingEvent) -> Vec<u8> {
    match receive(peer, event).await {
        NostrReceiveResult::Message { message, .. } => message.plaintext,
        _ => panic!("expected a message"),
    }
}

fn pretend_envelopes_are_older(peer: &Peer, milliseconds: i64) {
    peer.execute(&format!(
        "UPDATE nostr_outgoing_messages SET enveloped_at_ms = enveloped_at_ms - {milliseconds}"
    ));
}

fn count_queued(peer: &Peer) -> usize {
    peer.lotl.queued_nostr_messages().unwrap().len()
}

#[tokio::test]
async fn queued_message_is_sent_until_a_relay_accepts_it() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    alice.connect_to(&mut bob).await;
    let queue_id = alice.lotl.queue_nostr_message(&bob.pubkey, b"hello", Some("message-1"))?;

    let event = prepare_one(&mut alice).await;
    assert_eq!(event.queue_id, queue_id);
    assert_eq!(event.event_id, Event::from_json(&event.event_json)?.id.to_hex());
    assert_eq!(event.replaces_event_id, None);

    alice.restart().await;
    let repeated = prepare_one(&mut alice).await;
    assert_eq!(repeated.event_json, event.event_json);

    let accepted = alice.lotl.record_nostr_message_accepted(&event.event_id)?.unwrap();
    assert_eq!(accepted.queue_id, queue_id);
    assert_eq!(accepted.reference.as_deref(), Some("message-1"));
    assert_eq!(count_queued(&alice), 0);
    assert!(prepare(&mut alice).await.ready.is_empty());
    assert_eq!(receive_text(&mut bob, &event).await, b"hello");
    Ok(())
}

#[tokio::test]
async fn accepting_an_unknown_event_changes_nothing() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    alice.connect_to(&mut bob).await;
    queue(&alice, &bob, b"hello");
    let event = prepare_one(&mut alice).await;

    assert!(alice.lotl.record_nostr_message_accepted("unknown")?.is_none());
    assert!(alice.lotl.record_nostr_message_accepted(&event.event_id)?.is_some());
    assert!(alice.lotl.record_nostr_message_accepted(&event.event_id)?.is_none());
    Ok(())
}

#[tokio::test]
async fn message_waits_until_there_is_a_session() -> TestResult {
    let (mut alice, mut bob, mut carol) = (Peer::new().await, Peer::new().await, Peer::new().await);
    alice.connect_to(&mut carol).await;
    let bundle = bob.bundle().await;
    alice.lotl.add_contact_from_nostr_bundle(&bundle, None, &alice.nostr)?;
    queue(&alice, &bob, b"first");
    queue(&alice, &bob, b"second");
    queue(&alice, &carol, b"for carol");

    let update = prepare(&mut alice).await;
    assert_eq!(update.ready.len(), 1);
    assert!(update.failed.is_empty());
    assert_eq!(receive_text(&mut carol, &update.ready[0]).await, b"for carol");

    alice.lotl.process_nostr_bundle(&bundle, None, &alice.nostr).await?;
    let ready = prepare(&mut alice).await.ready;
    assert_eq!(ready.len(), 3);
    assert_eq!(receive_text(&mut bob, &ready[0]).await, b"first");
    assert_eq!(receive_text(&mut bob, &ready[1]).await, b"second");
    Ok(())
}

#[tokio::test]
async fn message_waits_while_its_recipient_is_on_hold() {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    alice.connect_to(&mut bob).await;
    queue(&alice, &bob, b"hello");
    let on_hold = [bob.pubkey.to_uppercase()];

    assert!(prepare_except(&mut alice, &on_hold).await.ready.is_empty());
    assert_eq!(count_queued(&alice), 1);

    prepare_one(&mut alice).await;
    assert_eq!(prepare_except(&mut alice, &on_hold).await.ready.len(), 1);
}

#[tokio::test]
async fn malformed_keys_are_rejected() {
    let mut alice = Peer::new().await;
    let malformed = "not a key".to_string();

    assert!(alice.lotl.queue_nostr_message(&malformed, b"hello", None).is_err());
    assert!(alice.lotl.redirect_queued_nostr_messages(&malformed, &alice.pubkey).is_err());
    assert!(alice.lotl.redirect_queued_nostr_messages(&alice.pubkey, &malformed).is_err());
    assert!(alice.lotl.remove_queued_nostr_messages_for(&malformed).is_err());
    let result = alice.lotl.prepare_queued_nostr_messages(&[malformed], &alice.nostr).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn plaintext_is_deleted_once_the_message_is_encrypted() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    alice.connect_to(&mut bob).await;
    let before = now_ms();
    alice.lotl.queue_nostr_message(&bob.pubkey, b"secret", Some("reference"))?;

    let [waiting] = <[_; 1]>::try_from(alice.lotl.queued_nostr_messages()?).unwrap();
    assert_eq!(waiting.recipient, bob.pubkey);
    assert_eq!(waiting.reference.as_deref(), Some("reference"));
    assert_eq!(waiting.plaintext.as_deref(), Some(&b"secret"[..]));
    assert_eq!(waiting.event_id, None);
    assert!((before..=now_ms()).contains(&waiting.queued_at_ms));

    let event = prepare_one(&mut alice).await;

    let [encrypted] = <[_; 1]>::try_from(alice.lotl.queued_nostr_messages()?).unwrap();
    assert_eq!(encrypted.plaintext, None);
    assert_eq!(encrypted.event_id, Some(event.event_id));
    assert_eq!(encrypted.queued_at_ms, waiting.queued_at_ms);
    Ok(())
}

#[tokio::test]
async fn message_that_opens_a_session_is_not_repeated_by_a_new_envelope() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    alice.connect_to(&mut bob).await;
    check_new_envelope(&mut alice, &mut bob).await
}

#[tokio::test]
async fn later_message_is_not_repeated_by_a_new_envelope() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    establish_session(&mut alice, &mut bob).await;
    check_new_envelope(&mut alice, &mut bob).await
}

async fn check_new_envelope(alice: &mut Peer, bob: &mut Peer) -> TestResult {
    queue(alice, bob, b"hello");
    let old = prepare_one(alice).await;

    pretend_envelopes_are_older(alice, 3 * 24 * HOUR_MS as i64);
    let new = prepare_one(alice).await;
    assert_ne!(new.event_id, old.event_id);
    assert_eq!(new.queue_id, old.queue_id);
    assert_eq!(new.replaces_event_id.as_ref(), Some(&old.event_id));
    let repeated = prepare_one(alice).await;
    assert_eq!((&repeated.event_id, repeated.replaces_event_id), (&new.event_id, None));

    assert!(alice.lotl.record_nostr_message_accepted(&old.event_id)?.is_none());
    assert_eq!(prepare_one(alice).await.event_id, new.event_id);

    assert_eq!(receive_text(bob, &old).await, b"hello");
    assert!(matches!(receive(bob, &new).await, NostrReceiveResult::AlreadyProcessed));

    // A recipient that opened the first one with an older release recorded only its event ID
    bob.execute("DELETE FROM nostr_processed_events");
    assert!(matches!(receive(bob, &new).await, NostrReceiveResult::AlreadyProcessed));

    let received = get_received_messages(&bob.lotl.connection().lock().unwrap())?;
    assert_eq!(received.len(), 1);
    Ok(())
}

#[tokio::test]
async fn new_envelope_does_not_repeat_a_message_whose_session_was_deleted() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    alice.connect_to(&mut bob).await;
    queue(&alice, &bob, b"hello");
    let old = prepare_one(&mut alice).await;
    pretend_envelopes_are_older(&alice, 2 * HOUR_MS as i64);
    let new = prepare_one(&mut alice).await;
    receive_text(&mut bob, &old).await;

    bob.lotl.delete_session(alice.lotl.get_fingerprint()?).await?;

    assert!(matches!(receive(&mut bob, &new).await, NostrReceiveResult::AlreadyProcessed));
    Ok(())
}

#[tokio::test]
async fn envelope_is_replaced_only_after_an_hour_or_when_the_clock_went_back() {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    alice.connect_to(&mut bob).await;
    queue(&alice, &bob, b"hello");
    prepare_one(&mut alice).await;

    for (age, is_replaced) in [
        (HOUR_MS as i64 - 60_000, false),
        (HOUR_MS as i64 + 1, true),
        (-(HOUR_MS as i64), true),
        (0, false),
    ] {
        pretend_envelopes_are_older(&alice, age);
        let event = prepare_one(&mut alice).await;
        assert_eq!(event.replaces_event_id.is_some(), is_replaced, "age {age}");
    }
}

#[tokio::test]
async fn message_that_can_never_be_encrypted_fails_alone() -> TestResult {
    let (mut alice, mut bob, mut carol) = (Peer::new().await, Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    alice.connect_to(&mut carol).await;
    // libsignal refuses to encrypt for a contact whose identity key has changed
    alice.execute(&format!(
        "UPDATE identity_keys SET public_key = (
             SELECT public_key FROM identity_keys WHERE address <> '{bob_fingerprint}'
         ) WHERE address = '{bob_fingerprint}'"
    ));
    let queue_id = alice.lotl.queue_nostr_message(&bob.pubkey, b"hello", Some("lost"))?;
    queue(&alice, &carol, b"for carol");

    let update = prepare(&mut alice).await;

    assert_eq!(update.failed.len(), 1);
    assert_eq!(update.failed[0].queue_id, queue_id);
    assert_eq!(update.failed[0].reference.as_deref(), Some("lost"));
    assert!(!update.failed[0].reason.is_empty());
    assert_eq!(update.ready.len(), 1);
    assert_eq!(receive_text(&mut carol, &update.ready[0]).await, b"for carol");
    assert_eq!(count_queued(&alice), 1);
    Ok(())
}

#[tokio::test]
async fn message_stays_queued_when_storing_fails() {
    // The first error passes through libsignal, the second does not
    for table in ["sessions", "nostr_outgoing_messages"] {
        let (mut alice, mut bob, mut carol) =
            (Peer::new().await, Peer::new().await, Peer::new().await);
        let bob_fingerprint = alice.connect_to(&mut bob).await;
        alice.connect_to(&mut carol).await;
        queue(&alice, &bob, b"hello");
        queue(&alice, &carol, b"for carol");
        let (event, condition) = match table {
            "sessions" => ("INSERT", format!("NEW.address = '{bob_fingerprint}'")),
            _ => ("UPDATE", format!("NEW.recipient = '{}'", bob.pubkey)),
        };
        alice.execute(&format!(
            "CREATE TRIGGER reject BEFORE {event} ON {table} WHEN {condition}
             BEGIN SELECT RAISE(ABORT, 'disk full'); END"
        ));

        let update = prepare(&mut alice).await;
        assert!(update.failed.is_empty(), "{table}");
        assert_eq!(update.ready.len(), 1);
        assert_eq!(receive_text(&mut carol, &update.ready[0]).await, b"for carol");
        let waiting = &alice.lotl.queued_nostr_messages().unwrap()[0];
        assert_eq!(waiting.plaintext.as_deref(), Some(&b"hello"[..]));

        alice.execute("DROP TRIGGER reject");
        let ready = prepare(&mut alice).await.ready;
        assert_eq!(receive_text(&mut bob, &ready[0]).await, b"hello");
    }
}

#[tokio::test]
async fn longest_message_can_be_sent_and_longer_ones_are_refused() {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    alice.connect_to(&mut bob).await;
    let longest = vec![b'x'; NOSTR_MAX_QUEUED_LENGTH];
    let too_long = vec![b'x'; NOSTR_MAX_QUEUED_LENGTH + 1];

    assert!(alice.lotl.queue_nostr_message(&bob.pubkey, &too_long, None).is_err());
    assert_eq!(count_queued(&alice), 0);

    queue(&alice, &bob, &longest);
    let event = prepare_one(&mut alice).await;
    assert_eq!(receive_text(&mut bob, &event).await, longest);
}

#[tokio::test]
async fn app_can_queue_and_update_its_history_in_one_transaction() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let store_and_queue = |alice: &Peer| {
        let timestamp = now_ms() as i64;
        let history_id = store_outgoing_message(
            &alice.lotl.connection().lock().unwrap(),
            &bob_fingerprint,
            timestamp,
            b"hello",
        )
        .unwrap();
        let reference = history_id.to_string();
        alice.lotl.queue_nostr_message(&bob.pubkey, b"hello", Some(&reference)).unwrap();
        history_id
    };
    let status = |alice: &Peer, history_id| {
        get_message(&alice.lotl.connection().lock().unwrap(), history_id)
            .map(|message| message.delivery_status)
    };

    alice.execute("BEGIN IMMEDIATE");
    let undone = store_and_queue(&alice);
    alice.execute("ROLLBACK");
    assert!(status(&alice, undone).is_err());
    assert_eq!(count_queued(&alice), 0);

    alice.execute("BEGIN IMMEDIATE");
    let history_id = store_and_queue(&alice);
    alice.execute("COMMIT");
    alice.restart().await;
    assert_eq!(status(&alice, history_id)?, DeliveryStatus::Pending);

    let event = prepare_one(&mut alice).await;
    alice.execute("BEGIN IMMEDIATE");
    let accepted = alice.lotl.record_nostr_message_accepted(&event.event_id)?.unwrap();
    update_delivery_status(
        &alice.lotl.connection().lock().unwrap(),
        accepted.reference.unwrap().parse()?,
        DeliveryStatus::Sent,
    )?;
    alice.execute("COMMIT");
    assert_eq!(status(&alice, history_id)?, DeliveryStatus::Sent);
    Ok(())
}

#[tokio::test]
async fn only_messages_that_are_not_encrypted_can_be_redirected() -> TestResult {
    let (mut alice, mut old_bob, mut new_bob) =
        (Peer::new().await, Peer::new().await, Peer::new().await);
    alice.connect_to(&mut old_bob).await;
    queue(&alice, &old_bob, b"already encrypted");
    prepare_one(&mut alice).await;
    queue(&alice, &old_bob, b"redirected");
    alice.connect_to(&mut new_bob).await;

    let count = alice.lotl.redirect_queued_nostr_messages(&old_bob.pubkey, &new_bob.pubkey)?;

    assert_eq!(count, 1);
    let ready = prepare(&mut alice).await.ready;
    assert_eq!(receive_text(&mut old_bob, &ready[0]).await, b"already encrypted");
    assert_eq!(receive_text(&mut new_bob, &ready[1]).await, b"redirected");
    Ok(())
}

#[tokio::test]
async fn queued_messages_can_be_removed() -> TestResult {
    let (mut alice, mut bob, carol) = (Peer::new().await, Peer::new().await, Peer::new().await);
    alice.connect_to(&mut bob).await;
    let first = queue(&alice, &bob, b"first");
    queue(&alice, &bob, b"second");
    let event = prepare(&mut alice).await.ready.pop().unwrap();
    queue(&alice, &bob, b"third");
    let for_carol = queue(&alice, &carol, b"for carol");

    alice.lotl.remove_queued_nostr_message(first)?;
    let removed = alice.lotl.remove_queued_nostr_messages_for(&bob.pubkey)?;

    let event_ids: Vec<_> = removed.into_iter().map(|message| message.event_id).collect();
    assert_eq!(event_ids, [Some(event.event_id), None]);
    let left = alice.lotl.queued_nostr_messages()?;
    assert_eq!(left.iter().map(|message| message.queue_id).collect::<Vec<_>>(), [for_carol]);
    Ok(())
}

#[tokio::test]
async fn receiving_does_not_touch_the_queue() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    establish_session(&mut alice, &mut bob).await;
    queue(&bob, &alice, b"waiting");
    queue(&alice, &bob, b"hello");
    let event = prepare_one(&mut alice).await;

    receive_text(&mut bob, &event).await;

    let [waiting] = <[_; 1]>::try_from(bob.lotl.queued_nostr_messages()?).unwrap();
    assert_eq!(waiting.event_id, None);
    Ok(())
}

/// Version 0.5.1 only added tables, so a database without them equals one from 0.5.0
#[tokio::test]
async fn database_from_version_0_5_0_keeps_working() {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    alice.connect_to(&mut bob).await;
    alice.execute("DROP TABLE nostr_outgoing_messages; DROP TABLE nostr_accepted_announcements;");

    alice.restart().await;

    queue(&alice, &bob, b"after the update");
    let event = prepare_one(&mut alice).await;
    assert_eq!(receive_text(&mut bob, &event).await, b"after the update");
}
