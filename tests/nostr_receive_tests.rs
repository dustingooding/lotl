//! Tests for receiving a Nostr message and storing it in one step
#![cfg(feature = "nostr")]

mod common;

use common::{age_first_prekeys, establish_session, Peer, TestResult};
use lotl::message_history::{
    delete_conversation, delete_message, get_conversations, get_message, get_received_messages,
    get_unread_count, StoredMessage,
};
use lotl::{NostrDecryptResult, NostrReceiveResult, NostrUnwrapResult};

const ACCEPT_AGAIN: &str = "DROP TRIGGER reject";

/// Makes every insertion into `table` fail
///
/// `action` is `ABORT` to undo only the insertion, or `ROLLBACK` to end the whole transaction, as
/// SQLite does by itself after some errors.
fn reject_insertions(peer: &Peer, table: &str, action: &str) {
    peer.execute(&format!(
        "CREATE TRIGGER reject BEFORE INSERT ON {table}
         BEGIN SELECT RAISE({action}, 'disk full'); END"
    ));
}

async fn try_receive(peer: &mut Peer, event: &str) -> lotl::error::Result<NostrReceiveResult> {
    peer.lotl.receive_from_nostr(event, &peer.nostr).await
}

async fn receive(peer: &mut Peer, event: &str) -> (i64, NostrDecryptResult) {
    match try_receive(peer, event).await.unwrap() {
        NostrReceiveResult::Message { history_id, message } => (history_id, message),
        _ => panic!("expected a message"),
    }
}

fn received_messages(peer: &Peer) -> Vec<StoredMessage> {
    get_received_messages(&peer.lotl.connection().lock().unwrap()).unwrap()
}

fn received_plaintexts(peer: &Peer) -> Vec<Vec<u8>> {
    received_messages(peer).into_iter().map(|message| message.plaintext).collect()
}

fn count_unread(peer: &Peer, fingerprint: &str) -> u32 {
    get_unread_count(&peer.lotl.connection().lock().unwrap(), fingerprint).unwrap()
}

#[tokio::test]
async fn received_message_is_stored_as_unread() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let event = alice.wrap(&bob_fingerprint, b"hello").await;

    let (history_id, message) = receive(&mut bob, &event).await;

    assert_eq!(message.plaintext, b"hello");
    let stored = get_message(&bob.lotl.connection().lock().unwrap(), history_id)?;
    assert_eq!(stored.plaintext, b"hello");
    assert_eq!(stored.fingerprint, message.fingerprint);
    assert_eq!(stored.timestamp, message.sent_at_ms as i64);
    assert_eq!(count_unread(&bob, &message.fingerprint), 1);
    Ok(())
}

#[tokio::test]
async fn history_records_which_message_opened_the_session() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    for text in [b"first", b"again"] {
        let event = alice.wrap(&bob_fingerprint, text).await;
        receive(&mut bob, &event).await;
    }
    let reply = bob.wrap(&alice.lotl.get_fingerprint()?, b"reply").await;
    receive(&mut alice, &reply).await;
    let event = alice.wrap(&bob_fingerprint, b"later").await;
    receive(&mut bob, &event).await;

    let flags: Vec<_> = received_messages(&bob)
        .iter()
        .map(|message| (message.was_prekey_message, message.session_established))
        .collect();

    assert_eq!(flags, [(true, true), (true, false), (false, false)]);
    Ok(())
}

#[tokio::test]
async fn repeated_event_is_stored_only_once() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let event = alice.wrap(&bob_fingerprint, b"hello").await;
    receive(&mut bob, &event).await;

    let repeated = try_receive(&mut bob, &event).await?;

    assert!(matches!(repeated, NostrReceiveResult::AlreadyProcessed));
    assert_eq!(received_plaintexts(&bob), [b"hello"]);
    Ok(())
}

#[tokio::test]
async fn event_for_someone_else_stores_nothing() -> TestResult {
    let (mut alice, mut bob, mut carol) = (Peer::new().await, Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let event = alice.wrap(&bob_fingerprint, b"hello").await;

    assert!(matches!(try_receive(&mut carol, &event).await?, NostrReceiveResult::NotLotl));

    assert!(received_messages(&carol).is_empty());
    Ok(())
}

#[tokio::test]
async fn opening_message_that_could_not_be_stored_can_be_received_again() -> TestResult {
    for action in ["ABORT", "ROLLBACK"] {
        let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
        let bob_fingerprint = alice.connect_to(&mut bob).await;
        let event = alice.wrap(&bob_fingerprint, b"hello").await;

        reject_insertions(&bob, "messages", action);
        assert!(try_receive(&mut bob, &event).await.is_err());
        assert!(!bob.lotl.has_session(alice.lotl.get_fingerprint()?));
        assert!(bob.lotl.list_contacts()?.is_empty());

        bob.execute(ACCEPT_AGAIN);
        let (_, message) = receive(&mut bob, &event).await;
        assert_eq!(message.plaintext, b"hello");
        assert!(message.is_new_contact);
        assert_eq!(count_unread(&bob, &message.fingerprint), 1);
    }
    Ok(())
}

#[tokio::test]
async fn later_message_that_could_not_be_stored_can_be_received_again() -> TestResult {
    for action in ["ABORT", "ROLLBACK"] {
        let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
        let bob_fingerprint = establish_session(&mut alice, &mut bob).await;
        let lost = alice.wrap(&bob_fingerprint, b"lost at first").await;
        let next = alice.wrap(&bob_fingerprint, b"next").await;

        reject_insertions(&bob, "messages", action);
        assert!(try_receive(&mut bob, &lost).await.is_err());
        bob.execute(ACCEPT_AGAIN);

        receive(&mut bob, &next).await;
        receive(&mut bob, &lost).await;
        assert_eq!(received_plaintexts(&bob), [&b"next"[..], b"lost at first"]);
    }
    Ok(())
}

#[tokio::test]
async fn unwrapping_that_fails_halfway_can_be_tried_again() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = establish_session(&mut alice, &mut bob).await;
    let event = alice.wrap(&bob_fingerprint, b"hello again").await;

    reject_insertions(&bob, "nostr_processed_events", "ABORT");
    assert!(bob.unwrap(&event).await.is_err());
    bob.execute(ACCEPT_AGAIN);

    assert_eq!(bob.receive(&event).await.plaintext, b"hello again");
    Ok(())
}

#[tokio::test]
async fn failure_leaves_an_enclosing_transaction_of_the_app_open() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let event = alice.wrap(&bob_fingerprint, b"hello").await;
    bob.execute("CREATE TABLE app_notes (note TEXT)");

    bob.execute("BEGIN IMMEDIATE; INSERT INTO app_notes VALUES ('kept')");
    reject_insertions(&bob, "messages", "ABORT");
    assert!(try_receive(&mut bob, &event).await.is_err());
    bob.execute(ACCEPT_AGAIN);
    receive(&mut bob, &event).await;
    bob.execute("COMMIT");

    let notes: i64 = bob.lotl.connection().lock().unwrap().query_row(
        "SELECT COUNT(*) FROM app_notes",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(notes, 1);
    assert_eq!(received_plaintexts(&bob), [b"hello"]);
    Ok(())
}

#[tokio::test]
async fn app_can_undo_a_received_message_with_its_own_transaction() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let event = alice.wrap(&bob_fingerprint, b"hello").await;

    bob.execute("BEGIN IMMEDIATE");
    receive(&mut bob, &event).await;
    bob.execute("ROLLBACK");

    assert!(received_messages(&bob).is_empty());
    assert_eq!(receive(&mut bob, &event).await.1.plaintext, b"hello");
    Ok(())
}

#[tokio::test]
async fn messages_that_were_not_deleted_are_listed_after_a_restart() -> TestResult {
    let (mut alice, mut bob, mut carol) = (Peer::new().await, Peer::new().await, Peer::new().await);
    let alice_to_bob = alice.connect_to(&mut bob).await;
    let carol_to_bob = carol.connect_to(&mut bob).await;
    let first = alice.wrap(&alice_to_bob, b"first").await;
    let second = carol.wrap(&carol_to_bob, b"second").await;
    let third = alice.wrap(&alice_to_bob, b"third").await;
    let (first_id, message) = receive(&mut bob, &first).await;
    receive(&mut bob, &second).await;
    receive(&mut bob, &third).await;

    delete_message(&bob.lotl.connection().lock().unwrap(), first_id)?;
    bob.restart().await;

    assert_eq!(received_plaintexts(&bob), [&b"second"[..], b"third"]);
    assert_eq!(count_unread(&bob, &message.fingerprint), 1);
    assert!(matches!(bob.unwrap(&first).await?, NostrUnwrapResult::AlreadyProcessed));
    Ok(())
}

#[tokio::test]
async fn deleting_a_conversation_leaves_nothing_of_it_in_the_history() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let event = alice.wrap(&bob_fingerprint, b"secret").await;
    let (_, message) = receive(&mut bob, &event).await;

    delete_conversation(&bob.lotl.connection().lock().unwrap(), &message.fingerprint)?;

    assert!(received_messages(&bob).is_empty());
    assert!(get_conversations(&bob.lotl.connection().lock().unwrap(), true)?.is_empty());

    let event = alice.wrap(&bob_fingerprint, b"new chat").await;
    receive(&mut bob, &event).await;
    assert_eq!(received_plaintexts(&bob), [b"new chat"]);
    assert_eq!(count_unread(&bob, &message.fingerprint), 1);
    Ok(())
}

/// Relays may deliver everything again long after the record of processed events has expired
#[tokio::test]
async fn messages_are_not_repeated_after_their_events_were_forgotten() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let alice_fingerprint = alice.lotl.get_fingerprint()?;
    let (mut for_alice, mut for_bob) = (Vec::new(), Vec::new());
    for _ in 0..10 {
        for _ in 0..2 {
            let event = alice.wrap(&bob_fingerprint, b"question").await;
            receive(&mut bob, &event).await;
            for_bob.push(event);
        }
        let event = bob.wrap(&alice_fingerprint, b"answer").await;
        receive(&mut alice, &event).await;
        for_alice.push(event);
    }

    for (peer, events) in [(&mut alice, &for_alice), (&mut bob, &for_bob)] {
        peer.execute("DELETE FROM nostr_processed_events");
        for event in events {
            let result = try_receive(peer, event).await;
            assert!(!matches!(result, Ok(NostrReceiveResult::Message { .. })));
        }
        assert_eq!(received_messages(peer).len(), events.len());
    }

    let event = alice.wrap(&bob_fingerprint, b"still works").await;
    assert_eq!(receive(&mut bob, &event).await.1.plaintext, b"still works");
    Ok(())
}

/// Without key maintenance, old prekeys can still open a session whose messages were read
#[tokio::test]
async fn opening_message_is_remembered_while_its_prekey_exists() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    age_first_prekeys(&mut bob, 60).await?;
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let opening = alice.wrap(&bob_fingerprint, b"opening").await;
    let (_, message) = receive(&mut bob, &opening).await;
    bob.execute("UPDATE nostr_processed_events SET processed_at = processed_at - 40 * 86400");
    let next = alice.wrap(&bob_fingerprint, b"next").await;
    receive(&mut bob, &next).await;

    bob.lotl.delete_session(message.fingerprint).await?;

    assert!(matches!(try_receive(&mut bob, &opening).await?, NostrReceiveResult::AlreadyProcessed));
    Ok(())
}

/// Later versions only added tables, so a database without them equals one from 0.4.0
#[tokio::test]
async fn database_from_version_0_4_0_keeps_working() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = establish_session(&mut alice, &mut bob).await;
    let event = alice.wrap(&bob_fingerprint, b"after the update").await;

    bob.execute(
        "DROP TABLE nostr_bundle_announcements; DROP TABLE nostr_accepted_announcements;
         DROP TABLE nostr_own_announcements; DROP TABLE nostr_relay_announcements;
         DROP TABLE nostr_relay_syncs; DROP TABLE nostr_outgoing_messages",
    );
    bob.restart().await;

    assert_eq!(receive(&mut bob, &event).await.1.plaintext, b"after the update");
    assert_eq!(bob.lotl.nostr_subscription_start("wss://relay.example")?, None);
    bob.lotl.announce_nostr_bundle(&[], &bob.nostr).await?;
    Ok(())
}
