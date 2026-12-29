# lotl

[![CI](https://github.com/dustingooding/lotl/workflows/CI/badge.svg)](https://github.com/dustingooding/lotl/actions)
[![License](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)

Signal Protocol (X3DH + Double Ratchet) session management with plug-in transports.

## Features

- **Signal Protocol encryption** - X3DH key agreement + Double Ratchet
- **Automated key management** - Rotation, maintenance, prekey bundles
- **Storage abstraction** - SQLite/SQLCipher with platform keychain integration
- **Cross-platform** - Linux, Android, iOS (via UniFFI)
- **Plug-in transports** - Nostr support (feature-gated), extensible architecture
- **Post-quantum ready** - Kyber-1024 support via libsignal

## Quick Start

### Prerequisites

- Rust 1.101.0 (managed via `mise` or `rustup`); the minimum supported version is 1.89.0
- For Android: NDK r26d

### Developer Setup

```bash
# Install mise (tool version manager)
curl https://mise.run | sh
eval "$(mise activate bash)"

# Clone and setup
git clone https://github.com/dustingooding/lotl
cd lotl
mise install             # Install all tools (Rust, just, etc.)
just setup               # Install dev dependencies
```

### Building

```bash
# Linux (debug)
just build

# Linux (release)
just build-release

# Android (debug)
just build-android

# Android (release)
just build-android-release
```

## Nostr Transport

With the `nostr` feature, `wrap_for_nostr` returns an event to publish and `receive_from_nostr`
reads one received from a relay. Connecting to relays is up to the app.

- **Contents** are protected by the Signal session, which is forward secret once the recipient has
  replied (see [Prekey bundles](#prekey-bundles)).
- **The sender** is hidden by an envelope: a kind 1059 gift wrap signed by a throwaway key. Relays
  see the recipient, the approximate size, and a timestamp moved up to 46 hours into the past.
- **Limit:** the envelope is not forward secret. If a recipient's Nostr key leaks, recorded events
  reveal who sent them, but not what they say.

### Sending messages

`wrap_for_nostr` needs a session, and its event is lost if no relay accepts it. The queue keeps
messages until then, also after a restart:

1. `queue_nostr_message` stores a message, with or without a connection or a session.
2. `prepare_queued_nostr_messages` encrypts what it can and returns every event to publish. Call it
   when a relay is connected and again before each attempt to resend.
3. `record_nostr_message_accepted` removes the message once a relay has accepted its event.

- **Shared relay:** sender and recipient must share a relay. The queue does not know which relays a
  recipient reads, so a message also leaves the queue if only another relay accepted it. Publish each
  event to every connected relay.
- **New events:** if no relay accepts an event for an hour, the message moves to a new event, because
  recipients may no longer find the old one. `replaces_event_id` names the event that the app should
  stop publishing. Recipients that get both see the message once.
- **Failures:** messages that can never be encrypted are removed and returned in `failed`. After a
  database error, a message stays queued.

### Receiving messages

An event can be decrypted only once, so `receive_from_nostr` decrypts it and stores its message in
`message_history` in one transaction. If anything fails, the event counts as not received and can
be received again when a relay redelivers it.

- **Apps with a history** use the returned `history_id`, the unread counts, and
  `mark_conversation_read`.
- **Apps without a history** call `delete_message` once a message was handled. After a restart,
  `get_received_messages` returns the remaining ones, oldest first.
- `unwrap_from_nostr` does not store the message. If the app stops before it has handled the
  message, the message is lost.

### Prekey bundles

Everyone who wants to write to a user reads the same published bundle, so `generate_nostr_bundle`
leaves out the one-time prekey, which only the first of them could use.

- **Trade-off:** messages that a contact sends before receiving a first reply are protected by the
  signed and Kyber prekeys, and those are kept for about 14 days (7 days in use, 7 days of grace).
  Someone who steals a device's keys in that time can read the recorded messages. Later messages
  are forward secret as usual.
- **Maintenance:** call `perform_key_maintenance` at startup and at least daily. Keys are rotated
  and deleted only when it runs.
- **Republishing:** announce a new bundle when `nostr_bundle_state` returns `NeedsReplacing`, because
  a key was rotated or used up.
- **Limit:** a session opened with a prekey that has since been deleted cannot be read.
  `receive_from_nostr` returns an error, but the sender is not told.

### Bundle announcements

`announce_nostr_bundle` creates the event that publishes a bundle, and `withdraw_nostr_bundle` the
one that withdraws it. Pass the tags that recipients of your app expect, such as its version.

Pass announcements from relays to `read_nostr_announcement`. It checks the signature, the author,
the version that the app requires, and that no newer announcement from the same author was read
before. Relays can therefore not forge a withdrawal or bring back an old bundle. They can still hold
back an announcement, and an old bundle is noticed only if its replacement was read on this device.

Every relay needs the latest announcement, also one that is added later or was out of reach:

1. After key maintenance and after receiving messages, call `nostr_bundle_state`. If it returns
   `NeedsReplacing`, call `announce_nostr_bundle`.
2. For each connected relay, publish the event from `nostr_announcement_for_relay`, if there is one.
   This is the same bundle or withdrawal for all relays.
3. When a relay accepts it, call `record_nostr_announcement_accepted` with the URL of that relay.

A withdrawn bundle stays withdrawn until the app calls `announce_nostr_bundle` again.

### Subscriptions

Every relay has its own start, because a message may be stored on only one of them. Use
`nostr_subscription_start` as the `since` value of a message subscription on a relay, and call
`record_nostr_sync` with the time at which it was opened once that relay has delivered all stored
events. `None` means that the app must ask for everything.

- **Repeats:** the start lies `NOSTR_TIMESTAMP_JITTER` before the last sync, because public timestamps
  are moved into the past. Relays therefore deliver some events twice. Repeats never return a message
  again: they are reported as `AlreadyProcessed`, or as an error if they are older than 30 days.
- **Limits of relays:** most relays deliver only the newest events, for example 500. Pass the events to
  a `NostrHistoryPager`, which returns the `until` value for the next request, or `None` when the relay
  has delivered everything. Only then call `record_nostr_sync`, with the time of the first request.

## Development Workflow

```bash
just check               # Run all quality checks (fmt, clippy, test)
just test                # Run tests only
just coverage            # Generate coverage report
just docs                # Build and open documentation
just audit               # Security audit
just ci                  # Run full CI-like checks locally
```

## License

This project is licensed under the [AGPL-3.0-only](LICENSE) license.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines.
