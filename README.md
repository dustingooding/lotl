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

With the `nostr` feature, `wrap_for_nostr` returns an event to publish and `unwrap_from_nostr`
reads one received from a relay.

- **Contents** are protected by the Signal session, which is forward secret once the recipient has
  replied (see [Prekey bundles](#prekey-bundles)).
- **The sender** is hidden by an envelope: a kind 1059 gift wrap signed by a throwaway key. Relays
  see the recipient, the approximate size, and a timestamp moved up to 2 days into the past.
- **Limit:** the envelope is not forward secret. If a recipient's Nostr key leaks, recorded events
  reveal who sent them, but not what they say.

### Prekey bundles

Everyone who wants to write to a user reads the same published bundle, so `generate_nostr_bundle`
leaves out the one-time prekey, which only the first of them could use.

- **Trade-off:** messages that a contact sends before receiving a first reply are protected by the
  signed and Kyber prekeys, and those are kept for about 14 days (7 days in use, 7 days of grace).
  Someone who steals a device's keys in that time can read the recorded messages. Later messages
  are forward secret as usual.
- **Maintenance:** call `perform_key_maintenance` at startup and at least daily. Keys are rotated
  and deleted only when it runs.
- **Republishing:** publish a new bundle when maintenance reports a rotated signed or Kyber prekey,
  or when a received message has `pre_key_consumed` set (its sender used a bundle from lotl 0.3.0).
- **Limit:** a session opened with a prekey that has since been deleted cannot be read.
  `unwrap_from_nostr` returns an error, but the sender is not told.

### Subscriptions

Subscriptions must reach back `NOSTR_TIMESTAMP_JITTER` further than the last connection. Relays
therefore deliver some events twice; repeats are reported as `AlreadyProcessed`.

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
