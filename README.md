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

- **Contents** are protected by the Signal session, which is forward secret.
- **The sender** is hidden by an envelope: a kind 1059 gift wrap signed by a throwaway key. Relays
  see the recipient, the approximate size, and a timestamp moved up to 2 days into the past.
- **Limit:** the envelope is not forward secret. If a recipient's Nostr key leaks, recorded events
  reveal who sent them, but not what they say.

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
