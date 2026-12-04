# Workedin Assistant: source code (v1.4.12)

This repository is a **read-only mirror** of the source code of the Workedin
Assistant, published to meet the GNU Affero General Public License v3
(sections 6 and 13). Each tag holds the complete source of the release with
the same version.

- It's updated only when a version is released. There is no development
  history here.
- Issues and pull requests aren't monitored. To report a security problem,
  see [SECURITY.md](SECURITY.md).
- The licence is in [LICENCE](LICENCE). Copyright and attribution are in
  [NOTICE](NOTICE).

The Workedin Assistant is a remote-support app, based on
[RustDesk](https://github.com/rustdesk/rustdesk), that Workedin experts use to
help client companies. It's written in Rust with a Flutter interface.

## Building

Requirements: Rust 1.75+, the Flutter SDK, Python 3, and vcpkg
(`libvpx`, `libyuv`, `opus`, `aom`) with `VCPKG_ROOT` set.

- `python3 build.py --flutter --release`: desktop app (Flutter UI)
- `cargo build --release`: the Rust core only
- `cd flutter && flutter build apk`: Android

The Flutter/Rust bridge is generated with `flutter_rust_bridge_codegen`
1.80.1 (`build.py` runs it).

The server hosts and the rendezvous public key are baked in at build time from
environment variables (`ID_SERVER`, `RELAY_SERVER`, `API_SERVER`, `KEY`) or
from a `.env` file (see `.env.example`). A real environment variable wins
over the file.

## Layout

- `src/`: the Rust core (connection services, the Flutter FFI surface in
  `src/flutter_ffi.rs`, the Workedin parts in `src/workedin/`)
- `flutter/`: the desktop and mobile interface
- `libs/`: codecs, screen capture, input, clipboard, config, self-update
