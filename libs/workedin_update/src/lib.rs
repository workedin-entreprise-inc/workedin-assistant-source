//! The decisions behind the Workedin Assistant's self-update (WP-83), kept free of
//! the app's platform code so they can be unit-tested anywhere (`cargo test -p
//! workedin_update`). The app (`src/workedin/updater.rs`) does the I/O: fetching,
//! downloading, checking the signature, running the installer.
//!
//! - [`manifest`]: what the update channel offers, and whether this computer takes it.
//! - [`version`]: version order (an update never goes down).
//! - [`activity`]: whether the computer is idle enough to update.
//! - [`state`]: the update's progress, kept on disk across the installer's restart.
//! - [`script`]: the watchdog that installs and rolls back if the new version doesn't come up.
//! - [`verify`]: checksum and signature checks on a downloaded installer.
//! - [`agent_signature`]: whose signature the security agent's installer must carry
//!   before the service runs it (WP-332).

pub mod activity;
pub mod agent_signature;
pub mod manifest;
pub mod script;
pub mod state;
pub mod verify;
pub mod version;
