// What the service's IPC lets a local caller see and change (WP-333).
//
// The service's pipe/socket accepts every local user. The goal: malware running as a
// standard user gets no secret of the computer and can't change how it is reached.
//
// Callers come in three levels (`Level`):
// - **Service**: SYSTEM, root, or the account the service runs as (who can read its
//   files anyway). Gets and sets everything, as upstream.
// - **Admin**: an administrator, elevated or not (on Windows, a token UAC filtered
//   counts: UAC isn't a security boundary). May change the computer's settings, like
//   the Safety tab does, but gets no secret.
// - **User**: anyone else.
//
// The secrets are only ever the service's:
// - **The computer's key and install secret** (`workedin-device-key`,
//   `workedin-install-secret`): the service creates them and runs the pairing itself
//   (`Data::WorkedinPairing`), so no UI ever holds them. A caller only learns that one
//   exists (`WITHHELD`), and can't write them, paired or not.
// - **The pairing** (`workedin-device-paired`, `-company`) and the device uid: shown,
//   written only by the service.
// - **The session** (tokens and identity): read only by the OS user who signed in
//   through it (the "session owner"). Anyone at the computer may still sign in (which
//   replaces the session and makes them its owner) or sign out, as in the UI; a
//   caller that isn't the owner can't change part of someone else's session.
// - The rest the UI shows (`workedin-peer-id-conflict`, `workedin-api-server`) is
//   read-only, and any other `workedin-*` option is neither returned nor accepted.
// - Outside the options: the RustDesk key pair, permanent password, salt, unlock PIN
//   and trusted devices (`Data::Config`, `Data::SyncConfig`, see `src/ipc.rs`).
//
// Options that aren't `workedin-*`: an admin changes them as upstream. A standard user
// only changes the few in `user_may_set`: what only narrows access (turning a
// permission off, requiring a click) and what is only a preference of theirs.

use std::collections::HashMap;

/// Stands for a value the caller may not read, so it knows the option is set (the UI's
/// `is_paired` needs to know a key exists). Sent back unchanged, it changes nothing; a
/// caller never uses it as a value (`real`).
pub const WITHHELD: &str = "\u{1}workedin-withheld";

/// `value`, or empty when it's `WITHHELD`: what a caller may actually use.
pub fn real(value: &str) -> &str {
    if value == WITHHELD {
        ""
    } else {
        value
    }
}

/// Who signed the session in: the `Caller::id` of the OS user whose UI wrote it. The
/// service's own; never shown to or taken from another caller.
pub const KEY_SESSION_OWNER: &str = "workedin-session-owner";

const PREFIX: &str = "workedin-";
const KEY_ACCESS: &str = "workedin-access-token";
const SESSION_KEYS: [&str; 6] = [
    KEY_ACCESS,
    "workedin-refresh-token",
    "workedin-user-id",
    "workedin-roles",
    "workedin-user-name",
    "workedin-user-email",
];
const KEY_DEVICE_KEY: &str = "workedin-device-key";
const KEY_DEVICE_PAIRED: &str = "workedin-device-paired";
const KEY_DEVICE_COMPANY: &str = "workedin-device-company";
const KEY_DEVICE_UID: &str = "workedin-device-uid";
const KEY_INSTALL_SECRET: &str = "workedin-install-secret";
/// Shown by the UI, written only by the service.
const READ_ONLY_KEYS: [&str; 2] = ["workedin-peer-id-conflict", "workedin-api-server"];

/// How much a caller may see and change.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Level {
    /// Anyone not below; also a caller that couldn't be identified.
    #[default]
    User,
    /// An administrator.
    Admin,
    /// SYSTEM, root, or the account the service runs as.
    Service,
}

/// The process at the other end of an IPC connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    pub level: Level,
    /// Which OS user it is (a Windows SID or a uid, as text); empty when unknown, which
    /// never owns a session.
    pub id: String,
}

impl Caller {
    /// A caller that couldn't be identified: a standard user, nobody.
    pub fn unknown() -> Self {
        Self::default()
    }

    /// Whether it gets the computer's secrets.
    pub fn is_service(&self) -> bool {
        self.level == Level::Service
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Not a Workedin option.
    Other,
    Session,
    /// The device key and the install secret.
    Secret,
    /// The pairing and the device uid.
    Identity,
    ReadOnly,
    /// Any other `workedin-*` option, the session owner included.
    Hidden,
}

fn kind(key: &str) -> Kind {
    if !key.starts_with(PREFIX) {
        Kind::Other
    } else if SESSION_KEYS.contains(&key) {
        Kind::Session
    } else if key == KEY_DEVICE_KEY || key == KEY_INSTALL_SECRET {
        Kind::Secret
    } else if [KEY_DEVICE_PAIRED, KEY_DEVICE_COMPANY, KEY_DEVICE_UID].contains(&key) {
        Kind::Identity
    } else if READ_ONLY_KEYS.contains(&key) {
        Kind::ReadOnly
    } else {
        Kind::Hidden
    }
}

/// Permissions a standard user may turn off, never on.
const MAY_TURN_OFF: [&str; 12] = [
    "enable-keyboard",
    "enable-clipboard",
    "enable-file-transfer",
    "enable-audio",
    "enable-camera",
    "enable-terminal",
    "enable-tunnel",
    "enable-remote-restart",
    "enable-record-session",
    "enable-block-input",
    "enable-remote-printer",
    "enable-lan-discovery",
];

/// Preferences of the person at the computer that give nobody any access.
const PREFERENCES: [&str; 1] = ["audio-input"];

/// Whether a standard user may give a non-Workedin option this value (`None`: remove
/// it). Only what narrows access, or is only a preference. Pure.
fn user_may_set(key: &str, value: Option<&str>) -> bool {
    match key {
        // Every session needs the click of the person at the computer.
        "approve-mode" => value == Some("click"),
        k if MAY_TURN_OFF.contains(&k) => value == Some("N"),
        k if PREFERENCES.contains(&k) => true,
        _ => false,
    }
}

fn get<'a>(opts: &'a HashMap<String, String>, key: &str) -> &'a str {
    opts.get(key).map(String::as_str).unwrap_or_default()
}

fn owns_session(opts: &HashMap<String, String>, caller: &Caller) -> bool {
    !caller.id.is_empty() && get(opts, KEY_SESSION_OWNER) == caller.id
}

/// Whether the service alone creates and holds the computer's secrets, and a standard
/// user only narrows access: on Windows, where the options are the SYSTEM service's.
///
/// On macOS and Linux the options server is the agent running as the signed-in user
/// (the service's level for that user), which takes the connections, pairs the
/// computer and syncs its options up to the root service as an ordinary caller. There
/// the rules stay those of the first WP-333 change: before pairing, the key and install
/// secret can be read and written; afterwards they're withheld and frozen; the other
/// options are written as given. Moving the secrets into the root service there is
/// its own change.
pub const SERVICE_OWNS_SECRETS: bool = cfg!(windows);

/// Whether the computer is paired, by the service's options (as `workedin::is_paired`).
fn paired(opts: &HashMap<String, String>) -> bool {
    get(opts, KEY_DEVICE_PAIRED) == "Y" && !get(opts, KEY_DEVICE_KEY).is_empty()
}

/// The service's options as `caller` may see them.
pub fn visible_options(opts: &HashMap<String, String>, caller: &Caller) -> HashMap<String, String> {
    visible_with(opts, caller, SERVICE_OWNS_SECRETS)
}

fn visible_with(
    opts: &HashMap<String, String>,
    caller: &Caller,
    service_owns_secrets: bool,
) -> HashMap<String, String> {
    if caller.is_service() {
        return opts.clone();
    }
    let open_secrets = !service_owns_secrets && !paired(opts);
    let owner = owns_session(opts, caller);
    opts.iter()
        .filter_map(|(k, v)| {
            let shown = match kind(k) {
                Kind::Other | Kind::Identity | Kind::ReadOnly => Some(v.clone()),
                Kind::Session if owner => Some(v.clone()),
                Kind::Secret if open_secrets => Some(v.clone()),
                Kind::Secret if !v.is_empty() => Some(WITHHELD.to_string()),
                Kind::Session | Kind::Secret | Kind::Hidden => None,
            };
            shown.map(|v| (k.clone(), v))
        })
        .collect()
}

/// The options after `caller` asked to replace them with `incoming` (`Data::Options`
/// replaces the whole map). An option the caller may not change, or left out (it may
/// not have been shown it), keeps the service's value. A `WITHHELD` value never
/// changes anything. The session owner follows whoever signs in.
pub fn merge_options(
    current: &HashMap<String, String>,
    incoming: HashMap<String, String>,
    caller: &Caller,
) -> HashMap<String, String> {
    merge_with(current, incoming, caller, SERVICE_OWNS_SECRETS)
}

fn merge_with(
    current: &HashMap<String, String>,
    mut incoming: HashMap<String, String>,
    caller: &Caller,
    service_owns_secrets: bool,
) -> HashMap<String, String> {
    let withheld: Vec<String> = incoming
        .iter()
        .filter(|(_, v)| *v == WITHHELD)
        .map(|(k, _)| k.clone())
        .collect();
    incoming.retain(|_, v| v != WITHHELD);
    let mut out: HashMap<String, String> = if caller.is_service() {
        // As upstream: the map given is the map kept, except that a value sent back
        // withheld keeps the service's, and who owns the session is worked out below.
        let mut out = incoming.clone();
        for k in &withheld {
            if let Some(v) = current.get(k) {
                out.insert(k.clone(), v.clone());
            }
        }
        out.remove(KEY_SESSION_OWNER);
        if let Some(o) = current.get(KEY_SESSION_OWNER) {
            out.insert(KEY_SESSION_OWNER.to_string(), o.clone());
        }
        out
    } else {
        // The Workedin options as they are; the others as the caller's level allows.
        let mut out: HashMap<String, String> = current
            .iter()
            .filter(|(k, _)| kind(k) != Kind::Other)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if caller.level == Level::Admin || !service_owns_secrets {
            out.extend(
                incoming
                    .iter()
                    .filter(|(k, _)| kind(k) == Kind::Other)
                    .map(|(k, v)| (k.clone(), v.clone())),
            );
        } else {
            for (k, v) in current.iter().filter(|(k, _)| kind(k) == Kind::Other) {
                let wanted = incoming.get(k).map(String::as_str);
                if wanted != Some(v.as_str()) && user_may_set(k, wanted) {
                    if let Some(w) = wanted {
                        out.insert(k.clone(), w.to_string());
                    }
                } else {
                    out.insert(k.clone(), v.clone());
                }
            }
            for (k, v) in incoming.iter().filter(|(k, _)| kind(k) == Kind::Other) {
                if !current.contains_key(k) && user_may_set(k, Some(v)) {
                    out.insert(k.clone(), v.clone());
                }
            }
        }
        let set = |out: &mut HashMap<String, String>, k: &str| {
            if let Some(v) = incoming.get(k) {
                out.insert(k.to_string(), v.clone());
            }
        };
        // The session: its owner changes it freely; anyone else only signs in (a new
        // access token: the whole session is theirs) or signs out (an empty one).
        let access = incoming.get(KEY_ACCESS).map(String::as_str);
        if owns_session(current, caller) {
            SESSION_KEYS.iter().for_each(|k| set(&mut out, k));
        } else if access.map_or(false, |a| !a.is_empty() && a != get(current, KEY_ACCESS)) {
            for k in SESSION_KEYS {
                out.remove(k);
                set(&mut out, k);
            }
        } else if access == Some("") {
            SESSION_KEYS.iter().for_each(|k| {
                out.remove(*k);
            });
        }
        if !service_owns_secrets {
            // macOS/Linux: the agent pairs the computer and syncs it up (see
            // `SERVICE_OWNS_SECRETS`).
            if !paired(current) {
                for k in [KEY_DEVICE_KEY, KEY_DEVICE_PAIRED, KEY_DEVICE_COMPANY] {
                    set(&mut out, k);
                }
                if get(current, KEY_INSTALL_SECRET).is_empty() {
                    set(&mut out, KEY_INSTALL_SECRET);
                }
            }
            if get(current, KEY_DEVICE_UID).is_empty() {
                set(&mut out, KEY_DEVICE_UID);
            }
        }
        out
    };
    // Who owns the session: whoever wrote a new access token; nobody once it's cleared.
    let access = get(&out, KEY_ACCESS).to_string();
    if access.is_empty() {
        out.remove(KEY_SESSION_OWNER);
    } else if access != get(current, KEY_ACCESS) {
        if caller.id.is_empty() {
            out.remove(KEY_SESSION_OWNER);
        } else {
            out.insert(KEY_SESSION_OWNER.to_string(), caller.id.clone());
        }
    }
    // An empty Workedin option is a removed one.
    out.retain(|k, v| kind(k) == Kind::Other || !v.is_empty());
    out
}

/// In the macOS/Linux agent, after reading the root service's options: a value the root
/// service withheld keeps the one the agent holds, if any (it wrote it itself), so a
/// withheld value is never stored over a real one. Not used on Windows, where the UI
/// is meant to lose any copy it held.
pub fn restore_withheld(received: &mut HashMap<String, String>, local: &HashMap<String, String>) {
    for (k, v) in received.iter_mut() {
        if v == WITHHELD {
            if let Some(mine) = local.get(k).filter(|m| !m.is_empty() && *m != WITHHELD) {
                *v = mine.clone();
            }
        }
    }
}

/// `Data::Config` values only the service gets or sets: the permanent password and its
/// salt, the unlock PIN and the trusted devices.
const SECRET_CONFIG: [&str; 4] = [
    "permanent-password",
    "salt",
    "unlock-pin",
    "trusted-devices",
];

/// Whether `caller` may read `Data::Config` `name`.
pub fn may_read_config(name: &str, caller: &Caller) -> bool {
    caller.is_service() || !SECRET_CONFIG.contains(&name)
}

/// Whether `caller` may set `Data::Config` `name`. An admin sets what upstream's
/// settings do (the ID, the password); a standard user only asks for a new one-time
/// password and picks the microphone.
pub fn may_set_config(name: &str, caller: &Caller) -> bool {
    match caller.level {
        Level::Service => true,
        Level::Admin => !["salt", "trusted-devices"].contains(&name),
        Level::User => ["temporary-password", "voice-call-input"].contains(&name),
    }
}

/// Whether an `id` may be a pairing id in a URL path: what the platform hands out (a
/// UUID), nothing that could change the path.
pub fn is_pairing_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Windows rules.
    fn visible(opts: &HashMap<String, String>, caller: &Caller) -> HashMap<String, String> {
        visible_with(opts, caller, true)
    }

    fn merge(
        current: &HashMap<String, String>,
        incoming: HashMap<String, String>,
        caller: &Caller,
    ) -> HashMap<String, String> {
        merge_with(current, incoming, caller, true)
    }

    fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    const ALICE: &str = "S-1-5-21-1-2-3-1001";
    const BOB: &str = "S-1-5-21-1-2-3-1002";

    fn user(id: &str) -> Caller {
        Caller {
            level: Level::User,
            id: id.to_string(),
        }
    }

    fn admin(id: &str) -> Caller {
        Caller {
            level: Level::Admin,
            id: id.to_string(),
        }
    }

    fn service_caller() -> Caller {
        Caller {
            level: Level::Service,
            id: "S-1-5-18".to_string(),
        }
    }

    /// A paired computer on which Alice is signed in.
    fn service() -> HashMap<String, String> {
        map(&[
            ("approve-mode", "click"),
            ("enable-keyboard", "Y"),
            ("custom-rendezvous-server", "rs.workedin.ca"),
            (KEY_ACCESS, "00enc-access-alice"),
            ("workedin-refresh-token", "00enc-refresh-alice"),
            ("workedin-user-id", "42"),
            ("workedin-roles", "CLIENT"),
            ("workedin-user-name", "Alice"),
            ("workedin-user-email", "alice@example.com"),
            (KEY_SESSION_OWNER, ALICE),
            (KEY_DEVICE_KEY, "00enc-device-key"),
            (KEY_DEVICE_PAIRED, "Y"),
            (KEY_DEVICE_COMPANY, "Acme"),
            (KEY_DEVICE_UID, "uid-1"),
            (KEY_INSTALL_SECRET, "00enc-install-secret"),
            ("workedin-peer-id-conflict", "Y"),
            ("workedin-api-server", "https://api.workedin.ca"),
            ("workedin-something-new", "x"),
        ])
    }

    fn unpaired() -> HashMap<String, String> {
        let mut s = service();
        for k in [KEY_DEVICE_PAIRED, KEY_DEVICE_COMPANY] {
            s.remove(k);
        }
        s
    }

    #[test]
    fn no_caller_but_the_service_ever_reads_the_computers_secrets() {
        for opts in [service(), unpaired()] {
            for caller in [user(BOB), user(ALICE), admin(BOB), Caller::unknown()] {
                let seen = visible(&opts, &caller);
                for k in [KEY_DEVICE_KEY, KEY_INSTALL_SECRET] {
                    assert_eq!(
                        seen.get(k).map(String::as_str),
                        Some(WITHHELD),
                        "{k} {caller:?}"
                    );
                }
                for k in [KEY_SESSION_OWNER, "workedin-something-new"] {
                    assert!(!seen.contains_key(k), "{k}");
                }
            }
        }
        // None set: nothing to say.
        let mut none = unpaired();
        none.remove(KEY_DEVICE_KEY);
        assert!(!visible(&none, &user(BOB)).contains_key(KEY_DEVICE_KEY));
        assert_eq!(visible(&service(), &service_caller()), service());
    }

    #[test]
    fn only_the_session_owner_reads_the_session() {
        let bob = visible(&service(), &user(BOB));
        let alice = visible(&service(), &user(ALICE));
        let admin_bob = visible(&service(), &admin(BOB));
        for k in SESSION_KEYS {
            assert!(!bob.contains_key(k), "{k}");
            assert!(!admin_bob.contains_key(k), "{k}");
            assert_eq!(alice.get(k), service().get(k), "{k}");
        }
        assert!(!visible(&service(), &Caller::unknown()).contains_key(KEY_ACCESS));
        // What the UI shows.
        for k in [
            KEY_DEVICE_PAIRED,
            KEY_DEVICE_COMPANY,
            KEY_DEVICE_UID,
            "workedin-peer-id-conflict",
            "workedin-api-server",
            "approve-mode",
        ] {
            assert_eq!(bob.get(k), service().get(k), "{k}");
        }
    }

    #[test]
    fn no_caller_but_the_service_plants_or_changes_the_key_or_the_pairing() {
        for opts in [service(), unpaired()] {
            for caller in [user(BOB), admin(BOB)] {
                let mut attack = visible(&opts, &caller);
                attack.insert(KEY_DEVICE_KEY.into(), "00enc-planted".into());
                attack.insert(KEY_INSTALL_SECRET.into(), "00enc-planted".into());
                attack.insert(KEY_DEVICE_PAIRED.into(), "Y".into());
                attack.insert(KEY_DEVICE_COMPANY.into(), "Evil".into());
                attack.insert(KEY_DEVICE_UID.into(), "uid-2".into());
                attack.insert("workedin-api-server".into(), "https://evil.example".into());
                attack.insert(KEY_SESSION_OWNER.into(), BOB.into());
                let out = merge(&opts, attack, &caller);
                assert_eq!(out, opts, "{caller:?}");
                // Nor removes them.
                let mut wipe = visible(&opts, &caller);
                for k in [
                    KEY_DEVICE_KEY,
                    KEY_INSTALL_SECRET,
                    KEY_DEVICE_PAIRED,
                    KEY_DEVICE_UID,
                ] {
                    wipe.insert(k.into(), String::new());
                }
                assert_eq!(merge(&opts, wipe, &caller), opts, "{caller:?}");
            }
        }
    }

    #[test]
    fn a_standard_user_only_narrows_access() {
        let bob = user(BOB);
        // Loosening, or pointing the computer elsewhere: refused.
        let mut attack = visible(&service(), &bob);
        attack.insert("approve-mode".into(), "password".into());
        attack.insert("custom-rendezvous-server".into(), "evil.example".into());
        attack.insert("relay-server".into(), "evil.example".into());
        attack.insert("key".into(), "evil".into());
        attack.insert("whitelist".into(), "0.0.0.0/0".into());
        assert_eq!(merge(&service(), attack, &bob), service());
        // Removing what's set is refused too.
        let mut removed = visible(&service(), &bob);
        removed.remove("approve-mode");
        removed.remove("custom-rendezvous-server");
        assert_eq!(merge(&service(), removed, &bob), service());
        // Turning a permission off, requiring a click, a preference: taken.
        let mut narrow = visible(&service(), &bob);
        narrow.insert("enable-keyboard".into(), "N".into());
        narrow.insert("enable-clipboard".into(), "N".into());
        narrow.insert("audio-input".into(), "Mic".into());
        let out = merge(&service(), narrow, &bob);
        let mut expected = service();
        expected.insert("enable-keyboard".into(), "N".into());
        expected.insert("enable-clipboard".into(), "N".into());
        expected.insert("audio-input".into(), "Mic".into());
        assert_eq!(out, expected);
        // ... but not back on.
        let mut back_on = visible(&expected, &bob);
        back_on.insert("enable-keyboard".into(), "Y".into());
        back_on.remove("enable-clipboard");
        assert_eq!(merge(&expected, back_on, &bob), expected);
        assert!(user_may_set("approve-mode", Some("click")));
        assert!(!user_may_set("approve-mode", None));
        assert!(user_may_set("audio-input", None));
    }

    #[test]
    fn an_admin_changes_the_settings_as_upstream_but_not_the_workedin_options() {
        let mut change = visible(&service(), &admin(BOB));
        change.insert("approve-mode".into(), "password".into());
        change.remove("custom-rendezvous-server");
        change.insert(KEY_DEVICE_PAIRED.into(), String::new());
        let out = merge(&service(), change, &admin(BOB));
        let mut expected = service();
        expected.insert("approve-mode".into(), "password".into());
        expected.remove("custom-rendezvous-server");
        assert_eq!(out, expected);
    }

    #[test]
    fn leaving_out_what_wasnt_shown_changes_nothing() {
        for caller in [user(BOB), user(ALICE), admin(BOB)] {
            let shown = visible(&service(), &caller);
            assert_eq!(merge(&service(), shown, &caller), service(), "{caller:?}");
        }
        assert_eq!(merge(&service(), service(), &service_caller()), service());
    }

    #[test]
    fn anyone_at_the_computer_signs_in_and_becomes_the_owner() {
        let mut sign_in = visible(&service(), &user(BOB));
        sign_in.insert(KEY_ACCESS.into(), "00enc-access-bob".into());
        sign_in.insert("workedin-refresh-token".into(), "00enc-refresh-bob".into());
        sign_in.insert("workedin-user-id".into(), "7".into());
        sign_in.insert("workedin-roles".into(), "EXPERT".into());
        sign_in.insert("workedin-user-name".into(), "Bob".into());
        sign_in.insert("workedin-user-email".into(), "".into());
        let out = merge(&service(), sign_in, &user(BOB));
        assert_eq!(get(&out, KEY_ACCESS), "00enc-access-bob");
        assert_eq!(get(&out, "workedin-user-name"), "Bob");
        assert!(
            !out.contains_key("workedin-user-email"),
            "Alice's email doesn't stay"
        );
        assert_eq!(get(&out, KEY_SESSION_OWNER), BOB);
        assert!(!visible(&out, &user(ALICE)).contains_key(KEY_ACCESS));
        assert_eq!(
            get(&visible(&out, &user(BOB)), KEY_ACCESS),
            "00enc-access-bob"
        );
        assert_eq!(get(&out, KEY_DEVICE_KEY), "00enc-device-key");
    }

    #[test]
    fn signing_out_clears_the_session_and_its_owner() {
        let mut sign_out = visible(&service(), &user(ALICE));
        for k in SESSION_KEYS {
            sign_out.insert(k.into(), String::new());
        }
        let out = merge(&service(), sign_out, &user(ALICE));
        for k in SESSION_KEYS {
            assert!(!out.contains_key(k), "{k}");
        }
        assert!(!out.contains_key(KEY_SESSION_OWNER));
        let mut by_bob = visible(&service(), &user(BOB));
        by_bob.insert(KEY_ACCESS.into(), String::new());
        let out = merge(&service(), by_bob, &user(BOB));
        for k in SESSION_KEYS {
            assert!(!out.contains_key(k), "{k}");
        }
    }

    #[test]
    fn the_owner_refreshes_their_tokens_and_keeps_owning_the_session() {
        let mut refreshed = visible(&service(), &user(ALICE));
        refreshed.insert(KEY_ACCESS.into(), "00enc-access-alice-2".into());
        let out = merge(&service(), refreshed, &user(ALICE));
        assert_eq!(get(&out, KEY_ACCESS), "00enc-access-alice-2");
        assert_eq!(get(&out, KEY_SESSION_OWNER), ALICE);
    }

    #[test]
    fn someone_else_cant_change_part_of_a_session_to_take_it_over() {
        let mut part = visible(&service(), &user(BOB));
        part.insert("workedin-user-name".into(), "Bob".into());
        part.insert(KEY_ACCESS.into(), "00enc-access-alice".into());
        let out = merge(&service(), part, &user(BOB));
        assert_eq!(get(&out, "workedin-user-name"), "Alice");
        assert_eq!(get(&out, KEY_SESSION_OWNER), ALICE);
    }

    #[test]
    fn the_service_changes_everything_but_the_owner() {
        let mut all = service();
        all.insert(KEY_DEVICE_KEY.into(), String::new());
        all.insert(KEY_SESSION_OWNER.into(), BOB.into());
        let out = merge(&service(), all, &service_caller());
        assert!(
            !out.contains_key(KEY_DEVICE_KEY),
            "an empty Workedin option is removed"
        );
        assert_eq!(get(&out, KEY_SESSION_OWNER), ALICE);
        let mut back = service();
        back.insert(KEY_DEVICE_KEY.into(), WITHHELD.into());
        assert_eq!(merge(&service(), back, &service_caller()), service());
        assert_eq!(real(WITHHELD), "");
        assert_eq!(real("00enc-k"), "00enc-k");
    }

    #[test]
    fn the_configs_secrets_are_the_services() {
        for name in SECRET_CONFIG {
            assert!(may_read_config(name, &service_caller()));
            assert!(!may_read_config(name, &admin(BOB)), "{name}");
            assert!(!may_read_config(name, &user(BOB)), "{name}");
            assert!(!may_set_config(name, &user(BOB)), "{name}");
        }
        for name in [
            "id",
            "fingerprint",
            "temporary-password",
            "rendezvous_server",
        ] {
            assert!(may_read_config(name, &user(BOB)), "{name}");
        }
        assert!(!may_set_config("id", &user(BOB)));
        assert!(may_set_config("id", &admin(BOB)));
        assert!(!may_set_config("trusted-devices", &admin(BOB)));
        assert!(may_set_config("temporary-password", &user(BOB)));
    }

    #[test]
    fn a_pairing_id_cant_change_the_url() {
        assert!(is_pairing_id("3f2c9a1e-8b7d-4c2a-9f1e-0a1b2c3d4e5f"));
        for bad in ["", "../x", "a/b", "a?b", "a%2fb", "a b", &"a".repeat(65)] {
            assert!(!is_pairing_id(bad), "{bad}");
        }
    }

    // ----- macOS/Linux: the agent pairs the computer and syncs it to root ----------

    #[test]
    fn on_macos_the_agent_still_syncs_a_new_pairing_up() {
        let mut pair = visible_with(&unpaired_without_key(), &user(BOB), false);
        pair.insert(KEY_DEVICE_KEY.into(), "00enc-new-key".into());
        pair.insert(KEY_DEVICE_PAIRED.into(), "Y".into());
        pair.insert(KEY_DEVICE_COMPANY.into(), "Acme".into());
        pair.insert("approve-mode".into(), "password".into());
        let out = merge_with(&unpaired_without_key(), pair, &user(BOB), false);
        assert!(paired(&out));
        assert_eq!(get(&out, KEY_DEVICE_KEY), "00enc-new-key");
        assert_eq!(
            get(&out, "approve-mode"),
            "password",
            "options are synced as given"
        );
        // Once paired, the key is withheld and frozen.
        assert_eq!(
            get(&visible_with(&out, &user(BOB), false), KEY_DEVICE_KEY),
            WITHHELD
        );
        let mut replace = visible_with(&out, &user(BOB), false);
        replace.insert(KEY_DEVICE_KEY.into(), "00enc-other".into());
        assert_eq!(
            get(
                &merge_with(&out, replace, &user(BOB), false),
                KEY_DEVICE_KEY
            ),
            "00enc-new-key"
        );
    }

    #[test]
    fn on_macos_the_agent_keeps_its_own_key_over_a_withheld_one() {
        let local = map(&[(KEY_DEVICE_KEY, "00enc-mine")]);
        let mut received = map(&[(KEY_DEVICE_KEY, WITHHELD), ("approve-mode", "click")]);
        restore_withheld(&mut received, &local);
        assert_eq!(get(&received, KEY_DEVICE_KEY), "00enc-mine");
        let mut received = map(&[(KEY_DEVICE_KEY, WITHHELD)]);
        restore_withheld(&mut received, &HashMap::new());
        assert_eq!(get(&received, KEY_DEVICE_KEY), WITHHELD);
    }

    fn unpaired_without_key() -> HashMap<String, String> {
        let mut s = unpaired();
        s.remove(KEY_DEVICE_KEY);
        s
    }
}
