// Workedin Platform integration for the assistant.
//
// Phase 0 (shared foundation): account login via the Workedin Platform's
// existing `/api/v1/auth/public/signing` endpoint (email + password), with the
// resulting JWT + refresh token persisted (encrypted) in the local config.
// Both upcoming features (Security Diagnostics, mission-gated Remote Desktop)
// build on this authenticated API client.

pub mod activity;
pub mod api;
pub mod backup;
mod backup_logs;
pub mod install;
pub mod ipc_guard;
pub mod outbox;
pub mod pairing;
pub mod session_secret;
pub mod updater;
#[cfg(windows)]
pub mod win_caller;
#[cfg(windows)]
pub mod wintrust;

use hbb_common::config::{Config, Config2};
use hbb_common::password_security::{decrypt_str_or_original, encrypt_str_or_original};

// Local encryption for stored tokens. Version "00" matches the scheme used by
// the rest of the config (machine-derived key, non-portable). Tokens (JWTs) are
// long, so we use a generous max length — `encrypt_str_or_original` returns an
// EMPTY string when the input exceeds `max_len`, which would silently drop the
// token, hence the large bound.
const ENC_VERSION: &str = "00";
const TOKEN_MAX_LEN: usize = 8192;

// Config option keys (stored in LocalConfig via Config::get_option/set_option).
pub const KEY_API_SERVER: &str = "workedin-api-server";
const KEY_ACCESS: &str = "workedin-access-token";
const KEY_REFRESH: &str = "workedin-refresh-token";
const KEY_USER_ID: &str = "workedin-user-id";
const KEY_USER_NAME: &str = "workedin-user-name";
const KEY_USER_EMAIL: &str = "workedin-user-email";
const KEY_ROLES: &str = "workedin-roles";
const KEY_DEVICE_UID: &str = "workedin-device-uid";
/// The secret this install keeps to prove it's the same install (WP-191); never sent
/// anywhere but the platform, which keeps its hash.
const KEY_INSTALL_SECRET: &str = "workedin-install-secret";
// WP-195: a computer added to a company with a code. The key is stored like the
// tokens (encrypted); it only counts as this computer's credential once paired.
const KEY_DEVICE_KEY: &str = "workedin-device-key";
const KEY_DEVICE_PAIRED: &str = "workedin-device-paired";
const KEY_DEVICE_COMPANY: &str = "workedin-device-company";

/// WP-84: per-user "Open the Workedin Assistant when I sign in" preference.
/// Stored in the user's LocalConfig (%APPDATA%), so it survives updates and is
/// NOT touched by `import_config`. The machine-wide Startup `--tray` shortcut is
/// unchanged; this only controls whether the `--tray` process keeps running for
/// the current user. Default ON: only the explicit string "N" means OFF.
pub const OPEN_AT_SIGN_IN_KEY: &str = "open-at-sign-in";

/// Default platform base (overridable via the `workedin-api-server` option).
/// The `/api/v1` REST prefix is appended by the API client, not stored here.
pub const DEFAULT_API_SERVER: &str = "http://localhost:8080";

/// The platform base URL without a trailing slash and without the `/api/v1`
/// prefix: the same pick as `device_api_base`, for EVERY platform request (WP-331).
/// Precedence: stored option (login/`apply_baked_env`) → build-baked `API_SERVER`,
/// the first that is a Workedin origin (a debug build also takes a local base).
///
/// The stored option can be rewritten by any local user through the service's IPC,
/// and the SYSTEM service acts on the platform's replies (it runs the security
/// agent's installer, answers the incoming-connection check), so a base that isn't
/// ours is never used. Empty when none qualifies: every request then fails, rather
/// than going to a server that isn't ours.
pub fn api_base() -> String {
    device_api_base().unwrap_or_default()
}

/// Where a paired computer may send its key and its reports (WP-196): the stored
/// platform base, else the build-baked one, the first that is a Workedin origin
/// (see `workedin_origin`). A stored base that isn't one is ignored, so an option
/// pointed elsewhere can't collect the key. None when neither is: the computer then
/// keeps its key to itself. A debug build also takes a local base, for development.
pub fn device_api_base() -> Option<String> {
    pick_device_base(
        &Config::get_option(KEY_API_SERVER),
        option_env!("API_SERVER").unwrap_or_default(),
        cfg!(debug_assertions),
    )
}

/// `device_api_base` without the config. Pure.
fn pick_device_base(stored: &str, baked: &str, allow_local: bool) -> Option<String> {
    let local = |base: &str| {
        let parsed = url::Url::parse(base.trim()).ok()?;
        let host = parsed.host_str()?;
        (allow_local && (host == "localhost" || host == "127.0.0.1"))
            .then(|| base.trim().trim_end_matches('/').to_string())
    };
    [stored, baked, DEFAULT_API_SERVER]
        .into_iter()
        .filter(|base| !base.trim().is_empty())
        .find_map(|base| workedin_origin(base).or_else(|| local(base)))
}

/// Where a social sign-in (Google / Apple / Facebook) starts, WO-69: the build-baked
/// `AUTH_SERVER`, the dedicated sign-in host (`https://auth.workedin.ca`, DEV
/// `https://auth-dev.workedin.ca`), same shape as `API_SERVER` (no `/api/v1`). It is
/// the same platform; sign-in runs there so a change of API host never breaks the
/// providers' registered redirect URIs. Falls back to `api_base()` (as before) when
/// it is unset or not a Workedin origin.
pub fn auth_base() -> String {
    pick_auth_base(
        &api_base(),
        option_env!("API_SERVER").unwrap_or_default(),
        option_env!("AUTH_SERVER").unwrap_or_default(),
    )
}

/// `auth_base` without the config. The baked sign-in host is used only while the
/// API base is the build's own baked one: the OAuth tokens then come from the same
/// environment the API calls go to. A base pointed elsewhere (a debug build on a
/// local backend) signs in on that base. Pure.
fn pick_auth_base(api_base: &str, baked_api: &str, baked_auth: &str) -> String {
    match (workedin_origin(baked_auth), workedin_origin(baked_api)) {
        (Some(auth), Some(api)) if api == api_base => auth,
        _ => api_base.to_string(),
    }
}

/// `https://<host>` when `url` is a bare https origin on workedin.ca or one of its
/// subdomains: no port, path, query or credentials. The host checked is the one a
/// request would really reach. Pure.
pub fn workedin_origin(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url.trim()).ok()?;
    let bare = parsed.scheme() == "https"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.port().is_none()
        && parsed.path() == "/"
        && parsed.query().is_none()
        && parsed.fragment().is_none();
    match parsed.host_str() {
        Some(host) if bare && (host == "workedin.ca" || host.ends_with(".workedin.ca")) => {
            Some(format!("https://{host}"))
        }
        _ => None,
    }
}

/// `Some(&str)` when the optional build-baked value is present and non-empty.
fn non_empty(v: Option<&'static str>) -> Option<&'static str> {
    v.filter(|s| !s.is_empty())
}

/// Build-baked deployment region label (footer), or empty if unset.
pub fn region() -> String {
    option_env!("WORKEDIN_REGION").unwrap_or_default().to_string()
}

/// Default source location of the running version, until the release pipeline
/// bakes `SOURCE_CODE_URL` (WP-329). `{version}` is replaced by the app version;
/// release tags are `v<version>`.
const DEFAULT_SOURCE_CODE_URL: &str =
    "https://github.com/workedin-entreprise-inc/workedin-assistant/tree/v{version}";

/// Where the complete corresponding source code of THIS version is published
/// (AGPL-3.0 §6/§13), shown under About → Licences. Build-baked through
/// `SOURCE_CODE_URL` (may contain `{version}`), else the default above.
pub fn source_code_url() -> String {
    source_code_url_from(option_env!("SOURCE_CODE_URL"), crate::VERSION)
}

fn source_code_url_from(baked: Option<&'static str>, version: &str) -> String {
    non_empty(baked)
        .unwrap_or(DEFAULT_SOURCE_CODE_URL)
        .replace("{version}", version)
}

/// Push the build-baked networking endpoints (from `.env` via `build.rs` →
/// `option_env!`) into the runtime config. Networking is operator-controlled and
/// NOT user-editable, so these are authoritative and reasserted on every launch.
/// The executable-filename custom-server path still takes priority for
/// rendezvous (it is checked before the `custom-rendezvous-server` option).
pub fn apply_baked_env() {
    if let Some(v) = non_empty(option_env!("ID_SERVER")) {
        Config::set_option("custom-rendezvous-server".to_string(), v.to_string());
    }
    if let Some(v) = non_empty(option_env!("RELAY_SERVER")) {
        Config::set_option("relay-server".to_string(), v.to_string());
    }
    if let Some(v) = non_empty(option_env!("KEY")) {
        Config::set_option("key".to_string(), v.to_string());
    }
    if let Some(v) = non_empty(option_env!("API_SERVER")) {
        // Feed both RustDesk's api-server and the Workedin platform base.
        Config::set_option("api-server".to_string(), v.to_string());
        Config::set_option(KEY_API_SERVER.to_string(), v.to_string());
    }
}

pub fn set_api_server(s: &str) {
    Config::set_option(
        KEY_API_SERVER.to_string(),
        s.trim_end_matches('/').to_string(),
    );
}

pub fn access_token() -> String {
    decrypt_str_or_original(&Config::get_option(KEY_ACCESS), ENC_VERSION).0
}

pub fn refresh_token() -> String {
    decrypt_str_or_original(&Config::get_option(KEY_REFRESH), ENC_VERSION).0
}

pub fn user_id() -> String {
    Config::get_option(KEY_USER_ID)
}

/// The logged-in user's display name (empty if unknown / not logged in).
pub fn user_name() -> String {
    Config::get_option(KEY_USER_NAME)
}

/// The logged-in user's email (empty if unknown / not logged in).
pub fn user_email() -> String {
    Config::get_option(KEY_USER_EMAIL)
}

pub fn roles() -> String {
    Config::get_option(KEY_ROLES)
}

/// Whether this process keeps the computer's options in a service it talks to (an
/// installed UI), rather than in its own (the service itself, or a portable run).
/// Then the service creates and holds the computer's key and install secret, and runs
/// its pairing (WP-333).
pub fn uses_service() -> bool {
    // A root/SYSTEM helper (the Windows `--service`, an installer step) shares the
    // service's own config: it never counts as a UI.
    !crate::is_server() && !crate::platform::is_root() && crate::platform::is_installed()
}

/// Whether the service creates and holds the computer's key and install secret and
/// runs its pairing, so this process asks it instead (WP-333). Only on Windows, where
/// the service is SYSTEM and the UI a person who may not be an admin. On macOS and
/// Linux the options server is the person's own agent, under the same user and
/// sharing this config: there's no line to hold, and the agent may not be installed
/// yet (WP-291: it installs only when the person presses Install). There the UI keeps
/// the key, pairs and mirrors to the agent, as before WP-333.
pub fn service_owns_secrets() -> bool {
    ipc_guard::SERVICE_OWNS_SECRETS && uses_service()
}

/// The stable device identity for this install. Generated once (UUID v4) and
/// persisted in local config — unlike the RustDesk peer id it never regenerates,
/// so the platform keys the durable Device on it (Company → Devices → Assessments).
/// Survives logout (it identifies the machine, not the session). An installed UI
/// takes the service's, which creates it when it starts (WP-333): empty until then.
pub fn device_uid() -> String {
    let existing = Config::get_option(KEY_DEVICE_UID);
    if !existing.is_empty() {
        return existing;
    }
    if service_owns_secrets() {
        crate::ipc::get_options();
        return Config::get_option(KEY_DEVICE_UID);
    }
    let uid = uuid::Uuid::new_v4().to_string();
    Config::set_option(KEY_DEVICE_UID.to_string(), uid.clone());
    uid
}

/// The secret proving this is the same install (WP-191): when someone else signs in on
/// this computer, only it lets their account take over the computer's ID from the
/// previous person's. Unlike the device uid it's never shown to anyone, and unlike a
/// paired computer's key it survives unpairing. Created on first use, which for an
/// Assistant from before WP-191 is its first registration after the update; one per
/// install. Only the service has it (WP-333): an installed UI gets an empty one, and
/// leaves it out of what it sends.
pub fn install_secret() -> String {
    let v = Config::get_option(KEY_INSTALL_SECRET);
    let held = decrypt_str_or_original(ipc_guard::real(&v), ENC_VERSION).0;
    if !held.is_empty() || service_owns_secrets() {
        return held;
    }
    let secret = pairing::generate_secret();
    Config::set_option(
        KEY_INSTALL_SECRET.to_string(),
        encrypt_str_or_original(&secret, ENC_VERSION, TOKEN_MAX_LEN),
    );
    secret
}

/// In an installed UI: a copy of the computer's key or install secret held from
/// before WP-333 is replaced with the marker that only says there is one, so it's
/// gone from the user's profile even before the service is reached.
///
/// The same goes for the rest of what the service keeps to itself (WP-333): up to
/// 1.4.10 the UI took the service's whole config, so each person who opened it kept
/// the computer's key pair, permanent password, salt, unlock PIN and trusted devices
/// in their own profile. They're blanked here at every start, so an upgrade clears
/// them even where the first sync from the service doesn't run.
pub fn forget_local_secrets() {
    if !service_owns_secrets() {
        return;
    }
    for k in [KEY_DEVICE_KEY, KEY_INSTALL_SECRET] {
        let v = Config::get_option(k);
        if !v.is_empty() && v != ipc_guard::WITHHELD {
            Config::set_option(k.to_string(), ipc_guard::WITHHELD.to_string());
        }
    }
    let (config, config2) = stale_secrets_blanked(&Config::get(), &Config2::get());
    if let Some(config) = config {
        Config::set(config);
        hbb_common::log::info!(
            "workedin: removed a copy of the computer's key pair or password from this profile"
        );
    }
    if let Some(config2) = config2 {
        Config2::set(config2);
        hbb_common::log::info!(
            "workedin: removed a copy of the unlock PIN or trusted devices from this profile"
        );
    }
}

/// The configs without the secrets only the service keeps, or `None` for one that
/// holds none (nothing to rewrite).
fn stale_secrets_blanked(config: &Config, config2: &Config2) -> (Option<Config>, Option<Config2>) {
    let blank = config.without_secrets();
    let blank2 = config2.without_secrets();
    (
        (blank != *config).then_some(blank),
        (blank2 != *config2).then_some(blank2),
    )
}

pub fn is_logged_in() -> bool {
    !access_token().is_empty()
}

/// This computer's secret (empty if none was generated yet).
/// Empty, too, in a UI the service only told that there is one (WP-333).
pub fn device_key() -> String {
    let v = Config::get_option(KEY_DEVICE_KEY);
    decrypt_str_or_original(ipc_guard::real(&v), ENC_VERSION).0
}

/// Whether this computer was added to a company with a code (WP-195). A UI that isn't
/// shown the key still knows the computer has one.
pub fn is_paired() -> bool {
    Config::get_option(KEY_DEVICE_PAIRED) == "Y" && !Config::get_option(KEY_DEVICE_KEY).is_empty()
}

/// The company a paired computer belongs to (empty if not paired).
pub fn paired_company() -> String {
    Config::get_option(KEY_DEVICE_COMPANY)
}

/// Whether this process takes scan requests and sends reports. A paired computer is
/// scanned as the company computer it is, with its device key, whoever is signed in
/// (a person's session would file it as a second device of theirs): by the process
/// that sends its heartbeat (WP-196). Otherwise it needs a session. Pure/testable.
fn takes_scans_from(logged_in: bool, paired: bool, service_or_portable: bool) -> bool {
    sends_heartbeat_from(logged_in, paired, service_or_portable)
}

/// Whether this OS has the security scan's collectors. Only Windows does so far: on
/// macOS and Linux every collector but the speed test reports "unsupported", so a scan
/// would file a near-empty report. Until they exist the computer neither claims a scan
/// the platform requests nor queues a report (WP-291/WP-292).
pub const SCANS_SUPPORTED: bool = cfg!(windows);

/// The reason given when a scan or a report is refused on this OS.
pub const SCANS_UNSUPPORTED: &str = "Security scans aren't supported on this operating system yet";

/// See `takes_scans_from`.
pub fn takes_scans() -> bool {
    SCANS_SUPPORTED
        && takes_scans_from(
            is_logged_in(),
            is_paired(),
            crate::is_server() || !crate::platform::is_installed(),
        )
}

/// Whether this process sends the periodic heartbeat. A paired computer stays one
/// company computer whoever is signed in, so only its service does (a portable run
/// has no separate service, so it does it itself). Otherwise it needs a session.
/// Pure/testable.
fn sends_heartbeat_from(logged_in: bool, paired: bool, service_or_portable: bool) -> bool {
    if paired {
        service_or_portable
    } else {
        logged_in
    }
}

/// See `sends_heartbeat_from`.
pub fn sends_heartbeat() -> bool {
    sends_heartbeat_from(
        is_logged_in(),
        is_paired(),
        crate::is_server() || !crate::platform::is_installed(),
    )
}

/// The stable device uid + the secret for a code, created if missing. Only in the
/// process that keeps the computer's options (the service, or a portable run), which
/// runs the pairing (WP-333): the computer stays one device, and a new code reuses the
/// same secret.
pub fn ensure_device_credential() -> (String, String) {
    if uses_service() && !service_owns_secrets() {
        return ensure_device_credential_with_agent();
    }
    let uid = device_uid();
    let held = device_key();
    let secret = if held.is_empty() {
        let secret = pairing::generate_secret();
        Config::set_option(
            KEY_DEVICE_KEY.to_string(),
            encrypt_str_or_original(&secret, ENC_VERSION, TOKEN_MAX_LEN),
        );
        secret
    } else {
        held
    };
    (uid, secret)
}

/// macOS/Linux, installed: the UI pairs, so the uid and key are created here if the
/// agent has none, and mirrored to it. What the agent already holds wins: the computer
/// stays one device, and a new code reuses the same secret.
fn ensure_device_credential_with_agent() -> (String, String) {
    let local_uid = Config::get_option(KEY_DEVICE_UID);
    // Also overwrites this process's options with the agent's (see
    // sync_session_to_service), so callers can trust them afterwards.
    let mut opts = crate::ipc::get_options();
    let uid = match opts.get(KEY_DEVICE_UID) {
        Some(v) if !v.is_empty() => v.clone(),
        _ if !local_uid.is_empty() => local_uid,
        _ => uuid::Uuid::new_v4().to_string(),
    };
    let held = decrypt_str_or_original(
        ipc_guard::real(opts.get(KEY_DEVICE_KEY).map(String::as_str).unwrap_or_default()),
        ENC_VERSION,
    )
    .0;
    let secret = if held.is_empty() { pairing::generate_secret() } else { held };
    opts.insert(KEY_DEVICE_UID.to_string(), uid.clone());
    opts.insert(
        KEY_DEVICE_KEY.to_string(),
        encrypt_str_or_original(&secret, ENC_VERSION, TOKEN_MAX_LEN),
    );
    crate::ipc::set_options(opts).ok();
    (uid, secret)
}

/// The platform says this computer is paired: its secret is now its credential. Run
/// where the pairing runs (the service, or a portable run).
pub fn set_paired(company: &str) {
    Config::set_option(KEY_DEVICE_PAIRED.to_string(), "Y".to_string());
    Config::set_option(KEY_DEVICE_COMPANY.to_string(), company.to_string());
    // On Windows this runs in the service, which is the store. On macOS/Linux the UI
    // pairs, and tells its agent (a no-op where there's none to tell).
    mirror_to_service(&DEVICE_KEYS);
    enforce_click_approval();
    mirror_to_service(&[hbb_common::config::keys::OPTION_APPROVE_MODE]);
}

/// A computer added with a code (WP-195) is reached by an expert on a mission by its ID
/// (WP-191), and nobody signed in on it vouches for a password: every session needs the
/// click of the person at it, never a password. Set when it's paired, and again on every
/// start and heartbeat, so changing the setting doesn't stick.
pub fn enforce_click_approval() {
    use hbb_common::config::keys::OPTION_APPROVE_MODE;
    if is_paired() && Config::get_option(OPTION_APPROVE_MODE) != "click" {
        hbb_common::log::info!("Workedin computer added with a code: sessions need a click to be accepted");
        Config::set_option(OPTION_APPROVE_MODE.to_string(), "click".to_string());
    }
}

/// Whether this computer is still paired, asking the service: it's the one that
/// hears a 401 when the owner removes the computer, and the UI's own options don't
/// follow the service's by themselves.
pub fn validate_pairing() -> bool {
    if is_paired() {
        // Overwrites this process's options with the service's. If the service can't
        // be reached they stay as they are.
        crate::ipc::get_options();
    }
    is_paired()
}

/// The owner removed this computer: forget the secret and go back to the code
/// screen. The uid stays, it identifies the machine. Only the process that keeps the
/// computer's options hears it (the service, or a portable run); an installed UI's
/// copy follows the service's.
pub fn forget_pairing() {
    for k in DEVICE_KEYS {
        Config::set_option(k.to_string(), String::new());
    }
    // Where the UI keeps the key (macOS/Linux) it also has to tell its agent. On
    // Windows only the service holds a pairing, and a UI never unpairs it (WP-333).
    if !ipc_guard::SERVICE_OWNS_SECRETS {
        mirror_to_service(&DEVICE_KEYS);
    }
}

/// WP-84: decide whether the Assistant should open at sign-in from a raw config
/// value. Default ON — only the explicit string "N" is OFF. An unset option
/// (empty string), "Y", or any other value all mean ON, so a fresh or updated
/// config defaults to opening at sign-in. Pure/testable.
pub fn open_at_sign_in_from(v: &str) -> bool {
    v != "N"
}

/// Whether the current user wants the Assistant to open at sign-in. Reads the
/// per-user LocalConfig key (lives in %APPDATA%, survives updates, not touched by
/// `import_config`).
pub fn open_at_sign_in() -> bool {
    open_at_sign_in_from(&hbb_common::config::LocalConfig::get_option(
        OPEN_AT_SIGN_IN_KEY,
    ))
}

/// WP-84: whether a `--tray` process should exit instead of showing the tray.
/// Only the sign-in Startup launch (`at_sign_in` = carries `--at-sign-in`) honours
/// the opt-out; a manual `--tray` always runs (the tray icon must appear whenever
/// the user opens the Assistant by hand). Pure/testable.
pub fn should_exit_tray_at_sign_in(at_sign_in: bool, open_at_sign_in: bool) -> bool {
    at_sign_in && !open_at_sign_in
}

/// Persist the per-user "open at sign-in" preference. Stores "Y" (on) / "N"
/// (off) so the only off value matches `open_at_sign_in_from`.
pub fn set_open_at_sign_in(on: bool) {
    hbb_common::config::LocalConfig::set_option(
        OPEN_AT_SIGN_IN_KEY.to_string(),
        if on { "Y".to_string() } else { "N".to_string() },
    );
}

/// Persist the access + refresh tokens (encrypted). Empty strings are left as-is.
pub fn store_tokens(access: &str, refresh: &str) {
    if !access.is_empty() {
        Config::set_option(
            KEY_ACCESS.to_string(),
            encrypt_str_or_original(access, ENC_VERSION, TOKEN_MAX_LEN),
        );
    }
    if !refresh.is_empty() {
        Config::set_option(
            KEY_REFRESH.to_string(),
            encrypt_str_or_original(refresh, ENC_VERSION, TOKEN_MAX_LEN),
        );
    }
}

/// Persist identity fields returned alongside the tokens.
pub fn store_identity(user_id: &str, roles: &str, name: &str, email: &str) {
    Config::set_option(KEY_USER_ID.to_string(), user_id.to_string());
    Config::set_option(KEY_ROLES.to_string(), roles.to_string());
    Config::set_option(KEY_USER_NAME.to_string(), name.to_string());
    Config::set_option(KEY_USER_EMAIL.to_string(), email.to_string());
}

/// Clear all stored session state (logout). Setting an option to empty removes it.
pub fn clear_session() {
    for k in [KEY_ACCESS, KEY_REFRESH, KEY_USER_ID, KEY_USER_NAME, KEY_USER_EMAIL, KEY_ROLES] {
        Config::set_option(k.to_string(), String::new());
    }
}

/// The full session: tokens (encrypted) + identity. Mirrored to the always-on
/// system service so the connection gate AND the UI (which syncs config from the
/// service on installed builds) both see a complete session — not just tokens.
const SESSION_KEYS: [&str; 6] = [
    KEY_ACCESS,
    KEY_REFRESH,
    KEY_USER_ID,
    KEY_ROLES,
    KEY_USER_NAME,
    KEY_USER_EMAIL,
];

/// A paired computer's credential, mirrored to the service like the session (its
/// heartbeat and install run there).
const DEVICE_KEYS: [&str; 3] = [KEY_DEVICE_KEY, KEY_DEVICE_PAIRED, KEY_DEVICE_COMPANY];

/// Mirror the current session (tokens + identity) to the always-on system service
/// over IPC.
///
/// On an installed Windows build the incoming-connection gate runs in the
/// `--server` service process (SYSTEM) with its OWN config store — it cannot see
/// what the UI (running as the user) writes at login. Without this the gate's
/// `is_logged_in()` is false and every connection is rejected with "Remote access
/// requires an active Workedin mission". The token values are the already-encrypted
/// strings; the encryption key is machine-wide (`get_uuid`), so SYSTEM decrypts
/// with the same key.
///
/// IMPORTANT: `ipc::get_options`/`set_options` OVERWRITE this process's local
/// option map with the service's copy (which lacks our keys). So we snapshot the
/// local session values FIRST, merge them into the service's map, and push once —
/// otherwise the round-trip would wipe the identity `store_identity` just wrote
/// (observed as "login succeeded for user <empty>" + a blank name/email in the UI).
///
/// Call from the UI process only (login / logout): the snapshot reflects whatever
/// `store_tokens`+`store_identity` (login) or `clear_session` (logout) just wrote,
/// so this installs or clears the service-side session accordingly. No-op-safe when
/// no service is running (IPC connect fails → values are merely written locally).
pub fn sync_session_to_service() {
    mirror_to_service(&SESSION_KEYS);
}

fn mirror_to_service(keys: &[&str]) {
    // Nothing to mirror to: this process keeps the options itself.
    if !uses_service() {
        return;
    }
    // 1. Snapshot local values BEFORE any IPC call (get_options clobbers local).
    let snapshot: Vec<(&str, String)> =
        keys.iter().map(|k| (*k, Config::get_option(k))).collect();
    // 2. Fetch the service's current option map (also overwrites local — hence the
    //    snapshot above).
    let mut opts = crate::ipc::get_options();
    // 3. Apply our session values onto it. An empty one is sent as such (e.g. on
    //    logout): the service only takes a Workedin option a standard user left out as
    //    "unchanged", never as "removed" (WP-333), and removes the empty ones itself.
    for (k, v) in &snapshot {
        opts.insert(k.to_string(), v.clone());
    }
    // 4. Push the merged map to the service AND rewrite local — now WITH our session.
    crate::ipc::set_options(opts).ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ui_profile_keeps_no_copy_of_the_service_secrets() {
        // What a 1.4.10 UI kept: the service's whole config (WP-333).
        let held: Config = hbb_common::serde_json::from_str(
            r#"{"id":"123456789","password":"p","salt":"s","key_pair":[[1,2,3],[4,5,6]]}"#,
        )
        .unwrap();
        let held2: Config2 = hbb_common::serde_json::from_str(
            r#"{"unlock_pin":"1234","trusted_devices":"x","options":{"a":"b"}}"#,
        )
        .unwrap();
        let (config, config2) = stale_secrets_blanked(&held, &held2);
        let (config, config2) = (config.unwrap(), config2.unwrap());
        assert_eq!(config, held.without_secrets());
        assert_eq!(config2, held2.without_secrets());
        // The rest stays: the ID and the options.
        assert_eq!(config.id, "123456789");
        assert_eq!(config2.options.get("a").map(String::as_str), Some("b"));
        // Nothing left to blank, nothing to rewrite.
        assert_eq!(stale_secrets_blanked(&config, &config2), (None, None));
        let none = (Config::default(), Config2::default());
        assert_eq!(stale_secrets_blanked(&none.0, &none.1), (None, None));
    }

    #[test]
    fn only_a_windows_service_keeps_the_key_from_the_ui() {
        // WP-333 on Windows; on macOS/Linux the UI keeps the key and pairs (WP-291),
        // so an installed Mac UI never waits on an agent that isn't there.
        #[cfg(not(windows))]
        assert!(!service_owns_secrets());
        assert_eq!(ipc_guard::SERVICE_OWNS_SECRETS, cfg!(windows));
    }

    #[test]
    fn the_source_link_points_at_the_running_version() {
        assert_eq!(
            source_code_url_from(None, "1.4.10"),
            "https://github.com/workedin-entreprise-inc/workedin-assistant/tree/v1.4.10"
        );
        assert_eq!(source_code_url_from(Some(""), "1.4.10"), source_code_url_from(None, "1.4.10"));
        assert_eq!(
            source_code_url_from(Some("https://downloads.example/src/{version}.tar.gz"), "2.0.0"),
            "https://downloads.example/src/2.0.0.tar.gz"
        );
    }

    #[test]
    fn a_paired_computer_sends_its_key_only_to_a_workedin_server() {
        let dev = "https://api-dev.workedin.ca";
        assert_eq!(pick_device_base(dev, "", false).as_deref(), Some(dev));
        assert_eq!(pick_device_base("https://api-dev.workedin.ca/", "", false).as_deref(), Some(dev));
        // A stored base elsewhere is ignored for the baked one, or for none.
        assert_eq!(pick_device_base("https://evil.example", dev, false).as_deref(), Some(dev));
        assert_eq!(pick_device_base("https://evil.example", "", false), None);
        assert_eq!(pick_device_base("http://api-dev.workedin.ca", "", false), None);
        assert_eq!(pick_device_base("https://api-dev.workedin.ca:8443", "", false), None);
        assert_eq!(pick_device_base("https://workedin.ca.evil.example", "", false), None);
        // Local development only in a debug build.
        assert_eq!(pick_device_base("http://localhost:8080", "", false), None);
        assert_eq!(pick_device_base("", "", false), None);
        assert_eq!(
            pick_device_base("http://localhost:8080/", "", true).as_deref(),
            Some("http://localhost:8080")
        );
        assert_eq!(pick_device_base("", "", true).as_deref(), Some(DEFAULT_API_SERVER));
        assert_eq!(pick_device_base("https://evil.example", "", true).as_deref(), Some(DEFAULT_API_SERVER));
    }

    #[test]
    fn sign_in_starts_on_the_baked_auth_host() {
        assert_eq!(
            pick_auth_base("https://api-dev.workedin.ca", "https://api-dev.workedin.ca", "https://auth-dev.workedin.ca/"),
            "https://auth-dev.workedin.ca"
        );
        assert_eq!(
            pick_auth_base("https://api.workedin.ca", "https://api.workedin.ca/", "https://auth.workedin.ca"),
            "https://auth.workedin.ca"
        );
    }

    #[test]
    fn sign_in_falls_back_to_the_api_base() {
        // Not baked (older pipelines, local .env without it).
        assert_eq!(
            pick_auth_base("https://api.workedin.ca", "https://api.workedin.ca", ""),
            "https://api.workedin.ca"
        );
        // Never a host that isn't ours, nor a non-bare / non-https one.
        for bad in ["https://evil.example", "http://auth.workedin.ca", "https://auth.workedin.ca/api/v1", "https://auth.workedin.ca:8443"] {
            assert_eq!(pick_auth_base("https://api.workedin.ca", "https://api.workedin.ca", bad), "https://api.workedin.ca");
        }
        // The API base was pointed elsewhere (debug build on a local backend): sign in there,
        // not on the baked environment's sign-in host.
        assert_eq!(
            pick_auth_base("http://localhost:8080", "https://api-dev.workedin.ca", "https://auth-dev.workedin.ca"),
            "http://localhost:8080"
        );
        // Nothing qualifies: the (empty) API base, so the request fails like every other one.
        assert_eq!(pick_auth_base("", "", "https://auth.workedin.ca"), "");
    }

    #[test]
    fn test_open_at_sign_in_from() {
        // Default ON: unset/empty config value means open at sign-in.
        assert!(open_at_sign_in_from(""));
        // Explicit on.
        assert!(open_at_sign_in_from("Y"));
        // Only the explicit "N" is off.
        assert!(!open_at_sign_in_from("N"));
        // Any other value defaults ON.
        assert!(open_at_sign_in_from("anything"));
    }

    #[test]
    fn a_paired_computer_is_scanned_by_its_service_whoever_is_signed_in() {
        // Paired: the service (or a portable run), signed in or not (WP-196).
        assert!(takes_scans_from(false, true, true));
        assert!(takes_scans_from(true, true, true));
        // Paired: never the UI next to a service, which would scan it a second time.
        assert!(!takes_scans_from(false, true, false));
        assert!(!takes_scans_from(true, true, false));
        // Not paired: whichever process holds a session.
        assert!(takes_scans_from(true, false, false));
        assert!(takes_scans_from(true, false, true));
        assert!(!takes_scans_from(false, false, true));
    }

    #[test]
    fn a_paired_computers_heartbeat_stays_in_its_service_whoever_is_signed_in() {
        // Paired: the service (or a portable run), signed in or not.
        assert!(sends_heartbeat_from(false, true, true));
        assert!(sends_heartbeat_from(true, true, true));
        // Paired: never the UI next to a service, signed in or not.
        assert!(!sends_heartbeat_from(false, true, false));
        assert!(!sends_heartbeat_from(true, true, false));
        // Not paired: wherever there's a session, as ever.
        assert!(sends_heartbeat_from(true, false, false));
        assert!(sends_heartbeat_from(true, false, true));
        assert!(!sends_heartbeat_from(false, false, true));
    }

    #[test]
    fn test_should_exit_tray_at_sign_in() {
        // Only a sign-in launch by an opted-out user exits.
        assert!(should_exit_tray_at_sign_in(true, false));
        // At sign-in but default/opted-in → run.
        assert!(!should_exit_tray_at_sign_in(true, true));
        // Manual launch always runs, whatever the setting.
        assert!(!should_exit_tray_at_sign_in(false, false));
        assert!(!should_exit_tray_at_sign_in(false, true));
    }
}
