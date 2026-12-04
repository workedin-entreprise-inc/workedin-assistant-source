// Authenticated HTTP client for the Workedin Platform REST API (`<base>/api/v1`).
//
// Uses reqwest's blocking client: these calls are invoked from flutter_rust_bridge
// worker threads (not inside the tokio runtime), so blocking I/O is safe here.

use hbb_common::{bail, log, ResultType};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const API_PREFIX: &str = "/api/v1";
const TIMEOUT_SECS: u64 = 20;

/// Set by `oauth_cancel()` to abort a pending `oauth_login()` loopback wait.
static OAUTH_CANCEL: AtomicBool = AtomicBool::new(false);

/// Abort a pending `oauth_login()` browser wait (from the UI's Cancel button).
/// The blocked `oauth_login` observes this within ~200ms and returns `Err("Cancelled")`.
pub fn oauth_cancel() {
    OAUTH_CANCEL.store(true, Ordering::SeqCst);
}

/// Value of the `X-Workedin-Client-Caps` header. Advertises that this client can
/// complete a two-step (TOTP) login, so the backend never applies the temporary
/// desktop MFA bypass to it and always returns the real challenge. Sent on both
/// the password (`/auth/public/signing`) and `/auth/public/2fa/verify` requests.
const CLIENT_CAPS: &str = "mfa";

/// Pending 2FA challenge JWT (short-lived, ~5 min) captured by `login()` when the
/// backend returns `requiresTwoFactor`; consumed by `verify_mfa()`. Deliberately
/// process-local and NOT persisted — the challenge must not survive a restart.
static MFA_CHALLENGE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// A paired computer's credential on the heartbeat, install and scan endpoints, and
/// on its own pairing (WP-195, WP-196).
pub(super) const DEVICE_KEY_HEADER: &str = "X-Workedin-Device-Key";

/// What a request to the platform carries on the computer's behalf: a paired
/// computer's device key, else the signed-in session (see `device_get`).
pub enum Credential {
    DeviceKey(String),
    Session(String),
}

impl Credential {
    /// This computer's credential; None when it is neither paired nor signed in.
    pub fn current() -> Option<Self> {
        if super::is_paired() {
            // A UI the service doesn't show the key to has none to use (WP-333).
            let key = super::device_key();
            (!key.is_empty()).then(|| Self::DeviceKey(key))
        } else if super::is_logged_in() {
            Some(Self::Session(super::access_token()))
        } else {
            None
        }
    }

    pub fn apply(&self, request: reqwest::blocking::RequestBuilder) -> reqwest::blocking::RequestBuilder {
        match self {
            Self::DeviceKey(key) => request.header(DEVICE_KEY_HEADER, key),
            Self::Session(token) => request.bearer_auth(token),
        }
    }
}

pub(super) fn client() -> ResultType<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(TIMEOUT_SECS))
        .build()?)
}

pub(super) fn url(path: &str) -> String {
    format!("{}{}{}", super::api_base(), API_PREFIX, path)
}

/// `url` on the sign-in host (`super::auth_base`, WO-69): where a social sign-in starts.
/// The flow is session-bound on the platform, so it must start on the host the
/// provider calls back to.
fn sign_in_url(path: &str) -> String {
    format!("{}{}{}", super::auth_base(), API_PREFIX, path)
}

/// `url` for a request that carries this computer's key: only on a Workedin server
/// (`super::device_api_base`), else an error and the key isn't sent (WP-196).
pub(super) fn device_url(path: &str) -> ResultType<String> {
    match super::device_api_base() {
        Some(base) => Ok(format!("{base}{API_PREFIX}{path}")),
        None => hbb_common::bail!("this computer's server isn't a Workedin server; its key stays here"),
    }
}

/// Log in with email + password against the existing platform endpoint.
/// On success, persists the access + refresh tokens and identity locally.
/// `server` (optional, may be empty) overrides the stored platform base URL.
pub fn login(server: &str, email: &str, password: &str) -> ResultType<()> {
    if !server.is_empty() {
        super::set_api_server(server);
    }
    let resp = client()?
        .post(url("/auth/public/signing"))
        // Identify as the desktop assistant so the backend issues this session a
        // non-rotating, long-lived refresh token. The agent runs two processes
        // (main UI + --server) that refresh independently; without this they race
        // and rotation revokes one another's token. (OAuth login signals the same
        // via ?platform=DESKTOP on the loopback redirect.)
        .header("X-Workedin-Client", "desktop")
        .header("X-Workedin-Client-Caps", CLIENT_CAPS)
        .json(&serde_json::json!({ "email": email, "password": password }))
        .send()?;
    let status = resp.status();
    let body: Value = resp.json().unwrap_or(Value::Null);
    if !status.is_success() {
        bail!("Login failed ({status})");
    }
    // Two-step MFA: when the account has 2FA enabled the backend withholds tokens
    // and returns a short-lived challenge (HTTP 200, `requiresTwoFactor: true`).
    // Stash the challenge for verify_mfa() and signal the UI (via the `MFA_REQUIRED`
    // sentinel, like the `Cancelled` OAuth sentinel) to collect a TOTP code.
    if body["requiresTwoFactor"].as_bool() == Some(true) {
        let challenge = body["mfa_token"].as_str().unwrap_or_default().to_string();
        if challenge.is_empty() {
            bail!("MFA required but no challenge token was returned");
        }
        *MFA_CHALLENGE.lock().unwrap_or_else(|e| e.into_inner()) = Some(challenge);
        bail!("MFA_REQUIRED");
    }
    complete_session(&body)
}

/// Persist tokens + identity from a successful auth response body and run all
/// post-token session setup. Shared by password `login()` and `verify_mfa()`.
fn complete_session(body: &Value) -> ResultType<()> {
    let access = body["access_token"].as_str().unwrap_or_default();
    let refresh = body["refresh_token"].as_str().unwrap_or_default();
    if access.is_empty() {
        bail!("Login response did not contain an access token");
    }
    super::store_tokens(access, refresh);
    let email = body["email"].as_str().unwrap_or_default();
    // The signing response carries email but not a display name; resolve the name
    // from the profile (falling back to anything name-like in the body).
    let mut name = display_name_from(body);
    if name.is_empty() {
        name = fetch_profile_name();
    }
    super::store_identity(
        body["user_id"].as_str().unwrap_or_default(),
        body["roles"].as_str().unwrap_or_default(),
        &name,
        email,
    );
    // Mirror the session to the always-on system service so the incoming-connection
    // gate (which runs in that process) can authenticate. Without this the gate
    // rejects every connection with "requires an active mission".
    super::sync_session_to_service();
    log::info!("Workedin login succeeded for user {}", super::user_id());
    // Register this device's peer id and start the heartbeat (best-effort).
    if let Err(e) = register_device() {
        log::debug!("workedin register_device after login failed: {e}");
    }
    start_heartbeat();
    // Workedin remote sessions use explicit client consent (a prompt), never a
    // shared password — put incoming connections in click-approve mode.
    hbb_common::config::Config::set_option("approve-mode".to_owned(), "click".to_owned());
    Ok(())
}

/// Complete a two-step (MFA) sign-in using the challenge captured by a prior
/// `login()` that returned the `MFA_REQUIRED` sentinel. `code` is a 6-digit TOTP
/// when `recovery` is false, or a recovery code when true. On success runs the
/// same post-token setup as a password login. Error sentinels (mapped to friendly
/// text in the UI): `MFA_EXPIRED` (no/stale challenge — sign in again),
/// `INVALID_CODE` (wrong code).
pub fn verify_mfa(code: &str, recovery: bool) -> ResultType<()> {
    let challenge = MFA_CHALLENGE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default();
    if challenge.is_empty() {
        bail!("MFA_EXPIRED");
    }
    let payload = serde_json::json!({
        "mfaToken": challenge,
        "code": if recovery { Value::Null } else { Value::String(code.to_string()) },
        "recoveryCode": if recovery { Value::String(code.to_string()) } else { Value::Null },
    });
    let resp = client()?
        .post(url("/auth/public/2fa/verify"))
        // Same headers as login: `desktop` keeps the non-rotating token profile
        // (omitting it reintroduces the cross-process refresh-revocation race), and
        // the caps header keeps this client exempt from the temporary MFA bypass.
        .header("X-Workedin-Client", "desktop")
        .header("X-Workedin-Client-Caps", CLIENT_CAPS)
        .json(&payload)
        .send()?;
    let status = resp.status();
    let body: Value = resp.json().unwrap_or(Value::Null);
    if !status.is_success() {
        let err = body["error"].as_str().unwrap_or_default();
        if status.as_u16() == 400 && err == "twofactor.code.invalid" {
            bail!("INVALID_CODE");
        }
        bail!("MFA verification failed ({status})");
    }
    // A stale/replayed challenge can come back as another `requiresTwoFactor` or
    // simply without tokens — treat as expired and force a fresh sign-in.
    if body["requiresTwoFactor"].as_bool() == Some(true)
        || body["access_token"].as_str().unwrap_or_default().is_empty()
    {
        *MFA_CHALLENGE.lock().unwrap_or_else(|e| e.into_inner()) = None;
        bail!("MFA_EXPIRED");
    }
    let r = complete_session(&body);
    if r.is_ok() {
        *MFA_CHALLENGE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
    r
}

/// Resolve the current user's display name from their profile
/// (`GET /profiles/me` → `fullName`). Best-effort; empty on failure. Requires the
/// access token to already be stored.
fn fetch_profile_name() -> String {
    authed_get("/profiles/me")
        .ok()
        .and_then(|j| serde_json::from_str::<Value>(&j).ok())
        .map(|v| display_name_from(&v))
        .unwrap_or_default()
}

/// Best-effort display name from the auth payload, tolerant of the various shapes
/// the platform may return (`name`, `displayName`, `fullName`, or first+last).
fn display_name_from(body: &Value) -> String {
    for key in ["name", "displayName", "fullName", "full_name"] {
        if let Some(s) = body[key].as_str() {
            if !s.trim().is_empty() {
                return s.trim().to_string();
            }
        }
    }
    let first = body["firstName"].as_str().or(body["first_name"].as_str()).unwrap_or("").trim();
    let last = body["lastName"].as_str().or(body["last_name"].as_str()).unwrap_or("").trim();
    format!("{first} {last}").trim().to_string()
}

/// Browser-delegated social sign-in (loopback redirect, RFC 8252). Opens the
/// platform's web OAuth for `provider` ("google" | "apple" | "facebook") in the
/// default browser and captures the issued tokens on a transient 127.0.0.1
/// listener, then persists them exactly like a password login. Blocking; intended
/// to be called off the UI thread (an FFI worker).
pub fn oauth_login(provider: &str) -> ResultType<()> {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    // Clear any stale cancel from a previous attempt before we start waiting.
    OAUTH_CANCEL.store(false, Ordering::SeqCst);

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;

    let redirect = format!("http://127.0.0.1:{port}/cb");
    let mut auth_url = reqwest::Url::parse(&sign_in_url(&format!("/auth/login/{provider}")))?;
    auth_url
        .query_pairs_mut()
        .append_pair("platform", "DESKTOP")
        .append_pair("redirect", &redirect);
    open_in_browser(auth_url.as_str());

    // Wait (bounded) for the browser to hit the loopback callback.
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let mut buf = [0u8; 8192];
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let result = finish_oauth(target);
                // Always answer the browser so the user sees a friendly page.
                let body = match &result {
                    Ok(()) => "<h2>Workedin Assistant</h2><p>You're signed in. You can close this window.</p>",
                    Err(_) => "<h2>Workedin Assistant</h2><p>Sign-in failed. Please return to the app and try again.</p>",
                };
                let page = format!(
                    "<!doctype html><html><body style=\"font-family:sans-serif;background:#0a0b0d;color:#f4f5f7;text-align:center;padding-top:80px\">{body}</body></html>"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    page.len(),
                    page
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                return result;
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if OAUTH_CANCEL.load(Ordering::SeqCst) {
                    bail!("Cancelled");
                }
                if Instant::now() > deadline {
                    bail!("Sign-in timed out");
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => bail!("OAuth listener error: {e}"),
        }
    }
}

/// Parse the loopback callback target ("/cb?access_token=…&…") and persist the
/// session, mirroring `login`'s post-token steps.
fn finish_oauth(target: &str) -> ResultType<()> {
    let parsed = reqwest::Url::parse(&format!("http://127.0.0.1{target}"))?;
    let mut access = String::new();
    let mut refresh = String::new();
    let mut user_id = String::new();
    let mut roles = String::new();
    let mut email = String::new();
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "access_token" => access = v.into_owned(),
            "refresh_token" => refresh = v.into_owned(),
            "user_id" => user_id = v.into_owned(),
            "roles" => roles = v.into_owned(),
            "email" => email = v.into_owned(),
            _ => {}
        }
    }
    if access.is_empty() {
        bail!("Sign-in did not return a token");
    }
    super::store_tokens(&access, &refresh);
    // The callback carries email but not a display name; resolve it from the profile.
    let name = fetch_profile_name();
    super::store_identity(&user_id, &roles, &name, &email);
    // Mirror the session to the always-on system service (see login()).
    super::sync_session_to_service();
    log::info!("Workedin OAuth login succeeded for user {}", super::user_id());
    if let Err(e) = register_device() {
        log::debug!("workedin register_device after oauth failed: {e}");
    }
    start_heartbeat();
    hbb_common::config::Config::set_option("approve-mode".to_owned(), "click".to_owned());
    Ok(())
}

/// Open a URL in the user's default browser.
fn open_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        // ShellExecute "open" — `explorer <url>` can open a File Explorer window.
        crate::platform::windows::open_url(url);
    }
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

/// Serializes token refreshes. The platform ROTATES refresh tokens (it revokes
/// the old one and issues a new one on every refresh), so two concurrent refreshes
/// would revoke each other — the second fails with "Refresh token expired or
/// revoked". The assistant makes frequent authed calls (heartbeat + the
/// connect-time incoming gate), so this race shows up as intermittent auth
/// failures right when connecting.
static REFRESH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Exchange the stored refresh token for a fresh access token. Single-flight:
/// concurrent callers don't race to rotate (and revoke) the refresh token — the
/// first refreshes, the rest observe the new token and skip.
pub fn refresh() -> ResultType<()> {
    // The access token in use before we (possibly) block on the lock.
    let stale_access = super::access_token();
    let _guard = REFRESH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Another thread refreshed while we waited → its token is already stored; use
    // it instead of refreshing again (which would revoke the just-issued one).
    if !stale_access.is_empty() && super::access_token() != stale_access {
        return Ok(());
    }
    let rt = super::refresh_token();
    if rt.is_empty() {
        bail!("No refresh token stored");
    }
    let resp = client()?
        .post(url("/auth/public/refresh-token"))
        .json(&serde_json::json!({ "refreshToken": rt }))
        .send()?;
    let status = resp.status();
    if !status.is_success() {
        // A 4xx means the refresh token itself was rejected (expired/revoked): the
        // session is dead and cannot recover, so clear it — the UI then returns to
        // sign-in. A 5xx / network error is transient; keep the session to retry.
        if status.is_client_error() {
            log::info!("Workedin session expired (refresh rejected) — signing out");
            super::clear_session();
        }
        bail!("Token refresh failed ({status})");
    }
    let body: Value = resp.json().unwrap_or(Value::Null);
    let access = body["access_token"].as_str().unwrap_or_default();
    // The platform may rotate the refresh token; keep the old one if absent.
    let new_refresh = body["refresh_token"].as_str().unwrap_or(&rt);
    if access.is_empty() {
        bail!("Refresh response did not contain an access token");
    }
    super::store_tokens(access, new_refresh);
    Ok(())
}

/// Authenticated GET that retries once after refreshing on a 401.
pub fn authed_get(path: &str) -> ResultType<String> {
    let send = || -> ResultType<(reqwest::StatusCode, String)> {
        let resp = client()?
            .get(url(path))
            .bearer_auth(super::access_token())
            .send()?;
        let status = resp.status();
        Ok((status, resp.text().unwrap_or_default()))
    };
    let (status, text) = send()?;
    if status == reqwest::StatusCode::UNAUTHORIZED {
        refresh()?;
        let (status2, text2) = send()?;
        if !status2.is_success() {
            bail!("GET {path} failed ({status2})");
        }
        return Ok(text2);
    }
    if !status.is_success() {
        bail!("GET {path} failed ({status})");
    }
    Ok(text)
}

/// Log out: revoke the refresh token server-side (best effort) and clear locally.
pub fn logout() {
    let rt = super::refresh_token();
    if !rt.is_empty() {
        if let Ok(c) = client() {
            let _ = c
                .post(url("/auth/public/logout"))
                .json(&serde_json::json!({ "refreshToken": rt }))
                .send();
        }
    }
    super::clear_session();
    // The platform's answer was about this person's computer: the next one signed in hears their own.
    PEER_ID_CONFLICT.store(false, Ordering::Relaxed);
    // Clear the mirrored session on the always-on service too, so the gate stops
    // authorizing connections after sign-out.
    super::sync_session_to_service();
}

/// Phase 0 verification: fetch the current authenticated user (`/auth/user`).
/// Returns the raw JSON body so the UI can confirm the token round-trips.
pub fn whoami() -> ResultType<String> {
    authed_get("/auth/user")
}

/// Authenticated JSON POST that retries once after refreshing on a 401.
fn authed_post_json(path: &str, body: &Value) -> ResultType<()> {
    let send = || -> ResultType<reqwest::StatusCode> {
        Ok(client()?
            .post(url(path))
            .bearer_auth(super::access_token())
            .json(body)
            .send()?
            .status())
    };
    let status = send()?;
    let status = if status == reqwest::StatusCode::UNAUTHORIZED {
        refresh()?;
        send()?
    } else {
        status
    };
    if !status.is_success() {
        bail!("POST {path} failed ({status})");
    }
    Ok(())
}

/// Like `authed_post_json` but returns the response BODY, for endpoints whose
/// reply carries data (the devices heartbeat's `signals`). Refreshes once on 401.
/// The body is small and non-secret.
fn authed_post_json_recv(path: &str, body: &Value) -> ResultType<String> {
    let send = || -> ResultType<reqwest::blocking::Response> {
        Ok(client()?
            .post(url(path))
            .bearer_auth(super::access_token())
            .json(body)
            .send()?)
    };
    let mut resp = send()?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        refresh()?;
        resp = send()?;
    }
    let status = resp.status();
    if !status.is_success() {
        bail!("POST {path} failed ({status})");
    }
    Ok(resp.text().unwrap_or_default())
}

/// True if the heartbeat reply's `signals` array contains `"security"`. Pure and
/// best-effort: a missing/invalid body or no array → false, and unknown signal
/// names are ignored (forward-compatible — more names come later, e.g.
/// assessment-requested or a new version for WP-83).
fn has_security_signal(body: &str) -> bool {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("signals")
                .and_then(|s| s.as_array())
                .map(|a| a.iter().any(|s| s.as_str() == Some("security")))
        })
        .unwrap_or(false)
}

/// Act on the heartbeat reply's signals. `"security"` means this computer has a
/// protection change to carry out, so we run the install poll immediately instead
/// of waiting for the poll cadence (WP-82).
///
/// Only the elevated `--server` process acts: it's the one whose `poll_once` can
/// install (the UI process heartbeats too, but its `poll_once` no-ops at
/// `!is_root()`). Gating here means the UI process never consumes the signal into
/// a flag nothing reads; the backend re-raises `security` on every heartbeat while
/// the condition holds, so the elevated process reliably sees it.
fn handle_heartbeat_signals(body: &str) {
    if crate::platform::is_root() && has_security_signal(body) {
        super::install::request_immediate_poll();
    }
}

// ----- A paired computer's credential (WP-195) -----

/// How many 401s in a row, spanning at least how long, mean the owner really removed
/// this computer. Erasing the secret can't be undone from here (the owner would have
/// to remove and re-add the computer), so a passing fault must not do it.
const KEY_REJECTIONS_TO_FORGET: u32 = 3;
const KEY_REJECTION_SPAN_MS: u64 = 5 * 60 * 1000;

/// The 401s on the device key since its last successful call.
struct KeyRejections {
    count: u32,
    first_at_ms: u64,
}

impl KeyRejections {
    const fn new() -> Self {
        Self { count: 0, first_at_ms: 0 }
    }

    /// Note a 401; true when it's time to forget the secret. Pure.
    fn on_rejected(&mut self, now_ms: u64) -> bool {
        if self.count == 0 {
            self.first_at_ms = now_ms;
        }
        self.count = self.count.saturating_add(1);
        self.count >= KEY_REJECTIONS_TO_FORGET
            && now_ms.saturating_sub(self.first_at_ms) >= KEY_REJECTION_SPAN_MS
    }

    fn on_accepted(&mut self) {
        self.count = 0;
    }
}

static KEY_REJECTIONS: std::sync::Mutex<KeyRejections> =
    std::sync::Mutex::new(KeyRejections::new());

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Read the reply to a device-key request. Repeated 401s mean the owner removed this
/// computer, so it forgets its secret; the UI goes back to the code screen. Any other
/// failure says nothing about the key either way.
fn device_key_reply(what: &str, resp: reqwest::blocking::Response) -> ResultType<String> {
    let status = resp.status();
    {
        let mut rejections = KEY_REJECTIONS.lock().unwrap_or_else(|e| e.into_inner());
        if status.is_success() {
            rejections.on_accepted();
        } else if status == reqwest::StatusCode::UNAUTHORIZED {
            log::info!("Workedin device key refused ({} in a row)", rejections.count + 1);
            if rejections.on_rejected(now_ms()) {
                log::info!("Workedin computer was removed by its company — forgetting its key");
                rejections.on_accepted();
                super::forget_pairing();
            }
        }
    }
    if !status.is_success() {
        bail!("{what} failed ({status})");
    }
    Ok(resp.text().unwrap_or_default())
}

/// GET on the endpoints that belong to the computer, not to whoever is signed in. A
/// paired computer always uses its device key here, never a person's token: that
/// would register a second device under that person. The platform ignores the key
/// if a token comes with it, so never both. Otherwise, the session.
fn device_get(path: &str) -> ResultType<String> {
    if !super::is_paired() {
        return authed_get(path);
    }
    let resp = client()?
        .get(device_url(path)?)
        .header(DEVICE_KEY_HEADER, held_device_key()?)
        .send()?;
    device_key_reply(&format!("GET {path}"), resp)
}

/// POST on an endpoint a paired computer may use; see `device_get`. Returns the
/// reply body.
fn device_post(path: &str, body: &Value) -> ResultType<String> {
    if !super::is_paired() {
        return authed_post_json_recv(path, body);
    }
    let resp = client()?
        .post(device_url(path)?)
        .header(DEVICE_KEY_HEADER, held_device_key()?)
        .json(body)
        .send()?;
    device_key_reply(&format!("POST {path}"), resp)
}

/// The paired computer's key, in the process that holds it. An installed UI has none
/// (the service sends what a paired computer sends, WP-333): it sends nothing, rather
/// than an empty key the platform would refuse, which reads as the computer removed.
fn held_device_key() -> ResultType<String> {
    let key = super::device_key();
    if key.is_empty() {
        bail!("this computer's key is only its service's");
    }
    Ok(key)
}

// ----- Remote desktop: device identity bridge (RD-1) -----

/// Register/heartbeat this assistant's RustDesk peer id with the platform so an
/// expert can resolve the client's current peer id when starting a session. The
/// reply may carry `signals` (WP-82) telling the Assistant to act now.
pub fn register_device() -> ResultType<()> {
    let body = device_post("/assistant/devices", &device_payload()?)?;
    set_peer_id_conflict(peer_id_conflict_in(&body));
    handle_heartbeat_signals(&body);
    Ok(())
}

/// Set while the platform refuses this computer's ID because another account's computer
/// holds it (WP-191): experts can't reach this computer until it's sorted out, so the UI
/// says so. The heartbeat itself still counts.
static PEER_ID_CONFLICT: AtomicBool = AtomicBool::new(false);

/// The same, as the service last heard it: a computer added with a code has its heartbeat
/// sent by the service, whose options the UI reads (see `validate_pairing`).
const KEY_PEER_ID_CONFLICT: &str = "workedin-peer-id-conflict";

pub fn peer_id_conflict() -> bool {
    peer_id_conflict_from(
        super::sends_heartbeat(),
        PEER_ID_CONFLICT.load(Ordering::Relaxed),
        &hbb_common::config::Config::get_option(KEY_PEER_ID_CONFLICT),
    )
}

/// Only the platform's latest answer counts (WP-287): this process's own when it sends the
/// heartbeat, else the service's. Never both: the copy of the service's answer this process
/// holds may be old, e.g. from before the computer that held the ID was removed, and would
/// keep the warning up after the platform let this computer have its ID.
fn peer_id_conflict_from(sends_heartbeat: bool, heard: bool, service_heard: &str) -> bool {
    if sends_heartbeat {
        heard
    } else {
        service_heard == "Y"
    }
}

fn set_peer_id_conflict(conflict: bool) {
    if PEER_ID_CONFLICT.swap(conflict, Ordering::Relaxed) != conflict && conflict {
        log::warn!("Workedin refused this computer's ID: another account's computer holds it");
    }
    if crate::is_server() {
        hbb_common::config::Config::set_option(
            KEY_PEER_ID_CONFLICT.to_owned(),
            if conflict { "Y" } else { "" }.to_owned(),
        );
    }
}

/// Whether the heartbeat reply says this computer's ID was refused. Pure; a reply from a
/// platform before WP-191 has no flag, which is no.
fn peer_id_conflict_in(body: &str) -> bool {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v["peerIdConflict"].as_bool())
        .unwrap_or(false)
}

/// Whether the platform takes this computer's secret as its credential, whatever
/// this computer has recorded: the HTTP status of a heartbeat sent with the key.
pub(super) fn device_key_probe() -> ResultType<u16> {
    let resp = client()?
        .post(device_url("/assistant/devices")?)
        .header(DEVICE_KEY_HEADER, super::device_key())
        .json(&device_payload()?)
        .send()?;
    Ok(resp.status().as_u16())
}

/// This computer's name as Windows shows it, for the owner to recognise it
/// (`crate::hostname()` is lowercase).
pub(super) fn device_hostname() -> String {
    #[cfg(windows)]
    if let Some(name) = std::env::var("COMPUTERNAME").ok().filter(|n| !n.is_empty()) {
        return name;
    }
    crate::hostname()
}

/// This computer's OS as people call it ("Windows 11 Pro"), not its kernel version.
pub(super) fn device_os_name() -> String {
    #[cfg(windows)]
    return crate::assessment::collectors::os::product_name();
    #[cfg(not(windows))]
    return hbb_common::whoami::distro();
}

/// What this build can do, so the platform keys on it instead of guessing from
/// `osName` (WP-291). Off Windows no scan runs, and the web hides or refuses one
/// for this computer instead of waiting on a run nobody claims (WP-294). Builds
/// from before WP-291 omit the field, which the platform reads as true.
fn add_capabilities(payload: &mut Value) {
    payload["scansSupported"] = serde_json::json!(super::SCANS_SUPPORTED);
}

fn device_payload() -> ResultType<Value> {
    let peer_id = hbb_common::config::Config::get_id();
    if peer_id.is_empty() {
        bail!("No peer id yet");
    }
    let mut payload = serde_json::json!({
        "peerId": peer_id,
        // Install KIND, not form factor: the backend RegisterDeviceRequest.deviceType
        // is DeviceType { DESKTOP, MOBILE, WEB } — "DESKTOP" = the Windows desktop
        // app. The physical form factor (laptop/desktop/server) is reported
        // separately in the assessment's device snapshot (device.device_type, WP-59).
        "deviceType": "DESKTOP",
        "deviceUid": super::device_uid(),
        // Reported for rollout/adoption tracking (assistant_devices.client_version).
        "clientVersion": crate::VERSION,
        // So the device shows a name/OS immediately, before its first assessment.
        // A later scan enriches the OS with the friendly product name.
        "hostname": device_hostname(),
        "osName": device_os_name(),
    });
    // Proves it's the same install when someone else signs in here (WP-191). Only the
    // service has it (WP-333): an installed UI leaves it out, and the service's next
    // heartbeat sends it.
    let install_secret = super::install_secret();
    if !install_secret.is_empty() {
        payload["installSecret"] = serde_json::json!(install_secret);
    }
    add_capabilities(&mut payload);
    // WP-84: report the per-user "open at sign-in" preference, but ONLY from the
    // user process. The SYSTEM service (is_root) has no per-user LocalConfig, so
    // the field is simply ABSENT there rather than reporting a meaningless value.
    if !crate::platform::is_root() {
        payload["startAtSignIn"] = serde_json::json!(super::open_at_sign_in());
    }
    // WP-83: where this computer's self-update stands, so the Devices page and the
    // admin view can tell who's waiting for an update and whose update failed.
    if let Some((state, version)) = super::updater::heartbeat_fields() {
        payload["updateState"] = serde_json::json!(state);
        payload["updateVersion"] = serde_json::json!(version);
    }
    Ok(payload)
}

// ----- Managed security: silent agent install (WP-78) -----

/// Ask the server whether this computer should be protected, and (when READY) for
/// the agent package + site registration token for this `os`/`arch`. Returns the
/// raw JSON body. The body carries the site token when READY, so the caller keeps
/// it in memory only and never logs it — `authed_get` does not log response bodies.
pub fn security_install_status(os: &str, arch: &str) -> ResultType<String> {
    device_get(&format!(
        "/assistant/security/install?os={os}&arch={arch}"
    ))
}

/// Report install progress/outcome to the server. `body` is the
/// `{ state, agentUuid?, reason?, otherAntivirus? }` payload; it never contains the
/// token.
pub fn security_install_result(body: &Value) -> ResultType<()> {
    device_post("/assistant/security/install/result", body).map(|_| ())
}

/// This computer's backup agent install (WP-517): the agent installer and a registration
/// token when it is to be installed now, or REMOVE. The body is never logged (token).
pub fn backup_install_status(os: &str, arch: &str) -> ResultType<String> {
    device_get(&format!("/assistant/backup/install?os={os}&arch={arch}"))
}

/// Report the backup agent install's progress/outcome: `{ state, agentId?, reason?,
/// progress?, interrupted? }`; never the token.
pub fn backup_install_result(body: &Value) -> ResultType<()> {
    device_post("/assistant/backup/install/result", body).map(|_| ())
}

/// The platform's answer on an incoming connection (WP-191).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingGate {
    /// Allowed, with the session it was let in with.
    Allowed(i64),
    /// The platform said no.
    Denied,
    /// No answer (not signed in, network, server error).
    Unknown,
}

/// Read the platform's `{ allowed, sessionId }` reply. Pure.
fn incoming_gate_from(body: &str) -> IncomingGate {
    // A reply that isn't the platform's answer (e.g. a proxy's page) says nothing either way.
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return IncomingGate::Unknown;
    };
    match (v["allowed"].as_bool(), v["sessionId"].as_i64()) {
        (Some(true), Some(session)) => IncomingGate::Allowed(session),
        (Some(_), _) => IncomingGate::Denied,
        (None, _) => IncomingGate::Unknown,
    }
}

/// The incoming gate's body. `controllerSecret` (WP-242), the session's secret the
/// controller presented in its login, only when it presented one: without it the body
/// is the one Assistants always sent. Pure.
fn incoming_body(controller_id: &str, session: Option<i64>, secret: &str) -> Value {
    let mut body = serde_json::json!({ "controllerPeerId": controller_id, "sessionId": session });
    if !secret.is_empty() {
        body["controllerSecret"] = Value::from(secret);
    }
    body
}

/// Mission gate: may the computer `controller_id` (the login's `my_id`) connect to this
/// one? Only when the platform confirms a live RemoteSession to this computer, within an
/// active mission, bound to the expert's computer connecting, which presented the
/// session's `secret` (WP-242). With `session`, the re-check of an open connection let in
/// with that session. A computer added with a code asks with its own key (WP-191): an
/// expert on a mission reaches it by the ID its owner gives them. Never logs the secret.
/// (Blocking; call via spawn_blocking from async code.)
pub fn incoming_allowed(controller_id: &str, session: Option<i64>, secret: &str) -> IncomingGate {
    if !super::is_paired() && !super::is_logged_in() {
        // The gate process has no session. On installed builds this means the UI's
        // login didn't reach this (service) process — see sync_session_to_service.
        log::warn!("workedin incoming gate: no session in this process");
        return IncomingGate::Unknown;
    }
    let body = incoming_body(controller_id, session, secret);
    match device_post("/remote-sessions/incoming-allowed", &body) {
        Ok(reply) => {
            let gate = incoming_gate_from(&reply);
            log::info!("workedin incoming gate: {gate:?}");
            gate
        }
        Err(e) => {
            log::warn!("workedin incoming gate: backend check failed: {e}");
            IncomingGate::Unknown
        }
    }
}

/// What came of asking the platform to start a session to a computer by its ID.
#[derive(Debug, PartialEq)]
pub enum SessionStart {
    /// A session within one of the expert's missions in progress: connect now.
    Started,
    /// No mission of theirs in progress is for that computer (or the ID is unknown).
    NotYours,
    /// Not an ID the Assistant shows.
    Invalid,
    /// The platform couldn't be asked.
    Failed,
}

/// The expert's own Assistant connecting to an ID typed or picked in it (WP-287): the
/// broker and the computer only let a connection in with a live session, which the
/// platform starts for whichever of the expert's missions in progress is for that
/// computer. The web's buttons start theirs themselves. The reply's session secret
/// (WP-242) is kept for the connection to present. (Blocking.)
pub fn start_remote_session(peer_id: &str) -> SessionStart {
    let body = serde_json::json!({ "peerId": peer_id });
    session_post("/remote-sessions", Some(&body), peer_id, "start")
}

/// The expert's Assistant opening a session the web started (the deep link's `session`):
/// claim its secret with the expert's own sign-in, so it never passes through the browser
/// (WP-242). A platform from before WP-242 has no such endpoint (404): the connection
/// then goes ahead without one, as before. (Blocking.)
pub fn claim_remote_session(peer_id: &str, session_id: i64) -> SessionStart {
    session_post(&format!("/remote-sessions/{session_id}/secret"), None, peer_id, "claim")
}

/// POST with the expert's sign-in (refreshed once on 401); keeps the reply's session
/// secret for `peer_id` when the reply is for that computer. Never logs the secret.
fn session_post(path: &str, body: Option<&Value>, peer_id: &str, what: &str) -> SessionStart {
    let send = || -> ResultType<(reqwest::StatusCode, String)> {
        let mut req = client()?.post(url(path)).bearer_auth(super::access_token());
        if let Some(body) = body {
            req = req.json(body);
        }
        let resp = req.send()?;
        let status = resp.status();
        Ok((status, resp.text().unwrap_or_default()))
    };
    let reply = match send() {
        Ok((reqwest::StatusCode::UNAUTHORIZED, _)) => refresh().and_then(|_| send()),
        other => other,
    };
    match reply {
        Ok((status, text)) => {
            if status.is_success() {
                if let Some(secret) = session_secret_from(&text, peer_id) {
                    super::session_secret::remember(peer_id, &secret);
                }
            }
            session_start_from(status)
        }
        Err(e) => {
            log::warn!("workedin remote session: couldn't {what} one: {e}");
            SessionStart::Failed
        }
    }
}

/// The session's secret in the platform's `{ sessionId, clientPeerId, secret }` reply,
/// when it's for `peer_id`. None from a platform from before WP-242 (no `secret`). Pure.
fn session_secret_from(body: &str, peer_id: &str) -> Option<String> {
    let v: Value = serde_json::from_str(body).ok()?;
    let secret = v["secret"].as_str().filter(|s| !s.is_empty())?;
    let bare = super::session_secret::bare;
    match (v["clientPeerId"].as_str().and_then(bare), bare(peer_id)) {
        (Some(reply_peer), Some(peer)) if reply_peer == peer => Some(secret.to_owned()),
        _ => None,
    }
}

fn session_start_from(status: reqwest::StatusCode) -> SessionStart {
    match status {
        s if s.is_success() => SessionStart::Started,
        reqwest::StatusCode::NOT_FOUND => SessionStart::NotYours,
        reqwest::StatusCode::BAD_REQUEST => SessionStart::Invalid,
        _ => SessionStart::Failed,
    }
}

/// Fire-and-forget metadata-only audit event for the current remote session.
/// Spawns a thread (blocking client off the async runtime); best-effort. The
/// backend anchors it to this computer's latest RemoteSession.
pub fn record_audit(event_type: &str, detail: &str) {
    if !super::is_paired() && !super::is_logged_in() {
        return;
    }
    let event_type = event_type.to_owned();
    let detail = detail.to_owned();
    std::thread::spawn(move || {
        let _ = device_post(
            "/remote-sessions/audit-logs",
            &serde_json::json!({ "eventType": event_type, "detail": detail }),
        );
    });
}

/// Aggregated input-event counter (mouse + keyboard messages during a session).
/// Per-event auditing would be thousands of rows; we flush a periodic count.
static INPUT_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Note one input event from the controller (cheap; called from the hot path).
pub fn note_input() {
    INPUT_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

// Note: keystroke capture and active-window/title tracking were intentionally
// removed. Recording typed content and foreground window titles collects
// sensitive personal information (passwords, messages, document/tab names) that
// fails Quebec Law 25 necessity/minimization and risks Microsoft Store
// spyware-policy rejection. Remote *control* (input injection) is unaffected.
// Only non-content session metadata is audited: SESSION_START/END, an aggregate
// INPUT count, and CLIPBOARD byte sizes.

/// Start (once) a background thread that, while signed in: re-registers the peer
// ----- Expert-triggered assessment runs -----

/// Guards against starting a second assessment while one is in flight (the run is
/// heavy: collectors + PowerShell). The heartbeat is single-threaded, so a plain
/// flag suffices.
static ASSESSMENT_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Poll the platform for a pending run. Returns `(run_id, links, profile_id)` when
/// one is waiting. `links.mission_id` is None for a client-initiated scan (run from
/// the Devices section) — it has no mission. The backend atomically claims it
/// (REQUESTED → RUNNING) so it is handed out once.
fn assessment_requested() -> Option<(i64, crate::assessment::report::AssessmentLinks, String)> {
    if !super::takes_scans() {
        return None;
    }
    match device_get("/assistant/assessment-requested") {
        Ok(body) => {
            let v: Value = serde_json::from_str(&body).ok()?;
            if v["requested"].as_bool() != Some(true) {
                return None;
            }
            // runId is the stable key; missionId is optional (null for a client scan).
            let run_id = v["runId"].as_i64()?;
            let links = crate::assessment::report::AssessmentLinks {
                mission_id: v["missionId"].as_i64(),
                service_request_id: v["serviceRequestId"].as_i64(),
                // The server a speed test measures against (WP-60); absent on older platforms.
                speed_test_server: v["speedTestUrl"].as_str().map(str::to_owned),
            };
            let profile_id = v["profileId"].as_str().unwrap_or("standard").to_owned();
            Some((run_id, links, profile_id))
        }
        Err(e) => {
            log::debug!("assessment_requested poll failed: {e}");
            None
        }
    }
}

/// Streams each engine `ProgressEvent` to the platform (`POST /assistant/assessment-progress`),
/// which relays it to the mission members over WebSocket for live progress. Posts are
/// fire-and-forget on short-lived threads so the engine runtime is never blocked; the web
/// reducer is order-tolerant (it keys on collector ids), so out-of-order delivery is fine.
struct MissionProgressPoster {
    /// None for a client-initiated scan — no mission channel to relay live progress to.
    mission_id: Option<i64>,
}

impl crate::assessment::ProgressListener for MissionProgressPoster {
    fn on_event(&self, ev: &crate::assessment::ProgressEvent) {
        let Some(mission_id) = self.mission_id else {
            return; // mission-less run: the Devices page polls for the finished report
        };
        let event_json = ev.to_json();
        std::thread::spawn(move || {
            let event: Value = serde_json::from_str(&event_json).unwrap_or(Value::Null);
            let _ = device_post(
                "/assistant/assessment-progress",
                &serde_json::json!({ "missionId": mission_id, "event": event }),
            );
        });
    }
}

/// Run the engine headless for a claimed run and enqueue the report (linked to the
/// mission/service request when present). The Outbox uploads it on the next
/// heartbeat, which closes the run on the platform — by mission, or by device for a
/// mission-less client scan.
fn run_requested_assessment(run_id: i64, links: crate::assessment::report::AssessmentLinks, profile_id: String) {
    let mission_id = links.mission_id;
    let device_uid = crate::assessment::stream::local_device_uid();
    let report = crate::assessment::stream::run_blocking(
        &profile_id,
        device_uid,
        std::sync::Arc::new(MissionProgressPoster { mission_id }),
        links,
    );
    if let Err(e) = super::outbox::enqueue(&report.to_json()) {
        log::warn!("failed to enqueue assessment (run {run_id}): {e}");
    } else {
        log::info!("assessment run {run_id} (mission {mission_id:?}) queued for upload");
    }
}

/// If a run is waiting (and none is in flight), claim it and run it on a worker
/// thread so the heartbeat is never blocked.
fn poll_and_run_assessment() {
    use std::sync::atomic::Ordering::Relaxed;
    if ASSESSMENT_RUNNING.load(Relaxed) {
        return; // don't claim a new run while one is executing
    }
    if let Some((run_id, links, profile_id)) = assessment_requested() {
        ASSESSMENT_RUNNING.store(true, Relaxed);
        std::thread::spawn(move || {
            run_requested_assessment(run_id, links, profile_id);
            ASSESSMENT_RUNNING.store(false, Relaxed);
        });
    }
}

/// id (~every 60s, keeps `lastSeenAt` fresh) and flushes the aggregated input
/// count as an audit event (~every 15s). Plain thread + blocking client, off the
/// async runtime.
pub fn start_heartbeat() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // The service creates the computer's identity and install secret, which an
        // installed UI only reads from it (WP-333).
        if crate::is_server() {
            super::device_uid();
            super::install_secret();
        }
        // Keep the protection-status timestamp fresh on its OWN light thread, so a
        // slow heartbeat tick (bounded but up-to-20s HTTP uploads) can't starve it
        // and briefly make a live service look stopped. No-op unless this is the
        // elevated process that owns the status (WP-82).
        std::thread::spawn(|| loop {
            super::install::touch_status();
            std::thread::sleep(std::time::Duration::from_secs(10));
        });
        std::thread::spawn(|| {
            let mut tick: u64 = 0;
            loop {
                let logged_in = super::is_logged_in();
                // A paired computer's heartbeat and install come from its service,
                // whoever is signed in (WP-195).
                if super::sends_heartbeat() && tick % 4 == 0 {
                    super::enforce_click_approval();
                    if let Err(e) = register_device() {
                        log::debug!("workedin heartbeat register_device failed: {e}");
                    }
                    // Install the managed-security agent if the owner chose this
                    // computer. No-op unless elevated; polls at a relaxed cadence
                    // once protected so a later un-protect is noticed (WP-78).
                    super::install::poll_once();
                    // Then the backup agent, once the security agent protects the
                    // computer and the company has backup (WP-517).
                    super::backup::poll_once();
                }
                if logged_in {
                    let n = INPUT_COUNT.swap(0, std::sync::atomic::Ordering::Relaxed);
                    if n > 0 {
                        record_audit("INPUT", &format!("{n} input events"));
                    }
                }
                // A paired computer scans with its device key, nobody signed in (WP-196).
                if super::takes_scans() {
                    // Deliver any queued assessment reports (idempotent, bounded).
                    super::outbox::drain();
                    // Run a requested assessment if one is waiting.
                    poll_and_run_assessment();
                }
                tick = tick.wrapping_add(1);
                std::thread::sleep(std::time::Duration::from_secs(15));
            }
        });
    });
}

// ----- Security Diagnostics (Feature 2) -----

/// Keep only `[A-Za-z0-9 ]` (backend @Pattern for documentation name / field
/// name) and collapse whitespace.
fn clean_alnum(s: &str) -> String {
    let mapped: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { ' ' })
        .collect();
    mapped.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Fetch the current user's active work of `category` via the role-aware
/// dispatcher (`GET /api/v1/work/active`). The backend resolves client (jobs)
/// vs expert (missions), filters by category + active status, and includes
/// `serviceRequestId`. Returns the list (possibly empty).
pub fn get_active_work(category: &str) -> ResultType<Vec<Value>> {
    let body = authed_get(&format!("/work/active?category={category}"))?;
    let json: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    Ok(json.as_array().cloned().unwrap_or_default())
}

/// File the diagnostic as a SECURITY_DIAGNOSTIC documentation owned by the
/// current (client) user. `diagnostic_json` is the legacy `SecurityDiagnostic`
/// JSON produced by the engine facade (`assessment::stream::run_legacy_diagnostic_json`).
/// When `service_request_id` is set, the report is linked to that job's
/// service request.
pub fn file_security_report(
    diagnostic_json: &str,
    date_label: &str,
    service_request_id: Option<i64>,
) -> ResultType<()> {
    if !super::SCANS_SUPPORTED {
        bail!("{}", super::SCANS_UNSUPPORTED);
    }
    use reqwest::blocking::multipart::Form;
    let diag: Value = serde_json::from_str(diagnostic_json).unwrap_or(Value::Null);
    let os = diag["os"].as_str().unwrap_or("");
    let host = diag["hostname"].as_str().unwrap_or("");
    let (ok, warn, fail, unknown) = (
        diag["ok"].as_i64().unwrap_or(0),
        diag["warn"].as_i64().unwrap_or(0),
        diag["fail"].as_i64().unwrap_or(0),
        diag["unknown"].as_i64().unwrap_or(0),
    );
    let name = format!("Security Diagnostic {}", clean_alnum(date_label));
    let description = format!(
        "Automated security diagnostic. OS {os}, host {host}. {ok} ok, {warn} warnings, {fail} failed, {unknown} unknown."
    );

    // Rebuildable (Form is not Clone) so we can retry once after a 401 refresh.
    let build = || -> Form {
        let mut form = Form::new()
            .text("name", name.clone())
            .text("description", description.clone())
            .text("type", "SECURITY_DIAGNOSTIC");
        if let Some(srid) = service_request_id {
            form = form.text("serviceRequestId", srid.to_string());
        }
        if let Some(checks) = diag["checks"].as_array() {
            for (i, c) in checks.iter().enumerate() {
                let label = clean_alnum(c["label"].as_str().unwrap_or("Check"));
                let status = c["status"].as_str().unwrap_or("unknown").to_uppercase();
                let detail = c["detail"].as_str().unwrap_or("");
                form = form
                    .text(format!("fields[{i}].name"), label)
                    .text(format!("fields[{i}].value"), format!("[{status}] {detail}"))
                    .text(format!("fields[{i}].type"), "PLAIN_TEXT");
            }
        }
        form
    };

    let send = |form: Form| -> ResultType<reqwest::StatusCode> {
        Ok(client()?
            .post(url("/documentations"))
            .bearer_auth(super::access_token())
            .multipart(form)
            .send()?
            .status())
    };

    let status = send(build())?;
    let status = if status == reqwest::StatusCode::UNAUTHORIZED {
        refresh()?;
        send(build())?
    } else {
        status
    };
    if !status.is_success() {
        bail!("Filing report failed ({status})");
    }
    log::info!("Filed security diagnostic report");
    Ok(())
}

// ----- Assessment Engine: report upload -----

/// Upload one completed assessment to the platform (`POST /assessments`). Builds
/// the submission from the engine's self-contained report JSON and posts it with
/// the bearer token (retrying once on 401), or a paired computer's device key.
/// Idempotent server-side on `assessmentUid`, so a retried upload is safe.
/// Blocking; call off the runtime.
pub fn upload_assessment(report_json: &str) -> ResultType<()> {
    let payload = build_submit_payload(report_json)?;
    device_post("/assessments", &payload).map(|_| ())
}

/// Map the engine's immutable `Assessment` JSON onto the platform's
/// `SubmitAssessmentRequest` shape. The full report travels verbatim in `report`.
fn build_submit_payload(report_json: &str) -> ResultType<Value> {
    let a: Value = serde_json::from_str(report_json)
        .map_err(|e| hbb_common::anyhow::anyhow!("invalid assessment json: {e}"))?;

    let meta = &a["metadata"];
    let assessment_uid = meta["assessment_uid"].as_str().unwrap_or_default();
    let device_uid = meta["device_uid"].as_str().unwrap_or_default();
    if assessment_uid.is_empty() || device_uid.is_empty() {
        bail!("assessment json missing assessment_uid/device_uid");
    }
    let profile_id = a["manifest"]["profile"].as_str().unwrap_or("standard");
    let schema_version = meta["schema_version"].as_u64().unwrap_or(1);

    let summary = &a["summary"];
    let counts = &summary["counts"];
    let collectors = &summary["collectors"];
    let counts_json = serde_json::json!({
        "critical": counts["critical"].as_u64().unwrap_or(0),
        "high": counts["high"].as_u64().unwrap_or(0),
        "medium": counts["medium"].as_u64().unwrap_or(0),
        "low": counts["low"].as_u64().unwrap_or(0),
        "info": counts["info"].as_u64().unwrap_or(0),
        "collectorsOk": collectors["ok"].as_u64().unwrap_or(0),
        "collectorsPartial": collectors["partial"].as_u64().unwrap_or(0),
        "collectorsFailed": collectors["failed"].as_u64().unwrap_or(0),
    });

    let device = &a["device"];
    let os = &a["os"];
    let os_build = os["build"].as_u64().map(|b| b.to_string());
    let device_json = serde_json::json!({
        "friendlyName": Value::Null,
        "hostname": device["hostname"].as_str(),
        "osName": os["product_name"].as_str(),
        "osBuild": os_build,
        "manufacturer": device["manufacturer"].as_str(),
        "model": device["model"].as_str(),
    });

    let mut payload = serde_json::json!({
        "assessmentUid": assessment_uid,
        "deviceUid": device_uid,
        "profileId": profile_id,
        "schemaVersion": schema_version,
        "status": "COMPLETED",
        "securityStatus": summary["status"].as_str().unwrap_or(""),
        "counts": counts_json,
        "device": device_json,
        "report": report_json,
    });
    // Optional links — include only when present (the backend column is nullable).
    if let Some(srid) = meta["service_request_id"].as_i64() {
        payload["serviceRequestId"] = serde_json::json!(srid);
    }
    if let Some(mid) = meta["mission_id"].as_i64() {
        payload["missionId"] = serde_json::json!(mid);
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::{
        add_capabilities, build_submit_payload, has_security_signal, incoming_body,
        incoming_gate_from, peer_id_conflict_from, peer_id_conflict_in, session_secret_from,
        session_start_from, IncomingGate, KeyRejections, SessionStart, KEY_REJECTION_SPAN_MS,
    };

    const MINUTE: u64 = 60 * 1000;

    #[test]
    fn the_heartbeat_says_whether_this_build_runs_scans() {
        let mut payload = serde_json::json!({ "peerId": "123", "osName": "x" });
        add_capabilities(&mut payload);
        // Only Windows scans (decision 3); a Mac or Linux computer says so outright.
        assert_eq!(payload["scansSupported"], serde_json::json!(cfg!(windows)));
        #[cfg(not(windows))]
        assert_eq!(payload["scansSupported"], serde_json::json!(false));
        // The rest of the payload is left as it was.
        assert_eq!(payload["peerId"], "123");
        assert_eq!(payload["osName"], "x");
    }

    #[test]
    fn the_key_is_forgotten_only_after_repeated_401s_over_time() {
        // Three quick ones aren't enough: a passing fault must not unpair anything.
        let mut r = KeyRejections::new();
        assert!(!r.on_rejected(1000));
        assert!(!r.on_rejected(1000 + MINUTE));
        assert!(!r.on_rejected(1000 + 2 * MINUTE));
        // Still refused at the end of the span: the owner really removed it.
        assert!(r.on_rejected(1000 + KEY_REJECTION_SPAN_MS));

        // Two spanning long enough aren't either.
        let mut r = KeyRejections::new();
        assert!(!r.on_rejected(0));
        assert!(!r.on_rejected(10 * MINUTE));
        assert!(r.on_rejected(10 * MINUTE + 1));
    }

    #[test]
    fn a_successful_call_starts_the_count_again() {
        let mut r = KeyRejections::new();
        assert!(!r.on_rejected(0));
        assert!(!r.on_rejected(MINUTE));
        r.on_accepted();
        // The span counts from the first 401 after the success, not the old one.
        assert!(!r.on_rejected(10 * MINUTE));
        assert!(!r.on_rejected(11 * MINUTE));
        assert!(!r.on_rejected(12 * MINUTE));
        assert!(r.on_rejected(10 * MINUTE + KEY_REJECTION_SPAN_MS));
    }

    #[test]
    fn heartbeat_security_signal_parsing_is_best_effort() {
        // Raised → true (alone, or alongside other/unknown names).
        assert!(has_security_signal(r#"{"signals":["security"]}"#));
        assert!(has_security_signal(r#"{"signals":["assessment","security"]}"#));
        // Not raised / absent / unknown-only → false.
        assert!(!has_security_signal(r#"{"signals":[]}"#));
        assert!(!has_security_signal(r#"{"signals":["version"]}"#));
        assert!(!has_security_signal(r#"{}"#));
        // Missing/invalid body (older empty 200, truncated, non-JSON) → false.
        assert!(!has_security_signal(""));
        assert!(!has_security_signal("not json"));
        assert!(!has_security_signal(r#"{"signals":"security"}"#)); // wrong type
    }

    const REPORT: &str = r#"{
        "manifest": {"profile":"standard","profile_version":1,"collectors":["device","os"]},
        "metadata": {"assessment_uid":"abc-123","device_uid":"dev-1","schema_version":1,
                     "assistant_version":"1.4.4","mission_id":42,"started_at":0,
                     "completed_at":0,"duration_ms":0},
        "device": {"hostname":"PC1","manufacturer":"Dell","model":"XPS"},
        "os": {"product_name":"Windows 11 Pro","build":22631,"is_windows_11":true,"eol_status":"supported"},
        "summary": {"status":"at-risk",
                    "counts":{"critical":1,"high":0,"medium":2,"low":0,"info":0},
                    "collectors":{"ok":3,"partial":1,"failed":0,"skipped":0,"unsupported":0}}
    }"#;

    #[test]
    fn payload_maps_report_to_submit_request() {
        let p = build_submit_payload(REPORT).expect("payload");
        assert_eq!(p["assessmentUid"], "abc-123");
        assert_eq!(p["deviceUid"], "dev-1");
        assert_eq!(p["profileId"], "standard");
        assert_eq!(p["schemaVersion"], 1);
        assert_eq!(p["status"], "COMPLETED");
        assert_eq!(p["securityStatus"], "at-risk");
        assert_eq!(p["counts"]["critical"], 1);
        assert_eq!(p["counts"]["collectorsOk"], 3);
        assert_eq!(p["counts"]["collectorsPartial"], 1);
        assert_eq!(p["device"]["hostname"], "PC1");
        assert_eq!(p["device"]["osName"], "Windows 11 Pro");
        assert_eq!(p["device"]["osBuild"], "22631");
        assert_eq!(p["device"]["manufacturer"], "Dell");
        assert_eq!(p["missionId"], 42);
        assert!(p.get("serviceRequestId").is_none());
        // The full report travels verbatim as a string.
        assert!(p["report"].is_string());
    }

    #[test]
    fn payload_rejects_report_without_uid() {
        assert!(build_submit_payload(r#"{"metadata":{}}"#).is_err());
    }

    /// The controller's session secret goes to the platform only when it presented one;
    /// without it, the body is the one today's platform has always read (WP-242).
    #[test]
    fn the_incoming_gate_sends_the_secret_only_when_presented() {
        assert_eq!(
            incoming_body("700800900", Some(90), "s3cr3t"),
            serde_json::json!({ "controllerPeerId": "700800900", "sessionId": 90, "controllerSecret": "s3cr3t" })
        );
        assert_eq!(
            incoming_body("700800900", None, ""),
            serde_json::json!({ "controllerPeerId": "700800900", "sessionId": null })
        );
    }

    /// The session's secret is kept only from a reply for that computer; a platform from
    /// before WP-242 sends none, and the connection goes ahead as before.
    #[test]
    fn the_session_secret_comes_from_a_reply_for_that_computer() {
        let reply = r#"{"sessionId":90,"clientPeerId":"111222333","secret":"s3cr3t"}"#;
        assert_eq!(session_secret_from(reply, "111 222 333"), Some("s3cr3t".to_owned()));
        assert_eq!(session_secret_from(reply, "444555666"), None);
        assert_eq!(session_secret_from(r#"{"sessionId":90,"clientPeerId":"111222333"}"#, "111222333"), None);
        assert_eq!(session_secret_from(r#"{"secret":"","clientPeerId":"111222333"}"#, "111222333"), None);
        assert_eq!(session_secret_from("<html>", "111222333"), None);
        // WP-330: never for a computer named on another server, either side.
        assert_eq!(session_secret_from(reply, "111222333@evil.example.test"), None);
        assert_eq!(session_secret_from(r#"{"secret":"s","clientPeerId":"111222333@x.test"}"#, "111222333"), None);
    }

    /// Only an explicit yes with the session it was let in with lets a connection in (WP-191).
    #[test]
    fn the_incoming_gate_lets_in_only_an_explicit_yes_with_its_session() {
        assert_eq!(
            incoming_gate_from(r#"{"allowed":true,"sessionId":90}"#),
            IncomingGate::Allowed(90)
        );
        assert_eq!(incoming_gate_from(r#"{"allowed":true,"sessionId":null}"#), IncomingGate::Denied);
        assert_eq!(incoming_gate_from(r#"{"allowed":false,"sessionId":null}"#), IncomingGate::Denied);
        assert_eq!(incoming_gate_from("not json"), IncomingGate::Unknown);
        assert_eq!(incoming_gate_from(r#"{"status":"ok"}"#), IncomingGate::Unknown);
    }

    /// The heartbeat reply says when this computer's ID was refused (WP-191).
    #[test]
    fn the_id_conflict_is_read_from_the_heartbeat_reply() {
        assert!(peer_id_conflict_in(r#"{"signals":[],"peerIdConflict":true}"#));
        assert!(!peer_id_conflict_in(r#"{"signals":[],"peerIdConflict":false}"#));
        assert!(!peer_id_conflict_in(r#"{"signals":["security"]}"#));
        assert!(!peer_id_conflict_in(""));
    }

    #[test]
    fn the_id_warning_follows_the_latest_answer_only() {
        // Sending the heartbeat itself: an old answer the service passed on doesn't count.
        assert!(!peer_id_conflict_from(true, false, "Y"));
        assert!(peer_id_conflict_from(true, true, ""));
        // A computer added with a code: its service sends the heartbeat and passes the answer on.
        assert!(peer_id_conflict_from(false, false, "Y"));
        assert!(!peer_id_conflict_from(false, true, ""));
    }

    /// Only a started session lets the expert's Assistant connect (WP-287).
    #[test]
    fn starting_a_session_follows_the_platforms_answer() {
        use reqwest::StatusCode;
        assert_eq!(session_start_from(StatusCode::OK), SessionStart::Started);
        assert_eq!(session_start_from(StatusCode::NOT_FOUND), SessionStart::NotYours);
        assert_eq!(session_start_from(StatusCode::BAD_REQUEST), SessionStart::Invalid);
        assert_eq!(session_start_from(StatusCode::UNAUTHORIZED), SessionStart::Failed);
        assert_eq!(session_start_from(StatusCode::INTERNAL_SERVER_ERROR), SessionStart::Failed);
    }
}
