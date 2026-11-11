// WP-242: the per-session controller secret.
//
// The platform issues a secret to the expert's own Assistant for each remote
// session: with the session it starts for an ID typed or picked here, or when this
// Assistant claims it for a session the web started (the deep link's `session`).
// The connection presents it to our broker (PunchHoleRequest/RequestRelay `token`,
// set in Client::_start; never to another server's broker)
// and to the client's computer (LoginRequest `workedin_session_secret`; never to a
// computer on another server, WP-330), so only
// the expert the platform chose can use the session, never another computer that
// knows or reports the same ID.
//
// Kept in memory only, per peer, for the session's start window; never written to
// the config and never logged.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The platform's start window for a session (RemoteSessionService.SESSION_TTL).
const LIFETIME: Duration = Duration::from_secs(10 * 60);

type Secrets = HashMap<String, (String, Instant)>;

static SECRETS: Mutex<Option<Secrets>> = Mutex::new(None);

/// The bare computer ID a connection is keyed by: without spaces or a `?key=`
/// suffix. None for an ID on another server (`id@server`): a session's secret is
/// only ever for a computer on our own server, so it is never kept for, nor
/// presented to, a computer reached through someone else's server (WP-330).
pub(crate) fn bare(peer_id: &str) -> Option<String> {
    let id: String = peer_id.chars().filter(|c| !c.is_whitespace()).collect();
    if id.contains('@') {
        return None;
    }
    let id = id.split('?').next().unwrap_or_default();
    (!id.is_empty()).then(|| id.to_owned())
}

/// Keep the secret for connecting to `peer_id`, replacing an earlier one.
pub fn remember(peer_id: &str, secret: &str) {
    let Some(peer) = bare(peer_id) else {
        return;
    };
    if secret.is_empty() {
        return;
    }
    if let Ok(mut guard) = SECRETS.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        map.retain(|_, (_, at)| at.elapsed() < LIFETIME);
        map.insert(peer, (secret.to_owned(), Instant::now()));
    }
}

/// The secret to present when connecting to `peer_id`; empty when there is none (or
/// it's past the session's start window), as for a computer with no Workedin session.
pub fn for_peer(peer_id: &str) -> String {
    let Some(peer) = bare(peer_id) else {
        return String::new();
    };
    let Ok(mut guard) = SECRETS.lock() else {
        return String::new();
    };
    let map = guard.get_or_insert_with(HashMap::new);
    match map.get(&peer) {
        Some((secret, at)) if at.elapsed() < LIFETIME => secret.clone(),
        Some(_) => {
            map.remove(&peer);
            String::new()
        }
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_kept_per_computer_and_a_new_one_replaces_it() {
        remember("100200300", "first");
        remember("100 200 300", "latest");
        remember("400500600", "other");
        assert_eq!(for_peer("100200300"), "latest");
        assert_eq!(for_peer("100200300@rs.example.test"), "");
        assert_eq!(for_peer("100200300?key=abc"), "latest");
        assert_eq!(for_peer("400500600"), "other");
        assert_eq!(for_peer("700800900"), "");
    }

    #[test]
    fn a_secret_past_the_sessions_start_window_is_gone() {
        remember("110220330", "old");
        SECRETS.lock().unwrap().as_mut().unwrap().get_mut("110220330").unwrap().1 =
            Instant::now() - LIFETIME - Duration::from_secs(1);
        assert_eq!(for_peer("110220330"), "");
        assert!(!SECRETS.lock().unwrap().as_ref().unwrap().contains_key("110220330"));
    }

    #[test]
    fn no_secret_is_kept_for_or_given_to_a_computer_on_another_server() {
        remember("140280420@evil.example.test", "s");
        remember("140280420/r@evil.example.test", "s");
        assert_eq!(for_peer("140280420"), "");
        remember("150300450", "ours");
        assert_eq!(for_peer("150300450@evil.example.test"), "");
        assert_eq!(for_peer("150300450@evil.example.test?key=k"), "");
        assert_eq!(for_peer("150300450"), "ours");
    }

    #[test]
    fn nothing_is_kept_without_an_id_or_a_secret() {
        remember("", "s");
        remember("130260390", "");
        assert_eq!(for_peer(""), "");
        assert_eq!(for_peer("130260390"), "");
    }
}
