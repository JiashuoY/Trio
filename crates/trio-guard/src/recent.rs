//! Credentials that authenticated recently, so a good credential passes even when its
//! client address has used up its failed credentials.
//!
//! Behind a shared address, such as a network gateway, forged cookies sent by one
//! client would otherwise refuse everyone else's valid credentials. Only keyed
//! fingerprints of the credentials are kept, in memory, per process.

use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    time::{Duration, Instant},
};

use axum::http::{HeaderMap, header};
use trio_core::{SESSION_COOKIE, cookie};

/// A credential's fingerprint: a keyed hash, so the credential cannot be read back and
/// a client cannot aim at another credential's fingerprint.
pub(crate) type Fingerprint = u64;

pub(crate) struct Recent {
    key: RandomState,
    /// How long a credential counts as recently authenticated.
    window: Duration,
    /// The most credentials remembered.
    max_remembered: usize,
    seen: HashMap<Fingerprint, Instant>,
}

impl Recent {
    /// Nothing remembered yet; credentials count for `window` and at most
    /// `max_remembered` are kept.
    pub(crate) fn new(window: Duration, max_remembered: usize) -> Self {
        Self {
            key: RandomState::new(),
            window,
            max_remembered,
            seen: HashMap::new(),
        }
    }

    /// The fingerprint of the credential a request carries, as authentication reads
    /// it: the `Authorization` header, or else the session cookie.
    pub(crate) fn fingerprint(&self, headers: &HeaderMap) -> Option<Fingerprint> {
        if let Some(authorization) = headers.get(header::AUTHORIZATION) {
            return Some(self.key.hash_one((0_u8, authorization.as_bytes())));
        }
        cookie(headers, SESSION_COOKIE).map(|token| self.key.hash_one((1_u8, token.as_bytes())))
    }

    /// Whether the credential authenticated within the window of `now`.
    pub(crate) fn contains(&self, fingerprint: Fingerprint, now: Instant) -> bool {
        self.seen
            .get(&fingerprint)
            .is_some_and(|last| now.saturating_duration_since(*last) < self.window)
    }

    /// Remembers that the credential authenticated at `now`.
    pub(crate) fn remember(&mut self, fingerprint: Fingerprint, now: Instant) {
        if self.seen.len() >= self.max_remembered && !self.seen.contains_key(&fingerprint) {
            let window = self.window;
            self.seen
                .retain(|_, last| now.saturating_duration_since(*last) < window);
            if self.seen.len() >= self.max_remembered {
                // Forget the half used longest ago.
                let mut times: Vec<Instant> = self.seen.values().copied().collect();
                let middle = times.len() / 2;
                let (_, cutoff, _) = times.select_nth_unstable(middle);
                let cutoff = *cutoff;
                self.seen.retain(|_, last| *last >= cutoff);
            }
        }
        self.seen.insert(fingerprint, now);
    }

    /// Forgets a credential that was just refused.
    pub(crate) fn forget(&mut self, fingerprint: Fingerprint) {
        self.seen.remove(&fingerprint);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.len()
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;
    use crate::LimitPolicy;

    /// A store of recent credentials as the made-up test policy has it, with its window
    /// and the most it remembers.
    fn recent() -> (Recent, Duration, usize) {
        let policy = LimitPolicy::for_tests();
        let (window, max) = (policy.recent_authentication, policy.max_recent_credentials);
        (Recent::new(window, max), window, max)
    }

    fn headers(name: header::HeaderName, value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(name, HeaderValue::from_static(value));
        headers
    }

    #[test]
    fn credentials_are_remembered_for_a_while() {
        let (mut recent, window, _) = recent();
        let start = Instant::now();
        let session = recent
            .fingerprint(&headers(header::COOKIE, "a=1; trio_session=token"))
            .unwrap();
        let bearer = recent
            .fingerprint(&headers(header::AUTHORIZATION, "Bearer token"))
            .unwrap();
        assert_ne!(session, bearer);
        assert_eq!(recent.fingerprint(&HeaderMap::new()), None);
        assert!(!recent.contains(session, start));
        recent.remember(session, start);
        assert!(recent.contains(session, start + window - Duration::from_secs(1)));
        assert!(!recent.contains(session, start + window));
        assert!(!recent.contains(bearer, start));
        recent.forget(session);
        assert!(!recent.contains(session, start));
    }

    #[test]
    fn the_number_remembered_is_capped() {
        let (mut recent, _, max_remembered) = recent();
        let start = Instant::now();
        for index in 0..max_remembered as u64 {
            recent.remember(index, start + Duration::from_millis(index));
        }
        let now = start + Duration::from_secs(60);
        recent.remember(u64::MAX, now);
        assert!(recent.len() <= max_remembered.div_ceil(2) + 1);
        assert!(recent.contains(u64::MAX, now));
        assert!(recent.contains(max_remembered as u64 - 1, now));
        assert!(!recent.contains(0, now));
    }
}
