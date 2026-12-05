//! Token buckets, one per client, held in memory by each process.
//!
//! A bucket holds [`LimitPolicy::burst_seconds`] of the allowance and refills
//! continuously. A client that
//! is refused stays refused for the refusal wait, however its bucket refills. The
//! buckets start empty at every restart: a client unseen so far starts with a full
//! bucket.

use std::{
    collections::HashMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;

use crate::{LimitPolicy, Settings};

struct Bucket {
    tokens: f64,
    updated: Instant,
    /// Until when every request is refused, after a refusal with a refusal wait.
    refused_until: Option<Instant>,
    refused: u64,
    last_refused: Option<SystemTime>,
}

impl Bucket {
    /// Whether the client can be forgotten at `now`, after `idle` without a request.
    fn idle(&self, now: Instant, idle: Duration) -> bool {
        now.saturating_duration_since(self.updated) >= idle
            && self.refused_until.is_none_or(|until| until <= now)
    }
}

/// The refusals of a client that is no longer remembered.
#[derive(Clone, Copy)]
struct Past {
    refused: u64,
    last_refused: Option<SystemTime>,
}

/// One client the limits refused, for administrators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Refused {
    /// The client key: `actor:<id>`, `address:<ip>`, or `failed:<ip>`, where an IPv6
    /// address stands for its network of [`LimitPolicy::ipv6_client_prefix_bits`].
    pub client: String,
    /// Requests refused since the process started.
    pub refused: u64,
    /// When the last one was refused, in UTC.
    pub last_refused_at: String,
}

/// Every client's bucket.
pub(crate) struct Buckets {
    /// Seconds of the allowance a bucket holds.
    burst_seconds: u32,
    /// How long a client must be idle before it may be forgotten, and how often idle
    /// clients are looked for at most.
    idle: Duration,
    /// How many clients are remembered before idle ones are looked for.
    prune_above: usize,
    /// The most clients remembered; a client forgotten past it starts again with a
    /// full bucket.
    max_clients: usize,
    /// The most refused clients the report keeps.
    max_reported: usize,
    clients: HashMap<String, Bucket>,
    /// When idle clients were last looked for.
    last_pruned: Option<Instant>,
    /// How many clients were remembered after that, at least `prune_above`.
    pruned_to: usize,
    /// The refusals of clients forgotten since, the most refused only.
    past: HashMap<String, Past>,
}

/// The most requests a bucket holds: `burst_seconds` of the allowance, at least one.
pub(crate) fn capacity(settings: &Settings, burst_seconds: u32) -> f64 {
    (f64::from(settings.requests_per_minute) * f64::from(burst_seconds) / 60.0).max(1.0)
}

fn per_second(settings: &Settings) -> f64 {
    f64::from(settings.requests_per_minute) / 60.0
}

impl Buckets {
    /// No buckets yet, kept as `policy` says.
    pub(crate) fn new(policy: &LimitPolicy) -> Buckets {
        Buckets {
            burst_seconds: policy.burst_seconds,
            idle: policy.bucket_idle,
            prune_above: policy.bucket_prune_above,
            max_clients: policy.max_clients,
            max_reported: policy.max_refused_reported,
            clients: HashMap::new(),
            last_pruned: None,
            pruned_to: 0,
            past: HashMap::new(),
        }
    }

    /// The most requests a bucket holds under `settings`.
    pub(crate) fn capacity(&self, settings: &Settings) -> f64 {
        capacity(settings, self.burst_seconds)
    }

    /// The client's bucket, refilled up to `now`.
    fn bucket(&mut self, client: &str, settings: &Settings, now: Instant) -> &mut Bucket {
        let capacity = self.capacity(settings);
        let len = self.clients.len();
        if len > self.prune_above
            && (len >= 2 * self.pruned_to
                || self
                    .last_pruned
                    .is_none_or(|last| now.saturating_duration_since(last) >= self.idle))
        {
            self.prune(now);
        }
        if self.clients.len() >= self.max_clients && !self.clients.contains_key(client) {
            self.evict();
        }
        let bucket = self.clients.entry(client.to_owned()).or_insert(Bucket {
            tokens: capacity,
            updated: now,
            refused_until: None,
            refused: 0,
            last_refused: None,
        });
        let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * per_second(settings)).min(capacity);
        bucket.updated = now;
        bucket
    }

    /// Forgets the clients idle at `now`.
    fn prune(&mut self, now: Instant) {
        let idle: Vec<String> = self
            .clients
            .iter()
            .filter(|(_, bucket)| bucket.idle(now, self.idle))
            .map(|(client, _)| client.clone())
            .collect();
        self.forget(idle);
        self.last_pruned = Some(now);
        self.pruned_to = self.clients.len().max(self.prune_above);
    }

    /// Forgets the half of the clients idle longest.
    fn evict(&mut self) {
        let mut clients: Vec<(Instant, String)> = self
            .clients
            .iter()
            .map(|(client, bucket)| (bucket.updated, client.clone()))
            .collect();
        clients.sort_unstable();
        clients.truncate(clients.len() / 2);
        tracing::warn!(
            forgotten = clients.len(),
            "the request limits remember too many clients; forgot those idle longest"
        );
        self.forget(clients.into_iter().map(|(_, client)| client).collect());
        self.pruned_to = self.clients.len().max(self.prune_above);
    }

    /// Removes `clients`, keeping the refusals of the most refused for the report.
    fn forget(&mut self, clients: Vec<String>) {
        for client in clients {
            let Some(bucket) = self.clients.remove(&client) else {
                continue;
            };
            if bucket.refused == 0 {
                continue;
            }
            let past = self.past.entry(client).or_insert(Past {
                refused: 0,
                last_refused: None,
            });
            past.refused += bucket.refused;
            past.last_refused = past.last_refused.max(bucket.last_refused);
        }
        if self.past.len() > self.max_reported {
            let mut past: Vec<(String, Past)> = self.past.drain().collect();
            past.sort_unstable_by(|a, b| b.1.refused.cmp(&a.1.refused).then(a.0.cmp(&b.0)));
            past.truncate(self.max_reported);
            self.past = past.into_iter().collect();
        }
    }

    /// Admits one request of `client`, taking a token when `take` is set, or answers how
    /// long until the client may send again. Without `take` the bucket is only looked
    /// at: the request is refused when it is empty or waiting out a refusal.
    pub(crate) fn admit(
        &mut self,
        client: &str,
        settings: &Settings,
        now: Instant,
        take: bool,
    ) -> Result<(), Duration> {
        let rate = per_second(settings);
        let bucket = self.bucket(client, settings, now);
        let waiting = bucket.refused_until.filter(|until| *until > now);
        if waiting.is_none() && bucket.tokens >= 1.0 {
            if take {
                bucket.tokens -= 1.0;
            }
            return Ok(());
        }
        bucket.refused += 1;
        bucket.last_refused = Some(SystemTime::now());
        let refill = Duration::from_secs_f64((1.0 - bucket.tokens).max(0.0) / rate);
        let wait = match waiting {
            Some(until) => until - now,
            None => {
                let penalty = Duration::from_secs(u64::from(settings.refusal_wait_seconds));
                if !penalty.is_zero() {
                    bucket.refused_until = Some(now + penalty);
                }
                penalty
            }
        };
        Err(wait.max(refill))
    }

    /// Takes a token from `client` without refusing anything, down to an empty bucket.
    pub(crate) fn charge(&mut self, client: &str, settings: &Settings, now: Instant) {
        let bucket = self.bucket(client, settings, now);
        bucket.tokens = (bucket.tokens - 1.0).max(0.0);
    }

    /// The clients refused most so far, at most [`LimitPolicy::max_refused_reported`],
    /// most refused first.
    pub(crate) fn refused(&self) -> Vec<Refused> {
        let mut totals: HashMap<&str, Past> = self
            .past
            .iter()
            .map(|(client, past)| (client.as_str(), *past))
            .collect();
        for (client, bucket) in &self.clients {
            if bucket.refused == 0 {
                continue;
            }
            let total = totals.entry(client.as_str()).or_insert(Past {
                refused: 0,
                last_refused: None,
            });
            total.refused += bucket.refused;
            total.last_refused = total.last_refused.max(bucket.last_refused);
        }
        let mut rows: Vec<Refused> = totals
            .into_iter()
            .map(|(client, total)| Refused {
                client: client.to_owned(),
                refused: total.refused,
                last_refused_at: total.last_refused.map(utc).unwrap_or_default(),
            })
            .collect();
        rows.sort_by(|a, b| b.refused.cmp(&a.refused).then(a.client.cmp(&b.client)));
        rows.truncate(self.max_reported);
        rows
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.clients.len()
    }
}

/// The seconds a refused client is told to wait: the wait rounded down, plus one.
pub(crate) fn retry_after(wait: Duration) -> u64 {
    wait.as_secs() + 1
}

/// A time as `YYYY-MM-DDTHH:MM:SS.mmmZ` in UTC, as the hardened core's other reports
/// write times.
pub(crate) fn utc(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since.as_secs();
    let millis = since.subsec_millis();
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Days since 1970-01-01 to a civil date, by the well-known era arithmetic of the
    // proleptic Gregorian calendar.
    let days = i64::try_from(days).unwrap_or_default() + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Protection;

    fn settings(requests_per_minute: u32, refusal_wait_seconds: u32) -> Settings {
        Settings {
            protection: Protection::On,
            requests_per_minute,
            request_timeout_seconds: 1,
            refusal_wait_seconds,
        }
    }

    fn policy() -> LimitPolicy {
        LimitPolicy::for_tests()
    }

    fn buckets() -> Buckets {
        Buckets::new(&policy())
    }

    #[test]
    fn a_bucket_holds_the_burst_seconds_of_the_allowance() {
        assert_eq!(capacity(&settings(900, 0), 15), 225.0);
        assert_eq!(capacity(&settings(60, 0), 7), 7.0);
        // Never less than one request.
        assert_eq!(capacity(&settings(1, 0), 15), 1.0);
        assert_eq!(capacity(&settings(4, 0), 15), 1.0);
        assert_eq!(
            buckets().capacity(&settings(60, 0)),
            f64::from(policy().burst_seconds)
        );
    }

    #[test]
    fn a_burst_passes_and_the_next_request_waits_for_the_refill() {
        let limits = settings(60, 0);
        let burst_seconds = policy().burst_seconds;
        let mut buckets = buckets();
        let start = Instant::now();
        for _ in 0..burst_seconds {
            assert_eq!(buckets.admit("actor:ann", &limits, start, true), Ok(()));
        }
        // One token a second.
        let wait = buckets
            .admit("actor:ann", &limits, start, true)
            .unwrap_err();
        assert_eq!(wait, Duration::from_secs(1));
        assert_eq!(retry_after(wait), 2);
        let half = start + Duration::from_millis(500);
        let wait = buckets.admit("actor:ann", &limits, half, true).unwrap_err();
        assert_eq!(wait, Duration::from_millis(500));
        assert_eq!(retry_after(wait), 1);
        // After a second there is one token again, and only one.
        let later = start + Duration::from_secs(1);
        assert_eq!(buckets.admit("actor:ann", &limits, later, true), Ok(()));
        assert!(buckets.admit("actor:ann", &limits, later, true).is_err());
        // Refilling stops at the capacity.
        let much_later = start + Duration::from_secs(1800);
        for _ in 0..burst_seconds {
            assert_eq!(
                buckets.admit("actor:ann", &limits, much_later, true),
                Ok(())
            );
        }
        assert!(
            buckets
                .admit("actor:ann", &limits, much_later, true)
                .is_err()
        );
        // Another client has its own bucket.
        assert_eq!(
            buckets.admit("actor:ben", &limits, much_later, true),
            Ok(())
        );
    }

    #[test]
    fn a_refused_client_waits_out_the_refusal_wait() {
        let limits = settings(60, 30);
        let mut buckets = buckets();
        let start = Instant::now();
        for _ in 0..policy().burst_seconds {
            buckets
                .admit("address:10.0.0.1", &limits, start, true)
                .unwrap();
        }
        let wait = buckets
            .admit("address:10.0.0.1", &limits, start, true)
            .unwrap_err();
        assert_eq!(wait, Duration::from_secs(30));
        assert_eq!(retry_after(wait), 31);
        // The bucket refills, but the client stays refused until the wait is over, and
        // a refusal during the wait does not extend it.
        let later = start + Duration::from_secs(20);
        let wait = buckets
            .admit("address:10.0.0.1", &limits, later, true)
            .unwrap_err();
        assert_eq!(wait, Duration::from_secs(10));
        let after = start + Duration::from_secs(30);
        assert_eq!(
            buckets.admit("address:10.0.0.1", &limits, after, true),
            Ok(())
        );
        let refused = buckets.refused();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].client, "address:10.0.0.1");
        assert_eq!(refused[0].refused, 2);
    }

    #[test]
    fn looking_at_a_bucket_takes_nothing_and_charging_refuses_nothing() {
        let limits = settings(4, 0);
        let mut buckets = buckets();
        let now = Instant::now();
        for _ in 0..5 {
            assert_eq!(
                buckets.admit("failed:10.0.0.1", &limits, now, false),
                Ok(())
            );
        }
        buckets.charge("failed:10.0.0.1", &limits, now);
        buckets.charge("failed:10.0.0.1", &limits, now);
        assert!(buckets.refused().is_empty());
        let wait = buckets
            .admit("failed:10.0.0.1", &limits, now, false)
            .unwrap_err();
        // Four requests a minute: one token every fifteen seconds.
        assert_eq!(wait, Duration::from_secs(15));
    }

    #[test]
    fn idle_clients_are_forgotten_and_their_refusals_kept_for_the_report() {
        let limits = settings(4, 1800);
        let (prune_above, idle_after) = (policy().bucket_prune_above, policy().bucket_idle);
        let mut buckets = buckets();
        let start = Instant::now();
        buckets
            .admit("actor:refused", &limits, start, true)
            .unwrap();
        buckets
            .admit("actor:refused", &limits, start, true)
            .unwrap_err();
        for index in 0..=prune_above {
            buckets
                .admit(&format!("actor:{index}"), &limits, start, true)
                .unwrap();
        }
        assert_eq!(buckets.len(), prune_above + 2);
        // A client waiting out its refusal is remembered, however idle.
        let idle = start + idle_after;
        buckets.admit("actor:new", &limits, idle, true).unwrap();
        assert_eq!(buckets.len(), 2);
        assert!(buckets.clients.contains_key("actor:refused"));
        // Once the wait is over it is forgotten too, but its refusals stay reported.
        for index in 0..=prune_above {
            buckets
                .admit(&format!("actor:again-{index}"), &limits, idle, true)
                .unwrap();
        }
        let after = start + Duration::from_secs(1800) + idle_after;
        buckets.admit("actor:last", &limits, after, true).unwrap();
        assert_eq!(buckets.len(), 1);
        let refused = buckets.refused();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].client, "actor:refused");
        assert_eq!(refused[0].refused, 1);
        // Coming back adds to the count.
        let back = after + Duration::from_secs(1);
        buckets.admit("actor:refused", &limits, back, true).unwrap();
        buckets
            .admit("actor:refused", &limits, back, true)
            .unwrap_err();
        assert_eq!(buckets.refused()[0].refused, 2);
    }

    #[test]
    fn idle_clients_are_looked_for_at_most_once_an_idle_time() {
        let limits = settings(4, 0);
        let (prune_above, idle_after) = (policy().bucket_prune_above, policy().bucket_idle);
        let mut buckets = buckets();
        let start = Instant::now();
        for index in 0..=prune_above {
            buckets
                .admit(&format!("actor:{index}"), &limits, start, true)
                .unwrap();
        }
        let idle = start + idle_after;
        buckets.admit("actor:a", &limits, idle, true).unwrap();
        assert_eq!(buckets.len(), 1);
        assert_eq!(buckets.last_pruned, Some(idle));
        for index in 0..=prune_above {
            buckets
                .admit(&format!("actor:b-{index}"), &limits, idle, true)
                .unwrap();
        }
        // Past the threshold, but the last look was a moment ago and the count has not
        // doubled since: nothing is scanned.
        let soon = idle + idle_after;
        buckets.admit("actor:c", &limits, soon, true).unwrap();
        assert_eq!(buckets.last_pruned, Some(soon));
        assert_eq!(buckets.len(), 1);
        for index in 0..=prune_above {
            buckets
                .admit(&format!("actor:d-{index}"), &limits, soon, true)
                .unwrap();
        }
        let moment = soon + Duration::from_secs(1);
        buckets.admit("actor:e", &limits, moment, true).unwrap();
        assert_eq!(buckets.last_pruned, Some(soon));
        assert_eq!(buckets.len(), prune_above + 3);
        let later = soon + idle_after;
        buckets.admit("actor:f", &limits, later, true).unwrap();
        assert_eq!(buckets.last_pruned, Some(later));
    }

    #[test]
    fn the_number_of_clients_is_capped() {
        let limits = settings(4, 0);
        let max_clients = policy().max_clients;
        let mut buckets = buckets();
        let start = Instant::now();
        for index in 0..max_clients {
            let now = start + Duration::from_millis(index as u64);
            buckets
                .admit(&format!("address:{index}"), &limits, now, true)
                .unwrap();
        }
        assert_eq!(buckets.len(), max_clients);
        let now = start + Duration::from_secs(200);
        buckets.admit("address:new", &limits, now, true).unwrap();
        assert_eq!(buckets.len(), max_clients / 2 + 1);
        // The clients idle longest went first.
        assert!(!buckets.clients.contains_key("address:0"));
        assert!(
            buckets
                .clients
                .contains_key(&format!("address:{}", max_clients - 1))
        );
    }

    #[test]
    fn the_report_keeps_the_most_refused() {
        let limits = settings(4, 0);
        let report_limit = policy().max_refused_reported;
        let mut buckets = buckets();
        let now = Instant::now();
        for index in 0..report_limit + 20 {
            let client = format!("address:{index:03}");
            buckets.admit(&client, &limits, now, true).unwrap();
            for _ in 0..=index {
                buckets.admit(&client, &limits, now, true).unwrap_err();
            }
        }
        let refused = buckets.refused();
        assert_eq!(refused.len(), report_limit);
        assert_eq!(
            refused[0].client,
            format!("address:{:03}", report_limit + 19)
        );
        buckets.forget(buckets.clients.keys().cloned().collect());
        assert_eq!(buckets.past.len(), report_limit);
        assert_eq!(buckets.refused()[0].refused, (report_limit + 20) as u64);
    }

    #[test]
    fn times_are_written_in_utc() {
        assert_eq!(utc(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let time = UNIX_EPOCH + Duration::from_millis(1_709_210_096_789);
        assert_eq!(utc(time), "2024-02-29T12:34:56.789Z");
    }
}
