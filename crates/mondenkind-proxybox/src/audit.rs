//! The audit trail from ProxyBox's side: events written as they happen (decisions and
//! definitions, through `state.rs`), and frequent ones counted here, per environment, subject
//! and hour, and written to the store now and then: secrets put into requests, tokens issued.
//! A count not yet written is lost if ProxyBox stops abruptly; at most a minute's.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use mondenkind_core::EnvironmentId;
use mondenkind_store::{CountKey, Store};
use tracing::{error, info};

/// How often the counts go to the store.
pub const FLUSH_EVERY: Duration = Duration::from_secs(60);

/// Seen so far of one counted event in one hour.
#[derive(Clone, Copy, Debug)]
struct Seen {
    count: u64,
    first: Timestamp,
    last: Timestamp,
}

/// Counts of frequent events, waiting to be written.
pub struct Audit {
    store: Arc<Store>,
    counts: Mutex<BTreeMap<(CountKey, i64), Seen>>,
}

impl std::fmt::Debug for Audit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Audit").finish_non_exhaustive()
    }
}

impl Audit {
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            counts: Mutex::new(BTreeMap::new()),
        }
    }

    /// One sighting of `kind` about `subject` in `environment` at `at`; `detail` is part of
    /// what is counted (the host a secret went to), so it holds what tells uses apart and
    /// nothing that changes each time.
    pub fn count(
        &self,
        kind: &str,
        environment: &EnvironmentId,
        subject: &str,
        detail: serde_json::Value,
        at: Timestamp,
    ) {
        let key = CountKey {
            kind: kind.to_owned(),
            environment: environment.to_string(),
            subject: subject.to_owned(),
            detail: detail.to_string(),
        };
        let ms = at.as_millisecond();
        let hour = ms - ms.rem_euclid(3_600_000);
        let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        counts
            .entry((key, hour))
            .and_modify(|seen| {
                seen.count += 1;
                seen.first = seen.first.min(at);
                seen.last = seen.last.max(at);
            })
            .or_insert(Seen {
                count: 1,
                first: at,
                last: at,
            });
    }

    /// A secret put into a request to `host`.
    pub fn secret_injected(&self, environment: &EnvironmentId, secret: &str, host: &str) {
        self.count(
            "secret.injected",
            environment,
            secret,
            serde_json::json!({ "host": host }),
            Timestamp::now(),
        );
    }

    /// A login signed with an SSH key: `to` is `user@host:port`; `proved` says whether the
    /// client showed which server it talks to.
    pub fn ssh_signed(&self, environment: &EnvironmentId, secret: &str, to: &str, proved: bool) {
        self.count(
            "ssh.signed",
            environment,
            secret,
            serde_json::json!({ "to": to, "server_proved": proved }),
            Timestamp::now(),
        );
    }

    /// A token issued: `what` is `jwt:<audience>` or `gcp:<role>`; `how` says where it went
    /// (`api`, or the host it was put into a request for).
    pub fn token_issued(&self, environment: &EnvironmentId, what: &str, how: &str) {
        self.count(
            "token.issued",
            environment,
            what,
            serde_json::json!({ "to": how }),
            Timestamp::now(),
        );
    }

    /// Writes the counts so far; on a failure they wait for the next time.
    pub fn flush(&self) -> Result<(), mondenkind_store::StoreError> {
        let taken = std::mem::take(&mut *self.counts.lock().unwrap_or_else(|p| p.into_inner()));
        if taken.is_empty() {
            return Ok(());
        }
        let rows: Vec<_> = taken
            .iter()
            .map(|((key, _), seen)| (key.clone(), seen.count, seen.first, seen.last))
            .collect();
        if let Err(error) = self.store.add_audit_counts(&rows) {
            let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
            for (key, seen) in taken {
                counts
                    .entry(key)
                    .and_modify(|now| {
                        now.count += seen.count;
                        now.first = now.first.min(seen.first);
                        now.last = now.last.max(seen.last);
                    })
                    .or_insert(seen);
            }
            return Err(error);
        }
        Ok(())
    }

    /// Writes the counts every [`FLUSH_EVERY`], and forgets the trail older than `retention`
    /// once a day. Runs until the task is dropped.
    pub async fn run(self: Arc<Self>, retention: Option<jiff::SignedDuration>) {
        let mut ticks = tokio::time::interval(FLUSH_EVERY);
        let mut last_prune: Option<Timestamp> = None;
        loop {
            ticks.tick().await;
            if let Err(error) = self.flush() {
                error!(%error, "could not write the audit trail's counts; kept for the next try");
            }
            let now = Timestamp::now();
            let due = last_prune.is_none_or(|at| now.duration_since(at).as_secs() >= 86_400);
            if let (Some(retention), true) = (retention, due) {
                last_prune = Some(now);
                match self.store.prune_audit(now - retention) {
                    Ok(0) => {}
                    Ok(gone) => info!(gone, "forgot the audit trail past its retention"),
                    Err(error) => error!(%error, "could not prune the audit trail"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sightings_are_counted_per_hour_and_written_at_once() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let audit = Audit::new(store.clone());
        let dev = EnvironmentId::new("dev").unwrap();
        let at = |t: &str| t.parse::<Timestamp>().unwrap();
        let host = || serde_json::json!({ "host": "api.github.com" });
        for t in [
            "2026-11-10T09:10:00Z",
            "2026-11-10T09:59:00Z",
            "2026-11-10T09:30:00Z",
        ] {
            audit.count("secret.injected", &dev, "user:alice/github", host(), at(t));
        }
        audit.count(
            "secret.injected",
            &dev,
            "user:alice/github",
            host(),
            at("2026-11-10T10:00:00Z"),
        );
        audit.flush().unwrap();
        // Nothing waits after a flush; another flush adds nothing.
        audit.flush().unwrap();
        let trail = store.audit_since(at("2026-11-10T00:00:00Z"), None).unwrap();
        let counts: Vec<(u64, Timestamp, Option<Timestamp>)> =
            trail.iter().map(|e| (e.count, e.at, e.last_at)).collect();
        assert_eq!(
            counts,
            [
                (
                    3,
                    at("2026-11-10T09:10:00Z"),
                    Some(at("2026-11-10T09:59:00Z"))
                ),
                (
                    1,
                    at("2026-11-10T10:00:00Z"),
                    Some(at("2026-11-10T10:00:00Z"))
                ),
            ]
        );
        // More of the same hour later: added to its row.
        audit.count(
            "secret.injected",
            &dev,
            "user:alice/github",
            host(),
            at("2026-11-10T09:45:00Z"),
        );
        audit.flush().unwrap();
        let trail = store.audit_since(at("2026-11-10T00:00:00Z"), None).unwrap();
        assert_eq!(trail[0].count, 4);
        assert_eq!(trail.len(), 2);

        // The same secret to another host in that hour is a row of its own, kept apart in
        // memory and in the store alike.
        audit.count(
            "secret.injected",
            &dev,
            "user:alice/github",
            serde_json::json!({ "host": "uploads.github.com" }),
            at("2026-11-10T09:20:00Z"),
        );
        audit.flush().unwrap();
        audit.count(
            "secret.injected",
            &dev,
            "user:alice/github",
            host(),
            at("2026-11-10T09:21:00Z"),
        );
        audit.flush().unwrap();
        let trail = store.audit_since(at("2026-11-10T00:00:00Z"), None).unwrap();
        let hosts: Vec<(String, u64)> = trail
            .iter()
            .filter(|e| e.at < at("2026-11-10T10:00:00Z"))
            .map(|e| (e.detail["host"].as_str().unwrap().to_owned(), e.count))
            .collect();
        assert_eq!(
            hosts,
            [
                ("api.github.com".to_owned(), 5),
                ("uploads.github.com".to_owned(), 1)
            ]
        );
    }
}
