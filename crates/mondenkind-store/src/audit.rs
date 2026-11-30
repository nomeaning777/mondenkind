//! The audit trail: what was decided, applied, handed out and used, by whom and through what.
//!
//! Events of their own live in `audit_events`: definitions applied, secrets put into requests,
//! tokens issued. What the store kept before it had a trail, requests' history and secrets
//! read, stays where it is and is read together with them. Frequent events are counted, one
//! row per kind, environment, subject, detail and hour (`bucket`), rather than one row each:
//! a secret sent to two hosts in an hour is two rows.

use jiff::Timestamp;
use rusqlite::{Connection, params};

use crate::{StoreError, corrupt};

/// Through what an event came about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Via {
    /// An environment, over its API (a request submitted, a secret read).
    Environment,
    /// Slack, as the person Slack says clicked.
    Slack,
    /// Matrix, as the person the homeserver says reacted or replied.
    Matrix,
    /// The user API on the tailnet, as the person the tailnet says the device is.
    Tailnet,
    /// The admin API with a person's own token: the actor is that person.
    AdminApi,
    /// The admin API with the operator's token, shared by its holders: a decision's actor is
    /// the `by` the caller gave, which nothing checks.
    AdminOperator,
    /// ProxyBox itself at start (`run --apply`, `apply --offline`).
    Startup,
    /// ProxyBox itself, on its own (expiry, a request put into an environment's traffic).
    System,
}

impl Via {
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Environment => "environment",
            Via::Slack => "slack",
            Via::Matrix => "matrix",
            Via::Tailnet => "tailnet",
            Via::AdminApi => "admin-api",
            Via::AdminOperator => "admin-operator",
            Via::Startup => "startup",
            Via::System => "system",
        }
    }
}

/// One event of the trail, or a count of the same event within an hour.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AuditEvent {
    /// When it happened; for a count, the first time in its hour.
    pub at: Timestamp,
    /// `request.approved`, `definitions.applied`, `secret.read`, `secret.injected`,
    /// `token.issued`, ...
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// Who acted, when a person did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Through what (`Via`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// What it was about: a request, a secret, an audience, a set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// The rest, as the kind has it.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub detail: serde_json::Value,
    /// How many times, for a counted event; 1 otherwise.
    pub count: u64,
    /// For a count, the last time in its hour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_at: Option<Timestamp>,
}

impl AuditEvent {
    /// An event of `kind` at `at`, with nothing else said yet.
    pub fn new(kind: impl Into<String>, at: Timestamp) -> Self {
        Self {
            at,
            kind: kind.into(),
            environment: None,
            actor: None,
            via: None,
            subject: None,
            detail: serde_json::Value::Null,
            count: 1,
            last_at: None,
        }
    }

    pub fn environment(mut self, environment: impl ToString) -> Self {
        self.environment = Some(environment.to_string());
        self
    }

    pub fn actor(mut self, actor: impl ToString) -> Self {
        self.actor = Some(actor.to_string());
        self
    }

    pub fn via(mut self, via: Via) -> Self {
        self.via = Some(via.as_str().to_owned());
        self
    }

    pub fn subject(mut self, subject: impl ToString) -> Self {
        self.subject = Some(subject.to_string());
        self
    }

    pub fn detail(mut self, detail: serde_json::Value) -> Self {
        self.detail = detail;
        self
    }

    /// The time it was last seen: `last_at` for a count, `at` otherwise.
    pub fn latest(&self) -> Timestamp {
        self.last_at.unwrap_or(self.at)
    }
}

/// A frequent event, counted per hour: what [`add_counts`] takes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CountKey {
    pub kind: String,
    pub environment: String,
    pub subject: String,
    /// Part of what is counted: the host a secret went to, where a token went.
    pub detail: String,
}

pub(crate) fn record(connection: &Connection, event: &AuditEvent) -> Result<(), StoreError> {
    connection.execute(
        "INSERT INTO audit_events (at_ms, kind, environment_id, actor, via, subject, detail, count, last_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            event.at.as_millisecond(),
            event.kind,
            event.environment,
            event.actor,
            event.via,
            event.subject,
            event.detail.to_string(),
            event.count as i64,
            event.last_at.map(|t| t.as_millisecond()),
        ],
    )?;
    Ok(())
}

/// The hour `at` falls in, as its first millisecond.
fn bucket(at: Timestamp) -> i64 {
    let ms = at.as_millisecond();
    ms - ms.rem_euclid(3_600_000)
}

/// Adds `count` sightings between `first` and `last` to the hour's row of `key`.
pub(crate) fn add_count(
    connection: &Connection,
    key: &CountKey,
    count: u64,
    first: Timestamp,
    last: Timestamp,
) -> Result<(), StoreError> {
    connection.execute(
        "INSERT INTO audit_events (at_ms, kind, environment_id, subject, detail, count, last_ms, bucket, via)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'system')
         ON CONFLICT (kind, environment_id, subject, detail, bucket) WHERE bucket IS NOT NULL
         DO UPDATE SET count = count + excluded.count, last_ms = max(last_ms, excluded.last_ms),
                       at_ms = min(at_ms, excluded.at_ms)",
        params![
            first.as_millisecond(),
            key.kind,
            key.environment,
            key.subject,
            key.detail,
            count as i64,
            last.as_millisecond(),
            bucket(first),
        ],
    )?;
    Ok(())
}

fn millis(table: &'static str, ms: i64) -> Result<Timestamp, StoreError> {
    Timestamp::from_millisecond(ms).map_err(|e| corrupt(table, format!("time {ms}: {e}")))
}

/// The trail since `since`, oldest first, for one environment or all: the events of its own,
/// the requests' history and the secrets read.
pub(crate) fn since(
    connection: &Connection,
    since: Timestamp,
    environment: Option<&str>,
) -> Result<Vec<AuditEvent>, StoreError> {
    let mut events = Vec::new();
    let mut statement = connection.prepare(
        "SELECT at_ms, kind, environment_id, actor, via, subject, detail, count, last_ms
         FROM audit_events
         WHERE coalesce(last_ms, at_ms) >= ?1 AND (?2 IS NULL OR environment_id = ?2)",
    )?;
    let rows = statement.query_map(params![since.as_millisecond(), environment], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, Option<String>>(3)?,
            row.get::<_, Option<String>>(4)?,
            row.get::<_, Option<String>>(5)?,
            row.get::<_, String>(6)?,
            row.get::<_, i64>(7)?,
            row.get::<_, Option<i64>>(8)?,
        ))
    })?;
    for row in rows {
        let (at, kind, environment, actor, via, subject, detail, count, last) = row?;
        events.push(AuditEvent {
            at: millis("audit_events", at)?,
            kind,
            environment,
            actor,
            via,
            subject,
            detail: serde_json::from_str(&detail)
                .map_err(|e| corrupt("audit_events", format!("detail: {e}")))?,
            count: count.max(0) as u64,
            last_at: last.map(|ms| millis("audit_events", ms)).transpose()?,
        });
    }
    // Requests' history, which keeps its own times as text.
    let mut statement = connection.prepare(
        "SELECT e.kind, e.recorded_at, e.actor, e.via, e.detail, e.request_id, r.environment_id
         FROM request_events e JOIN requests r ON r.id = e.request_id
         WHERE (?1 IS NULL OR r.environment_id = ?1)",
    )?;
    let rows = statement.query_map(params![environment], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, Option<String>>(3)?,
            row.get::<_, Option<String>>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, String>(6)?,
        ))
    })?;
    for row in rows {
        let (kind, at, actor, via, detail, request, environment) = row?;
        let at = crate::requests::timestamp("request_events", &at)?;
        if at < since {
            continue;
        }
        events.push(AuditEvent {
            at,
            kind: format!("request.{kind}"),
            environment: Some(environment),
            actor,
            via,
            subject: Some(request),
            detail: detail.map_or(
                serde_json::Value::Null,
                |d| serde_json::json!({ "detail": d }),
            ),
            count: 1,
            last_at: None,
        });
    }
    let mut statement = connection.prepare(
        "SELECT environment_id, secret, recorded_at FROM secret_events
         WHERE (?1 IS NULL OR environment_id = ?1)",
    )?;
    let rows = statement.query_map(params![environment], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    })?;
    for row in rows {
        let (environment, secret, at) = row?;
        let at = crate::requests::timestamp("secret_events", &at)?;
        if at < since {
            continue;
        }
        events.push(
            AuditEvent::new("secret.read", at)
                .environment(environment)
                .via(Via::Environment)
                .subject(secret),
        );
    }
    events.sort_by_key(|event| event.at);
    Ok(events)
}

/// Forgets the events of the trail last seen before `before`: its own and the secrets read.
/// Requests keep their history, which their own records need. How many went.
pub(crate) fn prune(connection: &Connection, before: Timestamp) -> Result<usize, StoreError> {
    let mut gone = connection.execute(
        "DELETE FROM audit_events WHERE coalesce(last_ms, at_ms) < ?1",
        params![before.as_millisecond()],
    )?;
    let mut statement = connection.prepare("SELECT seq, recorded_at FROM secret_events")?;
    let old: Vec<i64> = statement
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?
        .filter_map(Result::ok)
        .filter(|(_, at)| at.parse::<Timestamp>().is_ok_and(|at| at < before))
        .map(|(seq, _)| seq)
        .collect();
    for seq in old {
        gone += connection.execute("DELETE FROM secret_events WHERE seq = ?1", params![seq])?;
    }
    Ok(gone)
}

#[cfg(test)]
mod tests {
    use mondenkind_core::{
        EnvironmentId, PermissionRequest, PermissionSetId, RequestId, RequestedItem, UserId,
    };

    use super::*;
    use crate::Store;

    fn at(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn key(environment: &str, subject: &str) -> CountKey {
        CountKey {
            kind: "secret.injected".into(),
            environment: environment.into(),
            subject: subject.into(),
            detail: r#"{"host":"api.github.com"}"#.into(),
        }
    }

    #[test]
    fn the_trail_reads_its_events_the_requests_and_the_secrets_read_together() {
        let store = Store::open_in_memory().unwrap();
        let dev = EnvironmentId::new("dev").unwrap();
        // A request submitted from the environment, approved over Slack.
        let mut request = PermissionRequest::new(
            RequestId::new("r1").unwrap(),
            dev.clone(),
            vec![RequestedItem::Set(PermissionSetId::new("rust").unwrap())],
            "cargo build",
            None,
            at("2026-11-10T09:00:00Z"),
        )
        .unwrap();
        store
            .record_request_via(&request, at("2026-11-10T09:00:00Z"), Some(Via::Environment))
            .unwrap();
        request
            .approve(
                UserId::new("alice").unwrap(),
                at("2026-11-10T09:05:00Z"),
                None,
            )
            .unwrap();
        store
            .record_request_via(&request, at("2026-11-10T09:05:00Z"), Some(Via::Slack))
            .unwrap();
        // Definitions applied, a secret read, and injections counted within an hour.
        store
            .record_audit(
                &AuditEvent::new("definitions.applied", at("2026-11-10T08:00:00Z"))
                    .via(Via::Startup)
                    .detail(serde_json::json!({ "permission_sets": 3 })),
            )
            .unwrap();
        store
            .record_secret_read(
                &dev,
                &"user:alice/token".parse().unwrap(),
                at("2026-11-10T09:12:00Z"),
            )
            .unwrap();
        store
            .add_audit_counts(&[(
                key("dev", "user:alice/github"),
                3,
                at("2026-11-10T09:20:00Z"),
                at("2026-11-10T09:30:00Z"),
            )])
            .unwrap();
        store
            .add_audit_counts(&[
                (
                    key("dev", "user:alice/github"),
                    2,
                    at("2026-11-10T09:10:00Z"),
                    at("2026-11-10T09:50:00Z"),
                ),
                // The next hour is a row of its own; another environment too.
                (
                    key("dev", "user:alice/github"),
                    1,
                    at("2026-11-10T10:01:00Z"),
                    at("2026-11-10T10:01:00Z"),
                ),
                (
                    key("lab", "user:bob/github"),
                    4,
                    at("2026-11-10T09:15:00Z"),
                    at("2026-11-10T09:16:00Z"),
                ),
            ])
            .unwrap();

        let all = store.audit_since(at("2026-11-10T00:00:00Z"), None).unwrap();
        let kinds: Vec<&str> = all.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "definitions.applied",
                "request.submitted",
                "request.approved",
                "secret.injected",
                "secret.read",
                "secret.injected",
                "secret.injected",
            ],
            "{all:#?}"
        );
        let approved = &all[2];
        assert_eq!(approved.actor.as_deref(), Some("alice"));
        assert_eq!(approved.via.as_deref(), Some("slack"));
        assert_eq!(approved.subject.as_deref(), Some("r1"));
        assert_eq!(all[1].via.as_deref(), Some("environment"));
        // One row for dev's first hour: the counts added up, from the first to the last time.
        let hour = all
            .iter()
            .find(|e| {
                e.kind == "secret.injected"
                    && e.environment.as_deref() == Some("dev")
                    && e.count == 5
            })
            .unwrap();
        assert_eq!(hour.at, at("2026-11-10T09:10:00Z"));
        assert_eq!(hour.last_at, Some(at("2026-11-10T09:50:00Z")));
        assert_eq!(hour.detail["host"], "api.github.com");

        // One environment; a later start.
        let dev_only = store
            .audit_since(at("2026-11-10T00:00:00Z"), Some(&dev))
            .unwrap();
        assert!(
            dev_only
                .iter()
                .all(|e| e.environment.as_deref() != Some("lab"))
        );
        assert!(dev_only.iter().all(|e| e.kind != "definitions.applied"));
        let later = store.audit_since(at("2026-11-10T09:40:00Z"), None).unwrap();
        let kinds: Vec<&str> = later.iter().map(|e| e.kind.as_str()).collect();
        // The hour last seen at 09:50 is still in; what happened before 09:40 and ended is not.
        assert_eq!(kinds, ["secret.injected", "secret.injected"], "{later:#?}");

        // Pruning forgets the trail's own events and the reads, never a request's history.
        let gone = store.prune_audit(at("2026-11-10T09:55:00Z")).unwrap();
        assert_eq!(gone, 4, "definitions, the read, two hours that ended");
        let kept = store.audit_since(at("2026-11-10T00:00:00Z"), None).unwrap();
        let kinds: Vec<&str> = kept.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(
            kinds,
            ["request.submitted", "request.approved", "secret.injected"]
        );
    }
}
