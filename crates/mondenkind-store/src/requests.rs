//! Permission requests: their current state, their history, and the messages about them.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use mondenkind_core::{
    DomainMatcher, EnvironmentId, Permission, PermissionRequest, PermissionSetId, RequestId,
    RequestState, RequestedItem, UserId,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::definitions::{principal_from_row, principal_row};
use crate::{
    StoreError, corrupt, environment_from_value, environment_value, http_from_value, http_value,
    jwt_from_value, jwt_value, mcp_from_value, mcp_value, secret_from_value, secret_value,
    tcp_from_value, tcp_value, temporary_secret_from_value, temporary_secret_value,
};

/// One entry of a request's history: the state it entered, and when that was recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedEvent {
    /// `submitted`, `approved`, `denied`, `expired`, `revoked` or `released`.
    pub kind: String,
    pub recorded_at: Timestamp,
    /// The deciding user, where there is one.
    pub actor: Option<String>,
    /// The expiry of an approval, or the reason of a denial.
    pub detail: Option<String>,
}

/// Where a request was posted: the channel's name and its own reference to the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelPost {
    pub channel: String,
    /// Who the post went to, as the channel names them.
    pub recipient: String,
    pub message: String,
}

const ITEM_SET: &str = "set";
const ITEM_DOMAIN: &str = "domain";
const ITEM_HTTP: &str = "http";
const ITEM_SECRET: &str = "secret";
const ITEM_MCP: &str = "mcp";
const ITEM_TCP: &str = "tcp";
const ITEM_GCP: &str = "gcp";
const ITEM_GCP_HOST: &str = "gcp-host";
const ITEM_JWT: &str = "jwt";
/// Kept for the sake of a row for every kind: the policy takes no request that asks for
/// access to other environments by itself, so none is written.
const ITEM_ENVIRONMENT: &str = "environment";
/// Kept for the same sake: a role at Warpgate is not asked for by itself either.
const ITEM_WARPGATE: &str = "warpgate";
/// And again: an egress is not asked for by itself.
const ITEM_EGRESS: &str = "egress";
const ITEM_CLOUDSQL: &str = "cloudsql";
const ITEM_TEMPORARY_SECRET: &str = "temporary-secret";

/// The row of a state: name, decider, time, expiry, denial reason.
fn state_row(
    state: &RequestState,
) -> (
    &'static str,
    Option<&str>,
    Option<String>,
    Option<String>,
    Option<&str>,
) {
    match state {
        RequestState::Pending => ("pending", None, None, None, None),
        RequestState::Approved { by, at, expires_at } => (
            "approved",
            Some(by.as_str()),
            Some(at.to_string()),
            expires_at.map(|t| t.to_string()),
            None,
        ),
        RequestState::Denied { by, at, reason } => (
            "denied",
            Some(by.as_str()),
            Some(at.to_string()),
            None,
            reason.as_deref(),
        ),
        RequestState::Expired => ("expired", None, None, None, None),
        RequestState::Revoked { by, at } => (
            "revoked",
            Some(by.as_str()),
            Some(at.to_string()),
            None,
            None,
        ),
        // Given back by the environment, which no decider stands for.
        RequestState::Released { at } => ("released", None, Some(at.to_string()), None, None),
    }
}

pub(crate) fn timestamp(table: &'static str, value: &str) -> Result<Timestamp, StoreError> {
    value
        .parse()
        .map_err(|e| corrupt(table, format!("timestamp {value:?}: {e}")))
}

fn state_from_row(
    name: &str,
    decided_by: Option<String>,
    decided_at: Option<String>,
    expires_at: Option<String>,
    denial_reason: Option<String>,
) -> Result<RequestState, StoreError> {
    let decision = || -> Result<(UserId, Timestamp), StoreError> {
        let by = decided_by
            .as_deref()
            .ok_or_else(|| corrupt("requests", format!("{name} without decided_by")))?;
        let at = decided_at
            .as_deref()
            .ok_or_else(|| corrupt("requests", format!("{name} without decided_at")))?;
        Ok((
            by.parse()
                .map_err(|e| corrupt("requests", format!("decided_by {by:?}: {e}")))?,
            timestamp("requests", at)?,
        ))
    };
    Ok(match name {
        "pending" => RequestState::Pending,
        "approved" => {
            let (by, at) = decision()?;
            RequestState::Approved {
                by,
                at,
                expires_at: expires_at
                    .as_deref()
                    .map(|t| timestamp("requests", t))
                    .transpose()?,
            }
        }
        "denied" => {
            let (by, at) = decision()?;
            RequestState::Denied {
                by,
                at,
                reason: denial_reason,
            }
        }
        "expired" => RequestState::Expired,
        "revoked" => {
            let (by, at) = decision()?;
            RequestState::Revoked { by, at }
        }
        "released" => {
            let at = decided_at
                .as_deref()
                .ok_or_else(|| corrupt("requests", "released without decided_at"))?;
            RequestState::Released {
                at: timestamp("requests", at)?,
            }
        }
        other => return Err(corrupt("requests", format!("unknown state {other:?}"))),
    })
}

fn item_row(item: &RequestedItem) -> (&'static str, String) {
    match item {
        RequestedItem::Set(id) => (ITEM_SET, id.to_string()),
        RequestedItem::Permission(Permission::Http(access)) if access.is_unrestricted() => {
            (ITEM_DOMAIN, access.domain.to_string())
        }
        RequestedItem::Permission(Permission::Http(access)) => (ITEM_HTTP, http_value(access)),
        RequestedItem::Permission(Permission::Secret { secret, scope, .. }) => {
            (ITEM_SECRET, secret_value(secret, scope))
        }
        RequestedItem::Permission(Permission::Mcp(access)) => (ITEM_MCP, mcp_value(access)),
        RequestedItem::Permission(Permission::Tcp(access)) => (ITEM_TCP, tcp_value(access)),
        RequestedItem::Permission(Permission::Gcp(role)) => (ITEM_GCP, role.to_string()),
        RequestedItem::Permission(Permission::GcpHost(domain)) => {
            (ITEM_GCP_HOST, domain.to_string())
        }
        RequestedItem::Permission(Permission::Jwt(access)) => (ITEM_JWT, jwt_value(access)),
        RequestedItem::Permission(Permission::Environment(access)) => {
            (ITEM_ENVIRONMENT, environment_value(access))
        }
        RequestedItem::Permission(Permission::Warpgate(role)) => (ITEM_WARPGATE, role.to_string()),
        RequestedItem::Permission(Permission::Egress(name)) => (ITEM_EGRESS, name.to_string()),
        RequestedItem::Permission(Permission::CloudSql(instance)) => {
            (ITEM_CLOUDSQL, instance.to_string())
        }
        RequestedItem::TemporarySecret {
            secret,
            readable,
            inject,
        } => (
            ITEM_TEMPORARY_SECRET,
            temporary_secret_value(secret, *readable, inject),
        ),
    }
}

fn item_from_row(kind: &str, value: &str) -> Result<RequestedItem, StoreError> {
    match kind {
        ITEM_SET => value
            .parse::<PermissionSetId>()
            .map(RequestedItem::Set)
            .map_err(|e| corrupt("request_items", format!("set {value:?}: {e}"))),
        ITEM_DOMAIN => value
            .parse::<DomainMatcher>()
            .map(|m| RequestedItem::Permission(Permission::domain(m)))
            .map_err(|e| corrupt("request_items", format!("domain {value:?}: {e}"))),
        ITEM_HTTP => http_from_value("request_items", value).map(RequestedItem::Permission),
        ITEM_SECRET => secret_from_value("request_items", value).map(RequestedItem::Permission),
        ITEM_MCP => mcp_from_value("request_items", value).map(RequestedItem::Permission),
        ITEM_TCP => tcp_from_value("request_items", value).map(RequestedItem::Permission),
        ITEM_GCP => value
            .parse::<mondenkind_core::GcpRole>()
            .map(|role| RequestedItem::Permission(Permission::Gcp(role)))
            .map_err(|e| corrupt("request_items", format!("gcp role {value:?}: {e}"))),
        ITEM_GCP_HOST => value
            .parse::<DomainMatcher>()
            .map(|domain| RequestedItem::Permission(Permission::GcpHost(domain)))
            .map_err(|e| corrupt("request_items", format!("gcp host {value:?}: {e}"))),
        ITEM_JWT => jwt_from_value("request_items", value).map(RequestedItem::Permission),
        ITEM_ENVIRONMENT => {
            environment_from_value("request_items", value).map(RequestedItem::Permission)
        }
        ITEM_WARPGATE => value
            .parse::<mondenkind_core::WarpgateRole>()
            .map(|role| RequestedItem::Permission(Permission::Warpgate(role)))
            .map_err(|e| corrupt("request_items", format!("warpgate role {value:?}: {e}"))),
        ITEM_EGRESS => value
            .parse::<mondenkind_core::EgressName>()
            .map(|name| RequestedItem::Permission(Permission::Egress(name)))
            .map_err(|e| corrupt("request_items", format!("egress {value:?}: {e}"))),
        ITEM_CLOUDSQL => value
            .parse::<mondenkind_core::CloudSqlInstance>()
            .map(|instance| RequestedItem::Permission(Permission::CloudSql(instance)))
            .map_err(|e| corrupt("request_items", format!("cloudsql instance {value:?}: {e}"))),
        ITEM_TEMPORARY_SECRET => temporary_secret_from_value("request_items", value),
        other => Err(corrupt(
            "request_items",
            format!("unknown item kind {other:?}"),
        )),
    }
}

// ---- writing ----

pub(crate) fn record(
    transaction: &Transaction<'_>,
    request: &PermissionRequest,
    now: Timestamp,
    via: Option<crate::Via>,
) -> Result<(), StoreError> {
    let (state, decided_by, decided_at, expires_at, denial_reason) = state_row(&request.state);
    let existed: bool = transaction
        .query_row(
            "SELECT 1 FROM requests WHERE id = ?1",
            params![request.id.as_str()],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    // Whose the environment was is said once, when the request is first recorded: what
    // happens to the request later does not change under whom it was made.
    let (owner_kind, owner_id) = request.owner.as_ref().map(principal_row).unzip();
    transaction.execute(
        "INSERT INTO requests
             (id, environment_id, reason, requested_for_secs, requested_at,
              state, decided_by, decided_at, expires_at, denial_reason, owner_kind, owner_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT (id) DO UPDATE SET
             state = excluded.state,
             decided_by = excluded.decided_by,
             decided_at = excluded.decided_at,
             expires_at = excluded.expires_at,
             denial_reason = excluded.denial_reason",
        params![
            request.id.as_str(),
            request.environment.as_str(),
            request.reason,
            request.requested_for.map(|d| d.as_secs()),
            request.requested_at.to_string(),
            state,
            decided_by,
            decided_at,
            expires_at,
            denial_reason,
            owner_kind,
            owner_id,
        ],
    )?;
    if !existed {
        for (position, item) in request.items.iter().enumerate() {
            let (kind, value) = item_row(item);
            transaction.execute(
                "INSERT INTO request_items (request_id, position, kind, value)
                 VALUES (?1, ?2, ?3, ?4)",
                params![request.id.as_str(), position as i64, kind, value],
            )?;
        }
    }
    let kind = if state == "pending" {
        "submitted"
    } else {
        state
    };
    let detail = expires_at.as_deref().or(denial_reason);
    transaction.execute(
        "INSERT INTO request_events (request_id, kind, recorded_at, actor, detail, via)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            request.id.as_str(),
            kind,
            now.to_string(),
            decided_by,
            detail,
            via.map(crate::Via::as_str)
        ],
    )?;
    Ok(())
}

pub(crate) fn add_post(
    connection: &mut Connection,
    request: &RequestId,
    post: &ChannelPost,
) -> Result<(), StoreError> {
    connection.execute(
        "INSERT INTO channel_posts (request_id, channel, recipient, message) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (request_id, recipient) DO UPDATE SET channel = excluded.channel, message = excluded.message",
        params![request.as_str(), post.channel, post.recipient, post.message],
    )?;
    Ok(())
}

// ---- reading ----

pub(crate) fn read_all(connection: &mut Connection) -> Result<Vec<PermissionRequest>, StoreError> {
    let transaction = connection.transaction()?;
    let mut requests: Vec<PermissionRequest> = Vec::new();
    {
        let mut statement = transaction.prepare(
            "SELECT id, environment_id, reason, requested_for_secs, requested_at,
                    state, decided_by, decided_at, expires_at, denial_reason,
                    owner_kind, owner_id
             FROM requests ORDER BY requested_at, id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                (
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, Option<String>>(9)?,
                ),
                (
                    row.get::<_, Option<String>>(10)?,
                    row.get::<_, Option<String>>(11)?,
                ),
            ))
        })?;
        for row in rows {
            let (
                (id, environment, reason, for_secs, at, state, by, decided_at, expires, denial),
                owner,
            ) = row?;
            let id: RequestId = id
                .parse()
                .map_err(|e| corrupt("requests", format!("id {id:?}: {e}")))?;
            let environment: EnvironmentId = environment
                .parse()
                .map_err(|e| corrupt("requests", format!("environment_id {environment:?}: {e}")))?;
            let owner = match owner {
                (Some(kind), Some(owner)) => Some(principal_from_row("requests", &kind, &owner)?),
                (None, None) => None,
                _ => {
                    return Err(corrupt(
                        "requests",
                        format!("request {id}: half an owner is recorded"),
                    ));
                }
            };
            requests.push(PermissionRequest {
                id,
                environment,
                owner,
                items: Vec::new(),
                reason,
                requested_for: for_secs.map(SignedDuration::from_secs),
                requested_at: timestamp("requests", &at)?,
                state: state_from_row(&state, by, decided_at, expires, denial)?,
            });
        }
    }
    {
        let mut by_id: BTreeMap<String, usize> = requests
            .iter()
            .enumerate()
            .map(|(index, request)| (request.id.to_string(), index))
            .collect();
        let mut statement = transaction.prepare(
            "SELECT request_id, kind, value FROM request_items ORDER BY request_id, position",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (request_id, kind, value) = row?;
            let index = *by_id.get_mut(&request_id).ok_or_else(|| {
                corrupt("request_items", format!("orphan row for {request_id:?}"))
            })?;
            requests[index].items.push(item_from_row(&kind, &value)?);
        }
    }
    transaction.commit()?;
    if let Some(empty) = requests.iter().find(|r| r.items.is_empty()) {
        return Err(corrupt(
            "requests",
            format!("request {} has no items", empty.id),
        ));
    }
    Ok(requests)
}

pub(crate) fn events(
    connection: &mut Connection,
    request: &RequestId,
) -> Result<Vec<RecordedEvent>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT kind, recorded_at, actor, detail FROM request_events
         WHERE request_id = ?1 ORDER BY seq",
    )?;
    let rows = statement.query_map(params![request.as_str()], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, Option<String>>(3)?,
        ))
    })?;
    rows.map(|row| {
        let (kind, recorded_at, actor, detail) = row?;
        Ok(RecordedEvent {
            kind,
            recorded_at: timestamp("request_events", &recorded_at)?,
            actor,
            detail,
        })
    })
    .collect()
}

pub(crate) fn read_posts(
    connection: &mut Connection,
) -> Result<BTreeMap<RequestId, Vec<ChannelPost>>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT request_id, channel, recipient, message FROM channel_posts
         ORDER BY request_id, recipient",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
        ))
    })?;
    let mut posts: BTreeMap<RequestId, Vec<ChannelPost>> = BTreeMap::new();
    for row in rows {
        let (request_id, channel, recipient, message) = row?;
        let id: RequestId = request_id
            .parse()
            .map_err(|e| corrupt("channel_posts", format!("id {request_id:?}: {e}")))?;
        posts.entry(id).or_default().push(ChannelPost {
            channel,
            recipient,
            message,
        });
    }
    Ok(posts)
}

#[cfg(test)]
mod tests {
    use mondenkind_core::DomainName;

    use super::*;
    use crate::Store;

    fn at(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn alice() -> UserId {
        UserId::new("alice").unwrap()
    }

    fn request(id: &str) -> PermissionRequest {
        PermissionRequest::new(
            RequestId::new(id).unwrap(),
            EnvironmentId::new("dev").unwrap(),
            vec![
                RequestedItem::Set(PermissionSetId::new("prod").unwrap()),
                RequestedItem::Permission(Permission::Jwt(mondenkind_core::JwtAccess::plain(
                    mondenkind_core::JwtAudience::new("notes-mcp").unwrap(),
                ))),
                RequestedItem::Permission(Permission::domain(DomainMatcher::Suffix(
                    DomainName::parse("example.net").unwrap(),
                ))),
                RequestedItem::Permission(Permission::Http(
                    mondenkind_core::HttpAccess::from_parts(
                        "api.github.com",
                        Some(&["GET".to_owned()]),
                        None,
                    )
                    .unwrap(),
                )),
                RequestedItem::Permission(Permission::Secret {
                    secret: "user:alice/github-app".parse().unwrap(),
                    scope: mondenkind_core::Scope::from([(
                        "repositories".to_owned(),
                        "nomeaning777/tot".to_owned(),
                    )]),
                    inject: Vec::new(),
                    ssh: Vec::new(),
                }),
            ],
            "deploy",
            Some(SignedDuration::from_mins(90)),
            at("2026-11-06T10:00:00.5Z"),
        )
        .unwrap()
    }

    #[test]
    fn a_request_round_trips_through_every_state() {
        let store = Store::open_in_memory().unwrap();
        let mut r = request("r1");
        store
            .record_request(&r, at("2026-11-06T10:00:01Z"))
            .unwrap();
        assert_eq!(store.requests().unwrap(), vec![r.clone()]);

        r.approve(
            alice(),
            at("2026-11-06T10:05:00Z"),
            Some(at("2026-11-06T11:35:00Z")),
        )
        .unwrap();
        store
            .record_request(&r, at("2026-11-06T10:05:00Z"))
            .unwrap();
        assert_eq!(store.requests().unwrap(), vec![r.clone()]);

        r.revoke(alice(), at("2026-11-06T10:30:00Z")).unwrap();
        store
            .record_request(&r, at("2026-11-06T10:30:00Z"))
            .unwrap();
        assert_eq!(store.requests().unwrap(), vec![r.clone()]);

        let events = store.events(&r.id).unwrap();
        assert_eq!(
            events,
            vec![
                RecordedEvent {
                    kind: "submitted".into(),
                    recorded_at: at("2026-11-06T10:00:01Z"),
                    actor: None,
                    detail: None,
                },
                RecordedEvent {
                    kind: "approved".into(),
                    recorded_at: at("2026-11-06T10:05:00Z"),
                    actor: Some("alice".into()),
                    detail: Some("2026-11-06T11:35:00Z".into()),
                },
                RecordedEvent {
                    kind: "revoked".into(),
                    recorded_at: at("2026-11-06T10:30:00Z"),
                    actor: Some("alice".into()),
                    detail: None,
                },
            ]
        );
    }

    #[test]
    fn denials_expiries_and_no_expiry_approvals_round_trip() {
        let store = Store::open_in_memory().unwrap();
        let mut denied = request("denied");
        denied
            .deny(alice(), at("2026-11-06T10:05:00Z"), Some("not now".into()))
            .unwrap();
        let mut expired = request("expired");
        expired.expire().unwrap();
        let mut forever = request("forever");
        forever.requested_for = None;
        forever
            .approve(alice(), at("2026-11-06T10:05:00Z"), None)
            .unwrap();
        for r in [&denied, &expired, &forever] {
            store.record_request(r, at("2026-11-06T12:00:00Z")).unwrap();
        }
        let read = store.requests().unwrap();
        assert_eq!(read.len(), 3);
        for r in [&denied, &expired, &forever] {
            assert!(read.contains(r), "{:?}", r.id);
        }
        let denial = store.events(&denied.id).unwrap();
        assert_eq!(denial[0].kind, "denied");
        assert_eq!(denial[0].detail.as_deref(), Some("not now"));
        assert_eq!(store.events(&expired.id).unwrap()[0].kind, "expired");
    }

    #[test]
    fn requests_come_back_oldest_first() {
        let store = Store::open_in_memory().unwrap();
        let mut later = request("later");
        later.requested_at = at("2026-11-07T00:00:00Z");
        store.record_request(&later, later.requested_at).unwrap();
        let earlier = request("earlier");
        store
            .record_request(&earlier, earlier.requested_at)
            .unwrap();
        let ids: Vec<_> = store
            .requests()
            .unwrap()
            .into_iter()
            .map(|r| r.id.to_string())
            .collect();
        assert_eq!(ids, vec!["earlier", "later"]);
    }

    #[test]
    fn channel_posts_are_remembered_per_request_and_recipient() {
        let store = Store::open_in_memory().unwrap();
        let r = request("r1");
        let alice = ChannelPost {
            channel: "slack".into(),
            recipient: "D0ALICE".into(),
            message: "D0ALICE:1.100".into(),
        };
        let bob = ChannelPost {
            recipient: "D0BOB".into(),
            message: "D0BOB:1.100".into(),
            ..alice.clone()
        };
        store.add_channel_post(&r.id, &alice).unwrap();
        store.add_channel_post(&r.id, &bob).unwrap();
        // Posting to the same recipient again replaces the earlier post.
        let again = ChannelPost {
            message: "D0ALICE:1.200".into(),
            ..alice.clone()
        };
        store.add_channel_post(&r.id, &again).unwrap();
        assert_eq!(
            store.channel_posts().unwrap(),
            BTreeMap::from([(r.id.clone(), vec![again, bob])])
        );
    }

    #[test]
    fn a_request_keeps_the_owner_it_was_made_under() {
        let store = Store::open_in_memory().unwrap();
        let mut made = request("r1");
        made.owner = Some("group:infra".parse().unwrap());
        store
            .record_request(&made, at("2026-11-06T10:00:01Z"))
            .unwrap();
        assert_eq!(store.requests().unwrap(), vec![made.clone()]);

        // It is said once. What becomes of the request later is recorded; under whom it was
        // made does not change, whatever a later record says.
        let mut decided = made.clone();
        decided.owner = Some("user:bob".parse().unwrap());
        decided
            .approve(alice(), at("2026-11-06T10:05:00Z"), None)
            .unwrap();
        store
            .record_request(&decided, at("2026-11-06T10:05:00Z"))
            .unwrap();
        let read = store.requests().unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].owner, made.owner);
        assert_eq!(read[0].state, decided.state);

        // A row with half an owner is not read as one with none.
        store
            .execute("UPDATE requests SET owner_id = NULL")
            .unwrap();
        let error = store.requests().unwrap_err();
        assert_eq!(
            error.to_string(),
            "requests: request r1: half an owner is recorded"
        );
    }

    #[test]
    fn secret_reads_are_recorded_per_secret() {
        let store = Store::open_in_memory().unwrap();
        let dev = EnvironmentId::new("dev").unwrap();
        let token: mondenkind_core::SecretRef = "user:alice/github-token".parse().unwrap();
        let other: mondenkind_core::SecretRef = "user:alice/other".parse().unwrap();
        store
            .record_secret_read(&dev, &token, at("2026-11-06T10:00:00Z"))
            .unwrap();
        store
            .record_secret_read(&dev, &other, at("2026-11-06T10:00:01Z"))
            .unwrap();
        store
            .record_secret_read(&dev, &token, at("2026-11-06T10:00:02Z"))
            .unwrap();
        assert_eq!(
            store.secret_reads(&token).unwrap(),
            vec![
                (dev.clone(), at("2026-11-06T10:00:00Z")),
                (dev, at("2026-11-06T10:00:02Z")),
            ]
        );
    }

    /// A request from `dev` declaring `temporary-pulumi`, put into api.pulumi.com, with the
    /// host beside it.
    fn declaring(id: &str) -> PermissionRequest {
        PermissionRequest::new(
            RequestId::new(id).unwrap(),
            EnvironmentId::new("dev").unwrap(),
            vec![
                RequestedItem::Permission(Permission::domain(DomainMatcher::Exact(
                    DomainName::parse("api.pulumi.com").unwrap(),
                ))),
                RequestedItem::TemporarySecret {
                    secret: mondenkind_core::SecretName::new("temporary-pulumi").unwrap(),
                    readable: true,
                    inject: vec![
                        mondenkind_core::Injection::new(
                            DomainMatcher::Exact(DomainName::parse("api.pulumi.com").unwrap()),
                            "Authorization",
                            "token {value}",
                        )
                        .unwrap()
                        .on_methods(&["POST".to_owned()])
                        .unwrap(),
                    ],
                },
            ],
            "pulumi up",
            Some(SignedDuration::from_hours(2)),
            at("2026-11-06T10:00:00Z"),
        )
        .unwrap()
    }

    fn sealed(request: &str) -> crate::TemporarySecret {
        crate::TemporarySecret {
            request: RequestId::new(request).unwrap(),
            nonce: vec![7; 12],
            sealed: b"sealed".to_vec(),
            filled_at: at("2026-11-06T10:05:00Z"),
            filled_by: alice(),
        }
    }

    #[test]
    fn a_declared_secret_round_trips_and_is_given_back() {
        let store = Store::open_in_memory().unwrap();
        let mut r = declaring("r1");
        store
            .record_request(&r, at("2026-11-06T10:00:00Z"))
            .unwrap();
        assert_eq!(store.requests().unwrap(), vec![r.clone()]);
        let (kind, value): (String, String) = store
            .with(|connection| {
                Ok(connection.query_row(
                    "SELECT kind, value FROM request_items WHERE request_id = 'r1' AND position = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?)
            })
            .unwrap();
        assert_eq!(kind, "temporary-secret");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&value).unwrap(),
            serde_json::json!({
                "secret": "temporary-pulumi",
                "readable": true,
                "inject": [{
                    "domain": "api.pulumi.com",
                    "header": "Authorization",
                    "format": "token {value}",
                    "methods": ["POST"],
                }],
            })
        );

        // Approved as its value is given: both, or neither.
        r.approve(
            alice(),
            at("2026-11-06T10:05:00Z"),
            Some(at("2026-11-06T12:05:00Z")),
        )
        .unwrap();
        store
            .fill_temporary_secret(
                &r,
                at("2026-11-06T10:05:00Z"),
                Some(crate::Via::Tailnet),
                &sealed("r1"),
            )
            .unwrap();
        assert_eq!(store.requests().unwrap(), vec![r.clone()]);
        assert_eq!(store.temporary_secrets().unwrap(), vec![sealed("r1")]);
        // A second value for it is refused, and the step it came with is not recorded.
        let before = store.events(&r.id).unwrap();
        assert!(
            store
                .fill_temporary_secret(&r, at("2026-11-06T10:06:00Z"), None, &sealed("r1"))
                .is_err()
        );
        assert_eq!(store.events(&r.id).unwrap(), before);

        // Given back: recorded, and the value forgotten with it.
        r.release(at("2026-11-06T10:30:00Z")).unwrap();
        assert!(
            store
                .record_request_forgetting_secret(
                    &r,
                    at("2026-11-06T10:30:00Z"),
                    Some(crate::Via::Environment)
                )
                .unwrap()
        );
        assert_eq!(store.requests().unwrap(), vec![r.clone()]);
        assert!(store.temporary_secrets().unwrap().is_empty());
        let kinds: Vec<_> = store
            .events(&r.id)
            .unwrap()
            .into_iter()
            .map(|e| (e.kind, e.actor))
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("submitted".to_owned(), None),
                ("approved".to_owned(), Some("alice".to_owned())),
                ("released".to_owned(), None),
            ]
        );
        assert!(
            !store
                .record_request_forgetting_secret(&r, at("2026-11-06T10:31:00Z"), None)
                .unwrap()
        );
    }

    #[test]
    fn a_value_is_forgotten_by_itself_and_overwritten_where_it_was() {
        let store = Store::open_in_memory().unwrap();
        let secure_delete: i64 = store
            .with(|connection| {
                Ok(connection.query_row("PRAGMA secure_delete", [], |row| row.get(0))?)
            })
            .unwrap();
        assert_eq!(secure_delete, 1);
        let mut r = declaring("r1");
        store
            .record_request(&r, at("2026-11-06T10:00:00Z"))
            .unwrap();
        r.approve(
            alice(),
            at("2026-11-06T10:05:00Z"),
            Some(at("2026-11-06T12:05:00Z")),
        )
        .unwrap();
        store
            .fill_temporary_secret(&r, at("2026-11-06T10:05:00Z"), None, &sealed("r1"))
            .unwrap();
        assert!(store.delete_temporary_secret(&r.id).unwrap());
        assert!(!store.delete_temporary_secret(&r.id).unwrap());
        assert!(store.temporary_secrets().unwrap().is_empty());
        // The request stays as it was.
        assert_eq!(store.requests().unwrap(), vec![r]);
        // What is sealed is never printed.
        assert!(!format!("{:?}", sealed("r1")).contains("115"));
    }

    #[test]
    fn broken_rows_are_reported() {
        let store = Store::open_in_memory().unwrap();
        store
            .execute(
                "INSERT INTO requests (id, environment_id, reason, requested_at, state, decided_by, decided_at)
                 VALUES ('r1', 'dev', '', '2026-11-06T10:00:00Z', 'approved', 'alice', '2026-11-06T10:05:00Z');",
            )
            .unwrap();
        let error = store.requests().unwrap_err();
        assert_eq!(error.to_string(), "requests: request r1 has no items");

        store
            .execute(
                "INSERT INTO request_items (request_id, position, kind, value) VALUES ('r1', 0, 'set', 'prod');
                 UPDATE requests SET decided_by = NULL WHERE id = 'r1';",
            )
            .unwrap();
        let error = store.requests().unwrap_err();
        assert_eq!(error.to_string(), "requests: approved without decided_by");
    }
}
