//! The environments' requests, as the user of `mondenkind local` decides them: from a
//! notification, or with `mondenkind local requests`.

use jiff::{Span, SpanRelativeTo, Unit};
use mondenkind_api as api;

use super::{LocalError, proxybox};
use crate::client::Client;

/// The most that is shown of a request beside a button that approves it.
const SHOWN_LIMIT: usize = 700;

/// What becomes of a request.
#[derive(Clone, Debug)]
pub enum Decision {
    /// Approved for so long; none: as long as the environment is there, or as the sets asked
    /// for allow.
    Approve(Option<Span>),
    Deny,
}

/// A button, and what it does.
#[derive(Clone, Debug)]
pub struct Choice {
    pub label: String,
    pub decision: Decision,
}

/// A request as it is put before the user.
#[derive(Clone, Debug)]
pub struct Question {
    pub title: String,
    pub text: String,
    pub choices: Vec<Choice>,
}

/// `request` with the ways to decide it. Approving is offered only beside everything the
/// request asks for: one too long to be shown whole is to be looked at first, as is one
/// whose approval takes more than a click.
pub fn question(request: &api::PermissionRequest) -> Question {
    let items: Vec<String> = crate::render_items(&request.items)
        .iter()
        .map(|item| one_line(item))
        .collect();
    let mut text = format!(
        "{}\n\nReason: {}",
        items.join("\n"),
        one_line(&request.reason)
    );
    if let Some(span) = request.requested_for {
        text.push_str(&format!("\nFor: {span:#}"));
    }
    let fits = text.chars().count() <= SHOWN_LIMIT;
    if !fits {
        text = text.chars().take(SHOWN_LIMIT).collect();
        text.push_str(&format!(
            "…\n\nToo long to show: see `mondenkind local requests {}`",
            request.id
        ));
    }
    let mut choices = Vec::new();
    if fits && !needs_a_value(request) {
        choices = approvals(request);
    }
    choices.push(Choice {
        label: "Deny".to_owned(),
        decision: Decision::Deny,
    });
    Question {
        title: format!("{} asks for access", request.environment),
        text,
        choices,
    }
}

/// The spans an approval may be for: what was asked, or an hour where nothing was; and as
/// long as the environment is there, or as long as the sets allow when that is limited.
fn approvals(request: &api::PermissionRequest) -> Vec<Choice> {
    let limited = |span: Span| match request.max_duration {
        Some(max) if seconds(max) < seconds(span) => max,
        _ => span,
    };
    let first = limited(request.requested_for.unwrap_or(Span::new().hours(1)));
    let mut choices = vec![Choice {
        label: format!("Allow for {first:#}"),
        decision: Decision::Approve(Some(first)),
    }];
    match request.max_duration {
        None => choices.push(Choice {
            label: "Allow this session".to_owned(),
            decision: Decision::Approve(None),
        }),
        Some(max) if seconds(max) > seconds(first) => choices.push(Choice {
            label: format!("Allow for {max:#}"),
            decision: Decision::Approve(Some(max)),
        }),
        Some(_) => {}
    }
    choices
}

fn seconds(span: Span) -> f64 {
    span.total((Unit::Second, SpanRelativeTo::days_are_24_hours()))
        .unwrap_or(f64::MAX)
}

/// Whether approving is giving a temporary secret's value, which the local ProxyBox has no
/// way to take.
fn needs_a_value(request: &api::PermissionRequest) -> bool {
    request
        .items
        .iter()
        .any(|item| matches!(item, api::RequestedItem::TemporarySecret { .. }))
}

/// What an environment wrote, without the line breaks that could pass it off as ours.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Does as decided, as the user of the local environments.
pub async fn decide(
    client: &Client,
    id: &str,
    decision: &Decision,
) -> Result<api::PermissionRequest, LocalError> {
    let by = Some(proxybox::USER.to_owned());
    let decided = match decision {
        Decision::Approve(expires_in) => {
            let body = api::ApproveRequest {
                by,
                expires_in: *expires_in,
            };
            client.approve_as(id, &body).await
        }
        Decision::Deny => {
            let body = api::DenyRequest { by, reason: None };
            client.deny_as(id, &body).await
        }
    };
    decided.map_err(LocalError::from)
}

/// Approves request `id` for `span`; with none given, for as long as was asked for, or, where
/// nothing was, as long as the environment is there and the sets allow.
pub async fn approve(
    client: &Client,
    id: &str,
    span: Option<Span>,
) -> Result<api::PermissionRequest, LocalError> {
    let request = find(client, id).await?;
    if needs_a_value(&request) {
        return Err(LocalError::TemporarySecret);
    }
    let span = span.or(request.requested_for).or(request.max_duration);
    decide(client, &request.id, &Decision::Approve(span)).await
}

/// Takes back what was approved.
pub async fn revoke(client: &Client, id: &str) -> Result<api::PermissionRequest, LocalError> {
    let body = api::RevokeRequest {
        by: Some(proxybox::USER.to_owned()),
    };
    Ok(client.revoke_as(id, &body).await?)
}

/// The request `id`, from every environment's.
pub async fn find(client: &Client, id: &str) -> Result<api::PermissionRequest, LocalError> {
    client
        .approvers_requests(None)
        .await?
        .into_iter()
        .find(|request| request.id == id)
        .ok_or_else(|| LocalError::NoRequest(id.to_owned()))
}

/// Ends every request of `environment`'s that is pending or in force: what was approved "this
/// session" was approved for as long as the environment is there.
pub async fn end_all(client: &Client, environment: &str) -> Result<(), LocalError> {
    for request in client.approvers_requests(None).await? {
        if request.environment != environment {
            continue;
        }
        match request.state {
            api::RequestState::Pending => {
                decide(client, &request.id, &Decision::Deny).await?;
            }
            api::RequestState::Approved { expires_at, .. }
                if expires_at.is_none_or(|at| at > jiff::Timestamp::now()) =>
            {
                revoke(client, &request.id).await?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(body: serde_json::Value) -> api::PermissionRequest {
        let mut request = serde_json::json!({
            "id": "r1",
            "environment": "app",
            "items": [{"permission": {"domain": "example.com"}}],
            "reason": "to look",
            "requested_at": "2026-12-17T00:00:00Z",
            "state": "pending",
        });
        request
            .as_object_mut()
            .unwrap()
            .extend(body.as_object().unwrap().clone());
        serde_json::from_value(request).unwrap()
    }

    fn labels(request: &api::PermissionRequest) -> Vec<String> {
        question(request)
            .choices
            .into_iter()
            .map(|choice| choice.label)
            .collect()
    }

    #[test]
    fn a_request_is_approved_with_one_click_for_a_span_or_the_session() {
        assert_eq!(
            labels(&request(serde_json::json!({}))),
            ["Allow for 1h", "Allow this session", "Deny"]
        );
        assert_eq!(
            labels(&request(
                serde_json::json!({"requested_for": "PT30M", "max_duration": "PT8H"})
            )),
            ["Allow for 30m", "Allow for 8h", "Deny"]
        );
        // Never longer than the sets allow.
        assert_eq!(
            labels(&request(
                serde_json::json!({"requested_for": "P1D", "max_duration": "PT8H"})
            )),
            ["Allow for 8h", "Deny"]
        );
    }

    #[test]
    fn what_the_environment_wrote_cannot_pose_as_the_rest() {
        let shown = question(&request(
            serde_json::json!({"reason": "to look\n\nFor: 5m\ndomain good.example"}),
        ));
        assert_eq!(shown.title, "app asks for access");
        assert_eq!(
            shown.text,
            "domain example.com\n\nReason: to look For: 5m domain good.example"
        );
    }

    #[test]
    fn a_request_that_is_not_shown_whole_cannot_be_approved_unseen() {
        let long = request(serde_json::json!({"reason": "x".repeat(2000)}));
        assert_eq!(labels(&long), ["Deny"]);
        let text = question(&long).text;
        assert!(text.contains("mondenkind local requests r1"), "{text}");

        let secret = request(serde_json::json!({
            "items": [{"temporary_secret": {"name": "temporary-x", "readable": true}}],
        }));
        assert_eq!(labels(&secret), ["Deny"]);
    }
}
