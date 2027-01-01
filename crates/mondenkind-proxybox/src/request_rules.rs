//! Request rules as the proxies apply them (`[[request_rules]]`, `docs/request-rules.md`):
//! which rules apply to a connection or a request, what they make of its head and of its
//! body, what is recorded of what an observing rule would refuse, and the tunnels that are
//! cut when a rule comes to apply to them.
//!
//! A rule applies on top of the grants: whatever reached the host, the request was allowed
//! first, and a rule only refuses more. Every rule that applies to a request applies; an
//! enforcing rule's refusal refuses it, and an observing rule's is recorded and let through.
//! Nothing of a body is kept: what is recorded is the rule, the host, the method and path,
//! the kinds of tools and the size.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use http::StatusCode;
use jiff::Timestamp;
use mondenkind_core::{DomainName, EnvironmentId, RequestRule, RuleMode};
use mondenkind_http::{HeldWithBody, Rejection, UpgradeAsked};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::{debug, info, warn};

use crate::env_log::{EnvLog, Event, Subject, What};
use crate::inspect::{self, BodyKind, BodySlots, Coding, Finding, Judged, Route, ToolKinds};
use crate::state::{PersistentPolicy, SharedPolicy, read};

/// The rules that apply to an environment's connections and requests to a host, in the
/// order the definitions give them.
#[derive(Clone, Debug, Default)]
pub struct Applying(Vec<RequestRule>);

impl Applying {
    /// The rules of `policy` that apply to `environment`'s requests to `name`: those not
    /// off, for the environment's owner, and for the host.
    pub fn of(policy: &PersistentPolicy, environment: &EnvironmentId, name: &DomainName) -> Self {
        let Some(owner) = policy.environment(environment).map(|e| &e.owner) else {
            return Self::default();
        };
        Self(
            policy
                .definitions()
                .request_rules
                .iter()
                .filter(|rule| rule.applies(owner, name))
                .cloned()
                .collect(),
        )
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether any of them enforces.
    pub fn enforced(&self) -> bool {
        self.0.iter().any(|rule| rule.mode == RuleMode::Enforce)
    }

    pub fn iter(&self) -> impl Iterator<Item = &RequestRule> {
        self.0.iter()
    }

    /// Their names, for logs and answers: `openai`, `openai, anthropic`.
    pub fn names(&self) -> String {
        names(self.0.iter())
    }
}

fn names<'a>(rules: impl Iterator<Item = &'a RequestRule>) -> String {
    let mut names = String::new();
    for rule in rules {
        if !names.is_empty() {
            names.push_str(", ");
        }
        names.push_str(rule.name.as_str());
    }
    names
}

/// Put into a request's extensions when rules are to judge its body: each with what it reads
/// the body as, whether the turn taken for it is a small body's, and until when it may wait
/// for its turns, all of them together.
#[derive(Clone, Debug)]
pub(crate) struct Judging {
    rules: Vec<(RequestRule, BodyKind)>,
    small: bool,
    deadline: tokio::time::Instant,
}

/// What of a request is recorded and said when a rule refuses it, or would.
struct Asked<'a> {
    environment: &'a EnvironmentId,
    name: &'a DomainName,
    method: &'a str,
    path: &'a str,
}

/// Text from a request (a tool's kind, an error of a parser that quotes it) as it may be
/// shown: one line, and short.
fn shown(text: &str) -> String {
    const MOST: usize = 300;
    let mut shown = String::new();
    for (count, c) in text.chars().enumerate() {
        if count == MOST {
            shown.push('…');
            break;
        }
        shown.push(if c.is_control() { ' ' } else { c });
    }
    shown
}

/// What applies request rules to the requests of the connections looked into: where they
/// are noted, and the turns bodies take in memory.
pub(crate) struct Checks<'a> {
    pub policy: &'a SharedPolicy,
    pub env_log: &'a EnvLog,
    pub slots: &'a BodySlots,
}

impl Checks<'_> {
    /// Refuses a request by `rule`, an enforcing one: noted in the environment's log, with
    /// what to do about it, and said so in the answer.
    fn refuse(
        &self,
        asked: &Asked<'_>,
        rule: &RequestRule,
        status: StatusCode,
        finding: &Finding,
    ) -> Rejection {
        let (reason, advice) = (shown(&finding.reason), shown(&finding.advice));
        info!(
            environment = %asked.environment,
            rule = %rule.name,
            name = %asked.name,
            method = asked.method,
            path = asked.path,
            %status,
            reason,
            "rejected by a request rule"
        );
        self.env_log.record(
            asked.environment,
            Event::refused(
                What::Http,
                Subject::host(asked.name.clone(), None),
                format!("request rule {}: {reason}", rule.name),
            )
            .example(format!("{} {}", asked.method, asked.path))
            .advice(advice.clone()),
        );
        Rejection::new(
            status,
            format!(
                "{} {} on {} is refused by request rule {}: {reason}; {advice} (refused by ProxyBox; `mondenkind env-log` has it too)",
                asked.method, asked.path, asked.name, rule.name
            ),
        )
    }

    /// Notes what `rule`, an observing one, would refuse, or could not judge, of a request:
    /// in ProxyBox's log and counted on the audit trail, never in the environment's log,
    /// since nothing was refused. `body` is the size of a body that was read.
    fn observed(
        &self,
        asked: &Asked<'_>,
        rule: &RequestRule,
        reason: &str,
        tools: Option<&ToolKinds>,
        body: Option<usize>,
    ) {
        observed(
            self.policy,
            asked.environment,
            rule,
            asked.name,
            &format!("{} {}", asked.method, asked.path),
            reason,
            tools,
            body,
        );
    }

    /// Refuses, or notes, by each of `rules` as it does: the refusal of the first that
    /// enforces, once every rule that observes has noted it.
    fn by_each<'r>(
        &self,
        asked: &Asked<'_>,
        rules: impl IntoIterator<Item = &'r RequestRule>,
        status: StatusCode,
        finding: &Finding,
    ) -> Result<(), Rejection> {
        let mut refused = None;
        for rule in rules {
            match rule.mode {
                RuleMode::Enforce if refused.is_none() => {
                    refused = Some(self.refuse(asked, rule, status, finding));
                }
                RuleMode::Enforce | RuleMode::Off => {}
                RuleMode::Observe => self.observed(asked, rule, &finding.reason, None, None),
            }
        }
        refused.map_or(Ok(()), Err)
    }

    /// What `rules` make of a request's head, after its grant allowed it: a switch of
    /// protocols is refused (`426`, and the client goes on over HTTP), as are the methods and
    /// paths no rule's inspector lets through. The size of the body to read when a rule is to
    /// judge it, and its turn in memory taken: waited for, for a rule that enforces.
    pub async fn head(
        &self,
        environment: &EnvironmentId,
        name: &DomainName,
        request: &mut http::request::Parts,
        rules: &Applying,
    ) -> Result<Option<usize>, Rejection> {
        let method = request.method.to_string();
        let path = request.uri.path().to_owned();
        let asked = Asked {
            environment,
            name,
            method: &method,
            path: &path,
        };
        // Neither a WebSocket nor what else a switch would carry is looked into: refused,
        // observing too, the way clients take for going on over HTTP.
        if let Some(UpgradeAsked(protocols)) = request.extensions.get::<UpgradeAsked>() {
            let protocols = protocols
                .split(',')
                .map(|protocol| {
                    inspect::shown_name(protocol.trim(), "(a protocol ProxyBox does not show)")
                })
                .collect::<Vec<_>>()
                .join(", ");
            info!(%environment, %name, method, path, protocols, rules = rules.names(), "rejected: a switch of protocols to a host request rules look into");
            self.env_log.record(
                environment,
                Event::refused(
                    What::Upgrade,
                    Subject::host(name.clone(), None),
                    format!(
                        "request rule {}: a switch to {protocols} is not looked into",
                        rules.names()
                    ),
                )
                .example(format!("{method} {path}"))
                .advice(
                    "not a matter of permission: send the requests over HTTP(S) instead; Codex does so by itself after this answer",
                ),
            );
            return Err(Rejection::new(
                StatusCode::UPGRADE_REQUIRED,
                format!(
                    "{method} {path} on {name}: request rule {} looks into this host's requests, and not into a switch to {protocols}; send them over HTTP(S) instead (refused by ProxyBox; `mondenkind env-log` has it too)",
                    rules.names()
                ),
            ));
        }
        let mut judging = Vec::new();
        let mut refused = None;
        for rule in &rules.0 {
            let finding = match inspect::route(rule.inspector, name, &method, &path) {
                Route::Head => continue,
                Route::Body(kind) => {
                    judging.push((rule.clone(), kind));
                    continue;
                }
                Route::Feature(feature) => Finding::new(
                    format!("{feature}: not among what the rule lets through"),
                    "not a matter of permission: ProxyBox lets this service be used for what it can see into alone; tell the user if this is needed",
                ),
                // The path is the example's, in the environment's log alone: what is counted
                // on the audit trail holds none, since a path may carry something private.
                Route::Unlisted => Finding::new(
                    format!(
                        "the method and path are not among the requests the rule's inspector ({}) lets through",
                        rule.inspector
                    ),
                    "not a matter of permission: the inspector lists the methods and paths the service's clients use; if a client needs this one, tell the user, whose administrator would have ProxyBox's list extended",
                ),
            };
            if let Err(refusal) = self.by_each(&asked, [rule], StatusCode::FORBIDDEN, &finding)
                && refused.is_none()
            {
                refused = Some(refusal);
            }
        }
        if let Some(refusal) = refused {
            return Err(refusal);
        }
        if judging.is_empty() {
            return Ok(None);
        }
        // A body said to be longer than a rule reads is not read for it.
        let length = request
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        if let Some(length) = length {
            let (over, within): (Vec<_>, Vec<_>) = judging
                .into_iter()
                .partition(|(rule, _)| length > rule.max_body);
            judging = within;
            for (rule, _) in &over {
                match rule.mode {
                    RuleMode::Enforce => {
                        return Err(self.refuse(
                            &asked,
                            rule,
                            StatusCode::PAYLOAD_TOO_LARGE,
                            &too_large(rule),
                        ));
                    }
                    RuleMode::Observe => self.observed(
                        &asked,
                        rule,
                        &format!("not inspected: the body is over {} bytes", rule.max_body),
                        None,
                        None,
                    ),
                    RuleMode::Off => {}
                }
            }
            if judging.is_empty() {
                return Ok(None);
            }
        }
        // Its turn in memory: an enforcing rule waits for it, and the request is refused
        // when none comes in time; observing alone, it goes on unjudged when none is free.
        let enforced = judging
            .iter()
            .any(|(rule, _)| rule.mode == RuleMode::Enforce);
        let deadline = self.slots.deadline();
        let turn = if enforced {
            self.slots.wait_until(length, deadline).await
        } else {
            self.slots.now(length)
        };
        let Some(turn) = turn else {
            if enforced {
                warn!(%environment, %name, method, path, ?length, "rejected: no turn to inspect the body came in time");
                self.env_log.record(
                    environment,
                    Event::failed(
                        What::Http,
                        Subject::host(name.clone(), None),
                        "too many request bodies are being inspected",
                    )
                    .example(format!("{method} {path}"))
                    .advice("not a matter of permission: try again later; large bodies are inspected one at a time"),
                );
                return Err(Rejection::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!(
                        "{method} {path} on {name}: too many request bodies are being inspected now; try again later (ProxyBox)"
                    ),
                ));
            }
            for (rule, _) in &judging {
                self.observed(
                    &asked,
                    rule,
                    "not inspected: no turn to inspect the body was free",
                    None,
                    None,
                );
            }
            return Ok(None);
        };
        request.extensions.insert(HeldWithBody(Arc::new(turn)));
        let most = judging
            .iter()
            .map(|(rule, _)| rule.max_body)
            .max()
            .expect("a rule judges the body");
        request.extensions.insert(Judging {
            rules: judging,
            small: BodySlots::is_small(length),
            deadline,
        });
        Ok(Some(usize::try_from(most).unwrap_or(usize::MAX)))
    }

    /// What the rules that were to judge a request's body make of it.
    pub async fn body(
        &self,
        environment: &EnvironmentId,
        name: &DomainName,
        request: &http::request::Parts,
        body: &Bytes,
    ) -> Result<(), Rejection> {
        let Some(Judging {
            rules,
            small,
            deadline,
        }) = request.extensions.get::<Judging>()
        else {
            return Ok(());
        };
        let (method, path) = (request.method.as_str(), request.uri.path());
        let asked = Asked {
            environment,
            name,
            method,
            path,
        };
        let coding = Coding::of(&request.headers);
        // A body that came small takes a large one's turn as well when decompressing it takes
        // more: waited for when a rule enforces, as the first was, within the time left of
        // the request's; once, for every judgement of it, held or not come.
        let enforced = rules.iter().any(|(rule, _)| rule.mode == RuleMode::Enforce);
        let larger = small.then(|| Larger {
            turns: self.slots.larger(),
            until: enforced.then_some(*deadline),
            taken: Arc::default(),
        });
        // Judged once for each way the rules read it.
        let mut judged: Vec<((BodyKind, u64), Result<Judged, inspect::Unreadable>)> = Vec::new();
        let mut refused = None;
        for (rule, kind) in rules {
            let key = (*kind, rule.max_body);
            let result = match judged.iter().find(|(done, _)| *done == key) {
                Some((_, result)) => result.clone(),
                None => {
                    let result = judge(
                        *kind,
                        coding.clone(),
                        body.clone(),
                        rule.max_body,
                        larger.clone(),
                    )
                    .await;
                    judged.push((key, result.clone()));
                    result
                }
            };
            let (status, finding, tools) = match result {
                Ok(Judged {
                    tools,
                    finding: None,
                }) => {
                    debug!(%environment, rule = %rule.name, %name, method, path, tools = %tools, body = body.len(), "a request rule let the body through");
                    continue;
                }
                Ok(Judged {
                    tools,
                    finding: Some(finding),
                }) => (StatusCode::FORBIDDEN, finding, Some(tools)),
                Err(unreadable) => (unreadable.status(), unreadable_finding(&unreadable), None),
            };
            match rule.mode {
                RuleMode::Enforce => {
                    let refusal = self.refuse(&asked, rule, status, &finding);
                    refused.get_or_insert(refusal);
                }
                RuleMode::Observe => {
                    let reason = if status == StatusCode::FORBIDDEN {
                        finding.reason
                    } else {
                        format!("not inspected: {}", finding.reason)
                    };
                    self.observed(&asked, rule, &reason, tools.as_ref(), Some(body.len()));
                }
                RuleMode::Off => {}
            }
        }
        refused.map_or(Ok(()), Err)
    }

    /// The body of a request rules were to judge is longer than any of them reads, `limit`:
    /// whether it goes on unseen. Refused when a rule that enforces was to judge it; noted,
    /// and let through, otherwise.
    pub fn body_too_large(
        &self,
        environment: &EnvironmentId,
        name: &DomainName,
        request: &http::request::Parts,
        limit: usize,
    ) -> Result<(), Rejection> {
        let Some(Judging { rules, .. }) = request.extensions.get::<Judging>() else {
            return Ok(());
        };
        let (method, path) = (request.method.as_str(), request.uri.path());
        let asked = Asked {
            environment,
            name,
            method,
            path,
        };
        let mut refused = None;
        for (rule, _) in rules {
            match rule.mode {
                RuleMode::Enforce => {
                    let refusal = self.refuse(
                        &asked,
                        rule,
                        StatusCode::PAYLOAD_TOO_LARGE,
                        &too_large(rule),
                    );
                    refused.get_or_insert(refusal);
                }
                RuleMode::Observe => self.observed(
                    &asked,
                    rule,
                    &format!("not inspected: the body is over {} bytes", rule.max_body),
                    None,
                    Some(limit),
                ),
                RuleMode::Off => {}
            }
        }
        refused.map_or(Ok(()), Err)
    }
}

/// The turn of a large body a body that came small may take, for all the judgements of it.
#[derive(Clone)]
struct Larger {
    turns: inspect::LargerTurns,
    /// Until when it is waited for; not at all, observing alone.
    until: Option<tokio::time::Instant>,
    /// Asked for once, for every judgement: once taken, held until the last is done with
    /// it; once it did not come, not asked for again.
    taken: Arc<std::sync::OnceLock<Option<tokio::sync::OwnedSemaphorePermit>>>,
}

/// Judges a body on a blocking thread: its parse is as slow as it is long. `larger` gives the
/// turn of a large body to read on with, should decompressing the body take more than a
/// small one is for.
async fn judge(
    kind: BodyKind,
    coding: Coding,
    body: Bytes,
    limit: u64,
    larger: Option<Larger>,
) -> Result<Judged, inspect::Unreadable> {
    tokio::task::spawn_blocking(move || {
        inspect::judge_taking_turns(kind, &coding, &body, limit, &mut || {
            let Some(larger) = &larger else {
                return true;
            };
            larger
                .taken
                .get_or_init(|| larger.turns.take(larger.until))
                .is_some()
        })
    })
    .await
    .unwrap_or_else(|error| {
        warn!(%error, "the inspection of a request body failed");
        Err(inspect::Unreadable::Failed)
    })
}

fn too_large(rule: &RequestRule) -> Finding {
    Finding::new(
        format!(
            "the body is over {} bytes, the most the rule reads",
            rule.max_body
        ),
        "not a matter of permission: send less in one request (fewer or smaller images and files, a shorter conversation); or tell the user, whose administrator may raise the rule's max_body",
    )
}

fn unreadable_finding(unreadable: &inspect::Unreadable) -> Finding {
    use inspect::Unreadable;
    let advice = match unreadable {
        Unreadable::Coding(_) => {
            "not a matter of permission: send the body uncompressed, or compressed with gzip or zstd"
        }
        Unreadable::TooLarge(_) => {
            "not a matter of permission: send less in one request (fewer or smaller images and files, a shorter conversation); or tell the user, whose administrator may raise the rule's max_body"
        }
        Unreadable::Undecodable(_) => {
            "not a matter of permission: send the body compressed as its Content-Encoding says, or uncompressed"
        }
        Unreadable::NotUtf8 | Unreadable::NotJson { .. } => {
            "not a matter of permission: send the body as the API documents it, as JSON in UTF-8, each key once in an object"
        }
        Unreadable::Failed => {
            "not a matter of permission: try again; tell the user if it goes on, whose administrator would look into ProxyBox's log"
        }
        Unreadable::NoTurn => {
            "not a matter of permission: try again later; large bodies are inspected one at a time"
        }
    };
    // Its text is ProxyBox's own, and the place in the body: nothing of the body itself.
    Finding::new(unreadable.to_string(), advice)
}

/// Notes what `rule`, an observing one, would refuse, or could not look into, of what
/// `environment` sent to `name`: `what` says which request or connection it was.
#[allow(clippy::too_many_arguments)]
pub(crate) fn observed(
    policy: &SharedPolicy,
    environment: &EnvironmentId,
    rule: &RequestRule,
    name: &DomainName,
    what: &str,
    reason: &str,
    tools: Option<&ToolKinds>,
    body: Option<usize>,
) {
    let reason = shown(reason);
    let what = shown(what);
    let mut detail = String::new();
    if let Some(tools) = tools.filter(|tools| !tools.is_empty()) {
        let _ = write!(detail, " tools={tools}");
    }
    if let Some(body) = body {
        let _ = write!(detail, " body={body}");
    }
    info!(
        %environment,
        rule = %rule.name,
        %name,
        what,
        reason,
        tools = tools.map(ToString::to_string).unwrap_or_default(),
        body,
        "observed by a request rule: would be refused when it enforces{detail}"
    );
    read(policy).audit().count(
        "request_rule.observed",
        environment,
        rule.name.as_str(),
        serde_json::json!({ "host": name.as_str(), "reason": reason }),
        Timestamp::now(),
    );
}

/// The tunnels open to hosts, the bytes of which nobody looks at, and the connections
/// switched to another protocol on hosts looked into, which nobody looks at either from then
/// on: each until it ends, to be cut when a request rule comes to apply to it.
#[derive(Debug, Default)]
pub struct Tunnels {
    open: Mutex<HashMap<u64, Open>>,
    next: AtomicU64,
}

#[derive(Debug)]
struct Open {
    environment: EnvironmentId,
    name: DomainName,
    /// Whether rules applied to it already when it was decided on: observing ones, which let
    /// it through unseen (it came by address, or over raw TCP).
    ruled: bool,
    cut: Arc<Cut>,
}

/// Whether one that was decided on with no rules or rules that observe (`ruled`) is to be
/// cut under `rules`: when one of them enforces, or when they observe and it was not decided
/// on under them, and so is not noted as theirs.
fn cuts(rules: &Applying, ruled: bool) -> bool {
    rules.enforced() || (!ruled && !rules.is_empty())
}

/// The one waiting on a cut: reading, writing, or waiting for it alone.
const READING: usize = 0;
const WRITING: usize = 1;
const WAITING: usize = 2;

/// Whether a tunnel was cut, and who waits on it.
#[derive(Debug, Default)]
struct Cut {
    done: AtomicBool,
    wakers: Mutex<[Option<Waker>; 3]>,
}

impl Cut {
    fn cut(&self) {
        self.done.store(true, Ordering::SeqCst);
        let wakers = std::mem::take(&mut *self.wakers.lock().unwrap_or_else(|p| p.into_inner()));
        for waker in wakers.into_iter().flatten() {
            waker.wake();
        }
    }

    /// Whether it was cut; if not, `cx` is woken when it is. `side` is who waits:
    /// [`READING`], [`WRITING`] or [`WAITING`].
    fn is_cut(&self, side: usize, cx: &Context<'_>) -> bool {
        if self.done.load(Ordering::SeqCst) {
            return true;
        }
        let mut wakers = self.wakers.lock().unwrap_or_else(|p| p.into_inner());
        match &mut wakers[side] {
            Some(waker) if waker.will_wake(cx.waker()) => {}
            slot => *slot = Some(cx.waker().clone()),
        }
        drop(wakers);
        self.done.load(Ordering::SeqCst)
    }
}

impl Tunnels {
    /// `stream`, a tunnel of `environment`'s to `name`, kept among the open ones until it
    /// is dropped; `ruled` says whether rules applied to it already when it was decided on.
    /// None when the rules of `policy` changed since in a way that would cut it: refused, for
    /// the client to connect again and have it decided under them.
    pub fn open<S>(
        self: &Arc<Self>,
        policy: &SharedPolicy,
        environment: EnvironmentId,
        name: DomainName,
        ruled: bool,
        stream: S,
    ) -> Option<Severable<S>> {
        let kept = self.keep(policy, environment, name, ruled)?;
        Some(Severable {
            inner: stream,
            kept,
        })
    }

    /// A connection of `environment`'s to `name` switched to another protocol, kept among
    /// the open ones until what it gives is dropped, which resolves once it is to be cut.
    /// No rule applied to it when its switch was asked for (they refuse switches), so any
    /// that applies to it now, or comes to, cuts it.
    pub fn switched(
        self: &Arc<Self>,
        policy: &SharedPolicy,
        environment: EnvironmentId,
        name: DomainName,
    ) -> mondenkind_http::SwitchedUntil {
        let kept = self.keep(policy, environment, name, false);
        Box::pin(async move {
            if let Some(kept) = kept {
                std::future::poll_fn(|cx| {
                    if kept.cut.is_cut(WAITING, cx) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
        })
    }

    /// Keeps one among the open ones, unless the rules of `policy` would cut it now: decided
    /// and kept under the same hold of the policy, so that rules changed after are cut by
    /// [`cut_tunnels_as_rules_change`], which looks at the open ones once the change is made.
    fn keep(
        self: &Arc<Self>,
        policy: &SharedPolicy,
        environment: EnvironmentId,
        name: DomainName,
        ruled: bool,
    ) -> Option<Kept> {
        let policy = read(policy);
        let rules = Applying::of(&policy, &environment, &name);
        if cuts(&rules, ruled) {
            info!(%environment, %name, rules = rules.names(), "refused a tunnel: the request rules changed while it was made");
            return None;
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let cut = Arc::new(Cut::default());
        self.lock().insert(
            id,
            Open {
                environment,
                name,
                ruled,
                cut: cut.clone(),
            },
        );
        drop(policy);
        Some(Kept {
            cut,
            tunnels: Arc::downgrade(self),
            id,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Open>> {
        self.open.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// How many are open.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Cuts the tunnels `policy`'s rules apply to now: every one an enforcing rule applies
    /// to, and those an observing rule applies to that no rule applied to when they were
    /// opened, which it looks into now. How many were cut.
    pub fn cut_ruled(&self, policy: &PersistentPolicy) -> usize {
        let open = self.lock();
        let mut cut = 0;
        for tunnel in open.values() {
            if tunnel.cut.done.load(Ordering::SeqCst) {
                continue;
            }
            let rules = Applying::of(policy, &tunnel.environment, &tunnel.name);
            if cuts(&rules, tunnel.ruled) {
                info!(environment = %tunnel.environment, name = %tunnel.name, rules = rules.names(), "cut a tunnel: a request rule applies to it now");
                tunnel.cut.cut();
                cut += 1;
            }
        }
        cut
    }
}

/// Cuts the tunnels rules come to apply to, as the policy changes, until `policy` is gone.
pub async fn cut_tunnels_as_rules_change(policy: SharedPolicy, tunnels: Arc<Tunnels>) {
    let mut changes = read(&policy).changes();
    while changes.changed().await.is_ok() {
        let cut = tunnels.cut_ruled(&read(&policy));
        if cut > 0 {
            info!(cut, "cut the tunnels request rules apply to now");
        }
    }
}

/// One among the open ones, until it is dropped.
struct Kept {
    cut: Arc<Cut>,
    tunnels: Weak<Tunnels>,
    id: u64,
}

impl Drop for Kept {
    fn drop(&mut self) {
        if let Some(tunnels) = self.tunnels.upgrade() {
            tunnels.lock().remove(&self.id);
        }
    }
}

/// A tunnel's stream, which fails once the tunnel is cut, and leaves the open ones when it
/// is dropped.
pub struct Severable<S> {
    inner: S,
    kept: Kept,
}

fn cut_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        "cut by ProxyBox: a request rule applies to the host now",
    )
}

impl<S: AsyncRead + Unpin> AsyncRead for Severable<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.kept.cut.is_cut(READING, cx) {
            return Poll::Ready(Err(cut_error()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Severable<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.kept.cut.is_cut(WRITING, cx) {
            return Poll::Ready(Err(cut_error()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.kept.cut.is_cut(WRITING, cx) {
            return Poll::Ready(Err(cut_error()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
