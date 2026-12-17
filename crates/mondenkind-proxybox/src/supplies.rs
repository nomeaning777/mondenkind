//! Secrets whose values ProxyBox does not have, and asks for when a request wants one
//! (`supplied = true` in the definitions).
//!
//! ProxyBox cannot run a command where its operator is signed in: `gh auth token` on
//! somebody's own machine, say, from the container ProxyBox runs in. So it is the other way
//! round: whoever runs ProxyBox asks the admin API which secrets are wanted
//! (`GET /v1/supplies`, which is held until one is), gets the value, and gives it back
//! (`PUT /v1/supplies/{owner}/{name}`). The request that wanted it waits for that.
//!
//! A value is kept in memory until the time that came with it, so that the requests of one
//! `git clone` do not each ask; it is never written to the store, and is gone when ProxyBox
//! stops or the definitions change.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use jiff::Timestamp;
use mondenkind_core::SecretRef;
use tokio::sync::{Notify, oneshot};
use tokio::time::Instant;

use crate::secrets::Secret;

/// How long a request waits for a value: long enough for a command that asks its service
/// for a new token, and shorter than clients wait for an answer.
pub const WAIT: Duration = Duration::from_secs(20);

/// A value as it was supplied.
#[derive(Clone, Debug)]
pub struct Supplied {
    pub value: Secret,
    /// Until when it is used; asked for again after it.
    pub until: Timestamp,
}

/// Why there is no value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SupplyError {
    /// Whoever supplies it said that they cannot.
    #[error("{0}")]
    Failed(String),
    #[error(
        "nobody supplied its value within {} seconds; whoever runs ProxyBox supplies it (`mondenkind local up` starts what does, on the machine it runs on)",
        .0.as_secs()
    )]
    Unanswered(Duration),
    /// The request was let through by definitions that no longer hold: the destination it
    /// goes to may be one the secret is not for any more.
    #[error("the definitions changed while its value was asked for; try again")]
    Changed,
}

type Answer = Result<Supplied, SupplyError>;

#[derive(Default)]
struct State {
    held: BTreeMap<SecretRef, Supplied>,
    /// The secrets asked for and not answered yet, each with the requests waiting for it.
    wanted: BTreeMap<SecretRef, Vec<oneshot::Sender<Answer>>>,
}

/// What is held, and what is wanted.
#[derive(Default)]
pub struct Supplies {
    state: Mutex<State>,
    /// Told when a secret is wanted that was not before.
    asked: Notify,
}

impl Supplies {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The value of `secret`: the one held, while it is good, or a new one, asked for and
    /// waited for `within` so long. Requests that want the same secret at once ask once.
    pub async fn value(&self, secret: &SecretRef, within: Duration) -> Answer {
        let answer = {
            let mut state = self.state();
            let now = Timestamp::now();
            if let Some(held) = state.held.get(secret) {
                if held.until > now {
                    return Ok(held.clone());
                }
                state.held.remove(secret);
            }
            let (sender, answer) = oneshot::channel();
            state.wanted.entry(secret.clone()).or_default().push(sender);
            answer
        };
        self.asked.notify_waiters();
        match tokio::time::timeout(within, answer).await {
            Ok(Ok(answer)) => answer,
            // The question was dropped, which only `forget` does.
            Ok(Err(_)) => Err(SupplyError::Changed),
            Err(_) => Err(SupplyError::Unanswered(within)),
        }
    }

    /// The secrets wanted now; when there are none, the first ones wanted within `wait`.
    pub async fn wanted(&self, wait: Duration) -> Vec<SecretRef> {
        let deadline = Instant::now() + wait;
        loop {
            // Listening before looking, so that what is asked in between is heard.
            let mut asked = std::pin::pin!(self.asked.notified());
            asked.as_mut().enable();
            let wanted: Vec<SecretRef> = {
                let mut state = self.state();
                // What every request gave up on is not wanted any more.
                state.wanted.retain(|_, waiting| {
                    waiting.retain(|sender| !sender.is_closed());
                    !waiting.is_empty()
                });
                state.wanted.keys().cloned().collect()
            };
            if !wanted.is_empty() || tokio::time::timeout_at(deadline, asked).await.is_err() {
                return wanted;
            }
        }
    }

    /// Takes `value` as `secret`'s until `until`, and gives it to the requests waiting.
    pub fn supply(&self, secret: &SecretRef, value: Secret, until: Timestamp) {
        let supplied = Supplied { value, until };
        let mut state = self.state();
        for waiting in state.wanted.remove(secret).unwrap_or_default() {
            // One that gave up since has nobody to tell.
            let _ = waiting.send(Ok(supplied.clone()));
        }
        state.held.insert(secret.clone(), supplied);
    }

    /// Tells the requests waiting for `secret` that there is no value, and why. A later
    /// request asks again.
    pub fn fail(&self, secret: &SecretRef, reason: String) {
        for waiting in self.state().wanted.remove(secret).unwrap_or_default() {
            let _ = waiting.send(Err(SupplyError::Failed(reason.clone())));
        }
    }

    /// Forgets every value held, and has the requests that wait for one fail: the definitions
    /// changed, and with them perhaps where a secret's value comes from and where it goes. A
    /// request let through by the old ones is not to carry a value supplied for the new.
    pub fn forget(&self) {
        let mut state = self.state();
        state.held.clear();
        state.wanted.clear();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn github() -> SecretRef {
        "user:local/github".parse().unwrap()
    }

    fn in_a_minute() -> Timestamp {
        Timestamp::now() + jiff::SignedDuration::from_mins(1)
    }

    #[tokio::test]
    async fn a_value_is_asked_for_once_and_kept_until_its_time() {
        let supplies = Arc::new(Supplies::default());
        assert!(supplies.wanted(Duration::ZERO).await.is_empty());

        // Whoever supplies is waiting already when the requests come.
        let asking = tokio::spawn({
            let supplies = supplies.clone();
            async move { supplies.wanted(Duration::from_secs(30)).await }
        });
        let requests: Vec<_> = (0..2)
            .map(|_| {
                let supplies = supplies.clone();
                tokio::spawn(async move { supplies.value(&github(), WAIT).await })
            })
            .collect();
        assert_eq!(asking.await.unwrap(), vec![github()]);
        // Both are waiting before the answer, so that one answer serves them.
        while supplies.state().wanted[&github()].len() < 2 {
            tokio::task::yield_now().await;
        }
        supplies.supply(&github(), Secret::new("gho_1".into()), in_a_minute());
        for request in requests {
            assert_eq!(request.await.unwrap().unwrap().value.expose(), "gho_1");
        }

        // Held: nothing is asked, and nothing waits.
        let held = supplies.value(&github(), Duration::ZERO).await.unwrap();
        assert_eq!(held.value.expose(), "gho_1");
        assert!(supplies.wanted(Duration::ZERO).await.is_empty());

        // Past its time it is asked for again, as it is once forgotten.
        supplies.supply(&github(), Secret::new("gho_2".into()), Timestamp::now());
        let late = supplies.value(&github(), Duration::ZERO).await;
        assert_eq!(
            late.unwrap_err(),
            SupplyError::Unanswered(Duration::ZERO),
            "the value was past its time"
        );
        supplies.supply(&github(), Secret::new("gho_3".into()), in_a_minute());
        supplies.forget();
        assert!(supplies.value(&github(), Duration::ZERO).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_hears_why_there_is_no_value_or_gives_up() {
        let supplies = Arc::new(Supplies::default());
        let request = tokio::spawn({
            let supplies = supplies.clone();
            async move { supplies.value(&github(), WAIT).await }
        });
        assert_eq!(supplies.wanted(WAIT).await, vec![github()]);
        supplies.fail(&github(), "`gh auth token` failed".to_owned());
        assert_eq!(
            request.await.unwrap().unwrap_err(),
            SupplyError::Failed("`gh auth token` failed".to_owned())
        );

        // One that waits while the definitions change gets no value supplied for the new ones.
        let request = tokio::spawn({
            let supplies = supplies.clone();
            async move { supplies.value(&github(), WAIT).await }
        });
        assert_eq!(supplies.wanted(WAIT).await, vec![github()]);
        supplies.forget();
        supplies.supply(&github(), Secret::new("gho_new".into()), in_a_minute());
        assert_eq!(request.await.unwrap().unwrap_err(), SupplyError::Changed);
        supplies.forget();

        // Unanswered, the request gives up, and what it wanted is not asked for any more.
        let error = supplies.value(&github(), WAIT).await.unwrap_err();
        assert_eq!(error, SupplyError::Unanswered(WAIT));
        assert!(supplies.wanted(Duration::ZERO).await.is_empty());
    }
}
