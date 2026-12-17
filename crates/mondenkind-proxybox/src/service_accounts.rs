//! Tokens of the cluster's service accounts, for `kubernetes-service-account` secrets.
//!
//! ProxyBox asks the API server of the cluster it runs in, as its own service account, for a
//! token of the account a secret names (a TokenRequest: `create` on `serviceaccounts/token`),
//! keeps it, and asks for another once most of its life has gone, as the kubelet does for
//! pods. The tokens go into requests alone: no environment reads one.
//!
//! Which accounts ProxyBox may ask for is the cluster's RBAC to say, not ProxyBox's: it asks
//! for whichever one the definitions name, and the API server refuses those its role does not
//! cover.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use mondenkind_store::KubernetesServiceAccount;
use tracing::{debug, info};

use crate::secrets::Secret;

/// How long the tokens asked for last. The API server may give them longer, never shorter
/// than ten minutes; what it says is what is kept.
pub const TOKEN_LIFETIME: SignedDuration = SignedDuration::from_hours(1);

/// A token, and when it stops being good.
#[derive(Clone, Debug)]
pub struct IssuedToken {
    pub token: Secret,
    pub expires_at: Timestamp,
}

#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    #[error(
        "ProxyBox has no way to the cluster's API server (it runs in no cluster, and no kubeconfig names one): {0}"
    )]
    NoCluster(String),
    #[error(
        "the API server refused a token of {account}: {reason} (ProxyBox's service account needs create on serviceaccounts/token for it)"
    )]
    Forbidden {
        account: KubernetesServiceAccount,
        reason: String,
    },
    #[error("the API server knows no service account {account}: {reason}")]
    NotFound {
        account: KubernetesServiceAccount,
        reason: String,
    },
    #[error("the API server gave no token of {account}: {reason}")]
    Failed {
        account: KubernetesServiceAccount,
        reason: String,
    },
}

/// Who makes the tokens: the API server, or a fake in tests.
#[async_trait::async_trait]
pub trait TokenIssuer: Send + Sync {
    /// A token of `account`, asked to last `lifetime`.
    async fn issue(
        &self,
        account: &KubernetesServiceAccount,
        lifetime: SignedDuration,
    ) -> Result<IssuedToken, IssueError>;
}

/// The API server of the cluster ProxyBox runs in, through its pod's service account (or a
/// kubeconfig, outside a cluster). Reached when the first token is wanted, so that a ProxyBox
/// that never wants one needs no cluster.
#[derive(Default)]
pub struct KubeIssuer {
    client: tokio::sync::Mutex<Option<kube::Client>>,
}

impl KubeIssuer {
    async fn client(&self) -> Result<kube::Client, IssueError> {
        let mut client = self.client.lock().await;
        if let Some(client) = client.as_ref() {
            return Ok(client.clone());
        }
        mondenkind_tailnet::ensure_crypto_provider();
        let made = kube::Client::try_default()
            .await
            .map_err(|e| IssueError::NoCluster(e.to_string()))?;
        *client = Some(made.clone());
        Ok(made)
    }
}

#[async_trait::async_trait]
impl TokenIssuer for KubeIssuer {
    async fn issue(
        &self,
        account: &KubernetesServiceAccount,
        lifetime: SignedDuration,
    ) -> Result<IssuedToken, IssueError> {
        use k8s_openapi::api::authentication::v1::{TokenRequest, TokenRequestSpec};
        use k8s_openapi::api::core::v1::ServiceAccount;
        use kube::api::{Api, PostParams};

        let client = self.client().await?;
        let accounts: Api<ServiceAccount> = Api::namespaced(client, &account.namespace);
        let request = TokenRequest {
            spec: TokenRequestSpec {
                // The API server's own audiences: the token is for it, and for nothing else.
                audiences: Vec::new(),
                bound_object_ref: None,
                expiration_seconds: Some(lifetime.as_secs()),
            },
            ..TokenRequest::default()
        };
        let answer = accounts
            .create_token_request(&account.service_account, &PostParams::default(), &request)
            .await
            .map_err(|error| {
                let account = account.clone();
                match error {
                    kube::Error::Api(status) if status.code == 403 => IssueError::Forbidden {
                        account,
                        reason: status.message,
                    },
                    kube::Error::Api(status) if status.code == 404 => IssueError::NotFound {
                        account,
                        reason: status.message,
                    },
                    other => IssueError::Failed {
                        account,
                        reason: other.to_string(),
                    },
                }
            })?;
        let Some(status) = answer.status.filter(|status| !status.token.is_empty()) else {
            return Err(IssueError::Failed {
                account: account.clone(),
                reason: "its answer has no token".to_owned(),
            });
        };
        // k8s-openapi has a jiff of its own.
        let expires_at = Timestamp::from_second(status.expiration_timestamp.0.as_second())
            .map_err(|e| IssueError::Failed {
                account: account.clone(),
                reason: format!("its answer's expirationTimestamp: {e}"),
            })?;
        Ok(IssuedToken {
            token: Secret::new(status.token),
            expires_at,
        })
    }
}

/// A token kept, and when another is to be asked for.
struct Kept {
    issued: IssuedToken,
    renew_at: Timestamp,
}

/// Makes the tokens of service accounts through `issuer`, and keeps them while they are good.
pub struct ServiceAccounts {
    issuer: Arc<dyn TokenIssuer>,
    kept: Mutex<HashMap<KubernetesServiceAccount, Kept>>,
    /// One request to the API server at a time for each account: those waiting meanwhile take
    /// the token it brings.
    asking: Mutex<HashMap<KubernetesServiceAccount, Arc<tokio::sync::Mutex<()>>>>,
}

impl ServiceAccounts {
    pub fn new(issuer: Arc<dyn TokenIssuer>) -> Self {
        Self {
            issuer,
            kept: Mutex::new(HashMap::new()),
            asking: Mutex::new(HashMap::new()),
        }
    }

    /// Through the API server of the cluster ProxyBox runs in.
    pub fn in_cluster() -> Self {
        Self::new(Arc::new(KubeIssuer::default()))
    }

    /// A token of `account`: the one kept, else a new one.
    pub async fn token(
        &self,
        account: &KubernetesServiceAccount,
    ) -> Result<IssuedToken, IssueError> {
        if let Some(issued) = self.kept_for(account, Timestamp::now()) {
            return Ok(issued);
        }
        let lock = self
            .asking
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(account.clone())
            .or_default()
            .clone();
        let _asking = lock.lock().await;
        // Brought while this waited.
        let now = Timestamp::now();
        if let Some(issued) = self.kept_for(account, now) {
            return Ok(issued);
        }
        let issued = self.issuer.issue(account, TOKEN_LIFETIME).await?;
        // A fifth of its life left, another is asked for; never later than a minute before it
        // runs out, whatever the API server gave.
        let life = issued.expires_at.duration_since(now);
        let renew_at = (now + life * 4 / 5).min(issued.expires_at - SignedDuration::from_mins(1));
        info!(%account, expires_at = %issued.expires_at, "service account token issued");
        debug!(%account, %renew_at, "service account token kept");
        self.kept.lock().unwrap_or_else(|e| e.into_inner()).insert(
            account.clone(),
            Kept {
                issued: issued.clone(),
                renew_at,
            },
        );
        Ok(issued)
    }

    fn kept_for(&self, account: &KubernetesServiceAccount, now: Timestamp) -> Option<IssuedToken> {
        self.kept
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(account)
            .filter(|kept| now < kept.renew_at)
            .map(|kept| kept.issued.clone())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// Makes `<namespace>/<name>#<n>` tokens, the `n`th asked for, good for `lifetime` from
    /// now or for what was asked; refuses the accounts in `refused`.
    pub(crate) struct FakeIssuer {
        pub(crate) issued: AtomicU64,
        pub(crate) lifetime: Option<SignedDuration>,
        pub(crate) refused: Vec<KubernetesServiceAccount>,
    }

    impl FakeIssuer {
        pub(crate) fn new() -> Self {
            Self {
                issued: AtomicU64::new(0),
                lifetime: None,
                refused: Vec::new(),
            }
        }
    }

    #[async_trait::async_trait]
    impl TokenIssuer for FakeIssuer {
        async fn issue(
            &self,
            account: &KubernetesServiceAccount,
            lifetime: SignedDuration,
        ) -> Result<IssuedToken, IssueError> {
            if self.refused.contains(account) {
                return Err(IssueError::Forbidden {
                    account: account.clone(),
                    reason: "serviceaccounts \"x\" is forbidden".to_owned(),
                });
            }
            let n = self.issued.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(IssuedToken {
                token: Secret::new(format!("{account}#{n}")),
                expires_at: Timestamp::now() + self.lifetime.unwrap_or(lifetime),
            })
        }
    }

    fn account(namespace: &str, name: &str) -> KubernetesServiceAccount {
        KubernetesServiceAccount::new(namespace, name).unwrap()
    }

    #[tokio::test]
    async fn a_token_is_kept_for_its_account_and_each_account_has_its_own() {
        let issuer = Arc::new(FakeIssuer::new());
        let accounts = ServiceAccounts::new(issuer.clone());
        let alice = account("agents", "alice");
        let bob = account("agents", "bob");
        let first = accounts.token(&alice).await.unwrap();
        assert_eq!(first.token.expose(), "agents/alice#1");
        assert!(first.expires_at > Timestamp::now() + SignedDuration::from_mins(59));
        assert_eq!(
            accounts.token(&alice).await.unwrap().token.expose(),
            "agents/alice#1"
        );
        assert_eq!(
            accounts.token(&bob).await.unwrap().token.expose(),
            "agents/bob#2"
        );
        // The same name in another namespace is another account.
        let other = account("lab", "alice");
        assert_eq!(
            accounts.token(&other).await.unwrap().token.expose(),
            "lab/alice#3"
        );
        assert_eq!(issuer.issued.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn requests_at_once_ask_the_api_server_once() {
        let issuer = Arc::new(FakeIssuer::new());
        let accounts = Arc::new(ServiceAccounts::new(issuer.clone()));
        let alice = account("agents", "alice");
        let asked: Vec<_> = (0..8)
            .map(|_| {
                let accounts = accounts.clone();
                let alice = alice.clone();
                tokio::spawn(async move { accounts.token(&alice).await.unwrap() })
            })
            .collect();
        for one in asked {
            assert_eq!(one.await.unwrap().token.expose(), "agents/alice#1");
        }
        assert_eq!(issuer.issued.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_token_near_its_end_is_replaced_before_it_runs_out() {
        // A token with less than a minute to go is not kept at all: the next request gets
        // a new one.
        let issuer = Arc::new(FakeIssuer {
            lifetime: Some(SignedDuration::from_secs(50)),
            ..FakeIssuer::new()
        });
        let accounts = ServiceAccounts::new(issuer.clone());
        let alice = account("agents", "alice");
        assert_eq!(
            accounts.token(&alice).await.unwrap().token.expose(),
            "agents/alice#1"
        );
        assert_eq!(
            accounts.token(&alice).await.unwrap().token.expose(),
            "agents/alice#2"
        );
        // Four fifths of an hour from now, the hour's token is asked for again.
        let accounts = ServiceAccounts::new(Arc::new(FakeIssuer::new()));
        accounts.token(&alice).await.unwrap();
        let now = Timestamp::now();
        assert!(
            accounts
                .kept_for(&alice, now + SignedDuration::from_mins(47))
                .is_some()
        );
        assert!(
            accounts
                .kept_for(&alice, now + SignedDuration::from_mins(49))
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_refusal_is_not_kept() {
        let alice = account("agents", "alice");
        let issuer = Arc::new(FakeIssuer {
            refused: vec![alice.clone()],
            ..FakeIssuer::new()
        });
        let accounts = ServiceAccounts::new(issuer.clone());
        let error = accounts.token(&alice).await.unwrap_err().to_string();
        assert!(error.contains("agents/alice"), "{error}");
        assert!(error.contains("create on serviceaccounts/token"), "{error}");
        assert!(accounts.token(&alice).await.is_err());
        assert_eq!(issuer.issued.load(Ordering::SeqCst), 0);
    }
}
