//! A small client for the environment API: JSON in, JSON out, errors as the API reports them.

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use mondenkind_api as api;
use serde::Serialize;
use serde::de::DeserializeOwned;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("cannot reach ProxyBox at {endpoint}: {}", root_cause(source))]
    Transport {
        endpoint: Uri,
        #[source]
        source: Box<hyper_util::client::legacy::Error>,
    },
    #[error("could not read the response: {0}")]
    Body(#[source] hyper::Error),
    #[error("ProxyBox answered HTTP {status} with something other than an API response")]
    Unexpected { status: StatusCode },
    #[error("could not build the request: {0}")]
    Request(#[source] http::Error),
    #[error("could not encode the request: {0}")]
    Encode(#[source] serde_json::Error),
    /// ProxyBox refused the call; the message is meant for the user.
    #[error("{} ({})", .error.message, code(.error.code))]
    Api {
        status: StatusCode,
        error: api::Error,
    },
}

/// The innermost cause, which for connection failures is the OS error worth reading.
fn root_cause(error: &(dyn std::error::Error + 'static)) -> String {
    let mut cause = error;
    while let Some(next) = cause.source() {
        cause = next;
    }
    cause.to_string()
}

/// What `GET /v1/env` answered ([`Client::env_if_changed`]).
#[derive(Debug)]
pub struct EnvAnswer {
    /// The variables with the tag of the answer; none when they are still those of the tag
    /// asked with.
    pub changed: Option<(Vec<api::EnvVariable>, Option<String>)>,
    /// Whether ProxyBox holds back an answer as asked (`Preference-Applied: wait`): then the
    /// next question can follow at once. An older one answers at once and says nothing.
    pub waits: bool,
    /// The generation of ProxyBox's policy the answer is of (`Mondenkind-Generation`), to be
    /// given back with the next question once everything it is of was looked at; none from
    /// an older ProxyBox.
    pub generation: Option<String>,
}

/// The header of `GET /v1/env` that carries the generation of ProxyBox's policy.
const GENERATION: &str = "mondenkind-generation";

/// Whether the answer says it applied a wait of a second or more (`Preference-Applied`).
fn applies_wait(headers: &http::HeaderMap) -> bool {
    headers
        .get_all("preference-applied")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|preference| preference.split_once('='))
        .any(|(name, value)| {
            name.trim().eq_ignore_ascii_case("wait")
                && value
                    .trim()
                    .trim_matches('"')
                    .parse::<u64>()
                    .is_ok_and(|s| s > 0)
        })
}

/// The wire name of an error code, as in `not_requestable`.
fn code(code: api::ErrorCode) -> String {
    serde_json::to_value(code)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{code:?}"))
}

/// `text` as one segment of a path: every byte but letters, digits and `-._~` is
/// percent-encoded, so that a `/`, `?` or `#` in what was typed cannot reach another route.
fn path_segment(text: &str) -> String {
    let mut segment = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            segment.push(char::from(byte));
        } else {
            segment.push_str(&format!("%{byte:02X}"));
        }
    }
    segment
}

/// Talks to one ProxyBox.
#[derive(Clone, Debug)]
pub struct Client {
    endpoint: Uri,
    http: HyperClient<HttpConnector, Full<Bytes>>,
    /// `Bearer <token>`, for the admin API; marked sensitive, so that `Debug` hides it.
    authorization: Option<HeaderValue>,
}

impl Client {
    pub fn new(endpoint: Uri) -> Self {
        Self {
            endpoint,
            http: HyperClient::builder(TokioExecutor::new()).build_http(),
            authorization: None,
        }
    }

    /// The same, showing the admin API's `token` with every call.
    pub fn with_token(mut self, token: &str) -> Result<Self, ClientError> {
        let mut value = HeaderValue::try_from(format!("Bearer {token}"))
            .map_err(|error| ClientError::Request(error.into()))?;
        value.set_sensitive(true);
        self.authorization = Some(value);
        Ok(self)
    }

    pub async fn environment(&self) -> Result<api::Environment, ClientError> {
        self.call(Method::GET, "/environment", None::<&()>).await
    }

    pub async fn requests(&self) -> Result<Vec<api::PermissionRequest>, ClientError> {
        self.call(Method::GET, "/requests", None::<&()>).await
    }

    /// What this machine needs to set itself up: ProxyBox's listeners as reached, and more.
    pub async fn setup(&self) -> Result<api::Setup, ClientError> {
        self.call(Method::GET, "/setup", None::<&()>).await
    }

    /// The CLI binary ProxyBox hands out for `os`/`arch`.
    pub async fn cli_binary(&self, os: &str, arch: &str) -> Result<Bytes, ClientError> {
        self.get_bytes(&format!("/cli/{os}/{arch}")).await
    }

    /// GCP through workload identity federation: the audience and the roles held.
    pub async fn gcp(&self) -> Result<api::Gcp, ClientError> {
        self.call(Method::GET, "/gcp", None::<&()>).await
    }

    /// A token for GCP's STS, in `role`.
    pub async fn gcp_token(&self, role: &str) -> Result<api::GcpToken, ClientError> {
        self.call(Method::GET, &format!("/gcp/token?role={role}"), None::<&()>)
            .await
    }

    /// The tokens ProxyBox signs for programs inside: the issuer and the audiences held.
    pub async fn jwt(&self) -> Result<api::Jwt, ClientError> {
        self.call(Method::GET, "/jwt", None::<&()>).await
    }

    /// A token saying who this environment is, for `audience`.
    pub async fn jwt_token(&self, audience: &str) -> Result<api::JwtToken, ClientError> {
        self.call(
            Method::GET,
            &format!("/jwt/token?audience={audience}"),
            None::<&()>,
        )
        .await
    }

    /// What became of the environment's attempts within `since`, an ISO 8601 duration.
    pub async fn env_log(&self, since: &str) -> Result<Vec<api::LogEntry>, ClientError> {
        self.call(Method::GET, &format!("/log?since={since}"), None::<&()>)
            .await
    }

    pub async fn request(&self, id: &str) -> Result<api::PermissionRequest, ClientError> {
        self.call(Method::GET, &format!("/requests/{id}"), None::<&()>)
            .await
    }

    /// The CA certificate, PEM encoded.
    pub async fn ca(&self) -> Result<String, ClientError> {
        self.get_text("/ca").await
    }

    /// The skills ProxyBox hands out.
    pub async fn skills(&self) -> Result<Vec<api::Skill>, ClientError> {
        self.call(Method::GET, "/skills", None::<&()>).await
    }

    /// One file of a skill, as text.
    pub async fn skill_file(&self, name: &str, path: &str) -> Result<String, ClientError> {
        self.get_text(&format!("/skills/{name}/{path}")).await
    }

    /// A text resource under the API prefix, as it is.
    async fn get_text(&self, path: &str) -> Result<String, ClientError> {
        let bytes = self.get_bytes(path).await?;
        String::from_utf8(bytes.to_vec()).map_err(|_| ClientError::Unexpected {
            status: StatusCode::OK,
        })
    }

    /// A resource under the API prefix, as bytes.
    async fn get_bytes(&self, path: &str) -> Result<Bytes, ClientError> {
        let uri = format!(
            "{}{}{path}",
            self.endpoint.to_string().trim_end_matches('/'),
            api::VERSION_PREFIX
        );
        let request = Request::get(uri)
            .body(Full::new(Bytes::new()))
            .map_err(ClientError::Request)?;
        let response =
            self.http
                .request(request)
                .await
                .map_err(|source| ClientError::Transport {
                    endpoint: self.endpoint.clone(),
                    source: Box::new(source),
                })?;
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(ClientError::Body)?
            .to_bytes();
        if !status.is_success() {
            return Err(match serde_json::from_slice::<api::Error>(&bytes) {
                Ok(error) => ClientError::Api { status, error },
                Err(_) => ClientError::Unexpected { status },
            });
        }
        Ok(bytes)
    }

    pub async fn secrets(&self) -> Result<Vec<api::SecretGrant>, ClientError> {
        self.call(Method::GET, "/secrets", None::<&()>).await
    }

    /// The environment variables the sets this environment holds declare.
    pub async fn env(&self) -> Result<Vec<api::EnvVariable>, ClientError> {
        self.call(Method::GET, "/env", None::<&()>).await
    }

    /// The variables the sets give only to a command run with `mondenkind secret exec`.
    pub async fn exec_env(&self) -> Result<Vec<api::EnvVariable>, ClientError> {
        self.call(Method::GET, "/exec-env", None::<&()>).await
    }

    /// Who the user API says is calling.
    pub async fn me(&self) -> Result<api::Me, ClientError> {
        self.call(Method::GET, "/me", None::<&()>).await
    }

    /// The secrets the caller keeps, on the user API: theirs and their groups'.
    pub async fn owned_secrets(&self) -> Result<Vec<api::OwnedSecret>, ClientError> {
        self.call(Method::GET, "/secrets", None::<&()>).await
    }

    /// Stores a secret of `owner`'s on the user API.
    pub async fn store_owned_secret(
        &self,
        owner: &str,
        name: &str,
        body: &api::StoreSecret,
    ) -> Result<api::OwnedSecret, ClientError> {
        self.call(Method::PUT, &format!("/secrets/{owner}/{name}"), Some(body))
            .await
    }

    /// Has ProxyBox make an SSH key for `owner`, on the user API.
    pub async fn generate_ssh_key(
        &self,
        owner: &str,
        name: &str,
        body: &api::GenerateSshKey,
    ) -> Result<api::OwnedSecret, ClientError> {
        self.call(
            Method::POST,
            &format!("/ssh-keys/{owner}/{name}"),
            Some(body),
        )
        .await
    }

    /// Starts signing in to GitHub on the user API.
    pub async fn start_github_login(
        &self,
        body: &api::StartGithubLogin,
    ) -> Result<api::GithubLogin, ClientError> {
        self.call(Method::POST, "/github/logins", Some(body)).await
    }

    /// Where a sign-in to GitHub is, on the user API.
    pub async fn github_login(&self, id: &str) -> Result<api::GithubLogin, ClientError> {
        self.call(Method::GET, &format!("/github/logins/{id}"), None::<&()>)
            .await
    }

    /// Starts signing in to Google on the user API.
    pub async fn start_google_login(
        &self,
        body: &api::StartGoogleLogin,
    ) -> Result<api::GoogleLogin, ClientError> {
        self.call(Method::POST, "/google/logins", Some(body)).await
    }

    /// Hands the code Google sent the browser back with to a sign-in, on the user API; the
    /// sign-in as it ended.
    pub async fn google_login_code(
        &self,
        id: &str,
        body: &api::GoogleLoginCode,
    ) -> Result<api::GoogleLogin, ClientError> {
        self.call(
            Method::POST,
            &format!("/google/logins/{id}/code"),
            Some(body),
        )
        .await
    }

    /// Starts signing in to PagerDuty on the user API.
    pub async fn start_pagerduty_login(
        &self,
        body: &api::StartPagerdutyLogin,
    ) -> Result<api::PagerdutyLogin, ClientError> {
        self.call(Method::POST, "/pagerduty/logins", Some(body))
            .await
    }

    /// Where a sign-in to PagerDuty is, on the user API.
    pub async fn pagerduty_login(&self, id: &str) -> Result<api::PagerdutyLogin, ClientError> {
        self.call(Method::GET, &format!("/pagerduty/logins/{id}"), None::<&()>)
            .await
    }

    /// Hands the code PagerDuty sent the browser back with to a sign-in, on the user API; the
    /// sign-in as it ended.
    pub async fn pagerduty_login_code(
        &self,
        id: &str,
        body: &api::PagerdutyLoginCode,
    ) -> Result<api::PagerdutyLogin, ClientError> {
        self.call(
            Method::POST,
            &format!("/pagerduty/logins/{id}/code"),
            Some(body),
        )
        .await
    }

    /// Starts signing in to Slack on the user API.
    pub async fn start_slack_login(
        &self,
        body: &api::StartSlackLogin,
    ) -> Result<api::SlackLogin, ClientError> {
        self.call(Method::POST, "/slack/logins", Some(body)).await
    }

    /// Where a sign-in to Slack is, on the user API.
    pub async fn slack_login(&self, id: &str) -> Result<api::SlackLogin, ClientError> {
        self.call(Method::GET, &format!("/slack/logins/{id}"), None::<&()>)
            .await
    }

    /// Hands the code Slack sent the browser back with to a sign-in, on the user API; the
    /// sign-in as it ended.
    pub async fn slack_login_code(
        &self,
        id: &str,
        body: &api::SlackLoginCode,
    ) -> Result<api::SlackLogin, ClientError> {
        self.call(
            Method::POST,
            &format!("/slack/logins/{id}/code"),
            Some(body),
        )
        .await
    }

    /// Makes a secret of `owner`'s one that is not handed out, on the user API.
    pub async fn conceal_owned_secret(
        &self,
        owner: &str,
        name: &str,
    ) -> Result<api::OwnedSecret, ClientError> {
        self.call(
            Method::DELETE,
            &format!("/secrets/{owner}/{name}/readable"),
            None::<&()>,
        )
        .await
    }

    /// Forgets a secret of `owner`'s on the user API.
    pub async fn delete_owned_secret(
        &self,
        owner: &str,
        name: &str,
    ) -> Result<api::DeletedSecret, ClientError> {
        self.call(
            Method::DELETE,
            &format!("/secrets/{owner}/{name}"),
            None::<&()>,
        )
        .await
    }

    /// The variables, unless they are still those of `tag`, with the tag of the answer.
    ///
    /// With `wait`, ProxyBox is asked to hold back an answer that would be "not modified"
    /// until what the environment holds may have changed, or `wait` has passed, in whole
    /// seconds rounded up (`Prefer: wait=<seconds>`); the answer says whether it would. And
    /// with `seen`, the generation of ProxyBox's policy of an answer before
    /// (`Mondenkind-Generation`), it is not held where the policy was told of a change since.
    pub async fn env_if_changed(
        &self,
        tag: Option<&str>,
        seen: Option<&str>,
        wait: Option<std::time::Duration>,
    ) -> Result<EnvAnswer, ClientError> {
        let uri = format!(
            "{}{}/env",
            self.endpoint.to_string().trim_end_matches('/'),
            api::VERSION_PREFIX
        );
        let mut request = Request::get(uri);
        if let Some(tag) = tag {
            request = request.header(http::header::IF_NONE_MATCH, tag);
        }
        if let Some(seen) = seen {
            request = request.header(GENERATION, seen);
        }
        // Rounded up: a wait of less than a second is still one.
        let seconds = wait.map_or(0, |wait| {
            wait.as_secs() + u64::from(wait.subsec_nanos() > 0)
        });
        if seconds > 0 {
            request = request.header("prefer", format!("wait={seconds}"));
        }
        let request = request
            .body(Full::new(Bytes::new()))
            .map_err(ClientError::Request)?;
        let response =
            self.http
                .request(request)
                .await
                .map_err(|source| ClientError::Transport {
                    endpoint: self.endpoint.clone(),
                    source: Box::new(source),
                })?;
        let status = response.status();
        let waits = seconds > 0 && applies_wait(response.headers());
        let generation = response
            .headers()
            .get(GENERATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        if status == StatusCode::NOT_MODIFIED {
            return Ok(EnvAnswer {
                changed: None,
                waits,
                generation,
            });
        }
        let tag = response
            .headers()
            .get(http::header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(ClientError::Body)?
            .to_bytes();
        if !status.is_success() {
            return Err(match serde_json::from_slice::<api::Error>(&bytes) {
                Ok(error) => ClientError::Api { status, error },
                Err(_) => ClientError::Unexpected { status },
            });
        }
        let variables =
            serde_json::from_slice(&bytes).map_err(|_| ClientError::Unexpected { status })?;
        Ok(EnvAnswer {
            changed: Some((variables, tag)),
            waits,
            generation,
        })
    }

    /// The git configuration the sets this environment holds declare.
    pub async fn gitconfig(&self) -> Result<Vec<api::GitConfigEntry>, ClientError> {
        self.call(Method::GET, "/gitconfig", None::<&()>).await
    }

    /// The SSH keys ProxyBox holds for this environment, and where each logs in.
    pub async fn ssh_keys(&self) -> Result<Vec<api::SshKey>, ClientError> {
        self.call(Method::GET, "/ssh", None::<&()>).await
    }

    /// Has ProxyBox sign an SSH login, if a set allows it.
    pub async fn ssh_sign(&self, body: &api::SshSign) -> Result<api::SshSignature, ClientError> {
        self.call(Method::POST, "/ssh/sign", Some(body)).await
    }

    /// What this environment has at the Warpgate bastion: its user there, the roles it
    /// holds, and whether it can log in now. None where ProxyBox keeps no users at a
    /// bastion, and where it is one that does not know of such a thing at all.
    pub async fn warpgate(&self) -> Result<Option<api::Warpgate>, ClientError> {
        const NOT_THERE: StatusCode = StatusCode::NOT_FOUND;
        match self.call(Method::GET, "/warpgate", None::<&()>).await {
            Ok(warpgate) => Ok(Some(warpgate)),
            Err(
                ClientError::Api {
                    status: NOT_THERE, ..
                }
                | ClientError::Unexpected { status: NOT_THERE },
            ) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub async fn mcp_servers(&self) -> Result<Vec<api::McpServer>, ClientError> {
        self.call(Method::GET, "/mcp", None::<&()>).await
    }

    /// The API endpoint, without a trailing slash: what relay paths are relative to.
    pub fn endpoint(&self) -> String {
        self.endpoint.to_string().trim_end_matches('/').to_owned()
    }

    pub async fn secret(&self, name: &str) -> Result<api::SecretValue, ClientError> {
        // The reference holds a slash; keep it one path segment.
        let encoded = name.replace('/', "%2F");
        self.call(Method::GET, &format!("/secrets/{encoded}"), None::<&()>)
            .await
    }

    pub async fn submit(
        &self,
        body: &api::SubmitRequest,
    ) -> Result<api::PermissionRequest, ClientError> {
        self.call(Method::POST, "/requests", Some(body)).await
    }

    /// Gives back a temporary secret the environment holds: the request that brought it, as
    /// it then is.
    pub async fn release_secret(&self, name: &str) -> Result<api::PermissionRequest, ClientError> {
        let encoded = name.replace('/', "%2F");
        self.call(
            Method::POST,
            &format!("/secrets/{encoded}/release"),
            None::<&()>,
        )
        .await
    }

    /// Gives back request `id`, one of the environment's, approved and in force: the request
    /// as it then is.
    pub async fn release_request(&self, id: &str) -> Result<api::PermissionRequest, ClientError> {
        self.call(
            Method::POST,
            &format!("/requests/{}/release", path_segment(id)),
            None::<&()>,
        )
        .await
    }

    /// The requests from the environments the caller approves for, on the user API; only
    /// those in `state` (`approved`, say) where given.
    pub async fn approvers_requests(
        &self,
        state: Option<&str>,
    ) -> Result<Vec<api::PermissionRequest>, ClientError> {
        let path = match state {
            Some(state) => format!(
                "/requests?{}",
                form_urlencoded::Serializer::new(String::new())
                    .append_pair("state", state)
                    .finish()
            ),
            None => "/requests".to_owned(),
        };
        self.call(Method::GET, &path, None::<&()>).await
    }

    /// Withdraws the approval of request `id`, on the user API: the request as it then is.
    pub async fn revoke(&self, id: &str) -> Result<api::PermissionRequest, ClientError> {
        self.call(
            Method::POST,
            &format!("/requests/{}/revoke", path_segment(id)),
            None::<&()>,
        )
        .await
    }

    /// Gives the value of the temporary secret request `id` declares, on the user API.
    pub async fn fill(
        &self,
        id: &str,
        body: &api::FillSecret,
    ) -> Result<api::PermissionRequest, ClientError> {
        self.call(Method::POST, &format!("/requests/{id}/fill"), Some(body))
            .await
    }

    /// Approves request `id` as `by`, on the admin API; for `expires_in`, or with no expiry.
    pub async fn approve_as(
        &self,
        id: &str,
        body: &api::ApproveRequest,
    ) -> Result<api::PermissionRequest, ClientError> {
        let path = format!("/requests/{}/approve", path_segment(id));
        self.call(Method::POST, &path, Some(body)).await
    }

    /// Denies request `id`, on the admin API.
    pub async fn deny_as(
        &self,
        id: &str,
        body: &api::DenyRequest,
    ) -> Result<api::PermissionRequest, ClientError> {
        let path = format!("/requests/{}/deny", path_segment(id));
        self.call(Method::POST, &path, Some(body)).await
    }

    /// Withdraws the approval of request `id`, on the admin API.
    pub async fn revoke_as(
        &self,
        id: &str,
        body: &api::RevokeRequest,
    ) -> Result<api::PermissionRequest, ClientError> {
        let path = format!("/requests/{}/revoke", path_segment(id));
        self.call(Method::POST, &path, Some(body)).await
    }

    /// Replaces every definition with those of `toml`, a definitions file, on the admin API.
    pub async fn apply_definitions(
        &self,
        toml: String,
    ) -> Result<api::DefinitionsSummary, ClientError> {
        let request = Request::builder()
            .method(Method::PUT)
            .header(CONTENT_TYPE, "application/toml");
        self.send(request, "/definitions", toml.into()).await
    }

    /// The supplied secrets requests wait for now, on the admin API; held by ProxyBox for
    /// `wait` at most while there is none.
    pub async fn wanted_supplies(
        &self,
        wait: std::time::Duration,
    ) -> Result<api::Supplies, ClientError> {
        let request = Request::builder().header("prefer", format!("wait={}", wait.as_secs()));
        self.send(request, "/supplies", Bytes::new()).await
    }

    /// Answers for a supplied secret (`user:alice/github`), on the admin API.
    pub async fn supply(&self, secret: &str, body: &api::Supply) -> Result<(), ClientError> {
        let path: Vec<String> = secret.split('/').map(path_segment).collect();
        let path = format!("/supplies/{}", path.join("/"));
        self.call(Method::PUT, &path, Some(body)).await
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<T, ClientError> {
        let mut request = Request::builder().method(method);
        let body = match body {
            Some(body) => {
                request = request.header(CONTENT_TYPE, "application/json");
                Bytes::from(serde_json::to_vec(body).map_err(ClientError::Encode)?)
            }
            None => Bytes::new(),
        };
        self.send(request, path, body).await
    }

    /// Sends `request` to `path` under the API prefix, and reads what it is answered with.
    async fn send<T: DeserializeOwned>(
        &self,
        request: http::request::Builder,
        path: &str,
        body: Bytes,
    ) -> Result<T, ClientError> {
        let mut request = request.uri(format!(
            "{}{}{path}",
            self.endpoint.to_string().trim_end_matches('/'),
            api::VERSION_PREFIX
        ));
        if let Some(authorization) = &self.authorization {
            request = request.header(AUTHORIZATION, authorization);
        }
        let request = request
            .body(Full::new(body))
            .map_err(ClientError::Request)?;
        let response =
            self.http
                .request(request)
                .await
                .map_err(|source| ClientError::Transport {
                    endpoint: self.endpoint.clone(),
                    source: Box::new(source),
                })?;
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(ClientError::Body)?
            .to_bytes();
        if status.is_success() {
            // An answer with nothing to say (204) reads as `()`.
            let bytes: &[u8] = if bytes.is_empty() { b"null" } else { &bytes };
            serde_json::from_slice(bytes).map_err(|_| ClientError::Unexpected { status })
        } else {
            match serde_json::from_slice::<api::Error>(&bytes) {
                Ok(error) => Err(ClientError::Api { status, error }),
                Err(_) => Err(ClientError::Unexpected { status }),
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A ProxyBox that answers whatever it is asked with `status` and `body`.
    pub(crate) async fn answering(status: &'static str, body: String) -> Client {
        answering_in_turn(vec![(status, body)]).await.0
    }

    /// The request lines a ProxyBox was sent, such as `POST /v1/requests/r1/revoke`, in order.
    pub(crate) type Sent = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

    /// A ProxyBox that answers what it is asked with `answers` (status, body), one after the
    /// other, and the last one again once they run out; and what it was sent.
    pub(crate) async fn answering_in_turn(answers: Vec<(&'static str, String)>) -> (Client, Sent) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let sent = Sent::default();
        let log = sent.clone();
        tokio::spawn(async move {
            let mut turn = 0;
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; 4096];
                let read = stream.read(&mut request).await.unwrap();
                let head = String::from_utf8_lossy(&request[..read]);
                let line = head.lines().next().unwrap_or_default();
                log.lock()
                    .unwrap()
                    .push(line.trim_end_matches(" HTTP/1.1").to_owned());
                let (status, body) = &answers[turn];
                turn = (turn + 1).min(answers.len() - 1);
                let answer = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        (
            Client::new(format!("http://{address}").parse().unwrap()),
            sent,
        )
    }

    /// The questions a ProxyBox of [`serving`] was asked, as they came, in lowercase.
    pub(crate) type Asked = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

    /// A ProxyBox that answers each question (its request line and headers, in lowercase)
    /// with what `answer` makes of it: the status line and headers, and the body. It keeps
    /// the questions.
    pub(crate) async fn serving(
        answer: impl Fn(&str) -> (String, String) + Send + 'static,
    ) -> (Client, Asked) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let asked = Asked::default();
        let kept = asked.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; 4096];
                let read = stream.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..read]).to_lowercase();
                let (head, body) = answer(&request);
                kept.lock().unwrap().push(request);
                let answer = format!(
                    "{head}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        let client = Client::new(format!("http://{address}").parse().unwrap());
        (client, asked)
    }

    /// A ProxyBox that answers whatever it is asked with `head` (the status line and headers)
    /// and `body`, and keeps the questions.
    async fn answering_with(head: &'static str, body: &'static str) -> (Client, Asked) {
        serving(move |_| (head.to_owned(), body.to_owned())).await
    }

    #[tokio::test]
    async fn the_variables_are_asked_for_with_a_wait_and_the_answer_says_whether_it_is_kept() {
        use std::time::Duration;

        let wait = Some(Duration::from_secs(30));
        // A ProxyBox that holds the question: asked with the tag and the wait, it says so.
        let (client, asked) = answering_with(
            "HTTP/1.1 304 Not Modified\r\netag: \"t\"\r\npreference-applied: wait=30\r\n",
            "",
        )
        .await;
        let answer = client
            .env_if_changed(Some("\"t\""), None, wait)
            .await
            .unwrap();
        assert!(answer.changed.is_none());
        assert!(answer.waits);
        assert_eq!(answer.generation, None);
        let request = asked.lock().unwrap()[0].clone();
        assert!(request.starts_with("get /v1/env "), "{request}");
        assert!(request.contains("if-none-match: \"t\"\r\n"), "{request}");
        assert!(request.contains("prefer: wait=30\r\n"), "{request}");
        assert!(!request.contains("mondenkind-generation"), "{request}");
        // An older ProxyBox answers at once, and says nothing of it.
        let (client, _) = answering_with("HTTP/1.1 304 Not Modified\r\netag: \"t\"\r\n", "").await;
        let answer = client
            .env_if_changed(Some("\"t\""), None, wait)
            .await
            .unwrap();
        assert!(answer.changed.is_none());
        assert!(!answer.waits);
        // Other variables, with their tag.
        let (client, _) = answering_with(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\netag: \"u\"\r\npreference-applied: wait=30\r\n",
            r#"[{"name":"A","value":"1","from":"set:x"}]"#,
        )
        .await;
        let answer = client
            .env_if_changed(Some("\"t\""), None, wait)
            .await
            .unwrap();
        let (variables, tag) = answer.changed.unwrap();
        assert_eq!(variables.len(), 1);
        assert_eq!(variables[0].name, "A");
        assert_eq!(tag.as_deref(), Some("\"u\""));
        assert!(answer.waits);
        // No wait, or none at all: none asked for, whatever the answer says.
        for wait in [None, Some(Duration::ZERO)] {
            let (client, asked) = answering_with(
                "HTTP/1.1 304 Not Modified\r\npreference-applied: wait=30\r\n",
                "",
            )
            .await;
            let answer = client
                .env_if_changed(Some("\"t\""), None, wait)
                .await
                .unwrap();
            assert!(!answer.waits, "{wait:?}");
            let request = asked.lock().unwrap()[0].clone();
            assert!(!request.contains("prefer:"), "{request}");
        }
        // Part of a second is a second, as is 1.2 seconds two: the wait is not cut short to
        // nothing when a token is to be read again in less than a second.
        for (wait, asked_for) in [(500, "wait=1"), (1200, "wait=2")] {
            let (client, asked) = answering_with(
                "HTTP/1.1 304 Not Modified\r\npreference-applied: wait=1\r\n",
                "",
            )
            .await;
            let wait = Some(Duration::from_millis(wait));
            let answer = client
                .env_if_changed(Some("\"t\""), None, wait)
                .await
                .unwrap();
            assert!(answer.waits, "{wait:?}");
            let request = asked.lock().unwrap()[0].clone();
            assert!(
                request.contains(&format!("prefer: {asked_for}\r\n")),
                "{request}"
            );
        }
        // The generation of the answer before goes with the question, and the answer's comes
        // back.
        let (client, asked) = answering_with(
            "HTTP/1.1 304 Not Modified\r\npreference-applied: wait=30\r\nmondenkind-generation: 8\r\n",
            "",
        )
        .await;
        let answer = client
            .env_if_changed(Some("\"t\""), Some("7"), Some(Duration::from_secs(30)))
            .await
            .unwrap();
        assert_eq!(answer.generation.as_deref(), Some("8"));
        let request = asked.lock().unwrap()[0].clone();
        assert!(
            request.contains("mondenkind-generation: 7\r\n"),
            "{request}"
        );
    }

    #[test]
    fn a_wait_applied_is_one_of_a_second_or_more() {
        let applies = |value: &str| {
            let mut headers = http::HeaderMap::new();
            headers.insert("preference-applied", value.parse().unwrap());
            applies_wait(&headers)
        };
        assert!(applies("wait=30"));
        assert!(applies("respond-async, Wait = \"5\""));
        for value in ["wait=0", "wait=soon", "respond-async", "return=minimal"] {
            assert!(!applies(value), "{value}");
        }
        assert!(!applies_wait(&http::HeaderMap::new()));
    }

    pub(crate) fn refusal(code: api::ErrorCode, message: &str) -> String {
        serde_json::to_string(&api::Error {
            code,
            message: message.to_owned(),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn a_proxybox_that_keeps_no_users_at_a_bastion_has_nothing_to_tell_of_one() {
        // What there is, where there is something.
        let there = r#"{"host":"warpgate.example.com","port":2222,"host_keys":["ssh-ed25519 AAAA"],"user":"mk.user.alice.dev","roles":[{"role":"staging"}],"problem":"not yet"}"#;
        let client = answering("200 OK", there.to_owned()).await;
        let told = client.warpgate().await.unwrap().unwrap();
        assert_eq!(told.user, "mk.user.alice.dev");
        assert_eq!(
            (told.host.as_str(), told.port),
            ("warpgate.example.com", 2222)
        );
        assert_eq!(told.roles.len(), 1);
        assert_eq!(told.public_key, None);
        assert_eq!(told.problem.as_deref(), Some("not yet"));

        // A ProxyBox that says it keeps no users at one, and an older one that knows no
        // such question: nothing, and no error.
        let said = refusal(api::ErrorCode::Internal, "[warpgate] is not configured");
        let client = answering("404 Not Found", said).await;
        assert_eq!(client.warpgate().await.unwrap(), None);
        let client = answering("404 Not Found", String::new()).await;
        assert_eq!(client.warpgate().await.unwrap(), None);

        // Anything else that is no answer stays an error: an address ProxyBox knows no
        // environment at, and a ProxyBox that failed.
        let unknown = refusal(api::ErrorCode::UnknownEnvironment, "no environment here");
        let client = answering("403 Forbidden", unknown).await;
        assert!(matches!(
            client.warpgate().await,
            Err(ClientError::Api {
                status: StatusCode::FORBIDDEN,
                ..
            })
        ));
        let client = answering("500 Internal Server Error", String::new()).await;
        assert!(matches!(
            client.warpgate().await,
            Err(ClientError::Unexpected {
                status: StatusCode::INTERNAL_SERVER_ERROR
            })
        ));
    }

    /// The request line of the one call made to a ProxyBox that answers it with `body`, and
    /// what the client made of the answer.
    async fn one_call<T>(body: &'static str, call: impl AsyncFnOnce(Client) -> T) -> (String, T) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let served = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let read = stream.read(&mut request).await.unwrap();
            let line = String::from_utf8_lossy(&request[..read])
                .lines()
                .next()
                .unwrap_or_default()
                .trim_end_matches(" HTTP/1.1")
                .to_owned();
            let answer = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
            line
        });
        let answer = call(Client::new(format!("http://{address}").parse().unwrap())).await;
        (served.await.unwrap(), answer)
    }

    #[tokio::test]
    async fn giving_a_request_back_posts_to_it_and_reads_what_it_became() {
        const RELEASED: &str = r#"{"id":"r1","environment":"dev","items":[{"set":"prod"}],"reason":"deploy","requested_at":"2026-11-10T12:00:00Z","state":"released","at":"2026-11-10T13:00:00Z"}"#;
        let (line, answer) =
            one_call(RELEASED, async |client| client.release_request("r1").await).await;
        assert_eq!(line, "POST /v1/requests/r1/release");
        let request = answer.unwrap();
        assert_eq!(request.id, "r1");
        assert!(
            matches!(request.state, api::RequestState::Released { .. }),
            "{request:?}"
        );
        // What was typed stays one segment of the path, whatever it holds.
        let (line, _) = one_call(RELEASED, async |client| {
            client.release_request("a/b?c#d e").await
        })
        .await;
        assert_eq!(line, "POST /v1/requests/a%2Fb%3Fc%23d%20e/release");

        // A refusal is said as ProxyBox said it, with what the request is.
        let said = refusal(
            api::ErrorCode::NotInForce,
            "request r2 is pending; only an approval in force is given back",
        );
        let client = answering("409 Conflict", said).await;
        let refused = client.release_request("r2").await.unwrap_err();
        assert!(matches!(
            refused,
            ClientError::Api {
                status: StatusCode::CONFLICT,
                ..
            }
        ));
        assert_eq!(
            refused.to_string(),
            "request r2 is pending; only an approval in force is given back (not_in_force)"
        );
    }

    /// A request of environment `dev`'s, in `state`.
    pub(crate) fn request_in(id: &str, state: api::RequestState) -> api::PermissionRequest {
        api::PermissionRequest {
            id: id.into(),
            environment: "dev".into(),
            owner: Some("user:alice".into()),
            items: vec![api::RequestedItem::Permission(api::Permission::Domain(
                "api.example.com".into(),
            ))],
            reason: "deploy".into(),
            requested_for: Some("2h".parse().unwrap()),
            requested_at: "2026-11-10T12:00:00Z".parse().unwrap(),
            max_duration: None,
            state,
        }
    }

    #[tokio::test]
    async fn revoking_posts_to_the_request_and_reads_what_it_became() {
        let revoked = api::RequestState::Revoked {
            by: "alice".into(),
            at: "2026-11-10T13:00:00Z".parse().unwrap(),
        };
        let body = serde_json::to_string(&request_in("r1", revoked)).unwrap();
        let (client, sent) = answering_in_turn(vec![("200 OK", body)]).await;
        let answer = client.revoke("r1").await.unwrap();
        assert_eq!(answer.id, "r1");
        assert!(
            matches!(answer.state, api::RequestState::Revoked { ref by, .. } if by == "alice"),
            "{answer:?}"
        );
        assert_eq!(*sent.lock().unwrap(), ["POST /v1/requests/r1/revoke"]);

        // What was typed stays one segment of the path, whatever it holds.
        client.revoke("a/b?c#d e").await.unwrap();
        assert_eq!(
            sent.lock().unwrap()[1],
            "POST /v1/requests/a%2Fb%3Fc%23d%20e/revoke"
        );

        // A request the caller cannot see, and one that is not approved, are refusals that
        // say so.
        let unknown = refusal(api::ErrorCode::UnknownRequest, "unknown request r2");
        let client = answering("404 Not Found", unknown).await;
        assert!(matches!(
            client.revoke("r2").await,
            Err(ClientError::Api {
                status: StatusCode::NOT_FOUND,
                error: api::Error {
                    code: api::ErrorCode::UnknownRequest,
                    ..
                },
            })
        ));
        let pending = refusal(api::ErrorCode::NotApproved, "request r3 is not approved");
        let client = answering("409 Conflict", pending).await;
        assert!(matches!(
            client.revoke("r3").await,
            Err(ClientError::Api {
                status: StatusCode::CONFLICT,
                error: api::Error {
                    code: api::ErrorCode::NotApproved,
                    ..
                },
            })
        ));
    }

    #[tokio::test]
    async fn an_approver_lists_requests_in_a_state_or_all_of_them() {
        let body =
            serde_json::to_string(&vec![request_in("r1", api::RequestState::Pending)]).unwrap();
        let (client, sent) = answering_in_turn(vec![("200 OK", body)]).await;
        let all = client.approvers_requests(None).await.unwrap();
        assert_eq!(all.len(), 1);
        client.approvers_requests(Some("approved")).await.unwrap();
        assert_eq!(
            *sent.lock().unwrap(),
            ["GET /v1/requests", "GET /v1/requests?state=approved"]
        );
    }
}
