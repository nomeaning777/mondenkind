//! Warpgate's HTTP API, called with a token.
//!
//! Warpgate serves two APIs under its web address: one for whoever is signed in
//! (`/@warpgate/api`), and the administrators' (`/@warpgate/admin/api`). Both take an API
//! token in the `X-Warpgate-Token` header: a user's own, whose rights are that user's admin
//! roles, or the one Warpgate was started with (`--enable-admin-token`), which may do
//! everything.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_rustls::{ConfigBuilderExt, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use jiff::Timestamp;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::Deserialize;
use tracing::warn;

use crate::dial::{Connector, Dial};
use crate::role::to_the_second;
use crate::{
    Assignment, KeyId, Permissions, PublicKey, Role, RoleId, Target, User, UserId, Username,
    Version,
};

/// The header Warpgate takes an API token in.
const TOKEN_HEADER: &str = "x-warpgate-token";
/// The API for whoever is signed in, under Warpgate's address.
const USER_API: &str = "/@warpgate/api";
/// The administrators' API, under Warpgate's address.
const ADMIN_API: &str = "/@warpgate/admin/api";
/// How long one call may take, the answer's body included.
const CALL_TIMEOUT: Duration = Duration::from_secs(15);
/// How much of an answer that is no success is kept to say what went wrong.
const DETAIL_LIMIT: usize = 200;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("system root certificates: {0}")]
    RootCertificates(std::io::Error),
    #[error("the certificates to know Warpgate by: {0}")]
    Certificates(String),
    /// Said when the client is made, before Warpgate is asked anything.
    #[error(
        "the token holds what Warpgate reads no token from: a control character such as a line break, or a letter outside ASCII"
    )]
    Token,
    /// Why, in the words of whatever carried the call: on one line, whatever is in them.
    #[error("Warpgate did not answer: {0}")]
    Transport(String),
    #[error("Warpgate does not take the token")]
    Unauthorized,
    /// `detail` is what Warpgate said of why, in its own words. It is shown in quotes, as
    /// Rust writes a string: whatever is in it, a line break say, it stays on its line,
    /// and where Warpgate's words end is plain to see.
    #[error("Warpgate answered {status}: {detail:?}")]
    Refused { status: u16, detail: String },
    /// It answered a token it knows, and what it calls itself says no release: `unknown`,
    /// as one built outside its repository does.
    #[error("Warpgate calls itself {0:?}, which names no release")]
    Release(String),
    /// Why, in the words of whatever read the answer, which may say a piece of the answer
    /// back: on one line, whatever is in them.
    #[error("Warpgate's answer could not be read: {0}")]
    Answer(String),
}

type Connections = Client<HttpsConnector<Connector>, Full<Bytes>>;

/// What Warpgate said to a token it knows, as it said it.
struct Heard {
    /// The name it gives itself, `v0.30.4`.
    version: String,
    permissions: Permissions,
    username: Option<String>,
}

/// What Warpgate tells a token it knows: of itself, and of the token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    /// Which release it is.
    pub version: Version,
    /// What the token may do as an administrator.
    pub permissions: Permissions,
    /// Whose the token is: the name of the user that made it. None for the token Warpgate
    /// was started with, which is no user's.
    pub username: Option<String>,
}

/// One Warpgate, and the token it is spoken to with. The token is never printed.
pub struct Api {
    client: Connections,
    /// What the client speaks TLS with, kept to make it anew over another road.
    tls: Arc<rustls::ClientConfig>,
    base: String,
    /// As a request carries it, and marked as what is not to be shown.
    token: http::HeaderValue,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl Api {
    /// `base` is where Warpgate's web interface is (`https://warpgate.example.com:8888`),
    /// and `token` an API token it takes. The server is known by the system's root
    /// certificates; [`Api::trusting`] says otherwise. Connections are opened from the
    /// host's network; [`Api::through`] says otherwise.
    pub fn new(base: impl Into<String>, token: impl Into<String>) -> Result<Self, ApiError> {
        let token = carried(&token.into())?;
        // The provider is named, as everywhere in the workspace: with ring and aws-lc-rs
        // both in the build, rustls refuses to guess.
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|error| ApiError::RootCertificates(std::io::Error::other(error)))?
        .with_native_roots()
        .map_err(ApiError::RootCertificates)?
        .with_no_client_auth();
        Ok(Self::over(tls, base.into(), token))
    }

    /// As [`Api::new`], for a server known by the certificates in `pem` alone: a Warpgate
    /// whose certificate is the one it made for itself, or a private authority's. The
    /// system's certificates are not read at all, so a host that has none can still be told
    /// whom to trust. The name in `base` must still be one the certificate is for.
    pub fn trusting(
        base: impl Into<String>,
        token: impl Into<String>,
        pem: &[u8],
    ) -> Result<Self, ApiError> {
        let token = carried(&token.into())?;
        let unusable = |error: &dyn std::fmt::Display| ApiError::Certificates(error.to_string());
        let mut roots = rustls::RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(pem) {
            let certificate = certificate.map_err(|error| unusable(&error))?;
            roots.add(certificate).map_err(|error| unusable(&error))?;
        }
        if roots.is_empty() {
            return Err(unusable(&"none given"));
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|error| unusable(&error))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Self::over(tls, base.into(), token))
    }

    /// The same client, whose connections `dial` opens, from wherever it opens them: a
    /// tailnet node, say, which reaches a Warpgate the host's network does not. It is handed
    /// the host and the port of the address, and resolves the name itself. TLS is spoken
    /// over what it opens as before, with the same certificates and for the name in the
    /// address.
    pub fn through(self, dial: Arc<dyn Dial>) -> Self {
        Self {
            client: connections(&self.tls, Connector::Through(dial)),
            ..self
        }
    }

    /// A trailing slash in the address is no part of it.
    fn over(tls: rustls::ClientConfig, base: String, token: http::HeaderValue) -> Self {
        let tls = Arc::new(tls);
        Self {
            client: connections(&tls, Connector::direct()),
            tls,
            base: base.trim_end_matches('/').to_owned(),
            token,
        }
    }

    /// Which release this Warpgate is.
    ///
    /// Warpgate says so only to callers it knows, and answers the others as if there were
    /// nothing to say. That makes this the question to ask first: an answer means that the
    /// address, the certificate and the token are all right.
    pub async fn version(&self) -> Result<Version, ApiError> {
        release(&self.heard().await?.version)
    }

    /// The release, what the token may do, and whose the token is, all from one answer:
    /// what is asked before any of it is leaned on, so that it is said of the same
    /// Warpgate at the same time.
    pub async fn told(&self) -> Result<Told, ApiError> {
        let heard = self.heard().await?;
        Ok(Told {
            version: release(&heard.version)?,
            permissions: heard.permissions,
            username: heard.username,
        })
    }

    /// The release and what the token may do, as [`Api::told`] has them.
    pub async fn version_and_permissions(&self) -> Result<(Version, Permissions), ApiError> {
        let told = self.told().await?;
        Ok((told.version, told.permissions))
    }

    /// What the token may do as an administrator, as Warpgate says to the token itself:
    /// what the admin roles of its user hold together, or everything for the token Warpgate
    /// was started with. A user with no admin role holds nothing.
    pub async fn permissions(&self) -> Result<Permissions, ApiError> {
        Ok(self.heard().await?.permissions)
    }

    /// The user of that name, if there is one: the one Warpgate itself takes the name for
    /// ([`User::is_named`]).
    pub async fn user_named(&self, name: &str) -> Result<Option<User>, ApiError> {
        // Warpgate looks for the names that have what is asked for anywhere in them; the
        // one that is it is picked here.
        let search: String = form_urlencoded::byte_serialize(name.as_bytes()).collect();
        let users: Vec<User> = self
            .call(
                http::Method::GET,
                &format!("{ADMIN_API}/users?search={search}"),
                None,
            )
            .await?;
        Ok(users.into_iter().find(|user| user.is_named(name)))
    }

    /// Every user Warpgate has. It gives them all at once, however many there are (so do
    /// 0.29.1 and 0.30.4, at least).
    ///
    /// A user that is not among them is not there. That is more than [`Api::user`] can
    /// say: this answer is a list of users, which nothing but Warpgate gives.
    pub async fn users(&self) -> Result<Vec<User>, ApiError> {
        self.call(http::Method::GET, &format!("{ADMIN_API}/users"), None)
            .await
    }

    /// The user Warpgate knows by `id`, whatever it is called now; none when it answers
    /// that there is no such user (404).
    ///
    /// That answer is as good as whatever gave it. Something that stands in front of
    /// Warpgate and answers in its place while it is away says the same of every user, so
    /// a user is not to be taken for gone on this alone: whoever means to act on it asks
    /// for all users ([`Api::users`]) and looks for this one among them.
    pub async fn user(&self, id: UserId) -> Result<Option<User>, ApiError> {
        let read = self
            .call(http::Method::GET, &format!("{ADMIN_API}/users/{id}"), None)
            .await;
        match read {
            Ok(user) => Ok(Some(user)),
            Err(ApiError::Refused { status: 404, .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Makes a user of that name: one a login can say, which Warpgate itself does not ask
    /// of a name. Warpgate gives the user at once the roles it gives everyone, and no
    /// credential: nobody logs in as it until it has one. A name that is taken is refused
    /// (400), and Warpgate says no more of it than `username`.
    pub async fn create_user(
        &self,
        username: &Username,
        description: &str,
    ) -> Result<User, ApiError> {
        self.call(
            http::Method::POST,
            &format!("{ADMIN_API}/users"),
            Some(serde_json::json!({
                "username": username.as_str(),
                "description": description,
            })),
        )
        .await
    }

    /// Has Warpgate keep the user as `user` says it, and gives back what it keeps. Warpgate
    /// replaces the whole at once: see [`User`].
    pub async fn save_user(&self, user: &User) -> Result<User, ApiError> {
        let body = serde_json::to_value(user).expect("a user is plain data");
        self.call(
            http::Method::PUT,
            &format!("{ADMIN_API}/users/{}", user.id),
            Some(body),
        )
        .await
    }

    /// Removes a user: the user, its credentials and the roles it holds are gone for good,
    /// and Warpgate ends the sessions it has open. One that is not there is refused (404).
    /// From 0.30.4 so is one that holds admin permissions the token does not (403).
    pub async fn delete_user(&self, id: UserId) -> Result<(), ApiError> {
        self.done(
            http::Method::DELETE,
            &format!("{ADMIN_API}/users/{id}"),
            None,
        )
        .await
    }

    /// The keys a user logs in with. A user Warpgate does not have has none.
    pub async fn public_keys(&self, user: UserId) -> Result<Vec<PublicKey>, ApiError> {
        self.call(http::Method::GET, &keys_of(user), None).await
    }

    /// Gives a user a key to log in with. `line` is a public key as OpenSSH writes one
    /// (`ssh-ed25519 AAAA... comment`); Warpgate keeps it without the comment, under
    /// `label`. It keeps a key as often as it is given: asked twice, the user has it twice.
    /// What is no key it refuses as a fault of its own (500, `SSH key error`).
    pub async fn add_public_key(
        &self,
        user: UserId,
        label: &str,
        line: &str,
    ) -> Result<PublicKey, ApiError> {
        self.call(
            http::Method::POST,
            &keys_of(user),
            Some(serde_json::json!({ "label": label, "openssh_public_key": line })),
        )
        .await
    }

    /// Takes a key from a user: Warpgate lets nobody in with it from then on. A session
    /// that was let in with it stays open; what ends sessions is taking the role away. One
    /// that is not the user's, or no longer, is refused (404).
    pub async fn remove_public_key(&self, user: UserId, key: KeyId) -> Result<(), ApiError> {
        self.done(
            http::Method::DELETE,
            &format!("{}/{key}", keys_of(user)),
            None,
        )
        .await
    }

    /// Every role there is, in the order of the names.
    pub async fn roles(&self) -> Result<Vec<Role>, ApiError> {
        self.call(http::Method::GET, &format!("{ADMIN_API}/roles"), None)
            .await
    }

    /// The role of that name, if there is one. Warpgate takes a role's name letter for
    /// letter, unlike a user's: `Admins` is not `admins`.
    pub async fn role_named(&self, name: &str) -> Result<Option<Role>, ApiError> {
        let roles = self.roles().await?;
        Ok(roles.into_iter().find(|role| role.name == name))
    }

    /// The targets a role reaches, in the order of their names: what a user may log in to
    /// while it holds the role. Any token of an administrator may ask.
    ///
    /// Warpgate's answer says how it logs in to each target too, with the passwords
    /// spelled out where the token may change targets. Nothing of that is in what comes
    /// back, or in the error where the answer cannot be read ([`Target`]).
    pub async fn targets_of(&self, role: RoleId) -> Result<Vec<Target>, ApiError> {
        let path = format!("{ADMIN_API}/role/{role}/targets");
        let mut targets: Vec<Target> = self.call(http::Method::GET, &path, None).await?;
        targets.sort_by(|one, other| one.name.cmp(&other.name));
        Ok(targets)
    }

    /// The roles a user was given, those that have ended too: see [`Assignment::active`].
    /// A user that was just made holds the roles Warpgate gives everyone.
    pub async fn roles_of(&self, user: UserId) -> Result<Vec<Assignment>, ApiError> {
        self.call(
            http::Method::GET,
            &format!("{ADMIN_API}/users/{user}/roles"),
            None,
        )
        .await
    }

    /// Has a user hold a role until `until`, or with no end where there is none, and says
    /// how Warpgate keeps it. The user may hold the role already, or have held it: the end
    /// is set either way. `until` is kept to the second, what is left of one dropped.
    ///
    /// When this succeeds, the end Warpgate keeps is the one asked for, to the second: an
    /// end it kept from before is set anew however little it differs, and an answer that
    /// still says another end is an error and no success. When it fails, the role may be
    /// held as it was before, a later end included; nothing here has made it longer.
    ///
    /// Warpgate ends by itself what has run out, and from 0.30.2 the sessions it let in
    /// too ([`Version::ends_sessions_with_their_role`]). A role it does not have is refused
    /// with 409, a user it does not have with 404.
    pub async fn grant(
        &self,
        user: UserId,
        role: RoleId,
        until: Option<Timestamp>,
    ) -> Result<Assignment, ApiError> {
        let until = until.map(to_the_second);
        let path = assignment_of(user, role);
        let body = serde_json::json!({ "expires_at": until });
        let mut held: Assignment = self
            .call(http::Method::POST, &path, Some(body.clone()))
            .await?;
        if held.expires_at != until {
            // Asked to give a role that is in force, Warpgate leaves it as it is, its end
            // included; the end is set by a call of its own.
            held = self.call(http::Method::PUT, &path, Some(body)).await?;
        }
        if held.expires_at != until {
            let said = |end: Option<Timestamp>| match end {
                Some(end) => format!("until {end}"),
                None => "with no end".to_owned(),
            };
            return Err(ApiError::Answer(format!(
                "the role is held {}, and was to be held {}",
                said(held.expires_at),
                said(until)
            )));
        }
        Ok(held)
    }

    /// Takes a role from a user, at once. From 0.30.2 Warpgate also ends the sessions the
    /// role let in, unless another role of the user's reaches the same target. A role the
    /// user was never given is refused (404).
    pub async fn revoke(&self, user: UserId, role: RoleId) -> Result<(), ApiError> {
        self.done(http::Method::DELETE, &assignment_of(user, role), None)
            .await
    }

    /// What Warpgate tells a token it knows, of itself and of the token. It answers a token
    /// it does not know too, with nothing in the answer: that is told apart here.
    async fn heard(&self) -> Result<Heard, ApiError> {
        #[derive(Deserialize)]
        struct Info {
            version: Option<String>,
            #[serde(default)]
            username: Option<String>,
            #[serde(default)]
            admin_permissions: Option<BTreeMap<String, serde_json::Value>>,
        }
        let info: Info = self
            .call(http::Method::GET, &format!("{USER_API}/info"), None)
            .await?;
        let version = info.version.ok_or(ApiError::Unauthorized)?;
        // Each permission is said with whether it is held; anything said otherwise is none
        // the token can be counted to hold.
        let held = info
            .admin_permissions
            .unwrap_or_default()
            .into_iter()
            .filter(|(_, held)| *held == serde_json::Value::Bool(true))
            .map(|(name, _)| name);
        Ok(Heard {
            version,
            permissions: Permissions::new(held),
            username: info.username,
        })
    }

    /// One call, and the answer read as JSON.
    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        method: http::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T, ApiError> {
        let bytes = self.send(method, path, body).await?;
        serde_json::from_slice(&bytes)
            .map_err(|error| ApiError::Answer(on_a_line(&error.to_string())))
    }

    /// One call that Warpgate answers with nothing but that it is done.
    async fn done(
        &self,
        method: http::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<(), ApiError> {
        self.send(method, path, body).await.map(|_| ())
    }

    /// One call: `path` under the address, with the token. What Warpgate answers when it
    /// takes the call; an error when it does not.
    async fn send(
        &self,
        method: http::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<Bytes, ApiError> {
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base))
            .header(TOKEN_HEADER, self.token.clone())
            .header(http::header::USER_AGENT, "mondenkind")
            .header(http::header::ACCEPT, "application/json");
        let bytes = match body {
            Some(json) => {
                request = request.header(http::header::CONTENT_TYPE, "application/json");
                Bytes::from(json.to_string())
            }
            None => Bytes::new(),
        };
        let request = request
            .body(Full::new(bytes))
            .map_err(|error| ApiError::Transport(format!("{path}: {error}")))?;
        let answer = async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|error| ApiError::Transport(chain(&error)))?;
            let status = response.status();
            let bytes = response
                .into_body()
                .collect()
                .await
                .map_err(|error| ApiError::Transport(chain(&error)))?
                .to_bytes();
            Ok::<_, ApiError>((status, bytes))
        };
        let (status, bytes) =
            tokio::time::timeout(CALL_TIMEOUT, answer)
                .await
                .map_err(|_| {
                    ApiError::Transport(format!("no answer within {}s", CALL_TIMEOUT.as_secs()))
                })??;
        if status == http::StatusCode::UNAUTHORIZED {
            return Err(ApiError::Unauthorized);
        }
        if !status.is_success() {
            // Warpgate says why in plain text, or in a JSON string.
            let detail: String = serde_json::from_slice::<String>(&bytes)
                .unwrap_or_else(|_| String::from_utf8_lossy(&bytes).into_owned())
                .chars()
                .take(DETAIL_LIMIT)
                .collect();
            // In quotes, like every word of Warpgate's that goes into the log.
            warn!(
                status = status.as_u16(),
                ?detail,
                path,
                "Warpgate refused a call"
            );
            return Err(ApiError::Refused {
                status: status.as_u16(),
                detail,
            });
        }
        Ok(bytes)
    }
}

/// A client that speaks TLS with `tls` over `https` addresses, and nothing over `http` ones,
/// on connections `connector` opens.
fn connections(tls: &rustls::ClientConfig, connector: Connector) -> Connections {
    let https = HttpsConnectorBuilder::new()
        .with_tls_config(tls.clone())
        .https_or_http()
        .enable_http1()
        .wrap_connector(connector);
    Client::builder(TokioExecutor::new()).build(https)
}

/// Where a user's keys are, in the administrators' API.
fn keys_of(user: UserId) -> String {
    format!("{ADMIN_API}/users/{user}/credentials/public-keys")
}

/// Where one role of one user's is, in the administrators' API.
fn assignment_of(user: UserId, role: RoleId) -> String {
    format!("{ADMIN_API}/users/{user}/roles/{role}")
}

/// The token as a request carries it. One that Warpgate could read no token from is said
/// here, where the client is made: found out with each call, it would look like a Warpgate
/// that does not answer. A control character is what no header carries at all; letters
/// outside ASCII a header does carry, as bytes, and Warpgate answers 400 to such a header
/// before it looks at anything else (0.29.1 and 0.30.4).
fn carried(token: &str) -> Result<http::HeaderValue, ApiError> {
    let mut token = http::HeaderValue::from_str(token).map_err(|_| ApiError::Token)?;
    if token.to_str().is_err() {
        return Err(ApiError::Token);
    }
    token.set_sensitive(true);
    Ok(token)
}

/// The release that Warpgate's name for itself says.
fn release(name: &str) -> Result<Version, ApiError> {
    Version::parse(name).ok_or_else(|| ApiError::Release(name.to_owned()))
}

/// An error with what caused it, down to the first cause, on one line: the client's own
/// words for a failed connection ("client error (Connect)") leave out the certificate or
/// the refusal that explains it.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    on_a_line(&text)
}

/// Words that are not ProxyBox's own, for an error to carry in a sentence of its own: on
/// one line, whatever is in them. What is no character to print as it is, a line break,
/// any other control character, or one that moves the text around it or hides it, is
/// written as Rust writes it in a string (`\n`, `\u{202e}`). Everything else is left as it
/// is, quotes and backslashes too, since these words stand in no quotes.
///
/// An error's words go into ProxyBox's log, where each line is taken for something
/// ProxyBox said.
fn on_a_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' | '\'' | '\\' => line.push(c),
            c => line.extend(c.escape_debug()),
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use axum::Router;
    use axum::extract::{Path, Query, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{delete, get, post};
    use jiff::SignedDuration;

    use super::*;

    /// The admin permissions the Warpgate below knows of.
    const ALL: [&str; 7] = [
        "access_roles_assign",
        "config_edit",
        "sessions_view",
        "targets_edit",
        "users_create",
        "users_delete",
        "users_edit",
    ];

    /// A Warpgate that says its release, and what the token may do, to the tokens it knows:
    /// `good` holds what the calls need and no more and is the user `mondenkind`'s,
    /// `started-with` everything and is nobody's, and `nobody` is a user's with no admin
    /// role. To any other it says nothing, as the real one does.
    async fn warpgate(said: &'static str) -> String {
        let info = move |headers: HeaderMap| async move {
            let token = headers
                .get("x-warpgate-token")
                .and_then(|token| token.to_str().ok())
                .unwrap_or_default();
            let held: Option<&[&str]> = match token {
                "good" => Some(&Permissions::NEEDED),
                "started-with" => Some(&ALL),
                "nobody" => Some(&[]),
                _ => None,
            };
            let permissions = held.map(|held| {
                ALL.iter()
                    .map(|name| (*name, held.contains(name)))
                    .collect::<BTreeMap<_, _>>()
            });
            let username = match token {
                "good" => Some("mondenkind"),
                "nobody" => Some("nobody"),
                _ => None,
            };
            axum::Json(serde_json::json!({
                "version": held.map(|_| said),
                "username": username,
                "admin_permissions": permissions,
                "ports": {},
            }))
        };
        serve(Router::new().route("/@warpgate/api/info", get(info))).await
    }

    async fn serve(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{address}")
    }

    /// The users a Warpgate keeps, what it was last asked to replace one with, and the keys
    /// it keeps, each with the id of the user whose it is.
    #[derive(Default)]
    struct Users {
        kept: Mutex<Vec<serde_json::Value>>,
        replaced_with: Mutex<Option<serde_json::Value>>,
        keys: Mutex<Vec<(String, serde_json::Value)>>,
    }

    impl Users {
        /// Keeps a user of that name, whatever the name: Warpgate asks nothing of one. None
        /// when the name is taken, as Warpgate takes names.
        fn keep(&self, username: &str, description: &str) -> Option<serde_json::Value> {
            let mut kept = self.kept.lock().unwrap();
            let taken = |user: &serde_json::Value| {
                user["username"].as_str().unwrap_or_default().to_lowercase()
                    == username.to_lowercase()
            };
            if kept.iter().any(taken) {
                return None;
            }
            let user = serde_json::json!({
                "id": format!("00000000-0000-0000-0000-{:012}", kept.len() + 1),
                "username": username,
                "description": description,
                "credential_policy": { "http": null, "ssh": null },
                "rate_limit_bytes_per_second": null,
                "ldap_server_id": null,
                "allowed_ip_ranges": null,
            });
            kept.push(user.clone());
            Some(user)
        }
    }

    /// The users' part of the administrators' API, as far as the client calls it and as
    /// Warpgate does it: names are looked for by what they contain, compared without regard
    /// to case, and a user is replaced whole.
    async fn warpgate_with_users(users: Arc<Users>) -> String {
        async fn search(
            State(users): State<Arc<Users>>,
            Query(query): Query<HashMap<String, String>>,
        ) -> impl IntoResponse {
            let wanted = query.get("search").cloned().unwrap_or_default();
            let found: Vec<serde_json::Value> = users
                .kept
                .lock()
                .unwrap()
                .iter()
                .filter(|user| lowered(user).contains(&wanted.to_lowercase()))
                .cloned()
                .collect();
            axum::Json(found)
        }
        async fn make(
            State(users): State<Arc<Users>>,
            axum::Json(asked): axum::Json<serde_json::Value>,
        ) -> axum::response::Response {
            let text = |field: &str| asked[field].as_str().unwrap_or_default().to_owned();
            match users.keep(&text("username"), &text("description")) {
                Some(user) => (StatusCode::CREATED, axum::Json(user)).into_response(),
                None => (StatusCode::BAD_REQUEST, axum::Json("username")).into_response(),
            }
        }
        async fn read(
            State(users): State<Arc<Users>>,
            Path(id): Path<String>,
        ) -> axum::response::Response {
            let kept = users.kept.lock().unwrap();
            match kept.iter().find(|user| user["id"] == id.as_str()) {
                Some(user) => axum::Json(user.clone()).into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        async fn replace(
            State(users): State<Arc<Users>>,
            Path(id): Path<String>,
            axum::Json(mut with): axum::Json<serde_json::Value>,
        ) -> axum::response::Response {
            *users.replaced_with.lock().unwrap() = Some(with.clone());
            let mut kept = users.kept.lock().unwrap();
            let Some(user) = kept.iter_mut().find(|user| user["id"] == id.as_str()) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            with["id"] = id.into();
            with["ldap_server_id"] = serde_json::Value::Null;
            *user = with.clone();
            axum::Json(with).into_response()
        }
        // Removed with its keys; one that is not there is not found.
        async fn remove(State(users): State<Arc<Users>>, Path(id): Path<String>) -> StatusCode {
            let mut kept = users.kept.lock().unwrap();
            let before = kept.len();
            kept.retain(|user| user["id"] != id.as_str());
            if kept.len() == before {
                return StatusCode::NOT_FOUND;
            }
            users.keys.lock().unwrap().retain(|(owner, _)| *owner != id);
            StatusCode::NO_CONTENT
        }
        fn lowered(user: &serde_json::Value) -> String {
            user["username"].as_str().unwrap_or_default().to_lowercase()
        }
        // The keys: listed for whatever user is asked for, kept without their comment and
        // as often as they are given, and taken away by the user's id and their own.
        async fn keys(
            State(users): State<Arc<Users>>,
            Path(user): Path<String>,
        ) -> impl IntoResponse {
            let keys = users.keys.lock().unwrap();
            let of_user: Vec<serde_json::Value> = keys
                .iter()
                .filter(|(owner, _)| *owner == user)
                .map(|(_, key)| key.clone())
                .collect();
            axum::Json(of_user)
        }
        async fn give(
            State(users): State<Arc<Users>>,
            Path(user): Path<String>,
            axum::Json(asked): axum::Json<serde_json::Value>,
        ) -> axum::response::Response {
            if !users
                .kept
                .lock()
                .unwrap()
                .iter()
                .any(|kept| kept["id"] == user.as_str())
            {
                return StatusCode::NOT_FOUND.into_response();
            }
            let line = asked["openssh_public_key"].as_str().unwrap_or_default();
            let words: Vec<&str> = line.split_whitespace().take(2).collect();
            if words.len() < 2 {
                let said = "SSH key error (reference: 34f3e54f-3ac5-4479-bd76-cbc8d814f1f7)";
                return (StatusCode::INTERNAL_SERVER_ERROR, said).into_response();
            }
            let mut keys = users.keys.lock().unwrap();
            let key = serde_json::json!({
                "id": format!("11111111-0000-0000-0000-{:012}", keys.len() + 1),
                "label": asked["label"],
                "date_added": "2026-11-18T03:28:50.680837413Z",
                "last_used": null,
                "openssh_public_key": words.join(" "),
            });
            keys.push((user, key.clone()));
            (StatusCode::CREATED, axum::Json(key)).into_response()
        }
        async fn take(
            State(users): State<Arc<Users>>,
            Path((user, key)): Path<(String, String)>,
        ) -> StatusCode {
            let mut keys = users.keys.lock().unwrap();
            let before = keys.len();
            keys.retain(|(owner, kept)| !(*owner == user && kept["id"] == key.as_str()));
            if keys.len() < before {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::NOT_FOUND
            }
        }
        let router = Router::new()
            .route("/@warpgate/admin/api/users", get(search).post(make))
            .route(
                "/@warpgate/admin/api/users/{id}",
                get(read).put(replace).delete(remove),
            )
            .route(
                "/@warpgate/admin/api/users/{id}/credentials/public-keys",
                get(keys).post(give),
            )
            .route(
                "/@warpgate/admin/api/users/{id}/credentials/public-keys/{key}",
                delete(take),
            )
            .with_state(users);
        serve(router).await
    }

    /// The roles a Warpgate has and which of them its users hold, as far as the client
    /// calls it and as Warpgate does it.
    #[derive(Default)]
    struct Roles {
        users: Vec<String>,
        roles: Mutex<Vec<(String, String)>>,
        held: Mutex<Vec<Held>>,
        /// What was asked that gives, sets or takes, by its method.
        asked: Mutex<Vec<String>>,
        /// Whether an end it is told to set is kept; a Warpgate that answers as if it had
        /// and keeps the old one is what this stands for when it is not.
        deaf_to_ends: std::sync::atomic::AtomicBool,
    }

    struct Held {
        user: String,
        role: String,
        expires_at: Option<Timestamp>,
        revoked: bool,
    }

    impl Roles {
        /// A role of that name, as an administrator makes one.
        fn add(&self, name: &str) -> RoleId {
            let mut roles = self.roles.lock().unwrap();
            let id = format!("22222222-0000-0000-0000-{:012}", roles.len() + 1);
            roles.push((id.clone(), name.to_owned()));
            known(&id)
        }

        /// What was asked since this was last asked.
        fn asked(&self) -> Vec<String> {
            std::mem::take(&mut self.asked.lock().unwrap())
        }

        /// Has a user hold a role as someone else left it: an administrator in Warpgate's
        /// own pages, who may set an end to any fraction of a second.
        fn hold(&self, user: UserId, role: RoleId, expires_at: Option<Timestamp>) {
            self.held.lock().unwrap().push(Held {
                user: user.to_string(),
                role: role.to_string(),
                expires_at,
                revoked: false,
            });
        }

        fn name_of(&self, role: &str) -> Option<String> {
            let roles = self.roles.lock().unwrap();
            let found = roles.iter().find(|(id, _)| id == role);
            found.map(|(_, name)| name.clone())
        }

        /// One role as a user holds it, as Warpgate says it.
        fn said(&self, held: &Held) -> serde_json::Value {
            let expired = held.expires_at.is_some_and(|end| end <= Timestamp::now());
            serde_json::json!({
                "id": held.role,
                "name": self.name_of(&held.role),
                "description": "",
                "granted_at": "2026-11-18T03:29:12.67668923Z",
                "expires_at": held.expires_at,
                "is_expired": expired,
                "is_active": !held.revoked && !expired,
            })
        }
    }

    /// An id Warpgate gave, read as it sends one.
    fn known<Id: serde::de::DeserializeOwned>(id: &str) -> Id {
        serde_json::from_value(serde_json::json!(id)).unwrap()
    }

    async fn warpgate_with_roles(roles: Arc<Roles>) -> String {
        #[derive(Deserialize)]
        struct End {
            expires_at: Option<Timestamp>,
        }
        async fn all(State(roles): State<Arc<Roles>>) -> impl IntoResponse {
            let mut all = roles.roles.lock().unwrap().clone();
            all.sort_by(|one, other| one.1.cmp(&other.1));
            let said: Vec<serde_json::Value> = all
                .iter()
                .map(|(id, name)| serde_json::json!({ "id": id, "name": name, "description": "", "is_default": false }))
                .collect();
            axum::Json(said)
        }
        async fn held(
            State(roles): State<Arc<Roles>>,
            Path(user): Path<String>,
        ) -> axum::response::Response {
            if !roles.users.contains(&user) {
                return StatusCode::NOT_FOUND.into_response();
            }
            let held = roles.held.lock().unwrap();
            let said: Vec<serde_json::Value> = held
                .iter()
                .filter(|held| held.user == user)
                .map(|held| roles.said(held))
                .collect();
            axum::Json(said).into_response()
        }
        // Given: what is in force stays as it is, its end too; what has ended, or never
        // was, is in force from now with the end asked for.
        async fn give(
            State(roles): State<Arc<Roles>>,
            Path((user, role)): Path<(String, String)>,
            axum::Json(asked): axum::Json<Option<End>>,
        ) -> axum::response::Response {
            roles.asked.lock().unwrap().push("POST".to_owned());
            if !roles.users.contains(&user) {
                return StatusCode::NOT_FOUND.into_response();
            }
            if roles.name_of(&role).is_none() {
                return StatusCode::CONFLICT.into_response();
            }
            let end = asked.and_then(|asked| asked.expires_at);
            let mut held = roles.held.lock().unwrap();
            let at = match held
                .iter()
                .position(|held| held.user == user && held.role == role)
            {
                Some(at) => at,
                None => {
                    held.push(Held {
                        user,
                        role,
                        expires_at: end,
                        revoked: true,
                    });
                    held.len() - 1
                }
            };
            let in_force =
                !held[at].revoked && held[at].expires_at.is_none_or(|end| end > Timestamp::now());
            if !in_force {
                held[at].expires_at = end;
                held[at].revoked = false;
            }
            (StatusCode::CREATED, axum::Json(roles.said(&held[at]))).into_response()
        }
        // Its end set: in force again too, if it was taken away.
        async fn set_end(
            State(roles): State<Arc<Roles>>,
            Path((user, role)): Path<(String, String)>,
            axum::Json(asked): axum::Json<End>,
        ) -> axum::response::Response {
            roles.asked.lock().unwrap().push("PUT".to_owned());
            let mut held = roles.held.lock().unwrap();
            let Some(held) = held
                .iter_mut()
                .find(|held| held.user == user && held.role == role)
            else {
                return StatusCode::NOT_FOUND.into_response();
            };
            if !roles
                .deaf_to_ends
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                held.expires_at = asked.expires_at;
            }
            held.revoked = false;
            axum::Json(roles.said(held)).into_response()
        }
        async fn take(
            State(roles): State<Arc<Roles>>,
            Path((user, role)): Path<(String, String)>,
        ) -> StatusCode {
            roles.asked.lock().unwrap().push("DELETE".to_owned());
            let mut held = roles.held.lock().unwrap();
            match held
                .iter_mut()
                .find(|held| held.user == user && held.role == role)
            {
                Some(held) => {
                    held.revoked = true;
                    StatusCode::NO_CONTENT
                }
                None => StatusCode::NOT_FOUND,
            }
        }
        let router = Router::new()
            .route("/@warpgate/admin/api/roles", get(all))
            .route("/@warpgate/admin/api/users/{user}/roles", get(held))
            .route(
                "/@warpgate/admin/api/users/{user}/roles/{role}",
                post(give).put(set_end).delete(take),
            )
            .with_state(roles);
        serve(router).await
    }

    #[tokio::test]
    async fn a_role_is_held_until_the_end_asked_for_however_it_was_held_before() {
        let alice: UserId = known("00000000-0000-0000-0000-000000000001");
        let nobody: UserId = known("00000000-0000-0000-0000-000000000009");
        let roles = Arc::new(Roles {
            users: vec![alice.to_string()],
            ..Roles::default()
        });
        let readers = roles.add("db-read");
        let admins = roles.add("Admins");
        let small = roles.add("admins");
        let spare = roles.add("spare");
        let api = Api::new(warpgate_with_roles(roles.clone()).await, "good").unwrap();
        let in_seconds =
            |seconds: i64| Timestamp::now() + SignedDuration::new(seconds, 123_456_789);

        // Every role there is, and one by its name, letter for letter and whole.
        let names: Vec<String> = api
            .roles()
            .await
            .unwrap()
            .into_iter()
            .map(|role| role.name)
            .collect();
        assert_eq!(names, ["Admins", "admins", "db-read", "spare"]);
        let named = |name: &'static str| {
            let api = &api;
            async move { api.role_named(name).await.unwrap().map(|role| role.id) }
        };
        assert_eq!(named("Admins").await, Some(admins));
        assert_eq!(named("admins").await, Some(small));
        assert_eq!(named("ADMINS").await, None);
        assert_eq!(named("db").await, None);

        // Given until a time: in force, its end kept to the second, in one call.
        assert_eq!(api.roles_of(alice).await.unwrap(), []);
        let soon = in_seconds(600);
        let held = api.grant(alice, readers, Some(soon)).await.unwrap();
        assert!(held.active);
        assert_eq!((held.role, held.name.as_str()), (readers, "db-read"));
        assert_eq!(held.expires_at, Some(to_the_second(soon)));
        assert!(held.expires_at.unwrap() <= soon);
        assert_eq!(roles.asked(), ["POST"]);
        assert_eq!(
            api.roles_of(alice).await.unwrap(),
            std::slice::from_ref(&held)
        );
        // Asked again for the same: nothing is set that is already so.
        assert_eq!(api.grant(alice, readers, Some(soon)).await.unwrap(), held);
        assert_eq!(roles.asked(), ["POST"]);

        // Another end, and none: Warpgate leaves what is in force as it is when asked to
        // give it, so the end is set after.
        let later = in_seconds(1200);
        let held = api.grant(alice, readers, Some(later)).await.unwrap();
        assert_eq!(held.expires_at, Some(to_the_second(later)));
        assert_eq!(roles.asked(), ["POST", "PUT"]);
        let held = api.grant(alice, readers, None).await.unwrap();
        assert_eq!((held.expires_at, held.active), (None, true));
        assert_eq!(roles.asked(), ["POST", "PUT"]);
        let held = api.grant(alice, readers, Some(soon)).await.unwrap();
        assert_eq!(held.expires_at, Some(to_the_second(soon)));
        assert_eq!(roles.asked(), ["POST", "PUT"]);

        // Taken away: no longer in force, and still told. Given again, it is in force with
        // the end asked for, in one call.
        api.revoke(alice, readers).await.unwrap();
        let all = api.roles_of(alice).await.unwrap();
        assert_eq!(all.len(), 1);
        assert!(!all[0].active);
        assert_eq!(roles.asked(), ["DELETE"]);
        let held = api.grant(alice, readers, Some(later)).await.unwrap();
        assert!(held.active);
        assert_eq!(held.expires_at, Some(to_the_second(later)));
        assert_eq!(roles.asked(), ["POST"]);

        // An end that has passed: held, and not in force.
        let past = api
            .grant(alice, admins, Some(in_seconds(-10)))
            .await
            .unwrap();
        assert!(!past.active);
        let held = api.grant(alice, admins, None).await.unwrap();
        assert_eq!((held.expires_at, held.active), (None, true));
        assert_eq!(roles.asked(), ["POST", "POST"]);

        // A role in force with an end someone else set, later than the one asked for by
        // less than a second: it is not taken for the same, and the end is set.
        let asked = to_the_second(in_seconds(900));
        roles.hold(alice, small, Some(asked + SignedDuration::from_millis(900)));
        let held = api.grant(alice, small, Some(asked)).await.unwrap();
        assert_eq!(held.expires_at, Some(asked));
        assert_eq!(api.roles_of(alice).await.unwrap()[2], held);
        assert_eq!(roles.asked(), ["POST", "PUT"]);

        // A Warpgate that answers and keeps another end than it was told: no success, for
        // the role would be held longer than was asked. Here it stays without an end.
        roles
            .deaf_to_ends
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let kept_longer = api.grant(alice, admins, Some(asked)).await.unwrap_err();
        assert!(matches!(kept_longer, ApiError::Answer(_)), "{kept_longer}");
        assert!(
            kept_longer.to_string().contains("with no end"),
            "{kept_longer}"
        );
        assert_eq!(roles.asked(), ["POST", "PUT"]);
        roles
            .deaf_to_ends
            .store(false, std::sync::atomic::Ordering::Relaxed);

        // What Warpgate does not have: a role is refused with 409 and a user with 404, and
        // so is taking away what was never given.
        let unknown: RoleId = known("22222222-0000-0000-0000-000000000099");
        for (refused, status) in [
            (api.grant(alice, unknown, None).await.map(|_| ()), 409),
            (api.grant(nobody, readers, None).await.map(|_| ()), 404),
            (api.revoke(alice, spare).await, 404),
            (api.roles_of(nobody).await.map(|_| ()), 404),
        ] {
            match refused {
                Err(ApiError::Refused { status: said, .. }) => assert_eq!(said, status),
                other => panic!("{other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_users_keys_are_listed_given_and_taken_away() {
        const KEY: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDrvxRT9PMYBzOeMMBnZq20029qCDgYdqBs26GXOKHHX";
        let users = Arc::new(Users::default());
        let api = Api::new(warpgate_with_users(users.clone()).await, "good").unwrap();
        let name = |name: &str| Username::new(name).unwrap();
        let alice = api.create_user(&name("alice"), "").await.unwrap().id;
        let bob = api.create_user(&name("bob"), "").await.unwrap().id;

        assert_eq!(api.public_keys(alice).await.unwrap(), []);
        let line = format!("{KEY} user:alice/warpgate");
        let given = api
            .add_public_key(alice, "mondenkind", &line)
            .await
            .unwrap();
        assert_eq!(given.label, "mondenkind");
        assert_eq!(given.line, KEY);
        assert!(given.is(&line));
        assert_eq!(
            api.public_keys(alice).await.unwrap(),
            std::slice::from_ref(&given)
        );
        // Each user's keys are its own.
        assert_eq!(api.public_keys(bob).await.unwrap(), []);

        // Given again, the user has it twice, under two ids.
        let again = api
            .add_public_key(alice, "mondenkind", &line)
            .await
            .unwrap();
        assert_ne!(again.id, given.id);
        assert_eq!(api.public_keys(alice).await.unwrap().len(), 2);

        // Taken away by the user and the key together: not through another user, and not
        // twice.
        let not_bobs = api.remove_public_key(bob, given.id).await.unwrap_err();
        assert!(
            matches!(not_bobs, ApiError::Refused { status: 404, .. }),
            "{not_bobs}"
        );
        api.remove_public_key(alice, given.id).await.unwrap();
        assert_eq!(api.public_keys(alice).await.unwrap(), [again]);
        let gone = api.remove_public_key(alice, given.id).await.unwrap_err();
        assert!(
            matches!(gone, ApiError::Refused { status: 404, .. }),
            "{gone}"
        );

        // What is no key is refused, as Warpgate 0.30.4 does it: as a fault of its own.
        match api.add_public_key(alice, "mondenkind", "nonsense").await {
            Err(ApiError::Refused {
                status: 500,
                detail,
            }) => assert!(detail.starts_with("SSH key error"), "{detail}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(api.public_keys(alice).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_user_is_found_by_its_name_made_and_saved_changed() {
        let users = Arc::new(Users::default());
        let api = Api::new(warpgate_with_users(users.clone()).await, "good").unwrap();
        let name = "mk.user.alice.dev";
        let username = |name: &str| Username::new(name).unwrap();

        assert_eq!(api.user_named(name).await.unwrap(), None);
        let made = api
            .create_user(&username(name), "environment dev of user:alice")
            .await
            .unwrap();
        assert_eq!(made.username, name);
        assert_eq!(made.description, "environment dev of user:alice");
        assert!(!made.logs_in_by_key_alone());

        // Found among those whose names have this one in them, and under the name written
        // otherwise; a part of the name is no name.
        let longer = api
            .create_user(&username("mk.user.alice.dev-2"), "")
            .await
            .unwrap();
        assert_ne!(longer.id, made.id);
        for written in [name, "MK.User.Alice.DEV"] {
            let found = api.user_named(written).await.unwrap();
            assert_eq!(found.as_ref(), Some(&made), "{written}");
        }
        assert_eq!(api.user_named("mk.user.alice").await.unwrap(), None);

        // Users this client would not make are found all the same: Warpgate has them from
        // its administrators. A name with what an address reads otherwise is asked for as
        // it is; and letters outside ASCII are put in small letters too, as Warpgate does
        // with a name it is asked for, so that the name in capitals is that user.
        let found = |written: &'static str| {
            let api = &api;
            async move {
                let user = api.user_named(written).await.unwrap();
                user.map(|user| user.username)
            }
        };
        users.keep("a&b=c d+e", "");
        users.keep("ärger", "");
        assert_eq!(found("a&b=c d+e").await.as_deref(), Some("a&b=c d+e"));
        for written in ["ärger", "Ärger", "ÄRGER"] {
            assert_eq!(found(written).await.as_deref(), Some("ärger"), "{written}");
        }

        // A name that is taken: Warpgate says which field is wrong, and no more.
        match api.create_user(&username(name), "").await.unwrap_err() {
            ApiError::Refused {
                status: 400,
                detail,
            } => assert_eq!(detail, "username"),
            other => panic!("{other}"),
        }

        // Saved as changed. What is sent is the whole of what Warpgate replaces, and no id.
        let mut changed = made.clone();
        changed.description = "changed".to_owned();
        changed.allowed_ip_ranges = Some(vec!["10.0.0.0/8".to_owned()]);
        changed.log_in_by_key_alone();
        let saved = api.save_user(&changed).await.unwrap();
        assert_eq!(saved, changed);
        assert_eq!(api.user_named(name).await.unwrap(), Some(saved));
        assert_eq!(
            users.replaced_with.lock().unwrap().take().unwrap(),
            serde_json::json!({
                "username": name,
                "description": "changed",
                "credential_policy": { "http": null, "ssh": ["PublicKey"] },
                "rate_limit_bytes_per_second": null,
                "allowed_ip_ranges": ["10.0.0.0/8"],
            })
        );
    }

    #[tokio::test]
    async fn a_user_is_read_by_what_warpgate_knows_it_by_and_only_a_404_says_there_is_none() {
        let users = Arc::new(Users::default());
        let api = Api::new(warpgate_with_users(users.clone()).await, "good").unwrap();
        let name = Username::new("mk.user.alice.dev").unwrap();
        assert_eq!(api.users().await.unwrap(), []);
        let made = api.create_user(&name, "").await.unwrap();
        let other = api
            .create_user(&Username::new("mk.user.bob.dev").unwrap(), "")
            .await
            .unwrap();
        assert_eq!(api.user(made.id).await.unwrap(), Some(made.clone()));

        // Under another name it is the same user to Warpgate, and is read as before. It is
        // among all the users whatever it is called, which no asking by a name finds.
        let mut renamed = made.clone();
        renamed.username = "somebody-else".to_owned();
        let renamed = api.save_user(&renamed).await.unwrap();
        assert_eq!(api.user_named(name.as_str()).await.unwrap(), None);
        assert_eq!(api.user(made.id).await.unwrap(), Some(renamed.clone()));
        assert_eq!(api.users().await.unwrap(), [renamed.clone(), other.clone()]);

        // Removed, a user is gone for good, and its keys with it. One that is not there
        // is refused: removing twice is not the same as removing once.
        api.add_public_key(
            other.id,
            "a key",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDrvxRT9PMYBzOeMMBnZq20029qCDgYdqBs26GXOKHHX",
        )
        .await
        .unwrap();
        api.delete_user(other.id).await.unwrap();
        assert_eq!(api.user(other.id).await.unwrap(), None);
        assert_eq!(api.users().await.unwrap(), [renamed]);
        assert_eq!(users.keys.lock().unwrap().len(), 0);
        let again = api.delete_user(other.id).await.unwrap_err();
        assert!(
            matches!(again, ApiError::Refused { status: 404, .. }),
            "{again}"
        );

        // What it is known by is a UUID, kept as one and made of one again.
        let kept = uuid::Uuid::from(made.id);
        assert_eq!(kept.to_string(), made.id.to_string());
        assert_eq!(UserId::from(kept), made.id);

        // A user Warpgate does not have is none, and that is no failure.
        let nobody = UserId::from(uuid::Uuid::from_u128(7));
        assert_eq!(api.user(nobody).await.unwrap(), None);

        // Any other refusal is one: a Warpgate that cannot say is not one without the user.
        for status in [
            StatusCode::FORBIDDEN,
            StatusCode::GONE,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let router = Router::new().route(
                "/@warpgate/admin/api/users/{id}",
                get(move || async move { status }),
            );
            let api = Api::new(serve(router).await, "good").unwrap();
            match api.user(made.id).await.unwrap_err() {
                ApiError::Refused { status: said, .. } => assert_eq!(said, status.as_u16()),
                other => panic!("{other}"),
            }
        }
        let router = Router::new().route(
            "/@warpgate/admin/api/users/{id}",
            get(|| async { StatusCode::UNAUTHORIZED }),
        );
        let api = Api::new(serve(router).await, "good").unwrap();
        assert!(matches!(
            api.user(made.id).await,
            Err(ApiError::Unauthorized)
        ));

        // All users are a list of users or an error: what answers in Warpgate's place, as
        // it answers everything, does not make for a Warpgate without users.
        let router = Router::new().route(
            "/@warpgate/admin/api/users",
            get(|| async { (StatusCode::NOT_FOUND, "404 page not found") }),
        );
        let api = Api::new(serve(router).await, "good").unwrap();
        let no_list = api.users().await.unwrap_err();
        assert!(
            matches!(no_list, ApiError::Refused { status: 404, .. }),
            "{no_list}"
        );
        let router = Router::new().route(
            "/@warpgate/admin/api/users",
            get(|| async { "<html>back in a moment</html>" }),
        );
        let api = Api::new(serve(router).await, "good").unwrap();
        let no_list = api.users().await.unwrap_err();
        assert!(matches!(no_list, ApiError::Answer(_)), "{no_list}");
    }

    #[tokio::test]
    async fn the_release_is_told_to_the_token_and_to_nobody_else() {
        let base = warpgate("v0.30.4").await;
        // A trailing slash in the address is no part of it.
        let api = Api::new(format!("{base}/"), "good").unwrap();
        assert_eq!(api.version().await.unwrap(), Version::new(0, 30, 4));
        assert_eq!(format!("{api:?}"), format!("Api {{ base: {base:?}, .. }}"));

        let stranger = Api::new(&base, "wrong").unwrap();
        assert!(matches!(
            stranger.version().await,
            Err(ApiError::Unauthorized)
        ));

        // The release and what the token may do, from the one answer.
        let (version, permissions) = api.version_and_permissions().await.unwrap();
        assert_eq!(version, Version::new(0, 30, 4));
        assert_eq!(permissions, Permissions::new(Permissions::NEEDED));
        assert!(matches!(
            stranger.version_and_permissions().await,
            Err(ApiError::Unauthorized)
        ));
    }

    #[tokio::test]
    async fn what_a_token_may_do_is_told_to_the_token_itself() {
        let base = warpgate("v0.30.4").await;
        let of = |token: &'static str| {
            let api = Api::new(&base, token).unwrap();
            async move { api.permissions().await }
        };
        let exact = of("good").await.unwrap();
        assert!(
            exact.missing().is_empty() && exact.beyond().is_empty(),
            "{exact:?}"
        );
        let everything = of("started-with").await.unwrap();
        assert!(everything.missing().is_empty(), "{everything:?}");
        assert_eq!(
            everything.beyond(),
            ["config_edit", "sessions_view", "targets_edit"]
        );
        // A token Warpgate knows, of a user with no admin role: holding nothing is not the
        // same as not being known.
        assert_eq!(of("nobody").await.unwrap().missing(), Permissions::NEEDED);
        assert!(matches!(of("wrong").await, Err(ApiError::Unauthorized)));

        // All of it from one answer, with whose the token is: a user's, by the user's
        // name, or nobody's, as the one Warpgate is started with.
        let told = |token: &'static str| {
            let api = Api::new(&base, token).unwrap();
            async move { api.told().await }
        };
        assert_eq!(
            told("good").await.unwrap(),
            Told {
                version: Version::new(0, 30, 4),
                permissions: exact,
                username: Some("mondenkind".to_owned()),
            }
        );
        let started_with = told("started-with").await.unwrap();
        assert_eq!(started_with.username, None);
        assert_eq!(started_with.permissions, everything);
        assert!(matches!(told("wrong").await, Err(ApiError::Unauthorized)));
    }

    #[tokio::test]
    async fn a_name_that_is_no_release_is_said_as_it_is() {
        let api = Api::new(warpgate("unknown").await, "good").unwrap();
        let error = api.version().await.unwrap_err();
        assert!(
            matches!(&error, ApiError::Release(name) if name == "unknown"),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            "Warpgate calls itself \"unknown\", which names no release"
        );
        // Asked for both, the answer is that there is no release to say; what the token may
        // do is still told by itself.
        assert!(matches!(
            api.version_and_permissions().await,
            Err(ApiError::Release(_))
        ));
        assert!(api.permissions().await.unwrap().missing().is_empty());
    }

    #[tokio::test]
    async fn the_targets_of_a_role_are_read_in_the_order_of_their_names() {
        use crate::TargetKind;

        const ROLE: &str = "4badee8d-7817-417c-82c2-318181fc4128";
        const GONE: &str = "4badee8d-7817-417c-82c2-318181fc4129";
        const ODD: &str = "4badee8d-7817-417c-82c2-318181fc412a";
        // A target as Warpgate answers one, with how it logs in there.
        fn target(name: &str, kind: &str) -> serde_json::Value {
            serde_json::json!({
                "id": "0ce625cc-c612-4520-8498-eed075574c06",
                "name": name,
                "description": format!("about {name}"),
                "allow_roles": [],
                "options": {
                    "kind": kind,
                    "host": "10.1.2.3",
                    "port": 22,
                    "username": "root",
                    "auth": { "kind": "Password", "password": "not-for-proxybox" },
                },
                "require_approval": false,
            })
        }
        async fn targets(Path(role): Path<String>) -> axum::response::Response {
            match role.as_str() {
                // In no order, as Warpgate lists them.
                ROLE => axum::Json(serde_json::json!([
                    target("web-1", "Ssh"),
                    target("wiki", "Http"),
                    target("db-1", "Ssh"),
                ]))
                .into_response(),
                // A password where a kind is to be: what cannot be read is not repeated.
                ODD => axum::Json(serde_json::json!([{
                    "name": "odd",
                    "options": { "kind": { "password": "not-for-proxybox" } },
                }]))
                .into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
        let router = Router::new().route("/@warpgate/admin/api/role/{role}/targets", get(targets));
        let api = Api::new(serve(router).await, "good").unwrap();

        let reached = api.targets_of(known(ROLE)).await.unwrap();
        let said: Vec<(&str, &str, &TargetKind)> = reached
            .iter()
            .map(|target| {
                (
                    target.name.as_str(),
                    target.description.as_str(),
                    &target.kind,
                )
            })
            .collect();
        let http = TargetKind::Other("Http".to_owned());
        assert_eq!(
            said,
            [
                ("db-1", "about db-1", &TargetKind::Ssh),
                ("web-1", "about web-1", &TargetKind::Ssh),
                ("wiki", "about wiki", &http),
            ]
        );
        assert!(!format!("{reached:?}").contains("not-for-proxybox"));
        // A role that is not there, by Warpgate's own word.
        let gone = api.targets_of(known(GONE)).await.unwrap_err();
        assert!(
            matches!(gone, ApiError::Refused { status: 404, .. }),
            "{gone}"
        );
        // An answer that is no list of targets: said to be that, without what it holds.
        let odd = api.targets_of(known(ODD)).await.unwrap_err();
        assert!(matches!(odd, ApiError::Answer(_)), "{odd}");
        assert!(!odd.to_string().contains("not-for-proxybox"), "{odd}");
    }

    #[tokio::test]
    async fn what_warpgate_refuses_is_told_with_its_reason() {
        // The administrators' API answers 401 to a token it does not take, with nothing
        // more; other refusals come with a reason, in plain text or as a JSON string. The
        // reason is kept as Warpgate gave it, and said in quotes: one with a line break in
        // it stays on its line, and so cannot pass for a line of ProxyBox's log.
        let forged = "no such user\n2026-11-22T09:00:00Z  INFO all is \"well\"";
        for (status, body, expected, said) in [
            (
                StatusCode::FORBIDDEN,
                "admin permission required: UsersEdit",
                "admin permission required: UsersEdit",
                "Warpgate answered 403: \"admin permission required: UsersEdit\"",
            ),
            (
                StatusCode::BAD_REQUEST,
                "\"username\"",
                "username",
                "Warpgate answered 400: \"username\"",
            ),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                forged,
                forged,
                "Warpgate answered 500: \"no such user\\n2026-11-22T09:00:00Z  INFO all is \\\"well\\\"\"",
            ),
        ] {
            let router = Router::new().route(
                "/@warpgate/api/info",
                get(move || async move { (status, body).into_response() }),
            );
            let api = Api::new(serve(router).await, "good").unwrap();
            let refused = api.version().await.unwrap_err();
            assert_eq!(refused.to_string(), said);
            match refused {
                ApiError::Refused {
                    status: said,
                    detail,
                } => {
                    assert_eq!(said, status.as_u16());
                    assert_eq!(detail, expected);
                }
                other => panic!("{other}"),
            }
        }
        let router = Router::new().route(
            "/@warpgate/api/info",
            get(|| async { StatusCode::UNAUTHORIZED }),
        );
        let api = Api::new(serve(router).await, "good").unwrap();
        assert!(matches!(api.version().await, Err(ApiError::Unauthorized)));
    }

    #[tokio::test]
    async fn words_that_are_not_proxyboxs_own_stay_on_one_line_in_an_error() {
        // What is printed as it is is left as it is, quotes and backslashes too.
        for plain in [
            "missing field `id` at line 1 column 2",
            "client error (Connect): tcp connect error: Connection refused (os error 111)",
            "invalid type: string \"a\", expected a sequence",
            "it's at C:\\here",
            "ホスト db-1",
        ] {
            assert_eq!(on_a_line(plain), plain);
        }
        // A line break, any other control character, and what moves the text around it
        // are written as Rust writes them in a string.
        for (odd, written) in [
            ("one\ntwo", "one\\ntwo"),
            ("one\r\ntwo", "one\\r\\ntwo"),
            ("a tab\there", "a tab\\there"),
            ("a bell\u{7}", "a bell\\u{7}"),
            ("an escape\u{1b}[2J", "an escape\\u{1b}[2J"),
            ("the next\u{85}line", "the next\\u{85}line"),
            ("a line\u{2028}separator", "a line\\u{2028}separator"),
            ("right\u{202e}to left", "right\\u{202e}to left"),
        ] {
            assert_eq!(on_a_line(odd), written);
        }

        // So it is with what carried a call, in its own words and those of what caused it.
        let cause = std::io::Error::other("gone\nFORGED");
        assert_eq!(chain(&cause), "gone\\nFORGED");

        // And with an answer that cannot be read, of which what reads it says a piece
        // back: here an id that begins with a line break.
        let router = Router::new().route(
            "/@warpgate/admin/api/users",
            get(|| async { axum::Json(serde_json::json!([{ "id": "\nFORGED" }])) }),
        );
        let api = Api::new(serve(router).await, "good").unwrap();
        let unread = api.users().await.unwrap_err();
        assert!(matches!(unread, ApiError::Answer(_)), "{unread}");
        let said = unread.to_string();
        assert!(!said.contains('\n') && said.contains("\\n"), "{said:?}");
    }

    #[tokio::test]
    async fn a_warpgate_that_is_not_there_is_said_with_the_cause() {
        // A port nobody listens on.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let api = Api::new(format!("http://{address}"), "good").unwrap();
        let error = api.version().await.unwrap_err();
        assert!(matches!(error, ApiError::Transport(_)), "{error}");
        assert!(
            error.to_string().to_lowercase().contains("refused"),
            "{error}"
        );
    }

    /// Opens every connection at one address, whatever it is asked for, and keeps what it
    /// was asked for: as a tailnet node does, which reaches by name what the host does not.
    struct At {
        address: std::net::SocketAddr,
        asked: Mutex<Vec<(String, u16)>>,
    }

    impl At {
        fn new(address: std::net::SocketAddr) -> Arc<Self> {
            Arc::new(Self {
                address,
                asked: Mutex::new(Vec::new()),
            })
        }

        fn asked(&self) -> Vec<(String, u16)> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl Dial for At {
        fn dial<'a>(&'a self, host: &'a str, port: u16) -> crate::Dialing<'a> {
            Box::pin(async move {
                self.asked.lock().unwrap().push((host.to_owned(), port));
                let stream = tokio::net::TcpStream::connect(self.address).await?;
                Ok(Box::pin(stream) as crate::Dialed)
            })
        }
    }

    fn address_of(base: &str) -> std::net::SocketAddr {
        base.trim_start_matches("http://").parse().unwrap()
    }

    #[tokio::test]
    async fn a_dial_opens_the_connections_with_the_host_and_port_of_the_address() {
        let served = address_of(&warpgate("v0.30.4").await);
        let at = At::new(served);
        // A name the host's resolver knows nothing of: only the dial reaches it.
        let api = Api::new("http://warpgate.on-the-tailnet:8888", "good")
            .unwrap()
            .through(at.clone());
        assert_eq!(
            api.version().await.unwrap(),
            Version::parse("v0.30.4").unwrap()
        );
        assert_eq!(at.asked(), [("warpgate.on-the-tailnet".to_owned(), 8888)]);

        // The scheme's port where the address names none, and an address without its
        // brackets. Whether TLS comes of it is no matter here: the dial was asked first.
        let at = At::new(served);
        for base in [
            "http://warpgate.on-the-tailnet",
            "https://[fd7a:115c:a1e0::1]",
        ] {
            let api = Api::new(base, "good").unwrap().through(at.clone());
            let _ = api.version().await;
        }
        assert_eq!(
            at.asked(),
            [
                ("warpgate.on-the-tailnet".to_owned(), 80),
                ("fd7a:115c:a1e0::1".to_owned(), 443)
            ]
        );
    }

    #[tokio::test]
    async fn a_dial_that_fails_is_said_on_one_line() {
        struct Nowhere;
        impl Dial for Nowhere {
            fn dial<'a>(&'a self, _host: &'a str, _port: u16) -> crate::Dialing<'a> {
                Box::pin(async {
                    Err(std::io::Error::other(
                        "no device answers\nFORGED: a line of its own",
                    ))
                })
            }
        }
        let api = Api::new("https://warpgate.on-the-tailnet:8888", "good")
            .unwrap()
            .through(Arc::new(Nowhere));
        let error = api.version().await.unwrap_err();
        assert!(matches!(error, ApiError::Transport(_)), "{error}");
        let said = error.to_string();
        assert!(said.contains("no device answers"), "{said}");
        assert!(!said.contains('\n') && said.contains("\\n"), "{said:?}");
    }

    /// TLS over a connection a dial opened is spoken as over any: with the certificates the
    /// client was made with, and for the name in the address, not for wherever the dial went.
    #[tokio::test]
    async fn tls_over_a_dialed_connection_is_for_the_name_in_the_address() {
        use rustls::pki_types::PrivateKeyDer;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let made =
            rcgen::generate_simple_self_signed(vec!["warpgate.on-the-tailnet".into()]).unwrap();
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![made.cert.der().clone()],
            PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let served = listener.local_addr().unwrap();
        // Warpgate's answer to `good`, to whoever gets through the handshake.
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut request = Vec::new();
                    let mut buffer = [0; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        let read = tls.read(&mut buffer).await.unwrap();
                        assert!(read > 0, "the request ended early");
                        request.extend_from_slice(&buffer[..read]);
                    }
                    let held: BTreeMap<_, _> = ALL
                        .iter()
                        .map(|name| (*name, Permissions::NEEDED.contains(name)))
                        .collect();
                    let body = serde_json::json!({
                        "version": "v0.30.4",
                        "username": "mondenkind",
                        "admin_permissions": held,
                        "ports": {},
                    })
                    .to_string();
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    tls.write_all(answer.as_bytes()).await.unwrap();
                    tls.shutdown().await.unwrap();
                });
            }
        });
        let pem = made.cert.pem();

        let at = At::new(served);
        let api = Api::trusting(
            "https://warpgate.on-the-tailnet:8888",
            "good",
            pem.as_bytes(),
        )
        .unwrap()
        .through(at.clone());
        assert_eq!(
            api.version().await.unwrap(),
            Version::parse("v0.30.4").unwrap()
        );

        // The dial goes to the same server, whose certificate is for another name.
        let api = Api::trusting("https://warpgate.elsewhere:8888", "good", pem.as_bytes())
            .unwrap()
            .through(at.clone());
        let error = api.version().await.unwrap_err();
        assert!(matches!(error, ApiError::Transport(_)), "{error}");
        assert!(error.to_string().contains("certificate"), "{error}");
        assert_eq!(at.asked().len(), 2);
    }

    #[test]
    fn certificates_to_trust_have_to_be_certificates() {
        let trusting =
            |pem: &str| Api::trusting("https://warpgate.example.com:8888", "good", pem.as_bytes());
        for pem in ["", "no certificate at all"] {
            let error = trusting(pem).unwrap_err();
            assert!(matches!(error, ApiError::Certificates(_)), "{error}");
        }
        let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let error = trusting(broken).unwrap_err();
        assert!(matches!(error, ApiError::Certificates(_)), "{error}");
    }

    #[test]
    fn a_token_warpgate_could_not_read_is_said_when_the_client_is_made() {
        let base = "https://warpgate.example.com:8888";
        for token in [
            "two\nlines",
            "carriage\rreturn",
            "nul\0",
            "delete\x7f",
            "tökén",
        ] {
            let error = Api::new(base, token).unwrap_err();
            assert!(matches!(error, ApiError::Token), "{token:?}: {error}");
            // Before the certificates are looked at, and without saying the token back.
            let error = Api::trusting(base, token, b"").unwrap_err();
            assert!(matches!(error, ApiError::Token), "{token:?}: {error}");
            assert_eq!(
                error.to_string(),
                "the token holds what Warpgate reads no token from: a control character such as a line break, or a letter outside ASCII"
            );
        }
        // What a token is made of passes: the ones 0.29.1 and 0.30.4 issue are 64 letters and
        // digits, and the one Warpgate is started with is whatever its operator wrote.
        for token in ["aB3-_.~+/=", "two words"] {
            assert!(Api::new(base, token).is_ok(), "{token:?}");
        }
    }
}
