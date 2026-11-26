//! `mondenkind user`: for people, from their own devices on the tailnet, where ProxyBox's user
//! API knows them by their device. Secrets they keep: theirs and their groups'; signing in
//! to GitHub and to Google.

use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

use mondenkind_api as api;

use crate::client::{Client, ClientError};

/// Where the user API is, when `--api` does not say.
pub const USER_API_ENV: &str = "MONDENKIND_USER_API";

#[derive(Debug, clap::Args)]
pub struct UserArgs {
    /// ProxyBox's user API on the tailnet, such as http://mondenkind.example-tailnet.ts.net;
    /// MONDENKIND_USER_API otherwise.
    #[arg(long, value_name = "URL")]
    pub api: Option<String>,
    #[command(subcommand)]
    pub command: UserCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum UserCommand {
    /// Secrets you keep: yours and your groups'. Environments holding a permission set that
    /// names one get it, as such sets say.
    #[command(subcommand)]
    Secret(SecretCommand),
    /// GitHub, as you: ProxyBox mints tokens acting as you, narrowed as permission sets say.
    #[command(subcommand)]
    Github(GithubCommand),
    /// Google, as you: ProxyBox makes access tokens acting as you, and puts them into
    /// requests as permission sets say. Environments never see them.
    #[command(subcommand)]
    Google(GoogleCommand),
    /// SSH keys ProxyBox makes and alone holds: environments log in with them where
    /// permission sets say, and never get the private key. Only the public half is shown,
    /// for you to register where the key should be accepted.
    #[command(subcommand, name = "ssh-key")]
    SshKey(SshKeyCommand),
}

#[derive(Debug, clap::Subcommand)]
pub enum SshKeyCommand {
    /// Have ProxyBox make a key, and print its public half. A name you already keep is
    /// refused; remove it first with `mondenkind user secret rm`.
    Create {
        /// The key's name, as permission sets name it.
        name: String,
        /// Whose: `user:<you>` (the default) or `group:<a group of yours>`.
        #[arg(long)]
        owner: Option<String>,
        /// What it is for, for approvers and environments.
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Print the public halves of the keys you keep, as `authorized_keys` lines; of one
    /// key when named.
    List {
        name: Option<String>,
        /// Whose: `user:<you>` or `group:<a group of yours>`; every owner's otherwise.
        #[arg(long)]
        owner: Option<String>,
    },
}

#[derive(Debug, clap::Subcommand)]
pub enum GithubCommand {
    /// Sign in to GitHub through a GitHub App (a `github-oauth-app` secret you or a group of
    /// yours keeps): enter the code shown on GitHub, and ProxyBox keeps the sign-in as your
    /// secret.
    Login {
        /// The App's secret, `owner/name`, as in `group:infra/github-login`.
        #[arg(long)]
        app: String,
        /// What to store the sign-in as: `github` (the default, what `builtin:github` names).
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Debug, clap::Subcommand)]
pub enum GoogleCommand {
    /// Sign in to Google through an OAuth client (a `google-oauth-client` secret you or a
    /// group of yours keeps): the browser opens Google's sign-in, Google sends it back here,
    /// and ProxyBox keeps the sign-in as your secret. What the sign-in may do is what you
    /// allow on Google's consent screen of the scopes asked for here.
    Login {
        /// The client's secret, `owner/name`, as in `group:staff/google-login`.
        #[arg(long)]
        client: String,
        /// What to store the sign-in as: `google` (the default).
        #[arg(long)]
        name: Option<String>,
        /// Ask for what one of Google's Workspace MCP servers needs: gmail, calendar,
        /// drive, docs, sheets, slides, chat, tasks or people. May be given more than once.
        #[arg(long = "server", value_name = "SERVER")]
        servers: Vec<String>,
        /// Ask for a scope: `gmail.send` for https://www.googleapis.com/auth/gmail.send, or
        /// any scope written out. May be given more than once.
        #[arg(long = "scope", value_name = "SCOPE")]
        scopes: Vec<String>,
        /// Ask only for scopes that read: of the `--server` ones, those; a `--scope` not
        /// known to only read is refused.
        #[arg(long)]
        readonly: bool,
        /// Open no browser here: print the address to sign in at, and read back the
        /// address the browser is sent to afterwards.
        #[arg(long)]
        no_browser: bool,
    },
}

#[derive(Debug, clap::Subcommand)]
pub enum SecretCommand {
    /// The secrets you keep: names, kinds, who stored them when. Never their values.
    List,
    /// Store a secret, or replace it. The value is read from standard input (or --value-file),
    /// never from the command line, where shells and process lists would keep it.
    Put {
        /// The secret's name, as permission sets name it (`github` for `builtin:github`).
        name: String,
        /// Whose: `user:<you>` (the default) or `group:<a group of yours>`.
        #[arg(long)]
        owner: Option<String>,
        /// `opaque` (the default), `github-token`, `github-app`, `github-oauth-app` or
        /// `google-oauth-client`.
        #[arg(long, default_value = "opaque")]
        kind: String,
        /// What it is, for approvers and environments.
        #[arg(long, default_value = "")]
        description: String,
        /// A file holding the value, instead of standard input.
        #[arg(long, value_name = "FILE")]
        value_file: Option<PathBuf>,
        /// For a GitHub App: a JSON file with `app_id`, `installations` and the rest, as a
        /// definitions file has them; for the App as an OAuth client, `client_id` and, on a
        /// GitHub Enterprise Server, `host`; for a Google OAuth client, `client_id`.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// Let environments that hold the secret read its value (`mondenkind secret get`
        /// and `exec`, a set's variables). Without it the secret is only ever put into
        /// requests by ProxyBox. It can be said only here, with the value; afterwards it can
        /// only be taken away (`mondenkind user secret conceal`).
        #[arg(long)]
        readable: bool,
    },
    /// Stop handing a readable secret's value out: from then on ProxyBox only puts it into
    /// requests. There is no way back but storing a new value.
    #[command(alias = "unreadable")]
    Conceal {
        name: String,
        /// Whose: `user:<you>` (the default) or `group:<a group of yours>`.
        #[arg(long)]
        owner: Option<String>,
    },
    /// Forget a secret.
    Rm {
        name: String,
        /// Whose: `user:<you>` (the default) or `group:<a group of yours>`.
        #[arg(long)]
        owner: Option<String>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum UserError {
    #[error(
        "where is ProxyBox's user API? Give --api or set {USER_API_ENV} (http://<ProxyBox's name on the tailnet>)"
    )]
    NoApi,
    #[error("{0:?} is not a URL: {1}")]
    BadApi(String, String),
    #[error("{path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}: not JSON: {1}")]
    Config(PathBuf, String),
    #[error("the sign-in failed: {0}")]
    SignIn(String),
    #[error("cannot wait for the browser on 127.0.0.1: {0}; --no-browser needs no waiting")]
    Listen(#[source] std::io::Error),
    /// What to ask Google for does not hold together.
    #[error("{0}")]
    Scopes(String),
    #[error(transparent)]
    Client(#[from] ClientError),
}

/// Runs a `user` command; what to print.
pub async fn run(args: UserArgs, json: bool) -> Result<String, UserError> {
    let url = args
        .api
        .or_else(|| std::env::var(USER_API_ENV).ok())
        .filter(|url| !url.is_empty())
        .ok_or(UserError::NoApi)?;
    let endpoint = url
        .parse()
        .map_err(|e: http::uri::InvalidUri| UserError::BadApi(url.clone(), e.to_string()))?;
    let client = Client::new(endpoint);
    let command = match args.command {
        UserCommand::Secret(command) => command,
        UserCommand::SshKey(command) => return ssh_key(&client, command, json).await,
        UserCommand::Github(GithubCommand::Login { app, name }) => {
            return sign_in(&client, app, name, json).await;
        }
        UserCommand::Google(GoogleCommand::Login {
            client: client_ref,
            name,
            servers,
            scopes,
            readonly,
            no_browser,
        }) => {
            let wanted = crate::google_login::Wanted {
                client: client_ref,
                name,
                scopes: crate::google_login::scopes(&servers, &scopes, readonly)?,
            };
            return crate::google_login::login(&client, wanted, no_browser, json).await;
        }
    };
    match command {
        SecretCommand::List => {
            let secrets = client.owned_secrets().await?;
            Ok(if json {
                format!(
                    "{}\n",
                    serde_json::to_string_pretty(&secrets).expect("plain data")
                )
            } else {
                render(&secrets)
            })
        }
        SecretCommand::Put {
            name,
            owner,
            kind,
            description,
            value_file,
            config,
            readable,
        } => {
            let owner = owner_or_me(&client, owner).await?;
            let value = match value_file {
                Some(path) => std::fs::read_to_string(&path).map_err(|source| UserError::Read {
                    path: path.display().to_string(),
                    source,
                })?,
                None => {
                    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                        eprintln!("mondenkind: paste the value, then a new line and Ctrl-D");
                    }
                    let mut value = String::new();
                    std::io::stdin()
                        .read_to_string(&mut value)
                        .map_err(|source| UserError::Read {
                            path: "standard input".to_owned(),
                            source,
                        })?;
                    value
                }
            };
            let config = config
                .map(|path| {
                    let text =
                        std::fs::read_to_string(&path).map_err(|source| UserError::Read {
                            path: path.display().to_string(),
                            source,
                        })?;
                    serde_json::from_str(&text).map_err(|e| UserError::Config(path, e.to_string()))
                })
                .transpose()?;
            let stored = client
                .store_owned_secret(
                    &owner,
                    &name,
                    &api::StoreSecret {
                        kind,
                        value,
                        description,
                        config,
                        readable,
                    },
                )
                .await?;
            Ok(format!(
                "stored {}/{} ({}, {})\n",
                stored.owner,
                stored.name,
                stored.kind,
                handed_out(stored.readable)
            ))
        }
        SecretCommand::Conceal { name, owner } => {
            let owner = owner_or_me(&client, owner).await?;
            let secret = client.conceal_owned_secret(&owner, &name).await?;
            if json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string_pretty(&secret).expect("plain data")
                ));
            }
            Ok(format!(
                "{}/{} is {}\n",
                secret.owner,
                secret.name,
                handed_out(secret.readable)
            ))
        }
        SecretCommand::Rm { name, owner } => {
            let owner = owner_or_me(&client, owner).await?;
            let deleted = client.delete_owned_secret(&owner, &name).await?;
            if json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string_pretty(&deleted).expect("plain data")
                ));
            }
            Ok(forgot(&deleted))
        }
    }
}

/// Runs an `ssh-key` command; what to print: public halves, one per line.
async fn ssh_key(client: &Client, command: SshKeyCommand, json: bool) -> Result<String, UserError> {
    let keys = match command {
        SshKeyCommand::Create {
            name,
            owner,
            description,
        } => {
            let owner = owner_or_me(client, owner).await?;
            let made = client
                .generate_ssh_key(&owner, &name, &api::GenerateSshKey { description })
                .await?;
            eprintln!(
                "mondenkind: made {}/{}; register this public key where it should be accepted",
                made.owner, made.name
            );
            vec![made]
        }
        SshKeyCommand::List { name, owner } => client
            .owned_secrets()
            .await?
            .into_iter()
            .filter(|secret| secret.public_key.is_some())
            .filter(|secret| name.as_ref().is_none_or(|name| secret.name == *name))
            .filter(|secret| owner.as_ref().is_none_or(|owner| secret.owner == *owner))
            .collect(),
    };
    if json {
        return Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&keys).expect("plain data")
        ));
    }
    if keys.is_empty() {
        return Ok(
            "no SSH keys kept; `mondenkind user ssh-key create <name>` makes one\n".to_owned(),
        );
    }
    Ok(keys
        .iter()
        .filter_map(|key| key.public_key.as_deref())
        .map(|line| format!("{line}\n"))
        .collect())
}

/// How often a sign-in is looked at while the person enters the code.
const SIGN_IN_POLL: Duration = Duration::from_secs(2);

/// Starts a sign-in, says where to enter the code, and waits for it to finish.
async fn sign_in(
    client: &Client,
    app: String,
    name: Option<String>,
    json: bool,
) -> Result<String, UserError> {
    let mut login = client
        .start_github_login(&api::StartGithubLogin { app, name })
        .await?;
    eprintln!(
        "mondenkind: open {} and enter {} (good until {})",
        login.verification_uri, login.user_code, login.expires_at
    );
    while login.state == api::GithubLoginState::Waiting {
        tokio::time::sleep(SIGN_IN_POLL).await;
        login = client.github_login(&login.id).await?;
    }
    if json {
        return Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&login).expect("plain data")
        ));
    }
    match login.state {
        api::GithubLoginState::Done => Ok(signed_in(&login)),
        _ => Err(UserError::SignIn(
            login
                .reason
                .unwrap_or_else(|| "for no reason given".to_owned()),
        )),
    }
}

/// `owner`, or the caller as the user API knows them.
async fn owner_or_me(client: &Client, owner: Option<String>) -> Result<String, UserError> {
    match owner {
        Some(owner) => Ok(owner),
        None => Ok(format!("user:{}", client.me().await?.user)),
    }
}

/// Who signed in, where it is stored, and how ending the sign-in it replaced went.
fn signed_in(login: &api::GithubLogin) -> String {
    let done = format!(
        "signed in as {}; stored {}",
        login.login.as_deref().unwrap_or("?"),
        login.secret
    );
    match &login.replaced {
        Some(end) => format!("{done}; the sign-in it replaced {}\n", ending(end)),
        None => format!("{done}\n"),
    }
}

/// What was forgotten, and for a sign-in, how ending it on GitHub went.
fn forgot(deleted: &api::DeletedSecret) -> String {
    let id = format!("{}/{}", deleted.owner, deleted.name);
    match &deleted.sign_in {
        Some(end) => format!("forgot {id}; the sign-in {}\n", ending(end)),
        None => format!("forgot {id}\n"),
    }
}

/// How ending a sign-in on GitHub went, after "the sign-in".
fn ending(end: &api::SignInEnd) -> String {
    let reason = end.reason.as_deref().unwrap_or("for no reason given");
    match end.state {
        api::SignInEndState::Ended => "is ended on GitHub".to_owned(),
        api::SignInEndState::Lapsing => format!(
            "is ended on GitHub, but a token of it could not be revoked and lapses within 8 hours: {reason}"
        ),
        api::SignInEndState::Alive => format!("could not be ended on GitHub: {reason}"),
    }
}

/// One secret per line: owner/name, kind, who stored it when, what it is.
/// What becomes of a secret's value, in words.
fn handed_out(readable: bool) -> &'static str {
    if readable {
        "readable by environments that hold it"
    } else {
        "only put into requests, never handed out"
    }
}

fn render(secrets: &[api::OwnedSecret]) -> String {
    if secrets.is_empty() {
        return "no secrets kept; `mondenkind user secret put <name>` stores one\n".to_owned();
    }
    let width = secrets
        .iter()
        .map(|s| s.owner.len() + 1 + s.name.len())
        .max()
        .unwrap_or(0);
    secrets
        .iter()
        .map(|secret| {
            let id = format!("{}/{}", secret.owner, secret.name);
            let line = format!(
                "{id:width$}  {:12}  {:8}  {} by {}",
                secret.kind,
                if secret.readable { "readable" } else { "-" },
                secret.updated_at,
                secret.updated_by
            );
            if secret.description.is_empty() {
                format!("{line}\n")
            } else {
                format!("{line}  {}\n", secret.description)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kept_secrets_are_listed_without_values() {
        let secrets = vec![
            api::OwnedSecret {
                owner: "user:alice".into(),
                name: "github".into(),
                kind: "github-token".into(),
                description: "mine".into(),
                updated_at: "2026-11-10T12:00:00Z".parse().unwrap(),
                updated_by: "alice".into(),
                readable: true,
                public_key: None,
            },
            api::OwnedSecret {
                owner: "group:ops".into(),
                name: "deploy".into(),
                kind: "opaque".into(),
                description: String::new(),
                updated_at: "2026-11-10T13:00:00Z".parse().unwrap(),
                updated_by: "carol".into(),
                readable: false,
                public_key: None,
            },
        ];
        assert_eq!(
            render(&secrets),
            "user:alice/github  github-token  readable  2026-11-10T12:00:00Z by alice  mine\n\
             group:ops/deploy   opaque        -         2026-11-10T13:00:00Z by carol\n"
        );
        assert!(render(&[]).contains("secret put"));
    }

    #[test]
    fn forgetting_a_sign_in_says_how_ending_it_went() {
        let deleted = |sign_in| api::DeletedSecret {
            owner: "user:alice".into(),
            name: "github".into(),
            sign_in,
        };
        assert_eq!(forgot(&deleted(None)), "forgot user:alice/github\n");
        assert_eq!(
            forgot(&deleted(Some(api::SignInEnd {
                state: api::SignInEndState::Ended,
                reason: None,
            }))),
            "forgot user:alice/github; the sign-in is ended on GitHub\n"
        );
        let alive = forgot(&deleted(Some(api::SignInEnd {
            state: api::SignInEndState::Alive,
            reason: Some(
                "timed out; end it on GitHub: https://github.com/settings/apps/authorizations"
                    .into(),
            ),
        })));
        assert!(
            alive.contains("could not be ended") && alive.contains("settings/apps/authorizations"),
            "{alive}"
        );
    }

    #[test]
    fn signing_in_again_says_how_ending_the_sign_in_before_went() {
        let mut login = api::GithubLogin {
            id: "x".into(),
            state: api::GithubLoginState::Done,
            user_code: "WDJB-MJHT".into(),
            verification_uri: "https://github.com/login/device".into(),
            expires_at: "2026-11-11T12:00:00Z".parse().unwrap(),
            secret: "user:alice/github".into(),
            login: Some("alice-gh".into()),
            reason: None,
            replaced: None,
        };
        assert_eq!(
            signed_in(&login),
            "signed in as alice-gh; stored user:alice/github\n"
        );
        login.replaced = Some(api::SignInEnd {
            state: api::SignInEndState::Lapsing,
            reason: Some("the App user:alice/login signed in through is gone".into()),
        });
        let said = signed_in(&login);
        assert!(
            said.starts_with("signed in as alice-gh; stored user:alice/github; the sign-in it replaced is ended on GitHub, but")
                && said.contains("lapses within 8 hours: the App user:alice/login"),
            "{said}"
        );
    }
}
