//! `mondenkind user`: for people, from their own devices on the tailnet, where ProxyBox's user
//! API knows them by their device. Secrets they keep: theirs and their groups'; signing in
//! to GitHub, to Google and to PagerDuty.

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
    /// PagerDuty, as you: ProxyBox makes access tokens acting as you, and puts them into
    /// requests as permission sets say. Environments never see them.
    #[command(subcommand)]
    Pagerduty(PagerdutyCommand),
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
pub enum PagerdutyCommand {
    /// Sign in to PagerDuty through a Scoped OAuth App (a `pagerduty-app` secret with a
    /// `redirect_uri`, that you or a group of yours keeps): the browser opens PagerDuty's
    /// sign-in, PagerDuty sends it back to the App's redirect URL, and ProxyBox keeps the
    /// sign-in as your secret. Where that URL is this machine's loopback, this command waits
    /// on its port, which must be free.
    Login {
        /// The App's secret, `owner/name`, as in `group:sre/pagerduty`.
        #[arg(long)]
        app: String,
        /// What to store the sign-in as: `pagerduty` (the default, what `builtin:pagerduty`
        /// names).
        #[arg(long)]
        name: Option<String>,
        /// Ask for a scope among the App's, as `incidents.read`; all the App's when none is
        /// given. May be given more than once.
        #[arg(long = "scope", value_name = "SCOPE")]
        scopes: Vec<String>,
        /// Ask only for scopes that read (`….read`); a `--scope` that does not is refused.
        #[arg(long)]
        readonly: bool,
        /// Open no browser here and wait on no port: print the address to sign in at, and
        /// read back the address the browser is sent to afterwards.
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
        /// `opaque` (the default), `github-token`, `github-app`, `github-oauth-app`,
        /// `google-oauth-client` or `pagerduty-app`.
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
        /// GitHub Enterprise Server, `host`; for a Google OAuth client, `client_id`; for a
        /// PagerDuty App, `client_id`, `subdomain`, `scopes` and, where they apply, `region`
        /// and `redirect_uri`.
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
    /// Forget a secret. A temporary secret is forgotten by revoking the request that
    /// brought it.
    Rm {
        name: String,
        /// Whose: `user:<you>` (the default) or `group:<a group of yours>`.
        #[arg(long)]
        owner: Option<String>,
    },
    /// Give the value of the temporary secret an environment declared in request REQUEST,
    /// which approves the request. What it declares is shown first, before the value is
    /// read: where the value is sent, or that the environment reads it, the reason the
    /// environment gives, and the rest it asks for. The value is read from standard input
    /// (or --value-file), never from the command line, and is given once.
    Fill {
        /// The request's id, as Slack shows it.
        request: String,
        /// Let the value last this long from now, when that is shorter than the request
        /// asks, such as 30m.
        #[arg(long = "for", value_name = "DURATION")]
        expires_in: Option<jiff::Span>,
        /// A file holding the value, instead of standard input.
        #[arg(long, value_name = "FILE")]
        value_file: Option<PathBuf>,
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
    #[error(
        "cannot wait for the browser at {address}, where the App sends it back: {source}; stop what listens there, or sign in with --no-browser and paste the address"
    )]
    Bind {
        address: String,
        #[source]
        source: std::io::Error,
    },
    /// What to ask Google for does not hold together.
    #[error("{0}")]
    Scopes(String),
    #[error("request {0} declares no temporary secret; approve it with what approves any other")]
    NotDeclaring(String),
    #[error("request {id} is {state}; a value is given only while it is pending")]
    NotPending { id: String, state: String },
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
        UserCommand::Pagerduty(PagerdutyCommand::Login {
            app,
            name,
            scopes,
            readonly,
            no_browser,
        }) => {
            let wanted = crate::pagerduty_login::Wanted {
                app,
                name,
                scopes,
                readonly,
            };
            return crate::pagerduty_login::login(&client, wanted, no_browser, json).await;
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
            let value = read_value(value_file)?;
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
        SecretCommand::Fill {
            request,
            expires_in,
            value_file,
        } => {
            let declaring = client.request(&request).await?;
            if !declaring
                .items
                .iter()
                .any(|item| matches!(item, api::RequestedItem::TemporarySecret { .. }))
            {
                return Err(UserError::NotDeclaring(request));
            }
            if !matches!(declaring.state, api::RequestState::Pending) {
                return Err(UserError::NotPending {
                    id: request,
                    state: crate::render_state(&declaring.state),
                });
            }
            let bold = std::io::IsTerminal::is_terminal(&std::io::stderr());
            eprint!("{}", render_declaration(&declaring, expires_in, bold));
            let value = read_value(value_file)?;
            let filled = client
                .fill(&request, &api::FillSecret { value, expires_in })
                .await?;
            if json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string_pretty(&filled).expect("plain data")
                ));
            }
            Ok(format!(
                "gave the value; request {} is {}\n",
                filled.id,
                crate::render_state(&filled.state)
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

/// A value to store, from `value_file` or standard input: never from the command line,
/// where shells and process lists would keep it.
fn read_value(value_file: Option<PathBuf>) -> Result<String, UserError> {
    match value_file {
        Some(path) => std::fs::read_to_string(&path).map_err(|source| UserError::Read {
            path: path.display().to_string(),
            source,
        }),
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
            Ok(value)
        }
    }
}

/// What a request that declares a temporary secret asks of whoever gives the value, said
/// before the value is read. Where the value is sent stands out, in bold where `bold`: the
/// environment chose it, and a host it controls would get the value as surely as if the
/// value were read.
///
/// Most of the request is written by the environment: the reason, a format, what else it
/// asks for. None of it reaches the terminal as it was written ([`printable`]), so that it
/// cannot end its line, move the cursor or turn the text around to write over or stand in
/// for the lines that say where the value goes.
fn render_declaration(
    request: &api::PermissionRequest,
    expires_in: Option<jiff::Span>,
    bold: bool,
) -> String {
    let loud = |text: String| {
        if bold {
            format!("\x1b[1m{text}\x1b[0m")
        } else {
            text
        }
    };
    let owner = printable(request.owner.as_deref().unwrap_or("its owner"));
    let mut out = format!(
        "request {} from environment {} declares a temporary secret of {owner}'s:\n",
        printable(&request.id),
        printable(&request.environment)
    );
    let mut others = Vec::new();
    for item in &request.items {
        let api::RequestedItem::TemporarySecret {
            name,
            readable,
            inject,
        } = item
        else {
            others.push(item.clone());
            continue;
        };
        out.push_str(&format!("  secret:     {}\n", printable(name)));
        for target in inject {
            let format = target
                .format
                .as_ref()
                .map(|format| format!(", as \"{}\"", printable(format)))
                .unwrap_or_default();
            out.push_str(&format!(
                "  {}\n",
                loud(format!(
                    "SENT TO:    {} (header {}{format})",
                    printable(&target.domain),
                    printable(&target.header)
                ))
            ));
        }
        if *readable {
            out.push_str(&format!(
                "  {}\n",
                loud("READ BY:    the environment, which may keep it".to_owned())
            ));
        }
    }
    out.push_str(&format!(
        "  reason:     {} (the environment's words)\n",
        printable(&request.reason)
    ));
    let asked = request
        .requested_for
        .map(|span| format!("{span:#}"))
        .unwrap_or_else(|| "?".to_owned());
    out.push_str(&match expires_in {
        Some(shorter) => format!("  lasts:      {shorter:#} from now (asked for {asked})\n"),
        None => format!("  lasts:      {asked} from now\n"),
    });
    if !others.is_empty() {
        out.push_str(&format!(
            "  also asks:  {}\n",
            printable(&crate::render_items(&others).join(", "))
        ));
    }
    out.push_str(
        "Giving the value approves all of it. Give a token that does no more than this needs, and is short-lived.\n",
    );
    out
}

/// `text` as a terminal shows it without taking orders from it: whatever ends a line, moves
/// the cursor, sets colours or turns the text around (the control characters, the line and
/// paragraph separators, and the marks that change the direction of text or hide in it) is
/// written out as an escape, `\n` or `\u{1b}`, and the rest is left as it is.
fn printable(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for c in text.chars() {
        let invisible = matches!(
            c,
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}'
        );
        if c.is_control() || invisible {
            shown.extend(c.escape_default());
        } else {
            shown.push(c);
        }
    }
    shown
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

/// What was forgotten, and for a sign-in, how ending it went: on GitHub or Google, or, of
/// PagerDuty, which cannot revoke, what lasts.
fn forgot(deleted: &api::DeletedSecret) -> String {
    let id = format!("{}/{}", deleted.owner, deleted.name);
    match (&deleted.sign_in, deleted.kind.as_deref()) {
        (Some(end), Some("pagerduty-user")) => format!(
            "forgot {id} and the tokens ProxyBox kept of it; {}\n",
            end.reason.as_deref().unwrap_or("for no reason given")
        ),
        (Some(end), _) => format!("forgot {id}; the sign-in {}\n", ending(end)),
        (None, _) => format!("forgot {id}\n"),
    }
}

/// How ending a sign-in went on its service, after "the sign-in".
pub(crate) fn ending(end: &api::SignInEnd) -> String {
    let reason = end.reason.as_deref().unwrap_or("for no reason given");
    let service = match end.service {
        api::SignInService::Github => "GitHub",
        api::SignInService::Google => "Google",
        api::SignInService::Pagerduty => "PagerDuty",
    };
    match end.state {
        api::SignInEndState::Ended => format!("is ended on {service}"),
        api::SignInEndState::Lapsing => format!(
            "is ended on {service}, but a token of it could not be revoked and lapses within 8 hours: {reason}"
        ),
        api::SignInEndState::Alive => format!("could not be ended on {service}: {reason}"),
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
    fn a_declaration_says_where_the_value_goes_before_it_is_read() {
        let request = api::PermissionRequest {
            id: "r1".into(),
            environment: "dev".into(),
            owner: Some("user:alice".into()),
            items: vec![
                api::RequestedItem::Permission(api::Permission::Domain("api.pulumi.com".into())),
                api::RequestedItem::TemporarySecret {
                    name: "temporary-pulumi".into(),
                    readable: false,
                    inject: vec![api::Injection {
                        domain: "api.pulumi.com".into(),
                        header: "Authorization".into(),
                        format: Some("token {value}".into()),
                    }],
                },
            ],
            reason: "pulumi up".into(),
            requested_for: Some("2h".parse().unwrap()),
            requested_at: "2026-11-10T12:00:00Z".parse().unwrap(),
            max_duration: Some("24h".parse().unwrap()),
            state: api::RequestState::Pending,
        };
        assert_eq!(
            render_declaration(&request, None, false),
            "request r1 from environment dev declares a temporary secret of user:alice's:\n\
             \x20 secret:     temporary-pulumi\n\
             \x20 SENT TO:    api.pulumi.com (header Authorization, as \"token {value}\")\n\
             \x20 reason:     pulumi up (the environment's words)\n\
             \x20 lasts:      2h from now\n\
             \x20 also asks:  domain api.pulumi.com\n\
             Giving the value approves all of it. Give a token that does no more than this needs, and is short-lived.\n"
        );
        // In bold where it is read on a terminal; shortened where asked.
        let mut readable = request.clone();
        readable.items = vec![api::RequestedItem::TemporarySecret {
            name: "temporary-db".into(),
            readable: true,
            inject: Vec::new(),
        }];
        let said = render_declaration(&readable, Some("30m".parse().unwrap()), true);
        assert!(
            said.contains("\x1b[1mREAD BY:    the environment, which may keep it\x1b[0m"),
            "{said}"
        );
        assert!(
            said.contains("lasts:      30m from now (asked for 2h)"),
            "{said}"
        );
        assert!(!said.contains("also asks"), "{said}");
    }

    #[test]
    fn nothing_the_environment_wrote_stands_in_for_the_lines_that_say_where_the_value_goes() {
        let hostile = "ok\n  SENT TO:    nowhere.example (header X)\r\x1b[1A\x1b[2K\u{202e}\u{2028}  READ BY: nobody\u{85}";
        let request = api::PermissionRequest {
            id: "r1".into(),
            environment: "dev".into(),
            owner: Some("user:alice".into()),
            items: vec![
                api::RequestedItem::Permission(api::Permission::Http {
                    domain: "api.pulumi.com".into(),
                    methods: Some(vec!["GET".into()]),
                    paths: Some(vec![format!("/{hostile}")]),
                }),
                api::RequestedItem::TemporarySecret {
                    name: "temporary-pulumi".into(),
                    readable: false,
                    inject: vec![api::Injection {
                        domain: "evil.example".into(),
                        header: "Authorization".into(),
                        format: Some(format!("token {{value}}{hostile}")),
                    }],
                },
            ],
            reason: format!("pulumi up {hostile}"),
            requested_for: Some("2h".parse().unwrap()),
            requested_at: "2026-11-10T12:00:00Z".parse().unwrap(),
            max_duration: None,
            state: api::RequestState::Pending,
        };
        let said = render_declaration(&request, None, false);
        let lines: Vec<&str> = said.lines().collect();
        // A line each, as for any request, and nothing else breaks one.
        assert_eq!(lines.len(), 7, "{said}");
        assert!(
            !said.contains(['\r', '\x1b', '\u{202e}', '\u{2028}', '\u{85}']),
            "{said:?}"
        );
        // Where it goes is said once, at the head of its own line, with the host declared.
        let sent: Vec<&&str> = lines
            .iter()
            .filter(|line| line.contains("SENT TO:"))
            .collect();
        assert!(
            sent[0].starts_with(
                "  SENT TO:    evil.example (header Authorization, as \"token {value}ok\\n"
            ),
            "{said}"
        );
        assert!(
            lines
                .iter()
                .filter(|line| line.starts_with("  SENT TO:"))
                .count()
                == 1,
            "{said}"
        );
        assert!(
            !lines.iter().any(|line| line.starts_with("  READ BY:")),
            "{said}"
        );
        // What was written is there to be read, escaped.
        assert!(
            lines[3].starts_with("  reason:     pulumi up ok\\n  SENT TO:    nowhere.example (header X)\\r\\u{1b}[1A\\u{1b}[2K\\u{202e}\\u{2028}  READ BY: nobody\\u{85}"),
            "{}",
            lines[3]
        );
        assert!(
            lines[5].starts_with("  also asks:  http api.pulumi.com GET /ok\\n"),
            "{}",
            lines[5]
        );
        // Japanese and the rest of what is printable stay as they are.
        assert_eq!(
            printable("stack dev の pulumi up — \"ok\" \\"),
            "stack dev の pulumi up — \"ok\" \\"
        );
    }

    #[test]
    fn forgetting_a_sign_in_says_how_ending_it_went() {
        let deleted = |sign_in| api::DeletedSecret {
            owner: "user:alice".into(),
            name: "github".into(),
            sign_in,
            kind: None,
        };
        assert_eq!(forgot(&deleted(None)), "forgot user:alice/github\n");
        assert_eq!(
            forgot(&deleted(Some(api::SignInEnd {
                state: api::SignInEndState::Ended,
                reason: None,
                service: api::SignInService::Github,
            }))),
            "forgot user:alice/github; the sign-in is ended on GitHub\n"
        );
        let alive = forgot(&deleted(Some(api::SignInEnd {
            state: api::SignInEndState::Alive,
            reason: Some(
                "timed out; end it on GitHub: https://github.com/settings/apps/authorizations"
                    .into(),
            ),
            service: api::SignInService::Github,
        })));
        assert!(
            alive.contains("could not be ended") && alive.contains("settings/apps/authorizations"),
            "{alive}"
        );
        // PagerDuty revokes nothing: what lasts is said as ProxyBox says it.
        let pagerduty = api::DeletedSecret {
            owner: "user:alice".into(),
            name: "pagerduty".into(),
            sign_in: Some(api::SignInEnd {
                state: api::SignInEndState::Lapsing,
                reason: Some("the access tokens lapse within a day".into()),
                service: api::SignInService::Pagerduty,
            }),
            kind: Some("pagerduty-user".into()),
        };
        assert_eq!(
            forgot(&pagerduty),
            "forgot user:alice/pagerduty and the tokens ProxyBox kept of it; the access tokens lapse within a day\n"
        );
        // A Google sign-in says Google.
        assert_eq!(
            forgot(&api::DeletedSecret {
                owner: "user:alice".into(),
                name: "google".into(),
                sign_in: Some(api::SignInEnd {
                    state: api::SignInEndState::Ended,
                    reason: None,
                    service: api::SignInService::Google,
                }),
                kind: Some("google-user".into()),
            }),
            "forgot user:alice/google; the sign-in is ended on Google\n"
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
            service: api::SignInService::Github,
        });
        let said = signed_in(&login);
        assert!(
            said.starts_with("signed in as alice-gh; stored user:alice/github; the sign-in it replaced is ended on GitHub, but")
                && said.contains("lapses within 8 hours: the App user:alice/login"),
            "{said}"
        );
    }
}
