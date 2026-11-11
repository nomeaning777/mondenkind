//! `mondenkind user`: for people, from their own devices on the tailnet, where ProxyBox's user
//! API knows them by their device. Secrets they keep: theirs and their groups'.

use std::io::Read;
use std::path::PathBuf;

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
        /// `opaque` (the default), `github-token` or `github-app`.
        #[arg(long, default_value = "opaque")]
        kind: String,
        /// What it is, for approvers and environments.
        #[arg(long, default_value = "")]
        description: String,
        /// A file holding the value, instead of standard input.
        #[arg(long, value_name = "FILE")]
        value_file: Option<PathBuf>,
        /// For a GitHub App: a JSON file with `app_id`, `installations` and the rest, as a
        /// definitions file has them.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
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
    let UserCommand::Secret(command) = args.command;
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
                    },
                )
                .await?;
            Ok(format!(
                "stored {}/{} ({})\n",
                stored.owner, stored.name, stored.kind
            ))
        }
        SecretCommand::Rm { name, owner } => {
            let owner = owner_or_me(&client, owner).await?;
            client.delete_owned_secret(&owner, &name).await?;
            Ok(format!("forgot {owner}/{name}\n"))
        }
    }
}

/// `owner`, or the caller as the user API knows them.
async fn owner_or_me(client: &Client, owner: Option<String>) -> Result<String, UserError> {
    match owner {
        Some(owner) => Ok(owner),
        None => Ok(format!("user:{}", client.me().await?.user)),
    }
}

/// One secret per line: owner/name, kind, who stored it when, what it is.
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
                "{id:width$}  {:12}  {} by {}",
                secret.kind, secret.updated_at, secret.updated_by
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
            },
            api::OwnedSecret {
                owner: "group:ops".into(),
                name: "deploy".into(),
                kind: "opaque".into(),
                description: String::new(),
                updated_at: "2026-11-10T13:00:00Z".parse().unwrap(),
                updated_by: "carol".into(),
            },
        ];
        assert_eq!(
            render(&secrets),
            "user:alice/github  github-token  2026-11-10T12:00:00Z by alice  mine\n\
             group:ops/deploy   opaque        2026-11-10T13:00:00Z by carol\n"
        );
        assert!(render(&[]).contains("secret put"));
    }
}
