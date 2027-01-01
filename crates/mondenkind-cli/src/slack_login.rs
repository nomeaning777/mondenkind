//! `mondenkind user slack login`: signing in to Slack through a `slack-oauth-app`.
//!
//! ProxyBox starts the sign-in and gives the address to sign in at, and the app's redirect URL,
//! which ProxyBox requires to be an `https://` one. So nothing waits here: the browser goes to
//! Slack, Slack sends it back to that URL with a code, and the address it ended up at is
//! pasted. The code goes to ProxyBox, which trades it for the person's user token and keeps
//! the sign-in. No token passes through here.

use std::time::Duration;

use mondenkind_api as api;

use crate::client::Client;
use crate::loopback::{Callback, code_of, open_browser, pasted, read_pasted, state_of};
use crate::user::UserError;

/// What a sign-in is to be.
pub struct Wanted {
    /// The app's secret, `owner/name`.
    pub app: String,
    /// What to store it as; ProxyBox's default when none.
    pub name: Option<String>,
    /// Among the app's; all of them when none.
    pub scopes: Vec<String>,
}

/// Signs in to Slack as `wanted` says: starts the sign-in, sends the browser to Slack, hands
/// ProxyBox the code in the address pasted back, and says what came of it.
pub async fn login(
    proxybox: &Client,
    wanted: Wanted,
    no_browser: bool,
    json: bool,
) -> Result<String, UserError> {
    let login = proxybox
        .start_slack_login(&api::StartSlackLogin {
            app: wanted.app,
            name: wanted.name,
            scopes: wanted.scopes,
        })
        .await?;
    let state = state_of(&login.authorization_url)
        .ok_or_else(|| UserError::SignIn("ProxyBox's address to sign in at has no state".into()))?;
    eprintln!(
        "mondenkind: open this address in a browser and sign in:\n  {}\n\
         Slack then sends the browser to {}?…, which may not load; that is expected.\n\
         Paste that address here (Slack's code lasts 10 minutes):",
        login.authorization_url, login.redirect_uri
    );
    if !no_browser && let Err(error) = open_browser(&login.authorization_url) {
        eprintln!("mondenkind: could not open a browser ({error}); open the address above");
    }
    let line = read_pasted().await?;
    let callback = pasted(&line).ok_or_else(|| {
        UserError::SignIn("that is not an address Slack sent the browser to: it has no code".into())
    })?;
    let done = finish(proxybox, &login, &state, callback).await?;
    if !done.missing.is_empty() {
        eprintln!(
            "mondenkind: Slack did not give {}; the sign-in is kept without them",
            done.missing.join(", ")
        );
    }
    if let Some(note) = more_than_asked(&done) {
        eprintln!("mondenkind: {note}");
    }
    if json {
        return Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&done).expect("plain data")
        ));
    }
    Ok(signed_in(&done))
}

/// Hands ProxyBox what Slack sent back, and waits for the sign-in to finish.
async fn finish(
    proxybox: &Client,
    login: &api::SlackLogin,
    state: &str,
    callback: Callback,
) -> Result<api::SlackLogin, UserError> {
    let code = code_of(callback, state, "Slack")?;
    let mut done = proxybox
        .slack_login_code(
            &login.id,
            &api::SlackLoginCode {
                code,
                state: state.to_owned(),
            },
        )
        .await?;
    while done.state == api::SlackLoginState::Exchanging {
        tokio::time::sleep(Duration::from_secs(1)).await;
        done = proxybox.slack_login(&login.id).await?;
    }
    match done.state {
        api::SlackLoginState::Done => Ok(done),
        _ => Err(UserError::SignIn(
            done.reason
                .unwrap_or_else(|| "for no reason given".to_owned()),
        )),
    }
}

/// What the sign-in may do, when Slack gave more than was asked: what the person allowed the
/// app before, which Slack keeps.
fn more_than_asked(login: &api::SlackLogin) -> Option<String> {
    (!login.extra.is_empty()).then(|| {
        format!(
            "Slack gave {} besides, which the person allowed the app before and Slack keeps; the sign-in may do {}",
            login.extra.join(", "),
            login.scopes.join(", ")
        )
    })
}

/// Who signed in, where it is kept, and how ending the sign-in it replaced went.
fn signed_in(login: &api::SlackLogin) -> String {
    let rotating = if login.rotating {
        " (with token rotation: ProxyBox renews the user token every 12 hours)"
    } else {
        ""
    };
    let done = format!(
        "signed in as {}; stored {}{rotating}",
        login.account.as_deref().unwrap_or("?"),
        login.secret
    );
    match &login.replaced {
        Some(end) => format!(
            "{done}; the sign-in it replaced {}\n",
            crate::user::slack_ending(end)
        ),
        None => format!("{done}\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(rotating: bool) -> api::SlackLogin {
        api::SlackLogin {
            id: "x".into(),
            state: api::SlackLoginState::Done,
            authorization_url: "https://slack.com/oauth/v2/authorize?state=s".into(),
            redirect_uri: "https://example.com/slack/callback".into(),
            expires_at: "2026-12-24T12:00:00Z".parse().unwrap(),
            secret: "user:alice/slack".into(),
            account: Some("U0123ABCDE on Acme".into()),
            scopes: vec!["search:read".into()],
            missing: vec![],
            extra: vec![],
            rotating,
            reason: None,
            replaced: None,
        }
    }

    #[test]
    fn a_sign_in_says_who_and_where() {
        assert_eq!(
            signed_in(&login(false)),
            "signed in as U0123ABCDE on Acme; stored user:alice/slack\n"
        );
        assert!(signed_in(&login(true)).contains("every 12 hours"));
        assert_eq!(more_than_asked(&login(false)), None);
        // More than asked for: what it may do is said.
        let broader = api::SlackLogin {
            scopes: vec!["search:read".into(), "files:read".into()],
            extra: vec!["files:read".into()],
            replaced: Some(api::SignInEnd {
                state: api::SignInEndState::Ended,
                reason: None,
                service: api::SignInService::Slack,
            }),
            ..login(false)
        };
        assert_eq!(
            more_than_asked(&broader).unwrap(),
            "Slack gave files:read besides, which the person allowed the app before and Slack keeps; the sign-in may do search:read, files:read"
        );
        assert_eq!(
            signed_in(&broader),
            "signed in as U0123ABCDE on Acme; stored user:alice/slack; the sign-in it replaced is ended on Slack\n"
        );
    }

    #[test]
    fn the_address_slack_sent_the_browser_to_gives_the_code_or_why_not() {
        let callback = pasted("https://example.com/slack/callback?code=c-1&state=s\n").unwrap();
        assert_eq!(code_of(callback, "s", "Slack").unwrap(), "c-1");
        // The person cancelled on Slack's page.
        let denied =
            pasted("https://example.com/slack/callback?error=access_denied&state=s").unwrap();
        assert_eq!(
            code_of(denied, "s", "Slack").unwrap_err().to_string(),
            "the sign-in failed: Slack said access_denied"
        );
    }
}
