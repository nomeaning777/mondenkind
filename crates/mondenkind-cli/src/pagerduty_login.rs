//! `mondenkind user pagerduty login`: signing in to PagerDuty through a `pagerduty-app`.
//!
//! ProxyBox starts the sign-in and gives the address to sign in at, and the App's redirect URL;
//! the browser goes there, and PagerDuty sends it back to that URL with a code. Where the URL
//! is this machine's loopback, this command waits there, on the port the App registered;
//! otherwise (an `https://` URL, or `--no-browser`), the address the browser ended up at is
//! pasted. The code goes to ProxyBox, which trades it for tokens and keeps the sign-in. No
//! token passes through here.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use mondenkind_api as api;
use tokio::net::TcpListener;

use crate::client::Client;
use crate::loopback::{
    Callback, answer, code_of, open_browser, pasted, read_pasted, state_of, wait_for_callback,
};
use crate::user::UserError;

/// What a sign-in is to be.
pub struct Wanted {
    /// The App's secret, `owner/name`.
    pub app: String,
    /// What to store it as; ProxyBox's default when none.
    pub name: Option<String>,
    /// Among the App's; all of them when none.
    pub scopes: Vec<String>,
    pub readonly: bool,
}

/// Where on this machine a redirect URL leads: its host, port and path, when it is the
/// loopback (`127.0.0.1`, `[::1]` or `localhost`) over plain HTTP.
#[derive(Debug, PartialEq, Eq)]
struct Loopback {
    host: String,
    port: u16,
    path: String,
}

/// The loopback `redirect_uri` leads to, if it does. ProxyBox checked it when the App was
/// stored; this only takes it apart.
fn loopback(redirect_uri: &str) -> Option<Loopback> {
    let uri: http::Uri = redirect_uri.parse().ok()?;
    if uri.scheme_str() != Some("http") {
        return None;
    }
    let host = uri.host()?;
    if !matches!(host, "127.0.0.1" | "[::1]" | "localhost") {
        return None;
    }
    Some(Loopback {
        host: host.to_owned(),
        port: uri.port_u16()?,
        path: uri.path().to_owned(),
    })
}

/// Listens where `at` leads: the address it names, or for `localhost`, `127.0.0.1` and `[::1]`
/// where this machine has it. A port another program holds fails, as PagerDuty sends the
/// browser to that port and no other.
async fn listen(at: &Loopback) -> Result<Vec<TcpListener>, UserError> {
    let bind = |address: std::net::SocketAddr| async move {
        TcpListener::bind(address)
            .await
            .map_err(|source| UserError::Bind {
                address: address.to_string(),
                source,
            })
    };
    match at.host.as_str() {
        "127.0.0.1" => Ok(vec![bind((Ipv4Addr::LOCALHOST, at.port).into()).await?]),
        "[::1]" => Ok(vec![bind((Ipv6Addr::LOCALHOST, at.port).into()).await?]),
        _ => {
            let mut listeners = vec![bind((Ipv4Addr::LOCALHOST, at.port).into()).await?];
            // A machine without IPv6 has no [::1] for the browser to try either.
            match bind((Ipv6Addr::LOCALHOST, at.port).into()).await {
                Ok(listener) => listeners.push(listener),
                Err(UserError::Bind { source, .. })
                    if source.kind() != std::io::ErrorKind::AddrInUse => {}
                Err(error) => return Err(error),
            }
            Ok(listeners)
        }
    }
}

/// Signs in to PagerDuty as `wanted` says: starts the sign-in, sends the browser to
/// PagerDuty, hands ProxyBox the code it comes back with, and says what came of it.
pub async fn login(
    proxybox: &Client,
    wanted: Wanted,
    no_browser: bool,
    json: bool,
) -> Result<String, UserError> {
    let login = proxybox
        .start_pagerduty_login(&api::StartPagerdutyLogin {
            app: wanted.app,
            name: wanted.name,
            scopes: wanted.scopes,
            readonly: wanted.readonly,
        })
        .await?;
    let state = state_of(&login.authorization_url)
        .ok_or_else(|| UserError::SignIn("ProxyBox's address to sign in at has no state".into()))?;
    let within = Duration::try_from(login.expires_at.duration_since(jiff::Timestamp::now()))
        .unwrap_or(Duration::ZERO);
    let waiting_at = loopback(&login.redirect_uri).filter(|_| !no_browser);
    let (callback, browser) = match waiting_at {
        Some(at) => {
            let listeners = listen(&at).await?;
            eprintln!(
                "mondenkind: sign in in the browser; if none opens, open\n  {}",
                login.authorization_url
            );
            if let Err(error) = open_browser(&login.authorization_url) {
                eprintln!("mondenkind: could not open a browser ({error}); open the address above");
            }
            let (callback, stream) =
                wait_for_callback(&listeners, &at.path, &state, within, "PagerDuty").await?;
            (callback, Some(stream))
        }
        None => {
            eprintln!(
                "mondenkind: open this address in a browser and sign in:\n  {}\n\
                 PagerDuty then sends the browser to {}?…, which may not load; that is expected.\n\
                 Paste that address here at once (PagerDuty's code lasts 30 seconds):",
                login.authorization_url, login.redirect_uri
            );
            let line = read_pasted().await?;
            let callback = pasted(&line).ok_or_else(|| {
                UserError::SignIn(
                    "that is not an address PagerDuty sent the browser to: it has no code".into(),
                )
            })?;
            (callback, None)
        }
    };
    let result = finish(proxybox, &login, &state, callback).await;
    if let Some(mut browser) = browser {
        let message = match &result {
            Ok(done) => format!(
                "Signed in as {}; mondenkind keeps the sign-in as {}. You can close this tab.",
                done.account.as_deref().unwrap_or("?"),
                done.secret
            ),
            Err(error) => format!("The sign-in failed: {error}"),
        };
        answer(&mut browser, "200 OK", &message).await;
    }
    let done = result?;
    if !done.missing.is_empty() {
        eprintln!(
            "mondenkind: PagerDuty did not allow {}; the sign-in is kept without them",
            done.missing.join(", ")
        );
    }
    if json {
        return Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&done).expect("plain data")
        ));
    }
    Ok(signed_in(&done))
}

/// Hands ProxyBox what PagerDuty sent back, and waits for the sign-in to finish.
async fn finish(
    proxybox: &Client,
    login: &api::PagerdutyLogin,
    state: &str,
    callback: Callback,
) -> Result<api::PagerdutyLogin, UserError> {
    let code = code_of(callback, state, "PagerDuty")?;
    let mut done = proxybox
        .pagerduty_login_code(
            &login.id,
            &api::PagerdutyLoginCode {
                code,
                state: state.to_owned(),
            },
        )
        .await?;
    while done.state == api::PagerdutyLoginState::Exchanging {
        tokio::time::sleep(Duration::from_secs(1)).await;
        done = proxybox.pagerduty_login(&login.id).await?;
    }
    match done.state {
        api::PagerdutyLoginState::Done => Ok(done),
        _ => Err(UserError::SignIn(
            done.reason
                .unwrap_or_else(|| "for no reason given".to_owned()),
        )),
    }
}

/// Who signed in, and where it is kept.
fn signed_in(login: &api::PagerdutyLogin) -> String {
    format!(
        "signed in as {}; stored {}\n",
        login.account.as_deref().unwrap_or("?"),
        login.secret
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loopback_redirect_is_where_this_command_waits() {
        assert_eq!(
            loopback("http://127.0.0.1:8765/callback"),
            Some(Loopback {
                host: "127.0.0.1".into(),
                port: 8765,
                path: "/callback".into()
            })
        );
        assert_eq!(
            loopback("http://[::1]:8765/a/b").map(|at| (at.host, at.path)),
            Some(("[::1]".into(), "/a/b".into()))
        );
        assert_eq!(
            loopback("http://localhost:9000/pd").map(|at| at.port),
            Some(9000)
        );
        for elsewhere in [
            "https://example.com/pagerduty/callback",
            "https://127.0.0.1:8765/callback",
            "http://example.com:8765/callback",
        ] {
            assert_eq!(loopback(elsewhere), None, "{elsewhere}");
        }
    }

    #[tokio::test]
    async fn a_port_another_program_holds_is_said() {
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = held.local_addr().unwrap().port();
        let error = listen(&Loopback {
            host: "127.0.0.1".into(),
            port,
            path: "/callback".into(),
        })
        .await
        .unwrap_err();
        let said = error.to_string();
        assert!(said.contains(&format!("127.0.0.1:{port}")), "{said}");
        assert!(said.contains("--no-browser"), "{said}");
        drop(held);
        // A free port is waited at, on IPv4 and, where there is one, IPv6. A port let go
        // here may be taken meanwhile by a connection of another test's: another is tried.
        for _ in 0..10 {
            let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let at = Loopback {
                host: "localhost".into(),
                port,
                path: "/callback".into(),
            };
            match listen(&at).await {
                Ok(listeners) => {
                    assert!(!listeners.is_empty());
                    assert!(
                        listeners
                            .iter()
                            .all(|listener| listener.local_addr().unwrap().port() == port)
                    );
                    return;
                }
                Err(UserError::Bind { source, .. })
                    if source.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(error) => panic!("{error}"),
            }
        }
        panic!("no free port to wait at");
    }

    #[test]
    fn a_sign_in_says_who_and_where() {
        let login = api::PagerdutyLogin {
            id: "x".into(),
            state: api::PagerdutyLoginState::Done,
            authorization_url: "https://identity.pagerduty.com/oauth/authorize?state=s".into(),
            redirect_uri: "http://127.0.0.1:8765/callback".into(),
            expires_at: "2026-11-27T12:00:00Z".parse().unwrap(),
            secret: "user:alice/pagerduty".into(),
            account: Some("alice@example.com on acme".into()),
            scopes: vec!["incidents.read".into()],
            missing: vec![],
            reason: None,
        };
        assert_eq!(
            signed_in(&login),
            "signed in as alice@example.com on acme; stored user:alice/pagerduty\n"
        );
    }
}
