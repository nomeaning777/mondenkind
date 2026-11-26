//! `mondenkind user google login`: signing in to Google through a `google-oauth-client`.
//!
//! ProxyBox starts the sign-in and gives the address to sign in at; the browser goes there,
//! and Google sends it back to this machine's loopback, where this command waits, with a
//! code; the code goes to ProxyBox, which trades it for tokens and keeps the sign-in. No
//! token passes through here. Without a browser (`--no-browser`), the address the browser
//! is sent back to is pasted instead.

use std::net::Ipv4Addr;
use std::time::Duration;

use mondenkind_api as api;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::client::Client;
use crate::user::UserError;

/// The path Google sends the browser back to.
const CALLBACK_PATH: &str = "/callback";
/// The most of a request from the browser that is read: its head.
const REQUEST_LIMIT: usize = 16 * 1024;
/// How long a connection to the loopback has to say what it wants.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// One of Google's MCP servers for Workspace, and the scopes Google's guide says it needs
/// (https://developers.google.com/workspace/guides/configure-mcp-servers; People's,
/// https://developers.google.com/people/v1/configure-mcp-server), in its order; `true` for
/// those that only read.
struct Server {
    name: &'static str,
    scopes: &'static [(&'static str, bool)],
}

const SERVERS: &[Server] = &[
    Server {
        name: "gmail",
        scopes: &[
            ("gmail.readonly", true),
            ("gmail.compose", false),
            ("gmail.modify", false),
        ],
    },
    Server {
        name: "calendar",
        scopes: &[
            ("calendar.calendarlist.readonly", true),
            ("calendar.events.freebusy", true),
            ("calendar.events.readonly", true),
            ("calendar.events", false),
        ],
    },
    Server {
        name: "drive",
        scopes: &[("drive.readonly", true), ("drive.file", false)],
    },
    Server {
        name: "docs",
        scopes: &[
            ("drive.readonly", true),
            ("drive.file", false),
            ("documents.readonly", true),
            ("documents", false),
        ],
    },
    Server {
        name: "sheets",
        scopes: &[
            ("drive.readonly", true),
            ("drive.file", false),
            ("spreadsheets.readonly", true),
            ("spreadsheets", false),
        ],
    },
    Server {
        name: "slides",
        scopes: &[
            ("drive.readonly", true),
            ("drive.file", false),
            ("presentations.readonly", true),
            ("presentations", false),
        ],
    },
    Server {
        name: "chat",
        scopes: &[
            ("chat.spaces.readonly", true),
            ("chat.memberships.readonly", true),
            ("chat.messages.readonly", true),
            ("chat.messages.create", false),
            ("chat.users.readstate", false),
            ("chat.users.spacesettings", false),
        ],
    },
    Server {
        name: "tasks",
        scopes: &[("tasks.readonly", true), ("tasks", false)],
    },
    Server {
        name: "people",
        scopes: &[
            ("directory.readonly", true),
            ("userinfo.profile", true),
            ("contacts.readonly", true),
        ],
    },
];

/// What Google's own scopes are written under.
const SCOPE_PREFIX: &str = "https://www.googleapis.com/auth/";

/// The names `--server` takes.
pub fn server_names() -> String {
    SERVERS
        .iter()
        .map(|server| server.name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The scopes to ask for: those of `servers`, then `scopes` as given, without repeats. With
/// `readonly`, only those that read: a server's others are left out, and a scope given that
/// is not known to only read is refused before anyone is asked to consent.
pub fn scopes(
    servers: &[String],
    scopes: &[String],
    readonly: bool,
) -> Result<Vec<String>, UserError> {
    let mut wanted: Vec<String> = Vec::new();
    let mut add = |scope: &str| {
        if !wanted.iter().any(|w| w == scope) {
            wanted.push(scope.to_owned());
        }
    };
    for name in servers {
        let server = SERVERS
            .iter()
            .find(|server| server.name == name)
            .ok_or_else(|| {
                UserError::Scopes(format!(
                    "no server {name:?}; --server takes {}, and --scope any scope",
                    server_names()
                ))
            })?;
        for (scope, reads) in server.scopes {
            if *reads || !readonly {
                add(scope);
            }
        }
    }
    for scope in scopes {
        let scope = scope.trim();
        if readonly && !reads_only(scope) {
            return Err(UserError::Scopes(format!(
                "--scope {scope} is not known to only read, and --readonly asks for nothing else; leave it out, or sign in without --readonly"
            )));
        }
        add(scope);
    }
    if wanted.is_empty() {
        return Err(UserError::Scopes(format!(
            "say what the sign-in is for: --server ({}) or --scope (gmail.send, …)",
            server_names()
        )));
    }
    Ok(wanted)
}

/// Whether `scope` is known only to read: Google names it `….readonly`, a server here reads
/// with it, or it only says who signed in.
fn reads_only(scope: &str) -> bool {
    let short = scope.strip_prefix(SCOPE_PREFIX).unwrap_or(scope);
    short.ends_with(".readonly")
        || matches!(
            short,
            "openid" | "email" | "profile" | "userinfo.email" | "userinfo.profile"
        )
        || SERVERS
            .iter()
            .flat_map(|server| server.scopes)
            .any(|(name, reads)| *reads && *name == short)
}

/// What Google sent the browser back with.
#[derive(Debug, PartialEq, Eq)]
enum Callback {
    Code {
        code: String,
        state: String,
    },
    /// The person did not consent, or Google would not go on: its error code, and what it
    /// said of it.
    Error {
        error: String,
        description: Option<String>,
        state: Option<String>,
    },
}

/// What a query from Google says: a code, an error, or nothing of the kind.
fn callback(query: &str) -> Option<Callback> {
    let mut code = None;
    let mut state = None;
    let mut error = None;
    let mut description = None;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "code" => code = Some(value.into_owned()),
            "state" => state = Some(value.into_owned()),
            "error" => error = Some(value.into_owned()),
            "error_description" => description = Some(value.into_owned()),
            _ => {}
        }
    }
    match (error, code, state) {
        (Some(error), _, state) => Some(Callback::Error {
            error,
            description,
            state,
        }),
        (None, Some(code), Some(state)) => Some(Callback::Code { code, state }),
        _ => None,
    }
}

/// The state a sign-in's authorization URL carries, which Google sends back.
fn state_of(authorization_url: &str) -> Option<String> {
    let (_, query) = authorization_url.split_once('?')?;
    form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "state")
        .map(|(_, value)| value.into_owned())
}

/// What a pasted address is a callback of: the address the browser was sent back to, or
/// its query alone.
fn pasted(text: &str) -> Option<Callback> {
    let text = text.trim();
    let query = text.split_once('?').map_or(text, |(_, query)| query);
    let query = query.split_once('#').map_or(query, |(query, _)| query);
    callback(query)
}

/// The path and query of a request's head, if it is a GET.
fn request_target(head: &str) -> Option<&str> {
    let line = head.lines().next()?;
    let mut parts = line.split(' ');
    match (parts.next()?, parts.next()?) {
        ("GET", target) => Some(target),
        _ => None,
    }
}

/// Reads the head of a request, up to [`REQUEST_LIMIT`].
async fn read_head(stream: &mut TcpStream) -> std::io::Result<String> {
    let mut head = Vec::new();
    let mut buffer = [0u8; 2048];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < REQUEST_LIMIT {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&buffer[..read]);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// Answers a request with a small page.
async fn answer(stream: &mut TcpStream, status: &str, message: &str) {
    let body = format!(
        "<!doctype html><meta charset=\"utf-8\"><title>mondenkind</title><p>{}</p>\n",
        escape(message)
    );
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Waits at `listener` for Google to send the browser back with `state`, until `within` is
/// up; the callback, and the browser's connection to answer on. Anything else that comes
/// is turned away.
async fn wait_for_callback(
    listener: &TcpListener,
    state: &str,
    within: Duration,
) -> Result<(Callback, TcpStream), UserError> {
    let waiting = async {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let Ok(Ok(head)) = tokio::time::timeout(REQUEST_TIMEOUT, read_head(&mut stream)).await
            else {
                continue;
            };
            let found = request_target(&head).and_then(|target| {
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                (path == CALLBACK_PATH).then(|| callback(query)).flatten()
            });
            let ours = match &found {
                Some(Callback::Code { state: given, .. }) => given == state,
                Some(Callback::Error { state: given, .. }) => given.as_deref() == Some(state),
                None => false,
            };
            match found {
                Some(callback) if ours => return (callback, stream),
                Some(_) => {
                    answer(
                        &mut stream,
                        "400 Bad Request",
                        "This is not the answer to the sign-in mondenkind is waiting for.",
                    )
                    .await;
                }
                None => answer(&mut stream, "404 Not Found", "Nothing here.").await,
            }
        }
    };
    tokio::time::timeout(within, waiting).await.map_err(|_| {
        UserError::SignIn("Google did not send the browser back in time; sign in again".to_owned())
    })
}

/// Opens `url` in the browser, as the system does.
fn open_browser(url: &str) -> std::io::Result<()> {
    let mut command = if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else if cfg!(windows) {
        let mut command = std::process::Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    } else {
        std::process::Command::new("xdg-open")
    };
    command
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
}

/// What a sign-in is to be.
pub struct Wanted {
    /// The client's secret, `owner/name`.
    pub client: String,
    /// What to store it as; ProxyBox's default when none.
    pub name: Option<String>,
    pub scopes: Vec<String>,
}

/// Signs in to Google as `wanted` says: starts the sign-in, sends the browser to Google,
/// hands ProxyBox the code it comes back with, and says what came of it.
pub async fn login(
    proxybox: &Client,
    wanted: Wanted,
    no_browser: bool,
    json: bool,
) -> Result<String, UserError> {
    let (listener, redirect_uri) = redirect(no_browser).await?;
    let login = proxybox
        .start_google_login(&api::StartGoogleLogin {
            client: wanted.client,
            name: wanted.name,
            scopes: wanted.scopes,
            redirect_uri: redirect_uri.clone(),
        })
        .await?;
    let state = state_of(&login.authorization_url)
        .ok_or_else(|| UserError::SignIn("ProxyBox's address to sign in at has no state".into()))?;
    let within = Duration::try_from(login.expires_at.duration_since(jiff::Timestamp::now()))
        .unwrap_or(Duration::ZERO);
    let (callback, browser) = match &listener {
        Some(listener) => {
            eprintln!(
                "mondenkind: sign in in the browser; if none opens, open\n  {}",
                login.authorization_url
            );
            if let Err(error) = open_browser(&login.authorization_url) {
                eprintln!("mondenkind: could not open a browser ({error}); open the address above");
            }
            let (callback, stream) = wait_for_callback(listener, &state, within).await?;
            (callback, Some(stream))
        }
        None => {
            eprintln!(
                "mondenkind: open this address in a browser and sign in:\n  {}\n\
                 Google then sends the browser to {redirect_uri}?…, which does not load; that is expected.\n\
                 Paste that address here:",
                login.authorization_url
            );
            let line = tokio::task::spawn_blocking(|| {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).map(|_| line)
            })
            .await
            .expect("reading a line does not panic")
            .map_err(|source| UserError::Read {
                path: "standard input".to_owned(),
                source,
            })?;
            let callback = pasted(&line).ok_or_else(|| {
                UserError::SignIn(
                    "that is not an address Google sent the browser to: it has no code".into(),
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
            "mondenkind: Google did not allow {}: they were left out on the consent screen; sign in again to allow them",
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

/// Where Google is to send the browser back, and what waits there: with a browser here, a
/// listener on a free port of the loopback. Without one (`no_browser`), nothing: the
/// address the browser ends up at is pasted, and any port does; nothing is bound, so that
/// a machine that lets nothing listen can still sign in. The address is the one the code is
/// traded with too.
async fn redirect(no_browser: bool) -> Result<(Option<TcpListener>, String), UserError> {
    let (listener, port) = if no_browser {
        (None, unbound_port())
    } else {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(UserError::Listen)?;
        let port = listener.local_addr().map_err(UserError::Listen)?.port();
        (Some(listener), port)
    };
    Ok((listener, format!("http://127.0.0.1:{port}{CALLBACK_PATH}")))
}

/// A port among the dynamic ones (49152–65535), by chance: where Google sends a browser on
/// another machine, on which nothing should answer.
fn unbound_port() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    let chance = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    49152 + u16::try_from(chance % 16384).expect("below 16384")
}

/// The code Google sent back for this sign-in, the one whose state is `state`; or why there
/// is none, as Google said it.
fn code_of(callback: Callback, state: &str) -> Result<String, UserError> {
    let not_this = || {
        UserError::SignIn(
            "that address is not from this sign-in (its state differs); sign in again".into(),
        )
    };
    match callback {
        Callback::Code { code, state: given } if given == state => Ok(code),
        Callback::Code { .. } => Err(not_this()),
        Callback::Error {
            state: Some(given), ..
        } if given != state => Err(not_this()),
        Callback::Error {
            error, description, ..
        } => Err(UserError::SignIn(match description {
            Some(description) => format!("Google said {error}: {description}"),
            None => format!("Google said {error}"),
        })),
    }
}

/// Hands ProxyBox what Google sent back, and waits for the sign-in to finish.
async fn finish(
    proxybox: &Client,
    login: &api::GoogleLogin,
    state: &str,
    callback: Callback,
) -> Result<api::GoogleLogin, UserError> {
    let code = code_of(callback, state)?;
    let mut done = proxybox
        .google_login_code(
            &login.id,
            &api::GoogleLoginCode {
                code,
                state: state.to_owned(),
            },
        )
        .await?;
    while done.state == api::GoogleLoginState::Exchanging {
        tokio::time::sleep(Duration::from_secs(1)).await;
        done = proxybox.google_login(&login.id).await?;
    }
    match done.state {
        api::GoogleLoginState::Done => Ok(done),
        _ => Err(UserError::SignIn(
            done.reason
                .unwrap_or_else(|| "for no reason given".to_owned()),
        )),
    }
}

/// Who signed in, and where it is kept.
fn signed_in(login: &api::GoogleLogin) -> String {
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
    fn servers_stand_for_the_scopes_their_guide_names() {
        assert_eq!(
            scopes(&["gmail".into()], &[], false).unwrap(),
            ["gmail.readonly", "gmail.compose", "gmail.modify"]
        );
        assert_eq!(
            scopes(
                &["calendar".into(), "docs".into(), "sheets".into()],
                &["gmail.send".into()],
                false
            )
            .unwrap(),
            [
                "calendar.calendarlist.readonly",
                "calendar.events.freebusy",
                "calendar.events.readonly",
                "calendar.events",
                "drive.readonly",
                "drive.file",
                "documents.readonly",
                "documents",
                "spreadsheets.readonly",
                "spreadsheets",
                "gmail.send",
            ]
        );
        // Read-only: a server's other scopes are left out, and a scope given that is not
        // known to only read is refused.
        assert_eq!(
            scopes(
                &["calendar".into(), "docs".into()],
                &[
                    "gmail.readonly".into(),
                    "https://www.googleapis.com/auth/drive.metadata.readonly".into(),
                    "userinfo.profile".into(),
                ],
                true
            )
            .unwrap(),
            [
                "calendar.calendarlist.readonly",
                "calendar.events.freebusy",
                "calendar.events.readonly",
                "drive.readonly",
                "documents.readonly",
                "gmail.readonly",
                "https://www.googleapis.com/auth/drive.metadata.readonly",
                "userinfo.profile",
            ]
        );
        for written in ["gmail.send", "https://mail.google.com/", "drive.file"] {
            let error = scopes(&["gmail".into()], &[written.into()], true).unwrap_err();
            assert!(
                error.to_string().contains("is not known to only read"),
                "{written}: {error}"
            );
        }
        assert_eq!(
            scopes(&["people".into()], &[], true).unwrap(),
            [
                "directory.readonly",
                "userinfo.profile",
                "contacts.readonly"
            ]
        );
        let error = scopes(&["contacts".into()], &[], false).unwrap_err();
        assert!(
            error.to_string().contains("gmail, calendar, drive"),
            "{error}"
        );
        assert!(scopes(&[], &[], false).is_err());
        // Every server reads something.
        for server in SERVERS {
            assert!(
                !scopes(&[server.name.into()], &[], true).unwrap().is_empty(),
                "{}",
                server.name
            );
        }
    }

    #[test]
    fn what_google_sends_back_is_read_from_the_address() {
        assert_eq!(
            pasted(" http://127.0.0.1:8123/callback?state=s1&code=4%2F0Ab&scope=openid+email#x \n"),
            Some(Callback::Code {
                code: "4/0Ab".into(),
                state: "s1".into()
            })
        );
        assert_eq!(
            pasted("error=access_denied&error_description=The+user+denied&state=s1"),
            Some(Callback::Error {
                error: "access_denied".into(),
                description: Some("The user denied".into()),
                state: Some("s1".into())
            })
        );
        assert_eq!(pasted("http://127.0.0.1:8123/callback?state=s1"), None);
        assert_eq!(
            state_of("https://accounts.google.com/o/oauth2/v2/auth?client_id=x&state=abc%2Bd"),
            Some("abc+d".into())
        );
        assert_eq!(
            request_target("GET /callback?code=x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
            Some("/callback?code=x")
        );
        assert_eq!(request_target("POST /callback HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn what_google_said_of_a_refusal_is_said_on() {
        let error = |error: &str, description: Option<&str>, state: Option<&str>| {
            code_of(
                Callback::Error {
                    error: error.into(),
                    description: description.map(str::to_owned),
                    state: state.map(str::to_owned),
                },
                "s1",
            )
            .unwrap_err()
            .to_string()
        };
        assert_eq!(
            error("access_denied", None, Some("s1")),
            "the sign-in failed: Google said access_denied"
        );
        assert_eq!(
            error(
                "admin_policy_enforced",
                Some("Blocked by the administrator"),
                None
            ),
            "the sign-in failed: Google said admin_policy_enforced: Blocked by the administrator"
        );
        assert!(error("access_denied", None, Some("other")).contains("not from this sign-in"));
        assert_eq!(
            code_of(
                Callback::Code {
                    code: "4/x".into(),
                    state: "s1".into()
                },
                "s1"
            )
            .unwrap(),
            "4/x"
        );
    }

    #[tokio::test]
    async fn without_a_browser_nothing_is_bound() {
        let (listener, redirect_uri) = redirect(true).await.unwrap();
        assert!(listener.is_none());
        let port: u16 = redirect_uri
            .strip_prefix("http://127.0.0.1:")
            .and_then(|rest| rest.strip_suffix(CALLBACK_PATH))
            .unwrap()
            .parse()
            .unwrap();
        assert!(port >= 49152, "{redirect_uri}");
        let (listener, redirect_uri) = redirect(false).await.unwrap();
        let port = listener.unwrap().local_addr().unwrap().port();
        assert_eq!(
            redirect_uri,
            format!("http://127.0.0.1:{port}{CALLBACK_PATH}")
        );
    }

    #[tokio::test]
    async fn the_loopback_takes_only_the_answer_to_its_sign_in() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let send = move |request: &'static str| async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await.unwrap();
            answer
        };
        let browser = tokio::spawn(async move {
            let favicon = send("GET /favicon.ico HTTP/1.1\r\n\r\n").await;
            let forged = send("GET /callback?code=evil&state=other HTTP/1.1\r\n\r\n").await;
            let real = send("GET /callback?code=4%2Fgood&state=s1 HTTP/1.1\r\n\r\n").await;
            (favicon, forged, real)
        });
        let (callback, mut stream) = wait_for_callback(&listener, "s1", Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(
            callback,
            Callback::Code {
                code: "4/good".into(),
                state: "s1".into()
            }
        );
        answer(&mut stream, "200 OK", "Signed in as <alice>.").await;
        let (favicon, forged, real) = browser.await.unwrap();
        assert!(favicon.starts_with("HTTP/1.1 404"), "{favicon}");
        assert!(forged.starts_with("HTTP/1.1 400"), "{forged}");
        assert!(real.starts_with("HTTP/1.1 200"), "{real}");
        assert!(real.contains("Signed in as &lt;alice&gt;."), "{real}");
    }

    #[test]
    fn a_sign_in_says_who_and_where() {
        let login = api::GoogleLogin {
            id: "x".into(),
            state: api::GoogleLoginState::Done,
            authorization_url: "https://accounts.google.com/o/oauth2/v2/auth?state=s".into(),
            redirect_uri: "http://127.0.0.1:8123/callback".into(),
            expires_at: "2026-11-26T12:00:00Z".parse().unwrap(),
            secret: "user:alice/google".into(),
            account: Some("alice@example.com".into()),
            scopes: vec!["gmail.readonly".into()],
            missing: vec![],
            reason: None,
        };
        assert_eq!(
            signed_in(&login),
            "signed in as alice@example.com; stored user:alice/google\n"
        );
    }
}
