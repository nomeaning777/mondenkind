//! Where a service sends the browser back once a person has signed in through it (Google,
//! PagerDuty): this machine's loopback, where the sign-in's command waits for the code, or,
//! without a browser here, the address the browser ended up at, pasted.

use std::task::Poll;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::user::UserError;

/// The most of a request from the browser that is read: its head.
const REQUEST_LIMIT: usize = 16 * 1024;
/// How long a connection to the loopback has to say what it wants.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// What the service sent the browser back with.
#[derive(Debug, PartialEq, Eq)]
pub enum Callback {
    Code {
        code: String,
        state: String,
    },
    /// The person did not consent, or the service would not go on: its error code, and what
    /// it said of it.
    Error {
        error: String,
        description: Option<String>,
        state: Option<String>,
    },
}

/// What a query from the service says: a code, an error, or nothing of the kind.
pub fn callback(query: &str) -> Option<Callback> {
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

/// The state a sign-in's authorization URL carries, which the service sends back.
pub fn state_of(authorization_url: &str) -> Option<String> {
    let (_, query) = authorization_url.split_once('?')?;
    form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "state")
        .map(|(_, value)| value.into_owned())
}

/// What a pasted address is a callback of: the address the browser was sent back to, or
/// its query alone.
pub fn pasted(text: &str) -> Option<Callback> {
    let text = text.trim();
    let query = text.split_once('?').map_or(text, |(_, query)| query);
    let query = query.split_once('#').map_or(query, |(query, _)| query);
    callback(query)
}

/// Reads the address the browser ended up at, as the person pastes it: one line of standard
/// input.
pub async fn read_pasted() -> Result<String, UserError> {
    tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map(|_| line)
    })
    .await
    .expect("reading a line does not panic")
    .map_err(|source| UserError::Read {
        path: "standard input".to_owned(),
        source,
    })
}

/// The path and query of a request's head, if it is a GET.
pub fn request_target(head: &str) -> Option<&str> {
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
pub async fn answer(stream: &mut TcpStream, status: &str, message: &str) {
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

/// The next connection to any of `listeners`.
async fn accept(listeners: &[TcpListener]) -> std::io::Result<TcpStream> {
    std::future::poll_fn(|cx| {
        for listener in listeners {
            if let Poll::Ready(accepted) = listener.poll_accept(cx) {
                return Poll::Ready(accepted.map(|(stream, _)| stream));
            }
        }
        Poll::Pending
    })
    .await
}

/// Waits at `listeners` for `service` to send the browser back to `path` with `state`,
/// until `within` is up; the callback, and the browser's connection to answer on. Anything
/// else that comes is turned away.
pub async fn wait_for_callback(
    listeners: &[TcpListener],
    path: &str,
    state: &str,
    within: Duration,
    service: &str,
) -> Result<(Callback, TcpStream), UserError> {
    let waiting = async {
        loop {
            let Ok(mut stream) = accept(listeners).await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let Ok(Ok(head)) = tokio::time::timeout(REQUEST_TIMEOUT, read_head(&mut stream)).await
            else {
                continue;
            };
            let found = request_target(&head).and_then(|target| {
                let (at, query) = target.split_once('?').unwrap_or((target, ""));
                (at == path).then(|| callback(query)).flatten()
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
        UserError::SignIn(format!(
            "{service} did not send the browser back in time; sign in again"
        ))
    })
}

/// Opens `url` in the browser, as the system does.
pub fn open_browser(url: &str) -> std::io::Result<()> {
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

/// The code `service` sent back for this sign-in, the one whose state is `state`; or why
/// there is none, as the service said it.
pub fn code_of(callback: Callback, state: &str, service: &str) -> Result<String, UserError> {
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
            Some(description) => format!("{service} said {error}: {description}"),
            None => format!("{service} said {error}"),
        })),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[tokio::test]
    async fn the_loopback_waits_on_every_listener_at_the_path_it_is_given() {
        let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let second = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = second.local_addr().unwrap();
        let browser = tokio::spawn(async move {
            let send = |request: &'static str| async move {
                let mut stream = TcpStream::connect(address).await.unwrap();
                stream.write_all(request.as_bytes()).await.unwrap();
                let mut answer = String::new();
                stream.read_to_string(&mut answer).await.unwrap();
                answer
            };
            let elsewhere = send("GET /callback?code=x&state=s1 HTTP/1.1\r\n\r\n").await;
            let here = send("GET /pd/back?code=x&state=s1 HTTP/1.1\r\n\r\n").await;
            (elsewhere, here)
        });
        let (callback, mut stream) = wait_for_callback(
            &[first, second],
            "/pd/back",
            "s1",
            Duration::from_secs(10),
            "PagerDuty",
        )
        .await
        .unwrap();
        assert_eq!(
            callback,
            Callback::Code {
                code: "x".into(),
                state: "s1".into()
            }
        );
        answer(&mut stream, "200 OK", "done").await;
        let (elsewhere, here) = browser.await.unwrap();
        assert!(elsewhere.starts_with("HTTP/1.1 404"), "{elsewhere}");
        assert!(here.starts_with("HTTP/1.1 200"), "{here}");

        let idle = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let error = wait_for_callback(&[idle], "/", "s1", Duration::from_millis(50), "PagerDuty")
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "the sign-in failed: PagerDuty did not send the browser back in time; sign in again"
        );
    }

    #[test]
    fn what_the_service_said_of_a_refusal_is_said_in_its_name() {
        let refused = code_of(
            Callback::Error {
                error: "access_denied".into(),
                description: None,
                state: Some("s1".into()),
            },
            "s1",
            "PagerDuty",
        )
        .unwrap_err();
        assert_eq!(
            refused.to_string(),
            "the sign-in failed: PagerDuty said access_denied"
        );
    }
}
