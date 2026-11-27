//! Where a service sends the browser back once a person has signed in through it: a
//! redirect URI on the loopback, where the person's CLI waits for the code.
//!
//! Google's sign-in and PagerDuty's take the same loopback addresses, `127.0.0.1` and
//! `[::1]`; PagerDuty's takes `localhost` too, which an App's settings may hold.

use std::fmt;

/// A loopback redirect URI taken apart: `http://<host>:<port><path>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoopbackRedirect<'a> {
    /// `127.0.0.1`, `[::1]` or `localhost`, as written.
    pub host: &'a str,
    pub port: u16,
    /// From the `/` on, with no query and no fragment.
    pub path: &'a str,
}

/// Why a redirect URI is not one on the loopback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopbackError {
    NotLoopback,
    NoPath,
    Port,
    Path,
}

impl fmt::Display for LoopbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LoopbackError::NotLoopback => "not plain HTTP to the loopback address",
            LoopbackError::NoPath => "no path",
            LoopbackError::Port => "no port between 1 and 65535",
            LoopbackError::Path => {
                "the path has a query, a fragment, or what is not printable ASCII"
            }
        })
    }
}

impl std::error::Error for LoopbackError {}

impl<'a> LoopbackRedirect<'a> {
    /// `redirect_uri` taken apart, if it is `http://127.0.0.1:<port>/<path>` or
    /// `http://[::1]:<port>/<path>`, or with `localhost`, `http://localhost:<port>/<path>`:
    /// a port, a path, and no query or fragment.
    pub fn parse(redirect_uri: &'a str, localhost: bool) -> Result<Self, LoopbackError> {
        let hosts: &[&str] = if localhost {
            &["127.0.0.1", "[::1]", "localhost"]
        } else {
            &["127.0.0.1", "[::1]"]
        };
        let rest = redirect_uri
            .strip_prefix("http://")
            .ok_or(LoopbackError::NotLoopback)?;
        let (host, rest) = hosts
            .iter()
            .find_map(|host| {
                rest.strip_prefix(host)
                    .and_then(|rest| rest.strip_prefix(':'))
                    .map(|rest| (*host, rest))
            })
            .ok_or(LoopbackError::NotLoopback)?;
        let slash = rest.find('/').ok_or(LoopbackError::NoPath)?;
        let (port, path) = rest.split_at(slash);
        let port_ok =
            !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit());
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|port| port_ok && *port != 0)
            .ok_or(LoopbackError::Port)?;
        if !path.bytes().all(|b| b.is_ascii_graphic()) || path.contains(['?', '#']) {
            return Err(LoopbackError::Path);
        }
        Ok(Self { host, port, path })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loopback_redirect_is_taken_apart() {
        assert_eq!(
            LoopbackRedirect::parse("http://127.0.0.1:8123/callback", false),
            Ok(LoopbackRedirect {
                host: "127.0.0.1",
                port: 8123,
                path: "/callback"
            })
        );
        assert_eq!(
            LoopbackRedirect::parse("http://[::1]:65535/a/b", false).map(|r| (r.host, r.port)),
            Ok(("[::1]", 65535))
        );
        assert_eq!(
            LoopbackRedirect::parse("http://localhost:8765/pd", true),
            Ok(LoopbackRedirect {
                host: "localhost",
                port: 8765,
                path: "/pd"
            })
        );
        for (bad, why) in [
            ("http://localhost:8123/", LoopbackError::NotLoopback),
            ("https://127.0.0.1:8123/", LoopbackError::NotLoopback),
            ("http://127.0.0.1/", LoopbackError::NotLoopback),
            (
                "http://127.0.0.1.evil.example:80/",
                LoopbackError::NotLoopback,
            ),
            ("http://127.0.0.1:8123", LoopbackError::NoPath),
            ("http://127.0.0.1:0/", LoopbackError::Port),
            ("http://127.0.0.1:65536/", LoopbackError::Port),
            ("http://127.0.0.1:+80/", LoopbackError::Port),
            ("http://127.0.0.1:80@evil.example/", LoopbackError::Port),
            ("http://127.0.0.1:8123/?x=1", LoopbackError::Path),
            ("http://127.0.0.1:8123/#x", LoopbackError::Path),
            ("http://127.0.0.1:8123/a b", LoopbackError::Path),
        ] {
            assert_eq!(LoopbackRedirect::parse(bad, false), Err(why), "{bad}");
        }
        assert_eq!(
            LoopbackRedirect::parse("http://localhost.evil.example:80/", true),
            Err(LoopbackError::NotLoopback)
        );
    }
}
