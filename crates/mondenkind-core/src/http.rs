//! HTTP access: a host, and what may be done there.
//!
//! An unrestricted access (any method, any path) lets an environment reach the host without
//! anyone looking inside the connection. Any restriction means the proxy has to see the
//! requests, which it does by intercepting TLS; the policy only states what is allowed, and
//! the proxy works out from the grants whether it needs to look.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use crate::{DomainMatcher, DomainMatcherError, DomainName};

/// An HTTP method name, as in `GET`; upper case, ASCII token characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, derive_more::Display)]
pub struct HttpMethod(String);

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    #[error("method {0:?} is not a token")]
    Method(String),
    #[error("path pattern {0:?} must start with '/'")]
    PathStart(String),
    #[error(
        "path pattern {0:?}: segment {1:?} has more than one '*'; a segment is '*', '**', or text around one '*'"
    )]
    PathSegment(String, String),
}

impl HttpMethod {
    /// Accepts any token (RFC 9110 §5.6.2) and normalizes it to upper case.
    pub fn new(value: &str) -> Result<Self, HttpError> {
        let is_token_char = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
        if value.is_empty() || !value.chars().all(is_token_char) {
            return Err(HttpError::Method(value.to_owned()));
        }
        Ok(Self(value.to_ascii_uppercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Which methods an access allows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Methods {
    Any,
    Only(BTreeSet<HttpMethod>),
}

impl Methods {
    pub fn allows(&self, method: &str) -> bool {
        match self {
            Methods::Any => true,
            Methods::Only(set) => set.iter().any(|m| m.as_str().eq_ignore_ascii_case(method)),
        }
    }
}

/// One segment of a path pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    /// Exactly this text.
    Literal(String),
    /// Any one segment (`*`).
    One,
    /// Any run of segments, including none (`**`).
    Rest,
    /// Any one segment that starts and ends as written around a `*` (`*.zip`, `v*`, `@*`).
    Affixed { prefix: String, suffix: String },
}

/// A path pattern: `/repos/nomeaning777/**`, `/users/*/keys`, `/**/@v/*.zip`. Segments are
/// compared as the request has them, percent-encoding included. The query is never matched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathPattern {
    text: String,
    segments: Vec<Segment>,
}

impl PathPattern {
    /// The pattern as written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether `path` (without query) matches. `/` matches the empty pattern `/`.
    pub fn matches(&self, path: &str) -> bool {
        let path = path.split('?').next().unwrap_or(path);
        let segments: Vec<&str> = split(path);
        matches(&self.segments, &segments)
    }
}

/// Splits a path into segments; `/` and `` give none, trailing slashes are dropped.
fn split(path: &str) -> Vec<&str> {
    path.trim_start_matches('/')
        .trim_end_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect()
}

fn matches(pattern: &[Segment], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((Segment::Rest, rest)) => (0..=path.len()).any(|skip| matches(rest, &path[skip..])),
        Some((Segment::One, rest)) => !path.is_empty() && matches(rest, &path[1..]),
        Some((Segment::Literal(text), rest)) => {
            path.first().is_some_and(|s| s == text) && matches(rest, &path[1..])
        }
        Some((Segment::Affixed { prefix, suffix }, rest)) => {
            path.first().is_some_and(|s| {
                s.len() >= prefix.len() + suffix.len()
                    && s.starts_with(prefix.as_str())
                    && s.ends_with(suffix.as_str())
            }) && matches(rest, &path[1..])
        }
    }
}

/// Whether `path` has a dot segment, `.` or `..`: written plainly, percent-encoded
/// (`%2e%2e`), behind an encoded separator (`..%2f`, `..%5c`) or with path parameters
/// (`..;x`). Origins resolve such segments, each in its own way, so the path one of them
/// serves need not be the path that was checked; a client resolves them itself before it
/// sends a request (RFC 3986, 5.2.4), so none arrives from a client that means well. The
/// query is not looked at.
pub fn has_dot_segment(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    // An origin behind another server may decode twice; a few rounds cover that.
    let mut decoded = path.as_bytes().to_vec();
    for _ in 0..3 {
        if dot_segment_in(&decoded) {
            return true;
        }
        let next = percent_decoded(&decoded);
        if next == decoded {
            return false;
        }
        decoded = next;
    }
    dot_segment_in(&decoded)
}

fn dot_segment_in(path: &[u8]) -> bool {
    path.split(|byte| matches!(byte, b'/' | b'\\'))
        .any(|segment| {
            // `;` starts a segment's parameters, which some servers drop before resolving.
            let name = segment
                .split(|byte| *byte == b';')
                .next()
                .unwrap_or(segment);
            name == b"." || name == b".."
        })
}

/// `text` with each `%XX` turned into its byte, once; what is not an escape stays.
pub fn percent_decoded(text: &[u8]) -> Vec<u8> {
    let hex = |byte: Option<&u8>| byte.and_then(|byte| (*byte as char).to_digit(16));
    let mut decoded = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        match (text[at], hex(text.get(at + 1)), hex(text.get(at + 2))) {
            (b'%', Some(high), Some(low)) => {
                decoded.push((high * 16 + low) as u8);
                at += 3;
            }
            (byte, ..) => {
                decoded.push(byte);
                at += 1;
            }
        }
    }
    decoded
}

impl FromStr for PathPattern {
    type Err = HttpError;

    fn from_str(value: &str) -> Result<Self, HttpError> {
        if !value.starts_with('/') {
            return Err(HttpError::PathStart(value.to_owned()));
        }
        let segments = split(value)
            .into_iter()
            .map(|segment| match segment {
                "*" => Ok(Segment::One),
                "**" => Ok(Segment::Rest),
                text => match text.split_once('*') {
                    None => Ok(Segment::Literal(text.to_owned())),
                    Some((prefix, suffix)) if !suffix.contains('*') => Ok(Segment::Affixed {
                        prefix: prefix.to_owned(),
                        suffix: suffix.to_owned(),
                    }),
                    Some(_) => Err(HttpError::PathSegment(value.to_owned(), text.to_owned())),
                },
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            text: value.to_owned(),
            segments,
        })
    }
}

impl fmt::Display for PathPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// Which paths an access allows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Paths {
    Any,
    Only(Vec<PathPattern>),
}

impl Paths {
    pub fn allows(&self, path: &str) -> bool {
        match self {
            Paths::Any => true,
            Paths::Only(patterns) => patterns.iter().any(|p| p.matches(path)),
        }
    }
}

/// HTTP(S) access to the hosts `domain` matches, limited to `methods` and `paths`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpAccess {
    pub domain: DomainMatcher,
    pub methods: Methods,
    pub paths: Paths,
}

impl HttpAccess {
    /// Any method, any path: the host as a whole.
    pub fn any(domain: DomainMatcher) -> Self {
        Self {
            domain,
            methods: Methods::Any,
            paths: Paths::Any,
        }
    }

    /// Whether nothing inside the connection needs checking.
    pub fn is_unrestricted(&self) -> bool {
        self.methods == Methods::Any && self.paths == Paths::Any
    }

    /// Whether `name` is one of the hosts.
    pub fn covers_host(&self, name: &DomainName) -> bool {
        self.domain.matches(name)
    }

    /// Whether a `method` request for `path` at `name` is allowed.
    pub fn covers_request(&self, name: &DomainName, method: &str, path: &str) -> bool {
        self.covers_host(name) && self.methods.allows(method) && self.paths.allows(path)
    }
}

/// Why written parts do not make an access.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum HttpAccessError {
    #[error("domain: {0}")]
    Domain(#[from] DomainMatcherError),
    #[error("{0}")]
    Http(#[from] HttpError),
}

impl HttpAccess {
    /// Builds an access from its written parts: the domain matcher, and the methods and
    /// paths when limited (`None` for any).
    pub fn from_parts(
        domain: &str,
        methods: Option<&[String]>,
        paths: Option<&[String]>,
    ) -> Result<Self, HttpAccessError> {
        Ok(Self {
            domain: domain.parse()?,
            methods: match methods {
                None => Methods::Any,
                Some(names) => Methods::Only(
                    names
                        .iter()
                        .map(|name| HttpMethod::new(name))
                        .collect::<Result<_, _>>()?,
                ),
            },
            paths: match paths {
                None => Paths::Any,
                Some(patterns) => Paths::Only(
                    patterns
                        .iter()
                        .map(|pattern| pattern.parse())
                        .collect::<Result<_, _>>()?,
                ),
            },
        })
    }

    /// The written parts: the domain matcher, and the methods and paths when limited.
    pub fn parts(&self) -> (String, Option<Vec<String>>, Option<Vec<String>>) {
        (
            self.domain.to_string(),
            match &self.methods {
                Methods::Any => None,
                Methods::Only(set) => Some(set.iter().map(|m| m.as_str().to_owned()).collect()),
            },
            match &self.paths {
                Paths::Any => None,
                Paths::Only(patterns) => {
                    Some(patterns.iter().map(|p| p.as_str().to_owned()).collect())
                }
            },
        )
    }
}

impl fmt::Display for HttpAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_unrestricted() {
            return write!(f, "domain {}", self.domain);
        }
        write!(f, "http {}", self.domain)?;
        match &self.methods {
            Methods::Any => {}
            Methods::Only(set) => {
                let names: Vec<&str> = set.iter().map(HttpMethod::as_str).collect();
                write!(f, " {}", names.join(","))?;
            }
        }
        match &self.paths {
            Paths::Any => {}
            Paths::Only(patterns) => {
                let texts: Vec<&str> = patterns.iter().map(PathPattern::as_str).collect();
                write!(f, " {}", texts.join(","))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(text: &str) -> PathPattern {
        text.parse().unwrap()
    }

    #[test]
    fn methods_are_tokens_in_upper_case() {
        assert_eq!(HttpMethod::new("get").unwrap().as_str(), "GET");
        assert_eq!(HttpMethod::new("M-SEARCH").unwrap().as_str(), "M-SEARCH");
        assert!(HttpMethod::new("").is_err());
        assert!(HttpMethod::new("GET POST").is_err());
        let only = Methods::Only([HttpMethod::new("GET").unwrap()].into_iter().collect());
        assert!(only.allows("get"));
        assert!(!only.allows("POST"));
        assert!(Methods::Any.allows("DELETE"));
    }

    #[test]
    fn path_patterns_match_by_segment() {
        assert!(pattern("/").matches("/"));
        assert!(!pattern("/").matches("/x"));
        assert!(pattern("/**").matches("/"));
        assert!(pattern("/**").matches("/a/b/c"));
        assert!(pattern("/repos/nomeaning777/**").matches("/repos/nomeaning777"));
        assert!(pattern("/repos/nomeaning777/**").matches("/repos/nomeaning777/tot/issues"));
        assert!(!pattern("/repos/nomeaning777/**").matches("/repos/other/tot"));
        assert!(pattern("/users/*/keys").matches("/users/alice/keys"));
        assert!(!pattern("/users/*/keys").matches("/users/alice/x/keys"));
        assert!(!pattern("/users/*/keys").matches("/users/keys"));
        assert!(pattern("/**/keys").matches("/keys"));
        assert!(pattern("/**/keys").matches("/a/b/keys"));
        assert!(pattern("/user").matches("/user?x=1"));
        assert!(pattern("/user").matches("/user/"));
        assert!(!pattern("/user").matches("/users"));
        assert_eq!(pattern("/a/*/b").to_string(), "/a/*/b");

        assert!(matches!(
            "repos".parse::<PathPattern>(),
            Err(HttpError::PathStart(_))
        ));
        assert!(matches!(
            "/re*p*o".parse::<PathPattern>(),
            Err(HttpError::PathSegment(..))
        ));
        assert!(matches!(
            "/***".parse::<PathPattern>(),
            Err(HttpError::PathSegment(..))
        ));
    }

    #[test]
    fn a_segment_may_be_text_around_one_star() {
        // What Go's module proxy serves as archives, and nothing else of a version.
        let archives = pattern("/**/@v/*.zip");
        assert!(archives.matches("/github.com/pkg/errors/@v/v0.9.1.zip"));
        assert!(archives.matches("/golang.org/toolchain/@v/v0.0.1-go1.23.4.linux-amd64.zip"));
        assert!(!archives.matches("/github.com/pkg/errors/@v/list"));
        assert!(!archives.matches("/github.com/pkg/errors/@v/v0.9.1.info"));
        assert!(!archives.matches("/github.com/pkg/errors/@v/v0.9.1.mod"));
        assert!(!archives.matches("/github.com/pkg/errors/@latest"));
        assert!(!archives.matches("/github.com/pkg/errors/@v/v0.9.1.zip/extra"));
        // The query is no part of the path, so it cannot stand in for the ending.
        assert!(!archives.matches("/github.com/pkg/errors/@v/list?x=.zip"));

        // npm's tarballs, with and without a scope; the documents about a package are not.
        let plain = pattern("/*/-/*.tgz");
        let scoped = pattern("/@*/*/-/*.tgz");
        assert!(plain.matches("/lodash/-/lodash-4.17.21.tgz"));
        assert!(plain.matches("/@types%2fnode/-/node-20.11.0.tgz"));
        assert!(!plain.matches("/lodash"));
        assert!(!plain.matches("/lodash/4.17.21"));
        assert!(!plain.matches("/-/v1/search"));
        assert!(scoped.matches("/@types/node/-/node-20.11.0.tgz"));
        assert!(!scoped.matches("/types/node/-/node-20.11.0.tgz"));
        assert!(!scoped.matches("/@types/node"));

        // The star may be empty, and stands for one segment only.
        assert!(pattern("/v*").matches("/v"));
        assert!(pattern("/v*").matches("/v2"));
        assert!(!pattern("/v*").matches("/x2"));
        assert!(!pattern("/v*").matches("/v2/x"));
        assert!(pattern("/lib*.so").matches("/libz.so"));
        assert!(!pattern("/lib*.so").matches("/lib.s"));
        assert!(!pattern("/ab*ba").matches("/aba"));
        assert_eq!(pattern("/**/@v/*.zip").to_string(), "/**/@v/*.zip");
    }

    #[test]
    fn dot_segments_are_told_however_they_are_written() {
        // A pattern takes such a path as it is written, and the origin would serve another:
        // that is why the proxy asks this before it asks the patterns.
        assert!(pattern("/dist/**").matches("/dist/../en/about"));
        assert!(has_dot_segment("/dist/../en/about"));

        for path in [
            "/dist/../en/about",
            "/dist/..",
            "/../x",
            "/a/./b",
            "/a/.",
            "/dist/%2e%2e/en",
            "/dist/%2E%2e/en",
            "/dist/.%2e/en",
            "/a/%2e/b",
            "/a/..%2f..%2fb",
            "/a/..%2Fb",
            "/a/b%2f..",
            "/a/..%5cb",
            "/a\\..\\b",
            "/a/..;x=1/b",
            "/a/.;/b",
            "/a/%252e%252e/b",
            "/a/%25252e%25252e/b",
            "/a/..?x=1",
        ] {
            assert!(has_dot_segment(path), "{path}");
        }
        for path in [
            "/",
            "/a/b",
            "/.well-known/x",
            "/a/..b",
            "/a/b../c",
            "/a/.../b",
            "/a/.hidden",
            "/@types%2fnode",
            "/a/b.tar.gz",
            "/a/%2e%2eb",
            "/a/x;v=..",
            "/a/100%25/b",
            "/a/%zz/b",
            "/a/b%",
            "/a?x=../y",
            "/a?x=%2e%2e",
        ] {
            assert!(!has_dot_segment(path), "{path}");
        }
    }

    #[test]
    fn access_round_trips_through_its_parts() {
        let access = HttpAccess::from_parts(
            "api.github.com",
            Some(&["get".to_owned(), "HEAD".to_owned()]),
            Some(&["/repos/**".to_owned()]),
        )
        .unwrap();
        assert_eq!(
            access.parts(),
            (
                "api.github.com".to_owned(),
                Some(vec!["GET".to_owned(), "HEAD".to_owned()]),
                Some(vec!["/repos/**".to_owned()]),
            )
        );
        let whole = HttpAccess::from_parts("*.example.com", None, None).unwrap();
        assert!(whole.is_unrestricted());
        assert_eq!(whole.parts(), ("*.example.com".to_owned(), None, None));
        assert!(matches!(
            HttpAccess::from_parts("bad domain", None, None),
            Err(HttpAccessError::Domain(_))
        ));
        assert!(matches!(
            HttpAccess::from_parts("a.com", Some(&["".to_owned()]), None),
            Err(HttpAccessError::Http(HttpError::Method(_)))
        ));
        assert!(matches!(
            HttpAccess::from_parts("a.com", None, Some(&["x".to_owned()])),
            Err(HttpAccessError::Http(HttpError::PathStart(_)))
        ));
    }

    #[test]
    fn access_covers_hosts_and_requests_and_displays() {
        let name = |v: &str| DomainName::parse(v).unwrap();
        let whole = HttpAccess::any(DomainMatcher::Suffix(name("example.com")));
        assert!(whole.is_unrestricted());
        assert!(whole.covers_request(&name("api.example.com"), "DELETE", "/anything"));
        assert!(!whole.covers_host(&name("example.org")));
        assert_eq!(whole.to_string(), "domain *.example.com");

        let readonly = HttpAccess {
            domain: DomainMatcher::Exact(name("api.github.com")),
            methods: Methods::Only(
                [
                    HttpMethod::new("GET").unwrap(),
                    HttpMethod::new("HEAD").unwrap(),
                ]
                .into_iter()
                .collect(),
            ),
            paths: Paths::Only(vec![pattern("/repos/nomeaning777/**"), pattern("/user")]),
        };
        assert!(!readonly.is_unrestricted());
        assert!(readonly.covers_request(&name("api.github.com"), "GET", "/repos/nomeaning777/tot"));
        assert!(readonly.covers_request(&name("api.github.com"), "head", "/user?x"));
        assert!(!readonly.covers_request(&name("api.github.com"), "POST", "/user"));
        assert!(!readonly.covers_request(&name("api.github.com"), "GET", "/repos/other"));
        assert!(!readonly.covers_request(&name("github.com"), "GET", "/user"));
        assert_eq!(
            readonly.to_string(),
            "http api.github.com GET,HEAD /repos/nomeaning777/**,/user"
        );
    }
}
