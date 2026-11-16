//! Secrets: credentials a principal owns and lends to its environments.
//!
//! A secret is identified by its owner and a name, as in `user:alice/github-token`. What it
//! is (a GitHub token, a cloud key) and where its value comes from are not the policy's
//! business; the policy only decides who may use which secret, and within what scope.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use base64::Engine;

use crate::{
    DomainMatcher, DomainMatcherError, DomainName, IdError, PathPattern, Paths, Principal,
    PrincipalError, SecretName,
};

/// Identifies one secret: its owner's `name`. Displays as `user:alice/github-token`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SecretRef {
    pub owner: Principal,
    pub name: SecretName,
}

impl SecretRef {
    pub fn new(owner: Principal, name: SecretName) -> Self {
        Self { owner, name }
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

/// Why text is not a secret reference.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SecretRefError {
    #[error("a secret is written \"user:<name>/<secret>\" or \"group:<name>/<secret>\"")]
    Form,
    #[error("owner: {0}")]
    Owner(#[from] PrincipalError),
    #[error("name: {0}")]
    Name(#[from] IdError),
}

impl FromStr for SecretRef {
    type Err = SecretRefError;

    fn from_str(value: &str) -> Result<Self, SecretRefError> {
        let (owner, name) = value.split_once('/').ok_or(SecretRefError::Form)?;
        Ok(Self {
            owner: owner.parse()?,
            name: SecretName::new(name)?,
        })
    }
}

/// How far a secret may be used, in terms its kind understands: for a GitHub App that might
/// be `repositories` and `permissions.contents`; for a plain token, nothing. Empty means the
/// whole secret. The policy carries scopes and compares them for equality; what they mean,
/// and whether one scope lies within another, is decided where the secret is produced.
pub type Scope = BTreeMap<String, String>;

/// A secret a permission set asks for, by name: the owner is filled in when the set is bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretParameter {
    pub name: SecretName,
    pub scope: Scope,
    /// Where the set puts the secret into requests. Nothing means the secret is only handed
    /// out.
    pub inject: Vec<Injection>,
    /// Where the secret, an SSH key ProxyBox holds, may log in.
    pub ssh: Vec<crate::SshTarget>,
}

impl SecretParameter {
    pub fn new(name: SecretName) -> Self {
        Self {
            name,
            scope: Scope::new(),
            inject: Vec::new(),
            ssh: Vec::new(),
        }
    }
}

/// Where a secret's value goes into requests: a header on requests to the hosts `domain`
/// matches, made from the value as `format` says.
///
/// Injection never widens access: it applies only to requests the policy allows anyway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Injection {
    pub domain: DomainMatcher,
    /// As written; header names are compared without regard to case.
    header: String,
    format: InjectionFormat,
    /// The paths the injection is for; every path unless limited. Where two injections
    /// name the same header of the same host, the one limited to paths wins on those paths:
    /// Slack's app token goes to `apps.connections.open`, its bot token everywhere else.
    paths: Paths,
    /// Which requests get it: the ones that ask, by carrying the placeholder in the header
    /// (the default), or every request.
    when: InjectWhen,
}

/// Which requests an injection applies to.
///
/// `Placeholder` follows the client's intent: only a header that carries the placeholder
/// (`mondenkind-injected`, with or without a suffix, in the clear or inside HTTP Basic) is
/// replaced; a request with no such header, or with a credential of its own, goes as it is.
/// `Always` is ambient: the header is added or replaced on every request, for clients that
/// cannot carry a header of their own, such as git.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InjectWhen {
    #[default]
    Placeholder,
    Always,
}

impl InjectWhen {
    pub fn as_str(self) -> &'static str {
        match self {
            InjectWhen::Placeholder => "placeholder",
            InjectWhen::Always => "always",
        }
    }
}

impl std::str::FromStr for InjectWhen {
    type Err = InjectionError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "placeholder" => Ok(InjectWhen::Placeholder),
            "always" => Ok(InjectWhen::Always),
            other => Err(InjectionError::When(other.to_owned())),
        }
    }
}

/// Why written parts do not make an injection.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum InjectionError {
    #[error("domain: {0}")]
    Domain(#[from] DomainMatcherError),
    #[error("header name {0:?} is not a valid HTTP header name")]
    Header(String),
    #[error("format {0:?}: {1}")]
    Format(String, FormatError),
    #[error("path {0:?}: {1}")]
    Path(String, Box<<PathPattern as std::str::FromStr>::Err>),
    #[error("when {0:?}: must be placeholder or always")]
    When(String),
}

/// Why text is not an injection format.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    #[error("exactly one placeholder is needed, {{value}} or {{basic:<user>}}")]
    PlaceholderCount,
    #[error("unknown placeholder {{{0}}}; use {{value}} or {{basic:<user>}}")]
    UnknownPlaceholder(String),
    #[error("the Basic user name must not be empty or contain ':'")]
    BasicUser,
    #[error("a lone '{{' or '}}' outside the placeholder")]
    Brace,
}

impl Injection {
    pub fn new(domain: DomainMatcher, header: &str, format: &str) -> Result<Self, InjectionError> {
        if header.is_empty() || !header.bytes().all(is_token_byte) {
            return Err(InjectionError::Header(header.to_owned()));
        }
        let format = InjectionFormat::parse(format)
            .map_err(|e| InjectionError::Format(format.to_owned(), e))?;
        Ok(Self {
            domain,
            header: header.to_owned(),
            format,
            paths: Paths::Any,
            when: InjectWhen::Placeholder,
        })
    }

    /// Applies to every request, not only the ones carrying the placeholder.
    pub fn always(mut self) -> Self {
        self.when = InjectWhen::Always;
        self
    }

    /// Applies as `when` says.
    pub fn with_when(mut self, when: InjectWhen) -> Self {
        self.when = when;
        self
    }

    pub fn when(&self) -> InjectWhen {
        self.when
    }

    /// Limits the injection to the paths the patterns match (`*` one segment, `**` any
    /// number, text around one `*`).
    pub fn on_paths(mut self, patterns: &[String]) -> Result<Self, InjectionError> {
        let patterns = patterns
            .iter()
            .map(|pattern| {
                pattern
                    .parse::<PathPattern>()
                    .map_err(|e| InjectionError::Path(pattern.clone(), Box::new(e)))
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.paths = Paths::Only(patterns);
        Ok(self)
    }

    /// From the parts as written in definitions; `format` defaults to the value itself.
    pub fn from_parts(
        domain: &str,
        header: &str,
        format: Option<&str>,
    ) -> Result<Self, InjectionError> {
        Self::new(
            domain.parse()?,
            header,
            format.unwrap_or(InjectionFormat::DEFAULT),
        )
    }

    /// From the parts as written, limited to `paths` when given.
    pub fn from_parts_on(
        domain: &str,
        header: &str,
        format: Option<&str>,
        paths: Option<&[String]>,
    ) -> Result<Self, InjectionError> {
        let injection = Self::from_parts(domain, header, format)?;
        match paths {
            Some(patterns) => injection.on_paths(patterns),
            None => Ok(injection),
        }
    }

    /// The path patterns as written, when limited.
    pub fn paths(&self) -> Option<Vec<String>> {
        match &self.paths {
            Paths::Any => None,
            Paths::Only(patterns) => Some(patterns.iter().map(|p| p.as_str().to_owned()).collect()),
        }
    }

    /// Whether the injection is limited to paths.
    pub fn is_path_scoped(&self) -> bool {
        !matches!(self.paths, Paths::Any)
    }

    /// Whether a request for `path` gets this injection.
    pub fn covers_path(&self, path: &str) -> bool {
        self.paths.allows(path)
    }

    pub fn header(&self) -> &str {
        &self.header
    }

    /// The format as it was written.
    pub fn format(&self) -> String {
        self.format.to_string()
    }

    /// Whether requests to `name` get this injection.
    pub fn covers_host(&self, name: &DomainName) -> bool {
        self.domain.matches(name)
    }

    /// The header value for a secret's `value`.
    pub fn render(&self, value: &str) -> String {
        self.format.render(value)
    }
}

impl fmt::Display for Injection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.domain, self.header)?;
        if let Some(paths) = self.paths() {
            write!(f, " {}", paths.join(","))?;
        }
        if self.when == InjectWhen::Always {
            write!(f, " always")?;
        }
        Ok(())
    }
}

/// A header value template: text around one placeholder, `{value}` for the value itself or
/// `{basic:<user>}` for the Base64 of `<user>:<value>` that HTTP Basic authentication takes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct InjectionFormat {
    prefix: String,
    placeholder: Placeholder,
    suffix: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Placeholder {
    Value,
    Basic { user: String },
}

impl InjectionFormat {
    const DEFAULT: &str = "{value}";

    fn parse(text: &str) -> Result<Self, FormatError> {
        let Some(open) = text.find('{') else {
            return Err(FormatError::PlaceholderCount);
        };
        let close = text[open..]
            .find('}')
            .map(|i| open + i)
            .ok_or(FormatError::Brace)?;
        let prefix = &text[..open];
        let inner = &text[open + 1..close];
        let suffix = &text[close + 1..];
        if inner.contains('{') {
            return Err(FormatError::Brace);
        }
        if suffix.contains('{') {
            return Err(FormatError::PlaceholderCount);
        }
        if prefix.contains('}') || suffix.contains('}') {
            return Err(FormatError::Brace);
        }
        let placeholder = match inner {
            "value" => Placeholder::Value,
            _ => match inner.strip_prefix("basic:") {
                Some(user) if !user.is_empty() && !user.contains(':') => Placeholder::Basic {
                    user: user.to_owned(),
                },
                Some(_) => return Err(FormatError::BasicUser),
                None => return Err(FormatError::UnknownPlaceholder(inner.to_owned())),
            },
        };
        Ok(Self {
            prefix: prefix.to_owned(),
            placeholder,
            suffix: suffix.to_owned(),
        })
    }

    fn render(&self, value: &str) -> String {
        let middle = match &self.placeholder {
            Placeholder::Value => value.to_owned(),
            Placeholder::Basic { user } => {
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{value}"))
            }
        };
        format!("{}{middle}{}", self.prefix, self.suffix)
    }
}

impl fmt::Display for InjectionFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let placeholder = match &self.placeholder {
            Placeholder::Value => "{value}".to_owned(),
            Placeholder::Basic { user } => format!("{{basic:{user}}}"),
        };
        write!(f, "{}{placeholder}{}", self.prefix, self.suffix)
    }
}

/// A `tchar` of RFC 9110: what an HTTP header name is made of.
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// A scope written for people: `{repositories=nomeaning777/tot, permissions.contents=read}`.
pub fn display_scope(scope: &Scope) -> String {
    if scope.is_empty() {
        return String::new();
    }
    let pairs: Vec<String> = scope.iter().map(|(k, v)| format!("{k}={v}")).collect();
    format!("{{{}}}", pairs.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GroupId, UserId};

    #[test]
    fn references_round_trip_through_text() {
        let alice = SecretRef::new(
            Principal::User(UserId::new("alice").unwrap()),
            SecretName::new("github-token").unwrap(),
        );
        assert_eq!(alice.to_string(), "user:alice/github-token");
        assert_eq!("user:alice/github-token".parse::<SecretRef>(), Ok(alice));
        let infra = "group:infra/aws-key".parse::<SecretRef>().unwrap();
        assert_eq!(
            infra.owner,
            Principal::Group(GroupId::new("infra").unwrap())
        );
        assert_eq!(infra.name.as_str(), "aws-key");

        assert_eq!(
            "github-token".parse::<SecretRef>(),
            Err(SecretRefError::Form)
        );
        assert!(matches!(
            "alice/github-token".parse::<SecretRef>(),
            Err(SecretRefError::Owner(_))
        ));
        assert!(matches!(
            "user:alice/GitHub".parse::<SecretRef>(),
            Err(SecretRefError::Name(_))
        ));
    }

    #[test]
    fn injections_render_header_values_from_their_format() {
        let bearer =
            Injection::from_parts("api.github.com", "Authorization", Some("Bearer {value}"))
                .unwrap();
        assert_eq!(bearer.render("ghp_abc"), "Bearer ghp_abc");
        assert_eq!(bearer.to_string(), "api.github.com Authorization");
        assert_eq!(bearer.format(), "Bearer {value}");
        assert!(bearer.covers_host(&DomainName::parse("api.github.com").unwrap()));
        assert!(!bearer.covers_host(&DomainName::parse("github.com").unwrap()));

        let plain = Injection::from_parts("*.context7.com", "CONTEXT7_API_KEY", None).unwrap();
        assert_eq!(plain.render("k3y"), "k3y");
        assert_eq!(plain.format(), "{value}");
        assert!(plain.covers_host(&DomainName::parse("mcp.context7.com").unwrap()));

        let basic = Injection::from_parts(
            "github.com",
            "Authorization",
            Some("Basic {basic:x-access-token}"),
        )
        .unwrap();
        // base64("x-access-token:ghp_abc")
        assert_eq!(
            basic.render("ghp_abc"),
            "Basic eC1hY2Nlc3MtdG9rZW46Z2hwX2FiYw=="
        );
        assert_eq!(basic.format(), "Basic {basic:x-access-token}");
    }

    #[test]
    fn injections_reject_bad_parts() {
        let bad =
            |domain, header, format| Injection::from_parts(domain, header, format).unwrap_err();
        assert!(matches!(
            bad("not a host", "X", None),
            InjectionError::Domain(_)
        ));
        assert!(matches!(
            bad("example.com", "", None),
            InjectionError::Header(_)
        ));
        assert!(matches!(
            bad("example.com", "X Y", None),
            InjectionError::Header(_)
        ));
        for (format, error) in [
            ("Bearer", FormatError::PlaceholderCount),
            ("{value} {value}", FormatError::PlaceholderCount),
            (
                "{token}",
                FormatError::UnknownPlaceholder("token".to_owned()),
            ),
            ("{basic:}", FormatError::BasicUser),
            ("{basic:a:b}", FormatError::BasicUser),
            ("{value", FormatError::Brace),
            ("}{value}", FormatError::Brace),
            ("{{value}}", FormatError::Brace),
        ] {
            assert_eq!(
                bad("example.com", "X", Some(format)),
                InjectionError::Format(format.to_owned(), error),
                "{format}"
            );
        }
    }

    #[test]
    fn scopes_display_as_pairs() {
        assert_eq!(display_scope(&Scope::new()), "");
        let scope = Scope::from([
            ("repositories".to_owned(), "nomeaning777/tot".to_owned()),
            ("permissions.contents".to_owned(), "read".to_owned()),
        ]);
        assert_eq!(
            display_scope(&scope),
            "{permissions.contents=read, repositories=nomeaning777/tot}"
        );
    }

    #[test]
    fn injections_may_be_limited_to_paths() {
        let any =
            Injection::from_parts("slack.com", "Authorization", Some("Bearer {value}")).unwrap();
        let open = Injection::from_parts_on(
            "slack.com",
            "Authorization",
            Some("Bearer {value}"),
            Some(&["/api/apps.connections.open".to_owned()]),
        )
        .unwrap();
        assert!(!any.is_path_scoped());
        assert!(any.covers_path("/api/chat.postMessage"));
        assert!(open.is_path_scoped());
        assert!(open.covers_path("/api/apps.connections.open"));
        assert!(!open.covers_path("/api/chat.postMessage"));
        assert_eq!(
            open.paths(),
            Some(vec!["/api/apps.connections.open".to_owned()])
        );
        assert_eq!(
            open.to_string(),
            "slack.com Authorization /api/apps.connections.open"
        );
        assert_eq!(any.when(), InjectWhen::Placeholder);
        assert_eq!(
            any.clone().always().to_string(),
            "slack.com Authorization always"
        );
        assert!(matches!(
            "sometimes".parse::<InjectWhen>(),
            Err(InjectionError::When(..))
        ));
        assert!(matches!(
            Injection::from_parts_on(
                "slack.com",
                "Authorization",
                None,
                Some(&["bad".to_owned()])
            ),
            Err(InjectionError::Path(..))
        ));
    }
}
