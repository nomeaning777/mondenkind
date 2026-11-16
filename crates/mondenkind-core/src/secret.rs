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
    DomainMatcher, DomainMatcherError, DomainName, HttpMethod, IdError, Methods, PathPattern,
    Paths, Principal, PrincipalError, SecretName,
};

/// What a credential header carries where a request asks ProxyBox for the credential.
/// Tools that insist on a token are given it, and ProxyBox puts the real one in its place.
/// `mondenkind-injected:<name>` asks for the injection that answers to that name.
pub const PLACEHOLDER: &str = "mondenkind-injected";

/// The longest name a placeholder carries.
pub const MAX_PLACEHOLDER_NAME_LEN: usize = 64;

/// What a name after the placeholder is made of.
fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
}

/// What a header value asks ProxyBox for, by the placeholder it carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    /// The placeholder by itself: `mondenkind-injected`.
    Plain,
    /// The placeholder with a name after it: `mondenkind-injected:user` says `user`. Which
    /// injection answers to the name, if any, is for whoever holds the injections to say;
    /// a secret of GitHub's reads a name that is nobody's as the account.
    Named(String),
}

impl Asked {
    /// Every placeholder a header value carries, each once, in the order they first stand:
    /// in the clear (`Bearer mondenkind-injected`, `token mondenkind-injected:acme`, or with
    /// nothing before it), or inside HTTP Basic. Empty when the value carries none.
    ///
    /// Found loosely, wherever in the value they are: what else the value holds is of no
    /// consequence, since a header that asks is replaced whole or the request refused. And
    /// all of them are given, not the first alone: a value that asked for one thing and said
    /// another beside it would otherwise be read as the first and no more.
    ///
    /// HTTP Basic is decoded and read by the same rule, user name and password as the one
    /// text they are sent as. A token is the password there
    /// (`x-access-token:mondenkind-injected:bot` asks for `bot`), or the user name, as a key
    /// goes that has no password (`mondenkind-injected:bot:` asks for `bot` too). The second
    /// is why the two are not read apart: a token with a name, sent as the user name, has
    /// its name where a password would stand behind the plain placeholder
    /// (`mondenkind-injected:x-oauth-basic`), and nothing tells the two from each other. It
    /// is read as a name. Asked for by name, a credential is that one or none; read as a
    /// password, a request that asked by name would be given another credential.
    pub fn all_in(value: &str) -> Vec<Self> {
        let found = Self::within(value);
        if !found.is_empty() {
            return found;
        }
        // The scheme is written in any case.
        let Some((scheme, encoded)) = value.split_once([' ', '\t']) else {
            return found;
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return found;
        }
        match base64::engine::general_purpose::STANDARD.decode(encoded.trim()) {
            Ok(decoded) => Self::within(&String::from_utf8_lossy(&decoded)),
            Err(_) => found,
        }
    }

    /// Every placeholder in `text`, each once. A name is read as far as it goes, and the
    /// text on from behind it: a name may well hold the placeholder's own word, which is
    /// then a part of the name and not a second placeholder.
    fn within(text: &str) -> Vec<Self> {
        let mut found = Vec::new();
        let mut rest = text;
        while let Some(at) = rest.find(PLACEHOLDER) {
            rest = &rest[at + PLACEHOLDER.len()..];
            let name = rest.strip_prefix(':').map_or("", |after| {
                let end = after
                    .find(|c: char| !is_name_char(c))
                    .unwrap_or(after.len());
                &after[..end]
            });
            let asked = if name.is_empty() {
                Asked::Plain
            } else {
                rest = &rest[1 + name.len()..];
                Asked::Named(name.to_owned())
            };
            if !found.contains(&asked) {
                found.push(asked);
            }
        }
        found
    }
}

/// As a request sends it.
impl fmt::Display for Asked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Asked::Plain => f.write_str(PLACEHOLDER),
            Asked::Named(name) => write!(f, "{PLACEHOLDER}:{name}"),
        }
    }
}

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
    /// The methods the injection is for; every method unless limited. A token that only
    /// reads goes into `GET` and `HEAD`, one that writes into `POST`: where two injections
    /// alike in their paths name the same header of the same host, the one limited to
    /// methods wins on those methods.
    methods: Methods,
    /// Which requests get it: the ones that ask, by carrying the placeholder in the header
    /// (the default), or every request.
    when: InjectWhen,
    /// The name the injection answers to, when it has one: then only a request whose
    /// placeholder says the name (`mondenkind-injected:<name>`) gets it, and a request that
    /// says a name gets nothing but what answers to it. That is how a request chooses among
    /// credentials that methods and paths do not tell apart, a bot's token and a person's.
    name: Option<String>,
}

/// An injection as definitions write it and the store keeps it.
#[derive(Clone, Copy, Debug, Default)]
pub struct InjectionParts<'a> {
    pub domain: &'a str,
    pub header: &'a str,
    /// The value itself when left out.
    pub format: Option<&'a str>,
    pub paths: Option<&'a [String]>,
    pub methods: Option<&'a [String]>,
    /// `placeholder` (the default) or `always`.
    pub when: Option<&'a str>,
    /// `mondenkind-injected:<name>`, for an injection that answers to a name.
    pub placeholder: Option<&'a str>,
}

/// Which requests an injection applies to.
///
/// `Placeholder` follows the client's intent: only a header that carries the placeholder
/// (`mondenkind-injected`, in the clear or inside HTTP Basic) is replaced, by the injection
/// that answers what it asks ([`Asked`]); a request with no such header gets nothing.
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

/// How narrowly an injection is limited. Where several injections would fill one header
/// of one request, the narrowest is used: one limited to paths before one for every path,
/// and of two alike in that, one limited to methods before one for every method. Greater is
/// narrower.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Narrowness {
    paths: bool,
    methods: bool,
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
    #[error("method {0:?} is not an HTTP method name")]
    Method(String),
    #[error("methods: none is named; leave `methods` out for every method")]
    NoMethods,
    #[error("when {0:?}: must be placeholder or always")]
    When(String),
    #[error(
        "placeholder {0:?}: write `mondenkind-injected:<name>`, the name of letters, digits, `.`, `_` and `-` ({max} at most); leave `placeholder` out for the plain one",
        max = MAX_PLACEHOLDER_NAME_LEN
    )]
    Placeholder(String),
    #[error(
        "placeholder with when = \"always\": an injection for every request does not wait to be asked, by any name"
    )]
    NamedAlways,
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
            methods: Methods::Any,
            when: InjectWhen::Placeholder,
            name: None,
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

    /// Limits the injection to requests of the methods named (`GET`, `POST`; case does not
    /// matter, and `GET` does not take `HEAD` with it). At least one is named: an injection
    /// for no method would never apply.
    pub fn on_methods(mut self, names: &[String]) -> Result<Self, InjectionError> {
        if names.is_empty() {
            return Err(InjectionError::NoMethods);
        }
        let methods = names
            .iter()
            .map(|name| HttpMethod::new(name).map_err(|_| InjectionError::Method(name.clone())))
            .collect::<Result<_, _>>()?;
        self.methods = Methods::Only(methods);
        Ok(self)
    }

    /// Has the injection answer to a name. `placeholder` is written whole, as the request
    /// sends it: `mondenkind-injected:<name>`. An injection for every request (`always`)
    /// takes none: it does not wait to be asked.
    pub fn on_placeholder(mut self, placeholder: &str) -> Result<Self, InjectionError> {
        let name = placeholder
            .strip_prefix(PLACEHOLDER)
            .and_then(|rest| rest.strip_prefix(':'))
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= MAX_PLACEHOLDER_NAME_LEN
                    && name.chars().all(is_name_char)
            })
            .ok_or_else(|| InjectionError::Placeholder(placeholder.to_owned()))?;
        if self.when == InjectWhen::Always {
            return Err(InjectionError::NamedAlways);
        }
        self.name = Some(name.to_owned());
        Ok(self)
    }

    /// From every part as written: the limits, when it applies, and the name it answers to.
    pub fn from_written(parts: &InjectionParts) -> Result<Self, InjectionError> {
        let injection = Self::from_parts_on(
            parts.domain,
            parts.header,
            parts.format,
            parts.paths,
            parts.methods,
        )?;
        let injection = match parts.when {
            Some(when) => injection.with_when(when.parse()?),
            None => injection,
        };
        match parts.placeholder {
            Some(placeholder) => injection.on_placeholder(placeholder),
            None => Ok(injection),
        }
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

    /// From the parts as written, limited to `paths` and to `methods` when given.
    pub fn from_parts_on(
        domain: &str,
        header: &str,
        format: Option<&str>,
        paths: Option<&[String]>,
        methods: Option<&[String]>,
    ) -> Result<Self, InjectionError> {
        let injection = Self::from_parts(domain, header, format)?;
        let injection = match paths {
            Some(patterns) => injection.on_paths(patterns)?,
            None => injection,
        };
        match methods {
            Some(names) => injection.on_methods(names),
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

    /// The methods as kept (upper case, in order), when limited.
    pub fn methods(&self) -> Option<Vec<String>> {
        match &self.methods {
            Methods::Any => None,
            Methods::Only(set) => Some(set.iter().map(|m| m.as_str().to_owned()).collect()),
        }
    }

    /// Whether the injection is limited to methods.
    pub fn is_method_scoped(&self) -> bool {
        !matches!(self.methods, Methods::Any)
    }

    /// How narrowly the injection is limited, for choosing among several that would fill
    /// one header of one request.
    pub fn narrowness(&self) -> Narrowness {
        Narrowness {
            paths: self.is_path_scoped(),
            methods: self.is_method_scoped(),
        }
    }

    /// The limits as people read them: `GET,HEAD`, `/admin/**`, `POST /admin/**`. Nothing
    /// when the injection is for every request.
    pub fn limits(&self) -> Option<String> {
        let parts: Vec<String> = [self.methods(), self.paths()]
            .into_iter()
            .flatten()
            .map(|names| names.join(","))
            .collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    }

    /// The name the injection answers to, when it has one.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The placeholder a request sends to get it, as written, when the injection answers
    /// to a name.
    pub fn placeholder(&self) -> Option<String> {
        self.name
            .as_ref()
            .map(|name| Asked::Named(name.clone()).to_string())
    }

    /// Whether the injection answers what a header asks: one with a name answers its name
    /// and nothing else, one without answers the placeholder by itself. A name that is
    /// nobody's is no business of this type: see [`Asked::Named`].
    pub fn answers(&self, asked: &Asked) -> bool {
        match (&self.name, asked) {
            (None, Asked::Plain) => true,
            (Some(name), Asked::Named(asked)) => name == asked,
            _ => false,
        }
    }

    /// Whether a `method` request for `path` gets this injection. The two limits are asked
    /// together, here alone: one asked without the other would put a secret where its
    /// definition does not.
    pub fn covers(&self, method: &str, path: &str) -> bool {
        self.methods.allows(method) && self.paths.allows(path)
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
        if let Some(limits) = self.limits() {
            write!(f, " {limits}")?;
        }
        if self.when == InjectWhen::Always {
            write!(f, " always")?;
        }
        if let Some(placeholder) = self.placeholder() {
            write!(f, " as {placeholder}")?;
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
            None,
        )
        .unwrap();
        assert!(!any.is_path_scoped());
        assert!(any.covers("POST", "/api/chat.postMessage"));
        assert!(open.is_path_scoped());
        assert!(open.covers("POST", "/api/apps.connections.open"));
        assert!(!open.covers("POST", "/api/chat.postMessage"));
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
                Some(&["bad".to_owned()]),
                None
            ),
            Err(InjectionError::Path(..))
        ));
    }

    #[test]
    fn injections_may_be_limited_to_methods() {
        let limited = |paths: Option<&[String]>, methods: Option<&[String]>| {
            Injection::from_parts_on(
                "api.example.org",
                "Authorization",
                Some("Bearer {value}"),
                paths,
                methods,
            )
        };
        let any = limited(None, None).unwrap();
        // As written in any case; kept in upper case and in order.
        let reads = limited(None, Some(&["get".to_owned(), "HEAD".to_owned()])).unwrap();
        let writes = limited(None, Some(&["POST".to_owned()])).unwrap();
        assert!(!any.is_method_scoped());
        assert_eq!(any.methods(), None);
        assert!(reads.is_method_scoped());
        assert_eq!(
            reads.methods(),
            Some(vec!["GET".to_owned(), "HEAD".to_owned()])
        );
        for (method, any_gets, reads_gets, writes_gets) in [
            ("GET", true, true, false),
            ("HEAD", true, true, false),
            ("get", true, true, false),
            ("POST", true, false, true),
            ("DELETE", true, false, false),
        ] {
            assert_eq!(any.covers(method, "/v1/items"), any_gets, "{method}");
            assert_eq!(reads.covers(method, "/v1/items"), reads_gets, "{method}");
            assert_eq!(writes.covers(method, "/v1/items"), writes_gets, "{method}");
        }
        assert_eq!(reads.to_string(), "api.example.org Authorization GET,HEAD");

        // Both limits hold together: the method on the path.
        let admin: [String; 1] = ["/admin/**".to_owned()];
        let post: [String; 1] = ["POST".to_owned()];
        let both = limited(Some(&admin), Some(&post)).unwrap();
        assert!(both.covers("POST", "/admin/users"));
        assert_eq!(both.limits().as_deref(), Some("POST /admin/**"));
        assert_eq!(reads.limits().as_deref(), Some("GET,HEAD"));
        assert_eq!(any.limits(), None);
        assert!(!both.covers("GET", "/admin/users"));
        assert!(!both.covers("POST", "/v1/items"));
        assert_eq!(
            both.clone().always().to_string(),
            "api.example.org Authorization POST /admin/** always"
        );

        // The narrowest wins: paths before methods, and both before either.
        let paths_only = limited(Some(&admin), None).unwrap();
        assert!(both.narrowness() > paths_only.narrowness());
        assert!(paths_only.narrowness() > writes.narrowness());
        assert!(writes.narrowness() > any.narrowness());
        assert_eq!(writes.narrowness(), reads.narrowness());

        assert_eq!(limited(None, Some(&[])), Err(InjectionError::NoMethods));
        assert_eq!(
            limited(None, Some(&["GET POST".to_owned()])),
            Err(InjectionError::Method("GET POST".to_owned()))
        );
    }

    #[test]
    fn a_header_says_what_it_asks_for() {
        let basic = |text: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(text)
            )
        };
        let named = |name: &str| Asked::Named(name.to_owned());
        for (value, asked) in [
            ("Bearer mondenkind-injected", vec![Asked::Plain]),
            ("mondenkind-injected", vec![Asked::Plain]),
            ("token mondenkind-injected:acme", vec![named("acme")]),
            ("mondenkind-injected:user", vec![named("user")]),
            ("Bearer mondenkind-injected:a.b_c-d", vec![named("a.b_c-d")]),
            // The name ends where its characters do; a colon with none after it names nothing.
            ("Bearer mondenkind-injected:user, more", vec![named("user")]),
            ("Bearer mondenkind-injected:", vec![Asked::Plain]),
            ("Bearer mondenkind-injected:\u{e9}", vec![Asked::Plain]),
            // Found wherever it is: such a header is replaced whole or the request refused.
            ("sk-mine mondenkind-injected:user", vec![named("user")]),
            // Every one of them, each once: what a value says beside its first placeholder
            // is not passed over.
            (
                "Bearer mondenkind-injected, Bearer mondenkind-injected:user",
                vec![Asked::Plain, named("user")],
            ),
            (
                "mondenkind-injected:user mondenkind-injected:bot mondenkind-injected:user",
                vec![named("user"), named("bot")],
            ),
            (
                "mondenkind-injected mondenkind-injected",
                vec![Asked::Plain],
            ),
            // A name may hold the placeholder's own word: it is read as far as the name
            // goes, and the value on from behind it.
            (
                "Bearer mondenkind-injected:via-mondenkind-injected",
                vec![named("via-mondenkind-injected")],
            ),
            (
                "mondenkind-injected:mondenkind-injected",
                vec![named("mondenkind-injected")],
            ),
            (
                "mondenkind-injected:a-mondenkind-injected mondenkind-injected:b",
                vec![named("a-mondenkind-injected"), named("b")],
            ),
            ("Bearer ghp_real", vec![]),
            ("", vec![]),
        ] {
            assert_eq!(Asked::all_in(value), asked, "{value:?}");
        }
        // HTTP Basic is decoded and read by the same rule, as the one text it is. As the
        // password, which is how git and pip send a token ...
        assert_eq!(
            Asked::all_in(&basic("x-access-token:mondenkind-injected")),
            [Asked::Plain]
        );
        assert_eq!(
            Asked::all_in(&basic("token:mondenkind-injected:bot")),
            [named("bot")]
        );
        // ... and as the user name, which is how a key goes that has no password. A token
        // with a name is then followed by the colon and the password, and asks by its name
        // as it does anywhere. Nothing tells that from the plain placeholder with a password
        // behind it, so that is a name too: read as a password, a request that asked by name
        // would be given another credential.
        for (text, asked) in [
            ("mondenkind-injected:", vec![Asked::Plain]),
            ("mondenkind-injected", vec![Asked::Plain]),
            ("mondenkind-injected:bot:", vec![named("bot")]),
            ("mondenkind-injected:bot:x-oauth-basic", vec![named("bot")]),
            ("mondenkind-injected:bot", vec![named("bot")]),
            (
                "mondenkind-injected:x-oauth-basic",
                vec![named("x-oauth-basic")],
            ),
            ("mondenkind-injected:X", vec![named("X")]),
            (
                "mondenkind-injected:mondenkind-injected",
                vec![named("mondenkind-injected")],
            ),
            ("x:y:mondenkind-injected", vec![Asked::Plain]),
            (
                "x:mondenkind-injected:a mondenkind-injected:b",
                vec![named("a"), named("b")],
            ),
            // The user name asks for one thing and the password for another.
            (
                "mondenkind-injected:bot:mondenkind-injected",
                vec![named("bot"), Asked::Plain],
            ),
        ] {
            assert_eq!(Asked::all_in(&basic(text)), asked, "Basic of {text:?}");
        }
        // The scheme is written in any case, and may stand apart from what follows by more
        // than one space.
        let encoded = base64::engine::general_purpose::STANDARD.encode("x:mondenkind-injected:bot");
        for scheme in ["BASIC ", "basic ", "bAsIc ", "Basic   ", "Basic\t"] {
            assert_eq!(
                Asked::all_in(&format!("{scheme}{encoded}")),
                [named("bot")],
                "{scheme:?}"
            );
        }
        // Another scheme's value is not decoded, nor is what is not Base64.
        assert_eq!(Asked::all_in(&format!("Bearer {encoded}")), []);
        assert_eq!(Asked::all_in(&basic("alice:hunter2")), []);
        assert_eq!(Asked::all_in("Basic not base64"), []);
        assert_eq!(Asked::Plain.to_string(), "mondenkind-injected");
        assert_eq!(named("user").to_string(), "mondenkind-injected:user");
    }

    #[test]
    fn injections_may_answer_to_a_name() {
        let plain =
            Injection::from_parts("slack.com", "Authorization", Some("Bearer {value}")).unwrap();
        let user = plain
            .clone()
            .on_placeholder("mondenkind-injected:user")
            .unwrap();
        assert_eq!(plain.name(), None);
        assert_eq!(plain.placeholder(), None);
        assert_eq!(user.name(), Some("user"));
        assert_eq!(
            user.placeholder().as_deref(),
            Some("mondenkind-injected:user")
        );
        assert_eq!(
            user.to_string(),
            "slack.com Authorization as mondenkind-injected:user"
        );

        // One with a name answers its name and nothing else; one without, the placeholder
        // by itself and no name.
        let named = |name: &str| Asked::Named(name.to_owned());
        assert!(user.answers(&named("user")));
        assert!(!user.answers(&named("User")));
        assert!(!user.answers(&named("bot")));
        assert!(!user.answers(&Asked::Plain));
        assert!(plain.answers(&Asked::Plain));
        assert!(!plain.answers(&named("user")));

        // Written whole, as the request sends it.
        let long = format!("mondenkind-injected:{}", "n".repeat(65));
        for written in [
            "user",
            "mondenkind-injected",
            "mondenkind-injected:",
            "mondenkind-injected:two words",
            "mondenkind-injected:a:b",
            "other-marker:user",
            long.as_str(),
        ] {
            assert_eq!(
                plain.clone().on_placeholder(written),
                Err(InjectionError::Placeholder(written.to_owned())),
                "{written}"
            );
        }
        assert!(
            plain
                .clone()
                .on_placeholder(&format!("mondenkind-injected:{}", "n".repeat(64)))
                .is_ok()
        );

        // An injection for every request waits for no name, however it is put together.
        assert_eq!(
            plain
                .clone()
                .always()
                .on_placeholder("mondenkind-injected:user"),
            Err(InjectionError::NamedAlways)
        );
        let written = |when: Option<&'static str>, placeholder: Option<&'static str>| {
            Injection::from_written(&InjectionParts {
                domain: "slack.com",
                header: "Authorization",
                format: Some("Bearer {value}"),
                when,
                placeholder,
                ..Default::default()
            })
        };
        assert_eq!(
            written(Some("always"), Some("mondenkind-injected:user")),
            Err(InjectionError::NamedAlways)
        );
        assert_eq!(
            written(Some("placeholder"), Some("mondenkind-injected:user")),
            Ok(user)
        );
        assert_eq!(written(None, None), Ok(plain.clone()));
        assert_eq!(written(Some("always"), None), Ok(plain.always()));
        assert!(matches!(
            written(Some("sometimes"), None),
            Err(InjectionError::When(..))
        ));
    }
}
