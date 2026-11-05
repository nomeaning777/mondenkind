//! Domain names and the matchers that select them.
//!
//! Names reach mondenkind from DNS queries, HTTP `Host` headers and TLS SNI. All of them carry
//! ASCII (IDNs are already in their punycode form on the wire), so this module accepts ASCII only
//! and leaves the conversion of human-written names to the configuration layer.

use std::fmt;
use std::str::FromStr;

/// Longest domain name accepted, in bytes, without the trailing dot.
pub const MAX_DOMAIN_LEN: usize = 253;
/// Longest label accepted, in bytes.
pub const MAX_LABEL_LEN: usize = 63;

/// Reason a domain name was rejected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DomainError {
    #[error("domain name is empty")]
    Empty,
    #[error("domain name is {len} bytes long, limit is {MAX_DOMAIN_LEN}")]
    TooLong { len: usize },
    #[error("domain name contains an empty label")]
    EmptyLabel,
    #[error("label {label:?} is longer than {MAX_LABEL_LEN} bytes")]
    LabelTooLong { label: String },
    /// The name contains a character outside `[A-Za-z0-9-_]`.
    #[error(
        "domain name contains {ch:?} at position {position}; only ASCII letters, digits, '-' and '_' are allowed"
    )]
    InvalidChar { position: usize, ch: char },
}

/// A normalized domain name: ASCII, lowercase, without a trailing dot.
///
/// Two names that differ only in case or in the trailing dot compare equal.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::AsRef, derive_more::Display,
)]
#[as_ref(str)]
pub struct DomainName(String);

impl DomainName {
    /// Normalizes `value`, rejecting names that are not well-formed.
    ///
    /// The root name `.` is rejected as empty.
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        let value = value.strip_suffix('.').unwrap_or(value);
        if value.is_empty() {
            return Err(DomainError::Empty);
        }
        if value.len() > MAX_DOMAIN_LEN {
            return Err(DomainError::TooLong { len: value.len() });
        }
        if let Some((position, ch)) = value
            .char_indices()
            .find(|(_, ch)| !matches!(ch, 'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.'))
        {
            return Err(DomainError::InvalidChar { position, ch });
        }
        for label in value.split('.') {
            if label.is_empty() {
                return Err(DomainError::EmptyLabel);
            }
            if label.len() > MAX_LABEL_LEN {
                return Err(DomainError::LabelTooLong {
                    label: label.to_owned(),
                });
            }
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `self` is `ancestor` itself or a name below it.
    pub fn is_within(&self, ancestor: &DomainName) -> bool {
        match self.0.strip_suffix(ancestor.as_str()) {
            Some("") => true,
            Some(rest) => rest.ends_with('.'),
            None => false,
        }
    }
}

impl FromStr for DomainName {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, DomainError> {
        Self::parse(value)
    }
}

/// A regular expression that must match a whole [`DomainName`].
///
/// The pattern is anchored at both ends and matched case-insensitively against the normalized
/// name, so `api\.example\.com` matches exactly that name and nothing longer.
#[derive(Clone, Debug)]
pub struct DomainRegex {
    pattern: String,
    regex: regex::Regex,
}

impl DomainRegex {
    pub fn new(pattern: &str) -> Result<Self, regex::Error> {
        let regex = regex::RegexBuilder::new(&format!("^(?:{pattern})$"))
            .case_insensitive(true)
            .build()?;
        Ok(Self {
            pattern: pattern.to_owned(),
            regex,
        })
    }

    /// The pattern as given, without the anchors added by [`DomainRegex::new`].
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    pub fn is_match(&self, name: &DomainName) -> bool {
        self.regex.is_match(name.as_str())
    }
}

impl PartialEq for DomainRegex {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Eq for DomainRegex {}

/// Prefix of the written form of a [`DomainMatcher::Suffix`].
pub const SUFFIX_PREFIX: &str = "*.";
/// Prefix of the written form of a [`DomainMatcher::Regex`].
pub const REGEX_PREFIX: &str = "regex:";

/// Reason a written domain matcher was rejected.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum DomainMatcherError {
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error("invalid regular expression: {0}")]
    Regex(#[from] regex::Error),
}

/// Selects domain names.
///
/// The written form, used in configuration and requests, is the name itself for an exact match,
/// `*.` followed by the name for a suffix (`*.example.com` matches `example.com` and every name
/// below it), or `regex:` followed by the pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainMatcher {
    /// Only the given name.
    Exact(DomainName),
    /// The given name and every name below it.
    Suffix(DomainName),
    /// Names matched in full by the regular expression.
    Regex(DomainRegex),
}

impl DomainMatcher {
    pub fn matches(&self, name: &DomainName) -> bool {
        match self {
            Self::Exact(exact) => exact == name,
            Self::Suffix(suffix) => name.is_within(suffix),
            Self::Regex(regex) => regex.is_match(name),
        }
    }
}

impl FromStr for DomainMatcher {
    type Err = DomainMatcherError;

    fn from_str(value: &str) -> Result<Self, DomainMatcherError> {
        if let Some(pattern) = value.strip_prefix(REGEX_PREFIX) {
            Ok(Self::Regex(DomainRegex::new(pattern)?))
        } else if let Some(suffix) = value.strip_prefix(SUFFIX_PREFIX) {
            Ok(Self::Suffix(DomainName::parse(suffix)?))
        } else {
            Ok(Self::Exact(DomainName::parse(value)?))
        }
    }
}

impl fmt::Display for DomainMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(name) => f.write_str(name.as_str()),
            Self::Suffix(name) => write!(f, "{SUFFIX_PREFIX}{name}"),
            Self::Regex(regex) => write!(f, "{REGEX_PREFIX}{}", regex.pattern()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> DomainName {
        DomainName::parse(value).unwrap()
    }

    #[test]
    fn normalizes_case_and_trailing_dot() {
        assert_eq!(name("Example.COM.").as_str(), "example.com");
        assert_eq!(name("example.com"), name("EXAMPLE.COM."));
        assert_eq!(name("example.com").to_string(), "example.com");
        assert_eq!(
            "example.com.".parse::<DomainName>().unwrap(),
            name("example.com")
        );
    }

    #[test]
    fn accepts_single_labels_underscores_and_punycode() {
        assert_eq!(name("localhost").as_str(), "localhost");
        assert_eq!(
            name("_acme-challenge.example.com").as_str(),
            "_acme-challenge.example.com"
        );
        assert_eq!(name("xn--wgv71a.jp").as_str(), "xn--wgv71a.jp");
    }

    #[test]
    fn rejects_malformed_names() {
        assert_eq!(DomainName::parse(""), Err(DomainError::Empty));
        assert_eq!(DomainName::parse("."), Err(DomainError::Empty));
        assert_eq!(DomainName::parse("a..b"), Err(DomainError::EmptyLabel));
        assert_eq!(
            DomainName::parse(".example.com"),
            Err(DomainError::EmptyLabel)
        );
        assert_eq!(
            DomainName::parse("example.com.."),
            Err(DomainError::EmptyLabel)
        );
        assert_eq!(
            DomainName::parse("日本.jp"),
            Err(DomainError::InvalidChar {
                position: 0,
                ch: '日'
            })
        );
        assert_eq!(
            DomainName::parse("a b.com"),
            Err(DomainError::InvalidChar {
                position: 1,
                ch: ' '
            })
        );
        let label = "a".repeat(MAX_LABEL_LEN + 1);
        assert_eq!(
            DomainName::parse(&format!("{label}.com")),
            Err(DomainError::LabelTooLong { label })
        );
        let long = format!("{}.com", ["a".repeat(63).as_str(); 4].join("."));
        assert_eq!(
            DomainName::parse(&long),
            Err(DomainError::TooLong { len: long.len() })
        );
    }

    #[test]
    fn is_within_requires_a_label_boundary() {
        let suffix = name("example.com");
        assert!(name("example.com").is_within(&suffix));
        assert!(name("api.example.com").is_within(&suffix));
        assert!(name("a.b.example.com").is_within(&suffix));
        assert!(!name("notexample.com").is_within(&suffix));
        assert!(!name("example.com.evil.net").is_within(&suffix));
        assert!(!name("com").is_within(&suffix));
    }

    #[test]
    fn exact_matches_only_the_same_name() {
        let matcher = DomainMatcher::Exact(name("api.example.com"));
        assert!(matcher.matches(&name("API.example.com.")));
        assert!(!matcher.matches(&name("example.com")));
        assert!(!matcher.matches(&name("v2.api.example.com")));
    }

    #[test]
    fn suffix_matches_the_name_and_its_subdomains() {
        let matcher = DomainMatcher::Suffix(name("example.com"));
        assert!(matcher.matches(&name("example.com")));
        assert!(matcher.matches(&name("deep.api.example.com")));
        assert!(!matcher.matches(&name("example.org")));
        assert!(!matcher.matches(&name("fakeexample.com")));
    }

    #[test]
    fn regex_is_anchored_and_case_insensitive() {
        let matcher = DomainMatcher::Regex(DomainRegex::new(r"cdn[0-9]+\.Example\.com").unwrap());
        assert!(matcher.matches(&name("cdn1.example.com")));
        assert!(matcher.matches(&name("CDN42.EXAMPLE.COM")));
        assert!(!matcher.matches(&name("cdn.example.com")));
        assert!(!matcher.matches(&name("xcdn1.example.com")));
        assert!(!matcher.matches(&name("cdn1.example.com.evil.net")));
    }

    #[test]
    fn regex_alternation_is_contained_by_the_anchors() {
        let matcher =
            DomainMatcher::Regex(DomainRegex::new(r"a\.example\.com|b\.example\.com").unwrap());
        assert!(matcher.matches(&name("b.example.com")));
        assert!(!matcher.matches(&name("b.example.com.evil.net")));
        assert!(!matcher.matches(&name("evil.a.example.com")));
    }

    #[test]
    fn written_form_round_trips() {
        for (written, expected) in [
            ("example.com", DomainMatcher::Exact(name("example.com"))),
            ("*.example.com", DomainMatcher::Suffix(name("example.com"))),
            (
                r"regex:cdn[0-9]+\.example\.com",
                DomainMatcher::Regex(DomainRegex::new(r"cdn[0-9]+\.example\.com").unwrap()),
            ),
        ] {
            let matcher: DomainMatcher = written.parse().unwrap();
            assert_eq!(matcher, expected, "{written}");
            assert_eq!(matcher.to_string(), written);
        }
        // Normalization applies to the name parts.
        assert_eq!(
            "*.Example.COM."
                .parse::<DomainMatcher>()
                .unwrap()
                .to_string(),
            "*.example.com"
        );
    }

    #[test]
    fn written_form_errors_name_the_part_that_failed() {
        assert!(matches!(
            "*.".parse::<DomainMatcher>(),
            Err(DomainMatcherError::Domain(DomainError::Empty))
        ));
        assert!(matches!(
            "bad domain".parse::<DomainMatcher>(),
            Err(DomainMatcherError::Domain(_))
        ));
        assert!(matches!(
            "regex:(".parse::<DomainMatcher>(),
            Err(DomainMatcherError::Regex(_))
        ));
    }

    #[test]
    fn invalid_regex_is_rejected_and_pattern_is_kept_verbatim() {
        assert!(DomainRegex::new("(").is_err());
        let regex = DomainRegex::new(r"api\.example\.com").unwrap();
        assert_eq!(regex.pattern(), r"api\.example\.com");
        assert_eq!(regex, DomainRegex::new(r"api\.example\.com").unwrap());
    }
}
