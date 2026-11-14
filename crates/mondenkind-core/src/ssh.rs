//! Where an SSH key ProxyBox holds may log in: one server, known by its host keys, as the
//! login names a set allows.
//!
//! The key never leaves ProxyBox. An environment's SSH client asks for a signature, and
//! ProxyBox gives one only for a login this says: to that server (proved by the server's own
//! signature, which OpenSSH passes along) and under one of those names.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::{DomainError, DomainName};

/// The host key algorithms ProxyBox can check a server's signature with.
pub const HOST_KEY_ALGORITHMS: [&str; 4] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ssh-rsa",
];

/// A server's public host key, as a `known_hosts` line has it after the name.
#[derive(Clone, PartialEq, Eq)]
pub struct HostKey {
    algorithm: String,
    /// The key as SSH carries it: `string algorithm`, then what the algorithm says.
    blob: Vec<u8>,
}

impl HostKey {
    /// From `ssh-ed25519 AAAA...`; a comment after it is dropped.
    pub fn parse(line: &str) -> Result<Self, SshTargetError> {
        let bad = || SshTargetError::HostKey(line.to_owned());
        let mut words = line.split_whitespace();
        let algorithm = words.next().ok_or_else(bad)?;
        let blob = STANDARD
            .decode(words.next().ok_or_else(bad)?)
            .map_err(|_| bad())?;
        if !HOST_KEY_ALGORITHMS.contains(&algorithm) {
            return Err(SshTargetError::HostKeyAlgorithm(algorithm.to_owned()));
        }
        // The blob names its algorithm first; a line whose two halves disagree is a mistake.
        let named = blob
            .get(..4)
            .map(|length| u32::from_be_bytes(length.try_into().expect("four bytes")) as usize)
            .and_then(|length| blob.get(4..4 + length));
        if named != Some(algorithm.as_bytes()) {
            return Err(bad());
        }
        Ok(Self {
            algorithm: algorithm.to_owned(),
            blob,
        })
    }

    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    pub fn blob(&self) -> &[u8] {
        &self.blob
    }
}

impl fmt::Display for HostKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.algorithm, STANDARD.encode(&self.blob))
    }
}

impl fmt::Debug for HostKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HostKey({self})")
    }
}

/// Login names, with `*` for any run of characters: `alice:*` is every target of the
/// bastion's user `alice`, `deploy` that one name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserPattern(String);

impl UserPattern {
    pub fn new(pattern: &str) -> Result<Self, SshTargetError> {
        if pattern.is_empty()
            || pattern.len() > 255
            || pattern.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(SshTargetError::User(pattern.to_owned()));
        }
        Ok(Self(pattern.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `user` is one of the names. Compared as written: SSH login names are not
    /// folded.
    pub fn matches(&self, user: &str) -> bool {
        let mut pieces = self.0.split('*');
        let first = pieces.next().expect("split yields one piece at least");
        let Some(mut rest) = user.strip_prefix(first) else {
            return false;
        };
        let pieces: Vec<&str> = pieces.collect();
        let Some((last, middle)) = pieces.split_last() else {
            // No `*` at all: the whole name.
            return rest.is_empty();
        };
        for piece in middle {
            match rest.find(piece) {
                Some(at) => rest = &rest[at + piece.len()..],
                None => return false,
            }
        }
        rest.ends_with(last)
    }
}

/// One server a key may log in to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshTarget {
    host: DomainName,
    port: u16,
    host_keys: Vec<HostKey>,
    users: Vec<UserPattern>,
    any_client: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SshTargetError {
    #[error("host: {0}; an SSH target is one server, by its exact name")]
    Host(#[from] DomainError),
    #[error("port 0 is no port")]
    Port,
    #[error(
        "host_keys: none given; list the server's public host keys, as `ssh-keyscan` prints them after the name"
    )]
    NoHostKeys,
    #[error("host key {0:?} is not `<algorithm> <base64>`")]
    HostKey(String),
    #[error(
        "host key algorithm {0:?} is not one of ssh-ed25519, ecdsa-sha2-nistp256, ecdsa-sha2-nistp384, ssh-rsa"
    )]
    HostKeyAlgorithm(String),
    #[error("users: none given; name the logins the key may be used for, such as \"alice:*\"")]
    NoUsers,
    #[error("user {0:?} is not a login name or a pattern of them")]
    User(String),
}

/// A target's parts, as written and as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshTargetParts {
    pub host: String,
    pub port: u16,
    pub host_keys: Vec<String>,
    pub users: Vec<String>,
    pub any_client: bool,
}

impl SshTarget {
    pub fn from_parts(parts: &SshTargetParts) -> Result<Self, SshTargetError> {
        if parts.port == 0 {
            return Err(SshTargetError::Port);
        }
        if parts.host_keys.is_empty() {
            return Err(SshTargetError::NoHostKeys);
        }
        if parts.users.is_empty() {
            return Err(SshTargetError::NoUsers);
        }
        Ok(Self {
            host: DomainName::parse(&parts.host)?,
            port: parts.port,
            host_keys: parts
                .host_keys
                .iter()
                .map(|line| HostKey::parse(line))
                .collect::<Result<_, _>>()?,
            users: parts
                .users
                .iter()
                .map(|pattern| UserPattern::new(pattern))
                .collect::<Result<_, _>>()?,
            any_client: parts.any_client,
        })
    }

    pub fn parts(&self) -> SshTargetParts {
        SshTargetParts {
            host: self.host.to_string(),
            port: self.port,
            host_keys: self.host_keys.iter().map(HostKey::to_string).collect(),
            users: self.users.iter().map(|u| u.as_str().to_owned()).collect(),
            any_client: self.any_client,
        }
    }

    pub fn host(&self) -> &DomainName {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn host_keys(&self) -> &[HostKey] {
        &self.host_keys
    }

    pub fn users(&self) -> &[UserPattern] {
        &self.users
    }

    /// Whether a login is signed for although the client did not prove which server it
    /// talks to: for clients other than OpenSSH, which do not pass the server's signature
    /// along. The login name is still checked. Meant for keys registered at this server
    /// alone, which no other server would accept anyway.
    pub fn any_client(&self) -> bool {
        self.any_client
    }

    /// Whether the key may log in as `user`.
    pub fn allows_user(&self, user: &str) -> bool {
        self.users.iter().any(|pattern| pattern.matches(user))
    }

    /// Whether `blob` is one of the server's host keys.
    pub fn has_host_key(&self, blob: &[u8]) -> bool {
        self.host_keys.iter().any(|key| key.blob() == blob)
    }

    /// Whether a connection to `name` on `port` is one to this server.
    pub fn is_at(&self, name: &DomainName, port: u16) -> bool {
        self.host == *name && self.port == port
    }
}

impl fmt::Display for SshTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let users: Vec<&str> = self.users.iter().map(UserPattern::as_str).collect();
        write!(f, "ssh {}@{}:{}", users.join(","), self.host, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `string "ssh-ed25519"`, `string` of 32 bytes: a host key as a server sends it.
    pub(crate) fn ed25519_line(fill: u8) -> String {
        let mut blob = vec![0, 0, 0, 11];
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&[0, 0, 0, 32]);
        blob.extend_from_slice(&[fill; 32]);
        format!("ssh-ed25519 {}", STANDARD.encode(blob))
    }

    fn parts() -> SshTargetParts {
        SshTargetParts {
            host: "warpgate.example.com".into(),
            port: 2222,
            host_keys: vec![format!("{} bastion", ed25519_line(1))],
            users: vec!["alice:*".into(), "deploy".into()],
            any_client: false,
        }
    }

    #[test]
    fn a_target_is_one_server_by_its_keys_and_the_logins_allowed() {
        let target = SshTarget::from_parts(&parts()).unwrap();
        assert_eq!(
            target.to_string(),
            "ssh alice:*,deploy@warpgate.example.com:2222"
        );
        let name = |text: &str| DomainName::parse(text).unwrap();
        assert!(target.is_at(&name("warpgate.example.com"), 2222));
        assert!(!target.is_at(&name("warpgate.example.com"), 22));
        assert!(!target.is_at(&name("other.example.com"), 2222));
        for user in ["alice:db-1", "alice:", "deploy"] {
            assert!(target.allows_user(user), "{user}");
        }
        for user in ["alice", "bob:db-1", "deploy2", "Deploy", "xalice:db", ""] {
            assert!(!target.allows_user(user), "{user}");
        }
        let key = HostKey::parse(&ed25519_line(1)).unwrap();
        assert!(target.has_host_key(key.blob()));
        assert!(!target.has_host_key(HostKey::parse(&ed25519_line(2)).unwrap().blob()));
        // Written back without the comment, and read again as the same.
        let written = target.parts();
        assert_eq!(written.host_keys, [ed25519_line(1)]);
        assert_eq!(SshTarget::from_parts(&written).unwrap(), target);
    }

    #[test]
    fn patterns_match_whole_names() {
        let matches = |pattern: &str, user: &str| UserPattern::new(pattern).unwrap().matches(user);
        assert!(matches("*", "anyone"));
        assert!(matches("*:prod-*", "alice:prod-db"));
        assert!(!matches("*:prod-*", "alice:staging-db"));
        assert!(matches("a*b*c", "aXbYc") && matches("a*b*c", "abc"));
        assert!(!matches("a*b*c", "aXbY") && !matches("a*b*c", "abcd"));
        assert!(!matches("ab*ba", "aba"));
        assert!(matches("ab*ba", "abba"));
    }

    #[test]
    fn what_is_missing_or_malformed_is_said() {
        let with = |change: fn(&mut SshTargetParts)| {
            let mut parts = parts();
            change(&mut parts);
            SshTarget::from_parts(&parts).unwrap_err()
        };
        assert_eq!(with(|p| p.port = 0), SshTargetError::Port);
        assert_eq!(with(|p| p.host_keys.clear()), SshTargetError::NoHostKeys);
        assert_eq!(with(|p| p.users.clear()), SshTargetError::NoUsers);
        assert!(matches!(
            with(|p| p.host = "*.example.com".into()),
            SshTargetError::Host(_)
        ));
        assert!(matches!(
            with(|p| p.users = vec!["a b".into()]),
            SshTargetError::User(_)
        ));
        assert!(matches!(
            with(|p| p.host_keys = vec!["ssh-ed25519".into()]),
            SshTargetError::HostKey(_)
        ));
        assert!(matches!(
            with(|p| p.host_keys = vec!["ssh-dss AAAA".into()]),
            SshTargetError::HostKeyAlgorithm(_)
        ));
        // The algorithm written and the one inside the key must be the same.
        let lying = ed25519_line(1).replace("ssh-ed25519 ", "ssh-rsa ");
        assert!(matches!(
            SshTarget::from_parts(&SshTargetParts {
                host_keys: vec![lying],
                ..parts()
            }),
            Err(SshTargetError::HostKey(_))
        ));
    }
}
