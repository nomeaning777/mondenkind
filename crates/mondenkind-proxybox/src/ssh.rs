//! SSH keys ProxyBox makes and alone holds (the `ssh-key` kind of secret). The private key is
//! generated here, sealed as its owner's secret, and never shown: only the public half
//! leaves, as a line for an `authorized_keys` file or for whatever registers keys.
//!
//! The keys are Ed25519: one size, no parameters to get wrong, and what every SSH client
//! signs with through an agent without negotiating a hash.
//!
//! An environment's SSH client asks its agent to sign, and the agent (the CLI) asks
//! ProxyBox. What is to be signed says what it is for: SSH's public key login signs the
//! session's identifier, the login name and the key ([RFC 4252, section 7]). ProxyBox signs
//! nothing else, and only a login a permission set allows: under one of its login names,
//! and to its server. Which server it is, the client proves with the server's own
//! signature over the session identifier, which OpenSSH hands its agent since 8.9
//! (`session-bind@openssh.com`); a signature is good for that one session and no other.
//!
//! What this holds against is the key leaving, or being used at a server or under a name
//! no set allows. It says nothing about which machine the session starts from: whoever can
//! ask from the environment can also just log in from it. The agent does tell when it was
//! asked through a forwarded connection, by an SSH client on some server the environment
//! logged in to, and such requests are refused; that is the agent's word, good against
//! that server, not against the environment.
//!
//! The keys ProxyBox holds for its users at Warpgate are made here as well, and held in
//! memory instead of as anybody's secret. Where such a key logs in, and under which names,
//! no permission set says: [`crate::warpgate_login`] does, on the same footing
//! ([`server_of`]).
//!
//! [RFC 4252, section 7]: https://www.rfc-editor.org/rfc/rfc4252#section-7

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{Ed25519KeyPair, KeyPair as _};

/// The key type's name in SSH: in public keys and in signatures.
pub const ED25519: &str = "ssh-ed25519";

#[derive(Debug, thiserror::Error)]
pub enum SshKeyError {
    #[error("could not make a key")]
    Generate,
    #[error("the stored key is not one ProxyBox made")]
    Malformed,
}

/// A key just made.
pub struct Generated {
    /// What is sealed as the secret's value: the key pair as PKCS#8, in base64.
    pub value: String,
    /// `ssh-ed25519 <base64> <comment>`.
    pub public_key: String,
}

impl std::fmt::Debug for Generated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Generated")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// Makes a key; `comment` ends its public line and says whose it is.
pub fn generate(comment: &str) -> Result<Generated, SshKeyError> {
    let random = ring::rand::SystemRandom::new();
    let document = Ed25519KeyPair::generate_pkcs8(&random).map_err(|_| SshKeyError::Generate)?;
    let pair = Ed25519KeyPair::from_pkcs8(document.as_ref()).map_err(|_| SshKeyError::Generate)?;
    Ok(Generated {
        value: STANDARD.encode(document.as_ref()),
        public_key: public_line(pair.public_key().as_ref(), comment),
    })
}

/// The key pair a secret's value holds.
pub fn key_pair(value: &str) -> Result<Ed25519KeyPair, SshKeyError> {
    let document = STANDARD
        .decode(value.trim())
        .map_err(|_| SshKeyError::Malformed)?;
    Ed25519KeyPair::from_pkcs8(&document).map_err(|_| SshKeyError::Malformed)
}

/// The public key as SSH carries it: `string "ssh-ed25519"`, `string key`.
pub fn public_blob(public_key: &[u8]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(4 + ED25519.len() + 4 + public_key.len());
    put_string(&mut blob, ED25519.as_bytes());
    put_string(&mut blob, public_key);
    blob
}

fn public_line(public_key: &[u8], comment: &str) -> String {
    let blob = STANDARD.encode(public_blob(public_key));
    // A comment is one word of the line's rest; anything that would break the line is left out.
    let comment: String = comment
        .chars()
        .filter(|c| !c.is_control() && *c != ' ')
        .collect();
    if comment.is_empty() {
        format!("{ED25519} {blob}")
    } else {
        format!("{ED25519} {blob} {comment}")
    }
}

/// An SSH `string`: its length in four bytes, then its bytes.
pub fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).expect("short").to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The message number of a login request in SSH's authentication protocol.
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
/// OpenSSH's login method that also signs the server's host key.
const HOSTBOUND: &str = "publickey-hostbound-v00@openssh.com";

/// Reads SSH's wire format: `string`s (a length in four bytes, then the bytes) and bytes.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let length = u32::from_be_bytes(self.0.get(..4)?.try_into().ok()?) as usize;
        let bytes = self.0.get(4..4usize.checked_add(length)?)?;
        self.0 = &self.0[4 + length..];
        Some(bytes)
    }

    fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.string()?).ok()
    }

    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

/// A public key login, as the data a client asks to have signed spells it out.
#[derive(Debug, PartialEq, Eq)]
pub struct Login<'a> {
    pub session_id: &'a [u8],
    pub user: &'a str,
    /// The key the login is with, as SSH carries it.
    pub key: &'a [u8],
    /// The server's host key, when the client signs it too (OpenSSH's host-bound method).
    pub host_key: Option<&'a [u8]>,
}

impl<'a> Login<'a> {
    /// The login `data` asks a signature for, or none: anything else is not signed.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let mut reader = Reader(data);
        let session_id = reader.string()?;
        if reader.byte()? != SSH_MSG_USERAUTH_REQUEST {
            return None;
        }
        let user = reader.text()?;
        if reader.text()? != "ssh-connection" {
            return None;
        }
        let method = reader.text()?;
        // TRUE: the request carries a signature, which is what is being made.
        if reader.byte()? != 1 || reader.text()? != ED25519 {
            return None;
        }
        let key = reader.string()?;
        let host_key = match method {
            "publickey" => None,
            HOSTBOUND => Some(reader.string()?),
            _ => return None,
        };
        // A session identifier is a hash; nothing shorter is one.
        (reader.done() && session_id.len() >= 20).then_some(Self {
            session_id,
            user,
            key,
            host_key,
        })
    }
}

/// What the client's SSH passed its agent about the session: the server's host key and the
/// server's signature over the session identifier, made in the key exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub host_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Whether `signature` is `host_key`'s over `session_id`: both as SSH carries them.
pub fn host_signed(host_key: &[u8], session_id: &[u8], signature: &[u8]) -> bool {
    use ring::signature as sig;

    let verified = || -> Option<bool> {
        let mut key = Reader(host_key);
        let mut signed = Reader(signature);
        let key_type = key.text()?;
        let algorithm = signed.text()?;
        let ok = match (key_type, algorithm) {
            ("ssh-ed25519", "ssh-ed25519") => {
                sig::UnparsedPublicKey::new(&sig::ED25519, key.string()?)
                    .verify(session_id, signed.string()?)
                    .is_ok()
            }
            ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256")
            | ("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384") => {
                let (algorithm, size): (&dyn sig::VerificationAlgorithm, usize) =
                    if key_type.ends_with("256") {
                        (&sig::ECDSA_P256_SHA256_FIXED, 32)
                    } else {
                        (&sig::ECDSA_P384_SHA384_FIXED, 48)
                    };
                let _curve = key.string()?;
                let point = key.string()?;
                // `mpint r`, `mpint s`, to the two fixed-size numbers ring takes.
                let mut numbers = Reader(signed.string()?);
                let mut fixed = Vec::with_capacity(2 * size);
                for _ in 0..2 {
                    let number = unsigned(numbers.string()?);
                    if number.len() > size {
                        return Some(false);
                    }
                    fixed.resize(fixed.len() + size - number.len(), 0);
                    fixed.extend_from_slice(number);
                }
                numbers.done()
                    && sig::UnparsedPublicKey::new(algorithm, point)
                        .verify(session_id, &fixed)
                        .is_ok()
            }
            // An RSA key signs with SHA-2; SHA-1 (`ssh-rsa` as a signature) is not taken.
            ("ssh-rsa", "rsa-sha2-256" | "rsa-sha2-512") => {
                let e = unsigned(key.string()?);
                let n = unsigned(key.string()?);
                let parameters = if algorithm == "rsa-sha2-256" {
                    &sig::RSA_PKCS1_2048_8192_SHA256
                } else {
                    &sig::RSA_PKCS1_2048_8192_SHA512
                };
                sig::RsaPublicKeyComponents { n, e }
                    .verify(parameters, session_id, signed.string()?)
                    .is_ok()
            }
            _ => false,
        };
        Some(ok && key.done() && signed.done())
    };
    verified().unwrap_or(false)
}

/// An `mpint`'s magnitude: without the zero bytes SSH puts before a high bit.
fn unsigned(mpint: &[u8]) -> &[u8] {
    let zeros = mpint.iter().take_while(|byte| **byte == 0).count();
    &mpint[zeros..]
}

/// Why a login is not signed for.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("only SSH public key logins are signed, and this is not one")]
    NotALogin,
    #[error("the login is with another key than the one asked for")]
    OtherKey,
    #[error(
        "the agent was asked through a forwarded connection, by an SSH client on another machine; the key is not lent onwards"
    )]
    Forwarded,
    #[error("the server's signature over the session does not hold; the login is not signed")]
    BadBinding,
    #[error(
        "the server is none this key logs in to; its host key is not among those the permission sets list"
    )]
    UnknownServer,
    #[error(
        "the SSH client did not say which server it talks to (OpenSSH 8.9 and later do), and no permission set lets this key be used without (`any_client`)"
    )]
    Unproven,
    #[error("the key does not log in as {user:?} at {host}; the permission sets allow {allowed}")]
    User {
        user: String,
        host: String,
        allowed: String,
    },
    /// With the key of an environment's user at Warpgate
    /// ([`crate::warpgate_login`]): the server is another.
    #[error(
        "the server is not the Warpgate this key logs in to; its host key is not among those ProxyBox's configuration lists"
    )]
    NotWarpgate,
    /// With such a key: nothing says which server, and the configuration asks for it.
    #[error(
        "the SSH client did not say which server it talks to (OpenSSH 8.9 and later do), and ProxyBox's configuration does not let the key for Warpgate be used without (`any_client`)"
    )]
    UnprovenAtWarpgate,
    /// With such a key: the login is not one of the user the key is for.
    #[error(
        "the key does not log in as {login:?}; it is the key of {user} at Warpgate, whose logins are `{user}:<target>`"
    )]
    NotItsUser { login: String, user: String },
    /// With such a key: the login is one it signs, and the key is none to log in with at
    /// this moment ([`crate::warpgate_sync::Keys::usable`]).
    #[error(
        "the key of {user} at Warpgate signs no login at the moment: ProxyBox has yet to see to it that the user holds there what the permission sets give this environment now, and signs again once it has"
    )]
    Unsettled { user: String },
}

/// A login that is signed for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allowed<'a> {
    pub target: &'a mondenkind_core::SshTarget,
    /// Whether the client proved which server it talks to.
    pub proved: bool,
}

/// The server `login` is with, as far as the client proved it: that server's host key, or
/// none where the client's SSH passed nothing along about the session. `forwarded` is the
/// agent's report that the request reached it over a forwarded connection.
///
/// What is refused here is refused whichever key is asked for and whatever the login
/// says: a login asked for through a forwarded connection, with or without a proof of the
/// server ([`Refusal::Forwarded`]), and one whose proof does not hold
/// ([`Refusal::BadBinding`]): it is for another session, or the server's signature is not
/// that host key's, or the login itself signs another host key.
pub fn server_of<'a>(
    login: &Login<'_>,
    binding: Option<&'a Binding>,
    forwarded: bool,
) -> Result<Option<&'a [u8]>, Refusal> {
    if forwarded {
        return Err(Refusal::Forwarded);
    }
    let Some(binding) = binding else {
        return Ok(None);
    };
    // The host key the login itself signs, when it does, is the one the proof is about.
    if login.host_key.is_some_and(|key| key != binding.host_key)
        || !host_signed(&binding.host_key, login.session_id, &binding.signature)
    {
        return Err(Refusal::BadBinding);
    }
    Ok(Some(&binding.host_key))
}

/// Whether `login`, with what the client passed along about the session, is one `targets`
/// (where the permission sets let the key log in) allow. `forwarded` is the agent's report
/// that the request reached it over a forwarded connection; such a login is never signed,
/// with or without a proof of the server.
pub fn decide<'a>(
    targets: &[&'a mondenkind_core::SshTarget],
    login: &Login<'_>,
    binding: Option<&Binding>,
    forwarded: bool,
) -> Result<Allowed<'a>, Refusal> {
    let proved = server_of(login, binding, forwarded)?;
    let users = |targets: &[&mondenkind_core::SshTarget]| {
        let mut all: Vec<&str> = targets
            .iter()
            .flat_map(|target| target.users())
            .map(mondenkind_core::UserPattern::as_str)
            .collect();
        all.dedup();
        all.join(", ")
    };
    let Some(host_key) = proved else {
        // Nothing says which server: only a rule that asks for no proof serves.
        let open: Vec<&mondenkind_core::SshTarget> = targets
            .iter()
            .copied()
            .filter(|target| target.any_client())
            .collect();
        if open.is_empty() {
            return Err(Refusal::Unproven);
        }
        return open
            .iter()
            .copied()
            .find(|target| target.allows_user(login.user))
            .map(|target| Allowed {
                target,
                proved: false,
            })
            .ok_or_else(|| Refusal::User {
                user: login.user.to_owned(),
                host: open[0].host().to_string(),
                allowed: users(&open),
            });
    };
    let there: Vec<&mondenkind_core::SshTarget> = targets
        .iter()
        .copied()
        .filter(|target| target.has_host_key(host_key))
        .collect();
    if there.is_empty() {
        return Err(Refusal::UnknownServer);
    }
    there
        .iter()
        .copied()
        .find(|target| target.allows_user(login.user))
        .map(|target| Allowed {
            target,
            proved: true,
        })
        .ok_or_else(|| Refusal::User {
            user: login.user.to_owned(),
            host: there[0].host().to_string(),
            allowed: users(&there),
        })
}

/// The signature of the key in `value` over `data`, as SSH carries it:
/// `string "ssh-ed25519"`, `string signature`.
pub fn sign(value: &str, data: &[u8]) -> Result<Vec<u8>, SshKeyError> {
    let signature = key_pair(value)?.sign(data);
    let mut blob = Vec::new();
    put_string(&mut blob, ED25519.as_bytes());
    put_string(&mut blob, signature.as_ref());
    Ok(blob)
}

/// The key of a public line (`ssh-ed25519 <base64> ...`), as SSH carries it.
pub fn blob_of_line(line: &str) -> Option<Vec<u8>> {
    STANDARD.decode(line.split(' ').nth(1)?).ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn a_made_key_has_a_public_line_and_signs_as_that_key() {
        let made = generate("user:alice/warpgate").unwrap();
        let mut words = made.public_key.split(' ');
        assert_eq!(words.next(), Some("ssh-ed25519"));
        let blob = STANDARD.decode(words.next().unwrap()).unwrap();
        assert_eq!(words.next(), Some("user:alice/warpgate"));
        assert_eq!(words.next(), None);
        // string "ssh-ed25519", string of 32 bytes.
        assert_eq!(&blob[..4], &[0, 0, 0, 11]);
        assert_eq!(&blob[4..15], b"ssh-ed25519");
        assert_eq!(&blob[15..19], &[0, 0, 0, 32]);
        assert_eq!(blob.len(), 51);

        // The stored value is that key: what it signs, the public half verifies.
        let pair = key_pair(&made.value).unwrap();
        assert_eq!(pair.public_key().as_ref(), &blob[19..]);
        let signature = pair.sign(b"session");
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &blob[19..])
            .verify(b"session", signature.as_ref())
            .unwrap();
        // Two keys are two keys.
        assert_ne!(generate("").unwrap().public_key, made.public_key);
        assert!(!format!("{made:?}").contains(&made.value));
    }

    #[test]
    fn a_comment_cannot_break_the_line_and_other_values_are_no_keys() {
        let made = generate("a b\nssh-ed25519 AAAA").unwrap();
        assert_eq!(made.public_key.lines().count(), 1);
        assert_eq!(made.public_key.split(' ').count(), 3);
        assert_eq!(generate("").unwrap().public_key.split(' ').count(), 2);
        assert!(matches!(key_pair("not a key"), Err(SshKeyError::Malformed)));
        assert!(matches!(key_pair("AAAA"), Err(SshKeyError::Malformed)));
    }

    /// A server: its host key as SSH carries it, and its signature over a session.
    pub(crate) struct Server(Ed25519KeyPair);

    impl Server {
        pub(crate) fn new() -> Self {
            let random = ring::rand::SystemRandom::new();
            let document = Ed25519KeyPair::generate_pkcs8(&random).unwrap();
            Self(Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap())
        }

        pub(crate) fn host_key(&self) -> Vec<u8> {
            public_blob(self.0.public_key().as_ref())
        }

        pub(crate) fn line(&self) -> String {
            format!("{ED25519} {}", STANDARD.encode(self.host_key()))
        }

        pub(crate) fn binding(&self, session_id: &[u8]) -> Binding {
            let mut signature = Vec::new();
            put_string(&mut signature, ED25519.as_bytes());
            put_string(&mut signature, self.0.sign(session_id).as_ref());
            Binding {
                host_key: self.host_key(),
                signature,
            }
        }
    }

    pub(crate) const SESSION: &[u8] = &[7; 32];

    /// What a client asks to have signed to log in as `user` with `key`.
    pub(crate) fn login_data(user: &str, key: &[u8], host_key: Option<&[u8]>) -> Vec<u8> {
        let mut data = Vec::new();
        put_string(&mut data, SESSION);
        data.push(SSH_MSG_USERAUTH_REQUEST);
        put_string(&mut data, user.as_bytes());
        put_string(&mut data, b"ssh-connection");
        put_string(
            &mut data,
            if host_key.is_some() {
                HOSTBOUND
            } else {
                "publickey"
            }
            .as_bytes(),
        );
        data.push(1);
        put_string(&mut data, ED25519.as_bytes());
        put_string(&mut data, key);
        if let Some(host_key) = host_key {
            put_string(&mut data, host_key);
        }
        data
    }

    fn target(server: &Server, any_client: bool) -> mondenkind_core::SshTarget {
        mondenkind_core::SshTarget::from_parts(&mondenkind_core::SshTargetParts {
            host: "bastion.example.com".into(),
            port: 2222,
            host_keys: vec![server.line()],
            users: vec!["alice:*".into()],
            any_client,
        })
        .unwrap()
    }

    #[test]
    fn only_a_public_key_login_is_read_as_one() {
        let key = public_blob(&[9; 32]);
        let data = login_data("alice:db", &key, None);
        let login = Login::parse(&data).unwrap();
        assert_eq!(
            (login.session_id, login.user, login.key, login.host_key),
            (SESSION, "alice:db", key.as_slice(), None)
        );
        let bound = login_data("alice:db", &key, Some(b"host"));
        assert_eq!(Login::parse(&bound).unwrap().host_key, Some(&b"host"[..]));

        // Anything else: a text someone would like signed, a truncated or padded login,
        // another service or method, a session identifier too short to be one.
        assert_eq!(Login::parse(b"please sign this"), None);
        assert_eq!(Login::parse(&data[..data.len() - 1]), None);
        let mut padded = data.clone();
        padded.push(0);
        assert_eq!(Login::parse(&padded), None);
        let at = |needle: &[u8]| {
            data.windows(needle.len())
                .position(|w| w == needle)
                .unwrap()
        };
        let mut other = data.clone();
        let service = at(b"ssh-connection");
        other[service..service + 3].copy_from_slice(b"xxh");
        assert_eq!(Login::parse(&other), None);
        let mut other = data.clone();
        other[at(&[SSH_MSG_USERAUTH_REQUEST, 0, 0, 0, 8])] = 51;
        assert_eq!(Login::parse(&other), None);
        let mut short = Vec::new();
        put_string(&mut short, b"short");
        short.extend_from_slice(&data[4 + SESSION.len()..]);
        assert_eq!(Login::parse(&short), None);
    }

    #[test]
    fn a_login_is_signed_for_the_server_that_proved_itself_and_the_names_allowed() {
        let (server, other) = (Server::new(), Server::new());
        let key = public_blob(&[9; 32]);
        let strict = target(&server, false);
        let targets = [&strict];
        let data = login_data("alice:db", &key, Some(&server.host_key()));
        let login = Login::parse(&data).unwrap();

        let allowed = decide(&targets, &login, Some(&server.binding(SESSION)), false).unwrap();
        assert!(allowed.proved);
        assert_eq!(allowed.target, &strict);

        // Another name; another server, though it proves itself; a proof for another
        // session; a host key other than the one the login signs; a forwarded agent.
        let bob = login_data("bob:db", &key, None);
        let refused = decide(
            &targets,
            &Login::parse(&bob).unwrap(),
            Some(&server.binding(SESSION)),
            false,
        );
        assert!(matches!(refused, Err(Refusal::User { ref allowed, .. }) if allowed == "alice:*"));
        let elsewhere = login_data("alice:db", &key, None);
        assert_eq!(
            decide(
                &targets,
                &Login::parse(&elsewhere).unwrap(),
                Some(&other.binding(SESSION)),
                false
            ),
            Err(Refusal::UnknownServer)
        );
        assert_eq!(
            decide(&targets, &login, Some(&server.binding(&[8; 32])), false),
            Err(Refusal::BadBinding)
        );
        assert_eq!(
            decide(&targets, &login, Some(&other.binding(SESSION)), false),
            Err(Refusal::BadBinding)
        );
        assert_eq!(
            decide(&targets, &login, Some(&server.binding(SESSION)), true),
            Err(Refusal::Forwarded)
        );
        // A client that proves nothing is refused, unless a rule lets any client in; the
        // name is checked all the same.
        assert_eq!(
            decide(&targets, &login, None, false),
            Err(Refusal::Unproven)
        );
        let open = target(&server, true);
        let allowed = decide(&[&strict, &open], &login, None, false).unwrap();
        assert!(!allowed.proved && allowed.target == &open);
        // Asked through a forwarded connection, not even such a rule serves.
        assert_eq!(
            decide(&[&open], &login, None, true),
            Err(Refusal::Forwarded)
        );
        assert!(matches!(
            decide(&[&open], &Login::parse(&bob).unwrap(), None, false),
            Err(Refusal::User { .. })
        ));
    }

    #[test]
    fn an_ecdsa_host_key_proves_a_session_too() {
        use ring::signature as sig;

        for (name, curve, signing, size) in [
            (
                "ecdsa-sha2-nistp256",
                "nistp256",
                &sig::ECDSA_P256_SHA256_FIXED_SIGNING,
                32,
            ),
            (
                "ecdsa-sha2-nistp384",
                "nistp384",
                &sig::ECDSA_P384_SHA384_FIXED_SIGNING,
                48,
            ),
        ] {
            let random = ring::rand::SystemRandom::new();
            let document = sig::EcdsaKeyPair::generate_pkcs8(signing, &random).unwrap();
            let pair = sig::EcdsaKeyPair::from_pkcs8(signing, document.as_ref(), &random).unwrap();
            let mut host_key = Vec::new();
            put_string(&mut host_key, name.as_bytes());
            put_string(&mut host_key, curve.as_bytes());
            put_string(&mut host_key, pair.public_key().as_ref());
            let fixed = pair.sign(&random, SESSION).unwrap();
            // As SSH writes them: two `mpint`s, with a zero byte before a high bit.
            let mpint = |number: &[u8]| {
                let number = unsigned(number);
                let mut out = Vec::new();
                if number.first().is_some_and(|byte| byte & 0x80 != 0) {
                    out.push(0);
                }
                out.extend_from_slice(number);
                out
            };
            let mut numbers = Vec::new();
            put_string(&mut numbers, &mpint(&fixed.as_ref()[..size]));
            put_string(&mut numbers, &mpint(&fixed.as_ref()[size..]));
            let mut signature = Vec::new();
            put_string(&mut signature, name.as_bytes());
            put_string(&mut signature, &numbers);
            assert!(host_signed(&host_key, SESSION, &signature), "{name}");
            assert!(!host_signed(&host_key, &[8; 32], &signature), "{name}");
        }
    }

    #[test]
    fn the_signature_is_the_keys_over_the_login() {
        let made = generate("").unwrap();
        let key = blob_of_line(&made.public_key).unwrap();
        let data = login_data("alice:db", &key, None);
        let signature = sign(&made.value, &data).unwrap();
        // The same check a server makes: `host_signed` reads keys and signatures alike.
        assert!(host_signed(&key, &data, &signature));
        assert!(!host_signed(&key, b"other data", &signature));
        assert!(!host_signed(&key, &data, b"garbage"));
        assert!(!host_signed(b"garbage", &data, &signature));
    }
}
