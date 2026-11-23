//! Logging in at Warpgate over SSH with the key ProxyBox holds for an environment's user:
//! where Warpgate is to be found for that (`[warpgate.ssh]`), and which logins the key
//! signs.
//!
//! The key is ProxyBox's to hold, in memory ([`crate::warpgate_sync::Keys`]), and never
//! leaves it. An environment's SSH client asks its agent to sign a login, the agent asks
//! ProxyBox, and ProxyBox signs what is a login and nothing else, as with the keys the
//! permission sets name ([`crate::ssh`]). With this key a login is signed for when it is
//!
//! - to Warpgate: the session is with a server that proved to have one of the host keys
//!   the configuration lists. How a server proves that, and what is refused whichever key
//!   is asked for, is as with every key ([`server_of`]).
//! - the environment's own user's: read as Warpgate reads a login
//!   ([`Username::target_of`]), it is a login of the user ProxyBox keeps there for this
//!   environment, letter for letter, for whichever target it names, or for none.
//!
//! Which targets the user is let in to is not looked at here. That is Warpgate's to say,
//! by the roles the user holds there, and seeing to it that the user holds the right ones
//! is what the rounds are for ([`crate::warpgate_sync`]).
//!
//! The login name is read, and not held against a pattern such as `mk.user.alice.dev:*`:
//! Warpgate parts a name at its first `#` where it has one, so `mk.user.alice.dev:db#1` is
//! a login of a user called `mk.user.alice.dev:db` there, and none of this environment's.
//!
//! The host keys are the configuration's to say because Warpgate tells nobody which it
//! has, other than as an SSH server does: to whoever connects, with nothing to vouch for
//! the answer.
//!
//! # Where the client is
//!
//! That a session is with Warpgate says nothing of where its client is. What is signed is
//! what a session's client hands over, and whoever is in an environment can hand over
//! another's: a client on a machine outside opens the session with Warpgate, and has the
//! environment ask for the signature, over whatever way the environment has to that
//! machine. A forwarded agent is refused ([`Refusal::Forwarded`]) on the report of the
//! environment's own agent, which has it from the client, and whoever lends a signature
//! reports no such thing. So a signature can be lent, for what the environment's own user
//! reaches and no more. Each one is asked for here and is on record, and the session then
//! runs past ProxyBox. Nothing here can tell such a login from the environment's own.
//! Where the logins are to come from ProxyBox's address alone, that is Warpgate's to hold
//! them to, by the addresses a user may log in from, which ProxyBox neither sets nor
//! changes.
//!
//! # For the environments' API
//!
//! [`Logins`] is what the API asks ([`crate::api`]): which key an environment may log in
//! with at this moment, and for a signature. An environment has its own user's key and
//! nobody else's: the user is worked out from whose the environment is and what it is
//! called, and a key that is asked for has to be the one ProxyBox holds for that user.
//!
//! A key that is held is not always one to log in with ([`Keys::usable`]): the user may
//! not hold at Warpgate what the permission sets give its environment now. While that is
//! so the environment is not told of the key at all, so that no SSH client offers Warpgate
//! a key that is then not signed with, which Warpgate takes for a login that failed. A
//! client that offers it all the same, having been told of it a moment before, is refused
//! the signature ([`Refusal::Unsettled`]).
//!
//! What the environment has at Warpgate it is told all the same, and apart from the keys
//! ([`AtWarpgate`]): its user there and the roles it holds, with or without a key to log
//! in with, and where there is none, why, as far as the rounds know ([`NoKey`]): so that
//! it knows whether to wait, and what to tell its user where waiting does not help. And
//! which targets its roles reach, as the rounds were last told at Warpgate
//! ([`Reached`]): that is where it logs in to, and Warpgate tells it to nobody but its
//! administrators.

use std::collections::BTreeMap;

use jiff::Timestamp;
use mondenkind_core::{
    BastionAddress, DomainName, HostKey, IsolatedEnvironment, Policy, SshTargetError, WarpgateRole,
};
use mondenkind_warpgate::Username;

use crate::ssh::{Binding, Login, Refusal, SshKeyError, blob_of_line, server_of};
use crate::warpgate_names::UserPrefix;
use crate::warpgate_sync::{Keys, NoKey, Reached, Usable};

/// The port Warpgate takes SSH logins on unless it is set up otherwise, and so the one
/// `[warpgate.ssh]` means where it names none.
pub const DEFAULT_PORT: u16 = 2222;

/// Where environments log in to Warpgate over SSH, and what the server there is known by:
/// `[warpgate.ssh]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bastion {
    host: DomainName,
    port: u16,
    host_keys: Vec<HostKey>,
    any_client: bool,
}

impl Bastion {
    /// From the server's exact name, its port, and its public host keys as `ssh-keyscan`
    /// prints them after the name (`ssh-ed25519 AAAA...`). What is wrong with one of them
    /// is said as it is of a server a permission set names.
    pub fn new(
        host: &str,
        port: u16,
        host_keys: &[String],
        any_client: bool,
    ) -> Result<Self, SshTargetError> {
        if port == 0 {
            return Err(SshTargetError::Port);
        }
        if host_keys.is_empty() {
            return Err(SshTargetError::NoHostKeys);
        }
        Ok(Self {
            host: DomainName::parse(host)?,
            port,
            host_keys: host_keys
                .iter()
                .map(|line| HostKey::parse(line))
                .collect::<Result<_, _>>()?,
            any_client,
        })
    }

    pub fn host(&self) -> &DomainName {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Where the bastion is, as the policy is told it
    /// ([`mondenkind_core::Policy::set_bastion`]): the name and the port, which an
    /// environment that holds a role there may then connect to. That is the way a login
    /// goes; whether the login is signed is another matter ([`decide`]).
    pub fn address(&self) -> BastionAddress {
        BastionAddress::new(self.host.clone(), self.port)
    }

    pub fn host_keys(&self) -> &[HostKey] {
        &self.host_keys
    }

    /// Whether a login is signed for although the client did not prove which server it
    /// talks to: for clients other than OpenSSH, which do not pass the server's signature
    /// along. The login name is checked all the same.
    pub fn any_client(&self) -> bool {
        self.any_client
    }

    /// Whether `blob`, a host key as SSH carries it, is one of Warpgate's.
    pub fn has_host_key(&self, blob: &[u8]) -> bool {
        self.host_keys.iter().any(|key| key.blob() == blob)
    }
}

/// A login that is signed for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allowed<'a> {
    /// The target the login asks Warpgate for; empty where it names none.
    pub target: &'a str,
    /// Whether the client proved that the session is with Warpgate.
    pub proved: bool,
}

/// Whether `login`, with what the client passed along about the session, is one the key
/// ProxyBox holds for `user` signs: a login of that user's, to the Warpgate at `bastion`.
/// `forwarded` is the agent's report that the request reached it over a forwarded
/// connection; such a login is never signed.
///
/// A client that proves nothing about the server is signed for only where the
/// configuration says so (`any_client`). Even then, a login that itself says which host
/// key it is for, as OpenSSH's host-bound logins do, is signed only if that key is
/// Warpgate's: what says where a login goes is never passed over.
pub fn decide<'a>(
    bastion: &Bastion,
    user: &Username,
    login: &Login<'a>,
    binding: Option<&Binding>,
    forwarded: bool,
) -> Result<Allowed<'a>, Refusal> {
    let proved = server_of(login, binding, forwarded)?;
    // Whatever says which server the login is for, the proof or else the login itself, has
    // to say Warpgate.
    if proved
        .or(login.host_key)
        .is_some_and(|host_key| !bastion.has_host_key(host_key))
    {
        return Err(Refusal::NotWarpgate);
    }
    // What the login says of its server by itself is no proof.
    if proved.is_none() && !bastion.any_client {
        return Err(Refusal::UnprovenAtWarpgate);
    }
    let target = user
        .target_of(login.user)
        .ok_or_else(|| Refusal::NotItsUser {
            login: login.user.to_owned(),
            user: user.to_string(),
        })?;
    Ok(Allowed {
        target,
        proved: proved.is_some(),
    })
}

/// What the environments' API asks about logging in at Warpgate: where Warpgate is, what
/// the users ProxyBox keeps there are called, and the keys ProxyBox holds for them, which
/// are the very ones the rounds make and drop.
#[derive(Clone, Debug)]
pub struct Logins {
    bastion: Bastion,
    prefix: UserPrefix,
    keys: Keys,
}

/// What an environment has at Warpgate at some moment, by the policy and by what ProxyBox
/// holds for it: there to be told whether or not the environment can log in then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtWarpgate {
    /// The user ProxyBox keeps there for the environment while it holds a role.
    pub user: Username,
    /// The roles the policy gives the environment, each with its end. None at all where
    /// the environment has nothing to log in for.
    pub roles: BTreeMap<WarpgateRole, Option<Timestamp>>,
    /// The key the environment may log in with, and which of the roles Warpgate has none
    /// called as; or why there is no key, as far as the rounds know
    /// ([`Keys::to_log_in`]).
    pub key: Result<Usable, NoKey>,
    /// The targets each of the roles reaches over SSH, as a round was last told at
    /// Warpgate: for the roles something is known of ([`Keys::reached_by`]).
    pub reached: BTreeMap<WarpgateRole, Vec<Reached>>,
}

/// The key an environment may log in with at Warpgate at some moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    /// The user ProxyBox keeps at Warpgate for the environment, whose key it is.
    pub user: Username,
    /// The key's public half, as OpenSSH writes one.
    pub public_key: String,
    /// When the environment has no role left, and so nothing to log in for, should
    /// nothing else change before: the end of the role that runs out last. None where a
    /// role has no end.
    pub until: Option<Timestamp>,
}

/// What an agent asks to have signed, as the API passes it on.
#[derive(Clone, Copy, Debug)]
pub struct Asked<'a> {
    /// The key to sign with, as SSH carries a public key.
    pub key: &'a [u8],
    /// What to sign.
    pub data: &'a [u8],
    /// What the client's SSH passed along about the session, where it did.
    pub binding: Option<&'a Binding>,
    /// The agent's report that it was asked over a forwarded connection.
    pub forwarded: bool,
}

/// A login that was signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The user the login is of.
    pub user: Username,
    /// The name the login is under, as the login says it: the user, and the target it
    /// asks Warpgate for where it names one.
    pub login: String,
    /// Whether the client proved that the session is with Warpgate.
    pub proved: bool,
    /// The signature, as SSH carries one.
    pub signature: Vec<u8>,
}

/// Why nothing was signed.
#[derive(Debug, thiserror::Error)]
pub enum NotSigned {
    /// The key asked for is not the one ProxyBox holds for the environment's user at
    /// Warpgate: it holds none for it, or another. Whoever asks may know the key as
    /// something else.
    #[error("the key is not the one ProxyBox holds for this environment's user at Warpgate")]
    NotItsKey,
    /// It is that key, and this is not signed with it.
    #[error("{refusal}")]
    Refused { user: Username, refusal: Refusal },
    /// It is that key, the login is one it signs, and the key could not sign.
    #[error("the key of {user} at Warpgate could not sign: {error}")]
    Key {
        user: Username,
        #[source]
        error: SshKeyError,
    },
}

impl Logins {
    /// For the Warpgate at `bastion` and the users named under `prefix`, with the keys a
    /// keeper of those users holds ([`crate::warpgate_sync::Keeper::keys`]).
    pub fn new(bastion: Bastion, prefix: UserPrefix, keys: Keys) -> Self {
        Self {
            bastion,
            prefix,
            keys,
        }
    }

    /// Where the logins go.
    pub fn bastion(&self) -> &Bastion {
        &self.bastion
    }

    /// The user ProxyBox keeps at Warpgate for `environment`, by what it is called and
    /// whose it is. None for an environment whose user cannot be named: it has none.
    fn user_of(&self, environment: &IsolatedEnvironment) -> Option<Username> {
        self.prefix
            .username(&environment.owner, &environment.id)
            .ok()
    }

    /// What `environment` has at Warpgate at `now`: the user ProxyBox keeps there for it,
    /// the roles `policy` gives it, and the key it may log in with, where there is one:
    /// ProxyBox holds a key for the user, and the user was last left holding what `policy`
    /// gives the environment at `now`. Where there is none, why: what the rounds last came
    /// to, for all users or for this one ([`Keys::to_log_in`]). None for an environment
    /// whose user cannot be named.
    pub fn at_warpgate(
        &self,
        policy: &Policy,
        environment: &IsolatedEnvironment,
        now: Timestamp,
    ) -> Option<AtWarpgate> {
        let user = self.user_of(environment)?;
        let roles = policy.warpgate_roles(environment, now);
        let key = self.keys.to_log_in(user.as_str(), &roles, now);
        let reached = self.keys.reached_by(roles.keys());
        Some(AtWarpgate {
            user,
            roles,
            key,
            reached,
        })
    }

    /// The key `environment` may log in with at Warpgate at `now`, where there is one
    /// ([`at_warpgate`](Self::at_warpgate)).
    pub fn key(
        &self,
        policy: &Policy,
        environment: &IsolatedEnvironment,
        now: Timestamp,
    ) -> Option<Held> {
        let at = self.at_warpgate(policy, environment, now)?;
        let public_key = at.key.ok()?.public_key;
        // The roles run out one by one, and the key is good for as long as one is left.
        let ends: Option<Vec<Timestamp>> = at.roles.values().copied().collect();
        let until = ends.and_then(|ends| ends.into_iter().max());
        Some(Held {
            user: at.user,
            public_key,
            until,
        })
    }

    /// Signs what `asked` is to have signed, where that is a login of `environment`'s user
    /// at Warpgate and asks for the key ProxyBox holds for that user: with that key.
    ///
    /// Whether the key is the environment's is looked at first, and by what ProxyBox
    /// holds, be it one to log in with or not: a key that is not this environment's is
    /// nothing this knows ([`NotSigned::NotItsKey`]). Then what is asked has to be a login
    /// with that key that the key signs ([`decide`]). Whether the key is one to log in
    /// with at `now`, `policy` giving the environment what it gives then, is asked last
    /// and of the keys themselves, in the moment they sign ([`Keys::sign`]): nothing lies
    /// between that answer and the signature.
    pub fn sign(
        &self,
        policy: &Policy,
        environment: &IsolatedEnvironment,
        now: Timestamp,
        asked: &Asked<'_>,
    ) -> Result<Signed, NotSigned> {
        let user = self.user_of(environment).ok_or(NotSigned::NotItsKey)?;
        let held = self.keys.line(user.as_str());
        if held.as_deref().and_then(blob_of_line).as_deref() != Some(asked.key) {
            return Err(NotSigned::NotItsKey);
        }
        let refused = |refusal| NotSigned::Refused {
            user: user.clone(),
            refusal,
        };
        let login = Login::parse(asked.data).ok_or_else(|| refused(Refusal::NotALogin))?;
        if login.key != asked.key {
            return Err(refused(Refusal::OtherKey));
        }
        let allowed = decide(&self.bastion, &user, &login, asked.binding, asked.forwarded)
            .map_err(refused)?;
        let given = policy.warpgate_roles(environment, now);
        let signed = self
            .keys
            .sign(user.as_str(), &given, now, asked.key, asked.data);
        match signed {
            Some(Ok(signature)) => Ok(Signed {
                login: login.user.to_owned(),
                proved: allowed.proved,
                signature,
                user,
            }),
            Some(Err(error)) => Err(NotSigned::Key { user, error }),
            // Held, and none to log in with at this moment.
            None => Err(NotSigned::Refused {
                refusal: Refusal::Unsettled {
                    user: user.to_string(),
                },
                user,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::tests::{SESSION, Server, login_data};
    use crate::ssh::{host_signed, public_blob};
    use crate::warpgate_sync::tests::{
        DEV, NOW, at, dev_of_alice, given, hindering, holding, holding_without, policy, reaching,
        staging, with_db_until,
    };

    const NAME: &str = "mk.user.alice.dev";

    fn user() -> Username {
        Username::new(NAME).unwrap()
    }

    /// Warpgate, known by the host keys of `servers`.
    fn bastion(servers: &[&Server], any_client: bool) -> Bastion {
        let host_keys: Vec<String> = servers.iter().map(|server| server.line()).collect();
        Bastion::new("warpgate.example.com", 2222, &host_keys, any_client).unwrap()
    }

    /// What is decided of a login under `name`: for which target it is signed, and whether
    /// the server was proved. `signs` is the host key the login itself signs, as a
    /// host-bound one does, and `proof` what the client passed along about the session.
    fn decided(
        bastion: &Bastion,
        name: &str,
        signs: Option<&Server>,
        proof: Option<Binding>,
        forwarded: bool,
    ) -> Result<(String, bool), Refusal> {
        let key = public_blob(&[9; 32]);
        let signs = signs.map(Server::host_key);
        let data = login_data(name, &key, signs.as_deref());
        let login = Login::parse(&data).unwrap();
        decide(bastion, &user(), &login, proof.as_ref(), forwarded)
            .map(|allowed| (allowed.target.to_owned(), allowed.proved))
    }

    #[test]
    fn warpgate_is_found_by_a_name_and_a_port_and_known_by_its_host_keys() {
        let (warpgate, other) = (Server::new(), Server::new());
        // As `ssh-keyscan` prints a key after the name; what follows the key is dropped.
        let lines = [format!("{} warpgate", warpgate.line())];
        let bastion = Bastion::new("Warpgate.Example.com", 2222, &lines, false).unwrap();
        assert_eq!(bastion.host().as_str(), "warpgate.example.com");
        assert_eq!(bastion.port(), 2222);
        assert!(!bastion.any_client());
        // The policy is told that name and that port, for the way there.
        let name = DomainName::parse("warpgate.example.com").unwrap();
        assert_eq!(bastion.address(), BastionAddress::new(name, 2222));
        let kept: Vec<String> = bastion.host_keys().iter().map(HostKey::to_string).collect();
        assert_eq!(kept, [warpgate.line()]);
        assert!(bastion.has_host_key(&warpgate.host_key()));
        assert!(!bastion.has_host_key(&other.host_key()));
        // One of several is enough: a server has a key for each algorithm.
        let both = [other.line(), warpgate.line()];
        let bastion = Bastion::new("warpgate.example.com", 22, &both, true).unwrap();
        assert!(bastion.has_host_key(&warpgate.host_key()));
        assert!(bastion.has_host_key(&other.host_key()));
        assert!(bastion.any_client());
        assert_eq!(bastion.port(), 22);
        assert_eq!(bastion.address().port(), 22);
        assert_eq!(DEFAULT_PORT, 2222);

        let wrong = |host: &str, port: u16, host_keys: &[&str]| {
            let host_keys: Vec<String> = host_keys.iter().map(|key| (*key).to_owned()).collect();
            Bastion::new(host, port, &host_keys, false).unwrap_err()
        };
        let line = warpgate.line();
        assert!(matches!(
            wrong("*.example.com", 2222, &[&line]),
            SshTargetError::Host(_)
        ));
        assert!(matches!(wrong("", 2222, &[&line]), SshTargetError::Host(_)));
        assert_eq!(
            wrong("warpgate.example.com", 0, &[&line]),
            SshTargetError::Port
        );
        assert_eq!(
            wrong("warpgate.example.com", 2222, &[]),
            SshTargetError::NoHostKeys
        );
        // One that is no key spoils the others.
        assert!(matches!(
            wrong("warpgate.example.com", 2222, &[&line, "ssh-ed25519"]),
            SshTargetError::HostKey(_)
        ));
        assert!(matches!(
            wrong("warpgate.example.com", 2222, &["ssh-dss AAAA"]),
            SshTargetError::HostKeyAlgorithm(_)
        ));
    }

    #[test]
    fn a_login_of_the_environments_user_is_signed_for_at_warpgate_and_nowhere_else() {
        let (warpgate, second, elsewhere) = (Server::new(), Server::new(), Server::new());
        let bastion = bastion(&[&warpgate, &second], false);
        let at = |name: &str, server: &Server| {
            decided(&bastion, name, None, Some(server.binding(SESSION)), false)
        };
        let signed = |target: &str| Ok((target.to_owned(), true));

        // For whichever target the login names, however Warpgate has it written, or for
        // none: where the user is let in is Warpgate's to say.
        assert_eq!(at("mk.user.alice.dev:db-1", &warpgate), signed("db-1"));
        assert_eq!(
            at("mk.user.alice.dev#trial#host", &warpgate),
            signed("trial#host")
        );
        assert_eq!(
            at("mk.user.alice.dev:with:colons", &warpgate),
            signed("with:colons")
        );
        assert_eq!(at("mk.user.alice.dev", &warpgate), signed(""));
        assert_eq!(at("mk.user.alice.dev:", &warpgate), signed(""));
        // Whichever of its host keys Warpgate proved itself with.
        assert_eq!(at("mk.user.alice.dev:db-1", &second), signed("db-1"));

        // A server that proves itself, and is not Warpgate.
        assert_eq!(
            at("mk.user.alice.dev:db-1", &elsewhere),
            Err(Refusal::NotWarpgate)
        );
        // A proof that does not hold: for another session, or for another host key than
        // the one the login itself signs.
        let name = "mk.user.alice.dev:db-1";
        assert_eq!(
            decided(
                &bastion,
                name,
                None,
                Some(warpgate.binding(&[8; 32])),
                false
            ),
            Err(Refusal::BadBinding)
        );
        assert_eq!(
            decided(
                &bastion,
                name,
                Some(&elsewhere),
                Some(warpgate.binding(SESSION)),
                false
            ),
            Err(Refusal::BadBinding)
        );
        // A login that signs Warpgate's host key and comes with Warpgate's proof.
        assert_eq!(
            decided(
                &bastion,
                name,
                Some(&warpgate),
                Some(warpgate.binding(SESSION)),
                false
            ),
            signed("db-1")
        );
        // One that signs another server's, with that server's proof.
        assert_eq!(
            decided(
                &bastion,
                name,
                Some(&elsewhere),
                Some(elsewhere.binding(SESSION)),
                false
            ),
            Err(Refusal::NotWarpgate)
        );
        // Asked through a forwarded connection: not even with Warpgate's proof.
        assert_eq!(
            decided(&bastion, name, None, Some(warpgate.binding(SESSION)), true),
            Err(Refusal::Forwarded)
        );
    }

    #[test]
    fn a_login_of_anyone_else_is_not_signed_for() {
        let warpgate = Server::new();
        let bastion = bastion(&[&warpgate], false);
        for name in [
            "bob:db-1",
            "mk.user.alice.dev2:db-1",
            "mk.user.alice.de:v",
            "mk.user.alice:dev",
            "mk.user.alice.dev.x#db-1",
            // Warpgate takes a name in capitals for the same user. Nothing is lost by not
            // doing so, and nothing that is another's passes.
            "MK.USER.ALICE.DEV:db-1",
            // Parted at the `#`, this is the user `mk.user.alice.dev:db` to Warpgate.
            "mk.user.alice.dev:db#1",
            // A ticket's, whatever follows.
            "ticket-mk.user.alice.dev:db-1",
            " mk.user.alice.dev:db-1",
            ":db-1",
            "",
        ] {
            assert_eq!(
                decided(&bastion, name, None, Some(warpgate.binding(SESSION)), false),
                Err(Refusal::NotItsUser {
                    login: name.to_owned(),
                    user: NAME.to_owned()
                }),
                "{name:?}"
            );
        }
        let refusal = Refusal::NotItsUser {
            login: "bob:db-1".to_owned(),
            user: NAME.to_owned(),
        };
        assert_eq!(
            refusal.to_string(),
            "the key does not log in as \"bob:db-1\"; it is the key of mk.user.alice.dev at Warpgate, whose logins are `mk.user.alice.dev:<target>`"
        );
    }

    #[test]
    fn a_client_that_proves_nothing_is_signed_for_only_where_the_configuration_says_so() {
        let (warpgate, elsewhere) = (Server::new(), Server::new());
        let strict = bastion(&[&warpgate], false);
        let open = bastion(&[&warpgate], true);
        let name = "mk.user.alice.dev:db-1";
        let unproved = Ok(("db-1".to_owned(), false));

        assert_eq!(
            decided(&strict, name, None, None, false),
            Err(Refusal::UnprovenAtWarpgate)
        );
        assert_eq!(decided(&open, name, None, None, false), unproved);
        // The name is checked all the same, and a forwarded connection is refused.
        assert_eq!(
            decided(&open, "bob:db-1", None, None, false),
            Err(Refusal::NotItsUser {
                login: "bob:db-1".to_owned(),
                user: NAME.to_owned()
            })
        );
        assert_eq!(
            decided(&open, name, None, None, true),
            Err(Refusal::Forwarded)
        );

        // A login that itself says which host key it is for: signed only if that is
        // Warpgate's, and that it says so is no proof where one is asked for.
        assert_eq!(
            decided(&open, name, Some(&elsewhere), None, false),
            Err(Refusal::NotWarpgate)
        );
        assert_eq!(decided(&open, name, Some(&warpgate), None, false), unproved);
        assert_eq!(
            decided(&strict, name, Some(&elsewhere), None, false),
            Err(Refusal::NotWarpgate)
        );
        assert_eq!(
            decided(&strict, name, Some(&warpgate), None, false),
            Err(Refusal::UnprovenAtWarpgate)
        );

        // A proof is gone by where there is one, though none is asked for.
        assert_eq!(
            decided(&open, name, None, Some(warpgate.binding(SESSION)), false),
            Ok(("db-1".to_owned(), true))
        );
        assert_eq!(
            decided(&open, name, None, Some(elsewhere.binding(SESSION)), false),
            Err(Refusal::NotWarpgate)
        );
        assert_eq!(
            decided(&open, name, None, Some(warpgate.binding(&[8; 32])), false),
            Err(Refusal::BadBinding)
        );
    }

    const BUILDER: &str = "mk.group.infra.builder-1";

    /// What the API asks, for the Warpgate known by `server`'s host key, with `keys`.
    fn logins(server: &Server, any_client: bool, keys: &Keys) -> Logins {
        Logins::new(
            bastion(&[server], any_client),
            UserPrefix::default(),
            keys.clone(),
        )
    }

    /// alice's `dev` as `policy` has it.
    fn dev(policy: &Policy) -> &IsolatedEnvironment {
        policy.environment(&dev_of_alice().0).unwrap()
    }

    /// The group infra's `builder-1` as `policy` has it.
    fn builder(policy: &Policy) -> &IsolatedEnvironment {
        let id = mondenkind_core::EnvironmentId::new("builder-1").unwrap();
        policy.environment(&id).unwrap()
    }

    /// alice's `dev`, which holds nothing but what alice asked for it and approved: each
    /// of the roles named, until the end beside it.
    fn approved(roles: &[(&str, &str)]) -> Policy {
        use mondenkind_core::{
            Attachment, Permission, PermissionRequest, PermissionSet, PermissionSetId, RequestId,
            RequestedItem, UserId, WarpgateRole,
        };
        let (dev, alice) = dev_of_alice();
        let set = |role: &str| PermissionSetId::new(role).unwrap();
        // Each role is given by a set of its own, called as the role is.
        let gives = |role: &str| {
            let gives = Permission::Warpgate(WarpgateRole::new(role).unwrap());
            PermissionSet::new(set(role), vec![gives])
        };
        let mut policy = Policy::new(
            roles.iter().map(|(role, _)| gives(role)).collect(),
            std::collections::BTreeMap::from([(
                alice.clone(),
                Attachment {
                    granted: Vec::new(),
                    requestable: roles.iter().map(|(role, _)| set(role)).collect(),
                    selectable: Vec::new(),
                },
            )]),
            vec![IsolatedEnvironment::new(dev.clone(), alice)],
        )
        .unwrap();
        let asked = at("2026-11-19T08:00:00Z");
        for (role, until) in roles {
            let request = RequestId::new(format!("{role}-for-dev")).unwrap();
            let items = vec![RequestedItem::Set(set(role))];
            policy
                .submit_request(
                    PermissionRequest::new(
                        request.clone(),
                        dev.clone(),
                        items,
                        "a migration",
                        None,
                        asked,
                    )
                    .unwrap(),
                )
                .unwrap();
            policy
                .approve_request(
                    &request,
                    &UserId::new("alice").unwrap(),
                    asked,
                    Some(at(until)),
                )
                .unwrap();
        }
        policy
    }

    /// Why nothing was signed, where nothing was.
    #[derive(Debug, PartialEq, Eq)]
    enum Not {
        ItsKey,
        Refused(Refusal),
        CouldNotSign,
    }

    fn not(came_to: Result<Signed, NotSigned>) -> Not {
        match came_to {
            Ok(signed) => panic!("signed: {signed:?}"),
            Err(NotSigned::NotItsKey) => Not::ItsKey,
            Err(NotSigned::Refused { refusal, .. }) => Not::Refused(refusal),
            Err(NotSigned::Key { .. }) => Not::CouldNotSign,
        }
    }

    #[test]
    fn an_environment_is_told_of_its_own_users_key_while_that_is_one_to_log_in_with() {
        let warpgate = Server::new();
        let keys = Keys::default();
        let logins = logins(&warpgate, false, &keys);
        assert!(logins.bastion().has_host_key(&warpgate.host_key()));
        let both = policy(&["staging"], &["staging"]);
        let (now, roles) = (at(NOW), given(&both, NOW));

        // Nothing is held for the user: no round has come to it yet.
        assert_eq!(logins.key(&both, dev(&both), now), None);
        // Held, and good for nothing: a round is changing the user, or could not make it
        // what it is to be.
        let line = holding(&keys, DEV, None);
        assert_eq!(logins.key(&both, dev(&both), now), None);
        // Kept with what the policy gives the environment: that key, of that user.
        holding(&keys, DEV, Some(&roles));
        assert_eq!(
            logins.key(&both, dev(&both), now),
            Some(Held {
                user: user(),
                public_key: line.clone(),
                until: None,
            })
        );

        // It is its own environment's and no other's, whatever that one holds. Each has
        // its own.
        assert_eq!(logins.key(&both, builder(&both), now), None);
        let builders = holding(&keys, BUILDER, Some(&roles));
        assert_ne!(builders, line);
        let told = logins.key(&both, builder(&both), now).unwrap();
        assert_eq!((told.user.as_str(), told.public_key), (BUILDER, builders));
        assert_eq!(logins.key(&both, dev(&both), now).unwrap().public_key, line);

        // The policy gives the environment something else by now, and no round has come to
        // its user since: a role besides, or none at all.
        let more = with_db_until("2026-11-19T11:00:00Z");
        assert_eq!(logins.key(&more, dev(&more), now), None);
        let none = policy(&[], &["staging"]);
        assert_eq!(logins.key(&none, dev(&none), now), None);

        // Under another prefix the users are others, and nothing is held for those.
        let prefix = UserPrefix::new("other").unwrap();
        let others = Logins::new(bastion(&[&warpgate], false), prefix, keys.clone());
        assert_eq!(others.key(&both, dev(&both), now), None);
    }

    #[test]
    fn a_key_is_said_to_be_good_until_the_last_role_of_its_environment_runs_out() {
        let warpgate = Server::new();
        let keys = Keys::default();
        let logins = logins(&warpgate, false, &keys);
        // Until when the key is good for alice's `dev`, kept with what `policy` gives it.
        let until = |policy: &Policy| {
            holding(&keys, DEV, Some(&given(policy, NOW)));
            logins.key(policy, dev(policy), at(NOW)).unwrap().until
        };
        let (ten, eleven, twelve) = (
            "2026-11-19T10:00:00Z",
            "2026-11-19T11:00:00Z",
            "2026-11-19T12:00:00Z",
        );

        // A role for good: there is no such moment, whatever ends besides.
        assert_eq!(until(&staging()), None);
        assert_eq!(until(&with_db_until(eleven)), None);
        // Each role with an end: the last of them, whichever role that is.
        assert_eq!(until(&approved(&[("db", eleven)])), Some(at(eleven)));
        let staging_last = approved(&[("staging", twelve), ("db", eleven)]);
        assert_eq!(until(&staging_last), Some(at(twelve)));
        let db_last = approved(&[("staging", ten), ("db", eleven)]);
        assert_eq!(until(&db_last), Some(at(eleven)));

        // Once the first has run out it is the same key, good until the other has, and
        // from then on there is none.
        let between = logins.key(&db_last, dev(&db_last), at("2026-11-19T10:30:00Z"));
        assert_eq!(between.unwrap().until, Some(at(eleven)));
        assert_eq!(logins.key(&db_last, dev(&db_last), at(eleven)), None);
    }

    #[test]
    fn a_login_is_signed_with_the_key_held_for_the_environments_own_user() {
        let (warpgate, elsewhere) = (Server::new(), Server::new());
        let keys = Keys::default();
        let strict = logins(&warpgate, false, &keys);
        let both = policy(&["staging"], &["staging"]);
        let (now, roles) = (at(NOW), given(&both, NOW));
        let key = blob_of_line(&holding(&keys, DEV, Some(&roles))).unwrap();
        let builders = blob_of_line(&holding(&keys, BUILDER, Some(&roles))).unwrap();
        let proof = warpgate.binding(SESSION);
        let ask = |logins: &Logins,
                   environment: &IsolatedEnvironment,
                   key: &[u8],
                   data: &[u8],
                   binding: Option<&Binding>,
                   forwarded: bool| {
            let asked = Asked {
                key,
                data,
                binding,
                forwarded,
            };
            logins.sign(&both, environment, now, &asked)
        };

        // A login of the environment's user, to Warpgate, with the key held for that user:
        // signed by that key, and said to be that user's, under the name the login says.
        let data = login_data("mk.user.alice.dev:db-1", &key, None);
        let signed = ask(&strict, dev(&both), &key, &data, Some(&proof), false).unwrap();
        assert_eq!(
            (signed.user.as_str(), signed.login.as_str(), signed.proved),
            (DEV, "mk.user.alice.dev:db-1", true)
        );
        assert!(host_signed(&key, &data, &signed.signature));

        // A key that is not the environment's own user's is none this knows: another
        // environment's, which ProxyBox holds as well, or one it does not hold at all.
        let as_builder = login_data("mk.group.infra.builder-1:db-1", &builders, None);
        let asked = ask(
            &strict,
            dev(&both),
            &builders,
            &as_builder,
            Some(&proof),
            false,
        );
        assert_eq!(not(asked), Not::ItsKey);
        let asked = ask(&strict, builder(&both), &key, &data, Some(&proof), false);
        assert_eq!(not(asked), Not::ItsKey);
        let nobodys = public_blob(&[9; 32]);
        let with_nobodys = login_data("mk.user.alice.dev:db-1", &nobodys, None);
        let asked = ask(
            &strict,
            dev(&both),
            &nobodys,
            &with_nobodys,
            Some(&proof),
            false,
        );
        assert_eq!(not(asked), Not::ItsKey);
        // The other environment is signed for with its own, as its own user.
        let asked = ask(
            &strict,
            builder(&both),
            &builders,
            &as_builder,
            Some(&proof),
            false,
        );
        let signed = asked.unwrap();
        assert_eq!(signed.user.as_str(), BUILDER);
        assert!(host_signed(&builders, &as_builder, &signed.signature));

        // With the environment's key, nothing is signed that is not a login with that key,
        // of that user, to Warpgate.
        let refused = |data: &[u8], binding: Option<&Binding>, forwarded: bool| {
            let asked = ask(&strict, dev(&both), &key, data, binding, forwarded);
            match asked {
                Err(NotSigned::Refused { user, refusal }) => {
                    assert_eq!(user.as_str(), DEV);
                    refusal
                }
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(
            refused(b"pay alice one million", Some(&proof), false),
            Refusal::NotALogin
        );
        // A login that is with another key than the one asked for, be it under the user's
        // own name: what is signed says which key it is for, and is signed with no other.
        assert_eq!(refused(&as_builder, Some(&proof), false), Refusal::OtherKey);
        let with_anothers = login_data("mk.user.alice.dev:db-1", &builders, None);
        assert_eq!(
            refused(&with_anothers, Some(&proof), false),
            Refusal::OtherKey
        );
        let as_another = login_data("mk.group.infra.builder-1:db-1", &key, None);
        assert_eq!(
            refused(&as_another, Some(&proof), false),
            Refusal::NotItsUser {
                login: "mk.group.infra.builder-1:db-1".to_owned(),
                user: DEV.to_owned(),
            }
        );
        assert_eq!(
            refused(&data, Some(&elsewhere.binding(SESSION)), false),
            Refusal::NotWarpgate
        );
        assert_eq!(refused(&data, None, false), Refusal::UnprovenAtWarpgate);
        assert_eq!(refused(&data, Some(&proof), true), Refusal::Forwarded);

        // Where the configuration asks for no proof of the server, a login is signed
        // without one, and said to be so.
        let open = logins(&warpgate, true, &keys);
        let signed = ask(&open, dev(&both), &key, &data, None, false).unwrap();
        assert!(!signed.proved);
        assert!(host_signed(&key, &data, &signed.signature));
    }

    #[test]
    fn nothing_is_signed_with_a_key_that_is_none_to_log_in_with_at_the_moment() {
        let warpgate = Server::new();
        let keys = Keys::default();
        let logins = logins(&warpgate, false, &keys);
        let proof = warpgate.binding(SESSION);
        let key = blob_of_line(&holding(&keys, DEV, None)).unwrap();
        let data = login_data("mk.user.alice.dev:db-1", &key, None);
        let ask = |policy: &Policy, data: &[u8]| {
            let asked = Asked {
                key: &key,
                data,
                binding: Some(&proof),
                forwarded: false,
            };
            logins.sign(policy, dev(policy), at(NOW), &asked)
        };
        let unsettled = Not::Refused(Refusal::Unsettled {
            user: DEV.to_owned(),
        });

        // Held, and the user is not known to be what it is to be: a round is changing it,
        // or could not make it so. The key is the environment's, and signs nothing.
        assert_eq!(not(ask(&staging(), &data)), unsettled);
        // Kept with what `staging` gives: signed for while the policy gives that, and not
        // from the moment it gives something else, a role besides or none at all, until a
        // round has come to the user.
        holding(&keys, DEV, Some(&given(&staging(), NOW)));
        let signed = ask(&staging(), &data).unwrap();
        assert!(host_signed(&key, &data, &signed.signature));
        let more = with_db_until("2026-11-19T11:00:00Z");
        assert_eq!(not(ask(&more, &data)), unsettled);
        assert_eq!(not(ask(&policy(&[], &[]), &data)), unsettled);
        holding(&keys, DEV, Some(&given(&more, NOW)));
        assert!(ask(&more, &data).is_ok());
        assert_eq!(not(ask(&staging(), &data)), unsettled);
        // The role besides has run out, at Warpgate as in the policy: that is no
        // difference, and the key signs on with what is left.
        let asked = Asked {
            key: &key,
            data: &data,
            binding: Some(&proof),
            forwarded: false,
        };
        let later = at("2026-11-19T11:30:00Z");
        assert!(logins.sign(&more, dev(&more), later, &asked).is_ok());

        // What is no login of the user's is said to be that, whether the key is good or
        // not: what is wrong with the login is what whoever asked can put right.
        let as_another = login_data("bob:db-1", &key, None);
        let not_its_user = Not::Refused(Refusal::NotItsUser {
            login: "bob:db-1".to_owned(),
            user: DEV.to_owned(),
        });
        assert_eq!(not(ask(&staging(), &as_another)), not_its_user);
        assert_eq!(not(ask(&more, &as_another)), not_its_user);

        assert_eq!(
            Refusal::Unsettled {
                user: DEV.to_owned()
            }
            .to_string(),
            "the key of mk.user.alice.dev at Warpgate signs no login at the moment: ProxyBox has yet to see to it that the user holds there what the permission sets give this environment now, and signs again once it has"
        );
    }

    #[test]
    fn what_an_environment_has_at_warpgate_is_said_whether_or_not_it_can_log_in_there() {
        let warpgate = Server::new();
        let keys = Keys::default();
        let logins = logins(&warpgate, false, &keys);
        let now = at(NOW);
        let both = policy(&["staging"], &["staging"]);
        let roles = given(&both, NOW);
        let having = |key: Result<&str, NoKey>| {
            let with = |line: &str| Usable {
                public_key: line.to_owned(),
                missing: Vec::new(),
            };
            Some(AtWarpgate {
                user: user(),
                roles: roles.clone(),
                key: key.map(with),
                reached: BTreeMap::new(),
            })
        };
        let waiting = || having(Err(NoKey::NotYet));

        // Its user and the roles the policy gives it are said from the first, before
        // ProxyBox holds a key for the user, and while the key it holds is good for
        // nothing: without a key to log in with, and with nothing known to be in the way.
        assert_eq!(logins.at_warpgate(&both, dev(&both), now), waiting());
        let line = holding(&keys, DEV, None);
        assert_eq!(logins.at_warpgate(&both, dev(&both), now), waiting());
        // Kept with those roles: with the key.
        holding(&keys, DEV, Some(&roles));
        assert_eq!(
            logins.at_warpgate(&both, dev(&both), now),
            having(Ok(&line))
        );
        // Each environment has its own user, and what is held for one is not another's.
        let builders = logins.at_warpgate(&both, builder(&both), now).unwrap();
        assert_eq!(builders.user.as_str(), BUILDER);
        assert_eq!(builders.key, Err(NoKey::NotYet));

        // The policy gives more by now: the roles are the ones it gives now, each with
        // its end, and there is no key until a round has come to the user.
        let until = "2026-11-19T11:00:00Z";
        let more = with_db_until(until);
        let with_more = logins.at_warpgate(&more, dev(&more), now).unwrap();
        assert_eq!(with_more.roles, given(&more, NOW));
        let ends: Vec<Option<Timestamp>> = with_more.roles.values().copied().collect();
        assert_eq!(ends, [Some(at(until)), None]);
        assert_eq!(with_more.key, Err(NoKey::NotYet));
        // A role that has run out is not one the environment has any more.
        let later = logins.at_warpgate(&more, dev(&more), at("2026-11-19T11:30:00Z"));
        assert_eq!(later.unwrap().roles, roles);

        // Kept without a role Warpgate has none called as: the key, and which role that
        // is, for as long as it is the environment's.
        holding_without(&keys, DEV, Some(&given(&more, NOW)), &["DB Admins"]);
        let lacking = logins.at_warpgate(&more, dev(&more), now).unwrap();
        let usable = lacking.key.unwrap();
        assert_eq!(usable.public_key, line);
        let missing: Vec<&str> = usable.missing.iter().map(WarpgateRole::as_str).collect();
        assert_eq!(missing, ["DB Admins"]);
        let later = logins.at_warpgate(&more, dev(&more), at("2026-11-19T11:30:00Z"));
        assert_eq!(later.unwrap().key.unwrap().missing, []);
        holding(&keys, DEV, Some(&roles));

        // What the rounds know to be in the way is said where there is no key: of all
        // users where the last round was not gone through, and else of this one.
        let token = NoKey::Unfit(crate::warpgate::Unfit::Token);
        hindering(&keys, DEV, None, Some(NoKey::NameTaken));
        assert_eq!(
            logins.at_warpgate(&more, dev(&more), now).unwrap().key,
            Err(NoKey::NameTaken)
        );
        let builders = logins.at_warpgate(&both, builder(&both), now).unwrap();
        assert_eq!(builders.key, Err(NoKey::NotYet));
        hindering(&keys, DEV, Some(token.clone()), Some(NoKey::NameTaken));
        assert_eq!(
            logins.at_warpgate(&more, dev(&more), now).unwrap().key,
            Err(token.clone())
        );
        let builders = logins.at_warpgate(&both, builder(&both), now).unwrap();
        assert_eq!(builders.key, Err(token));
        // While the key is one to log in with, nothing is in the way, whatever was said.
        assert_eq!(
            logins.at_warpgate(&both, dev(&both), now),
            having(Ok(&line))
        );
        hindering(&keys, DEV, None, None);

        // What its roles reach, as the rounds were last told, with or without a key to log
        // in with: by the role, for the roles it holds and something is known of.
        let targets = |told: Option<AtWarpgate>| -> Vec<(String, Vec<String>)> {
            let names = |reached: Vec<Reached>| reached.into_iter().map(|target| target.name);
            let of = |(role, reached): (WarpgateRole, Vec<Reached>)| {
                (role.as_str().to_owned(), names(reached).collect())
            };
            told.unwrap().reached.into_iter().map(of).collect()
        };
        reaching(&keys, "staging", Some(&[("web-1", "the front")]));
        reaching(&keys, "DB Admins", Some(&[("db-1", ""), ("db-2", "")]));
        reaching(&keys, "other", Some(&[("elsewhere", "")]));
        let web = ("staging".to_owned(), vec!["web-1".to_owned()]);
        let dbs = (
            "DB Admins".to_owned(),
            vec!["db-1".to_owned(), "db-2".to_owned()],
        );
        assert_eq!(
            targets(logins.at_warpgate(&both, dev(&both), now)),
            std::slice::from_ref(&web)
        );
        let told = logins.at_warpgate(&both, dev(&both), now).unwrap();
        assert_eq!(
            told.reached.values().next().unwrap()[0].description,
            "the front"
        );
        assert_eq!(
            targets(logins.at_warpgate(&more, dev(&more), now)),
            [dbs, web.clone()]
        );
        // A role that has run out is no longer the environment's, and neither is what it
        // reaches; and of a role nothing is known of, nothing is said.
        let later = at("2026-11-19T11:30:00Z");
        assert_eq!(targets(logins.at_warpgate(&more, dev(&more), later)), [web]);
        reaching(&keys, "staging", None);
        assert_eq!(targets(logins.at_warpgate(&both, dev(&both), now)), []);

        // No role: the user it would be, and nothing else, whatever ProxyBox still holds.
        reaching(&keys, "staging", Some(&[("web-1", "the front")]));
        let none = policy(&[], &["staging"]);
        assert_eq!(
            logins.at_warpgate(&none, dev(&none), now),
            Some(AtWarpgate {
                user: user(),
                roles: BTreeMap::new(),
                key: Err(NoKey::NoRole),
                reached: BTreeMap::new(),
            })
        );
    }
}
