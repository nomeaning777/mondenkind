//! The access decision shared by every network component: which environment is asking, and does
//! the policy let it reach the name.

use std::net::IpAddr;

use jiff::Timestamp;
use mondenkind_core::{
    AccessMode, Decision, DenyReason, DomainError, DomainName, EnvironmentId, Grant,
};

pub use crate::state::SharedPolicy;

/// Why access was denied. Every variant is a policy refusal, not a failure.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AccessDenied {
    #[error("unknown environment")]
    UnknownEnvironment,
    #[error("malformed name: {0}")]
    MalformedName(#[source] DomainError),
    #[error("no matching grant")]
    NoMatchingGrant,
    /// The address belongs to another environment than the one the connection was made
    /// for: it passed to it since.
    #[error("the address is another environment's than the connection's")]
    AnotherEnvironment,
}

/// A granted access: the environment that asked and the grant that allowed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access {
    pub environment: EnvironmentId,
    pub name: DomainName,
    pub grant: Grant,
}

/// Decides whether the environment at `peer` may reach `name` now.
///
/// `name` is taken as written on the wire; it is normalized here.
pub fn authorize(policy: &SharedPolicy, peer: IpAddr, name: &str) -> Result<Access, AccessDenied> {
    let name = DomainName::parse(name).map_err(AccessDenied::MalformedName)?;
    let policy = policy
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let environment = policy
        .identify(peer)
        .ok_or(AccessDenied::UnknownEnvironment)?;
    match policy.check_domain(&environment.id, &name, Timestamp::now()) {
        Decision::Allow(grant) => Ok(Access {
            environment: environment.id.clone(),
            name,
            grant,
        }),
        Decision::Deny(DenyReason::UnknownEnvironment) => Err(AccessDenied::UnknownEnvironment),
        Decision::Deny(DenyReason::NoMatchingGrant) => Err(AccessDenied::NoMatchingGrant),
    }
}

/// How a connection from `peer` to `name` is to be handled: passed through, or intercepted
/// and checked per request.
pub enum ConnectionMode {
    Tunnel(Access),
    Intercept(Access),
}

/// Decides whether, and how, the environment at `peer` may connect to `name` over HTTP(S).
pub fn authorize_connection(
    policy: &SharedPolicy,
    peer: IpAddr,
    name: &str,
) -> Result<ConnectionMode, AccessDenied> {
    let name = DomainName::parse(name).map_err(AccessDenied::MalformedName)?;
    let policy = policy
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let environment = policy
        .identify(peer)
        .ok_or(AccessDenied::UnknownEnvironment)?;
    let access = |grant| Access {
        environment: environment.id.clone(),
        name: name.clone(),
        grant,
    };
    match policy.access_mode(&environment.id, &name, Timestamp::now()) {
        AccessMode::Tunnel(grant) => Ok(ConnectionMode::Tunnel(access(grant))),
        AccessMode::Intercept(grant) => Ok(ConnectionMode::Intercept(access(grant))),
        AccessMode::Deny(DenyReason::UnknownEnvironment) => Err(AccessDenied::UnknownEnvironment),
        AccessMode::Deny(DenyReason::NoMatchingGrant) => Err(AccessDenied::NoMatchingGrant),
    }
}

/// Whether some `tcp` grant of `environment` names `name`, on any port.
pub fn tcp_covers(policy: &SharedPolicy, environment: &EnvironmentId, name: &DomainName) -> bool {
    policy
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .tcp_covers(environment, name, Timestamp::now())
}

/// Decides whether the environment at `peer` may open a raw TCP connection to `name` on
/// `port`: a `tcp` grant must cover both. HTTP(S) grants do not count here.
pub fn authorize_tcp(
    policy: &SharedPolicy,
    peer: IpAddr,
    name: &str,
    port: u16,
) -> Result<Access, AccessDenied> {
    let name = DomainName::parse(name).map_err(AccessDenied::MalformedName)?;
    let policy = policy
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let environment = policy
        .identify(peer)
        .ok_or(AccessDenied::UnknownEnvironment)?;
    match policy.tcp_decision(&environment.id, &name, port, Timestamp::now()) {
        Decision::Allow(grant) => Ok(Access {
            environment: environment.id.clone(),
            name,
            grant,
        }),
        Decision::Deny(DenyReason::UnknownEnvironment) => Err(AccessDenied::UnknownEnvironment),
        Decision::Deny(DenyReason::NoMatchingGrant) => Err(AccessDenied::NoMatchingGrant),
    }
}

/// Decides whether the environment at `peer` may send a `method` request for `path` to `name`,
/// a host it was allowed to connect to. When the connection was made for an environment,
/// `connection_of`, the one at `peer` must still be that one, as the policy stands when the
/// request is decided.
pub fn authorize_request(
    policy: &SharedPolicy,
    peer: IpAddr,
    connection_of: Option<&EnvironmentId>,
    name: &str,
    method: &str,
    path: &str,
) -> Result<Access, AccessDenied> {
    let name = DomainName::parse(name).map_err(AccessDenied::MalformedName)?;
    let policy = policy
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let environment = policy
        .identify(peer)
        .ok_or(AccessDenied::UnknownEnvironment)?;
    if connection_of.is_some_and(|connection_of| *connection_of != environment.id) {
        return Err(AccessDenied::AnotherEnvironment);
    }
    match policy.check_request(&environment.id, &name, method, path, Timestamp::now()) {
        Decision::Allow(grant) => Ok(Access {
            environment: environment.id.clone(),
            name,
            grant,
        }),
        Decision::Deny(DenyReason::UnknownEnvironment) => Err(AccessDenied::UnknownEnvironment),
        Decision::Deny(DenyReason::NoMatchingGrant) => Err(AccessDenied::NoMatchingGrant),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use mondenkind_core::{
        Attachment, DomainMatcher, HttpAccess, IsolatedEnvironment, Permission, PermissionSet,
        PermissionSetId, Policy, Principal, Provenance, UserId,
    };

    use super::*;
    use crate::state::{shared_in_memory, shared_in_memory_with};

    pub(crate) const DEV_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);
    pub(crate) const STRANGER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 6);

    /// Environment `dev` at 10.0.0.5 owned by alice, who may reach `*.example.com` and send
    /// `GET` requests under `/v1/` to `api.example.org`.
    pub(crate) fn policy() -> SharedPolicy {
        shared_in_memory(dev_policy())
    }

    /// The same, with a tailnet node for `dev` in its definitions, hostname `dev`.
    pub(crate) fn policy_with_dev_node() -> SharedPolicy {
        let definitions = mondenkind_store::Definitions {
            nodes: BTreeMap::from([(
                EnvironmentId::new("dev").unwrap(),
                mondenkind_store::NodeSpec {
                    hostname: "dev".to_owned(),
                    forwards: Vec::new(),
                    tags: Default::default(),
                },
            )]),
            ..Default::default()
        };
        shared_in_memory_with(dev_policy(), definitions)
    }

    /// The same, with `dev` going out through egress `named`, as its definition's `egress`
    /// says, when one is named; the sets `egress-jp` and `egress-vultr-sgp` give the
    /// egresses `jp` and `vultr-sgp`, of which alice holds those `held` names, and may ask
    /// for the other.
    pub(crate) fn policy_going_out(named: Option<&str>, held: &[&str]) -> SharedPolicy {
        policy_going_out_with_node(named, held, false)
    }

    /// The same, with a tailnet node for `dev`, hostname `dev`, when `node` says so.
    pub(crate) fn policy_going_out_with_node(
        named: Option<&str>,
        held: &[&str],
        node: bool,
    ) -> SharedPolicy {
        let egress = |name: &str| mondenkind_core::EgressName::new(name).unwrap();
        let set = |name: &str| PermissionSetId::new(format!("egress-{name}")).unwrap();
        let sets = ["jp", "vultr-sgp"]
            .map(|name| PermissionSet::new(set(name), vec![Permission::Egress(egress(name))]));
        let (granted, requestable): (Vec<_>, Vec<_>) = ["jp", "vultr-sgp"]
            .into_iter()
            .partition(|name| held.contains(name));
        let policy = dev_policy_with(
            sets.to_vec(),
            granted.into_iter().map(set).collect(),
            requestable.into_iter().map(set).collect(),
        );
        let definitions = mondenkind_store::Definitions {
            egress: named
                .map(|name| (EnvironmentId::new("dev").unwrap(), egress(name)))
                .into_iter()
                .collect(),
            nodes: node
                .then(|| {
                    (
                        EnvironmentId::new("dev").unwrap(),
                        mondenkind_store::NodeSpec {
                            hostname: "dev".to_owned(),
                            forwards: Vec::new(),
                            tags: Default::default(),
                        },
                    )
                })
                .into_iter()
                .collect(),
            ..Default::default()
        };
        shared_in_memory_with(policy, definitions)
    }

    fn dev_policy() -> Policy {
        dev_policy_with(Vec::new(), Vec::new(), Vec::new())
    }

    /// `dev`'s policy, with more sets, of which alice holds `granted` and may ask for
    /// `requestable`.
    fn dev_policy_with(
        sets: Vec<PermissionSet>,
        granted: Vec<PermissionSetId>,
        requestable: Vec<PermissionSetId>,
    ) -> Policy {
        let alice = Principal::User(UserId::new("alice").unwrap());
        let web = PermissionSet::new(
            PermissionSetId::new("web").unwrap(),
            vec![Permission::domain(DomainMatcher::Suffix(
                DomainName::parse("example.com").unwrap(),
            ))],
        );
        let api = PermissionSet::new(
            PermissionSetId::new("api").unwrap(),
            vec![Permission::Http(
                HttpAccess::from_parts(
                    "api.example.org",
                    Some(&["GET".to_owned()]),
                    Some(&["/v1/**".to_owned()]),
                )
                .unwrap(),
            )],
        );
        // Raw TCP: the database's port, and 443 of a host no HTTP grant covers.
        let db = PermissionSet::new(
            PermissionSetId::new("db").unwrap(),
            vec![Permission::Tcp(
                mondenkind_core::TcpAccess::from_parts(
                    "db.example.net",
                    &["5432".to_owned(), "443".to_owned()],
                )
                .unwrap(),
            )],
        );
        let mut dev = IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), alice.clone());
        dev.addresses
            .insert(format!("{DEV_IP}/32").parse().unwrap());
        Policy::new(
            [web, api, db].into_iter().chain(sets).collect(),
            BTreeMap::from([(
                alice,
                Attachment {
                    granted: [
                        PermissionSetId::new("web").unwrap(),
                        PermissionSetId::new("api").unwrap(),
                        PermissionSetId::new("db").unwrap(),
                    ]
                    .into_iter()
                    .chain(granted)
                    .collect(),
                    requestable,
                    selectable: Vec::new(),
                },
            )]),
            vec![dev],
        )
        .unwrap()
    }

    pub(crate) const HERMES_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 1);
    pub(crate) const WRITER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 2);
    pub(crate) const RESEARCHER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 11);
    pub(crate) const LIBRARIAN_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 12);
    pub(crate) const WIDE_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 1, 66);

    /// Environments that reach one another.
    ///
    /// - `hermes` (group hermes) reaches every environment of group research on 9900.
    /// - `writer` (alice's) reaches the one called `researcher`, of group research, on 80,
    ///   443 and 9900 to 9902.
    /// - `researcher` is `owner`'s, if anyone's: it opens 9900, 9901 (which leads to 8080
    ///   inside), 80 (to 8000) and 443 (to 8443).
    /// - `librarian` (group research) opens 9900.
    /// - `wide` (mallory's) holds the widest grants there are for hosts, every name over
    ///   HTTP(S) and over raw TCP on every port, and none for environments.
    pub(crate) fn agents(owner: Option<&str>) -> SharedPolicy {
        let principal = |text: &str| text.parse::<Principal>().unwrap();
        let strings = |parts: &[&str]| parts.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
        let reaching = |environment: Option<&str>, ports: &[&str]| {
            Permission::Environment(
                mondenkind_core::EnvironmentAccess::from_parts(
                    "group:research",
                    environment,
                    &strings(ports),
                )
                .unwrap(),
            )
        };
        let set = |name: &str, permissions| {
            PermissionSet::new(PermissionSetId::new(name).unwrap(), permissions)
        };
        let serving = |name: &str, owner: &str, address: Ipv4Addr, ports: &[(u16, u16)]| {
            let mut environment =
                IsolatedEnvironment::new(EnvironmentId::new(name).unwrap(), principal(owner));
            environment
                .addresses
                .insert(format!("{address}/32").parse().unwrap());
            environment.serve = ports
                .iter()
                .map(|(port, inside)| (*port, std::net::SocketAddr::from((address, *inside))))
                .collect();
            environment
        };
        let granted = |sets: &[&str]| Attachment {
            granted: sets
                .iter()
                .map(|s| PermissionSetId::new(*s).unwrap())
                .collect(),
            requestable: Vec::new(),
            selectable: Vec::new(),
        };
        let mut environments = vec![
            serving("hermes", "group:hermes", HERMES_IP, &[]),
            serving("writer", "user:alice", WRITER_IP, &[]),
            serving("librarian", "group:research", LIBRARIAN_IP, &[(9900, 9900)]),
            serving("wide", "user:mallory", WIDE_IP, &[]),
        ];
        if let Some(owner) = owner {
            environments.push(serving(
                "researcher",
                owner,
                RESEARCHER_IP,
                &[(9900, 9900), (9901, 8080), (80, 8000), (443, 8443)],
            ));
        }
        let policy = Policy::new(
            vec![
                set("ask-research", vec![reaching(None, &["9900"])]),
                set(
                    "ask-researcher",
                    vec![reaching(Some("researcher"), &["80", "443", "9900-9902"])],
                ),
                set(
                    "everything",
                    vec![
                        Permission::domain("regex:.*".parse().unwrap()),
                        Permission::Tcp(
                            mondenkind_core::TcpAccess::from_parts(
                                "regex:.*",
                                &strings(&["1-65535"]),
                            )
                            .unwrap(),
                        ),
                    ],
                ),
            ],
            BTreeMap::from([
                (principal("group:hermes"), granted(&["ask-research"])),
                (principal("user:alice"), granted(&["ask-researcher"])),
                (principal("user:mallory"), granted(&["everything"])),
                (principal("group:research"), Attachment::default()),
                (principal("group:writers"), Attachment::default()),
            ]),
            environments,
        )
        .unwrap();
        shared_in_memory(policy)
    }

    pub(crate) const HOLDER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 1);
    pub(crate) const IDLE_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
    pub(crate) const BASTION: &str = "warpgate.example.com";
    pub(crate) const BASTION_PORT: u16 = 2222;

    /// Two environments and a Warpgate bastion at `warpgate.example.com:2222`.
    ///
    /// - `holder` (alice's) holds a role there, by the set `hosts`.
    /// - `idle` (bob's) holds none, and reaches the bastion's host over HTTP(S), by the set
    ///   `console`.
    ///
    /// The policy is told where the bastion is, or, where `told` is not so, is not.
    pub(crate) fn with_bastion(told: bool) -> SharedPolicy {
        let principal = |text: &str| text.parse::<Principal>().unwrap();
        let set = |name: &str, permission| {
            PermissionSet::new(PermissionSetId::new(name).unwrap(), vec![permission])
        };
        let environment = |name: &str, owner: &str, address: Ipv4Addr| {
            let mut environment =
                IsolatedEnvironment::new(EnvironmentId::new(name).unwrap(), principal(owner));
            environment
                .addresses
                .insert(format!("{address}/32").parse().unwrap());
            environment
        };
        let granted = |name: &str| Attachment {
            granted: vec![PermissionSetId::new(name).unwrap()],
            requestable: Vec::new(),
            selectable: Vec::new(),
        };
        let role = mondenkind_core::WarpgateRole::new("staging").unwrap();
        let host = DomainName::parse(BASTION).unwrap();
        let mut policy = Policy::new(
            vec![
                set("hosts", Permission::Warpgate(role)),
                set(
                    "console",
                    Permission::domain(DomainMatcher::Exact(host.clone())),
                ),
            ],
            BTreeMap::from([
                (principal("user:alice"), granted("hosts")),
                (principal("user:bob"), granted("console")),
            ]),
            vec![
                environment("holder", "user:alice", HOLDER_IP),
                environment("idle", "user:bob", IDLE_IP),
            ],
        )
        .unwrap();
        if told {
            let bastion = mondenkind_core::BastionAddress::new(host, BASTION_PORT);
            policy.set_bastion(Some(bastion));
        }
        shared_in_memory(policy)
    }

    #[test]
    fn a_role_at_the_bastion_reaches_it_where_the_policy_was_told_it_is() {
        let policy = with_bastion(true);
        // The environment that holds a role: its name is looked up, as one reached over
        // raw TCP, and the port it takes logins on is connected to. The grant that says
        // so is the one that gives the role.
        let looked_up = authorize(&policy, HOLDER_IP.into(), "Warpgate.Example.com").unwrap();
        assert_eq!(looked_up.environment.as_str(), "holder");
        assert_eq!(looked_up.name.as_str(), BASTION);
        let holder = looked_up.environment;
        assert!(tcp_covers(&policy, &holder, &looked_up.name));
        let connected = authorize_tcp(&policy, HOLDER_IP.into(), BASTION, BASTION_PORT).unwrap();
        assert!(matches!(
            connected.grant.provenance,
            Provenance::Static { ref permission_set, .. } if permission_set.as_str() == "hosts"
        ));
        // Another port of it takes a grant for the host, and so does HTTP(S) to it.
        for port in [22, 443] {
            assert_eq!(
                authorize_tcp(&policy, HOLDER_IP.into(), BASTION, port).err(),
                Some(AccessDenied::NoMatchingGrant),
                "{port}"
            );
        }
        assert_eq!(
            authorize_connection(&policy, HOLDER_IP.into(), BASTION).err(),
            Some(AccessDenied::NoMatchingGrant)
        );

        // The environment that holds none reaches what its own grant says, the host over
        // HTTP(S), and not the port the bastion takes logins on.
        let idle = authorize(&policy, IDLE_IP.into(), BASTION).unwrap();
        assert!(!tcp_covers(&policy, &idle.environment, &idle.name));
        assert_eq!(
            authorize_tcp(&policy, IDLE_IP.into(), BASTION, BASTION_PORT).err(),
            Some(AccessDenied::NoMatchingGrant)
        );
        assert!(matches!(
            authorize_connection(&policy, IDLE_IP.into(), BASTION),
            Ok(ConnectionMode::Tunnel(_))
        ));

        // Where the policy was not told where the bastion is, a role reaches nothing.
        let untold = with_bastion(false);
        assert_eq!(
            authorize(&untold, HOLDER_IP.into(), BASTION).err(),
            Some(AccessDenied::NoMatchingGrant)
        );
        assert!(!tcp_covers(&untold, &holder, &idle.name));
        assert_eq!(
            authorize_tcp(&untold, HOLDER_IP.into(), BASTION, BASTION_PORT).err(),
            Some(AccessDenied::NoMatchingGrant)
        );
    }

    #[test]
    fn these_checks_know_nothing_of_the_environments_names() {
        // What `wide` holds lets it resolve and reach any name as a host, an environment's
        // name among them as far as these checks go: that such a name is never taken for a
        // host is the business of whoever asks them (the DNS and the connect handler).
        let policy = agents(Some("group:research"));
        let name = "researcher.env.mondenkind.internal";
        assert!(authorize(&policy, WIDE_IP.into(), name).is_ok());
        assert!(authorize_tcp(&policy, WIDE_IP.into(), name, 9900).is_ok());
        // An access to environments, for its part, covers no name at all.
        for peer in [HERMES_IP, WRITER_IP] {
            assert_eq!(
                authorize(&policy, peer.into(), name).err(),
                Some(AccessDenied::NoMatchingGrant)
            );
            assert_eq!(
                authorize_tcp(&policy, peer.into(), name, 9900).err(),
                Some(AccessDenied::NoMatchingGrant)
            );
        }
    }

    #[test]
    fn raw_tcp_takes_a_grant_for_the_host_and_the_port() {
        let policy = policy();
        let allowed = authorize_tcp(&policy, DEV_IP.into(), "DB.example.net", 5432).unwrap();
        assert_eq!(allowed.name.to_string(), "db.example.net");
        assert!(matches!(
            allowed.grant.provenance,
            Provenance::Static { ref permission_set, .. } if permission_set.as_str() == "db"
        ));
        assert_eq!(
            authorize_tcp(&policy, DEV_IP.into(), "db.example.net", 22).err(),
            Some(AccessDenied::NoMatchingGrant)
        );
        // HTTP grants are not TCP grants: www.example.com is reachable over HTTP(S) only.
        assert_eq!(
            authorize_tcp(&policy, DEV_IP.into(), "www.example.com", 5432).err(),
            Some(AccessDenied::NoMatchingGrant)
        );
        assert_eq!(
            authorize_tcp(&policy, STRANGER_IP.into(), "db.example.net", 5432).err(),
            Some(AccessDenied::UnknownEnvironment)
        );
        // A TCP grant resolves its names, like any grant that reaches a host.
        assert!(authorize(&policy, DEV_IP.into(), "db.example.net").is_ok());
    }

    #[test]
    fn limited_hosts_are_intercepted_and_their_requests_checked() {
        let policy = policy();
        assert!(matches!(
            authorize_connection(&policy, DEV_IP.into(), "www.example.com"),
            Ok(ConnectionMode::Tunnel(_))
        ));
        assert!(matches!(
            authorize_connection(&policy, DEV_IP.into(), "API.example.org"),
            Ok(ConnectionMode::Intercept(_))
        ));
        assert_eq!(
            authorize_connection(&policy, DEV_IP.into(), "example.org").err(),
            Some(AccessDenied::NoMatchingGrant)
        );

        let allowed = authorize_request(
            &policy,
            DEV_IP.into(),
            None,
            "api.example.org",
            "GET",
            "/v1/items",
        )
        .unwrap();
        assert!(matches!(
            allowed.grant.provenance,
            Provenance::Static { ref permission_set, .. } if permission_set.as_str() == "api"
        ));
        for (method, path) in [("POST", "/v1/items"), ("GET", "/v2/items"), ("GET", "/")] {
            assert_eq!(
                authorize_request(
                    &policy,
                    DEV_IP.into(),
                    None,
                    "api.example.org",
                    method,
                    path
                )
                .err(),
                Some(AccessDenied::NoMatchingGrant),
                "{method} {path}"
            );
        }
        // An unrestricted grant allows every request.
        assert!(
            authorize_request(
                &policy,
                DEV_IP.into(),
                None,
                "www.example.com",
                "DELETE",
                "/x"
            )
            .is_ok()
        );
        assert_eq!(
            authorize_request(
                &policy,
                STRANGER_IP.into(),
                None,
                "api.example.org",
                "GET",
                "/v1/x"
            )
            .err(),
            Some(AccessDenied::UnknownEnvironment)
        );
        // On a connection made for an environment, the address must still be that one's.
        let dev = EnvironmentId::new("dev").unwrap();
        let other = EnvironmentId::new("other").unwrap();
        assert!(
            authorize_request(
                &policy,
                DEV_IP.into(),
                Some(&dev),
                "api.example.org",
                "GET",
                "/v1/items"
            )
            .is_ok()
        );
        assert_eq!(
            authorize_request(
                &policy,
                DEV_IP.into(),
                Some(&other),
                "api.example.org",
                "GET",
                "/v1/items"
            )
            .err(),
            Some(AccessDenied::AnotherEnvironment)
        );
    }

    #[test]
    fn allowed_access_names_the_environment_and_grant() {
        let access = authorize(&policy(), DEV_IP.into(), "WWW.example.com.").unwrap();
        assert_eq!(access.environment.as_str(), "dev");
        assert_eq!(access.name.as_str(), "www.example.com");
        assert!(matches!(
            access.grant.provenance,
            Provenance::Static { ref permission_set, .. } if permission_set.as_str() == "web"
        ));
    }

    #[test]
    fn denials_are_distinguished() {
        let policy = policy();
        assert_eq!(
            authorize(&policy, STRANGER_IP.into(), "www.example.com"),
            Err(AccessDenied::UnknownEnvironment)
        );
        assert_eq!(
            authorize(&policy, DEV_IP.into(), "example.org"),
            Err(AccessDenied::NoMatchingGrant)
        );
        assert!(matches!(
            authorize(&policy, DEV_IP.into(), "."),
            Err(AccessDenied::MalformedName(_))
        ));
    }

    #[test]
    fn a_poisoned_lock_is_still_readable() {
        let policy = policy();
        let poison = policy.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poison.write().unwrap();
            panic!("poison the lock");
        })
        .join();
        assert!(authorize(&policy, DEV_IP.into(), "example.com").is_ok());
    }
}
