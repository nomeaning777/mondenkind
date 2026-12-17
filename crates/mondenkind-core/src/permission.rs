//! Permissions: what an environment is allowed to do.

use std::fmt;

use crate::CloudSqlInstance;
use crate::{
    DomainMatcher, DomainName, EgressName, EnvironmentAccess, GcpRole, HttpAccess, Injection,
    JwtAccess, McpAccess, Scope, SecretRef, TcpAccess, WarpgateRole, display_scope,
};

/// One rule allowing something. mondenkind denies everything that no permission allows.
///
/// The enum is deliberately exhaustive: adding a kind must be a compile error in every component
/// that evaluates permissions, so that each one decides how the new kind applies to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Permission {
    /// Resolve the matching hosts and reach them over HTTP(S), within the access's limits.
    Http(HttpAccess),
    /// Use one secret, within `scope`; `inject` says where the proxy puts it into requests.
    /// Requests made from an environment never carry injections; only sets do.
    ///
    /// `ssh` says where the secret, an SSH key ProxyBox holds, may log in: ProxyBox signs
    /// such logins, and the servers are reached over raw TCP on their port. Only sets carry
    /// these too.
    Secret {
        secret: SecretRef,
        scope: Scope,
        inject: Vec<Injection>,
        ssh: Vec<crate::SshTarget>,
    },
    /// Call the tools of a relayed MCP server, within the access's limits.
    Mcp(McpAccess),
    /// Open raw TCP connections to the matching hosts, or to one address, on the listed
    /// ports; nothing inside is checked. On ports 80 and 443 the HTTP(S) rules come first
    /// wherever an `Http` grant covers the host.
    Tcp(TcpAccess),
    /// Take a role towards GCP: ProxyBox issues the environment tokens that carry it, and the
    /// workload identity pool decides what the role may do. Nothing is reached through it;
    /// the hosts are granted with [`Permission::GcpHost`].
    Gcp(GcpRole),
    /// Reach the matching hosts over HTTP(S) as Google's, with the credentials pinned: every
    /// request is looked at, and only credentials that came out of the environment's own GCP
    /// tokens are let through, so that the hosts cannot be used with credentials brought in
    /// from elsewhere. Wins over an unrestricted `Http` grant for the same host.
    GcpHost(DomainMatcher),
    /// Have ProxyBox sign tokens that say who the environment is, for one audience: a program
    /// inside that checks them (an MCP server with authentication of its own, say). Nothing
    /// is reached through it; the hosts are granted as any other.
    Jwt(JwtAccess),
    /// Connect to the ports other environments open: every environment of an owner, or one
    /// of them, by the name the proxy gives it. The bytes pass through unchecked, as for raw
    /// TCP. Only sets carry this: an environment does not ask for it by itself.
    Environment(EnvironmentAccess),
    /// Hold a role at the Warpgate bastion: ProxyBox keeps a user there for the environment
    /// and gives it the role, and Warpgate's administrators decide which targets the role
    /// reaches. Where the bastion is, is not a set's to say, so the permission names no
    /// host by itself: the policy is told where it is, and whoever holds a role reaches it
    /// there, to log in ([`crate::Policy::set_bastion`]). Only sets carry this: an
    /// environment does not ask for a role by itself.
    Warpgate(WarpgateRole),
    /// Go out to the internet through an egress, a Tailscale exit node that ProxyBox's
    /// configuration declares: when the environment's definition makes it the environment's
    /// way out, or a connection asks for it. It reaches no host by itself; which hosts a
    /// connection may reach is said by the other kinds, whichever way it goes out. Only sets
    /// carry this: an environment does not ask for it by itself.
    Egress(EgressName),
    /// Connect to a Cloud SQL instance through its connectors: to the server side proxy's
    /// port ([`crate::CLOUDSQL_SERVER_PORT`]) of the addresses the Admin API gives for the
    /// instance, which ProxyBox learns by watching that API on hosts that pin Google's
    /// credentials. Nothing inside is checked: the connection is TLS with a certificate
    /// the Admin API made for the caller, and IAM decides who logs in as whom.
    CloudSql(CloudSqlInstance),
}

impl Permission {
    /// Unrestricted HTTP(S) access to the hosts `domain` matches: the common case, written
    /// `domains = [...]` in definitions.
    pub fn domain(domain: DomainMatcher) -> Self {
        Self::Http(HttpAccess::any(domain))
    }

    /// Whether this permission allows `name` to be resolved and reached.
    ///
    /// Every kind that implies network access to a name answers here, so that components which
    /// only see names, such as DNS, do not need to know about the other kinds.
    ///
    /// This is what the permission says by itself. A role at the bastion says nothing of
    /// where the bastion is, and what it reaches is the policy's to answer: whoever asks
    /// what a permission held reaches asks [`crate::Policy::covers_domain`], and likewise
    /// for raw TCP ([`crate::Policy::allows_tcp`], [`crate::Policy::covers_tcp_host`]).
    pub fn covers_domain(&self, name: &DomainName) -> bool {
        match self {
            Self::Http(access) => access.covers_host(name),
            Self::Tcp(access) => access.covers_host(name),
            Self::GcpHost(domain) => domain.matches(name),
            Self::Secret { ssh, .. } => ssh.iter().any(|target| target.host() == name),
            Self::Mcp(_) | Self::Gcp(_) | Self::Jwt(_) => false,
            // An environment's name is the proxy's to give, and is decided for the
            // environment it stands for (`Policy::environment_decision`), never as a domain.
            Self::Environment(_) => false,
            // Where the bastion is, is no set's to say: the policy answers for a role.
            Self::Warpgate(_) => false,
            // Which way a connection goes out is not what it may reach.
            Self::Egress(_) => false,
            // An instance is reached by its address, never by a name.
            Self::CloudSql(_) => false,
        }
    }

    /// The servers this permission lets an SSH key log in to, if it is a secret's.
    pub fn ssh(&self) -> &[crate::SshTarget] {
        match self {
            Self::Secret { ssh, .. } => ssh,
            Self::Http(_)
            | Self::Mcp(_)
            | Self::Tcp(_)
            | Self::Gcp(_)
            | Self::GcpHost(_)
            | Self::Jwt(_)
            | Self::Environment(_)
            | Self::Warpgate(_)
            | Self::Egress(_)
            | Self::CloudSql(_) => &[],
        }
    }

    /// Whether this permission lets a raw TCP connection to `name` on `port` through: a
    /// `tcp` rule, or the server of an SSH key.
    pub fn allows_tcp(&self, name: &DomainName, port: u16) -> bool {
        match self {
            Self::Tcp(access) => access.allows(name, port),
            Self::Secret { ssh, .. } => ssh.iter().any(|target| target.is_at(name, port)),
            Self::Http(_)
            | Self::Mcp(_)
            | Self::Gcp(_)
            | Self::GcpHost(_)
            | Self::Jwt(_)
            | Self::Environment(_)
            | Self::Warpgate(_)
            | Self::Egress(_)
            | Self::CloudSql(_) => false,
        }
    }

    /// Whether this permission names `name` for raw TCP, on whatever port.
    pub fn covers_tcp_host(&self, name: &DomainName) -> bool {
        match self {
            Self::Tcp(access) => access.covers_host(name),
            Self::Secret { ssh, .. } => ssh.iter().any(|target| target.host() == name),
            Self::Http(_)
            | Self::Mcp(_)
            | Self::Gcp(_)
            | Self::GcpHost(_)
            | Self::Jwt(_)
            | Self::Environment(_)
            | Self::Warpgate(_)
            | Self::Egress(_)
            | Self::CloudSql(_) => false,
        }
    }

    /// The HTTP access this permission grants, if it is one.
    pub fn http(&self) -> Option<&HttpAccess> {
        match self {
            Self::Http(access) => Some(access),
            Self::Secret { .. }
            | Self::Mcp(_)
            | Self::Tcp(_)
            | Self::Gcp(_)
            | Self::GcpHost(_)
            | Self::Jwt(_)
            | Self::Environment(_)
            | Self::Warpgate(_)
            | Self::Egress(_)
            | Self::CloudSql(_) => None,
        }
    }

    /// The secret this permission grants, if it is one.
    pub fn secret(&self) -> Option<(&SecretRef, &Scope)> {
        match self {
            Self::Http(_)
            | Self::Mcp(_)
            | Self::Tcp(_)
            | Self::Gcp(_)
            | Self::GcpHost(_)
            | Self::Jwt(_)
            | Self::Environment(_)
            | Self::Warpgate(_)
            | Self::Egress(_)
            | Self::CloudSql(_) => None,
            Self::Secret { secret, scope, .. } => Some((secret, scope)),
        }
    }

    /// Where this permission has the proxy put a credential into requests: a secret's value,
    /// or a token for a `jwt` audience; empty for anything else.
    pub fn injections(&self) -> &[Injection] {
        match self {
            Self::Http(_)
            | Self::Mcp(_)
            | Self::Tcp(_)
            | Self::Gcp(_)
            | Self::GcpHost(_)
            | Self::Environment(_)
            | Self::Warpgate(_)
            | Self::Egress(_)
            | Self::CloudSql(_) => &[],
            Self::Secret { inject, .. } => inject,
            Self::Jwt(access) => &access.inject,
        }
    }

    /// The MCP access this permission grants, if it is one.
    pub fn mcp(&self) -> Option<&McpAccess> {
        match self {
            Self::Mcp(access) => Some(access),
            Self::Http(_)
            | Self::Secret { .. }
            | Self::Tcp(_)
            | Self::Gcp(_)
            | Self::GcpHost(_)
            | Self::Jwt(_)
            | Self::Environment(_)
            | Self::Warpgate(_)
            | Self::Egress(_)
            | Self::CloudSql(_) => None,
        }
    }

    /// The raw TCP access this permission grants, if it is one.
    pub fn tcp(&self) -> Option<&TcpAccess> {
        match self {
            Self::Tcp(access) => Some(access),
            Self::Http(_)
            | Self::Secret { .. }
            | Self::Mcp(_)
            | Self::Gcp(_)
            | Self::GcpHost(_)
            | Self::Jwt(_)
            | Self::Environment(_)
            | Self::Warpgate(_)
            | Self::Egress(_)
            | Self::CloudSql(_) => None,
        }
    }

    /// The GCP role this permission grants, if it is one.
    pub fn gcp(&self) -> Option<&GcpRole> {
        match self {
            Self::Gcp(role) => Some(role),
            Self::Http(_)
            | Self::Secret { .. }
            | Self::Mcp(_)
            | Self::Tcp(_)
            | Self::GcpHost(_)
            | Self::Jwt(_)
            | Self::Environment(_)
            | Self::Warpgate(_)
            | Self::Egress(_)
            | Self::CloudSql(_) => None,
        }
    }

    /// The hosts this permission pins Google's credentials on, if it is one.
    pub fn gcp_host(&self) -> Option<&DomainMatcher> {
        match self {
            Self::GcpHost(domain) => Some(domain),
            Self::Http(_)
            | Self::Secret { .. }
            | Self::Mcp(_)
            | Self::Tcp(_)
            | Self::Gcp(_)
            | Self::Jwt(_)
            | Self::Environment(_)
            | Self::Warpgate(_)
            | Self::Egress(_)
            | Self::CloudSql(_) => None,
        }
    }

    /// The tokens this permission has ProxyBox sign, if it is one.
    pub fn jwt(&self) -> Option<&JwtAccess> {
        match self {
            Self::Jwt(access) => Some(access),
            Self::Http(_)
            | Self::Secret { .. }
            | Self::Mcp(_)
            | Self::Tcp(_)
            | Self::Gcp(_)
            | Self::GcpHost(_)
            | Self::Environment(_)
            | Self::Warpgate(_)
            | Self::Egress(_)
            | Self::CloudSql(_) => None,
        }
    }

    /// The access to other environments this permission grants, if it is one.
    pub fn environment(&self) -> Option<&EnvironmentAccess> {
        match self {
            Self::Environment(access) => Some(access),
            Self::Http(_)
            | Self::Secret { .. }
            | Self::Mcp(_)
            | Self::Tcp(_)
            | Self::Gcp(_)
            | Self::GcpHost(_)
            | Self::Jwt(_)
            | Self::Warpgate(_)
            | Self::Egress(_)
            | Self::CloudSql(_) => None,
        }
    }

    /// The role at Warpgate this permission gives, if it is one.
    pub fn warpgate(&self) -> Option<&WarpgateRole> {
        match self {
            Self::Warpgate(role) => Some(role),
            Self::Http(_)
            | Self::Secret { .. }
            | Self::Mcp(_)
            | Self::Tcp(_)
            | Self::Gcp(_)
            | Self::GcpHost(_)
            | Self::Jwt(_)
            | Self::Environment(_)
            | Self::Egress(_)
            | Self::CloudSql(_) => None,
        }
    }

    /// The egress this permission lets the environment go out through, if it is one.
    pub fn egress(&self) -> Option<&EgressName> {
        match self {
            Self::Egress(name) => Some(name),
            Self::Http(_)
            | Self::Secret { .. }
            | Self::Mcp(_)
            | Self::Tcp(_)
            | Self::Gcp(_)
            | Self::GcpHost(_)
            | Self::Jwt(_)
            | Self::Environment(_)
            | Self::Warpgate(_)
            | Self::CloudSql(_) => None,
        }
    }

    /// The Cloud SQL instance this permission lets connections to, if it is one.
    pub fn cloudsql(&self) -> Option<&CloudSqlInstance> {
        match self {
            Self::CloudSql(instance) => Some(instance),
            Self::Http(_)
            | Self::Secret { .. }
            | Self::Mcp(_)
            | Self::Tcp(_)
            | Self::Gcp(_)
            | Self::GcpHost(_)
            | Self::Jwt(_)
            | Self::Environment(_)
            | Self::Warpgate(_)
            | Self::Egress(_) => None,
        }
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(access) => write!(f, "{access}"),
            Self::Mcp(access) => write!(f, "{access}"),
            Self::Tcp(access) => write!(f, "{access}"),
            Self::Gcp(role) => write!(f, "gcp {role}"),
            Self::GcpHost(domain) => write!(f, "gcp host {domain}"),
            Self::Jwt(access) => write!(f, "{access}"),
            Self::Environment(access) => write!(f, "{access}"),
            // In quotes: the name is Warpgate's administrators', and may have spaces in it.
            Self::Warpgate(role) => write!(f, "warpgate role {:?}", role.as_str()),
            Self::Egress(name) => write!(f, "egress {name}"),
            Self::CloudSql(instance) => write!(f, "cloudsql {instance}"),
            Self::Secret {
                secret,
                scope,
                inject,
                ssh,
            } => {
                write!(f, "secret {secret}")?;
                if !scope.is_empty() {
                    write!(f, " {}", display_scope(scope))?;
                }
                if !inject.is_empty() {
                    let targets: Vec<String> = inject.iter().map(|i| i.to_string()).collect();
                    write!(f, " -> {}", targets.join(", "))?;
                }
                for target in ssh {
                    write!(f, " -> {target}")?;
                }
                Ok(())
            }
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
    fn domain_permission_covers_matching_names() {
        let permission = Permission::domain(DomainMatcher::Suffix(name("example.com")));
        assert!(permission.covers_domain(&name("example.com")));
        assert!(permission.covers_domain(&name("api.example.com")));
        assert!(!permission.covers_domain(&name("example.org")));
        assert!(permission.secret().is_none());
        assert!(permission.http().unwrap().is_unrestricted());
        assert_eq!(permission.to_string(), "domain *.example.com");
    }

    #[test]
    fn secret_permission_covers_no_name_and_displays_its_scope() {
        let secret: SecretRef = "user:alice/github-app".parse().unwrap();
        let whole = Permission::Secret {
            secret: secret.clone(),
            scope: Scope::new(),
            inject: Vec::new(),
            ssh: Vec::new(),
        };
        assert!(!whole.covers_domain(&name("example.com")));
        assert_eq!(whole.secret().unwrap().0, &secret);
        assert_eq!(whole.to_string(), "secret user:alice/github-app");
        let scoped = Permission::Secret {
            secret: secret.clone(),
            scope: Scope::from([("repositories".to_owned(), "nomeaning777/tot".to_owned())]),
            inject: Vec::new(),
            ssh: Vec::new(),
        };
        assert_eq!(
            scoped.to_string(),
            "secret user:alice/github-app {repositories=nomeaning777/tot}"
        );
        assert!(scoped.injections().is_empty());
        let injected = Permission::Secret {
            secret,
            scope: Scope::new(),
            inject: vec![
                Injection::from_parts("api.github.com", "Authorization", Some("Bearer {value}"))
                    .unwrap(),
                Injection::from_parts("github.com", "Authorization", None).unwrap(),
            ],
            ssh: Vec::new(),
        };
        assert_eq!(
            injected.to_string(),
            "secret user:alice/github-app -> api.github.com Authorization, github.com Authorization"
        );
        assert_eq!(injected.injections().len(), 2);
        assert!(!injected.covers_domain(&name("api.github.com")));
    }

    #[test]
    fn an_egress_reaches_nothing_by_itself() {
        let egress = Permission::Egress(EgressName::new("jp").unwrap());
        assert_eq!(egress.egress().unwrap().as_str(), "jp");
        assert!(!egress.covers_domain(&name("example.com")));
        assert!(!egress.allows_tcp(&name("example.com"), 22));
        assert!(!egress.covers_tcp_host(&name("example.com")));
        assert!(egress.injections().is_empty());
        assert_eq!(egress.to_string(), "egress jp");
        assert!(
            Permission::domain(DomainMatcher::Exact(name("example.com")))
                .egress()
                .is_none()
        );
    }
}
