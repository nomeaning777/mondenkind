//! The access decision shared by every network component: which environment is asking, and does
//! the policy let it reach the name.

use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use jiff::Timestamp;
use mondenkind_core::{
    Decision, DenyReason, DomainError, DomainName, EnvironmentId, Grant, Policy,
};

/// Shared, updatable policy. Approvals change it while the components keep reading it.
pub type SharedPolicy = Arc<RwLock<Policy>>;

/// Why access was denied. Every variant is a policy refusal, not a failure.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AccessDenied {
    #[error("unknown environment")]
    UnknownEnvironment,
    #[error("malformed name: {0}")]
    MalformedName(#[source] DomainError),
    #[error("no matching grant")]
    NoMatchingGrant,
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

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use mondenkind_core::{
        Attachment, DomainMatcher, IsolatedEnvironment, Permission, PermissionSet, PermissionSetId,
        Principal, Provenance, UserId,
    };

    use super::*;

    pub(crate) const DEV_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);
    pub(crate) const STRANGER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 6);

    /// Environment `dev` at 10.0.0.5 owned by alice, who may reach `*.example.com`.
    pub(crate) fn policy() -> SharedPolicy {
        let alice = Principal::User(UserId::new("alice").unwrap());
        let set = PermissionSet::new(
            PermissionSetId::new("web").unwrap(),
            vec![Permission::Domain(DomainMatcher::Suffix(
                DomainName::parse("example.com").unwrap(),
            ))],
        );
        let mut dev = IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), alice.clone());
        dev.addresses
            .insert(format!("{DEV_IP}/32").parse().unwrap());
        let policy = Policy::new(
            vec![set],
            BTreeMap::from([(
                alice,
                Attachment {
                    granted: vec![PermissionSetId::new("web").unwrap()],
                    requestable: Vec::new(),
                },
            )]),
            vec![dev],
        )
        .unwrap();
        Arc::new(RwLock::new(policy))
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
