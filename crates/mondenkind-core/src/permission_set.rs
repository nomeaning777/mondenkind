//! Permission sets: reusable templates of permissions.

use std::collections::BTreeMap;

use jiff::SignedDuration;

use crate::{
    Grant, Permission, PermissionSetId, Principal, Provenance, SecretName, SecretParameter,
    SecretRef,
};

/// A named list of permissions declared in the configuration.
///
/// A permission set is a template: it belongs to no principal until it is [bound](Self::bind) to
/// one. Binding turns the template into [`Grant`]s. The `permissions` are granted as they are;
/// the `secrets` are parameters, named without an owner, and binding resolves each to the
/// principal's own secret of that name.
///
/// Sets are granted to principals statically, or requested by their environments and approved
/// for a limited time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionSet {
    pub id: PermissionSetId,
    /// Shown to the people who approve requests for this set.
    pub description: String,
    /// Longest time an approval of this set may last. `None` allows approvals that never expire.
    pub max_request_duration: Option<SignedDuration>,
    pub permissions: Vec<Permission>,
    /// Secrets of the principal the set is bound to, by name.
    pub secrets: Vec<SecretParameter>,
    /// Environment variables an environment holding the set should have: how the tools in
    /// it are to see what the set allows (`GH_TOKEN` set to a placeholder for a token ProxyBox
    /// injects, `OPENAI_BASE_URL`), as literals or as one of the set's secrets.
    pub env: BTreeMap<String, EnvValue>,
    /// Environment variables given only to a command run with `mondenkind secret exec`,
    /// which names each, and never put into the environment as a whole.
    pub exec_env: BTreeMap<String, EnvValue>,
    /// git configuration such an environment should have, as `key = value` entries
    /// (`url.https://ghe.example.com/.insteadOf = git@ghe.example.com:`).
    pub gitconfig: BTreeMap<String, String>,
}

/// What an environment variable a permission set declares is set to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvValue {
    /// The text as written.
    Literal(String),
    /// The value of the bound principal's secret of this name, one of the set's `secrets`.
    Secret(SecretName),
}

impl PermissionSet {
    pub fn new(id: PermissionSetId, permissions: Vec<Permission>) -> Self {
        Self {
            id,
            description: String::new(),
            max_request_duration: None,
            permissions,
            secrets: Vec::new(),
            env: BTreeMap::new(),
            exec_env: BTreeMap::new(),
            gitconfig: BTreeMap::new(),
        }
    }

    /// Instantiates the template for `principal`.
    ///
    /// Each permission becomes a static grant recording this set and the principal; each secret
    /// parameter becomes a grant of the principal's secret of that name.
    pub fn bind(&self, principal: Principal) -> impl Iterator<Item = Grant> + '_ {
        let provenance = Provenance::Static {
            permission_set: self.id.clone(),
            principal: principal.clone(),
        };
        let permissions = self.permissions.iter().cloned();
        let secrets = self
            .secrets
            .iter()
            .map(move |parameter| Permission::Secret {
                secret: SecretRef::new(principal.clone(), parameter.name.clone()),
                scope: parameter.scope.clone(),
                inject: parameter.inject.clone(),
                ssh: parameter.ssh.clone(),
            });
        permissions.chain(secrets).map(move |permission| Grant {
            permission,
            provenance: provenance.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DomainMatcher, DomainName, UserId};

    fn domain(matcher: DomainMatcher) -> Permission {
        Permission::domain(matcher)
    }

    fn name(value: &str) -> DomainName {
        DomainName::parse(value).unwrap()
    }

    #[test]
    fn new_sets_have_no_description_and_no_limit() {
        let set = PermissionSet::new(PermissionSetId::new("nodejs").unwrap(), Vec::new());
        assert_eq!(set.description, "");
        assert_eq!(set.max_request_duration, None);
    }

    #[test]
    fn binding_stamps_every_permission_with_the_set_and_principal() {
        let set = PermissionSet::new(
            PermissionSetId::new("nodejs").unwrap(),
            vec![
                domain(DomainMatcher::Suffix(name("npmjs.org"))),
                domain(DomainMatcher::Exact(name("nodejs.org"))),
            ],
        );
        let alice = Principal::User(UserId::new("alice").unwrap());

        let grants: Vec<_> = set.bind(alice.clone()).collect();

        assert_eq!(grants.len(), 2);
        assert_eq!(grants[0].permission, set.permissions[0]);
        assert_eq!(grants[1].permission, set.permissions[1]);
        for grant in &grants {
            assert_eq!(
                grant.provenance,
                Provenance::Static {
                    permission_set: set.id.clone(),
                    principal: alice.clone(),
                }
            );
        }
    }

    #[test]
    fn binding_resolves_secret_parameters_to_the_principal() {
        let mut set = PermissionSet::new(PermissionSetId::new("github").unwrap(), Vec::new());
        set.secrets.push(SecretParameter::new(
            crate::SecretName::new("github-token").unwrap(),
        ));
        set.secrets.push(SecretParameter {
            name: crate::SecretName::new("github-app").unwrap(),
            scope: crate::Scope::from([("repositories".to_owned(), "nomeaning777/*".to_owned())]),
            inject: vec![
                crate::Injection::from_parts(
                    "api.github.com",
                    "Authorization",
                    Some("Bearer {value}"),
                )
                .unwrap(),
            ],
            ssh: Vec::new(),
        });
        let infra = Principal::Group(crate::GroupId::new("infra").unwrap());

        let grants: Vec<_> = set.bind(infra.clone()).collect();

        assert_eq!(grants.len(), 2);
        assert_eq!(
            grants[0].permission,
            Permission::Secret {
                secret: "group:infra/github-token".parse().unwrap(),
                scope: crate::Scope::new(),
                inject: Vec::new(),
                ssh: Vec::new(),
            }
        );
        assert_eq!(
            grants[1].permission.to_string(),
            "secret group:infra/github-app {repositories=nomeaning777/*} -> api.github.com Authorization"
        );
        assert!(matches!(
            &grants[0].provenance,
            Provenance::Static { principal, .. } if *principal == infra
        ));
    }

    #[test]
    fn binding_an_empty_set_yields_nothing() {
        let set = PermissionSet::new(PermissionSetId::new("empty").unwrap(), Vec::new());
        let alice = Principal::User(UserId::new("alice").unwrap());
        assert_eq!(set.bind(alice).count(), 0);
    }
}
