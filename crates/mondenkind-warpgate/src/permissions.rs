//! What a token may do at Warpgate as an administrator, and how much of that the calls of
//! this crate need.

use std::collections::BTreeSet;

/// The admin permissions a token holds, by the names Warpgate gives them (`users_edit`).
///
/// They are kept as names and not as a field each: releases add to them, and a permission
/// this crate has never heard of is still one the token holds, to be named when asked what
/// it holds beyond its needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Permissions(BTreeSet<String>);

impl Permissions {
    /// What the calls of this crate need: `users_create` to make a user, `users_edit` to
    /// say how it logs in and to give it its key, `access_roles_assign` to give it roles
    /// and take them away, and `users_delete` to remove a user. Looking things up needs no
    /// more than holding any one permission.
    pub const NEEDED: [&'static str; 4] = [
        "users_create",
        "users_edit",
        "access_roles_assign",
        "users_delete",
    ];

    pub fn new<Name: Into<String>>(held: impl IntoIterator<Item = Name>) -> Self {
        Self(held.into_iter().map(Into::into).collect())
    }

    pub fn holds(&self, name: &str) -> bool {
        self.0.contains(name)
    }

    /// Those of [`Self::NEEDED`] the token does not hold: the calls that need them will be
    /// refused.
    pub fn missing(&self) -> Vec<&'static str> {
        Self::NEEDED
            .into_iter()
            .filter(|name| !self.holds(name))
            .collect()
    }

    /// What the token holds beyond [`Self::NEEDED`], in the order of the names: nothing
    /// this crate uses, and so nothing a token kept for it has to hold.
    pub fn beyond(&self) -> Vec<&str> {
        self.0
            .iter()
            .map(String::as_str)
            .filter(|name| !Self::NEEDED.contains(name))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_measured_against_what_the_calls_need() {
        let exact = Permissions::new(Permissions::NEEDED);
        assert!(exact.holds("users_edit") && !exact.holds("targets_edit"));
        assert!(exact.missing().is_empty());
        assert!(exact.beyond().is_empty());

        // Too little: what is missing is named, in the order the needs are listed.
        let reader = Permissions::new(["sessions_view", "users_edit"]);
        assert_eq!(
            reader.missing(),
            ["users_create", "access_roles_assign", "users_delete"]
        );
        assert_eq!(reader.beyond(), ["sessions_view"]);
        assert_eq!(Permissions::default().missing(), Permissions::NEEDED);

        // Too much, as the token Warpgate is started with: named too, one not heard of
        // here among them.
        let everything = Permissions::new(Permissions::NEEDED.into_iter().chain([
            "config_edit",
            "targets_delete",
            "something_new",
        ]));
        assert!(everything.missing().is_empty());
        assert_eq!(
            everything.beyond(),
            ["config_edit", "something_new", "targets_delete"]
        );
    }
}
