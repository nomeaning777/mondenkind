//! What is to be done to one user of ProxyBox's at Warpgate, worked out from what the user
//! is to be and what Warpgate has. Nothing here asks Warpgate anything or changes anything
//! there: whoever calls [`settle`] has read the user just before, and does afterwards what
//! comes out.
//!
//! A user of ProxyBox's is one it made for an environment, and is to be this:
//!
//! - It holds the roles its environment holds by the permission sets, each until the end
//!   said there, and no other: not the ones Warpgate gives every user it makes either,
//!   unless a set names them.
//! - It is known under its name, and is let in over SSH by a key and nothing else.
//! - It has one key, the one ProxyBox has for it in memory. Any other is somebody's way in
//!   as the environment, whoever put it there.
//! - While it is to hold no role, it has no key either, and what it is called and how it
//!   would be let in are left as they are: there is nothing to be let in to.
//!
//! That is all that is kept of how a user is let in. What a login needs by another way
//! than SSH, Warpgate's web interface or a database say, is left as Warpgate has it, and a
//! credential of another kind than a key, a password say, is neither read nor taken. Over
//! SSH such a one lets nothing in; by the other ways it lets in whatever Warpgate's own
//! rule has it let in, which is any one credential unless somebody said otherwise.
//! Whoever may edit users at Warpgate can give any user there a password, and is the one
//! to give these none.
//!
//! What is to be done comes in two parts, because the two are to fail differently. What
//! takes something from the user ([`Take`]) is all tried, each whatever becomes of the
//! others: that something else went wrong is no reason to leave a role in force. What
//! gives the user something ([`Give`]) is done in its order, only once nothing is left to
//! take, and no further than the first that fails: a role comes last, to a user that is
//! known to be let in by ProxyBox's key alone.

use std::collections::BTreeMap;

use jiff::Timestamp;
use mondenkind_core::WarpgateRole;
use mondenkind_warpgate::{
    Assignment, KeyId, PublicKey, Role, RoleId, User, Username, to_the_second,
};

/// What a user of ProxyBox's is to be at Warpgate.
#[derive(Clone, Copy, Debug)]
pub struct ToBe<'a> {
    /// The name it is known under.
    pub name: &'a Username,
    /// The roles it is to hold, by their names at Warpgate, each with when it ends by
    /// itself: never, where there is none. No role at all for an environment that holds
    /// none now.
    pub roles: &'a BTreeMap<WarpgateRole, Option<Timestamp>>,
    /// The key ProxyBox has for it, as OpenSSH writes a public key, where it has made one
    /// since it started.
    pub key: Option<&'a str>,
}

/// A user as Warpgate has it, read just before.
#[derive(Clone, Copy, Debug)]
pub struct AsIs<'a> {
    /// The user itself: what it is called, and what a login as it needs. None where that
    /// could not be read. What is to be taken from the user does not go by it, and is
    /// said all the same; a user that was not read itself is given nothing.
    pub user: Option<&'a User>,
    /// The keys it is let in with.
    pub keys: &'a [PublicKey],
    /// The roles it was given, those that have ended too.
    pub held: &'a [Assignment],
}

/// Something to take from a user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Take {
    /// A role in force that it is not to hold.
    Role { role: RoleId, name: String },
    /// A role it is to hold, but not for as long as Warpgate has it: it is to end at
    /// `until`, which is sooner.
    Sooner {
        role: RoleId,
        name: String,
        until: Timestamp,
    },
    /// A key that is not the one ProxyBox has for it.
    Key { key: KeyId, label: String },
}

/// Something to give a user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Give {
    /// The user as Warpgate is to keep it: under its name and let in over SSH by a key and
    /// nothing else, the rest as it was read.
    Keep(User),
    /// The key ProxyBox has for it, made first where it has none yet.
    Key,
    /// A role it does not hold, or holds for less long than it is to. `until` is its end,
    /// to the second; none where it is to have no end.
    Role {
        role: RoleId,
        name: String,
        until: Option<Timestamp>,
    },
}

/// What is to be done to one user. See the module for why it has two parts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// What is taken from the user. All of it is tried.
    pub take: Vec<Take>,
    /// What is given to the user, in the order to do it in, once nothing is left to take.
    pub give: Vec<Give>,
    /// The roles it is to hold that Warpgate does not have, by the names the permission
    /// sets say. Nothing here can be done about those; the others are given all the same.
    pub missing: Vec<WarpgateRole>,
}

impl Plan {
    /// Whether nothing is to be done: the user is what it is to be, as far as Warpgate has
    /// the roles.
    pub fn nothing_to_do(&self) -> bool {
        self.take.is_empty() && self.give.is_empty()
    }
}

/// What is to be done so that the user is what it is to be.
///
/// `roles` are the roles Warpgate has now. A role is asked for by its name there, letter
/// for letter, and held by what Warpgate knows it by: one that was given another name
/// since the user got it is the same role, and is taken away unless a set says the new
/// name.
pub fn settle(to_be: &ToBe<'_>, as_is: &AsIs<'_>, roles: &[Role]) -> Plan {
    if to_be.roles.is_empty() {
        return Plan {
            take: strip(as_is),
            ..Plan::default()
        };
    }

    // The roles to hold as Warpgate has them, in the order of their names, each with its
    // end as Warpgate would be asked for it.
    let mut to_hold = Vec::new();
    let mut missing = Vec::new();
    for (name, end) in to_be.roles {
        match roles.iter().find(|role| role.name == name.as_str()) {
            Some(role) => to_hold.push((role, end.map(to_the_second))),
            None => missing.push(name.clone()),
        }
    }

    let mut take: Vec<Take> = in_force(as_is)
        .filter(|held| !to_hold.iter().any(|(role, _)| role.id == held.role))
        .map(taken_role)
        .collect();
    let mut given_roles = Vec::new();
    for (role, until) in to_hold {
        let name = role.name.clone();
        match (in_force(as_is).find(|held| held.role == role.id), until) {
            (Some(held), until) if held.expires_at == until => {}
            (Some(held), Some(until)) if outlasts(held.expires_at, until) => {
                take.push(Take::Sooner {
                    role: role.id,
                    name,
                    until,
                });
            }
            // Not held, or held for less long.
            (_, until) => given_roles.push(Give::Role {
                role: role.id,
                name,
                until,
            }),
        }
    }

    // Its key is the one ProxyBox has for it. Warpgate keeps a key as often as it is
    // given: where it has that one more than once, the first is it.
    let ours = to_be
        .key
        .and_then(|line| as_is.keys.iter().find(|key| key.is(line)));
    take.extend(
        as_is
            .keys
            .iter()
            .filter(|key| ours.is_none_or(|ours| ours.id != key.id))
            .map(taken_key),
    );

    // A key and a role are for a user known to be under its name and let in by a key
    // alone: one that could not be read itself is given nothing.
    let Some(kept) = as_is.user else {
        return Plan {
            take,
            give: Vec::new(),
            missing,
        };
    };
    let mut give = Vec::new();
    // The name letter for letter: Warpgate would take it in capitals too, and a user it
    // keeps in capitals is put back all the same, so that there is one spelling.
    if kept.username != to_be.name.as_str() || !kept.logs_in_by_key_alone() {
        let mut user = kept.clone();
        user.username = to_be.name.as_str().to_owned();
        user.log_in_by_key_alone();
        give.push(Give::Keep(user));
    }
    if ours.is_none() {
        give.push(Give::Key);
    }
    give.extend(given_roles);

    Plan {
        take,
        give,
        missing,
    }
}

/// What is taken from a user that is to hold nothing: every role in force and every key.
///
/// Nothing of what a user is to be is needed to say this, not even its name, nor the user
/// itself as Warpgate has it: a user that was to be removed and was not is stripped like
/// one whose environment holds no role now, and nothing that is wrong with the one or the
/// other stands in the way.
pub fn strip(as_is: &AsIs<'_>) -> Vec<Take> {
    in_force(as_is)
        .map(taken_role)
        .chain(as_is.keys.iter().map(taken_key))
        .collect()
}

/// The roles a user holds now: given, and neither taken away nor run out.
fn in_force<'a>(as_is: &AsIs<'a>) -> impl Iterator<Item = &'a Assignment> + use<'a> {
    as_is.held.iter().filter(|held| held.active)
}

/// Whether a role kept until `kept` is held for longer than until `asked`. No end outlasts
/// every end.
fn outlasts(kept: Option<Timestamp>, asked: Timestamp) -> bool {
    kept.is_none_or(|kept| asked < kept)
}

fn taken_role(held: &Assignment) -> Take {
    Take::Role {
        role: held.role,
        name: held.name.clone(),
    }
}

fn taken_key(key: &PublicKey) -> Take {
    Take::Key {
        key: key.id,
        label: key.label.clone(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const NAME: &str = "mk.user.alice.dev";
    /// The key ProxyBox has for the user, and another.
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDrvxRT9PMYBzOeMMBnZq20029qCDgYdqBs26GXOKHHX";
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMF5Upqwvkir+/dbEmqd9/CKHdb0bupqnD5M/Xl0HIWI";

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    /// An id as Warpgate gives them, of whatever it is one of.
    fn id<Id: serde::de::DeserializeOwned>(last: u8) -> Id {
        serde_json::from_value(json!(format!(
            "30087be9-cb0f-4071-9e87-b5cb3f62b1{last:02x}"
        )))
        .unwrap()
    }

    fn role(last: u8, name: &str) -> Role {
        Role {
            id: id(last),
            name: name.to_owned(),
            description: String::new(),
            is_default: false,
        }
    }

    /// The role as a user holds it: until then, or with no end.
    fn held(role: &Role, until: Option<&str>) -> Assignment {
        Assignment {
            role: role.id,
            name: role.name.clone(),
            expires_at: until.map(at),
            active: true,
        }
    }

    /// The role as a user held it once: taken away since, or run out.
    fn ended(role: &Role, until: Option<&str>) -> Assignment {
        Assignment {
            active: false,
            ..held(role, until)
        }
    }

    fn key(last: u8, label: &str, line: &str) -> PublicKey {
        PublicKey {
            id: id(last),
            label: label.to_owned(),
            line: line.to_owned(),
        }
    }

    /// A user as Warpgate sends one, kept under `name`, with what its policy says of SSH.
    fn user(name: &str, ssh: serde_json::Value) -> User {
        serde_json::from_value(json!({
            "id": "30087be9-cb0f-4071-9e87-b5cb3f62b165",
            "username": name,
            "description": "mondenkind: environment dev of user:alice",
            "credential_policy": { "http": null, "ssh": ssh },
            "rate_limit_bytes_per_second": null,
            "allowed_ip_ranges": null,
        }))
        .unwrap()
    }

    /// The user as it is to be kept.
    fn settled() -> User {
        user(NAME, json!(["PublicKey"]))
    }

    fn name() -> Username {
        NAME.parse().unwrap()
    }

    fn to_hold(roles: &[(&str, Option<&str>)]) -> BTreeMap<WarpgateRole, Option<Timestamp>> {
        roles
            .iter()
            .map(|(name, end)| (WarpgateRole::new(*name).unwrap(), end.map(at)))
            .collect()
    }

    fn given(role: &Role, until: Option<&str>) -> Give {
        Give::Role {
            role: role.id,
            name: role.name.clone(),
            until: until.map(at),
        }
    }

    fn taken(role: &Role) -> Take {
        Take::Role {
            role: role.id,
            name: role.name.clone(),
        }
    }

    #[test]
    fn a_user_just_made_loses_what_everyone_gets_and_is_given_a_key_and_its_roles() {
        let everyone = Role {
            is_default: true,
            ..role(1, "everyone")
        };
        let staging = role(2, "staging");
        let admins = role(3, "DB Admins");
        // As Warpgate makes a user: nothing said of SSH, no key, and the role everyone
        // gets.
        let made = user(NAME, json!(null));
        let roles = to_hold(&[
            ("staging", None),
            ("DB Admins", Some("2026-11-18T12:00:00Z")),
        ]);
        let plan = settle(
            &ToBe {
                name: &name(),
                roles: &roles,
                key: None,
            },
            &AsIs {
                user: Some(&made),
                keys: &[],
                held: &[held(&everyone, None)],
            },
            &[admins.clone(), everyone.clone(), staging.clone()],
        );

        assert_eq!(plan.take, [taken(&everyone)]);
        // In this order: how it is let in, then the key, then the roles by their names.
        assert_eq!(
            plan.give,
            [
                Give::Keep(settled()),
                Give::Key,
                given(&admins, Some("2026-11-18T12:00:00Z")),
                given(&staging, None),
            ]
        );
        assert!(plan.missing.is_empty());
        assert!(!plan.nothing_to_do());
    }

    #[test]
    fn a_user_that_is_what_it_is_to_be_is_left_alone() {
        let everyone = role(1, "everyone");
        let staging = role(2, "staging");
        let admins = role(3, "DB Admins");
        let roles = to_hold(&[
            ("staging", None),
            // What is left of a second is not held against the end Warpgate keeps.
            ("DB Admins", Some("2026-11-18T12:00:00.75Z")),
        ]);
        let plan = settle(
            &ToBe {
                name: &name(),
                roles: &roles,
                // As ProxyBox writes its key, with a comment Warpgate does not keep.
                key: Some(&format!("{KEY} {NAME}")),
            },
            &AsIs {
                user: Some(&settled()),
                keys: &[key(1, "mondenkind", KEY)],
                held: &[
                    held(&staging, None),
                    held(&admins, Some("2026-11-18T12:00:00Z")),
                    // What it held once and holds no longer is nothing to take.
                    ended(&everyone, None),
                ],
            },
            &[admins.clone(), everyone.clone(), staging.clone()],
        );
        assert_eq!(plan, Plan::default());
        assert!(plan.nothing_to_do());
    }

    #[test]
    fn an_end_that_is_to_come_sooner_is_taken_and_one_that_is_to_come_later_given() {
        let staging = role(2, "staging");
        let sooner = |until: &str| {
            (
                vec![Take::Sooner {
                    role: staging.id,
                    name: "staging".to_owned(),
                    until: at(until),
                }],
                Vec::new(),
            )
        };
        let later = |until: Option<&str>| (Vec::new(), vec![given(&staging, until)]);
        let nothing = || (Vec::new(), Vec::new());

        let noon = "2026-11-18T12:00:00Z";
        for (kept, asked, expected) in [
            // Held as it is to be.
            (Some(held(&staging, None)), None, nothing()),
            (Some(held(&staging, Some(noon))), Some(noon), nothing()),
            (
                Some(held(&staging, Some(noon))),
                Some("2026-11-18T12:00:00.999999999Z"),
                nothing(),
            ),
            // Held for longer than it is to be: with no end, or with a later one.
            (Some(held(&staging, None)), Some(noon), sooner(noon)),
            (
                Some(held(&staging, Some("2026-11-18T13:00:00Z"))),
                Some(noon),
                sooner(noon),
            ),
            // An end somebody set within a second: the one asked for is the second's start.
            (
                Some(held(&staging, Some("2026-11-18T12:00:00.5Z"))),
                Some("2026-11-18T12:00:00.9Z"),
                sooner(noon),
            ),
            // Held for less long than it is to be.
            (Some(held(&staging, Some(noon))), None, later(None)),
            (
                Some(held(&staging, Some(noon))),
                Some("2026-11-18T13:00:00Z"),
                later(Some("2026-11-18T13:00:00Z")),
            ),
            (
                Some(held(&staging, Some(noon))),
                Some("2026-11-18T12:00:01.5Z"),
                later(Some("2026-11-18T12:00:01Z")),
            ),
            // Held once and no longer, whatever its end was, or never: given.
            (Some(ended(&staging, None)), None, later(None)),
            (
                Some(ended(&staging, Some(noon))),
                Some(noon),
                later(Some(noon)),
            ),
            (
                Some(ended(&staging, Some("2026-11-18T13:00:00Z"))),
                Some(noon),
                later(Some(noon)),
            ),
            (None, Some(noon), later(Some(noon))),
            (None, None, later(None)),
        ] {
            let roles = to_hold(&[("staging", asked)]);
            let held: Vec<Assignment> = kept.iter().cloned().collect();
            let plan = settle(
                &ToBe {
                    name: &name(),
                    roles: &roles,
                    key: Some(KEY),
                },
                &AsIs {
                    user: Some(&settled()),
                    keys: &[key(1, "mondenkind", KEY)],
                    held: &held,
                },
                std::slice::from_ref(&staging),
            );
            assert_eq!(
                (plan.take, plan.give),
                expected,
                "{kept:?}, asked {asked:?}"
            );
        }
    }

    #[test]
    fn a_role_is_asked_for_by_its_name_and_held_by_what_warpgate_knows_it_by() {
        // The user was given `staging` and `admins`. Since then Warpgate's administrators
        // have called that `staging` `stage`, and made another role called `staging`.
        let stage = role(2, "stage");
        let staging = role(4, "staging");
        let admins = role(3, "admins");
        let roles = to_hold(&[
            ("staging", None),
            // Not `admins`: Warpgate takes a role's name letter for letter.
            ("Admins", None),
            ("long-gone", Some("2026-11-18T12:00:00Z")),
        ]);
        let plan = settle(
            &ToBe {
                name: &name(),
                roles: &roles,
                key: Some(KEY),
            },
            &AsIs {
                user: Some(&settled()),
                keys: &[key(1, "mondenkind", KEY)],
                // By the names they have now, as Warpgate lists them.
                held: &[held(&stage, None), held(&admins, None)],
            },
            &[admins.clone(), stage.clone(), staging.clone()],
        );
        // What it holds is not what the sets name any more, and what they name it does not
        // hold; what Warpgate does not have is said, and stops nothing else.
        assert_eq!(plan.take, [taken(&stage), taken(&admins)]);
        assert_eq!(plan.give, [given(&staging, None)]);
        assert_eq!(
            plan.missing,
            [
                WarpgateRole::new("Admins").unwrap(),
                WarpgateRole::new("long-gone").unwrap()
            ]
        );

        // The roles and what the user holds are read one after the other, and a role may
        // be given another name in between. What Warpgate knows it by says which it is:
        // here it was `staging` when the roles were read and `stage` a moment later, and
        // the user holds it as it is to.
        let named_anew = Assignment {
            name: "stage".to_owned(),
            ..held(&staging, None)
        };
        let plan = settle(
            &ToBe {
                name: &name(),
                roles: &to_hold(&[("staging", None)]),
                key: Some(KEY),
            },
            &AsIs {
                user: Some(&settled()),
                keys: &[key(1, "mondenkind", KEY)],
                held: &[named_anew],
            },
            std::slice::from_ref(&staging),
        );
        assert!(plan.nothing_to_do(), "{plan:?}");

        // With none of its roles at Warpgate it is still a user that is to hold some: it
        // keeps its key, and loses what it holds.
        let plan = settle(
            &ToBe {
                name: &name(),
                roles: &roles,
                key: Some(KEY),
            },
            &AsIs {
                user: Some(&settled()),
                keys: &[key(1, "mondenkind", KEY)],
                held: &[held(&stage, None)],
            },
            std::slice::from_ref(&stage),
        );
        assert_eq!(plan.take, [taken(&stage)]);
        assert!(plan.give.is_empty());
        assert_eq!(plan.missing.len(), 3);
    }

    #[test]
    fn the_one_key_a_user_has_is_the_one_proxybox_has_for_it() {
        let staging = role(2, "staging");
        let roles = to_hold(&[("staging", None)]);
        let kept = [
            key(1, "somebody's", OTHER),
            key(2, "mondenkind", KEY),
            // Given twice, kept twice.
            key(3, "mondenkind", KEY),
        ];
        let plan_with = |ours: Option<&str>, keys: &[PublicKey]| {
            settle(
                &ToBe {
                    name: &name(),
                    roles: &roles,
                    key: ours,
                },
                &AsIs {
                    user: Some(&settled()),
                    keys,
                    held: &[held(&staging, None)],
                },
                std::slice::from_ref(&staging),
            )
        };
        let gone = |key: &PublicKey| Take::Key {
            key: key.id,
            label: key.label.clone(),
        };

        // ProxyBox's key is there: it stays, once, and the others go.
        let plan = plan_with(Some(KEY), &kept);
        assert_eq!(plan.take, [gone(&kept[0]), gone(&kept[2])]);
        assert!(plan.give.is_empty());

        // ProxyBox has made no key since it started: what is there is nobody's that it
        // knows, the key it made before it stopped included, and a new one is given.
        let plan = plan_with(None, &kept);
        assert_eq!(plan.take, [gone(&kept[0]), gone(&kept[1]), gone(&kept[2])]);
        assert_eq!(plan.give, [Give::Key]);

        // ProxyBox has a key and Warpgate has it no longer, or never got it.
        let plan = plan_with(Some(KEY), &kept[..1]);
        assert_eq!(plan.take, [gone(&kept[0])]);
        assert_eq!(plan.give, [Give::Key]);
        let plan = plan_with(Some(KEY), &[]);
        assert!(plan.take.is_empty());
        assert_eq!(plan.give, [Give::Key]);
    }

    #[test]
    fn a_user_is_kept_under_its_name_and_let_in_by_a_key_alone() {
        let staging = role(2, "staging");
        let roles = to_hold(&[("staging", None)]);
        for (kept_as, ssh) in [
            // As Warpgate makes one, or as an administrator left it.
            (NAME, json!(null)),
            (NAME, json!(["Password"])),
            (NAME, json!(["PublicKey", "Totp"])),
            (NAME, json!([])),
            // Called something else since, or the same in capitals.
            ("alice-dev", json!(["PublicKey"])),
            ("MK.User.Alice.Dev", json!(["PublicKey"])),
            ("alice-dev", json!(null)),
        ] {
            let plan = settle(
                &ToBe {
                    name: &name(),
                    roles: &roles,
                    key: Some(KEY),
                },
                &AsIs {
                    user: Some(&user(kept_as, ssh.clone())),
                    keys: &[key(1, "mondenkind", KEY)],
                    held: &[held(&staging, None)],
                },
                std::slice::from_ref(&staging),
            );
            assert!(plan.take.is_empty(), "{kept_as} {ssh}");
            assert_eq!(plan.give, [Give::Keep(settled())], "{kept_as} {ssh}");
        }

        // What an administrator set besides stays in what is kept.
        let theirs: User = serde_json::from_value(json!({
            "id": "30087be9-cb0f-4071-9e87-b5cb3f62b165",
            "username": NAME,
            "description": "alice's dev box, ask her before touching",
            "credential_policy": { "http": ["Password", "Totp"], "ssh": null },
            "rate_limit_bytes_per_second": 1000000,
            "allowed_ip_ranges": ["10.0.0.0/8"],
        }))
        .unwrap();
        let plan = settle(
            &ToBe {
                name: &name(),
                roles: &roles,
                key: Some(KEY),
            },
            &AsIs {
                user: Some(&theirs),
                keys: &[key(1, "mondenkind", KEY)],
                held: &[held(&staging, None)],
            },
            std::slice::from_ref(&staging),
        );
        let [Give::Keep(kept)] = plan.give.as_slice() else {
            panic!("{:?}", plan.give);
        };
        assert_eq!(
            serde_json::to_value(kept).unwrap(),
            json!({
                "username": NAME,
                "description": "alice's dev box, ask her before touching",
                "credential_policy": { "http": ["Password", "Totp"], "ssh": ["PublicKey"] },
                "rate_limit_bytes_per_second": 1000000,
                "allowed_ip_ranges": ["10.0.0.0/8"],
            })
        );
    }

    #[test]
    fn a_user_that_is_to_hold_nothing_loses_its_roles_and_keys_and_is_given_nothing() {
        let everyone = role(1, "everyone");
        let staging = role(2, "staging");
        let admins = role(3, "DB Admins");
        let none = BTreeMap::new();
        // Nothing about it is as a user is to be: another name, a password asked for, and
        // ProxyBox's own key among its keys.
        let renamed = user("alice-dev", json!(["Password"]));
        let keys = [key(1, "mondenkind", KEY), key(2, "somebody's", OTHER)];
        let held_roles = [
            held(&staging, None),
            ended(&everyone, None),
            held(&admins, Some("2026-11-18T12:00:00Z")),
        ];
        let as_is = AsIs {
            user: Some(&renamed),
            keys: &keys,
            held: &held_roles,
        };
        let plan = settle(
            &ToBe {
                name: &name(),
                roles: &none,
                key: Some(KEY),
            },
            &as_is,
            &[admins.clone(), everyone.clone(), staging.clone()],
        );
        assert_eq!(
            plan.take,
            [
                taken(&staging),
                taken(&admins),
                Take::Key {
                    key: keys[0].id,
                    label: "mondenkind".to_owned()
                },
                Take::Key {
                    key: keys[1].id,
                    label: "somebody's".to_owned()
                },
            ]
        );
        // Not even its name or how it is let in: there is nothing to be let in to.
        assert!(plan.give.is_empty());
        assert!(plan.missing.is_empty());
        // Which is what stripping a user says, of this one and of one nothing is known of.
        assert_eq!(strip(&as_is), plan.take);

        // With nothing left to take, nothing is to be done.
        let bare = AsIs {
            user: Some(&renamed),
            keys: &[],
            held: &[ended(&staging, None), ended(&everyone, None)],
        };
        assert!(strip(&bare).is_empty());
        let plan = settle(
            &ToBe {
                name: &name(),
                roles: &none,
                key: None,
            },
            &bare,
            &[],
        );
        assert!(plan.nothing_to_do());
    }

    #[test]
    fn a_user_that_could_not_be_read_itself_loses_what_it_is_not_to_have_and_is_given_nothing() {
        let staging = role(1, "staging");
        let admins = role(2, "DB Admins");
        let other = role(3, "other");
        let at_warpgate = [admins.clone(), other.clone(), staging.clone()];
        let keys = [key(1, "mondenkind", KEY), key(2, "somebody's", OTHER)];
        // It holds a role it is to hold, for longer than it is to, and one it is not to
        // hold; it lacks one it is to hold; and it has a key that is not ProxyBox's.
        let held_roles = [held(&staging, None), held(&other, None)];
        let roles = to_hold(&[
            ("staging", Some("2026-11-18T12:00:00Z")),
            ("DB Admins", None),
        ]);
        let to_be = ToBe {
            name: &name(),
            roles: &roles,
            key: Some(KEY),
        };
        let plan_for = |user: Option<&User>| {
            let as_is = AsIs {
                user,
                keys: &keys,
                held: &held_roles,
            };
            settle(&to_be, &as_is, &at_warpgate)
        };

        // The user itself could not be read. What is to be taken is said all the same, as
        // it is of the user that was read; and nothing is given, not the role it lacks
        // either, since nobody knows what it is called or how it is let in.
        let unread = plan_for(None);
        let renamed = user("alice-dev", json!(["Password"]));
        let read = plan_for(Some(&renamed));
        assert_eq!(
            unread.take,
            [
                taken(&other),
                Take::Sooner {
                    role: staging.id,
                    name: "staging".to_owned(),
                    until: at("2026-11-18T12:00:00Z"),
                },
                Take::Key {
                    key: keys[1].id,
                    label: "somebody's".to_owned()
                },
            ]
        );
        assert_eq!(unread.take, read.take);
        assert!(unread.give.is_empty());
        assert_eq!(read.give.len(), 2, "{:?}", read.give);
        assert!(unread.missing.is_empty() && read.missing.is_empty());

        // And of one that is to hold nothing, all it holds: for that it never mattered
        // what the user is.
        let none = BTreeMap::new();
        let as_is = AsIs {
            user: None,
            keys: &keys,
            held: &held_roles,
        };
        let stripped = settle(
            &ToBe {
                roles: &none,
                ..to_be
            },
            &as_is,
            &at_warpgate,
        );
        assert_eq!(stripped.take, strip(&as_is));
        assert_eq!(stripped.take.len(), 4);
        assert!(stripped.give.is_empty());
    }

    /// One user at a Warpgate that does what it is asked.
    struct Kept {
        user: User,
        keys: Vec<PublicKey>,
        held: Vec<Assignment>,
    }

    impl Kept {
        fn as_is(&self) -> AsIs<'_> {
            AsIs {
                user: Some(&self.user),
                keys: &self.keys,
                held: &self.held,
            }
        }

        /// Does what the plan says. `line` is the key ProxyBox has for the user, or makes.
        fn carry_out(&mut self, plan: &Plan, line: &str) {
            for take in &plan.take {
                match take {
                    Take::Role { role, .. } => {
                        for held in self.held.iter_mut().filter(|held| held.role == *role) {
                            held.active = false;
                        }
                    }
                    Take::Sooner { role, name, until } => self.hold(*role, name, Some(*until)),
                    Take::Key { key, .. } => self.keys.retain(|kept| kept.id != *key),
                }
            }
            for give in &plan.give {
                match give {
                    Give::Keep(user) => self.user = user.clone(),
                    Give::Key => {
                        let last = 0xf0 + u8::try_from(self.keys.len()).unwrap();
                        self.keys.push(key(last, "mondenkind", line));
                    }
                    Give::Role { role, name, until } => self.hold(*role, name, *until),
                }
            }
        }

        fn hold(&mut self, role: RoleId, name: &str, until: Option<Timestamp>) {
            match self.held.iter_mut().find(|held| held.role == role) {
                Some(held) => {
                    held.active = true;
                    held.expires_at = until;
                }
                None => self.held.push(Assignment {
                    role,
                    name: name.to_owned(),
                    expires_at: until,
                    active: true,
                }),
            }
        }

        /// The roles in force, by name, each with its end.
        fn holds(&self) -> Vec<(&str, Option<Timestamp>)> {
            let mut holds: Vec<_> = self
                .held
                .iter()
                .filter(|held| held.active)
                .map(|held| (held.name.as_str(), held.expires_at))
                .collect();
            holds.sort();
            holds
        }
    }

    #[test]
    fn what_was_done_once_is_not_to_be_done_again() {
        let everyone = Role {
            is_default: true,
            ..role(1, "everyone")
        };
        let staging = role(2, "staging");
        let admins = role(3, "DB Admins");
        let at_warpgate = [admins.clone(), everyone.clone(), staging.clone()];
        let roles = to_hold(&[
            ("staging", None),
            ("DB Admins", Some("2026-11-18T12:00:00.25Z")),
            ("long-gone", None),
        ]);
        let none = BTreeMap::new();
        let username = name();
        let to_be = |roles, key| ToBe {
            name: &username,
            roles,
            key,
        };
        let as_it_is_to_be = [
            ("DB Admins", Some(at("2026-11-18T12:00:00Z"))),
            ("staging", None),
        ];

        // A user just made.
        let mut made = Kept {
            user: user(NAME, json!(null)),
            keys: Vec::new(),
            held: vec![held(&everyone, None)],
        };
        // One that an administrator has been at: another name, a password asked for, a key
        // of somebody's beside ProxyBox's, one role with no end that is to have one, one
        // that has run out, one it is not to hold.
        let mut meddled = Kept {
            user: user("alice-dev", json!(["Password"])),
            keys: vec![key(1, "somebody's", OTHER), key(2, "mondenkind", KEY)],
            held: vec![
                held(&admins, None),
                ended(&staging, Some("2026-11-17T00:00:00Z")),
                held(&everyone, Some("2026-11-19T00:00:00Z")),
            ],
        };
        for kept in [&mut made, &mut meddled] {
            let plan = settle(&to_be(&roles, None), &kept.as_is(), &at_warpgate);
            assert!(!plan.nothing_to_do());
            kept.carry_out(&plan, KEY);
            assert_eq!(kept.user, settled());
            assert_eq!(kept.holds(), as_it_is_to_be);
            assert!(matches!(kept.keys.as_slice(), [only] if only.is(KEY)));
            // With the key ProxyBox now has, all is as it is to be. The role Warpgate does
            // not have is still said, and is nothing to do.
            let again = settle(&to_be(&roles, Some(KEY)), &kept.as_is(), &at_warpgate);
            assert!(again.nothing_to_do(), "{again:?}");
            assert_eq!(again.missing, [WarpgateRole::new("long-gone").unwrap()]);
        }

        // ProxyBox starts again and has no key for the user: the one it made before goes,
        // a new one comes, and the roles are left as they are.
        let plan = settle(&to_be(&roles, None), &made.as_is(), &at_warpgate);
        assert!(matches!(plan.take.as_slice(), [Take::Key { .. }]));
        assert_eq!(plan.give, [Give::Key]);
        made.carry_out(&plan, OTHER);
        assert!(matches!(made.keys.as_slice(), [only] if only.is(OTHER)));
        assert!(settle(&to_be(&roles, Some(OTHER)), &made.as_is(), &at_warpgate).nothing_to_do());

        // Its environment holds no role any more: everything goes, and stays gone.
        let plan = settle(&to_be(&none, Some(OTHER)), &made.as_is(), &at_warpgate);
        made.carry_out(&plan, OTHER);
        assert!(made.holds().is_empty());
        assert!(made.keys.is_empty());
        assert!(settle(&to_be(&none, Some(OTHER)), &made.as_is(), &at_warpgate).nothing_to_do());
        assert!(strip(&made.as_is()).is_empty());
    }
}
