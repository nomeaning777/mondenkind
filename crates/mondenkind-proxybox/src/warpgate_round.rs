//! The users one round is about. A round goes over everything ProxyBox keeps at Warpgate,
//! so that each of its users there is what the permission sets say now; this says whom
//! there is to go over, from the environments there are and from what ProxyBox noted of
//! the users it made. Nothing here asks Warpgate anything.
//!
//! A user is in a round for either of two reasons, or for both:
//!
//! - An environment holds a role at Warpgate now, and so is to have a user ([`Wanted`]).
//! - ProxyBox noted the user when it set out to make it. Such a user is in every round for
//!   as long as it is noted, also when nothing is to have it any more ([`Need`]): an
//!   environment that holds no role now leaves a user to take everything from, and one
//!   that is gone a user to remove.
//!
//! An environment that holds no role and was never given a user is in no round: none is
//! made for it until it holds one.
//!
//! The two are brought together by the user's name and by nothing else. An environment
//! that changes hands is to have a user of another name, and so is every environment once
//! the prefix of the names is changed: the users under the old names are then nobody's,
//! and are removed like those of environments that are gone.
//!
//! # The mark
//!
//! ProxyBox notes a user before it asks Warpgate to make it, and what Warpgate knows it by
//! afterwards. Should it stop in between, it finds a name noted and nothing more, and
//! perhaps a user of that name at Warpgate: the one it made, or one that somebody else
//! made first, with a password of their own. The name does not tell which. So a mark is
//! noted with the name, a random value the store makes for that user alone, and Warpgate
//! is told it in the description the user is made with ([`description`]). A user that
//! bears the mark ([`has_mark`]) was made by one who knew it, which is ProxyBox; one that
//! does not is not ProxyBox's, whatever it is called. Once what Warpgate knows the user by
//! is noted, the user is read by that, and nothing depends on its description any more.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use mondenkind_core::{EnvironmentId, Policy, Principal, WarpgateRole};
use mondenkind_store::{WarpgateMark, WarpgateUser};
use mondenkind_warpgate::{UserId, Username, UsernameError};

use crate::warpgate_names::UserPrefix;

/// A user an environment is to have now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    /// What the user is called at Warpgate: the name of this environment of this owner.
    pub name: Username,
    pub environment: EnvironmentId,
    pub owner: Principal,
    /// The roles it is to hold, by their names at Warpgate, each with when it ends by
    /// itself: never, where there is none. At least one: an environment that holds none is
    /// to have no user.
    pub roles: BTreeMap<WarpgateRole, Option<Timestamp>>,
}

impl Wanted {
    /// Whether this is what `policy` has the environment hold at `now`: the environment is
    /// there, is that owner's, and is given these roles, each to the same end.
    ///
    /// A round is worked out from the policy as it is when the round begins, and comes to
    /// its users one after the other. With `policy` as it is by then, and `now` the moment
    /// the round was worked out for, this says whether what the round has for a user is
    /// still what is to be done: time passing does not change it, an approval, a revocation
    /// or other definitions do.
    pub fn stands(&self, policy: &Policy, now: Timestamp) -> bool {
        policy
            .environment(&self.environment)
            .is_some_and(|environment| {
                environment.owner == self.owner
                    && policy.warpgate_roles(environment, now) == self.roles
            })
    }
}

/// What a user that is noted is there for, now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Need {
    /// An environment is to have it, holding roles.
    Wanted(Wanted),
    /// Its environment is there and holds no role now. The user is to hold nothing, and
    /// stays: an approval away the environment holds a role again, and its user is to be
    /// the one it had.
    Idle,
    /// There is no environment the user is named after: it is gone, or it is another
    /// owner's now, or the names begin otherwise. The user is to be removed.
    Gone,
}

impl Need {
    /// What an environment is to have of the user, where one is to have it.
    pub fn wanted(&self) -> Option<&Wanted> {
        match self {
            Self::Wanted(wanted) => Some(wanted),
            Self::Idle | Self::Gone => None,
        }
    }
}

/// One user a round is about, by how far ProxyBox got with making it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Case {
    /// Nothing is noted under the name, and an environment is to have the user. It is to
    /// be noted, with a mark, and is then one that was [`Begun`](Self::Begun).
    New(Wanted),
    /// ProxyBox set out to make it, with `mark`, and did not note that Warpgate made it.
    /// Whether it did is for Warpgate to say, asked for its users: one of them bears the
    /// mark, and is ProxyBox's whatever it is called by now; or none does, and then the
    /// name is free, or is somebody else's.
    Begun {
        username: String,
        mark: WarpgateMark,
        need: Need,
    },
    /// Warpgate made it, and knows it by `id` whatever it is called there now.
    Made {
        username: String,
        id: UserId,
        need: Need,
    },
}

impl Case {
    /// The name the user is noted under, or is to be.
    pub fn username(&self) -> &str {
        match self {
            Self::New(wanted) => wanted.name.as_str(),
            Self::Begun { username, .. } | Self::Made { username, .. } => username,
        }
    }

    /// What an environment is to have of the user now, where one is to have it.
    pub fn wanted(&self) -> Option<&Wanted> {
        match self {
            Self::New(wanted) => Some(wanted),
            Self::Begun { need, .. } | Self::Made { need, .. } => need.wanted(),
        }
    }
}

/// An environment that is to have a user and cannot: what the user would be called is no
/// name at Warpgate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unnamed {
    pub environment: EnvironmentId,
    pub owner: Principal,
    pub error: UsernameError,
}

/// What one round is about.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Round {
    /// The users, each once, in the order of their names.
    pub cases: Vec<Case>,
    /// The environments that hold a role and are left without a user. It stops nothing:
    /// the users are gone over all the same.
    pub unnamed: Vec<Unnamed>,
}

impl Round {
    /// The round at `now`: for the environments of `policy`, their users named under
    /// `prefix`, and for the users ProxyBox `noted`, as the store has them.
    pub fn of(
        policy: &Policy,
        prefix: &UserPrefix,
        noted: &[WarpgateUser],
        now: Timestamp,
    ) -> Self {
        Self::with_names(policy, noted, now, |owner, environment| {
            prefix.username(owner, environment)
        })
    }

    /// [`of`](Self::of), with `name` saying what the user of an environment is called.
    fn with_names(
        policy: &Policy,
        noted: &[WarpgateUser],
        now: Timestamp,
        name: impl Fn(&Principal, &EnvironmentId) -> Result<Username, UsernameError>,
    ) -> Self {
        let mut wanted = BTreeMap::new();
        // The names of the users of the environments that are there and hold no role.
        let mut idle = BTreeSet::new();
        let mut unnamed = Vec::new();
        for environment in policy.environments() {
            let roles = policy.warpgate_roles(environment, now);
            let (environment, owner) = (environment.id.clone(), environment.owner.clone());
            match (name(&owner, &environment), roles.is_empty()) {
                (Ok(name), true) => {
                    idle.insert(name.as_str().to_owned());
                }
                (Ok(name), false) => {
                    wanted.insert(
                        name.as_str().to_owned(),
                        Wanted {
                            name,
                            environment,
                            owner,
                            roles,
                        },
                    );
                }
                // One that holds nothing is to have no user, and so needs no name.
                (Err(_), true) => {}
                (Err(error), false) => unnamed.push(Unnamed {
                    environment,
                    owner,
                    error,
                }),
            }
        }

        let mut cases: Vec<Case> = noted
            .iter()
            .map(|user| {
                let username = user.username.clone();
                let need = match wanted.remove(&user.username) {
                    Some(wanted) => Need::Wanted(wanted),
                    None if idle.contains(&user.username) => Need::Idle,
                    None => Need::Gone,
                };
                match user.id {
                    Some(id) => Case::Made {
                        username,
                        id: UserId::from(id),
                        need,
                    },
                    None => Case::Begun {
                        username,
                        mark: user.mark,
                        need,
                    },
                }
            })
            .collect();
        // What is left is wanted under a name nothing is noted under.
        cases.extend(wanted.into_values().map(Case::New));
        cases.sort_by(|one, other| one.username().cmp(other.username()));
        Self { cases, unnamed }
    }
}

/// What a user ProxyBox makes is described as at Warpgate: for whoever reads the list of
/// users there, whom it was made for, and the mark it is known again by.
pub fn description(environment: &EnvironmentId, owner: &Principal, mark: WarpgateMark) -> String {
    format!("mondenkind: environment {environment} of {owner} [{mark}]")
}

/// Whether a user described so bears `mark`: the mark is in the description, letter for
/// letter, wherever it stands. What an administrator writes beside it changes nothing.
pub fn has_mark(description: &str, mark: WarpgateMark) -> bool {
    description.contains(&mark.to_string())
}

#[cfg(test)]
mod tests {
    use mondenkind_core::{
        Attachment, IsolatedEnvironment, Permission, PermissionRequest, PermissionSet,
        PermissionSetId, RequestId, RequestedItem, UserId,
    };

    use super::*;

    const NOW: &str = "2026-11-19T09:00:00Z";
    const BUILDER: &str = "mk.group.infra.builder-1";
    const DEV: &str = "mk.user.alice.dev";
    const IDLE: &str = "mk.user.bob.idle";

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn id(last: u8) -> uuid::Uuid {
        uuid::Uuid::from_u128(0x0193_0000_0000_7000_8000_0000_0000_0000 + u128::from(last))
    }

    /// A mark as the store would make one, but for being the same every time.
    fn mark(last: u8) -> WarpgateMark {
        format!("6d61726b-0000-4000-8000-{last:012x}")
            .parse()
            .unwrap()
    }

    fn set(id: &str) -> PermissionSetId {
        PermissionSetId::new(id).unwrap()
    }

    /// Three environments. alice's `dev` holds the set `staging`, and the group infra's
    /// `builder-1` the set `db`, which gives `staging` too. bob's `idle` holds nothing.
    /// alice and bob may ask for `db`.
    fn policy() -> Policy {
        let gives = |id: &str, roles: &[&str]| {
            PermissionSet::new(
                set(id),
                roles
                    .iter()
                    .map(|name| Permission::Warpgate(WarpgateRole::new(*name).unwrap()))
                    .collect(),
            )
        };
        let holding = |granted: &[&str], requestable: &[&str]| Attachment {
            granted: granted.iter().map(|id| set(id)).collect(),
            requestable: requestable.iter().map(|id| set(id)).collect(),
            selectable: Vec::new(),
        };
        let environment = |id: &str, owner: &str| {
            IsolatedEnvironment::new(EnvironmentId::new(id).unwrap(), owner.parse().unwrap())
        };
        Policy::new(
            vec![
                gives("staging", &["staging"]),
                gives("db", &["DB Admins", "staging"]),
            ],
            BTreeMap::from([
                (
                    "user:alice".parse().unwrap(),
                    holding(&["staging"], &["db"]),
                ),
                ("group:infra".parse().unwrap(), holding(&["db"], &[])),
                ("user:bob".parse().unwrap(), holding(&[], &["db"])),
            ]),
            vec![
                environment("dev", "user:alice"),
                environment("builder-1", "group:infra"),
                environment("idle", "user:bob"),
            ],
        )
        .unwrap()
    }

    /// Has the environment hold the set `db` from an hour before [`NOW`] until `until`, on
    /// its owner's word.
    fn approve(policy: &mut Policy, environment: &str, owner: &str, until: Timestamp) {
        let asked = at("2026-11-19T08:00:00Z");
        let request = RequestId::new(format!("db-for-{environment}")).unwrap();
        policy
            .submit_request(
                PermissionRequest::new(
                    request.clone(),
                    EnvironmentId::new(environment).unwrap(),
                    vec![RequestedItem::Set(set("db"))],
                    "a migration",
                    None,
                    asked,
                )
                .unwrap(),
            )
            .unwrap();
        policy
            .approve_request(&request, &UserId::new(owner).unwrap(), asked, Some(until))
            .unwrap();
    }

    fn wanted(
        name: &str,
        environment: &str,
        owner: &str,
        roles: &[(&str, Option<&str>)],
    ) -> Wanted {
        Wanted {
            name: Username::new(name).unwrap(),
            environment: EnvironmentId::new(environment).unwrap(),
            owner: owner.parse().unwrap(),
            roles: roles
                .iter()
                .map(|(role, end)| (WarpgateRole::new(*role).unwrap(), end.map(at)))
                .collect(),
        }
    }

    fn dev() -> Wanted {
        wanted(DEV, "dev", "user:alice", &[("staging", None)])
    }

    fn builder() -> Wanted {
        wanted(
            BUILDER,
            "builder-1",
            "group:infra",
            &[("DB Admins", None), ("staging", None)],
        )
    }

    /// A user as the store has it. Whom it was made for is what its name says.
    fn noted(username: &str, mark: WarpgateMark, id: Option<uuid::Uuid>) -> WarpgateUser {
        let parts: Vec<&str> = username.split('.').collect();
        WarpgateUser {
            username: username.to_owned(),
            environment: EnvironmentId::new(parts[3]).unwrap(),
            owner: format!("{}:{}", parts[1], parts[2]).parse().unwrap(),
            mark,
            id,
            begun_at: at("2026-11-18T09:00:00Z"),
        }
    }

    /// The round at `now`, under the names ProxyBox gives unless told otherwise.
    fn round_of(policy: &Policy, noted: &[WarpgateUser], now: &str) -> Round {
        Round::of(policy, &UserPrefix::default(), noted, at(now))
    }

    fn names(round: &Round) -> Vec<&str> {
        round.cases.iter().map(Case::username).collect()
    }

    #[test]
    fn an_environment_that_holds_a_role_is_to_have_a_user_and_one_that_holds_none_is_not() {
        let round = round_of(&policy(), &[], NOW);
        assert_eq!(round.cases, [Case::New(builder()), Case::New(dev())]);
        assert_eq!(round.unnamed, []);
        // Each under the name of the environment and whose it is; bob's is in no round.
        assert_eq!(names(&round), [BUILDER, DEV]);
        assert_eq!(round.cases[0].wanted(), Some(&builder()));

        // No environments, nothing noted: nothing to go over.
        let nothing = Policy::new(Vec::new(), BTreeMap::new(), Vec::new()).unwrap();
        assert_eq!(round_of(&nothing, &[], NOW), Round::default());
    }

    #[test]
    fn what_a_round_has_for_a_user_stands_while_the_policy_gives_its_environment_the_same() {
        let now = at(NOW);
        let until = "2026-11-19T11:00:00Z";
        let mut policy = policy();
        let (dev, builder) = (dev(), builder());
        assert!(dev.stands(&policy, now) && builder.stands(&policy, now));
        // What one environment is to hold is not what another is.
        let roles_of_builder = builder.roles.clone();
        let mixed = Wanted {
            roles: roles_of_builder,
            ..dev.clone()
        };
        assert!(!mixed.stands(&policy, now));

        // An approval gives a role besides, to its end. What the round had before it no
        // longer stands; what stands says the role, and to that end.
        approve(&mut policy, "dev", "alice", at(until));
        assert!(!dev.stands(&policy, now));
        let with_db = |end: &str| {
            let roles = [("DB Admins", Some(end)), ("staging", None)];
            wanted(DEV, "dev", "user:alice", &roles)
        };
        assert!(with_db(until).stands(&policy, now));
        assert!(!with_db("2026-11-19T12:00:00Z").stands(&policy, now));
        // It is held against the moment the round was worked out for. That the role has
        // run out since is nothing that was decided: at a later moment it would not stand.
        assert!(!with_db(until).stands(&policy, at(until)));
        // Taken back, the approval gives nothing: what the round had before it stands
        // again.
        let request = RequestId::new("db-for-dev").unwrap();
        let alice = UserId::new("alice").unwrap();
        policy.revoke_request(&request, &alice, now).unwrap();
        assert!(dev.stands(&policy, now));
        assert!(!with_db(until).stands(&policy, now));

        // An environment that is another owner's by now, or is gone, is none the round
        // has anything for.
        let of_bob = Wanted {
            owner: "user:bob".parse().unwrap(),
            ..dev.clone()
        };
        assert!(!of_bob.stands(&policy, now));
        let gone = wanted(
            "mk.user.alice.gone",
            "gone",
            "user:alice",
            &[("staging", None)],
        );
        assert!(!gone.stands(&policy, now));
    }

    #[test]
    fn how_far_proxybox_got_with_a_user_is_what_it_noted() {
        let round = round_of(
            &policy(),
            &[
                noted(BUILDER, mark(1), Some(id(1))),
                noted(DEV, mark(2), None),
            ],
            NOW,
        );
        assert_eq!(
            round.cases,
            [
                // Noted with what Warpgate knows it by: made. The mark has done its work.
                Case::Made {
                    username: BUILDER.to_owned(),
                    id: id(1).into(),
                    need: Need::Wanted(builder()),
                },
                // Noted and no more: begun, and known again by its mark if it is there.
                Case::Begun {
                    username: DEV.to_owned(),
                    mark: mark(2),
                    need: Need::Wanted(dev()),
                },
            ]
        );
        assert_eq!(round.cases[1].wanted(), Some(&dev()));
    }

    #[test]
    fn a_user_nothing_is_to_have_is_gone_over_all_the_same() {
        let rows = [
            // `dev` when it was a group's, and when the names began otherwise.
            noted("mk.group.alice.dev", mark(1), Some(id(1))),
            noted("old.user.alice.dev", mark(2), Some(id(2))),
            // An environment that holds nothing now, and two that are gone: one made, one
            // only begun.
            noted(IDLE, mark(3), Some(id(3))),
            noted("mk.user.carol.gone", mark(4), Some(id(4))),
            noted("mk.user.carol.never", mark(5), None),
        ];
        let round = round_of(&policy(), &rows, NOW);
        let left = |username: &str, id: uuid::Uuid, need: Need| Case::Made {
            username: username.to_owned(),
            id: id.into(),
            need,
        };
        assert_eq!(
            round.cases,
            [
                // No environment is named so any more: its user is to be removed.
                left("mk.group.alice.dev", id(1), Need::Gone),
                // What `dev` and `builder-1` are to have is under their names of today,
                // where nothing is noted.
                Case::New(builder()),
                Case::New(dev()),
                // bob's `idle` is there, and holds nothing: its user stays, with nothing.
                left(IDLE, id(3), Need::Idle),
                left("mk.user.carol.gone", id(4), Need::Gone),
                Case::Begun {
                    username: "mk.user.carol.never".to_owned(),
                    mark: mark(5),
                    need: Need::Gone,
                },
                left("old.user.alice.dev", id(2), Need::Gone),
            ]
        );
        assert_eq!(round.cases[0].wanted(), None);
        assert_eq!(round.cases[3].wanted(), None);
        assert_eq!(round.cases[5].wanted(), None);
        assert_eq!(Need::Wanted(dev()).wanted(), Some(&dev()));
        // Every user once, whatever it is in the round for, in the order of the names.
        let mut sorted = names(&round);
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(names(&round), sorted);
        assert_eq!(sorted.len(), rows.len() + 2);
    }

    #[test]
    fn a_role_held_for_a_time_is_wanted_until_then_and_the_user_for_as_long_as_any_is() {
        let mut policy = policy();
        approve(&mut policy, "dev", "alice", at("2026-11-19T10:00:00Z"));
        approve(&mut policy, "idle", "bob", at("2026-11-19T11:00:00Z"));
        let with_ends = |dev_until: Option<&str>, idle_until: Option<&str>| {
            let mut cases = vec![Case::New(builder())];
            cases.push(Case::New(match dev_until {
                // `staging` comes from a set held as well, and so has no end.
                Some(until) => wanted(
                    DEV,
                    "dev",
                    "user:alice",
                    &[("DB Admins", Some(until)), ("staging", None)],
                ),
                None => dev(),
            }));
            if let Some(until) = idle_until {
                cases.push(Case::New(wanted(
                    IDLE,
                    "idle",
                    "user:bob",
                    &[("DB Admins", Some(until)), ("staging", Some(until))],
                )));
            }
            cases
        };

        // While the approvals hold, their roles are wanted until they end, and bob's
        // environment is to have a user for the first time.
        assert_eq!(
            round_of(&policy, &[], NOW).cases,
            with_ends(Some("2026-11-19T10:00:00Z"), Some("2026-11-19T11:00:00Z"))
        );
        // After the first has ended, `dev` is back to what its set gives.
        assert_eq!(
            round_of(&policy, &[], "2026-11-19T10:00:01Z").cases,
            with_ends(None, Some("2026-11-19T11:00:00Z"))
        );
        // After the second, bob's environment holds nothing again: no user is made for it
        // now, and the one that was is still gone over, to hold nothing.
        let after = "2026-11-19T11:00:01Z";
        assert_eq!(round_of(&policy, &[], after).cases, with_ends(None, None));
        let made = [noted(IDLE, mark(1), Some(id(1)))];
        assert_eq!(
            round_of(&policy, &made, after).cases[2],
            Case::Made {
                username: IDLE.to_owned(),
                id: id(1).into(),
                need: Need::Idle,
            }
        );
    }

    #[test]
    fn an_environment_that_cannot_be_named_is_said_and_the_others_are_gone_over() {
        // No name is refused today: this is what would come of one. The names ProxyBox
        // gives, but for the environment called `refused`, which gets one no user can have.
        fn unless(
            refused: &str,
        ) -> impl Fn(&Principal, &EnvironmentId) -> Result<Username, UsernameError> + '_ {
            move |owner, environment| {
                if environment.as_str() == refused {
                    Username::new(format!("ticket-{environment}"))
                } else {
                    UserPrefix::default().username(owner, environment)
                }
            }
        }
        let rows = [noted(BUILDER, mark(1), Some(id(1)))];
        let round = Round::with_names(&policy(), &rows, at(NOW), unless("dev"));
        assert_eq!(
            round.unnamed,
            [Unnamed {
                environment: EnvironmentId::new("dev").unwrap(),
                owner: "user:alice".parse().unwrap(),
                error: UsernameError::Ticket,
            }]
        );
        assert_eq!(
            round.cases,
            [Case::Made {
                username: BUILDER.to_owned(),
                id: id(1).into(),
                need: Need::Wanted(builder()),
            }]
        );

        // An environment that holds nothing needs no name, and nothing is said of it.
        let round = Round::with_names(&policy(), &rows, at(NOW), unless("idle"));
        assert_eq!(round.unnamed, []);
        assert_eq!(names(&round), [BUILDER, DEV]);
    }

    #[test]
    fn a_user_proxybox_made_says_so_and_bears_its_mark() {
        let dev = EnvironmentId::new("dev").unwrap();
        let said = description(&dev, &"user:alice".parse().unwrap(), mark(1));
        assert_eq!(
            said,
            "mondenkind: environment dev of user:alice [6d61726b-0000-4000-8000-000000000001]"
        );
        assert_eq!(
            description(
                &EnvironmentId::new("builder-1").unwrap(),
                &"group:infra".parse().unwrap(),
                mark(2)
            ),
            "mondenkind: environment builder-1 of group:infra [6d61726b-0000-4000-8000-000000000002]"
        );

        // Its own mark and no other's, also where an administrator wrote something beside
        // it.
        assert!(has_mark(&said, mark(1)));
        assert!(!has_mark(&said, mark(2)));
        let annotated = format!("alice's box, ask her first. {said} Leave it.");
        assert!(has_mark(&annotated, mark(1)));
        assert!(!has_mark(&annotated, mark(2)));

        // Somebody else's user under the name: one that says nothing, one that says what
        // ProxyBox's would but for the mark, one with a mark that is not whole, and two with
        // the mark written otherwise than ProxyBox writes it.
        for other in [
            "",
            "mondenkind",
            "mondenkind: environment dev of user:alice",
            "mondenkind: environment dev of user:alice []",
            "mondenkind: environment dev of user:alice [6d61726b-0000-4000-8000-00000000000]",
            "mondenkind: environment dev of user:alice [6D61726B-0000-4000-8000-000000000001]",
            "mondenkind: environment dev of user:alice [6d61726b000040008000000000000001]",
        ] {
            assert!(!has_mark(other, mark(1)), "{other:?}");
        }
    }
}
