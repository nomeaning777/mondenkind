//! A round gone through: what ProxyBox does at Warpgate for the users a round is about
//! ([`Round`]), one after the other. Here Warpgate is asked and changed, and the store is
//! told how far ProxyBox got with each user.
//!
//! Before anything else Warpgate is asked which release it is and what the token may do
//! ([`ask`]). At one that is none to keep users at, or that gives no answer to go by,
//! nothing is read and nothing is changed, what would take a role away included
//! ([`Halted`]). Then the users under ProxyBox's prefix that it did not make are removed
//! (see below), the roles Warpgate has are read, once for the round, and each user is gone
//! over by how far ProxyBox got with it:
//!
//! - A user nothing is noted of ([`Case::New`]) is noted first, which gives it its mark,
//!   and is then one that was begun.
//! - A user that was begun ([`Case::Begun`]) is looked for among all the users Warpgate
//!   has. The one that bears its mark is the one ProxyBox made and could not note, and is
//!   noted now. Where none does and the name is free, the user is made, described with
//!   its mark, and noted. Where none does and the name is somebody else's still, the
//!   environment goes without a user for as long as that is so
//!   ([`Failure::NameTaken`]), and what is noted stays, mark and all. Where no user bears
//!   the mark and nothing is to have one, the name is no longer noted.
//! - A user that was made ([`Case::Made`]) is read by what Warpgate knows it by. One that
//!   is gone is no longer noted, and is noted and made anew where an environment is to
//!   have it.
//!
//! What becomes of a user that is there and is ProxyBox's goes by what it is there for
//! ([`Need`]):
//!
//! - One an environment is to have, or whose environment holds no role now, is read, with
//!   its keys and the roles it holds, and what [`settle`] makes of it is done, or
//!   [`strip`] for the one that is to hold nothing: everything that takes something from
//!   it is tried, and only when all of that is done, what gives it something, in its
//!   order and no further than the first that fails. It stays noted for as long as it is
//!   there, whatever it holds: an environment that holds a role again finds the user it
//!   had.
//! - One that no environment is named as any more is removed, which ends the sessions it
//!   has open, and is no longer noted: its environment is gone, or is another owner's
//!   now, and nothing is to log in as it again. Where Warpgate does not remove it, it is
//!   left with nothing instead, and is to be removed in the round after
//!   ([`Failure::NotRemoved`]).
//!
//! What is given first, where it is not so already, is that the user is kept under its
//! name and let in by a key alone. A user that cannot be kept so is left with nothing
//! ([`Failure::NotKept`]), what it is to hold included: its name is another user's by
//! now, say, and its environment, which logs in under the name, has no use of what the
//! user holds, while whoever called it otherwise might.
//!
//! One user's failure is its own. The others are gone over all the same, as long as
//! Warpgate still stands as it did (see below), and the round after tries again.
//!
//! # What cannot be read
//!
//! That something could not be read is no reason to leave a role in force either. A user
//! is read in three parts, itself, its keys and its roles, and where Warpgate answers and
//! one of them cannot be read, what the others say is to be taken is taken all the same;
//! nothing is given until all of the user could be read. A user that is left with nothing
//! because it cannot be kept is left so by what was read of it before, and nothing is read
//! again for that. Only where Warpgate gives no answer at all while a user is read is the
//! user left for the round after: each asking is a wait, and what would be asked next
//! would likely get no answer either. What it said of the user before that is known all
//! the same, and is gone by as far as the user's key goes (see the keys, below).
//!
//! # Whose a user is, and whether it is there
//!
//! A user of ProxyBox's is known by what Warpgate knows it by, or by its mark while that
//! is not noted yet, and never by what it is called: an administrator may call it
//! otherwise, and it is ProxyBox's all the same, to be put back under its name or to be
//! left with nothing. Were it looked for by its name, a user called otherwise would pass
//! for gone, and would keep what it holds with nothing noted of it any more.
//!
//! That a user is not there is said by all the users Warpgate has, among which it is not.
//! An answer that there is no such user is not enough ([`Failure::NotGone`]): it is as
//! good as whatever gave it, and a list of users is what only Warpgate gives. The users
//! are read once in a round, when it begins.
//!
//! # The names under the prefix
//!
//! Every name that begins with ProxyBox's prefix and a dot is ProxyBox's to give, and
//! nobody else is to make a user under one. A user that is there all the same, and that
//! ProxyBox did not make, is removed when a round begins ([`Stranger`]), whatever it is
//! called beyond the prefix and whoever made it: it stands where a user of ProxyBox's
//! may have to stand. So a name that somebody took is free again in the same round, and
//! a ProxyBox that lost what it had noted finds the users it made before removed and
//! makes them anew. The one user never removed is the one whose token ProxyBox speaks to
//! Warpgate with. Warpgate itself keeps a token from removing a user that holds admin
//! permissions the token does not: such a user stays, and is said to.
//!
//! # The keys
//!
//! The key a user is let in by is ProxyBox's to make and to hold, in memory and nowhere
//! else ([`Keys`]). It is made when the user is first given one, so a ProxyBox that has
//! just started holds none: each user then gets a new key, and the one it had is taken
//! from it like any key ProxyBox does not know.
//!
//! For a user that no environment is to have, ProxyBox holds no key from the moment a
//! round begins that is about it, before Warpgate is asked anything at all. What Warpgate
//! keeps of such a user may take a while to go: Warpgate may be away, or none to keep
//! users at, the token being past its end, say. The key that would let something in as
//! the user does not wait for that.
//!
//! A key that is held is not by that alone one to log in with. That takes two things
//! ([`Keys::usable`]):
//!
//! - The user was what its environment is to have ([`Outcome::Kept`]) the last time it was
//!   gone over and Warpgate said how it stands. A going-over that fails otherwise leaves
//!   the user something else than it is to be, or nobody knows what, and its key is good
//!   for nothing until a round has put that right. One in which Warpgate gave no answer
//!   when it was asked about the user changed nothing there and says nothing of the user:
//!   the key is as good as it was before, as it is after a round that was not gone
//!   through at all, or that did not come to the user. Unless Warpgate had answered about
//!   a part of the user first, and that part was not what it is to be, or could not be
//!   read: so much is known of the user then, and its key is good for nothing, as it
//!   would be had Warpgate answered to the end. A user that is called otherwise by now,
//!   say, is let in to nothing under its name, and Warpgate counts each login signed for
//!   it as one that failed.
//! - The roles the policy gives the environment at that moment are the ones the user was
//!   kept with, each to the same end. What the policy gives may have changed since, by an
//!   approval or by a revocation, and Warpgate holds the change only once a round has come
//!   to the user. Until then nothing is signed for the environment: a role that was
//!   revoked lets nothing new in, though Warpgate still holds it. That a role has run out
//!   since is no difference: Warpgate ends it by itself, at the end it was given with.
//!
//! And a key is good for nothing from the moment a round finds its user otherwise than it
//! is to be, and sets out to change it, until a round has left the user kept again: that
//! round, or a later one where that round fails, or leaves the user as it is (below). What
//! Warpgate holds in between is neither what the key was good for nor yet what it will be
//! good for. Should a role be revoked while the round is giving it, the policy gives once
//! more what the user was last kept with, and Warpgate holds the role until the round
//! after has taken it: the key is not to say then that the user is as it was last kept. A
//! user that a round finds as it is to be is not changed, and its key is good all the
//! while.
//!
//! So while Warpgate is away, or none to keep users at, an environment whose roles did not
//! change goes on logging in with what Warpgate holds for it, which is what it is to hold;
//! and one whose roles changed waits for the round that can make it so.
//!
//! # Why there is no key
//!
//! An environment that holds a role and is signed for nothing is told why, so the rounds
//! leave that with the keys, for whoever asks ([`Keys::to_log_in`], [`NoKey`]): why the
//! last round was not gone through to its end, where it was not, and, for each user an
//! environment is to have, what going over it last failed by. The first is over as soon
//! as a round finds Warpgate one to keep users at again, the second when a round has kept
//! the user. While neither says anything, the user waits for a round, and nothing is
//! known to be in its way.
//!
//! What is left there is the kind of thing that is in the way, and no more: that is what
//! an environment is told. What exactly Warpgate answered, or what could not be done, is
//! in the log.
//!
//! # What the roles reach
//!
//! A role is nothing to an environment without the targets it reaches, and Warpgate tells
//! those to its administrators alone. So a round that has come to every user asks, last
//! of all, which targets each role reaches that a user of the round is to hold, and leaves
//! the answers with the keys, for whoever tells an environment what it has
//! ([`Keys::reached_by`]): the targets a login over SSH reaches, by what they are called
//! and what their administrators say of them, and nothing of where they are.
//!
//! It asks after the users, so that nothing a user is to lose waits for it, and not in a
//! round that was cut. What a role reaches is then what the last round to ask was told.
//! A role Warpgate would not say it of has nothing known of it; one Warpgate gave no
//! answer about has what was known before, and the roles after it are not asked about in
//! that round, each asking being a wait.
//!
//! # Round after round
//!
//! While ProxyBox runs, a [`Keeper`] goes through a round when it starts, one every
//! [`BETWEEN_ROUNDS`] after, and one as soon as what the policy gives changes otherwise
//! than by time passing: the definitions are replaced, a request is approved, or an
//! approval is revoked. Each goes over the environments as the permission sets have them
//! at the moment it begins.
//!
//! So what an approval gives is at Warpgate as soon as a round has come to the user, and
//! what is revoked is taken there as soon. That is not the moment of the change itself. A
//! round under way was worked out from the sets as they were when it began: it is gone
//! through to its end, and the next begins at once. Until that one has come to the user,
//! a role that was revoked is still held there.
//!
//! What a round was worked out to do for a user may be overtaken by the time it comes to
//! that user: an approval it is to give a role for was revoked meanwhile, say. So before
//! a round makes a user for an environment, or gives the user of one anything, it asks
//! whether the policy still gives the environment what it gave when the round began
//! ([`Wanted::stands`]). Where it does not, the round makes no user and gives nothing
//! ([`Outcome::Overtaken`]), and the round the change set off makes the user what it is
//! to be. Until that one has, the user's key is good for nothing: the user was found
//! otherwise than a round would have it, and nothing has made it what it is to be since.
//! A role is thus given only if the policy gives it at that moment; what is decided after
//! that, while the round is still giving to the very user, is too late for that round,
//! and is why the user's key is good for nothing while that goes on.
//!
//! What a round is to take from a user it takes without asking, and before it asks. The
//! policy did not give that when the round began, so it was to go then, whatever was
//! decided since. Were it left for the round after, a role that was revoked would stay in
//! force for a round longer whenever something else changed for the same environment
//! meanwhile, and the sessions it let in would stay open as long. Should the policy give
//! it again by now, the round after gives it anew. A user from which something was taken
//! and to which nothing was to be given is what the round has for it, and is kept so.
//!
//! This is asked of a user that an environment is to have. A user that none is to have, by
//! the policy as it was when the round began, is left with nothing or removed without
//! asking: should its environment hold a role again by then, the round after gives the
//! user what it is to hold, and nothing was held meanwhile that the policy did not give.
//!
//! The rounds by time are for what changes at Warpgate, which tells nobody: what an
//! administrator gives a user by hand is taken within that time.
//!
//! # A Warpgate that goes away
//!
//! A round has no time it is to be done in. A Warpgate that is slow is waited for, one
//! call after the other: a round that was ended when its time was up would end at the same
//! user every time, and never come to those after it.
//!
//! What ends a round before it has come to every user is a Warpgate that no longer stands
//! as it did when the round began ([`Cut`]). After a user that could not be made what it
//! is to be, or one ProxyBox did not make that could not be removed, and before the next,
//! Warpgate is asked again which release it is and what the token may do. Where it gives
//! no answer to go by, each further asking would be a wait; where it is none to keep
//! users at any more, nothing is to be changed there. Either way the round ends, and the
//! users it did not come to are left for the next. As long as Warpgate answers as it did,
//! one call that fails ends nothing.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use jiff::Timestamp;
use mondenkind_core::WarpgateRole;
use mondenkind_store::{Store, StoreError, WarpgateMark};
use mondenkind_warpgate::{
    Api, ApiError, Permissions, PublicKey, Role, Target, TargetKind, User, UserId,
};
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::ssh::{Generated, SshKeyError};
use crate::state::{self, SharedPolicy};
use crate::warpgate::{Fit, Standing, Unfit, ask};
use crate::warpgate_names::UserPrefix;
use crate::warpgate_plan::{AsIs, Give, Take, ToBe, settle, strip};
use crate::warpgate_round::{Case, Need, Round, Unnamed, Wanted, description, has_mark};

/// What the key ProxyBox gives a user is called at Warpgate, for whoever looks at the user
/// there.
pub const KEY_LABEL: &str = "mondenkind";

/// A key ProxyBox holds for one of its users at Warpgate.
struct Key {
    pair: Generated,
    /// What the user was when a round last left it what its environment is to have
    /// ([`Outcome::Kept`]). None until a round has, and from the moment a round finds the
    /// user otherwise and sets out to change it, or cannot say what it is, until a round
    /// has kept it again.
    settled: Option<Settled>,
}

/// A user as the round that kept it left it.
struct Settled {
    /// The roles the user was to hold, each with its end.
    with: BTreeMap<WarpgateRole, Option<Timestamp>>,
    /// Those of them Warpgate had no role called as, so that the user holds nothing for
    /// them.
    missing: Vec<WarpgateRole>,
}

impl Key {
    /// Whether the key is one to log in with at `now`, when the policy gives the user's
    /// environment the roles `given`: the user was kept, with those roles and no others,
    /// each to the same end. A role it was kept with that has run out since is not counted:
    /// Warpgate ends it by itself, and the policy gives it no longer. An environment that
    /// is given no role at all has nothing to log in for.
    ///
    /// When a role has run out is told here by ProxyBox's clock and at Warpgate by its
    /// own, which are taken to agree; the end Warpgate is given is the policy's cut down
    /// to the whole second, so what little they differ by it mostly ends the role first.
    fn serves(&self, given: &BTreeMap<WarpgateRole, Option<Timestamp>>, now: Timestamp) -> bool {
        let Some(settled) = &self.settled else {
            return false;
        };
        let still = settled
            .with
            .iter()
            .filter(|(_, end)| end.is_none_or(|end| now < end));
        !given.is_empty() && still.eq(given)
    }

    /// The roles among `given` that Warpgate had none called as when the user was last
    /// kept. One it lacked then that has run out since is no longer the environment's,
    /// and is not said.
    fn missing(&self, given: &BTreeMap<WarpgateRole, Option<Timestamp>>) -> Vec<WarpgateRole> {
        let missing = self.settled.iter().flat_map(|settled| &settled.missing);
        missing
            .filter(|role| given.contains_key(*role))
            .cloned()
            .collect()
    }
}

/// A key to log in with as a user at Warpgate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Usable {
    /// As OpenSSH writes a public key.
    pub public_key: String,
    /// The roles the policy gives the user's environment that Warpgate has none called
    /// as: found so when a round last kept the user. The user holds the others, and
    /// nothing for these, so that they let it in to nothing.
    pub missing: Vec<WarpgateRole>,
}

/// Why there is no key to log in with as a user, at some moment: for whoever tells an
/// environment why no login is signed for it. It says what kind of thing is in the way and
/// no more. What exactly Warpgate answered, or what could not be done, the [`Keeper`] says
/// in the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoKey {
    /// The environment is given no role, and has nothing to log in for.
    NoRole,
    /// Nothing is known to be in the way. No round has come to the user since its
    /// environment was given what it is given now, or since ProxyBox started, and one is
    /// on its way: what changes what the policy gives sets a round off at once.
    NotYet,
    /// Warpgate gave no answer to go by, when the last round began or while it was under
    /// way. The rounds go on asking.
    Silent,
    /// Warpgate answered, and is none to keep users at: no round is gone through there
    /// until somebody has put that right.
    Unfit(Unfit),
    /// The last round was not gone through for something else: the roles Warpgate has
    /// could not be read, or what ProxyBox noted of its users could not.
    Unread,
    /// The user's name is somebody else's at Warpgate, and Warpgate does not remove
    /// theirs ([`Failure::NameTaken`]).
    NameTaken,
    /// Warpgate does not keep the user under its name as one let in by a key alone
    /// ([`Failure::NotKept`]).
    NotKept,
    /// Something else could not be done for the user when a round last came to it.
    Failed,
}

impl NoKey {
    /// Why no user is made what it is to be by a round that was not gone through, or not
    /// to its end.
    fn after(halted: &Halted) -> Self {
        match halted {
            Halted::Unfit(unfit) => Self::Unfit(unfit.clone()),
            Halted::Silent(_) | Halted::Roles(ApiError::Transport(_)) => Self::Silent,
            Halted::Roles(_) | Halted::Noted(_) => Self::Unread,
        }
    }

    /// Why a user is not what it is to be after a going-over that failed by `failure`.
    fn of(failure: &Failure) -> Self {
        match failure {
            Failure::Warpgate(ApiError::Transport(_)) => Self::Silent,
            Failure::NameTaken => Self::NameTaken,
            Failure::NotKept { .. } => Self::NotKept,
            _ => Self::Failed,
        }
    }
}

/// A target as an environment is told of one: something its user logs in to at Warpgate
/// over SSH, by a login that names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reached {
    /// What a login names.
    pub name: String,
    /// What Warpgate's administrators say of it.
    pub description: String,
}

/// What a round was told of the targets a role reaches.
#[derive(Debug)]
pub struct RoleTargets {
    pub role: WarpgateRole,
    /// The targets it reaches over SSH, in the order of their names; or why Warpgate did
    /// not say.
    pub reached: Result<Vec<Reached>, ApiError>,
}

/// Those of a role's targets that a login over SSH reaches and can name: a name with
/// nothing in it, or with a control character, is none a login says.
fn over_ssh(targets: Vec<Target>) -> Vec<Reached> {
    let named = |name: &str| !name.is_empty() && !name.chars().any(char::is_control);
    targets
        .into_iter()
        .filter(|target| target.kind == TargetKind::Ssh && named(&target.name))
        .map(|target| Reached {
            name: target.name,
            description: target.description,
        })
        .collect()
}

/// The roles the users of a round are to hold.
fn wanted_roles(round: &Round) -> BTreeSet<&WarpgateRole> {
    let wanted = round.cases.iter().filter_map(Case::wanted);
    wanted.flat_map(|wanted| wanted.roles.keys()).collect()
}

/// Asks Warpgate which targets each of `wanted` reaches, among the roles it has (`roles`),
/// one after the other in the order of their names. Where it gives no answer the roles
/// after that one are not asked about: each asking would be a wait.
async fn targets_reached(
    api: &Api,
    roles: &[Role],
    wanted: &BTreeSet<&WarpgateRole>,
) -> Vec<RoleTargets> {
    let mut told = Vec::new();
    for role in wanted {
        let Some(known) = roles.iter().find(|known| known.name == role.as_str()) else {
            continue;
        };
        let reached = api.targets_of(known.id).await.map(over_ssh);
        let no_answer = matches!(reached, Err(ApiError::Transport(_)));
        told.push(RoleTargets {
            role: (*role).clone(),
            reached,
        });
        if no_answer {
            break;
        }
    }
    told
}

/// What [`Keys`] holds: the keys, and what the rounds leave with them.
#[derive(Default)]
struct Known {
    /// The keys, by the names the users are noted under.
    keys: BTreeMap<String, Key>,
    /// Why the last round was not gone through, or not to its end, where it was not. None
    /// from the moment a round finds Warpgate one to keep users at.
    halted: Option<NoKey>,
    /// Why going over a user did not leave it what its environment is to have, the last
    /// time a round found something out about it: by the name the user is noted under, or
    /// is to be. For the users an environment is to have, and for no others.
    hindered: BTreeMap<String, NoKey>,
    /// The targets each role reaches over SSH, as the last round that asked Warpgate was
    /// told. For the roles a user is to hold and Warpgate has, as far as it said.
    targets: BTreeMap<WarpgateRole, Vec<Reached>>,
}

/// The keys ProxyBox holds for its users at Warpgate, by the names the users are noted
/// under. Made here and held here alone: none is written anywhere.
///
/// Whoever has a copy of this holds the same keys: the rounds, which make them and drop
/// them, and whatever signs logins with them. With each key goes whether it is one to log
/// in with now ([`Keys::usable`]), and with the keys, why a user has none to log in with
/// where it has none ([`Keys::to_log_in`]), and which targets the roles reach
/// ([`Keys::reached_by`]).
#[derive(Clone, Default)]
pub struct Keys(Arc<Mutex<Known>>);

impl std::fmt::Debug for Keys {
    /// Whose there are, and nothing of the keys.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.known().keys.keys()).finish()
    }
}

impl Keys {
    /// What is held, for as long as one thing is done with it: never while Warpgate is
    /// waited for. A lock somebody panicked under is as good as any: nothing here is ever
    /// left half done.
    fn known(&self) -> MutexGuard<'_, Known> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The key held for the user of that name, as OpenSSH writes a public key: whether or
    /// not it is one to log in with now.
    pub fn line(&self, username: &str) -> Option<String> {
        let known = self.known();
        let key = known.keys.get(username);
        key.map(|key| key.pair.public_key.clone())
    }

    /// The key the user of that name may log in with at `now`, where there is one, and
    /// why there is none, where there is not. `given` are the roles the policy gives the
    /// user's environment at `now`, each with its end.
    ///
    /// There is one when ProxyBox holds a key for the user, the user was what its
    /// environment is to have the last time a round went over it and Warpgate said how it
    /// stands, no round has found it otherwise or set out to change it since, and it was
    /// kept then with the roles `given`: see the module on why.
    ///
    /// Where there is none though the environment is given a role, why is, first, why the
    /// last round was not gone through to its end, where it was not: whatever else is in
    /// the user's way, nothing is put right before a round is gone through again. Then,
    /// what going over the user last failed by. And where neither says anything, a round
    /// has yet to come to the user ([`NoKey::NotYet`]).
    pub fn to_log_in(
        &self,
        username: &str,
        given: &BTreeMap<WarpgateRole, Option<Timestamp>>,
        now: Timestamp,
    ) -> Result<Usable, NoKey> {
        let known = self.known();
        let key = known.keys.get(username);
        match key.filter(|key| key.serves(given, now)) {
            Some(key) => Ok(Usable {
                public_key: key.pair.public_key.clone(),
                missing: key.missing(given),
            }),
            None if given.is_empty() => Err(NoKey::NoRole),
            None => {
                let why = known.halted.as_ref();
                let why = why.or_else(|| known.hindered.get(username));
                Err(why.cloned().unwrap_or(NoKey::NotYet))
            }
        }
    }

    /// The key the user of that name may log in with at `now`, as OpenSSH writes a public
    /// key, where there is one ([`to_log_in`](Self::to_log_in)).
    pub fn usable(
        &self,
        username: &str,
        given: &BTreeMap<WarpgateRole, Option<Timestamp>>,
        now: Timestamp,
    ) -> Option<String> {
        let usable = self.to_log_in(username, given, now).ok()?;
        Some(usable.public_key)
    }

    /// The signature over `data` of the key the user of that name may log in with at
    /// `now`, as SSH carries a signature, where that key is `key`, as SSH carries a public
    /// key. None where there is no key to log in with ([`usable`](Self::usable)), and none
    /// where it is another than the one asked for: a round may have given the user a new
    /// key since whoever asks last looked, and what names one key is not signed with
    /// another. Whether `data` is something to sign is for whoever asks to have decided
    /// ([`crate::warpgate_login::decide`]).
    pub fn sign(
        &self,
        username: &str,
        given: &BTreeMap<WarpgateRole, Option<Timestamp>>,
        now: Timestamp,
        key: &[u8],
        data: &[u8],
    ) -> Option<Result<Vec<u8>, SshKeyError>> {
        let known = self.known();
        let held = known.keys.get(username);
        let held = held.filter(|held| held.serves(given, now))?;
        let its_own = crate::ssh::blob_of_line(&held.pair.public_key);
        (its_own.as_deref() == Some(key)).then(|| crate::ssh::sign(&held.pair.value, data))
    }

    /// The key held for the user of that name, one being made first where none is held.
    fn made(&self, username: &str) -> Result<String, SshKeyError> {
        let mut known = self.known();
        let key = match known.keys.entry(username.to_owned()) {
            Entry::Occupied(key) => key.into_mut(),
            // The line ends with whose key it is, for whoever is shown it.
            Entry::Vacant(none) => none.insert(Key {
                pair: crate::ssh::generate(username)?,
                settled: None,
            }),
        };
        Ok(key.pair.public_key.clone())
    }

    /// Holds no key for the user of that name any more.
    fn forget(&self, username: &str) {
        self.known().keys.remove(username);
    }

    /// Holds no key any more for the users of `round` that no environment is to have:
    /// nothing is to be let in as one of them. And nothing is left said of why a user is
    /// not what it is to be, other than for the users `round` has an environment have:
    /// should one of the others be wanted again, what kept it from being what it was to be
    /// then says nothing of it now.
    fn forget_unwanted(&self, round: &Round) {
        let mut known = self.known();
        let mut wanted = BTreeSet::new();
        for case in &round.cases {
            match case.wanted() {
                Some(_) => {
                    wanted.insert(case.username());
                }
                None => {
                    known.keys.remove(case.username());
                }
            }
        }
        known
            .hindered
            .retain(|username, _| wanted.contains(username.as_str()));
    }

    /// Notes that the user of that name is not what a round would have it be, and is
    /// about to be changed. Its key is none to log in with from here until a round has
    /// left the user what its environment is to have ([`heed`](Self::heed)), and nothing
    /// else makes it good again: not that the round then leaves the user as it is, nor
    /// that it fails.
    fn unsettle(&self, username: &str) {
        if let Some(key) = self.known().keys.get_mut(username) {
            key.settled = None;
        }
    }

    /// Notes what going over a user of a round came to: as far as its key goes, whether
    /// the key is one to log in with from here on, and with which roles given; and why the
    /// user is not what its environment is to have, where it is not.
    fn heed(&self, case: &Case, came_to: &Result<Outcome, Failure>) {
        let mut known = self.known();
        let username = case.username();
        match (came_to, case.wanted()) {
            // It is not what its environment is to have, and this is what it failed by:
            // also where Warpgate gave no answer, which says nothing of the user and is
            // what kept the round from making it what it is to be.
            (Err(failure), Some(_)) => {
                let why = NoKey::of(failure);
                known.hindered.insert(username.to_owned(), why);
            }
            // The round gave it nothing, and so did not find out whether what going over
            // it failed by before is over: that stays said, if anything was, until the
            // round after.
            (Ok(Outcome::Overtaken), Some(_)) => {}
            // Kept, or one no environment is to have: nothing is in its way.
            _ => {
                known.hindered.remove(username);
            }
        }
        let Some(key) = known.keys.get_mut(username) else {
            return;
        };
        match (came_to, case.wanted()) {
            // What it was kept with is what its key is good for.
            (Ok(Outcome::Kept { missing }), Some(wanted)) => {
                key.settled = Some(Settled {
                    with: wanted.roles.clone(),
                    missing: missing.clone(),
                });
            }
            // Warpgate gave no answer when it was asked about the user, and a user is read
            // before anything of it is changed. So nothing was changed there, and the key
            // is left as whoever read the user left it: as good as it was, where Warpgate
            // said nothing of the user at all, or nothing but that it is what it is to
            // be; and good for nothing, where it answered about a part of the user first
            // and that part was something else ([`Hands::go_by_the_parts_read`]).
            (Err(Failure::Warpgate(ApiError::Transport(_))), _) => {}
            // It is not what its environment is to have, or nobody knows what it is: also
            // where a round found it otherwise and gave it nothing, being overtaken.
            _ => key.settled = None,
        }
    }

    /// Notes that a round was not gone through, or not to its end, and why. Until a round
    /// finds Warpgate one to keep users at again ([`found_fit`](Self::found_fit)), that is
    /// why a user that is not what it is to be stays so.
    fn halted(&self, why: &Halted) {
        self.known().halted = Some(NoKey::after(why));
    }

    /// Notes that Warpgate answered a round as one to keep users at: whatever kept the
    /// round before from being gone through is over.
    fn found_fit(&self) {
        self.known().halted = None;
    }

    /// The targets each of `roles` reaches over SSH, in the order of their names, as a
    /// round was last told at Warpgate. A role is not among them where nothing is known
    /// of it: no round has asked yet, Warpgate has no role called so, or it did not say.
    pub fn reached_by<'a>(
        &self,
        roles: impl IntoIterator<Item = &'a WarpgateRole>,
    ) -> BTreeMap<WarpgateRole, Vec<Reached>> {
        let known = self.known();
        let known_of = |role: &WarpgateRole| Some((role.clone(), known.targets.get(role)?.clone()));
        roles.into_iter().filter_map(known_of).collect()
    }

    /// Notes what a round was told of the targets the roles reach: `wanted` are the roles
    /// its users are to hold, `roles` the ones Warpgate has, and `told` what Warpgate
    /// said of those it was asked about.
    fn heed_targets(&self, wanted: &BTreeSet<&WarpgateRole>, roles: &[Role], told: &[RoleTargets]) {
        let mut known = self.known();
        // What a role reaches that nobody is to hold is for nobody to be told, and a
        // role Warpgate has none called as reaches nothing.
        let there = |role: &WarpgateRole| roles.iter().any(|known| known.name == role.as_str());
        known
            .targets
            .retain(|role, _| wanted.contains(role) && there(role));
        for RoleTargets { role, reached } in told {
            match reached {
                Ok(reached) => {
                    known.targets.insert(role.clone(), reached.clone());
                }
                // No answer: nothing is known that was not known before.
                Err(ApiError::Transport(_)) => {}
                // It answered, and did not say: what was known may be so no longer.
                Err(_) => {
                    known.targets.remove(role);
                }
            }
        }
    }
}

/// Why a round was not gone through: nothing was read of the users, and nothing changed
/// at Warpgate. Or, in a [`Cut`], why it was gone through no further.
#[derive(Debug, thiserror::Error)]
pub enum Halted {
    /// Warpgate answered, and is none to keep users at.
    #[error("{0}")]
    Unfit(Unfit),
    /// Asked which release it is, Warpgate gave no answer to go by.
    #[error("{0}")]
    Silent(ApiError),
    #[error("the roles Warpgate has could not be read: {0}")]
    Roles(ApiError),
    /// Said by [`Keeper::round`], before Warpgate is asked anything.
    #[error("what ProxyBox noted of the users it made could not be read: {0}")]
    Noted(StoreError),
}

/// What a round came to.
#[derive(Debug)]
pub struct Report {
    /// Warpgate as it answered before anything was done.
    pub fit: Fit,
    /// The users under ProxyBox's prefix that ProxyBox did not make and asked Warpgate to
    /// remove, each with what came of it; or why they could not be looked for, in which
    /// case none was removed.
    pub strangers: Result<Vec<Stranger>, Failure>,
    /// The users of the round that were gone over, in its order, each with what became of
    /// it: all of them, unless the round was [cut](Self::cut).
    pub users: Vec<GoneOver>,
    /// Where the round ended before it had come to every user: why, and whom it did not
    /// come to.
    pub cut: Option<Cut>,
    /// The roles Warpgate was asked the targets of, each with what it said: the roles the
    /// users of the round are to hold and Warpgate has, in the order of their names. None
    /// in a round that was cut, and none after one about which Warpgate gave no answer.
    pub targets: Vec<RoleTargets>,
}

/// A round that ended early, because Warpgate no longer stood as it did when the round
/// began.
#[derive(Debug)]
pub struct Cut {
    /// How Warpgate stood when it was asked again, after something had failed: none to
    /// keep users at any more ([`Halted::Unfit`]), or giving no answer to go by
    /// ([`Halted::Silent`]).
    pub why: Halted,
    /// The users of the round it did not come to, by the names they are noted under or
    /// are to be, in the round's order. Nothing was asked about them, and nothing changed:
    /// they are for the round after.
    pub left: Vec<String>,
}

/// A user at Warpgate under ProxyBox's prefix that ProxyBox did not make.
#[derive(Debug)]
pub struct Stranger {
    pub username: String,
    /// What it was described as, for whoever wonders what it was.
    pub description: String,
    /// Whether Warpgate removed it. Where it did not, the user is still there.
    pub removed: Result<(), ApiError>,
}

/// One user of a round, and what going over it came to.
#[derive(Debug)]
pub struct GoneOver {
    /// The name the user is noted under, or was to be.
    pub username: String,
    pub came_to: Result<Outcome, Failure>,
}

/// What a user is once it was gone over and nothing failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It is what its environment is to have: known under its name, let in by the key
    /// ProxyBox holds for it and by nothing else, and holding the roles the permission
    /// sets say and no other, as far as Warpgate has them. `missing` are the ones it has
    /// not.
    Kept { missing: Vec<WarpgateRole> },
    /// Its environment holds no role now. It is there, noted as ProxyBox's, and holds no
    /// role and no key.
    Stripped,
    /// No environment is named as it any more. Warpgate removed it, with the sessions it
    /// had open, and it is no longer noted.
    Removed,
    /// Nothing is to have it, and Warpgate has none of ProxyBox's under the name: it is no
    /// longer noted.
    Forgotten,
    /// It was to be given something, or is not there yet, and what the policy gives its
    /// environment is no longer what the round goes by: something was approved or revoked,
    /// or the definitions were replaced, since the round began. Nothing was given to it,
    /// and no user made; what the round was to take from it is taken all the same. The
    /// round that the change set off is the one to make the user what it is to be, and
    /// until it has, the user's key is none to log in with.
    Overtaken,
}

/// Why a user is not what it is to be after a round.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// Warpgate did not say what was asked of the user, or did not make it.
    #[error("{0}")]
    Warpgate(#[from] ApiError),
    #[error("store: {0}")]
    Store(#[from] StoreError),
    /// What is noted of the user is not what the round went by: noted where nothing was,
    /// or not noted where it was. Nothing but another round going on at the same time
    /// does that.
    #[error("what is noted of the user changed while it was gone over")]
    Noted,
    /// No user bears the mark the name is noted with, and the name is some user's: one
    /// that ProxyBox did not make, and that is there still although such users are
    /// removed when a round begins. Warpgate did not remove it, as it does not where the
    /// user holds admin permissions the token lacks, or the users could not be looked
    /// through then. No user is made beside it.
    #[error(
        "Warpgate has a user of this name that ProxyBox did not make and that is still there; the environment has no user until the name is free"
    )]
    NameTaken,
    /// Asked for the user, Warpgate answered that there is none, and the user is among
    /// all the users it has.
    ///
    /// "No such user" is as good as whatever gave it: something that stands in front of
    /// Warpgate and answers in its place while it is away says it of every user. Were a
    /// user forgotten on that, it would be nobody's from then on, with the roles it
    /// holds, and its name would be taken to ProxyBox. So that answer is never what a user
    /// is taken for gone on. All the users are asked for, a list nothing but Warpgate
    /// gives, and a user is gone when it is not among them: whatever it is called by now,
    /// since it is looked for by what Warpgate knows it by.
    #[error(
        "Warpgate answered that it has no such user, and has it among its users; the user is not taken for gone"
    )]
    NotGone,
    /// What was to be taken from the user and could not be. The rest was taken; nothing
    /// was given.
    #[error("could not be taken: {}; nothing was given", each(.0))]
    NotTaken(Vec<(Take, ApiError)>),
    /// What could not be given. Nothing that comes after it was given either.
    #[error("{what} could not be given: {error}")]
    NotGiven { what: String, error: ApiError },
    /// The user could not be kept as what a key and a role are for: under its name, and let
    /// in by a key alone. `why` says what came of asking Warpgate to keep it so: it
    /// refused, as it does where the name is another user's by now, or it took the user and
    /// says it keeps it otherwise.
    ///
    /// Such a user is left with nothing. Every role and every key is taken from it, those
    /// it is to have too, in every round for as long as it cannot be kept: what it holds
    /// is for an environment that logs in under the user's name with ProxyBox's key, and
    /// that is not what this user is. `left` is why not everything could be taken, where it
    /// could not.
    #[error(
        "it could not be kept under its name, let in by a key alone ({why}), {}",
        left_with(.left)
    )]
    NotKept {
        why: String,
        left: Option<Box<Failure>>,
    },
    /// No environment is named as the user any more, and Warpgate, asked to remove it,
    /// answered that it does not: as it does where somebody gave the user admin
    /// permissions the token lacks.
    ///
    /// Such a user is left with nothing instead, and is asked to be removed again in every
    /// round for as long as it is there. `left` is why not everything could be taken,
    /// where it could not. Where Warpgate keeps the token from removing a user, it keeps
    /// the token from changing that user at all, so such a one stays as it is there. What
    /// would let something in as it by ProxyBox's doing is gone all the same: ProxyBox
    /// holds no key for a user that no environment is to have.
    #[error("it is to be removed, and Warpgate did not remove it ({error}), {}", left_with(.left))]
    NotRemoved {
        error: ApiError,
        left: Option<Box<Failure>>,
    },
    #[error("{0}")]
    Key(#[from] SshKeyError),
}

/// What became of what a user held when it could not be kept, or not be removed.
fn left_with(left: &Option<Box<Failure>>) -> String {
    let not_all = "and not everything could be taken from it";
    match left.as_deref() {
        None => "and everything was taken from it".to_owned(),
        Some(Failure::NotTaken(failed)) => format!("{not_all}: {}", each(failed)),
        Some(failure) => format!("{not_all}: {failure}"),
    }
}

/// What could not be taken, each with why.
fn each(failed: &[(Take, ApiError)]) -> String {
    let each: Vec<String> = failed
        .iter()
        .map(|(take, error)| format!("{} ({error})", said(take)))
        .collect();
    each.join(", ")
}

/// What reading a part of a user came to, where Warpgate answered: the part, or that it
/// could not be read and why. Where Warpgate gave no answer at all, that is what going
/// over the user comes to: nothing more is asked about a user of a Warpgate that does not
/// answer, each asking being a wait.
fn read<T>(read: Result<T, ApiError>) -> Result<Result<T, ApiError>, Failure> {
    match read {
        Err(silent @ ApiError::Transport(_)) => Err(silent.into()),
        answered => Ok(answered),
    }
}

/// What was read, or nothing where it could not be read, and why it could not.
fn or_nothing<T>(read: Result<Vec<T>, ApiError>) -> (Vec<T>, Option<ApiError>) {
    match read {
        Ok(all) => (all, None),
        Err(error) => (Vec::new(), Some(error)),
    }
}

/// What is taken, in words.
fn said(take: &Take) -> String {
    match take {
        Take::Role { name, .. } => format!("the role {name:?}"),
        Take::Sooner { name, until, .. } => format!("the role {name:?} after {until}"),
        Take::Key { label, .. } => format!("the key {label:?}"),
    }
}

/// Goes through a round: asks Warpgate whether it is one to keep users at, and if so
/// removes the users under `prefix` that ProxyBox did not make, and then goes over each
/// user of the round. `keys` are the keys ProxyBox holds, to be handed in again with every
/// round; `prefix` is what the names of ProxyBox's users begin with, the one the round was
/// worked out under; `now` is when the users noted in this round are noted to have been
/// begun.
///
/// What comes back says of each user what became of it. A user that is
/// [kept](Outcome::Kept) is let in by the key `keys` has for it, and that key is one to
/// log in with from then on, for as long as the policy gives what the user was kept with
/// ([`Keys::usable`]); the key of a user that could not be made what it is to be is none
/// to log in with. For the users of the round that no environment is to have, `keys` has
/// none any more once this is called, whether or not the round is then gone through.
///
/// `stands` says, when it is asked, whether the policy as it is at that moment still has
/// an environment hold what the round has for its user ([`Wanted::stands`]). A round goes
/// by the policy as it was when the round was worked out, and may come to a user a good
/// while later. Before it makes the user, or gives the user anything, it asks, and where
/// the policy gives something else by now it does neither ([`Outcome::Overtaken`]): what
/// it would give may have been revoked since. What it is to take from the user it takes
/// without asking. The key of a user that was given nothing so is none to log in with
/// until a round has kept the user.
///
/// After a user that failed, and before the next, Warpgate is asked again how it stands.
/// Where it no longer stands as it did, the round ends there ([`Cut`]): each asking of a
/// Warpgate that is away is a wait, and at one that is none to keep users at any more
/// nothing is to be changed.
///
/// Why a user has no key to log in with once this has come back, `keys` says too
/// ([`Keys::to_log_in`]): why the round was not gone through to its end, where it was not,
/// and otherwise what going over the user failed by.
pub async fn go_over(
    api: &Api,
    store: &Store,
    keys: &Keys,
    prefix: &UserPrefix,
    round: &Round,
    stands: &(dyn Fn(&Wanted) -> bool + Sync),
    now: Timestamp,
) -> Result<Report, Halted> {
    // First of all, and whatever becomes of the round: this much is ProxyBox's own to do,
    // also where Warpgate is away, or none to keep users at.
    keys.forget_unwanted(round);
    let came_to = go_through(api, store, keys, prefix, round, stands, now).await;
    // A round that ended before it had come to every user leaves those as they were, and
    // why it ended is why: for whoever asks why one of them has no key to log in with.
    if let Err(why)
    | Ok(Report {
        cut: Some(Cut { why, .. }),
        ..
    }) = &came_to
    {
        keys.halted(why);
    }
    came_to
}

/// Goes through a round, as [`go_over`] says, once the keys of the users no environment
/// is to have are dropped.
async fn go_through(
    api: &Api,
    store: &Store,
    keys: &Keys,
    prefix: &UserPrefix,
    round: &Round,
    stands: &(dyn Fn(&Wanted) -> bool + Sync),
    now: Timestamp,
) -> Result<Report, Halted> {
    let fit = standing(api).await?;
    // Whatever kept the round before from being gone through is over: from here on, why a
    // user is not what it is to be is its own matter, unless this round ends early too.
    keys.found_fit();
    let names = |cases: &[Case]| -> Vec<String> {
        let name = |case: &Case| case.username().to_owned();
        cases.iter().map(name).collect()
    };
    // First, so that a name one of them has is free when its user is gone over. The users
    // that are left are the ones a user of the round is looked for among.
    let (strangers, all) = match remove_strangers(api, store, prefix, &fit).await {
        Ok(Cleared::All { strangers, left }) => (Ok(strangers), Some(left)),
        Ok(Cleared::NoFurther { strangers, why }) => {
            let left = names(&round.cases);
            return Ok(Report {
                fit,
                strangers: Ok(strangers),
                users: Vec::new(),
                cut: Some(Cut { why, left }),
                targets: Vec::new(),
            });
        }
        Err(failure) => (Err(failure), None),
    };
    if round.cases.is_empty() {
        // Nobody is to hold a role, and what any role reaches is for nobody to be told.
        keys.heed_targets(&BTreeSet::new(), &[], &[]);
        return Ok(Report {
            fit,
            strangers,
            users: Vec::new(),
            cut: None,
            targets: Vec::new(),
        });
    }
    let roles = api.roles().await.map_err(Halted::Roles)?;
    let mut hands = Hands {
        api,
        store,
        keys,
        roles: &roles,
        all,
        stands,
        now,
    };
    let mut users = Vec::with_capacity(round.cases.len());
    let mut cut = None;
    for (at, case) in round.cases.iter().enumerate() {
        let came_to = hands.one(case).await;
        keys.heed(case, &came_to);
        let failed = came_to.is_err();
        users.push(GoneOver {
            username: case.username().to_owned(),
            came_to,
        });
        let rest = &round.cases[at + 1..];
        if failed
            && !rest.is_empty()
            && let Err(why) = standing(api).await
        {
            let left = names(rest);
            cut = Some(Cut { why, left });
            break;
        }
    }
    // Last, where the round came to every user: which targets the roles reach, for the
    // environments to be told. After the users, so that nothing a user is to lose waits
    // for it; and not at a Warpgate that no longer stands as it did.
    let mut targets = Vec::new();
    if cut.is_none() {
        let wanted = wanted_roles(round);
        targets = targets_reached(api, &roles, &wanted).await;
        keys.heed_targets(&wanted, &roles, &targets);
    }
    Ok(Report {
        fit,
        strangers,
        users,
        cut,
        targets,
    })
}

/// Asks Warpgate how it stands: as one to keep users at, or why a round is not gone
/// through there, or no further.
async fn standing(api: &Api) -> Result<Fit, Halted> {
    match ask(api).await {
        Standing::Fit(fit) => Ok(fit),
        Standing::Unfit(unfit) => Err(Halted::Unfit(unfit)),
        Standing::Silent(error) => Err(Halted::Silent(error)),
    }
}

/// What came of removing the users ProxyBox did not make. `strangers` are those Warpgate
/// was asked to remove, each with what came of it.
enum Cleared {
    /// Warpgate was asked to remove every one of them. `left` are the users it has
    /// afterwards.
    All {
        strangers: Vec<Stranger>,
        left: Vec<User>,
    },
    /// After a removal that failed, Warpgate no longer stood as it did when the round
    /// began, which is `why`, and was asked to remove no more.
    NoFurther {
        strangers: Vec<Stranger>,
        why: Halted,
    },
}

/// Removes the users at Warpgate that are under `prefix` and that ProxyBox did not make,
/// each whatever becomes of the others, and says what came of each, and which users
/// Warpgate has afterwards.
///
/// The names under the prefix are ProxyBox's to give, and nobody else's. Its own users
/// are exactly those a round goes over: for each name noted, the one user Warpgate knows
/// by what is noted, or, while that is not noted yet, the first that bears the name's
/// mark, which is the one that will be noted for it. A mark makes no other user
/// ProxyBox's: not a second one that bears it, and none at all once the name's user is
/// noted, or a user described like one of ProxyBox's would be left alone and never gone
/// over. What is noted is read for this at this moment, not taken from what the round was
/// worked out from, so that no user is removed for having been noted since.
///
/// Any other user under the prefix is somebody's mistake, or what a ProxyBox that lost
/// what it had noted left behind, and stands where a user of ProxyBox's may have to
/// stand: it is removed, whatever it is called beyond the prefix. Not removed is the user
/// whose token ProxyBox speaks to Warpgate with, should it be under the prefix: without
/// it nothing would be kept there at all.
///
/// After a removal that failed, and before the next, Warpgate is asked again how it
/// stands, as it is between the users of a round, and where it no longer stands as it did
/// no more are removed.
async fn remove_strangers(
    api: &Api,
    store: &Store,
    prefix: &UserPrefix,
    fit: &Fit,
) -> Result<Cleared, Failure> {
    let all = api.users().await?;
    let noted = store.warpgate_users()?;
    let mut made: BTreeSet<UserId> = BTreeSet::new();
    for row in &noted {
        let its_user = match row.id {
            Some(id) => Some(UserId::from(id)),
            None => {
                let bears = |user: &&User| has_mark(&user.description, row.mark);
                all.iter().find(bears).map(|user| user.id)
            }
        };
        made.extend(its_user);
    }
    let ours = |user: &User| made.contains(&user.id);
    let own = |user: &User| fit.own.as_deref().is_some_and(|own| user.is_named(own));
    let strange = |user: &User| prefix.holds(&user.username) && !ours(user) && !own(user);
    let (strange, mut left): (Vec<User>, Vec<User>) = all.into_iter().partition(strange);
    let mut strangers = Vec::with_capacity(strange.len());
    let mut to_come = strange.len();
    for user in strange {
        to_come -= 1;
        let removed = api.delete_user(user.id).await;
        let failed = removed.is_err();
        let (username, description) = (user.username.clone(), user.description.clone());
        match &removed {
            // Both are whatever somebody wrote at Warpgate, and go into the log in quotes:
            // a line break in one makes no line of its own there.
            Ok(()) => warn!(
                user = ?username,
                ?description,
                "removed a user at Warpgate under ProxyBox's prefix that ProxyBox did not make"
            ),
            // It is still there, and its name is still taken.
            Err(_) => left.push(user),
        }
        strangers.push(Stranger {
            username,
            description,
            removed,
        });
        if failed
            && to_come > 0
            && let Err(why) = standing(api).await
        {
            return Ok(Cleared::NoFurther { strangers, why });
        }
    }
    Ok(Cleared::All { strangers, left })
}

/// How long ProxyBox lets pass at most from the beginning of one round to the beginning of
/// the next.
pub const BETWEEN_ROUNDS: Duration = Duration::from_secs(30);

/// What sets a round off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SetOffBy {
    /// [`BETWEEN_ROUNDS`] have passed since the round before began, or there was none
    /// before.
    Time,
    /// What the policy gives changed.
    Change,
}

/// When the rounds begin: the first at once, and then one whenever [`BETWEEN_ROUNDS`] have
/// passed since the last began, or sooner, as soon as what the policy gives changes.
///
/// The rounds by time are for what changes at Warpgate, which tells nobody: what an
/// administrator gives a user by hand is taken within that time. The others are for what
/// changes here, so that what is revoked is not held at Warpgate for that long.
struct Pace {
    /// When the next round is to begin, where nothing changes before.
    due: tokio::time::Instant,
    /// What tells that what the policy gives changed
    /// ([`PersistentPolicy::changes`](state::PersistentPolicy::changes)).
    changes: watch::Receiver<()>,
}

impl Pace {
    fn new(changes: watch::Receiver<()>) -> Self {
        let due = tokio::time::Instant::now();
        Self { due, changes }
    }

    /// Waits until a round is to begin, and says what sets it off.
    ///
    /// Whoever waits here has gone through the round before, which went by the policy as
    /// it was when that round began. What changed while it was under way sets off the
    /// next at once, however many changes those were: one round goes by all of them. And
    /// what changes after this has come back is for the round after the one that begins
    /// now, so the policy is to be read for a round only after this has come back.
    async fn next(&mut self) -> SetOffBy {
        let by = tokio::select! {
            biased;
            () = told(&mut self.changes) => SetOffBy::Change,
            () = tokio::time::sleep_until(self.due) => SetOffBy::Time,
        };
        // The time is counted from the beginning of this round, whatever set it off.
        self.due = tokio::time::Instant::now() + BETWEEN_ROUNDS;
        by
    }
}

/// Waits to be told that what the policy gives changed. Where nothing can change it any
/// more, the policy being gone, this waits for good, and rounds are set off by time alone.
async fn told(changes: &mut watch::Receiver<()>) {
    if changes.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Keeps ProxyBox's users at Warpgate what the permission sets say: goes through a round,
/// and through another when some time has passed or the sets give something else, for as
/// long as ProxyBox runs.
///
/// It holds the keys of the users. And it remembers what it last said of Warpgate and of
/// each user, so that the log has what changed since the round before and not the same
/// words every round: a name that is somebody else's stays so until somebody frees it.
pub struct Keeper {
    /// Where Warpgate is, for the log.
    url: String,
    api: Api,
    policy: SharedPolicy,
    store: Arc<Store>,
    prefix: UserPrefix,
    keys: Keys,
    /// How Warpgate stood in the last round, as it was said.
    standing: Option<String>,
    /// What was wrong in the last round, as it was said: with a user, by the name it is
    /// noted under, or with an environment that is to have one.
    wrong: BTreeMap<String, String>,
}

/// Something to say after a round, of a user or of an environment that is to have one.
#[derive(Clone, Debug, PartialEq, Eq)]
enum News {
    /// Something is wrong that was not, or was otherwise, the round before.
    Wrong { with: String, what: String },
    /// Nothing is wrong any more.
    Right { with: String },
}

/// What there is to say after a round in which `wrong` is wrong, `said` being what was
/// wrong the round before, and what is wrong now afterwards: what is wrong and was not
/// said so, and what was said to be wrong and is not.
fn news(said: &mut BTreeMap<String, String>, wrong: BTreeMap<String, String>) -> Vec<News> {
    let mut news = Vec::new();
    for (with, what) in &wrong {
        if said.get(with) != Some(what) {
            news.push(News::Wrong {
                with: with.clone(),
                what: what.clone(),
            });
        }
    }
    let right = said.keys().filter(|with| !wrong.contains_key(*with));
    news.extend(right.map(|with| News::Right { with: with.clone() }));
    *said = wrong;
    news
}

impl Keeper {
    /// For the Warpgate at `url`, spoken to through `api`, and the environments of
    /// `policy`, whose users are named under `prefix`. What ProxyBox noted of its users is
    /// in the store the policy is kept in.
    pub fn new(url: String, api: Api, policy: SharedPolicy, prefix: UserPrefix) -> Self {
        let store = state::read(&policy).store().clone();
        Self {
            url,
            api,
            policy,
            store,
            prefix,
            keys: Keys::default(),
            standing: None,
            wrong: BTreeMap::new(),
        }
    }

    /// The keys of the users, the very ones this holds: for whatever signs logins with
    /// them. What the rounds make of a user from here on is what its key is good for
    /// there too.
    pub fn keys(&self) -> Keys {
        self.keys.clone()
    }

    /// Goes through rounds for as long as ProxyBox runs: one at once, and then one
    /// whenever [`BETWEEN_ROUNDS`] have passed since the last began, or at once where the
    /// last took longer than that; and one as soon as what the policy gives changes, or
    /// as soon as the round under way has ended.
    ///
    /// A round that ends in a panic is one round lost and no more: were this to end with
    /// it, ProxyBox would go on serving while nothing took a role away at Warpgate any
    /// more, and nothing would say so.
    pub async fn run(mut self) {
        use futures_util::FutureExt as _;
        let mut pace = Pace::new(state::read(&self.policy).changes());
        loop {
            let set_off_by = pace.next().await;
            debug!(url = %self.url, ?set_off_by, "a round at Warpgate begins");
            // What a round came to is in the log, as far as it is new.
            let round = std::panic::AssertUnwindSafe(self.round(Timestamp::now()));
            if round.catch_unwind().await.is_err() {
                error!(
                    url = %self.url,
                    "a round at Warpgate ended in a panic; the next begins in its time"
                );
            }
        }
    }

    /// Goes through the round at `now`: over the users the environments are to have by
    /// the permission sets as they are at this moment, and over the users ProxyBox has
    /// noted. What changed since the round before is said in the log.
    pub async fn round(&mut self, now: Timestamp) -> Result<Report, Halted> {
        let noted = match self.store.warpgate_users() {
            Ok(noted) => noted,
            Err(error) => {
                let why = Halted::Noted(error);
                self.keys.halted(&why);
                let halted = Err(why);
                self.say(&[], &halted);
                return halted;
            }
        };
        let round = Round::of(&state::read(&self.policy), &self.prefix, &noted, now);
        let (api, store, keys, prefix) = (&self.api, &self.store, &self.keys, &self.prefix);
        // The policy as it is when the round has come to a user, which may be a while
        // after it began: held against what the round was worked out for, at the moment
        // it was worked out for, so that only what was decided since makes a difference.
        let policy = &self.policy;
        let stands = |wanted: &Wanted| wanted.stands(&state::read(policy), now);
        let came_to = go_over(api, store, keys, prefix, &round, &stands, now).await;
        self.say(&round.unnamed, &came_to);
        came_to
    }

    /// Says in the log what a round came to, as far as it is not what the round before
    /// came to: how Warpgate stands, and what is wrong with which user. After a round that
    /// was not gone through, nothing is known of the users, and nothing is said of them.
    /// After one that was cut, what it found wrong is said, and of nothing that it is as
    /// it is to be again: that is for a round gone through to its end.
    ///
    /// What comes back is what was said of the users and of the environments.
    fn say(&mut self, unnamed: &[Unnamed], came_to: &Result<Report, Halted>) -> Vec<News> {
        let url = &self.url;
        let standing = match came_to {
            Ok(Report { cut: Some(cut), .. }) => format!("cut: {}", cut.why),
            Ok(report) => format!("{:?}", report.fit),
            Err(halted) => halted.to_string(),
        };
        if self.standing.as_deref() != Some(standing.as_str()) {
            match came_to {
                Ok(Report { cut: Some(cut), .. }) => {
                    let (why, left) = (&cut.why, cut.left.len());
                    warn!(%url, left, "Warpgate no longer stood as it did when the round began ({why}); the round ended there, and the users it did not come to are left as they are until the next");
                }
                Ok(Report { fit, .. }) => {
                    info!(%url, release = %fit.version, "Warpgate answers, and users are kept there");
                    if !fit.beyond.is_empty() {
                        warn!(
                            %url,
                            beyond = ?fit.beyond,
                            needed = ?Permissions::NEEDED,
                            "the token for Warpgate may do more than is needed of it; an admin role that holds what is needed and nothing else is enough"
                        );
                    }
                }
                Err(Halted::Unfit(unfit)) => error!(%url, "{unfit}; no users are kept there"),
                Err(Halted::Silent(error)) => {
                    warn!(%url, %error, "Warpgate was asked which release it is and gave no answer to go by; its users are left as they are");
                }
                Err(halted @ (Halted::Roles(_) | Halted::Noted(_))) => {
                    error!(%url, "{halted}; the users at Warpgate are left as they are");
                }
            }
            self.standing = Some(standing);
        }
        let Ok(report) = came_to else {
            return Vec::new();
        };
        let mut wrong = BTreeMap::new();
        // The users that are no longer at Warpgate. That one went, the round itself said
        // when it did; that something was wrong with it before is not taken back with
        // "as it is to be again", which it is not.
        let mut gone = Vec::new();
        for user in &report.users {
            let with = format!("the user {}", user.username);
            let what = match &user.came_to {
                Err(failure) => failure.to_string(),
                Ok(Outcome::Kept { missing }) if !missing.is_empty() => {
                    let names: Vec<&str> = missing.iter().map(WarpgateRole::as_str).collect();
                    format!("Warpgate has no role called {}", names.join(", "))
                }
                Ok(Outcome::Removed | Outcome::Forgotten) => {
                    gone.push(with);
                    continue;
                }
                Ok(Outcome::Kept { .. } | Outcome::Stripped) => continue,
                // The round gave it nothing, and so did not find out whether what was
                // wrong with it is over: what was said to be wrong with it, if anything
                // was, stays said.
                Ok(Outcome::Overtaken) => match self.wrong.get(&with) {
                    Some(what) => what.clone(),
                    None => continue,
                },
            };
            wrong.insert(with, what);
        }
        for unnamed in unnamed {
            let with = format!("environment {} of {}", unnamed.environment, unnamed.owner);
            let what = format!("its user cannot be named at Warpgate: {}", unnamed.error);
            wrong.insert(with, what);
        }
        // The roles Warpgate did not say the targets of: the environments that hold one
        // are not told what it reaches.
        for RoleTargets { role, reached } in &report.targets {
            if let Err(error) = reached {
                let with = format!("what the role {:?} reaches", role.as_str());
                wrong.insert(with, format!("could not be read: {error}"));
            }
        }
        // The users ProxyBox did not make that are still there.
        match &report.strangers {
            Ok(strangers) => {
                for stranger in strangers {
                    // Its name is whatever somebody wrote at Warpgate: in quotes.
                    let with = format!(
                        "the user {:?}, not of ProxyBox's making,",
                        stranger.username
                    );
                    match &stranger.removed {
                        Ok(()) => gone.push(with),
                        Err(error) => {
                            wrong.insert(with, format!("could not be removed: {error}"));
                        }
                    }
                }
            }
            Err(failure) => {
                let with = "the users under ProxyBox's prefix".to_owned();
                let what = format!(
                    "could not be looked through for those ProxyBox did not make: {failure}"
                );
                wrong.insert(with, what);
            }
        }
        for with in &gone {
            self.wrong.remove(with);
        }
        // What a round that was cut did not find wrong it may not have come to: it stays
        // as it was said.
        if report.cut.is_some() {
            for (with, what) in &self.wrong {
                wrong.entry(with.clone()).or_insert_with(|| what.clone());
            }
        }
        let news = news(&mut self.wrong, wrong);
        for news in &news {
            match news {
                News::Wrong { with, what } => warn!(%url, "{with} at Warpgate: {what}"),
                News::Right { with } => info!(%url, "{with} at Warpgate: as it is to be again"),
            }
        }
        news
    }
}

/// What a round is gone through with.
struct Hands<'a> {
    api: &'a Api,
    store: &'a Store,
    keys: &'a Keys,
    /// The roles Warpgate has, read once for the round.
    roles: &'a [Role],
    /// All the users Warpgate has: as they were read when the round began, without those
    /// that were removed then. None where they could not be read.
    all: Option<Vec<User>>,
    /// Whether the policy, as it is when this is asked, still has an environment hold what
    /// the round has for its user.
    stands: &'a (dyn Fn(&Wanted) -> bool + Sync),
    now: Timestamp,
}

impl Hands<'_> {
    /// All the users Warpgate has, the same for the whole of the round: read when the
    /// round began, or now, where they could not be read then. They say whether a user is
    /// there and which one is ProxyBox's, and no more: what a user is now is read of the
    /// user itself. One that ProxyBox noted before the round was there before the round,
    /// if it is there at all, so what was read earlier in the round says of that what a
    /// new reading would.
    async fn all(&mut self) -> Result<&[User], Failure> {
        if self.all.is_none() {
            self.all = Some(self.api.users().await?);
        }
        Ok(self.all.as_deref().unwrap_or_default())
    }

    /// Goes over one user.
    async fn one(&mut self, case: &Case) -> Result<Outcome, Failure> {
        match case {
            Case::New(wanted) => {
                let mark = self.note(wanted)?;
                let need = Need::Wanted(wanted.clone());
                self.begun(wanted.name.as_str(), mark, &need).await
            }
            Case::Begun {
                username,
                mark,
                need,
            } => self.begun(username, *mark, need).await,
            Case::Made {
                username,
                id,
                need: Need::Gone,
            } => self.remove(username, *id).await,
            Case::Made { username, id, need } => {
                // Where Warpgate answers and the user cannot be read, what is to be taken
                // from it is taken all the same: that goes by what Warpgate knows it by.
                let user = match read(self.api.user(*id).await)? {
                    Ok(None) => return self.gone(username, *id, need).await,
                    Ok(Some(user)) => Ok(user),
                    Err(unread) => Err(unread),
                };
                self.there(username, *id, user, need.wanted()).await
            }
        }
    }

    /// Notes that a user is to be made for the environment that is to have it, and says
    /// the mark it is noted with.
    fn note(&self, wanted: &Wanted) -> Result<WarpgateMark, Failure> {
        self.store
            .begin_warpgate_user(
                wanted.name.as_str(),
                &wanted.environment,
                &wanted.owner,
                self.now,
            )?
            .ok_or(Failure::Noted)
    }

    /// No longer notes the user of that name, nor holds a key for it.
    fn forget(&mut self, username: &str) -> Result<(), Failure> {
        self.keys.forget(username);
        self.store.forget_warpgate_user(username)?;
        Ok(())
    }

    /// A user noted with `mark` and no more, looked for among all the users Warpgate has.
    /// The one that bears the mark is ProxyBox's, whatever it is called by now. Where none
    /// does, ProxyBox has no user for the name, and one that has the name is somebody
    /// else's.
    async fn begun(
        &mut self,
        username: &str,
        mark: WarpgateMark,
        need: &Need,
    ) -> Result<Outcome, Failure> {
        let all = self.all().await?;
        let ours = all.iter().find(|user| has_mark(&user.description, mark));
        let ours = ours.map(|user| user.id);
        let taken = all.iter().any(|user| user.is_named(username));
        let (id, made) = match (ours, need) {
            // The one ProxyBox made, and did not get to note.
            (Some(id), _) => (id, None),
            // Nothing is to have a user, and ProxyBox has none for the name.
            (None, Need::Idle | Need::Gone) => {
                self.forget(username)?;
                return Ok(Outcome::Forgotten);
            }
            (None, Need::Wanted(_)) if taken => return Err(Failure::NameTaken),
            (None, Need::Wanted(wanted)) => {
                // No user is made by what the policy gave when the round began where it
                // gives the environment something else by now: none at all, perhaps. The
                // name stays noted, for the round the change set off.
                if !(self.stands)(wanted) {
                    info!(
                        user = username,
                        "made no user at Warpgate yet: what the policy gives its environment changed since the round began, and the round after goes by that"
                    );
                    return Ok(Outcome::Overtaken);
                }
                let said = description(&wanted.environment, &wanted.owner, mark);
                let user = self.api.create_user(&wanted.name, &said).await?;
                info!(
                    user = username,
                    environment = %wanted.environment,
                    owner = %wanted.owner,
                    "made a user at Warpgate"
                );
                (user.id, Some(user))
            }
        };
        if !self.store.finish_warpgate_user(username, id.into())? {
            return Err(Failure::Noted);
        }
        if matches!(need, Need::Gone) {
            return self.remove(username, id).await;
        }
        let user = match made {
            Some(user) => Ok(user),
            // Who it is, the users said. What it is now is read of the user itself, like
            // that of any user ProxyBox made.
            None => match read(self.api.user(id).await)? {
                Ok(None) => return Err(Failure::NotGone),
                Ok(Some(user)) => Ok(user),
                Err(unread) => Err(unread),
            },
        };
        self.there(username, id, user, need.wanted()).await
    }

    /// A user that was made, of which Warpgate said that there is none when it was asked
    /// for by `id`. That answer alone is nothing to go by (see [`Failure::NotGone`]):
    /// whether the user is gone is what all the users Warpgate has say.
    async fn gone(&mut self, username: &str, id: UserId, need: &Need) -> Result<Outcome, Failure> {
        // Whatever the users say, the user's key is good for nothing from here on: the
        // user is gone, or nobody knows what it is. That is so too where the users have
        // yet to be asked for and Warpgate then gives no answer, which by itself would
        // leave the key as good as it was.
        self.keys.unsettle(username);
        if self.all().await?.iter().any(|user| user.id == id) {
            return Err(Failure::NotGone);
        }
        self.forget(username)?;
        warn!(
            user = username,
            "a user ProxyBox made at Warpgate is gone there, and is no longer noted"
        );
        match need {
            Need::Idle | Need::Gone => Ok(Outcome::Forgotten),
            // Noted and made anew, unless the name is somebody else's by now.
            Need::Wanted(wanted) => {
                let mark = self.note(wanted)?;
                self.begun(username, mark, need).await
            }
        }
    }

    /// A user of ProxyBox's that no environment is named as any more, known to Warpgate by
    /// `id`: removed there, which ends the sessions it has open, and no longer noted.
    /// Nothing is read of it for that.
    ///
    /// Where Warpgate answers and does not remove it, the user is left with nothing at
    /// least ([`Failure::NotRemoved`]), and stays noted, to be removed in the round after:
    /// that it cannot be removed is no reason to leave it a role.
    async fn remove(&mut self, username: &str, id: UserId) -> Result<Outcome, Failure> {
        let refused = match self.api.delete_user(id).await {
            Ok(()) => {
                info!(
                    user = username,
                    "removed a user at Warpgate that no environment is named as any more"
                );
                self.forget(username)?;
                return Ok(Outcome::Removed);
            }
            Err(silent @ ApiError::Transport(_)) => return Err(silent.into()),
            Err(refused) => refused,
        };
        // That there is no such user is nothing to go by here either (see
        // [`Failure::NotGone`]): the user is gone when it is not among the users.
        let no_such = matches!(refused, ApiError::Refused { status: 404, .. });
        if no_such && !self.all().await?.iter().any(|user| user.id == id) {
            self.forget(username)?;
            return Ok(Outcome::Forgotten);
        }
        let left = self.leave_with_nothing(username, id, None).await;
        Err(Failure::NotRemoved {
            error: refused,
            left: left.err().map(Box::new),
        })
    }

    /// Leaves the user Warpgate knows by `id` with nothing: takes from it every role in
    /// force and every key. It is a user no environment is to have, for which ProxyBox
    /// holds no key since the round began.
    ///
    /// Its keys and its roles are read for this, each for itself: what the one says is
    /// taken whatever became of the other, and that one of them could not be read is
    /// what this comes to once the rest is taken. So it is with `no_user`: why the user
    /// itself could not be read, where whoever calls this tried to and could not.
    async fn leave_with_nothing(
        &self,
        username: &str,
        id: UserId,
        no_user: Option<ApiError>,
    ) -> Result<(), Failure> {
        let (its_keys, no_keys) = or_nothing(read(self.api.public_keys(id).await)?);
        let (held, no_roles) = or_nothing(read(self.api.roles_of(id).await)?);
        let as_is = AsIs {
            user: None,
            keys: &its_keys,
            held: &held,
        };
        let taken = self.take(username, id, strip(&as_is)).await;
        match no_user.or(no_keys).or(no_roles) {
            Some(unread) => Err(unread.into()),
            None => taken,
        }
    }

    /// A user that is ProxyBox's and that Warpgate knows by `id`: made what it is to be,
    /// which is nothing where nothing is `wanted` of it.
    ///
    /// It is read in three parts, each for itself: the user, which whoever calls this has
    /// read or tried to, its keys, and its roles. Where Warpgate answers and a part
    /// cannot be read, what the others say is to be taken is taken all the same, and
    /// nothing is given. A role is not left in force because the keys could not be listed,
    /// or the user itself not read; nor a key because the roles could not.
    ///
    /// Where Warpgate gives no answer about a part, nothing is changed and the user is for
    /// the round after. What was read of it until then is gone by all the same, as far as
    /// its key goes ([`go_by_the_parts_read`](Self::go_by_the_parts_read)).
    async fn there(
        &mut self,
        username: &str,
        id: UserId,
        user: Result<User, ApiError>,
        wanted: Option<&Wanted>,
    ) -> Result<Outcome, Failure> {
        let Some(wanted) = wanted else {
            let left = self.leave_with_nothing(username, id, user.err()).await;
            return left.map(|()| Outcome::Stripped);
        };
        let (user, no_user) = match user {
            Ok(user) => (Some(user), None),
            Err(error) => (None, Some(error)),
        };
        let key = self.keys.line(username);
        let to_be = ToBe {
            name: &wanted.name,
            roles: &wanted.roles,
            key: key.as_deref(),
        };
        let its_keys = match read(self.api.public_keys(id).await) {
            Ok(answered) => answered,
            Err(silent) => {
                let unread = no_user.is_some();
                self.go_by_the_parts_read(username, &to_be, user.as_ref(), None, unread);
                return Err(silent);
            }
        };
        let (its_keys, no_keys) = or_nothing(its_keys);
        let held = match read(self.api.roles_of(id).await) {
            Ok(answered) => answered,
            Err(silent) => {
                let unread = no_user.is_some() || no_keys.is_some();
                let keys = no_keys.is_none().then_some(its_keys.as_slice());
                self.go_by_the_parts_read(username, &to_be, user.as_ref(), keys, unread);
                return Err(silent);
            }
        };
        let (held, no_roles) = or_nothing(held);
        let unread = no_user.or(no_keys).or(no_roles);
        let as_is = AsIs {
            user: user.as_ref(),
            keys: &its_keys,
            held: &held,
        };
        let plan = settle(&to_be, &as_is, self.roles);
        if !(plan.take.is_empty() && plan.give.is_empty()) {
            // The user is not what the round would have it be, as far as it could be read,
            // and from here on what Warpgate holds for it is changed, a step at a time: it
            // is no longer what the user's key was good for, and not yet what the key will
            // be good for. Until the user is kept again its key is good for nothing. Were
            // the key left as it was, a role that is given here and revoked before this is
            // done would let a login in: the policy gives again what the key was good for,
            // and Warpgate holds the role until the round after has taken it.
            self.keys.unsettle(username);
        }
        // What is to be taken is taken whatever the policy gives by now: the policy did
        // not give it when the round began, and nothing decided since is a reason to
        // leave a role in force until the round after.
        let taken = self.take(username, id, plan.take.clone()).await;
        if let Some(error) = unread {
            return Err(error.into());
        }
        taken?;
        // What is to be given goes by the policy as it was when the round was worked
        // out. Where the policy gives the environment something else by now, a role the
        // round would give may have been revoked since: nothing is given, and the user is
        // for the round the change set off. This is asked as late as can be, once what was
        // to be taken is taken, and the key has been good for nothing since before that,
        // so that no login is signed for between the asking and the first thing given.
        // The key stays good for nothing: the user was found otherwise than a round would
        // have it, and no round has made it what it is to be since.
        if !plan.give.is_empty() && !(self.stands)(wanted) {
            info!(
                user = username,
                "gave a user at Warpgate nothing: what the policy gives its environment changed since the round began, and the round after goes by that"
            );
            return Ok(Outcome::Overtaken);
        }
        for give in plan.give {
            match self.give(username, id, give).await {
                Ok(()) => {}
                // It is not what a key and a role are for: it is left with nothing. That
                // is all it held when it was read, less what was taken from it since;
                // nothing was given to it meanwhile, and nothing is read again for this.
                Err(Failure::NotKept { why, .. }) => {
                    self.keys.forget(username);
                    let mut rest = strip(&as_is);
                    rest.retain(|take| !plan.take.contains(take));
                    let left = self.take(username, id, rest).await;
                    let left = left.err().map(Box::new);
                    return Err(Failure::NotKept { why, left });
                }
                Err(failure) => return Err(failure),
            }
        }
        Ok(Outcome::Kept {
            missing: plan.missing,
        })
    }

    /// Goes by what Warpgate said of a user that an environment is to have, before it gave
    /// no answer about the next part of it, as far as the user's key goes: the user itself
    /// (`user`, where it was read), and its keys (`keys`, where they were read before the
    /// roles were asked for). `unread` says that one of those could not be read though
    /// Warpgate answered.
    ///
    /// Nothing is changed at Warpgate on that, and the user is for the round after. But
    /// what was said of it is known now. Where that is not what the user is to be, or
    /// could not be read, the user's key is good for nothing from here on, as it is where
    /// Warpgate answers to the end and the same is found. Left as good as it was, the key
    /// would go on signing logins for a user known to be something else than the key was
    /// good for, for as long as Warpgate answers in part only: one that is called
    /// otherwise by now, say, or that lost its key, each of whose logins Warpgate counts
    /// as one that failed.
    fn go_by_the_parts_read(
        &self,
        username: &str,
        to_be: &ToBe<'_>,
        user: Option<&User>,
        keys: Option<&[PublicKey]>,
        unread: bool,
    ) {
        // The parts that were not read are handed in as nothing, and what would be given
        // on that says nothing of the user: every role, the roles not being read, and its
        // key, where the keys were not. What is to be taken goes by what was read, and so
        // does that the user is to be kept otherwise than it is.
        let as_is = AsIs {
            user,
            keys: keys.unwrap_or_default(),
            held: &[],
        };
        let plan = settle(to_be, &as_is, self.roles);
        let told = |give: &Give| match give {
            Give::Keep(_) => true,
            Give::Key => keys.is_some(),
            Give::Role { .. } => false,
        };
        if unread || !plan.take.is_empty() || plan.give.iter().any(told) {
            self.keys.unsettle(username);
        }
    }

    /// Takes all of that from a user: each is tried, whatever becomes of the others.
    async fn take(&self, username: &str, id: UserId, all: Vec<Take>) -> Result<(), Failure> {
        let mut failed = Vec::new();
        for take in all {
            let done = match &take {
                Take::Role { role, .. } => self.api.revoke(id, *role).await,
                Take::Sooner { role, until, .. } => self
                    .api
                    .grant(id, *role, Some(*until))
                    .await
                    .map(|_held| ()),
                Take::Key { key, .. } => self.api.remove_public_key(id, *key).await,
            };
            match done {
                Ok(()) => {
                    info!(user = username, taken = %said(&take), "took from a user at Warpgate")
                }
                Err(error) => failed.push((take, error)),
            }
        }
        if failed.is_empty() {
            Ok(())
        } else {
            Err(Failure::NotTaken(failed))
        }
    }

    /// Gives a user one thing.
    async fn give(&mut self, username: &str, id: UserId, give: Give) -> Result<(), Failure> {
        let not_given = |what: &str| {
            let what = what.to_owned();
            move |error| Failure::NotGiven { what, error }
        };
        match give {
            Give::Keep(user) => {
                let not_kept = |why: String| Failure::NotKept { why, left: None };
                let kept = self.api.save_user(&user).await;
                let kept = kept.map_err(|error| not_kept(error.to_string()))?;
                // What Warpgate says it keeps is what goes: a key and a role are for a
                // user known to be let in by ProxyBox's key alone, under its name.
                if kept.username != user.username || !kept.logs_in_by_key_alone() {
                    let why = "Warpgate took it as saved, and says it keeps it otherwise";
                    return Err(not_kept(why.to_owned()));
                }
                info!(
                    user = username,
                    "a user at Warpgate is kept under its name, and is let in by a key alone"
                );
            }
            Give::Key => {
                let line = self.keys.made(username)?;
                self.api
                    .add_public_key(id, KEY_LABEL, &line)
                    .await
                    .map_err(not_given("its key"))?;
                info!(user = username, "gave a user at Warpgate its key");
            }
            Give::Role { role, name, until } => {
                self.api
                    .grant(id, role, until)
                    .await
                    .map_err(not_given(&format!("the role {name:?}")))?;
                let until = until.map(|until| until.to_string());
                info!(
                    user = username,
                    role = %name,
                    until = until.as_deref().unwrap_or("no end"),
                    "gave a user at Warpgate a role"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex, MutexGuard};

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{Method, StatusCode, Uri};
    use axum::response::{IntoResponse, Response};
    use mondenkind_core::{
        Attachment, EnvironmentId, IsolatedEnvironment, Permission, PermissionRequest,
        PermissionSet, PermissionSetId, Policy, RequestId, RequestedItem,
    };
    use mondenkind_store::{Via, WarpgateUser};
    use mondenkind_warpgate::{Permissions, Version};
    use serde_json::{Value, json};

    use super::*;
    use crate::warpgate_names::UserPrefix;

    pub(crate) const NOW: &str = "2026-11-19T09:00:00Z";
    pub(crate) const DEV: &str = "mk.user.alice.dev";
    const BUILDER: &str = "mk.group.infra.builder-1";
    /// A key that is not ProxyBox's.
    const THEIRS: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMF5Upqwvkir+/dbEmqd9/CKHdb0bupqnD5M/Xl0HIWI";
    /// What a token may be allowed at the Warpgate below besides what the calls need.
    const OTHERS: [&str; 2] = ["sessions_view", "targets_edit"];

    pub(crate) fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn text(value: &Value) -> String {
        value.as_str().unwrap_or_default().to_owned()
    }

    /// The end a call asks for.
    fn end_of(body: &Value) -> Option<Timestamp> {
        body["expires_at"].as_str().map(at)
    }

    /// A key as Warpgate keeps one: without what comes after the key itself.
    fn bare(line: &str) -> String {
        let words: Vec<&str> = line.split_whitespace().take(2).collect();
        words.join(" ")
    }

    /// A user as the Warpgate below keeps one.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Kept {
        id: String,
        username: String,
        description: String,
        /// What an SSH login as it must show, where its policy says.
        ssh: Option<Vec<String>>,
    }

    impl Kept {
        fn said(&self) -> Value {
            json!({
                "id": self.id,
                "username": self.username,
                "description": self.description,
                "credential_policy": { "http": null, "ssh": self.ssh },
                "rate_limit_bytes_per_second": null,
                "ldap_server_id": null,
                "allowed_ip_ranges": null,
            })
        }
    }

    struct KeptKey {
        user: String,
        id: String,
        label: String,
        line: String,
    }

    impl KeptKey {
        fn said(&self) -> Value {
            json!({
                "id": self.id,
                "label": self.label,
                "date_added": "2026-11-18T03:28:50.680837413Z",
                "last_used": null,
                "openssh_public_key": self.line,
            })
        }
    }

    struct Held {
        user: String,
        role: String,
        expires_at: Option<Timestamp>,
        revoked: bool,
    }

    /// Something that happens to the Warpgate below, at a moment a test names.
    type Turn = Box<dyn FnOnce(&mut Inside) + Send>;

    /// What the Warpgate below keeps, and how it answers: as far as ProxyBox calls it, and
    /// as the real one was seen and read to do it.
    struct Inside {
        release: &'static str,
        /// What the token may do there.
        may: Vec<&'static str>,
        /// Whose the token is, where it is a user's.
        own: Option<&'static str>,
        now: Timestamp,
        users: Vec<Kept>,
        keys: Vec<KeptKey>,
        /// Each with what Warpgate knows it by, its name, and whether every user is given
        /// it when the user is made.
        roles: Vec<(String, String, bool)>,
        held: Vec<Held>,
        /// How many ids were given out, of whatever.
        ids: u32,
        /// How many calls came in, answered yet or not.
        knocks: u32,
        /// How many calls were answered.
        calls: u32,
        /// What was done that changed something, in the words of [`Inside::answer`].
        done: Vec<String>,
        /// What is answered otherwise than a Warpgate in order would: what is asked, as it
        /// begins, with what, and in which words.
        refusing: Vec<(String, StatusCode, String)>,
        /// What gets no answer at all: what is asked, as it begins.
        silent_to: Vec<String>,
        /// What becomes of this Warpgate once something is asked of it, before it answers
        /// that: what is asked, as it begins, and what happens then, once.
        turns: Vec<(String, Turn)>,
        /// Whether a user stays let in as it was, whatever it is saved as.
        deaf_to_policies: bool,
        /// Whether a user stays called as it was, whatever it is saved as.
        deaf_to_names: bool,
        /// The targets, in no order.
        targets: Vec<KeptTarget>,
        /// The roles it was asked the targets of, by their names, as it was asked. These
        /// are counted here, and not among the calls and the knocks, which the tests of
        /// what becomes of the users count.
        asked_targets: Vec<String>,
    }

    /// A target as the Warpgate below keeps one.
    struct KeptTarget {
        name: String,
        /// How it is reached, as Warpgate calls the kind.
        kind: &'static str,
        description: String,
        /// The roles it is attached to, by what Warpgate knows them by.
        roles: Vec<String>,
    }

    impl Inside {
        fn id(&mut self) -> String {
            self.ids += 1;
            format!("00000000-0000-4000-8000-{:012x}", self.ids)
        }

        fn has_user(&self, id: &str) -> bool {
            self.users.iter().any(|user| user.id == id)
        }

        /// What the user known by `id` is called; the id where there is no such user.
        fn called(&self, id: &str) -> String {
            let user = self.users.iter().find(|user| user.id == id);
            user.map_or_else(|| id.to_owned(), |user| user.username.clone())
        }

        fn role_called(&self, id: &str) -> String {
            let role = self.roles.iter().find(|(known, ..)| known == id);
            role.map_or_else(|| id.to_owned(), |(_, name, _)| name.clone())
        }

        fn in_force(&self, held: &Held) -> bool {
            !held.revoked && held.expires_at.is_none_or(|end| end > self.now)
        }

        fn said_held(&self, held: &Held) -> Value {
            let expired = held.expires_at.is_some_and(|end| end <= self.now);
            json!({
                "id": held.role,
                "name": self.role_called(&held.role),
                "description": "",
                "granted_at": "2026-11-18T03:29:12.67668923Z",
                "expires_at": held.expires_at.map(|end| end.to_string()),
                "is_expired": expired,
                "is_active": !held.revoked && !expired,
            })
        }

        /// Makes a user as Warpgate makes one: let in as its policy leaves open, and
        /// holding the roles everyone is given.
        fn make(&mut self, username: &str, description: &str) -> Kept {
            let user = Kept {
                id: self.id(),
                username: username.to_owned(),
                description: description.to_owned(),
                ssh: None,
            };
            for (role, _, for_everyone) in self.roles.clone() {
                if for_everyone {
                    self.held.push(Held {
                        user: user.id.clone(),
                        role,
                        expires_at: None,
                        revoked: false,
                    });
                }
            }
            self.users.push(user.clone());
            user
        }

        /// Whether what is asked is to be answered otherwise than in order, and with what,
        /// in which words.
        fn refusal(&self, asked: &str) -> Option<(StatusCode, String)> {
            let refused = |(what, ..): &&(String, StatusCode, String)| asked.starts_with(what);
            let found = self.refusing.iter().find(refused);
            found.map(|(_, status, words)| (*status, words.clone()))
        }

        fn answer(&mut self, method: &Method, uri: &Uri, body: &[u8]) -> Response {
            self.calls += 1;
            let body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let not_found = || StatusCode::NOT_FOUND.into_response();
            let parts: Vec<&str> = match uri.path().strip_prefix("/@warpgate/admin/api/") {
                Some(rest) => rest.split('/').collect(),
                None if uri.path() == "/@warpgate/api/info" => vec!["info"],
                None => return not_found(),
            };
            let search = form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
                .find(|(key, _)| key == "search")
                .map(|(_, value)| value.into_owned());
            let until = match body["expires_at"].as_str() {
                Some(end) => format!("until {end}"),
                None => "for good".to_owned(),
            };

            // What is asked, in words: what a test refuses by, and what is noted as done
            // where it changes something.
            let asked = match (method.as_str(), parts.as_slice()) {
                ("GET", ["info"]) => "say which release".to_owned(),
                ("GET", ["roles"]) => "list the roles".to_owned(),
                ("GET", ["users"]) => match &search {
                    Some(search) => format!("look for {search}"),
                    None => "list the users".to_owned(),
                },
                ("POST", ["users"]) => format!("make {}", text(&body["username"])),
                ("GET", ["users", id]) => format!("read {}", self.called(id)),
                ("DELETE", ["users", id]) => format!("remove {}", self.called(id)),
                ("PUT", ["users", id]) => {
                    let (old, new) = (self.called(id), text(&body["username"]));
                    if old == new {
                        format!("save {old}")
                    } else {
                        format!("save {old} as {new}")
                    }
                }
                ("GET", ["users", id, "credentials", "public-keys"]) => {
                    format!("list the keys of {}", self.called(id))
                }
                ("POST", ["users", id, "credentials", "public-keys"]) => {
                    format!("give {} a key", self.called(id))
                }
                ("DELETE", ["users", id, "credentials", "public-keys", key]) => {
                    let label = self.keys.iter().find(|kept| kept.id == *key);
                    let label = label.map_or(*key, |kept| kept.label.as_str());
                    format!("take the key {label} from {}", self.called(id))
                }
                ("GET", ["users", id, "roles"]) => format!("list the roles of {}", self.called(id)),
                ("POST", ["users", id, "roles", role]) => format!(
                    "give {} to {} {until}",
                    self.role_called(role),
                    self.called(id)
                ),
                ("PUT", ["users", id, "roles", role]) => format!(
                    "keep {} of {} {until}",
                    self.role_called(role),
                    self.called(id)
                ),
                ("DELETE", ["users", id, "roles", role]) => {
                    format!("take {} from {}", self.role_called(role), self.called(id))
                }
                ("GET", ["role", id, "targets"]) => {
                    let role = self.role_called(id);
                    self.calls -= 1;
                    self.asked_targets.push(role.clone());
                    format!("list the targets of {role}")
                }
                _ => return not_found(),
            };
            let turned = |(what, _): &(String, Turn)| asked.starts_with(what.as_str());
            if let Some(at) = self.turns.iter().position(turned) {
                let (_, turn) = self.turns.remove(at);
                turn(self);
            }
            if let Some(refusal) = self.refusal(&asked) {
                return refusal.into_response();
            }
            if self.silent_to.iter().any(|what| asked.starts_with(what)) {
                // An answer that breaks off before it says anything, as one does when
                // whatever was to give it goes away.
                let broken = std::io::Error::other("gone quiet");
                let body = futures_util::stream::once(async { Err::<Bytes, _>(broken) });
                return Response::new(axum::body::Body::from_stream(body));
            }

            match (method.as_str(), parts.as_slice()) {
                ("GET", ["info"]) => {
                    let permissions: BTreeMap<&str, bool> = Permissions::NEEDED
                        .into_iter()
                        .chain(OTHERS)
                        .map(|name| (name, self.may.contains(&name)))
                        .collect();
                    axum::Json(json!({
                        "version": self.release,
                        "username": self.own,
                        "admin_permissions": permissions,
                        "ports": {},
                    }))
                    .into_response()
                }
                // As the real one answers a token that may change targets: with how it
                // logs in to each, which is nothing ProxyBox is to keep.
                ("GET", ["role", id, "targets"]) => {
                    if !self.roles.iter().any(|(known, ..)| known == id) {
                        return not_found();
                    }
                    let attached =
                        |target: &&KeptTarget| target.roles.iter().any(|role| role == id);
                    let said: Vec<Value> = self
                        .targets
                        .iter()
                        .filter(attached)
                        .map(|target| {
                            json!({
                                "id": "0ce625cc-c612-4520-8498-eed075574c06",
                                "name": target.name,
                                "description": target.description,
                                "allow_roles": [],
                                "options": {
                                    "kind": target.kind,
                                    "host": "10.1.2.3",
                                    "port": 22,
                                    "username": "root",
                                    "auth": { "kind": "Password", "password": "not-for-proxybox" },
                                },
                                "require_approval": false,
                            })
                        })
                        .collect();
                    axum::Json(said).into_response()
                }
                ("GET", ["roles"]) => {
                    let mut roles = self.roles.clone();
                    roles.sort_by(|one, other| one.1.cmp(&other.1));
                    let said: Vec<Value> = roles
                        .iter()
                        .map(|(id, name, for_everyone)| {
                            json!({
                                "id": id,
                                "name": name,
                                "description": "",
                                "is_default": for_everyone,
                            })
                        })
                        .collect();
                    axum::Json(said).into_response()
                }
                // Names are looked for by what they have in them, without regard to case;
                // asked for no name, every user is given.
                ("GET", ["users"]) => {
                    let wanted = search.unwrap_or_default().to_lowercase();
                    let found: Vec<Value> = self
                        .users
                        .iter()
                        .filter(|user| user.username.to_lowercase().contains(&wanted))
                        .map(Kept::said)
                        .collect();
                    axum::Json(found).into_response()
                }
                ("POST", ["users"]) => {
                    let username = text(&body["username"]);
                    let taken =
                        |user: &Kept| user.username.to_lowercase() == username.to_lowercase();
                    if self.users.iter().any(taken) {
                        return (StatusCode::BAD_REQUEST, axum::Json("username")).into_response();
                    }
                    let user = self.make(&username, &text(&body["description"]));
                    self.done.push(asked);
                    (StatusCode::CREATED, axum::Json(user.said())).into_response()
                }
                ("GET", ["users", id]) => match self.users.iter().find(|user| user.id == *id) {
                    Some(user) => axum::Json(user.said()).into_response(),
                    None => not_found(),
                },
                // Removed, with its keys and what it holds.
                ("DELETE", ["users", id]) => {
                    if !self.has_user(id) {
                        return not_found();
                    }
                    self.users.retain(|user| user.id != *id);
                    self.keys.retain(|key| key.user != *id);
                    self.held.retain(|held| held.user != *id);
                    self.done.push(asked);
                    StatusCode::NO_CONTENT.into_response()
                }
                // Replaced whole, unless the name is another user's.
                ("PUT", ["users", id]) => {
                    if !self.has_user(id) {
                        return not_found();
                    }
                    let username = text(&body["username"]);
                    let taken = |user: &Kept| {
                        user.id != *id && user.username.to_lowercase() == username.to_lowercase()
                    };
                    if self.users.iter().any(taken) {
                        return (StatusCode::BAD_REQUEST, axum::Json("username")).into_response();
                    }
                    let (deaf_to_names, deaf_to_policies) =
                        (self.deaf_to_names, self.deaf_to_policies);
                    let user = self.users.iter_mut().find(|user| user.id == *id).unwrap();
                    if !deaf_to_names {
                        user.username = username;
                    }
                    user.description = text(&body["description"]);
                    if !deaf_to_policies {
                        let ssh = body["credential_policy"]["ssh"].clone();
                        user.ssh = serde_json::from_value(ssh).unwrap_or(None);
                    }
                    let said = user.said();
                    self.done.push(asked);
                    axum::Json(said).into_response()
                }
                // Keys are listed for whatever user is asked for, and kept without what
                // comes after the key itself.
                ("GET", ["users", id, "credentials", "public-keys"]) => {
                    let keys = self.keys.iter().filter(|key| key.user == *id);
                    axum::Json(keys.map(KeptKey::said).collect::<Vec<Value>>()).into_response()
                }
                ("POST", ["users", id, "credentials", "public-keys"]) => {
                    if !self.has_user(id) {
                        return not_found();
                    }
                    let line = bare(&text(&body["openssh_public_key"]));
                    if !line.contains(' ') {
                        let said =
                            "SSH key error (reference: 34f3e54f-3ac5-4479-bd76-cbc8d814f1f7)";
                        return (StatusCode::INTERNAL_SERVER_ERROR, said).into_response();
                    }
                    let key = KeptKey {
                        user: (*id).to_owned(),
                        id: self.id(),
                        label: text(&body["label"]),
                        line,
                    };
                    let said = key.said();
                    self.keys.push(key);
                    self.done.push(asked);
                    (StatusCode::CREATED, axum::Json(said)).into_response()
                }
                ("DELETE", ["users", id, "credentials", "public-keys", key]) => {
                    let before = self.keys.len();
                    self.keys
                        .retain(|kept| !(kept.user == *id && kept.id == *key));
                    if self.keys.len() == before {
                        return not_found();
                    }
                    self.done.push(asked);
                    StatusCode::NO_CONTENT.into_response()
                }
                ("GET", ["users", id, "roles"]) => {
                    if !self.has_user(id) {
                        return not_found();
                    }
                    let held = self.held.iter().filter(|held| held.user == *id);
                    let said: Vec<Value> = held.map(|held| self.said_held(held)).collect();
                    axum::Json(said).into_response()
                }
                // Given: what is in force stays as it is, its end too; what has ended, or
                // never was, is in force from now, until the end asked for.
                ("POST", ["users", id, "roles", role]) => {
                    if !self.has_user(id) {
                        return not_found();
                    }
                    if !self.roles.iter().any(|(known, ..)| known == role) {
                        return StatusCode::CONFLICT.into_response();
                    }
                    let found = self
                        .held
                        .iter()
                        .position(|held| held.user == *id && held.role == *role);
                    let at = found.unwrap_or_else(|| {
                        self.held.push(Held {
                            user: (*id).to_owned(),
                            role: (*role).to_owned(),
                            expires_at: None,
                            revoked: true,
                        });
                        self.held.len() - 1
                    });
                    if !self.in_force(&self.held[at]) {
                        self.held[at].expires_at = end_of(&body);
                        self.held[at].revoked = false;
                        self.done.push(asked);
                    }
                    let said = self.said_held(&self.held[at]);
                    (StatusCode::CREATED, axum::Json(said)).into_response()
                }
                // Its end set: in force again too, if it was taken away.
                ("PUT", ["users", id, "roles", role]) => {
                    let found = self
                        .held
                        .iter()
                        .position(|held| held.user == *id && held.role == *role);
                    let Some(at) = found else {
                        return not_found();
                    };
                    self.held[at].expires_at = end_of(&body);
                    self.held[at].revoked = false;
                    self.done.push(asked);
                    axum::Json(self.said_held(&self.held[at])).into_response()
                }
                // Taken away: again too, as long as it was ever given.
                ("DELETE", ["users", id, "roles", role]) => {
                    let found = self
                        .held
                        .iter()
                        .position(|held| held.user == *id && held.role == *role);
                    let Some(at) = found else {
                        return not_found();
                    };
                    if self.in_force(&self.held[at]) {
                        self.done.push(asked);
                    }
                    self.held[at].revoked = true;
                    StatusCode::NO_CONTENT.into_response()
                }
                _ => not_found(),
            }
        }
    }

    /// A Warpgate that keeps what it is asked to, for ProxyBox's client to speak to, and
    /// what a test does there itself: as an administrator would, by hand. With it,
    /// whether it holds its answers back for now.
    #[derive(Clone)]
    struct Warpgate(Arc<Mutex<Inside>>, Arc<watch::Sender<bool>>);

    impl Warpgate {
        fn inside(&self) -> MutexGuard<'_, Inside> {
            self.0.lock().unwrap()
        }

        /// Answers nothing from now on, and keeps whoever asks waiting, until it is
        /// [let go](Self::let_go).
        fn hold(&self) {
            self.1.send_replace(true);
        }

        /// Answers again, those who waited first.
        fn let_go(&self) {
            self.1.send_replace(false);
        }

        /// How many calls came in, answered yet or not.
        fn knocks(&self) -> u32 {
            self.inside().knocks
        }

        /// Has `turn` happen to it once it is asked something that begins with `what`,
        /// before it answers that.
        fn when(&self, what: &str, turn: impl FnOnce(&mut Inside) + Send + 'static) {
            let turn: Turn = Box::new(turn);
            self.inside().turns.push((what.to_owned(), turn));
        }

        /// What was done there that changed something, since this was last asked.
        fn done(&self) -> Vec<String> {
            std::mem::take(&mut self.inside().done)
        }

        /// How many calls it answered since this was last asked.
        fn calls(&self) -> u32 {
            std::mem::take(&mut self.inside().calls)
        }

        /// Answers what is asked with `status` from now on, where it begins with `what`.
        fn refuse(&self, what: &str, status: u16) {
            self.refuse_saying(what, status, "not now");
        }

        /// The same, in those words.
        fn refuse_saying(&self, what: &str, status: u16, words: &str) {
            let status = StatusCode::from_u16(status).unwrap();
            let refusal = (what.to_owned(), status, words.to_owned());
            self.inside().refusing.push(refusal);
        }

        /// Gives no answer at all from now on to what is asked, where it begins with `what`.
        fn fall_silent_to(&self, what: &str) {
            self.inside().silent_to.push(what.to_owned());
        }

        /// Answers everything as a Warpgate in order does again.
        fn relent(&self) {
            let mut inside = self.inside();
            inside.refusing.clear();
            inside.silent_to.clear();
            inside.turns.clear();
        }

        fn user(&self, username: &str) -> Option<Kept> {
            let inside = self.inside();
            let found = inside.users.iter().find(|user| user.username == username);
            found.cloned()
        }

        /// The keys the user of that name has: what each is called, and the key.
        fn keys_of(&self, username: &str) -> Vec<(String, String)> {
            let user = self.user(username).unwrap();
            let inside = self.inside();
            let keys = inside.keys.iter().filter(|key| key.user == user.id);
            keys.map(|key| (key.label.clone(), key.line.clone()))
                .collect()
        }

        /// The roles the user of that name holds now, in the order of their names, each
        /// with its end.
        fn holds(&self, username: &str) -> Vec<(String, Option<Timestamp>)> {
            let user = self.user(username).unwrap();
            let inside = self.inside();
            let mut holds: Vec<(String, Option<Timestamp>)> = inside
                .held
                .iter()
                .filter(|held| held.user == user.id && inside.in_force(held))
                .map(|held| (inside.role_called(&held.role), held.expires_at))
                .collect();
            holds.sort();
            holds
        }

        fn add_role(&self, name: &str, for_everyone: bool) {
            let mut inside = self.inside();
            let id = inside.id();
            inside.roles.push((id, name.to_owned(), for_everyone));
        }

        /// Has a target of that kind, described so, which the roles of those names reach.
        fn add_target(&self, name: &str, kind: &'static str, description: &str, roles: &[&str]) {
            let mut inside = self.inside();
            let known = |name: &&str| {
                let role = inside.roles.iter().find(|(_, known, _)| known == name);
                role.unwrap().0.clone()
            };
            let roles = roles.iter().map(known).collect();
            inside.targets.push(KeptTarget {
                name: name.to_owned(),
                kind,
                description: description.to_owned(),
                roles,
            });
        }

        /// The roles it was asked the targets of since this was last asked, by their
        /// names, in the order it was asked.
        fn asked_targets(&self) -> Vec<String> {
            std::mem::take(&mut self.inside().asked_targets)
        }

        fn add_user(&self, username: &str, description: &str) -> Kept {
            self.inside().make(username, description)
        }

        fn remove_user(&self, username: &str) {
            let user = self.user(username).unwrap();
            let mut inside = self.inside();
            inside.users.retain(|kept| kept.id != user.id);
            inside.keys.retain(|key| key.user != user.id);
            inside.held.retain(|held| held.user != user.id);
        }

        fn rename(&self, from: &str, to: &str) {
            let mut inside = self.inside();
            let user = inside.users.iter_mut().find(|user| user.username == from);
            user.unwrap().username = to.to_owned();
        }

        /// Has an SSH login as the user need those kinds of credential.
        fn let_in_by(&self, username: &str, ssh: &[&str]) {
            let mut inside = self.inside();
            let user = inside
                .users
                .iter_mut()
                .find(|user| user.username == username);
            user.unwrap().ssh = Some(ssh.iter().map(|kind| (*kind).to_owned()).collect());
        }

        fn hand_key(&self, username: &str, label: &str, line: &str) {
            let user = self.user(username).unwrap();
            let mut inside = self.inside();
            let key = KeptKey {
                user: user.id,
                id: inside.id(),
                label: label.to_owned(),
                line: bare(line),
            };
            inside.keys.push(key);
        }

        /// Has the user hold a role for good: again, where it held the role before, since
        /// Warpgate keeps one record of a role for a user.
        fn hand_role(&self, username: &str, role: &str) {
            let user = self.user(username).unwrap();
            let mut inside = self.inside();
            let role = inside.roles.iter().find(|(_, name, _)| name == role);
            let role = role.unwrap().0.clone();
            inside
                .held
                .retain(|held| !(held.user == user.id && held.role == role));
            inside.held.push(Held {
                user: user.id,
                role,
                expires_at: None,
                revoked: false,
            });
        }
    }

    async fn serve(warpgate: Warpgate) -> String {
        async fn answer(
            State(warpgate): State<Warpgate>,
            method: Method,
            uri: Uri,
            body: Bytes,
        ) -> Response {
            // What a role reaches is asked when a round has come to every user, and is
            // counted apart from the calls about the users.
            if !uri.path().ends_with("/targets") {
                warpgate.inside().knocks += 1;
            }
            let mut held = warpgate.1.subscribe();
            let let_go = held.wait_for(|held| !held).await;
            drop(let_go);
            warpgate.inside().answer(&method, &uri, &body)
        }
        let router = Router::new().fallback(answer).with_state(warpgate);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{address}")
    }

    /// A Warpgate, ProxyBox's client for it, and what ProxyBox has of its own: what it
    /// noted, and the keys it holds.
    struct World {
        warpgate: Warpgate,
        api: Api,
        store: Store,
        keys: Keys,
        /// What the policy is by the time a round comes to a user, where a test has it
        /// change while the round is under way; none while it is what the round goes by.
        by_now: Arc<Mutex<Option<Policy>>>,
    }

    impl World {
        /// With a Warpgate of a release to keep users at, which has the roles the policies
        /// below name and gives every user it makes the role `everyone`.
        async fn new() -> Self {
            let inside = Inside {
                release: "v0.30.4",
                may: Permissions::NEEDED.to_vec(),
                own: Some("mondenkind"),
                now: at(NOW),
                users: Vec::new(),
                keys: Vec::new(),
                roles: Vec::new(),
                held: Vec::new(),
                ids: 0,
                knocks: 0,
                calls: 0,
                done: Vec::new(),
                refusing: Vec::new(),
                silent_to: Vec::new(),
                turns: Vec::new(),
                deaf_to_policies: false,
                deaf_to_names: false,
                targets: Vec::new(),
                asked_targets: Vec::new(),
            };
            let warpgate = Warpgate(
                Arc::new(Mutex::new(inside)),
                Arc::new(watch::Sender::new(false)),
            );
            for (name, for_everyone) in [
                ("everyone", true),
                ("staging", false),
                ("DB Admins", false),
                ("other", false),
            ] {
                warpgate.add_role(name, for_everyone);
            }
            let api = Api::new(serve(warpgate.clone()).await, "token").unwrap();
            Self {
                warpgate,
                api,
                store: Store::open_in_memory().unwrap(),
                keys: Keys::default(),
                by_now: Arc::default(),
            }
        }

        /// Goes through the round at `now` as ProxyBox is to: over the environments of
        /// `policy` and the users it has noted. The policy is `policy` for as long as the
        /// round is under way, unless a test has it become another meanwhile
        /// ([`World::overtaken`]).
        async fn round_at(&mut self, policy: &Policy, now: &str) -> Result<Report, Halted> {
            self.warpgate.inside().now = at(now);
            let noted = self.store.warpgate_users().unwrap();
            let prefix = UserPrefix::default();
            let round = Round::of(policy, &prefix, &noted, at(now));
            let by_now = &self.by_now;
            let stands = |wanted: &Wanted| match &*by_now.lock().unwrap() {
                Some(by_now) => wanted.stands(by_now, at(now)),
                None => wanted.stands(policy, at(now)),
            };
            let (api, store, keys) = (&self.api, &self.store, &self.keys);
            let came_to = go_over(api, store, keys, &prefix, &round, &stands, at(now)).await;
            *by_now.lock().unwrap() = None;
            came_to
        }

        /// Has the policy become `policy` once Warpgate is asked something that begins
        /// with `what`, in the round that is gone through next: as when something is
        /// approved or revoked while a round is under way.
        fn overtaken(&self, what: &str, policy: Policy) {
            let by_now = self.by_now.clone();
            self.warpgate.when(what, move |_| {
                *by_now.lock().unwrap() = Some(policy);
            });
        }

        async fn round(&mut self, policy: &Policy) -> Report {
            self.round_at(policy, NOW).await.unwrap()
        }

        /// A round that is about one user, and what became of that user.
        async fn one(&mut self, policy: &Policy) -> Result<Outcome, Failure> {
            let mut report = self.round(policy).await;
            assert_eq!(report.users.len(), 1, "{report:?}");
            report.users.remove(0).came_to
        }

        /// What is noted under the name.
        fn noted(&self, username: &str) -> Option<WarpgateUser> {
            let noted = self.store.warpgate_users().unwrap();
            noted.into_iter().find(|user| user.username == username)
        }

        /// Notes that a user is to be made for alice's `dev`, as a ProxyBox does that then
        /// stops; the mark it is noted with.
        fn begin(&self) -> WarpgateMark {
            let (dev, alice) = dev_of_alice();
            let mark =
                self.store
                    .begin_warpgate_user(DEV, &dev, &alice, at("2026-11-18T09:00:00Z"));
            mark.unwrap().unwrap()
        }

        /// The key ProxyBox holds for alice's `dev`, as Warpgate keeps a key.
        fn key(&self) -> String {
            bare(&self.keys.line(DEV).unwrap())
        }

        /// The key alice's `dev` may log in with at `now`, `policy` giving it what it
        /// gives then: as Warpgate keeps a key, and none where there is none to log in
        /// with.
        fn usable(&self, policy: &Policy, now: &str) -> Option<String> {
            let line = self.keys.usable(DEV, &given(policy, now), at(now));
            line.map(|line| bare(&line))
        }
    }

    /// The roles `policy` gives alice's `dev` at `now`, each with its end.
    pub(crate) fn given(policy: &Policy, now: &str) -> BTreeMap<WarpgateRole, Option<Timestamp>> {
        let (dev, _) = dev_of_alice();
        policy.warpgate_roles(policy.environment(&dev).unwrap(), at(now))
    }

    /// For the tests of what signs with the keys, which have no Warpgate to go through a
    /// round at: has `keys` hold a key for the user of that name as a round leaves one,
    /// kept with `kept_with`, or good for nothing where that is none. The key that was
    /// held before is kept. What comes back is the key, as OpenSSH writes a public key.
    pub(crate) fn holding(
        keys: &Keys,
        username: &str,
        kept_with: Option<&BTreeMap<WarpgateRole, Option<Timestamp>>>,
    ) -> String {
        holding_without(keys, username, kept_with, &[])
    }

    /// The same, the user being kept without the roles `missing`, which Warpgate has none
    /// called as.
    pub(crate) fn holding_without(
        keys: &Keys,
        username: &str,
        kept_with: Option<&BTreeMap<WarpgateRole, Option<Timestamp>>>,
        missing: &[&str],
    ) -> String {
        let line = keys.made(username).unwrap();
        let missing = missing.iter().map(|role| WarpgateRole::new(*role).unwrap());
        let settled = kept_with.map(|with| Settled {
            with: with.clone(),
            missing: missing.collect(),
        });
        let mut known = keys.known();
        known.keys.get_mut(username).unwrap().settled = settled;
        known.hindered.remove(username);
        line
    }

    /// For the same tests: has `keys` say that the role of that name reaches those
    /// targets, each with what is said of it, as a round that asked Warpgate leaves it
    /// ([`Keys::heed_targets`]); or that nothing is known of the role, where `targets` is
    /// none.
    pub(crate) fn reaching(keys: &Keys, role: &str, targets: Option<&[(&str, &str)]>) {
        let role = WarpgateRole::new(role).unwrap();
        let reached = |(name, description): &(&str, &str)| Reached {
            name: (*name).to_owned(),
            description: (*description).to_owned(),
        };
        let mut known = keys.known();
        match targets {
            Some(targets) => known
                .targets
                .insert(role, targets.iter().map(reached).collect()),
            None => known.targets.remove(&role),
        };
    }

    /// For the same tests: has `keys` say what the rounds leave where the user of that
    /// name is not what it is to be, as [`Keys::heed`] and [`Keys::halted`] do: `halted`
    /// for a round that was not gone through, `hindered` for what going over the user
    /// failed by.
    pub(crate) fn hindering(
        keys: &Keys,
        username: &str,
        halted: Option<NoKey>,
        hindered: Option<NoKey>,
    ) {
        let mut known = keys.known();
        known.halted = halted;
        match hindered {
            Some(why) => known.hindered.insert(username.to_owned(), why),
            None => known.hindered.remove(username),
        };
    }

    pub(crate) fn dev_of_alice() -> (EnvironmentId, mondenkind_core::Principal) {
        (
            EnvironmentId::new("dev").unwrap(),
            "user:alice".parse().unwrap(),
        )
    }

    fn set(id: &str) -> PermissionSetId {
        PermissionSetId::new(id).unwrap()
    }

    /// alice's `dev` and the group infra's `builder-1`, each holding the sets named. The
    /// set `staging` gives the role `staging`, `db` the role `DB Admins`, and `lost` one
    /// that Warpgate does not have. alice may ask for `db` besides.
    pub(crate) fn policy(alice: &[&str], infra: &[&str]) -> Policy {
        let environments = [("dev", "user:alice"), ("builder-1", "group:infra")];
        policy_with(alice, infra, &environments)
    }

    /// The same sets, held the same, and those environments: each by what it is called
    /// and whose it is.
    fn policy_with(alice: &[&str], infra: &[&str], environments: &[(&str, &str)]) -> Policy {
        let gives = |id: &str, role: &str| {
            let role = Permission::Warpgate(WarpgateRole::new(role).unwrap());
            PermissionSet::new(set(id), vec![role])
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
                gives("staging", "staging"),
                gives("db", "DB Admins"),
                gives("lost", "long-gone"),
            ],
            BTreeMap::from([
                ("user:alice".parse().unwrap(), holding(alice, &["db"])),
                ("group:infra".parse().unwrap(), holding(infra, &[])),
            ]),
            environments
                .iter()
                .map(|(id, owner)| environment(id, owner))
                .collect(),
        )
        .unwrap()
    }

    /// The same without alice's `dev`: nothing is named as its user any more. alice still
    /// holds `staging`, which gives no environment of hers anything now.
    fn without_dev() -> Policy {
        policy_with(&["staging"], &[], &[("builder-1", "group:infra")])
    }

    /// alice's `dev` holding the set `staging`, and nothing else anywhere.
    pub(crate) fn staging() -> Policy {
        policy(&["staging"], &[])
    }

    /// The same, with `db` besides until `until`, on alice's own word.
    pub(crate) fn with_db_until(until: &str) -> Policy {
        db_until(staging(), until)
    }

    /// `policy`, with `db` besides for alice's `dev` until `until`, on alice's own word.
    pub(crate) fn db_until(mut policy: Policy, until: &str) -> Policy {
        let asked = at("2026-11-19T08:00:00Z");
        let request = RequestId::new("db-for-dev").unwrap();
        let items = vec![RequestedItem::Set(set("db"))];
        let (dev, _) = dev_of_alice();
        policy
            .submit_request(
                PermissionRequest::new(request.clone(), dev, items, "a migration", None, asked)
                    .unwrap(),
            )
            .unwrap();
        let alice = mondenkind_core::UserId::new("alice").unwrap();
        policy
            .approve_request(&request, &alice, asked, Some(at(until)))
            .unwrap();
        policy
    }

    fn kept() -> Outcome {
        Outcome::Kept {
            missing: Vec::new(),
        }
    }

    fn nothing() -> Vec<String> {
        Vec::new()
    }

    /// What Warpgate is asked to do with a user it has just made for alice's `dev`, which
    /// holds `staging`: what everyone is given goes first, and its role comes last, when it
    /// is kept as one let in by a key alone and has its key.
    const MADE: [&str; 5] = [
        "make mk.user.alice.dev",
        "take everyone from mk.user.alice.dev",
        "save mk.user.alice.dev",
        "give mk.user.alice.dev a key",
        "give staging to mk.user.alice.dev for good",
    ];

    /// A world in which alice's `dev` has its user, as [`staging`] says it is to be.
    async fn settled() -> World {
        let mut world = World::new().await;
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(world.warpgate.done(), MADE);
        world.warpgate.calls();
        world
    }

    #[tokio::test]
    async fn a_user_is_made_for_an_environment_that_holds_a_role_and_then_left_as_it_is() {
        let mut world = settled().await;

        // Noted, with what Warpgate knows it by, and described there with the mark it is
        // noted with.
        let noted = world.noted(DEV).unwrap();
        let user = world.warpgate.user(DEV).unwrap();
        assert_eq!(noted.id.map(|id| id.to_string()), Some(user.id.clone()));
        assert_eq!(noted.begun_at, at(NOW));
        assert_eq!(
            (noted.environment.clone(), noted.owner.clone()),
            dev_of_alice()
        );
        assert_eq!(
            user.description,
            description(&noted.environment, &noted.owner, noted.mark)
        );
        // Let in by a key and nothing else: the one ProxyBox holds, which says whose it is.
        assert_eq!(user.ssh, Some(vec!["PublicKey".to_owned()]));
        assert_eq!(
            world.warpgate.keys_of(DEV),
            [(KEY_LABEL.to_owned(), world.key())]
        );
        assert!(
            world
                .keys
                .line(DEV)
                .unwrap()
                .ends_with(" mk.user.alice.dev")
        );
        assert_eq!(format!("{:?}", world.keys), r#"{"mk.user.alice.dev"}"#);
        // What the set gives, and not what Warpgate gives everyone.
        assert_eq!(world.warpgate.holds(DEV), [("staging".to_owned(), None)]);

        // The round after finds it as it is to be. Warpgate is asked which release it is,
        // which users it has and which roles, and the user is read, with its keys and its
        // roles; nothing is done. It is under the prefix, and noted: it is not removed.
        let report = world.round(&staging()).await;
        assert_eq!(report.strangers.unwrap().len(), 0);
        assert_eq!(report.users[0].came_to.as_ref().unwrap(), &kept());
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.warpgate.calls(), 3 + 3);
        assert_eq!(world.noted(DEV), Some(noted));
    }

    #[tokio::test]
    async fn a_role_is_held_until_the_end_said_and_taken_when_nothing_gives_it() {
        let mut world = World::new().await;
        let held = |world: &World| world.warpgate.holds(DEV);
        let db_until = |end: &str| ("DB Admins".to_owned(), Some(at(end)));
        let staging_for_good = ("staging".to_owned(), None);

        // Given with its end, before the one that has none: in the order of the names.
        let wanted = with_db_until("2026-11-19T11:00:00Z");
        assert_eq!(world.one(&wanted).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done()[3..],
            [
                "give mk.user.alice.dev a key",
                "give DB Admins to mk.user.alice.dev until 2026-11-19T11:00:00Z",
                "give staging to mk.user.alice.dev for good",
            ]
        );
        assert_eq!(
            held(&world),
            [db_until("2026-11-19T11:00:00Z"), staging_for_good.clone()]
        );

        // An end that is to come sooner, and one that is to come later.
        for end in ["2026-11-19T10:00:00Z", "2026-11-19T12:00:00Z"] {
            assert_eq!(world.one(&with_db_until(end)).await.unwrap(), kept());
            assert_eq!(
                world.warpgate.done(),
                [format!("keep DB Admins of mk.user.alice.dev until {end}")]
            );
            assert_eq!(held(&world), [db_until(end), staging_for_good.clone()]);
        }

        // Nothing gives it any more while it is in force at Warpgate: taken. And given
        // again when something does.
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            ["take DB Admins from mk.user.alice.dev"]
        );
        assert_eq!(held(&world), std::slice::from_ref(&staging_for_good));
        let wanted = with_db_until("2026-11-19T12:00:00Z");
        assert_eq!(world.one(&wanted).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            ["give DB Admins to mk.user.alice.dev until 2026-11-19T12:00:00Z"]
        );

        // What has run out is no longer the environment's to hold, and Warpgate ended it
        // by itself: nothing is to be done.
        let report = world.round_at(&wanted, "2026-11-19T12:00:01Z").await;
        assert_eq!(report.unwrap().users[0].came_to.as_ref().unwrap(), &kept());
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(held(&world), [staging_for_good]);
    }

    #[tokio::test]
    async fn a_role_warpgate_does_not_have_is_said_and_the_others_are_given() {
        let mut world = World::new().await;
        let with_lost = policy(&["staging", "lost"], &[]);
        let missing = vec![WarpgateRole::new("long-gone").unwrap()];
        assert_eq!(
            world.one(&with_lost).await.unwrap(),
            Outcome::Kept {
                missing: missing.clone()
            }
        );
        assert_eq!(world.warpgate.done(), MADE);
        // Said again for as long as it is so.
        assert_eq!(
            world.one(&with_lost).await.unwrap(),
            Outcome::Kept { missing }
        );
        assert_eq!(world.warpgate.done(), nothing());
    }

    #[tokio::test]
    async fn what_somebody_else_made_of_a_user_is_undone() {
        let mut world = settled().await;
        // An administrator gives the user a key of their own and a role, has it let in by
        // a password, and calls it otherwise.
        world.warpgate.hand_key(DEV, "theirs", THEIRS);
        world.warpgate.hand_role(DEV, "DB Admins");
        world.warpgate.let_in_by(DEV, &["Password"]);
        world.warpgate.rename(DEV, "somebody");

        // It is read by what Warpgate knows it by. What it is not to have is taken first,
        // and then it is kept as it is to be, under its name.
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            [
                "take DB Admins from somebody",
                "take the key theirs from somebody",
                "save somebody as mk.user.alice.dev",
            ]
        );
        let user = world.warpgate.user(DEV).unwrap();
        assert_eq!(user.ssh, Some(vec!["PublicKey".to_owned()]));
        assert_eq!(
            world.warpgate.keys_of(DEV),
            [(KEY_LABEL.to_owned(), world.key())]
        );
        assert_eq!(world.warpgate.holds(DEV), [("staging".to_owned(), None)]);
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(world.warpgate.done(), nothing());

        // They write over what it is described as, the mark with it. It is ProxyBox's by
        // what Warpgate knows it by, which is noted: nothing is done to it, and it is not
        // taken for one that ProxyBox did not make.
        world.warpgate.inside().users[0].description = "an administrator's words".to_owned();
        let report = world.round(&staging()).await;
        assert_eq!(report.strangers.unwrap().len(), 0);
        assert_eq!(report.users[0].came_to.as_ref().unwrap(), &kept());
        assert_eq!(world.warpgate.done(), nothing());
    }

    #[tokio::test]
    async fn a_user_nothing_is_to_have_holds_nothing_and_stays_noted() {
        let mut world = settled().await;
        let noted = world.noted(DEV).unwrap();
        let first_key = world.key();

        // The environment holds no role any more: its user is left with nothing, and
        // ProxyBox holds no key for it.
        let idle = policy(&[], &[]);
        assert_eq!(world.one(&idle).await.unwrap(), Outcome::Stripped);
        assert_eq!(
            world.warpgate.done(),
            [
                "take staging from mk.user.alice.dev",
                "take the key mondenkind from mk.user.alice.dev",
            ]
        );
        assert_eq!(world.keys.line(DEV), None);
        // It stays noted, and is read in every round: what somebody gives it is taken.
        assert_eq!(world.noted(DEV).as_ref(), Some(&noted));
        assert_eq!(world.one(&idle).await.unwrap(), Outcome::Stripped);
        assert_eq!(world.warpgate.done(), nothing());
        world.warpgate.hand_role(DEV, "other");
        world.warpgate.hand_key(DEV, "theirs", THEIRS);
        assert_eq!(world.one(&idle).await.unwrap(), Outcome::Stripped);
        assert_eq!(
            world.warpgate.done(),
            [
                "take other from mk.user.alice.dev",
                "take the key theirs from mk.user.alice.dev",
            ]
        );

        // The environment holds the role again: the user it had is given a key, a new
        // one, and the role. No other user is made.
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            [
                "give mk.user.alice.dev a key",
                "give staging to mk.user.alice.dev for good",
            ]
        );
        assert_eq!(world.noted(DEV), Some(noted));
        assert_ne!(world.key(), first_key);
        assert_eq!(
            world.warpgate.keys_of(DEV),
            [(KEY_LABEL.to_owned(), world.key())]
        );
    }

    #[tokio::test]
    async fn a_user_no_environment_is_named_as_is_removed_and_no_longer_noted() {
        let (dev, alice) = dev_of_alice();
        let gone = without_dev();

        // alice's `dev` is gone. Its user is removed, by what Warpgate knows it by and
        // with nothing read of it first: the release, the users and the roles came before,
        // as in every round, and then the one call.
        let mut world = settled().await;
        world.warpgate.hand_role(DEV, "other");
        assert_eq!(world.one(&gone).await.unwrap(), Outcome::Removed);
        assert_eq!(world.warpgate.done(), ["remove mk.user.alice.dev"]);
        assert_eq!(world.warpgate.calls(), 3 + 1);
        assert_eq!(world.warpgate.user(DEV), None);
        // Nothing is noted of it any more, and no key is held for it: no round is about
        // it again.
        assert_eq!(world.noted(DEV), None);
        assert_eq!(world.keys.line(DEV), None);
        assert_eq!(world.round(&gone).await.users.len(), 0);
        assert_eq!(world.warpgate.done(), nothing());
        // An environment of that name that is there again is given a user made anew.
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(world.warpgate.done(), MADE);

        // An administrator has called the user otherwise: it is ProxyBox's all the same.
        let mut world = settled().await;
        world.warpgate.rename(DEV, "somebody");
        assert_eq!(world.one(&gone).await.unwrap(), Outcome::Removed);
        assert_eq!(world.warpgate.done(), ["remove somebody"]);
        assert_eq!(world.noted(DEV), None);

        // The environment is the group's now, and its user is one of another name: that
        // one is made, and the one under alice's name is removed.
        let mut world = settled().await;
        let moved = policy_with(&[], &["staging"], &[("dev", "group:infra")]);
        let report = world.round(&moved).await;
        let came_to: Vec<(&str, &Outcome)> = report
            .users
            .iter()
            .map(|user| (user.username.as_str(), user.came_to.as_ref().unwrap()))
            .collect();
        assert_eq!(
            came_to,
            [("mk.group.infra.dev", &kept()), (DEV, &Outcome::Removed)]
        );
        let done = world.warpgate.done();
        assert_eq!(done.len(), MADE.len() + 1, "{done:?}");
        assert_eq!(done[0], "make mk.group.infra.dev");
        assert_eq!(done[MADE.len()], "remove mk.user.alice.dev");
        assert_eq!(world.noted(DEV), None);
        assert!(world.noted("mk.group.infra.dev").is_some());

        // Made and not noted as made, and its environment is gone since: the user that
        // bears the mark is ProxyBox's, and is removed like any other of its users.
        let mut world = World::new().await;
        let mark = world.begin();
        world
            .warpgate
            .add_user(DEV, &description(&dev, &alice, mark));
        assert_eq!(world.one(&gone).await.unwrap(), Outcome::Removed);
        assert_eq!(world.warpgate.done(), ["remove mk.user.alice.dev"]);
        assert_eq!(world.noted(DEV), None);

        // Noted and never made: there is nothing to remove, and nothing noted any more.
        let mut world = World::new().await;
        world.begin();
        assert_eq!(world.one(&gone).await.unwrap(), Outcome::Forgotten);
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.noted(DEV), None);

        // An administrator removed it already. Warpgate says there is no such user, the
        // users it has say the same, and nothing is noted of it any more.
        let mut world = settled().await;
        world.warpgate.remove_user(DEV);
        assert_eq!(world.one(&gone).await.unwrap(), Outcome::Forgotten);
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.warpgate.calls(), 3 + 1);
        assert_eq!(world.noted(DEV), None);
        assert_eq!(world.keys.line(DEV), None);
    }

    #[tokio::test]
    async fn a_user_that_warpgate_does_not_remove_is_left_with_nothing() {
        let gone = without_dev();
        // With which answer Warpgate did not remove it, and why not everything could be
        // taken from it, where it could not.
        let not_removed = |failure: &Failure| match failure {
            Failure::NotRemoved {
                error: ApiError::Refused { status, .. },
                left,
            } => (*status, left.as_ref().map(|left| left.to_string())),
            other => panic!("{other}"),
        };
        let refused = "Warpgate answered 500: \"not now\"".to_owned();

        // Warpgate does not have the token remove the user, as where somebody gave it
        // admin permissions the token lacks. Every role and every key is taken from it
        // instead, read for that, and ProxyBox holds no key for it.
        let mut world = settled().await;
        let noted = world.noted(DEV).unwrap();
        world.warpgate.hand_key(DEV, "theirs", THEIRS);
        world.warpgate.refuse("remove mk.user.alice.dev", 403);
        let failure = world.one(&gone).await.unwrap_err();
        assert_eq!(not_removed(&failure), (403, None));
        assert_eq!(
            failure.to_string(),
            "it is to be removed, and Warpgate did not remove it (Warpgate answered 403: \"not now\"), and everything was taken from it"
        );
        assert_eq!(
            world.warpgate.done(),
            [
                "take staging from mk.user.alice.dev",
                "take the key mondenkind from mk.user.alice.dev",
                "take the key theirs from mk.user.alice.dev",
            ]
        );
        assert_eq!(world.keys.line(DEV), None);
        // The release, the users and the roles; the removal; its keys and its roles; and
        // what was taken.
        assert_eq!(world.warpgate.calls(), 3 + 1 + 2 + 3);

        // It stays noted, and Warpgate is asked to remove it in every round. What somebody
        // gives it meanwhile is taken.
        assert_eq!(world.noted(DEV).as_ref(), Some(&noted));
        world.warpgate.hand_role(DEV, "other");
        let failure = world.one(&gone).await.unwrap_err();
        assert_eq!(not_removed(&failure), (403, None));
        assert_eq!(world.warpgate.done(), ["take other from mk.user.alice.dev"]);

        // What could not be taken is said with it, and the rest is taken all the same.
        world.warpgate.hand_role(DEV, "other");
        world.warpgate.hand_role(DEV, "staging");
        world.warpgate.refuse("take other", 500);
        let failure = world.one(&gone).await.unwrap_err();
        let other = format!("the role \"other\" ({refused})");
        let not_taken = format!("could not be taken: {other}; nothing was given");
        assert_eq!(not_removed(&failure), (403, Some(not_taken)));
        assert_eq!(
            failure.to_string(),
            format!(
                "it is to be removed, and Warpgate did not remove it (Warpgate answered 403: \"not now\"), and not everything could be taken from it: {other}"
            )
        );
        assert_eq!(
            world.warpgate.done(),
            ["take staging from mk.user.alice.dev"]
        );
        assert_eq!(world.warpgate.holds(DEV), [("other".to_owned(), None)]);

        // No key is left to it because its roles could not be read, and no role because
        // its keys could not.
        world.warpgate.relent();
        world.warpgate.refuse("remove mk.user.alice.dev", 403);
        world.warpgate.refuse("list the roles of", 500);
        world.warpgate.hand_key(DEV, "theirs", THEIRS);
        let failure = world.one(&gone).await.unwrap_err();
        assert_eq!(not_removed(&failure), (403, Some(refused.clone())));
        assert_eq!(
            world.warpgate.done(),
            ["take the key theirs from mk.user.alice.dev"]
        );
        world.warpgate.relent();
        world.warpgate.refuse("remove mk.user.alice.dev", 403);
        world.warpgate.refuse("list the keys of", 500);
        world.warpgate.hand_key(DEV, "theirs", THEIRS);
        let failure = world.one(&gone).await.unwrap_err();
        assert_eq!(not_removed(&failure), (403, Some(refused)));
        assert_eq!(world.warpgate.done(), ["take other from mk.user.alice.dev"]);
        assert_eq!(world.warpgate.keys_of(DEV).len(), 1);

        // Asked to remove it, Warpgate answers that there is no such user, and has it
        // among its users: that is nothing to forget a user on. It is not removed, and is
        // left with nothing like any other that is not.
        world.warpgate.relent();
        world.warpgate.refuse("remove mk.user.alice.dev", 404);
        let failure = world.one(&gone).await.unwrap_err();
        assert_eq!(not_removed(&failure), (404, None));
        assert_eq!(
            world.warpgate.done(),
            ["take the key theirs from mk.user.alice.dev"]
        );
        assert_eq!(world.noted(DEV).as_ref(), Some(&noted));

        // Where Warpgate gives no answer to the removal, nothing more is asked about the
        // user, each asking being a wait: it is as it was, and noted, for the round after.
        world.warpgate.relent();
        world.warpgate.hand_role(DEV, "staging");
        world.warpgate.fall_silent_to("remove mk.user.alice.dev");
        world.warpgate.calls();
        let failure = world.one(&gone).await.unwrap_err();
        assert!(
            matches!(failure, Failure::Warpgate(ApiError::Transport(_))),
            "{failure}"
        );
        assert_eq!(world.warpgate.calls(), 3 + 1);
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.warpgate.holds(DEV), [("staging".to_owned(), None)]);
        assert_eq!(world.noted(DEV).as_ref(), Some(&noted));

        // Once Warpgate removes it, it is gone, and no longer noted.
        world.warpgate.relent();
        assert_eq!(world.one(&gone).await.unwrap(), Outcome::Removed);
        assert_eq!(world.warpgate.done(), ["remove mk.user.alice.dev"]);
        assert_eq!(world.noted(DEV), None);

        // A Warpgate that gives no answer keeps the user as it is, key and roles. What
        // ProxyBox holds of it does not wait for that: its key for the user is gone from
        // the moment the round comes to it, and nothing is let in as the user by it.
        let mut world = settled().await;
        assert!(world.keys.line(DEV).is_some());
        world.warpgate.fall_silent_to("remove mk.user.alice.dev");
        assert!(world.one(&gone).await.is_err());
        assert_eq!(world.keys.line(DEV), None);
        assert_eq!(world.warpgate.keys_of(DEV).len(), 1);
        assert!(world.noted(DEV).is_some());
    }

    #[tokio::test]
    async fn a_user_that_was_begun_is_made_or_known_again_by_its_mark() {
        let (dev, alice) = dev_of_alice();

        // Noted and not made: made now, with the mark it was noted with. Users outside the
        // prefix whose names have this one in them, or are a part of it, do not have it.
        let mut world = World::new().await;
        let mark = world.begin();
        world
            .warpgate
            .add_user("old.mk.user.alice.dev", "another's");
        world.warpgate.add_user("user.alice.dev", "another's");
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(world.warpgate.done(), MADE);
        let user = world.warpgate.user(DEV).unwrap();
        assert_eq!(user.description, description(&dev, &alice, mark));
        let noted = world.noted(DEV).unwrap();
        assert_eq!(
            (noted.mark, noted.id.map(|id| id.to_string())),
            (mark, Some(user.id))
        );

        // Made and not noted as made: the user that bears the mark is it. It is noted, and
        // made what it is to be; no other is made.
        let mut world = World::new().await;
        let mark = world.begin();
        let made = world
            .warpgate
            .add_user(DEV, &description(&dev, &alice, mark));
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(world.warpgate.done(), MADE[1..]);
        let noted = world.noted(DEV).unwrap();
        assert_eq!(
            (noted.mark, noted.id.map(|id| id.to_string())),
            (mark, Some(made.id.clone()))
        );

        // The same where nothing is to have the user any more: noted, and left with nothing.
        let mut world = World::new().await;
        let mark = world.begin();
        let made = world
            .warpgate
            .add_user(DEV, &description(&dev, &alice, mark));
        assert_eq!(
            world.one(&policy(&[], &[])).await.unwrap(),
            Outcome::Stripped
        );
        assert_eq!(
            world.warpgate.done(),
            ["take everyone from mk.user.alice.dev"]
        );
        let noted = world.noted(DEV).unwrap();
        assert_eq!(noted.id.map(|id| id.to_string()), Some(made.id));

        // Noted, never made, and nothing is to have it: no longer noted, and none is made.
        let mut world = World::new().await;
        world.begin();
        assert_eq!(
            world.one(&policy(&[], &[])).await.unwrap(),
            Outcome::Forgotten
        );
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.noted(DEV), None);
    }

    #[tokio::test]
    async fn a_user_that_was_begun_is_known_by_its_mark_whatever_it_is_called() {
        let (dev, alice) = dev_of_alice();
        // ProxyBox made the user and did not get to note it, and an administrator has
        // called it otherwise since.
        let begun = || {
            let (dev, alice) = (&dev, &alice);
            async move {
                let world = World::new().await;
                let mark = world.begin();
                let made = world.warpgate.add_user(DEV, &description(dev, alice, mark));
                world.warpgate.rename(DEV, "somebody");
                (world, made.id)
            }
        };
        let noted_as = |world: &World| world.noted(DEV).unwrap().id.map(|id| id.to_string());

        // It is found among the users by its mark, noted, and put back under its name. No
        // other is made.
        let (mut world, made) = begun().await;
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            [
                "take everyone from somebody",
                "save somebody as mk.user.alice.dev",
                "give mk.user.alice.dev a key",
                "give staging to mk.user.alice.dev for good",
            ]
        );
        assert_eq!(noted_as(&world), Some(made));

        // Nothing is to have it any more, and somebody has made a user under its name. It
        // is ProxyBox's all the same, noted and left with nothing, and not forgotten as
        // one that was never made; theirs, which is under the prefix and not ProxyBox's,
        // is removed.
        let (mut world, made) = begun().await;
        world.warpgate.add_user(DEV, "somebody's own");
        assert_eq!(
            world.one(&policy(&[], &[])).await.unwrap(),
            Outcome::Stripped
        );
        assert_eq!(
            world.warpgate.done(),
            ["remove mk.user.alice.dev", "take everyone from somebody"]
        );
        assert_eq!(noted_as(&world), Some(made));
        assert_eq!(world.warpgate.user(DEV), None);

        // The same with an environment that is to have it: theirs goes, and ProxyBox's is
        // put back under its name.
        let (mut world, made) = begun().await;
        world.warpgate.add_user(DEV, "somebody's own");
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            [
                "remove mk.user.alice.dev",
                "take everyone from somebody",
                "save somebody as mk.user.alice.dev",
                "give mk.user.alice.dev a key",
                "give staging to mk.user.alice.dev for good",
            ]
        );
        assert_eq!(noted_as(&world), Some(made.clone()));
        assert_eq!(world.warpgate.user(DEV).unwrap().id, made);

        // And where Warpgate does not have theirs removed: ProxyBox's is noted, and not
        // the name's taker taken for it. It cannot be put back under its name, and is left
        // with nothing; theirs is as it was.
        let (mut world, made) = begun().await;
        world.warpgate.add_user(DEV, "somebody's own");
        world.warpgate.refuse("remove mk.user.alice.dev", 403);
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(
            matches!(failure, Failure::NotKept { left: None, .. }),
            "{failure}"
        );
        assert_eq!(world.warpgate.done(), ["take everyone from somebody"]);
        assert_eq!(noted_as(&world), Some(made));
        assert_eq!(world.warpgate.holds(DEV), [("everyone".to_owned(), None)]);
        assert_eq!(world.warpgate.keys_of(DEV), Vec::new());

        // Among the users, and said not to be there when it is read: it is noted as the
        // one the users have, and nothing is done to it on the other answer.
        let (mut world, made) = begun().await;
        world.warpgate.refuse("read somebody", 404);
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(matches!(failure, Failure::NotGone), "{failure}");
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(noted_as(&world), Some(made));
    }

    #[tokio::test]
    async fn a_name_that_somebody_took_and_warpgate_does_not_free_stays_theirs() {
        let (dev, alice) = dev_of_alice();
        let theirs = |world: &World| {
            (
                world.warpgate.user(DEV).unwrap(),
                world.warpgate.keys_of(DEV),
                world.warpgate.holds(DEV),
            )
        };

        // Somebody has a user of the name alice's `dev` is to have, with a key of their
        // own, and Warpgate does not have it removed: as it does not where the user holds
        // admin permissions ProxyBox's token lacks. It bears no mark of ProxyBox's: the
        // environment goes without a user, and theirs is left as it is, round after round.
        let mut world = World::new().await;
        world.warpgate.add_user(DEV, "somebody's own");
        world.warpgate.hand_key(DEV, "theirs", THEIRS);
        world.warpgate.refuse("remove mk.user.alice.dev", 403);
        let before = theirs(&world);
        let mut marks = Vec::new();
        for _ in 0..2 {
            let mut report = world.round(&staging()).await;
            // It was to be removed, and is said not to have been.
            let strangers = report.strangers.unwrap();
            assert_eq!(strangers.len(), 1);
            assert_eq!(strangers[0].username, DEV);
            assert_eq!(strangers[0].description, "somebody's own");
            assert!(
                matches!(
                    strangers[0].removed,
                    Err(ApiError::Refused { status: 403, .. })
                ),
                "{strangers:?}"
            );
            let failure = report.users.remove(0).came_to.unwrap_err();
            assert!(matches!(failure, Failure::NameTaken), "{failure}");
            assert_eq!(world.warpgate.done(), nothing());
            assert_eq!(theirs(&world), before);
            assert_eq!(world.keys.line(DEV), None);
            // What is noted stays as it was first noted, without what Warpgate knows a
            // user by.
            let noted = world.noted(DEV).unwrap();
            assert_eq!(noted.id, None);
            marks.push(noted.mark);
        }
        assert_eq!(marks[0], marks[1]);
        // A mark of another's making in the description is not this user's mark.
        let other_mark: WarpgateMark = "6d61726b-0000-4000-8000-000000000001".parse().unwrap();
        let described = description(&dev, &alice, other_mark);
        world.warpgate.inside().users[0].description = described;
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(matches!(failure, Failure::NameTaken), "{failure}");

        // Once Warpgate has it removed, the name is free in the same round, and the user is
        // made with the mark noted all along.
        world.warpgate.relent();
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        let done = world.warpgate.done();
        assert_eq!(done[0], "remove mk.user.alice.dev");
        assert_eq!(done[1..], MADE);
        assert_eq!(
            world.warpgate.user(DEV).unwrap().description,
            description(&dev, &alice, marks[0])
        );

        // A name is somebody else's however they write it: Warpgate takes names without
        // regard to case, and would not make the user beside theirs.
        let mut world = World::new().await;
        world
            .warpgate
            .add_user("MK.User.Alice.DEV", "somebody's own");
        world.warpgate.refuse("remove MK.User.Alice.DEV", 403);
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(matches!(failure, Failure::NameTaken), "{failure}");
        assert_eq!(world.warpgate.done(), nothing());
    }

    #[tokio::test]
    async fn users_under_the_prefix_that_proxybox_did_not_make_are_removed() {
        let removed = |report: &Report| {
            let strangers = report.strangers.as_ref().unwrap();
            let names: Vec<(String, bool)> = strangers
                .iter()
                .map(|stranger| (stranger.username.clone(), stranger.removed.is_ok()))
                .collect();
            names
        };

        // ProxyBox has a user for alice's `dev`. Under its prefix are others besides: a
        // person's, one in the shape of ProxyBox's names, one written in capitals. And
        // there are users that only look alike, and Warpgate's administrator.
        let mut world = settled().await;
        let under = ["mk.tanaka", "mk.user.bob.old", "MK.Upper", "mk."];
        let outside = ["mk", "mkx.user.alice.dev", "old.mk.user.alice.dev", "admin"];
        for name in under.into_iter().chain(outside) {
            world.warpgate.add_user(name, "somebody's own");
        }
        world.warpgate.hand_key("mk.tanaka", "theirs", THEIRS);
        let report = world.round(&staging()).await;
        // Those under the prefix are removed, whatever follows it; its own user is not,
        // and nobody outside the prefix is.
        assert_eq!(
            removed(&report),
            under.map(|name| (name.to_owned(), true)).to_vec()
        );
        assert_eq!(report.users[0].came_to.as_ref().unwrap(), &kept());
        assert_eq!(
            world.warpgate.done(),
            under.map(|name| format!("remove {name}")).to_vec()
        );
        for name in outside {
            assert!(world.warpgate.user(name).is_some(), "{name}");
        }
        assert_eq!(world.warpgate.holds(DEV), [("staging".to_owned(), None)]);
        // The round after has nobody to remove.
        let report = world.round(&staging()).await;
        assert_eq!(removed(&report), Vec::new());
        assert_eq!(world.warpgate.done(), nothing());

        // The user whose token ProxyBox has is never removed, should it be under the
        // prefix, however its name is written; any other is.
        world.warpgate.add_user("mk.sync", "ProxyBox's way in");
        world.warpgate.add_user("mk.other", "somebody's own");
        world.warpgate.inside().own = Some("MK.Sync");
        let report = world.round(&staging()).await;
        assert_eq!(removed(&report), [("mk.other".to_owned(), true)]);
        assert!(world.warpgate.user("mk.sync").is_some());
        assert_eq!(world.warpgate.done(), ["remove mk.other"]);

        // One that Warpgate does not have removed is said, and is still there; the others
        // go all the same.
        for name in ["mk.a", "mk.b", "mk.c"] {
            world.warpgate.add_user(name, "somebody's own");
        }
        world.warpgate.refuse("remove mk.b", 403);
        let report = world.round(&staging()).await;
        assert_eq!(
            removed(&report),
            [
                ("mk.a".to_owned(), true),
                ("mk.b".to_owned(), false),
                ("mk.c".to_owned(), true),
            ]
        );
        assert!(world.warpgate.user("mk.b").is_some());
        assert_eq!(world.warpgate.done(), ["remove mk.a", "remove mk.c"]);
        world.warpgate.relent();

        // Where the users cannot be read, nobody is removed, and that is said. The users
        // ProxyBox noted are gone over all the same.
        world.warpgate.refuse("list the users", 500);
        let report = world.round(&staging()).await;
        assert!(
            matches!(
                report.strangers,
                Err(Failure::Warpgate(ApiError::Refused { status: 500, .. }))
            ),
            "{report:?}"
        );
        assert_eq!(report.users[0].came_to.as_ref().unwrap(), &kept());
        assert_eq!(world.warpgate.done(), nothing());
        assert!(world.warpgate.user("mk.b").is_some());
        world.warpgate.relent();

        // Nothing is to have a user under a name that is noted and was never made, and
        // somebody has one there: theirs is removed, and what was noted is forgotten.
        let mut world = World::new().await;
        world.begin();
        world.warpgate.add_user(DEV, "somebody's own");
        assert_eq!(
            world.one(&policy(&[], &[])).await.unwrap(),
            Outcome::Forgotten
        );
        assert_eq!(world.warpgate.done(), ["remove mk.user.alice.dev"]);
        assert_eq!(world.warpgate.user(DEV), None);
        assert_eq!(world.noted(DEV), None);

        // A name under the prefix is somebody's however they write it: removed, and the
        // environment's user made.
        let mut world = World::new().await;
        world
            .warpgate
            .add_user("MK.User.Alice.DEV", "somebody's own");
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        let done = world.warpgate.done();
        assert_eq!(done[0], "remove MK.User.Alice.DEV");
        assert_eq!(done[1..], MADE);
    }

    #[tokio::test]
    async fn a_mark_makes_one_user_proxyboxs_and_no_other() {
        let (dev, alice) = dev_of_alice();
        let removed = |report: &Report| {
            let strangers = report.strangers.as_ref().unwrap();
            let names: Vec<&str> = strangers
                .iter()
                .map(|stranger| stranger.username.as_str())
                .collect();
            names.join(", ")
        };

        // Somebody describes a user of their own as ProxyBox describes the user of alice's
        // `dev`, mark and all. That user is noted by what Warpgate knows it by: theirs is
        // not it, would never be gone over, and is removed where it is under the prefix.
        // One outside the prefix is nobody's to remove.
        let mut world = settled().await;
        let noted = world.noted(DEV).unwrap();
        let copied = description(&dev, &alice, noted.mark);
        world.warpgate.add_user("mk.copy", &copied);
        world.warpgate.add_user("copy.elsewhere", &copied);
        let report = world.round(&staging()).await;
        assert_eq!(removed(&report), "mk.copy");
        assert_eq!(report.users[0].came_to.as_ref().unwrap(), &kept());
        assert_eq!(world.warpgate.done(), ["remove mk.copy"]);
        assert!(world.warpgate.user("copy.elsewhere").is_some());
        assert_eq!(world.noted(DEV), Some(noted));

        // The same while the user is not noted yet: the first that bears the mark is the
        // one that is noted for the name, and a second under the prefix is removed.
        let mut world = World::new().await;
        let mark = world.begin();
        let described = description(&dev, &alice, mark);
        let first = world.warpgate.add_user(DEV, &described);
        world.warpgate.add_user("mk.twin", &described);
        let report = world.round(&staging()).await;
        assert_eq!(removed(&report), "mk.twin");
        assert_eq!(report.users[0].came_to.as_ref().unwrap(), &kept());
        let done = world.warpgate.done();
        assert_eq!(done[0], "remove mk.twin");
        assert_eq!(done[1..], MADE[1..]);
        let noted = world.noted(DEV).unwrap();
        assert_eq!(noted.id.map(|id| id.to_string()), Some(first.id));
        // And the round after, with the first noted, has nobody to remove.
        let report = world.round(&staging()).await;
        assert_eq!(removed(&report), "");
        assert_eq!(world.warpgate.done(), nothing());
    }

    #[tokio::test]
    async fn a_proxybox_that_lost_what_it_noted_makes_its_users_anew() {
        // The users are at Warpgate as ProxyBox made them, and it has nothing noted and
        // holds no key: as after losing its store. They are under its prefix and it does
        // not know them, so they are removed like anybody's, and made anew.
        let mut world = settled().await;
        let old = world.warpgate.user(DEV).unwrap();
        world.store = Store::open_in_memory().unwrap();
        world.keys = Keys::default();
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        let done = world.warpgate.done();
        assert_eq!(done[0], "remove mk.user.alice.dev");
        assert_eq!(done[1..], MADE);
        let new = world.warpgate.user(DEV).unwrap();
        assert_ne!(new.id, old.id);
        let noted = world.noted(DEV).unwrap();
        assert_eq!(noted.id.map(|id| id.to_string()), Some(new.id));
        assert_eq!(
            world.warpgate.keys_of(DEV),
            [(KEY_LABEL.to_owned(), world.key())]
        );
    }

    #[tokio::test]
    async fn a_user_that_is_gone_at_warpgate_is_no_longer_noted_and_made_anew_where_wanted() {
        // An administrator removed the user. The environment is still to have one: it is
        // made anew, noted anew, and given a new key.
        let mut world = settled().await;
        let before = (world.noted(DEV).unwrap(), world.key());
        world.warpgate.remove_user(DEV);
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(world.warpgate.done(), MADE);
        let noted = world.noted(DEV).unwrap();
        let user = world.warpgate.user(DEV).unwrap();
        assert_eq!(noted.id.map(|id| id.to_string()), Some(user.id.clone()));
        assert_ne!(noted.id, before.0.id);
        assert_ne!(noted.mark, before.0.mark);
        assert_eq!(
            user.description,
            description(&noted.environment, &noted.owner, noted.mark)
        );
        assert_ne!(world.key(), before.1);
        assert_eq!(
            world.warpgate.keys_of(DEV),
            [(KEY_LABEL.to_owned(), world.key())]
        );

        // Nothing is to have it: it is no longer noted, and that is all.
        let mut world = settled().await;
        world.warpgate.remove_user(DEV);
        assert_eq!(
            world.one(&policy(&[], &[])).await.unwrap(),
            Outcome::Forgotten
        );
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.noted(DEV), None);
        assert_eq!(world.keys.line(DEV), None);

        // Removed, and somebody has made a user under the name since. Theirs is not
        // ProxyBox's and is removed in its turn; ProxyBox's is made anew, with a mark of
        // its own.
        let mut world = settled().await;
        let before = world.noted(DEV).unwrap();
        world.warpgate.remove_user(DEV);
        let theirs = world.warpgate.add_user(DEV, "somebody's own");
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        let done = world.warpgate.done();
        assert_eq!(done[0], "remove mk.user.alice.dev");
        assert_eq!(done[1..], MADE);
        let noted = world.noted(DEV).unwrap();
        assert_ne!(noted.mark, before.mark);
        assert_ne!(noted.id.map(|id| id.to_string()), Some(theirs.id));

        // The same where Warpgate does not have theirs removed: theirs is not taken over.
        // What is noted is a user still to be made, with a mark of its own.
        let mut world = settled().await;
        let before = world.noted(DEV).unwrap();
        world.warpgate.remove_user(DEV);
        world.warpgate.add_user(DEV, "somebody's own");
        world.warpgate.refuse("remove mk.user.alice.dev", 403);
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(matches!(failure, Failure::NameTaken), "{failure}");
        assert_eq!(world.warpgate.done(), nothing());
        let noted = world.noted(DEV).unwrap();
        assert_eq!(noted.id, None);
        assert_ne!(noted.mark, before.mark);
        assert_eq!(world.keys.line(DEV), None);
    }

    #[tokio::test]
    async fn a_user_is_gone_when_it_is_not_among_the_users_and_not_when_it_is_said_to_be() {
        let mut world = settled().await;
        let noted = world.noted(DEV);
        let key = world.key();
        let unchanged = |world: &World| {
            assert_eq!(world.warpgate.done(), nothing());
            assert_eq!(world.noted(DEV), noted);
            assert_eq!(world.key(), key);
        };

        // Something answers in Warpgate's place that there is no such user, for as long as
        // it does. The users Warpgate has, which nothing else gives, have it: nothing is
        // made of the answer.
        world.warpgate.refuse("read mk.user.alice.dev", 404);
        for _ in 0..2 {
            let failure = world.one(&staging()).await.unwrap_err();
            assert!(matches!(failure, Failure::NotGone), "{failure}");
            assert_eq!(
                failure.to_string(),
                "Warpgate answered that it has no such user, and has it among its users; the user is not taken for gone"
            );
            unchanged(&world);
        }
        world.warpgate.relent();

        // The same for a user that is called otherwise by now, which nobody finds under
        // its name: it is among the users by what Warpgate knows it by.
        world.warpgate.rename(DEV, "somebody");
        world.warpgate.refuse("read somebody", 404);
        for _ in 0..2 {
            let failure = world.one(&staging()).await.unwrap_err();
            assert!(matches!(failure, Failure::NotGone), "{failure}");
            unchanged(&world);
        }
        world.warpgate.relent();

        // Whatever answers so to everything gives no users either, and no list is not a
        // list without the user.
        world.warpgate.refuse("read", 404);
        world.warpgate.refuse("list the users", 404);
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(
            matches!(
                failure,
                Failure::Warpgate(ApiError::Refused { status: 404, .. })
            ),
            "{failure}"
        );
        unchanged(&world);

        // With Warpgate answering again, the user is the one it was.
        world.warpgate.relent();
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            ["save somebody as mk.user.alice.dev"]
        );
        assert_eq!(world.noted(DEV), noted);
    }

    #[tokio::test]
    async fn what_cannot_be_taken_keeps_anything_from_being_given_and_the_rest_is_taken() {
        let mut world = settled().await;
        // The user has a role and a key it is not to have, and is to be given a role.
        world.warpgate.hand_role(DEV, "other");
        world.warpgate.hand_key(DEV, "theirs", THEIRS);
        let with_db = policy(&["staging", "db"], &[]);

        world.warpgate.refuse("take other from", 500);
        let failure = world.one(&with_db).await.unwrap_err();
        assert_eq!(
            failure.to_string(),
            "could not be taken: the role \"other\" (Warpgate answered 500: \"not now\"); nothing was given"
        );
        match failure {
            Failure::NotTaken(failed) => {
                assert!(
                    matches!(&failed[..], [(Take::Role { name, .. }, _)] if name == "other"),
                    "{failed:?}"
                );
            }
            other => panic!("{other}"),
        }
        // The key was taken all the same, and the role it is to hold was not given.
        assert_eq!(
            world.warpgate.done(),
            ["take the key theirs from mk.user.alice.dev"]
        );
        assert_eq!(
            world.warpgate.holds(DEV),
            [("other".to_owned(), None), ("staging".to_owned(), None)]
        );

        // The round after, Warpgate takes it.
        world.warpgate.relent();
        assert_eq!(world.one(&with_db).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            [
                "take other from mk.user.alice.dev",
                "give DB Admins to mk.user.alice.dev for good",
            ]
        );
    }

    #[tokio::test]
    async fn nothing_more_is_given_once_something_could_not_be() {
        let mut world = World::new().await;
        let given = |world: &World| (world.warpgate.keys_of(DEV), world.warpgate.holds(DEV));
        let nothing_given = (Vec::new(), Vec::new());
        let not_given = |failure: Failure, expected: &str| match failure {
            Failure::NotGiven { what, error } => {
                assert_eq!(what, expected);
                assert!(
                    matches!(error, ApiError::Refused { status: 500, .. }),
                    "{error}"
                );
            }
            other => panic!("{other}"),
        };

        // The user cannot be kept as one let in by a key alone: no key, and no role.
        world.warpgate.refuse("save", 500);
        let failure = world.one(&staging()).await.unwrap_err();
        assert_eq!(
            failure.to_string(),
            "it could not be kept under its name, let in by a key alone (Warpgate answered 500: \"not now\"), and everything was taken from it"
        );
        assert!(
            matches!(failure, Failure::NotKept { left: None, .. }),
            "{failure}"
        );
        assert_eq!(world.warpgate.done(), MADE[..2]);
        assert_eq!(given(&world), nothing_given);
        assert_eq!(world.keys.line(DEV), None);

        // Warpgate takes the user as saved, and says it is let in as before: the same.
        world.warpgate.relent();
        world.warpgate.inside().deaf_to_policies = true;
        let failure = world.one(&staging()).await.unwrap_err();
        assert_eq!(
            failure.to_string(),
            "it could not be kept under its name, let in by a key alone (Warpgate took it as saved, and says it keeps it otherwise), and everything was taken from it"
        );
        assert_eq!(world.warpgate.done(), ["save mk.user.alice.dev"]);
        assert_eq!(given(&world), nothing_given);
        assert_eq!(world.keys.line(DEV), None);

        // Kept, and the key cannot be given: no role.
        world.warpgate.inside().deaf_to_policies = false;
        world.warpgate.refuse("give mk.user.alice.dev a key", 500);
        not_given(world.one(&staging()).await.unwrap_err(), "its key");
        assert_eq!(world.warpgate.done(), ["save mk.user.alice.dev"]);
        assert_eq!(given(&world), nothing_given);
        // The key ProxyBox made for it is the one it is given the round after.
        let key = world.key();
        world.warpgate.relent();
        world.warpgate.refuse("give DB Admins", 500);
        let with_db = policy(&["staging", "db"], &[]);
        not_given(
            world.one(&with_db).await.unwrap_err(),
            "the role \"DB Admins\"",
        );
        assert_eq!(world.warpgate.done(), ["give mk.user.alice.dev a key"]);
        assert_eq!(
            given(&world),
            (vec![(KEY_LABEL.to_owned(), key)], Vec::new())
        );

        world.warpgate.relent();
        assert_eq!(world.one(&with_db).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            [
                "give DB Admins to mk.user.alice.dev for good",
                "give staging to mk.user.alice.dev for good",
            ]
        );
    }

    #[tokio::test]
    async fn a_user_that_cannot_be_kept_under_its_name_is_left_with_nothing() {
        let mut world = settled().await;
        // An administrator calls the user otherwise, and makes another under its name:
        // one that Warpgate does not have ProxyBox remove, as it does not where a user
        // holds admin permissions the token lacks.
        world.warpgate.rename(DEV, "somebody");
        world.warpgate.add_user(DEV, "somebody's own");
        world.warpgate.hand_role("somebody", "other");
        let with_db = policy(&["staging", "db"], &[]);
        let not_kept = "it could not be kept under its name, let in by a key alone (Warpgate answered 400: \"username\")";

        // It cannot be put back under its name. All it holds is taken from it, the role it
        // is to hold and its key too; where Warpgate does not take one of them, that is
        // said, and the rest is taken.
        world.warpgate.refuse("remove mk.user.alice.dev", 403);
        world.warpgate.refuse("take staging from", 500);
        let failure = world.one(&with_db).await.unwrap_err();
        assert_eq!(
            failure.to_string(),
            format!(
                "{not_kept}, and not everything could be taken from it: the role \"staging\" (Warpgate answered 500: \"not now\")"
            )
        );
        assert!(
            matches!(&failure, Failure::NotKept { left: Some(left), .. } if matches!(**left, Failure::NotTaken(_))),
            "{failure:?}"
        );
        assert_eq!(
            world.warpgate.done(),
            [
                "take other from somebody",
                "take the key mondenkind from somebody",
            ]
        );
        assert_eq!(world.keys.line(DEV), None);
        // All of that went by the one reading of the user: after the release, the users
        // with the one that is not removed, and the roles, the user, its keys and its
        // roles were read, and then came what was taken before, the save, and the two
        // things to take after. Nothing was read again.
        assert_eq!(world.warpgate.calls(), 4 + 3 + 1 + 1 + 2);
        world.warpgate.relent();
        world.warpgate.refuse("remove mk.user.alice.dev", 403);
        // And so in every round for as long as it cannot be kept, what somebody gives it
        // meanwhile included.
        let rounds: [&[&str]; 3] = [
            &["take staging from somebody"],
            &[],
            &[
                "take other from somebody",
                "take the key theirs from somebody",
            ],
        ];
        for (round, done) in rounds.into_iter().enumerate() {
            if round == 2 {
                world.warpgate.hand_role("somebody", "other");
                world.warpgate.hand_key("somebody", "theirs", THEIRS);
            }
            let failure = world.one(&with_db).await.unwrap_err();
            assert_eq!(
                failure.to_string(),
                format!("{not_kept}, and everything was taken from it")
            );
            assert!(
                matches!(failure, Failure::NotKept { left: None, .. }),
                "{failure:?}"
            );
            assert_eq!(world.warpgate.done(), done);
            assert_eq!(world.warpgate.holds("somebody"), Vec::new());
            assert_eq!(world.warpgate.keys_of("somebody"), Vec::new());
            assert_eq!(world.keys.line(DEV), None);
        }
        // It stays noted. The user under its name is somebody else's, and is left as it
        // was made.
        let noted = world.noted(DEV).unwrap();
        let ours = world.warpgate.user("somebody").unwrap();
        assert_eq!(noted.id.map(|id| id.to_string()), Some(ours.id));
        assert_eq!(world.warpgate.keys_of(DEV), Vec::new());
        assert_eq!(world.warpgate.holds(DEV), [("everyone".to_owned(), None)]);

        // Once Warpgate has the other removed, the name is free in the same round: the
        // user is put back under it and given what it is to have.
        world.warpgate.relent();
        assert_eq!(world.one(&with_db).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            [
                "remove mk.user.alice.dev",
                "save somebody as mk.user.alice.dev",
                "give mk.user.alice.dev a key",
                "give DB Admins to mk.user.alice.dev for good",
                "give staging to mk.user.alice.dev for good",
            ]
        );
        assert_eq!(world.noted(DEV), Some(noted));
    }

    #[tokio::test]
    async fn what_was_read_of_a_user_is_gone_by_where_the_rest_could_not_be_read() {
        let unread = |failure: Failure| {
            assert!(
                matches!(
                    failure,
                    Failure::Warpgate(ApiError::Refused { status: 500, .. })
                ),
                "{failure}"
            );
        };
        let idle = policy(&[], &[]);

        // Nothing is to have the user, and its keys cannot be listed: its role is taken
        // all the same, and the key the round after.
        let mut world = settled().await;
        world.warpgate.refuse("list the keys of", 500);
        unread(world.one(&idle).await.unwrap_err());
        assert_eq!(
            world.warpgate.done(),
            ["take staging from mk.user.alice.dev"]
        );
        world.warpgate.relent();
        assert_eq!(world.one(&idle).await.unwrap(), Outcome::Stripped);
        assert_eq!(
            world.warpgate.done(),
            ["take the key mondenkind from mk.user.alice.dev"]
        );
        // The other way round: its roles cannot be read, and its key is taken.
        let mut world = settled().await;
        world.warpgate.refuse("list the roles of", 500);
        unread(world.one(&idle).await.unwrap_err());
        assert_eq!(
            world.warpgate.done(),
            ["take the key mondenkind from mk.user.alice.dev"]
        );

        // An environment is to have the user, which holds a role and a key it is not to
        // have, and is to be given a role. What could be read says what is taken, and
        // nothing is given until all of it could be read.
        let mut world = settled().await;
        let key = world.key();
        world.warpgate.hand_role(DEV, "other");
        world.warpgate.hand_key(DEV, "theirs", THEIRS);
        let with_db = policy(&["staging", "db"], &[]);
        world.warpgate.refuse("list the keys of", 500);
        unread(world.one(&with_db).await.unwrap_err());
        assert_eq!(world.warpgate.done(), ["take other from mk.user.alice.dev"]);
        world.warpgate.relent();
        world.warpgate.refuse("list the roles of", 500);
        unread(world.one(&with_db).await.unwrap_err());
        assert_eq!(
            world.warpgate.done(),
            ["take the key theirs from mk.user.alice.dev"]
        );
        // The key ProxyBox holds is the user's still, and the only one.
        assert_eq!(world.warpgate.keys_of(DEV), [(KEY_LABEL.to_owned(), key)]);
        world.warpgate.relent();
        assert_eq!(world.one(&with_db).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            ["give DB Admins to mk.user.alice.dev for good"]
        );

        // The user itself cannot be read, and Warpgate says so. What it is not to have is
        // taken all the same, by what Warpgate knows it by, and nothing is given; and of
        // one nothing is to have, all it holds.
        let mut world = settled().await;
        world.warpgate.hand_role(DEV, "other");
        world.warpgate.hand_key(DEV, "theirs", THEIRS);
        world.warpgate.refuse("read mk.user.alice.dev", 500);
        unread(world.one(&with_db).await.unwrap_err());
        assert_eq!(
            world.warpgate.done(),
            [
                "take other from mk.user.alice.dev",
                "take the key theirs from mk.user.alice.dev",
            ]
        );
        assert_eq!(world.warpgate.holds(DEV), [("staging".to_owned(), None)]);
        unread(world.one(&idle).await.unwrap_err());
        assert_eq!(
            world.warpgate.done(),
            [
                "take staging from mk.user.alice.dev",
                "take the key mondenkind from mk.user.alice.dev",
            ]
        );
    }

    #[tokio::test]
    async fn a_warpgate_that_gives_no_answer_is_not_asked_more_about_the_user() {
        let silent = |failure: Failure| {
            assert!(
                matches!(failure, Failure::Warpgate(ApiError::Transport(_))),
                "{failure}"
            );
        };
        let idle = policy(&[], &[]);

        // Asked for the user, it gives no answer: its keys and roles are not asked for,
        // each asking being a wait. The release, the users and the roles came before.
        let mut world = settled().await;
        assert!(world.keys.line(DEV).is_some());
        world.warpgate.fall_silent_to("read mk.user.alice.dev");
        silent(world.one(&idle).await.unwrap_err());
        assert_eq!(world.warpgate.calls(), 3 + 1);
        // Nothing is to be let in as the user any more, and that much does not wait for
        // Warpgate: ProxyBox holds no key for it from here on.
        assert_eq!(world.keys.line(DEV), None);
        // The same once the user is read and its keys are asked for, and once its roles
        // are. Nothing is taken on what was read until then.
        world.warpgate.relent();
        world.warpgate.fall_silent_to("list the keys of");
        silent(world.one(&idle).await.unwrap_err());
        assert_eq!(world.warpgate.calls(), 3 + 2);
        world.warpgate.relent();
        world.warpgate.fall_silent_to("list the roles of");
        silent(world.one(&idle).await.unwrap_err());
        assert_eq!(world.warpgate.calls(), 3 + 3);
        assert_eq!(world.warpgate.done(), nothing());

        // The other users are gone over all the same. Here the users are not given when
        // the first, which is to be made, is looked for among them; the second is read by
        // what Warpgate knows it by. It holds what it is to hold again, and all that is
        // done is that it gets a key in place of the one ProxyBox no longer holds.
        world.warpgate.relent();
        world.warpgate.fall_silent_to("list the users");
        let both = policy(&["staging"], &["staging"]);
        let mut report = world.round(&both).await;
        assert_eq!(report.users[1].came_to.as_ref().unwrap(), &kept());
        silent(report.users.remove(0).came_to.unwrap_err());
        assert_eq!(
            world.warpgate.done(),
            [
                "take the key mondenkind from mk.user.alice.dev",
                "give mk.user.alice.dev a key",
            ]
        );
        assert_eq!(world.warpgate.user(BUILDER), None);
    }

    #[tokio::test]
    async fn one_users_failure_is_its_own() {
        let mut world = World::new().await;
        let both = policy(&["staging"], &["staging"]);
        world.warpgate.refuse("make mk.group.infra.builder-1", 500);
        let report = world.round(&both).await;
        let names: Vec<&str> = report
            .users
            .iter()
            .map(|user| user.username.as_str())
            .collect();
        assert_eq!(names, [BUILDER, DEV]);
        assert_eq!(report.fit.version, Version::new(0, 30, 4));
        // The first could not be made; the second was gone over all the same.
        assert!(
            matches!(
                &report.users[0].came_to,
                Err(Failure::Warpgate(ApiError::Refused { status: 500, .. }))
            ),
            "{report:?}"
        );
        assert_eq!(report.users[1].came_to.as_ref().unwrap(), &kept());
        assert!(report.cut.is_none(), "{report:?}");
        assert_eq!(world.warpgate.done(), MADE);
        // The release, the roles and the users were asked for once, for both: then one
        // call for the first user, the release once more, since that user failed and
        // another was to come, and seven calls for the second.
        assert_eq!(world.warpgate.calls(), 3 + 1 + 1 + 7);
        // The first stays noted as begun, and is made the round after with the mark it has.
        let begun = world.noted(BUILDER).unwrap();
        assert_eq!(begun.id, None);
        world.warpgate.relent();
        let report = world.round(&both).await;
        assert_eq!(report.users[0].came_to.as_ref().unwrap(), &kept());
        assert_eq!(report.users[1].came_to.as_ref().unwrap(), &kept());
        let made = world.warpgate.user(BUILDER).unwrap();
        assert_eq!(
            made.description,
            description(&begun.environment, &begun.owner, begun.mark)
        );
        // Each has a key of its own.
        assert_ne!(world.keys.line(BUILDER), world.keys.line(DEV));
        assert_eq!(
            world.warpgate.keys_of(BUILDER),
            [(
                KEY_LABEL.to_owned(),
                bare(&world.keys.line(BUILDER).unwrap())
            )]
        );
    }

    #[tokio::test]
    async fn a_round_ends_where_warpgate_no_longer_stands_as_it_did() {
        const SECOND: &str = "mk.group.infra.builder-2";
        // Three environments that are each to have a user, gone over in this order:
        // `builder-1`, `builder-2`, `dev`.
        let three = policy_with(
            &["staging"],
            &["staging"],
            &[
                ("dev", "user:alice"),
                ("builder-1", "group:infra"),
                ("builder-2", "group:infra"),
            ],
        );
        let gone_over = |report: &Report| -> Vec<String> {
            let name = |user: &GoneOver| user.username.clone();
            report.users.iter().map(name).collect()
        };

        // Warpgate goes away while the first user is made. Asked again how it stands, it
        // gives no answer, and the round ends there: the others are not gone over.
        let mut world = World::new().await;
        world
            .warpgate
            .when("make mk.group.infra.builder-1", |inside| {
                inside.silent_to.push(String::new());
            });
        let report = world.round(&three).await;
        assert_eq!(gone_over(&report), [BUILDER]);
        assert!(
            matches!(
                &report.users[0].came_to,
                Err(Failure::Warpgate(ApiError::Transport(_)))
            ),
            "{report:?}"
        );
        let cut = report.cut.unwrap();
        assert!(
            matches!(cut.why, Halted::Silent(ApiError::Transport(_))),
            "{}",
            cut.why
        );
        assert_eq!(cut.left, [SECOND, DEV]);
        // The release, the users and the roles; the user that was to be made; and the
        // release again. Nothing was asked about the others, and nothing noted of them.
        assert_eq!(world.warpgate.calls(), 3 + 1 + 1);
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!((world.noted(SECOND), world.noted(DEV)), (None, None));

        // One call that gets no answer ends nothing while Warpgate answers as it did:
        // asked again it stands, and the others are gone over, with seven calls each.
        world.warpgate.relent();
        world
            .warpgate
            .fall_silent_to("make mk.group.infra.builder-1");
        let report = world.round(&three).await;
        assert!(report.cut.is_none(), "{report:?}");
        assert_eq!(gone_over(&report), [BUILDER, SECOND, DEV]);
        assert!(report.users[0].came_to.is_err(), "{report:?}");
        assert_eq!(report.users[1].came_to.as_ref().unwrap(), &kept());
        assert_eq!(report.users[2].came_to.as_ref().unwrap(), &kept());
        assert_eq!(world.warpgate.calls(), 3 + 1 + 1 + 7 + 7);

        // The last user's failure asks Warpgate nothing more: no user is left that the
        // round could be kept from. The first is made, with seven calls; the second is
        // read, in three; the third gets no answer when it is read.
        world.warpgate.relent();
        world.warpgate.fall_silent_to("read mk.user.alice.dev");
        let report = world.round(&three).await;
        assert!(report.cut.is_none(), "{report:?}");
        assert_eq!(gone_over(&report), [BUILDER, SECOND, DEV]);
        assert!(report.users[2].came_to.is_err(), "{report:?}");
        assert_eq!(world.warpgate.calls(), 3 + 7 + 3 + 1);
        world.warpgate.done();
        // Each of the three was kept by now, the last in the round before this one, and
        // nothing was said of it in this: their keys are all ones to log in with.
        let roles = given(&three, NOW);
        let good = |world: &World, name: &str| {
            let key = world.keys.usable(name, &roles, at(NOW));
            key.is_some()
        };
        assert!(good(&world, BUILDER) && good(&world, SECOND) && good(&world, DEV));

        // Warpgate answers, and is none to keep users at any more: while the first user
        // is gone over, the token loses what it must be allowed. The round ends there as
        // well, and what the others hold beyond what they are to hold stays for now.
        world.warpgate.relent();
        world.warpgate.hand_role(SECOND, "other");
        world.warpgate.hand_role(DEV, "other");
        let keys_of_first = "list the keys of mk.group.infra.builder-1";
        world.warpgate.refuse(keys_of_first, 403);
        world.warpgate.when(keys_of_first, |inside| {
            inside.may.retain(|may| *may != "users_edit");
        });
        let report = world.round(&three).await;
        assert_eq!(gone_over(&report), [BUILDER]);
        assert!(
            matches!(
                &report.users[0].came_to,
                Err(Failure::Warpgate(ApiError::Refused { status: 403, .. }))
            ),
            "{report:?}"
        );
        let cut = report.cut.unwrap();
        assert!(
            matches!(&cut.why, Halted::Unfit(Unfit::Lacks(lacks)) if lacks == &["users_edit"]),
            "{}",
            cut.why
        );
        assert_eq!(cut.left, [SECOND, DEV]);
        assert_eq!(world.warpgate.done(), nothing());
        let both = [("other".to_owned(), None), ("staging".to_owned(), None)];
        assert_eq!(world.warpgate.holds(SECOND), both);
        assert_eq!(world.warpgate.holds(DEV), both);
        // The user Warpgate would not say all of has no key to log in with. Those the
        // round did not come to have theirs as before.
        assert!(!good(&world, BUILDER));
        assert!(good(&world, SECOND) && good(&world, DEV));

        // The round after, at a Warpgate in order again, comes to all of them.
        world.warpgate.relent();
        world.warpgate.inside().may = Permissions::NEEDED.to_vec();
        let report = world.round(&three).await;
        assert!(report.cut.is_none(), "{report:?}");
        for user in &report.users {
            assert_eq!(user.came_to.as_ref().unwrap(), &kept(), "{}", user.username);
        }
        assert!(good(&world, BUILDER) && good(&world, SECOND) && good(&world, DEV));
        assert_eq!(
            world.warpgate.done(),
            [
                "take other from mk.group.infra.builder-2",
                "take other from mk.user.alice.dev",
            ]
        );
    }

    #[tokio::test]
    async fn no_more_users_are_removed_where_warpgate_no_longer_stands_as_it_did() {
        let mut world = settled().await;
        for theirs in ["mk.a", "mk.b", "mk.c"] {
            world.warpgate.add_user(theirs, "somebody's own");
        }
        world.warpgate.hand_role(DEV, "other");
        let asked_to_remove = |report: Report| -> Vec<(String, bool)> {
            let strangers = report.strangers.unwrap();
            let each = |stranger: &Stranger| (stranger.username.clone(), stranger.removed.is_ok());
            strangers.iter().map(each).collect()
        };
        let asked = |name: &str, removed: bool| (name.to_owned(), removed);

        // Warpgate goes away at the first of the users ProxyBox did not make. Asked again
        // how it stands, it gives no answer: the others are not asked to be removed, and
        // no user of the round is gone over. The release and the users came before; then
        // the removal, and the release again.
        world.warpgate.when("remove mk.a", |inside| {
            inside.silent_to.push(String::new());
        });
        let report = world.round(&staging()).await;
        assert_eq!(report.users.len(), 0, "{report:?}");
        let cut = report.cut.as_ref().unwrap();
        assert!(
            matches!(cut.why, Halted::Silent(ApiError::Transport(_))),
            "{}",
            cut.why
        );
        assert_eq!(cut.left, [DEV]);
        assert_eq!(asked_to_remove(report), [asked("mk.a", false)]);
        assert_eq!(world.warpgate.calls(), 2 + 1 + 1);
        assert_eq!(world.warpgate.done(), nothing());

        // One removal that Warpgate refuses ends nothing while it stands as it did: the
        // others are removed, and the round is gone through. After the release and the
        // users: three removals, the release again after the first, the roles, the three
        // readings of the round's one user, and what is taken from it.
        world.warpgate.relent();
        world.warpgate.refuse("remove mk.a", 403);
        let report = world.round(&staging()).await;
        assert!(report.cut.is_none(), "{report:?}");
        assert_eq!(report.users[0].came_to.as_ref().unwrap(), &kept());
        assert_eq!(
            asked_to_remove(report),
            [
                asked("mk.a", false),
                asked("mk.b", true),
                asked("mk.c", true)
            ]
        );
        assert_eq!(
            world.warpgate.done(),
            [
                "remove mk.b",
                "remove mk.c",
                "take other from mk.user.alice.dev",
            ]
        );
        assert_eq!(world.warpgate.calls(), 2 + 3 + 1 + 1 + 3 + 1);

        // The last removal's failure asks Warpgate nothing more: the roles are asked for
        // next, and without them no user is gone over anyway.
        let report = world.round(&staging()).await;
        assert!(report.cut.is_none(), "{report:?}");
        assert_eq!(asked_to_remove(report), [asked("mk.a", false)]);
        assert_eq!(world.warpgate.calls(), 2 + 1 + 1 + 3);
    }

    #[tokio::test]
    async fn a_round_is_not_gone_through_at_a_warpgate_that_is_none_to_keep_users_at() {
        let mut world = settled().await;
        let untouched = |world: &World| {
            // Asked which release it is, and no more; nothing changed, and nothing noted.
            assert_eq!(world.warpgate.calls(), 1);
            assert_eq!(world.warpgate.done(), nothing());
            assert_eq!(world.warpgate.holds(DEV), [("staging".to_owned(), None)]);
            assert_eq!(world.noted(BUILDER), None);
            assert!(world.warpgate.user("mk.tanaka").is_some());
        };
        // The user of `dev` is to be left with nothing, and `builder-1` is to have one;
        // and under the prefix there is a user that ProxyBox did not make.
        let turned = policy(&[], &["staging"]);
        world.warpgate.add_user("mk.tanaka", "somebody's own");
        assert!(world.keys.line(DEV).is_some());

        // A release that leaves sessions open, or lets the token change an administrator.
        world.warpgate.inside().release = "v0.30.3";
        // The key ProxyBox holds for the user of `dev`, as it is when Warpgate is first
        // asked something.
        let keys = world.keys.clone();
        let seen = Arc::new(Mutex::new(None));
        let saw = seen.clone();
        world.warpgate.when("say which release", move |_| {
            *saw.lock().unwrap() = Some(keys.line(DEV));
        });
        let halted = world.round_at(&turned, NOW).await.unwrap_err();
        assert!(
            matches!(&halted, Halted::Unfit(Unfit::Release(release)) if *release == Version::new(0, 30, 3)),
            "{halted}"
        );
        untouched(&world);
        // What does not wait for Warpgate is done all the same: nothing is to be let in as
        // the user of `dev` any more, and ProxyBox holds no key for it from here on, while
        // Warpgate keeps the user's key and its role until a round is gone through there.
        // That is done before Warpgate is asked anything, which may be a long wait.
        assert_eq!(seen.lock().unwrap().take(), Some(None));
        assert_eq!(world.keys.line(DEV), None);
        assert_eq!(world.warpgate.keys_of(DEV).len(), 1);

        // A token that may not do what the calls need: to give roles and take them, or
        // only to remove a user.
        world.warpgate.inside().release = "v0.30.4";
        world.warpgate.inside().may = vec!["users_create", "users_edit"];
        let halted = world.round_at(&turned, NOW).await.unwrap_err();
        assert!(
            matches!(&halted, Halted::Unfit(Unfit::Lacks(lacks)) if lacks == &["access_roles_assign", "users_delete"]),
            "{halted}"
        );
        untouched(&world);
        world.warpgate.inside().may = vec!["users_create", "users_edit", "access_roles_assign"];
        let halted = world.round_at(&turned, NOW).await.unwrap_err();
        assert!(
            matches!(&halted, Halted::Unfit(Unfit::Lacks(lacks)) if lacks == &["users_delete"]),
            "{halted}"
        );
        untouched(&world);

        // No answer to go by.
        world.warpgate.inside().may = Permissions::NEEDED.to_vec();
        world.warpgate.refuse("say which release", 502);
        let halted = world.round_at(&turned, NOW).await.unwrap_err();
        assert!(
            matches!(
                &halted,
                Halted::Silent(ApiError::Refused { status: 502, .. })
            ),
            "{halted}"
        );
        untouched(&world);

        // The roles it has cannot be read: no user of the round is gone over without them.
        // The user ProxyBox did not make is removed before that, which needs no roles.
        world.warpgate.relent();
        world.warpgate.refuse("list the roles", 500);
        let halted = world.round_at(&turned, NOW).await.unwrap_err();
        assert!(
            matches!(
                &halted,
                Halted::Roles(ApiError::Refused { status: 500, .. })
            ),
            "{halted}"
        );
        assert_eq!(
            halted.to_string(),
            "the roles Warpgate has could not be read: Warpgate answered 500: \"not now\""
        );
        assert_eq!(world.warpgate.calls(), 4);
        assert_eq!(world.warpgate.done(), ["remove mk.tanaka"]);
        assert_eq!(world.warpgate.holds(DEV), [("staging".to_owned(), None)]);
        assert_eq!(world.noted(BUILDER), None);

        // A round about nobody asks which release Warpgate is and which users it has, to
        // remove those ProxyBox did not make, and nothing else.
        world.warpgate.add_user("mk.tanaka", "somebody's own");
        assert_eq!(reached(&world, &["staging"]), [known_of("staging", &[])]);
        let report = go_over(
            &world.api,
            &world.store,
            &world.keys,
            &UserPrefix::default(),
            &Round::default(),
            &|_| true,
            at(NOW),
        )
        .await
        .unwrap();
        assert_eq!(report.users.len(), 0);
        assert_eq!(report.strangers.unwrap().len(), 1);
        assert_eq!(world.warpgate.calls(), 3);
        assert_eq!(world.warpgate.done(), ["remove mk.tanaka"]);
        // By such a round nobody is to hold a role, and what a role was known to reach is
        // for nobody to be told from here on.
        assert_eq!(reached(&world, &["staging"]), []);

        // Fit again, the round is gone through.
        world.warpgate.relent();
        let report = world.round(&turned).await;
        assert_eq!(report.users[0].came_to.as_ref().unwrap(), &kept());
        assert_eq!(
            report.users[1].came_to.as_ref().unwrap(),
            &Outcome::Stripped
        );
    }

    #[tokio::test]
    async fn what_warpgate_says_it_keeps_of_a_user_is_what_goes() {
        let with_db = policy(&["staging", "db"], &[]);
        // Warpgate takes the user as it is to be kept, and says it is called as before; or
        // that it is let in as before. Either way it is not what a key and a role are for,
        // by what Warpgate itself says: it is left with nothing.
        for deaf_to_names in [true, false] {
            let mut world = settled().await;
            // An administrator calls the user otherwise and has it let in by a password.
            world.warpgate.rename(DEV, "somebody");
            world.warpgate.let_in_by("somebody", &["Password"]);
            world.warpgate.inside().deaf_to_names = deaf_to_names;
            world.warpgate.inside().deaf_to_policies = !deaf_to_names;
            let name = if deaf_to_names { "somebody" } else { DEV };

            let failure = world.one(&with_db).await.unwrap_err();
            assert_eq!(
                failure.to_string(),
                "it could not be kept under its name, let in by a key alone (Warpgate took it as saved, and says it keeps it otherwise), and everything was taken from it"
            );
            assert_eq!(
                world.warpgate.done(),
                [
                    "save somebody as mk.user.alice.dev".to_owned(),
                    format!("take staging from {name}"),
                    format!("take the key mondenkind from {name}"),
                ]
            );
            assert_eq!(world.warpgate.holds(name), Vec::new());
            assert_eq!(world.warpgate.keys_of(name), Vec::new());
            assert_eq!(world.keys.line(DEV), None);

            // Once Warpgate keeps it as asked, it is given what it is to have.
            world.warpgate.inside().deaf_to_names = false;
            world.warpgate.inside().deaf_to_policies = false;
            assert_eq!(world.one(&with_db).await.unwrap(), kept());
            let done = world.warpgate.done();
            assert_eq!(
                done[done.len() - 3..],
                [
                    "give mk.user.alice.dev a key",
                    "give DB Admins to mk.user.alice.dev for good",
                    "give staging to mk.user.alice.dev for good",
                ]
            );
            assert_eq!(
                world.warpgate.user(DEV).unwrap().ssh,
                Some(vec!["PublicKey".to_owned()])
            );
        }
    }

    #[tokio::test]
    async fn a_key_is_held_while_proxybox_runs_and_made_anew_when_it_starts() {
        let mut world = settled().await;
        let first = world.key();

        // A ProxyBox that has just started holds no key: the user gets a new one, and the
        // one it had goes.
        world.keys = Keys::default();
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            [
                "take the key mondenkind from mk.user.alice.dev",
                "give mk.user.alice.dev a key",
            ]
        );
        assert_ne!(world.key(), first);
        assert_eq!(
            world.warpgate.keys_of(DEV),
            [(KEY_LABEL.to_owned(), world.key())]
        );

        // Where Warpgate has the key twice, one of them stays.
        let ours = world.keys.line(DEV).unwrap();
        world.warpgate.hand_key(DEV, KEY_LABEL, &ours);
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            ["take the key mondenkind from mk.user.alice.dev"]
        );
        assert_eq!(
            world.warpgate.keys_of(DEV),
            [(KEY_LABEL.to_owned(), world.key())]
        );
    }

    #[tokio::test]
    async fn a_key_is_one_to_log_in_with_while_the_policy_gives_what_its_user_was_kept_with() {
        let mut world = World::new().await;
        // Before a round has made the user, nothing is held for it.
        assert_eq!(world.usable(&staging(), NOW), None);

        // Kept, with what `staging` gives: the key Warpgate has for the user is one to log
        // in with, and what is signed is signed by it.
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        let key = world.key();
        assert_eq!(world.usable(&staging(), NOW), Some(key.clone()));
        let roles = given(&staging(), NOW);
        let blob = crate::ssh::blob_of_line(&key).unwrap();
        let signed = world.keys.sign(DEV, &roles, at(NOW), &blob, b"a login");
        let signature = signed.unwrap().unwrap();
        assert!(crate::ssh::host_signed(&blob, b"a login", &signature));
        assert!(!crate::ssh::host_signed(&blob, b"another", &signature));
        // It is that user's key and nobody else's.
        assert_eq!(world.keys.usable(BUILDER, &roles, at(NOW)), None);
        let signed = world.keys.sign(BUILDER, &roles, at(NOW), &blob, b"a login");
        assert!(signed.is_none());
        // And it signs as the key that is asked for, or not at all: whoever asks for
        // another key, one the user had before, say, gets nothing signed with this one.
        let another = crate::ssh::blob_of_line(THEIRS).unwrap();
        let signed = world.keys.sign(DEV, &roles, at(NOW), &another, b"a login");
        assert!(signed.is_none());
        assert!(
            world
                .keys
                .sign(DEV, &roles, at(NOW), b"", b"a login")
                .is_none()
        );

        // The policy gives something else now, and no round has come to the user since: a
        // role besides, another role, one besides that Warpgate does not have, or none.
        // What Warpgate holds for the user is then not what the user is to hold, and
        // nothing is signed until a round has made it so. The key is held all the while.
        let more = with_db_until("2026-11-19T11:00:00Z");
        let others = [
            with_db_until("2026-11-19T11:00:00Z"),
            policy(&["db"], &[]),
            policy(&["staging", "lost"], &[]),
            policy(&[], &[]),
        ];
        for other in &others {
            let now_given = given(other, NOW);
            assert_eq!(world.usable(other, NOW), None, "{now_given:?}");
            let signed = world.keys.sign(DEV, &now_given, at(NOW), &blob, b"a login");
            assert!(signed.is_none(), "{now_given:?}");
        }
        assert_eq!(world.key(), key);

        // The round that gives the role: the key is good for what the policy gives now,
        // and for that alone. A role that is taken back lets nothing new in from that
        // moment on, though Warpgate holds it until a round has come to the user; and a
        // role given to another end is another thing given.
        assert_eq!(world.one(&more).await.unwrap(), kept());
        assert_eq!(world.usable(&more, NOW), Some(key.clone()));
        assert_eq!(world.usable(&staging(), NOW), None);
        assert_eq!(world.warpgate.holds(DEV).len(), 2);
        let longer = with_db_until("2026-11-19T12:00:00Z");
        assert_eq!(world.usable(&longer, NOW), None);
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(world.usable(&staging(), NOW), Some(key));
        assert_eq!(world.usable(&more, NOW), None);
    }

    #[tokio::test]
    async fn a_role_that_ran_out_since_its_user_was_kept_is_no_difference() {
        let until = "2026-11-19T11:00:00Z";
        let before = "2026-11-19T10:59:59Z";
        let after = "2026-11-19T12:00:00Z";
        let mut world = World::new().await;
        let with_db = with_db_until(until);
        assert_eq!(world.one(&with_db).await.unwrap(), kept());
        let key = Some(world.key());

        // While the role runs, the policy gives it, and the user was kept with it.
        assert_eq!(given(&with_db, before).len(), 2);
        assert_eq!(world.usable(&with_db, before), key);
        // From its end on the policy gives it no longer, and Warpgate has ended it by
        // itself: there is nothing a round would have to come to the user for.
        assert_eq!(given(&with_db, until).len(), 1);
        assert_eq!(world.usable(&with_db, until), key);
        assert_eq!(world.usable(&with_db, after), key);
        // Taken back before its end, it is a difference for as long as it would have run.
        assert_eq!(world.usable(&staging(), before), None);
        assert_eq!(world.usable(&staging(), until), key);
        // And a role that has run out is not one the user is kept with any more, should
        // anything say that it is still given.
        let as_before = given(&with_db, before);
        assert_eq!(world.keys.usable(DEV, &as_before, at(until)), None);

        // A user kept with nothing but that role: once it has run out the environment is
        // given nothing, and has nothing to log in for.
        let mut world = World::new().await;
        let alone = db_until(policy(&[], &[]), until);
        assert_eq!(world.one(&alone).await.unwrap(), kept());
        assert_eq!(world.usable(&alone, before), Some(world.key()));
        assert_eq!(given(&alone, until).len(), 0);
        assert_eq!(world.usable(&alone, until), None);
        assert!(world.keys.line(DEV).is_some());
    }

    #[tokio::test]
    async fn the_key_of_a_user_that_could_not_be_made_what_it_is_to_be_is_none_to_log_in_with() {
        /// A round that puts the user right makes its key good again: the very key, which
        /// was held all the while, and which Warpgate has.
        async fn put_right(world: &mut World, key: &Option<String>) {
            assert_eq!(Some(world.key()), *key);
            world.warpgate.relent();
            assert_eq!(world.one(&staging()).await.unwrap(), kept());
            assert_eq!(world.usable(&staging(), NOW), *key);
        }
        let mut world = settled().await;
        let key = Some(world.key());
        assert_eq!(world.usable(&staging(), NOW), key);

        // Somebody gave the user a role, and Warpgate does not take it away: the user
        // holds more than it is to, and ProxyBox knows.
        world.warpgate.hand_role(DEV, "other");
        world.warpgate.refuse("take other from", 500);
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(matches!(failure, Failure::NotTaken(_)), "{failure}");
        assert_eq!(world.usable(&staging(), NOW), None);
        put_right(&mut world, &key).await;

        // What it holds could not be read, though Warpgate answered: nobody knows what it
        // is.
        world.warpgate.refuse("list the roles of", 500);
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(
            matches!(
                failure,
                Failure::Warpgate(ApiError::Refused { status: 500, .. })
            ),
            "{failure}"
        );
        assert_eq!(world.usable(&staging(), NOW), None);
        put_right(&mut world, &key).await;

        // The user itself could not be read, though Warpgate answered. Its keys and its
        // roles are as they are to be, so nothing is changed; and nobody knows what it is
        // called by now, or how it is let in.
        world.warpgate.done();
        world.warpgate.refuse("read mk.user.alice.dev", 500);
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(
            matches!(
                failure,
                Failure::Warpgate(ApiError::Refused { status: 500, .. })
            ),
            "{failure}"
        );
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.usable(&staging(), NOW), None);
        put_right(&mut world, &key).await;

        // Asked for the user, Warpgate answers that there is none, and has it among its
        // users: nothing is changed, and nothing is known of it either.
        world.warpgate.refuse("read mk.user.alice.dev", 404);
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(matches!(failure, Failure::NotGone), "{failure}");
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.usable(&staging(), NOW), None);
        put_right(&mut world, &key).await;

        // Somebody took its role from it, and Warpgate does not give the role back.
        world.warpgate.inside().held.clear();
        world.warpgate.refuse("give staging to", 500);
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(matches!(failure, Failure::NotGiven { .. }), "{failure}");
        assert_eq!(world.usable(&staging(), NOW), None);
        put_right(&mut world, &key).await;

        // Its environment holds no role any more: no key is held for it at all, whatever
        // anything says the policy gives.
        let idle = policy(&[], &[]);
        assert_eq!(world.one(&idle).await.unwrap(), Outcome::Stripped);
        assert_eq!(world.usable(&staging(), NOW), None);
        assert_eq!(world.keys.line(DEV), None);
    }

    #[tokio::test]
    async fn a_key_is_as_good_as_it_was_where_warpgate_said_nothing_of_its_user() {
        let mut world = settled().await;
        let key = Some(world.key());

        // Asked about the user, Warpgate gives no answer: for the user itself, for its
        // keys, for its roles. Nothing was changed there, and nothing is known of the user
        // that was not known before.
        for what in [
            "read mk.user.alice.dev",
            "list the keys of",
            "list the roles of",
        ] {
            world.warpgate.fall_silent_to(what);
            let failure = world.one(&staging()).await.unwrap_err();
            assert!(
                matches!(failure, Failure::Warpgate(ApiError::Transport(_))),
                "{what}: {failure}"
            );
            assert_eq!(world.usable(&staging(), NOW), key, "{what}");
            world.warpgate.relent();
        }
        assert_eq!(world.warpgate.done(), nothing());

        // A round that is not gone through: Warpgate gives no answer to go by, is none to
        // keep users at, or does not say which roles it has.
        world.warpgate.refuse("say which release", 502);
        let halted = world.round_at(&staging(), NOW).await.unwrap_err();
        assert!(matches!(halted, Halted::Silent(_)), "{halted}");
        assert_eq!(world.usable(&staging(), NOW), key);
        world.warpgate.relent();
        world.warpgate.inside().release = "v0.30.3";
        let halted = world.round_at(&staging(), NOW).await.unwrap_err();
        assert!(matches!(halted, Halted::Unfit(_)), "{halted}");
        assert_eq!(world.usable(&staging(), NOW), key);
        world.warpgate.inside().release = "v0.30.4";
        world.warpgate.refuse("list the roles", 500);
        let halted = world.round_at(&staging(), NOW).await.unwrap_err();
        assert!(matches!(halted, Halted::Roles(_)), "{halted}");
        assert_eq!(world.usable(&staging(), NOW), key);

        // None of that makes the key good for what the policy gives otherwise by now: that
        // waits for a round that comes to the user and finds Warpgate answering.
        let more = with_db_until("2026-11-19T11:00:00Z");
        let halted = world.round_at(&more, NOW).await.unwrap_err();
        assert!(matches!(halted, Halted::Roles(_)), "{halted}");
        assert_eq!(world.usable(&more, NOW), None);
        world.warpgate.relent();
        world.warpgate.fall_silent_to("read mk.user.alice.dev");
        assert!(world.one(&more).await.is_err());
        assert_eq!(world.usable(&more, NOW), None);
        assert_eq!(world.usable(&staging(), NOW), key);
        world.warpgate.relent();
        assert_eq!(world.one(&more).await.unwrap(), kept());
        assert_eq!(world.usable(&more, NOW), key);
        assert_eq!(world.usable(&staging(), NOW), None);
    }

    #[tokio::test]
    async fn what_warpgate_said_of_a_user_before_it_gave_no_answer_is_gone_by() {
        let silent = |what: &str, failure: Failure| {
            assert!(
                matches!(failure, Failure::Warpgate(ApiError::Transport(_))),
                "{what}: {failure}"
            );
        };
        // What becomes of the user at Warpgate, or of how Warpgate answers about a part
        // of it; and the part after that one, about which it then gives no answer.
        type Doing = fn(&Warpgate);
        let cases: [(&str, Doing, &str); 7] = [
            (
                "the user cannot be read",
                |warpgate| warpgate.refuse("read mk.user.alice.dev", 500),
                "list the keys of",
            ),
            (
                "the user cannot be read, and its keys can",
                |warpgate| warpgate.refuse("read mk.user.alice.dev", 500),
                "list the roles of",
            ),
            (
                "the user is called otherwise",
                |warpgate| warpgate.rename(DEV, "somebody"),
                "list the keys of",
            ),
            (
                "the user is let in by more than a key",
                |warpgate| warpgate.let_in_by(DEV, &["PublicKey", "Password"]),
                "list the keys of",
            ),
            (
                "its keys cannot be read",
                |warpgate| warpgate.refuse("list the keys of", 500),
                "list the roles of",
            ),
            (
                "it has a key of somebody else's",
                |warpgate| warpgate.hand_key(DEV, "theirs", THEIRS),
                "list the roles of",
            ),
            (
                "it has lost its key",
                |warpgate| warpgate.inside().keys.clear(),
                "list the roles of",
            ),
        ];
        for (what, doing, unanswered) in cases {
            let mut world = settled().await;
            let key = Some(world.key());
            assert_eq!(world.usable(&staging(), NOW), key, "{what}");
            doing(&world.warpgate);
            world.warpgate.fall_silent_to(unanswered);
            silent(what, world.one(&staging()).await.unwrap_err());
            // Nothing is changed at a Warpgate that stopped answering: the user is for the
            // round after. But it is known not to be what its key was good for, or not
            // known to be, and no login is signed for it meanwhile.
            assert_eq!(world.warpgate.done(), nothing(), "{what}");
            assert_eq!(world.usable(&staging(), NOW), None, "{what}");
            assert_eq!(no_key(&world, &staging()), NoKey::Silent, "{what}");
            // A round that Warpgate answers to the end puts the user right, and the very
            // key is good again.
            world.warpgate.relent();
            assert_eq!(world.one(&staging()).await.unwrap(), kept(), "{what}");
            assert_eq!(world.usable(&staging(), NOW), key, "{what}");
        }

        // The same where Warpgate answers that there is no such user, and then gives no
        // answer when all its users are asked for, as it gave none when the round began:
        // the user is gone, or nobody knows what it is.
        let mut world = settled().await;
        let key = Some(world.key());
        world.warpgate.fall_silent_to("list the users");
        world.warpgate.refuse("read mk.user.alice.dev", 404);
        silent("no such user", world.one(&staging()).await.unwrap_err());
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.usable(&staging(), NOW), None);
        assert!(world.noted(DEV).unwrap().id.is_some());
        world.warpgate.relent();
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(world.usable(&staging(), NOW), key);
    }

    /// Why alice's `dev` has no key to log in with at [`NOW`], `policy` giving it what it
    /// gives then.
    fn no_key(world: &World, policy: &Policy) -> NoKey {
        let asked = world.keys.to_log_in(DEV, &given(policy, NOW), at(NOW));
        asked.expect_err("there is a key to log in with")
    }

    /// Why `builder-1` of the group infra, which holds the role `staging` for good, has no
    /// key to log in with at [`NOW`].
    fn builder_has_no_key(world: &World) -> NoKey {
        let asked = world
            .keys
            .to_log_in(BUILDER, &given(&staging(), NOW), at(NOW));
        asked.expect_err("there is a key to log in with")
    }

    #[tokio::test]
    async fn a_user_that_waits_for_a_round_has_nothing_known_to_be_in_its_way() {
        let mut world = World::new().await;
        let none = policy(&[], &[]);
        // ProxyBox has just started, and no round was gone through yet.
        assert_eq!(no_key(&world, &staging()), NoKey::NotYet);
        // An environment that is given no role has nothing to log in for, and that is all
        // there is to say of it.
        assert_eq!(no_key(&world, &none), NoKey::NoRole);

        // Kept: its key, and no role that Warpgate lacks.
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        let asked = world.keys.to_log_in(DEV, &given(&staging(), NOW), at(NOW));
        assert_eq!(
            asked,
            Ok(Usable {
                public_key: world.keys.line(DEV).unwrap(),
                missing: Vec::new(),
            })
        );
        // The policy gives more by now, which sets a round off: until that one has come to
        // the user, nothing else is in its way. And without a role there is nothing to log
        // in for, whatever ProxyBox holds.
        let more = with_db_until("2026-11-19T11:00:00Z");
        assert_eq!(no_key(&world, &more), NoKey::NotYet);
        assert_eq!(no_key(&world, &none), NoKey::NoRole);
        // An environment's user that no round was about so far.
        assert_eq!(builder_has_no_key(&world), NoKey::NotYet);
    }

    #[tokio::test]
    async fn a_key_says_which_roles_warpgate_did_not_have_when_its_user_was_kept() {
        let missing = |world: &World, policy: &Policy, now: &str| -> Vec<String> {
            let asked = world.keys.to_log_in(DEV, &given(policy, now), at(now));
            let missing = asked.unwrap().missing;
            missing
                .iter()
                .map(|role| role.as_str().to_owned())
                .collect()
        };
        // alice's `dev` holds `staging` and `lost` for good, and `db` until eleven. This
        // Warpgate has no role for `lost`, and none called `DB Admins` either.
        let mut world = World::new().await;
        let lacked = |(_, name, _): &(String, String, bool)| name != "DB Admins";
        world.warpgate.inside().roles.retain(lacked);
        let until = "2026-11-19T11:00:00Z";
        let with_lost = db_until(policy(&["staging", "lost"], &[]), until);
        let lacking = world.one(&with_lost).await.unwrap();
        assert!(
            matches!(&lacking, Outcome::Kept { missing } if missing.len() == 2),
            "{lacking:?}"
        );
        // The user is kept and logs in, with the one role Warpgate has; which ones it has
        // not goes with the key.
        assert_eq!(world.warpgate.holds(DEV), [("staging".to_owned(), None)]);
        assert_eq!(missing(&world, &with_lost, NOW), ["DB Admins", "long-gone"]);
        // One of them has run out: it is no longer the environment's, and is not said.
        assert_eq!(
            missing(&world, &with_lost, "2026-11-19T11:30:00Z"),
            ["long-gone"]
        );

        // Somebody makes the roles at Warpgate: the round after gives them, and nothing is
        // lacking from then on.
        world.warpgate.add_role("long-gone", false);
        world.warpgate.add_role("DB Admins", false);
        assert_eq!(world.one(&with_lost).await.unwrap(), kept());
        assert_eq!(world.warpgate.holds(DEV).len(), 3);
        assert_eq!(missing(&world, &with_lost, NOW), nothing());
    }

    #[tokio::test]
    async fn why_a_round_was_not_gone_through_is_why_a_user_stays_without_a_key() {
        let mut world = settled().await;
        // The policy gives alice's `dev` more than its user was kept with, and `builder-1`
        // is to have a user: neither has a key to log in with before a round has come to
        // it, and none is known to be kept from that so far.
        let more = db_until(policy(&["staging"], &["staging"]), "2026-11-19T11:00:00Z");
        let both = |world: &World| (no_key(world, &more), builder_has_no_key(world));
        let each = |why: NoKey| (why.clone(), why);
        assert_eq!(both(&world), each(NoKey::NotYet));

        // A release that is none to keep users at: said of every user that waits.
        world.warpgate.inside().release = "v0.30.3";
        world.round_at(&more, NOW).await.unwrap_err();
        let release = NoKey::Unfit(Unfit::Release(Version::new(0, 30, 3)));
        assert_eq!(both(&world), each(release));
        // What the user of `dev` was kept with it holds still, and where the policy gives
        // that, its key is as good as it was. And an environment that is given no role
        // has nothing to log in for, whatever Warpgate is.
        assert!(world.usable(&staging(), NOW).is_some());
        assert_eq!(no_key(&world, &policy(&[], &[])), NoKey::NoRole);

        // A token that may not do what the calls need.
        world.warpgate.inside().release = "v0.30.4";
        world.warpgate.inside().may = vec!["users_create", "users_edit", "access_roles_assign"];
        world.round_at(&more, NOW).await.unwrap_err();
        let lacks = NoKey::Unfit(Unfit::Lacks(vec!["users_delete"]));
        assert_eq!(both(&world), each(lacks));

        // No answer to go by: one that is not Warpgate's, or none at all.
        world.warpgate.inside().may = Permissions::NEEDED.to_vec();
        world.warpgate.refuse("say which release", 502);
        world.round_at(&more, NOW).await.unwrap_err();
        assert_eq!(both(&world), each(NoKey::Silent));
        world.warpgate.relent();
        world.warpgate.fall_silent_to("say which release");
        world.round_at(&more, NOW).await.unwrap_err();
        assert_eq!(both(&world), each(NoKey::Silent));

        // The roles Warpgate has cannot be read: it answers, and not with the roles; or it
        // gives no answer by then.
        world.warpgate.relent();
        world.warpgate.refuse("list the roles", 500);
        let halted = world.round_at(&more, NOW).await.unwrap_err();
        assert!(matches!(halted, Halted::Roles(_)), "{halted}");
        assert_eq!(both(&world), each(NoKey::Unread));
        world.warpgate.relent();
        world.warpgate.fall_silent_to("list the roles");
        let halted = world.round_at(&more, NOW).await.unwrap_err();
        assert!(matches!(halted, Halted::Roles(_)), "{halted}");
        assert_eq!(both(&world), each(NoKey::Silent));

        // Warpgate is one to keep users at again. That is known as soon as the round has
        // asked how it stands, before it has come to any user: what kept the rounds from
        // being gone through is no longer said, and the users wait for the round as they
        // do for any.
        world.warpgate.relent();
        let (keys, roles) = (world.keys.clone(), given(&staging(), NOW));
        let seen = Arc::new(Mutex::new(None));
        let saw = seen.clone();
        world.warpgate.when("list the users", move |_| {
            *saw.lock().unwrap() = Some(keys.to_log_in(BUILDER, &roles, at(NOW)));
        });
        let report = world.round(&more).await;
        assert_eq!(seen.lock().unwrap().take(), Some(Err(NoKey::NotYet)));
        // And the round is gone through: both have their keys.
        assert!(report.cut.is_none(), "{report:?}");
        assert!(world.usable(&more, NOW).is_some());
        let builders = world
            .keys
            .to_log_in(BUILDER, &given(&staging(), NOW), at(NOW));
        assert!(builders.is_ok(), "{builders:?}");
    }

    #[tokio::test]
    async fn why_a_round_ended_early_is_why_the_users_it_left_stay_without_a_key() {
        // `builder-1` and alice's `dev` are each to have a user, gone over in that order.
        let both = policy(&["staging"], &["staging"]);
        let each = |world: &World| (builder_has_no_key(world), no_key(world, &both));

        // Warpgate goes away while the first user is made, and the round ends there.
        let mut world = World::new().await;
        world
            .warpgate
            .when("make mk.group.infra.builder-1", |inside| {
                inside.silent_to.push(String::new());
            });
        let report = world.round(&both).await;
        let cut = report.cut.unwrap();
        assert!(matches!(cut.why, Halted::Silent(_)), "{}", cut.why);
        assert_eq!(cut.left, [DEV]);
        assert_eq!(each(&world), (NoKey::Silent, NoKey::Silent));

        // It answers again, and is none to keep users at any more: while the first user
        // is gone over, the token loses what it must be allowed. The first user's own
        // failure is that Warpgate refused, and why the round ended is what is said of it
        // as of the one the round did not come to.
        world.warpgate.relent();
        let made = "make mk.group.infra.builder-1";
        world.warpgate.refuse(made, 403);
        world.warpgate.when(made, |inside| {
            inside.may.retain(|may| *may != "users_edit");
        });
        let report = world.round(&both).await;
        assert!(
            matches!(
                &report.users[0].came_to,
                Err(Failure::Warpgate(ApiError::Refused { status: 403, .. }))
            ),
            "{report:?}"
        );
        assert!(report.cut.is_some(), "{report:?}");
        let lacks = NoKey::Unfit(Unfit::Lacks(vec!["users_edit"]));
        assert_eq!(each(&world), (lacks.clone(), lacks));

        // Fit again, and the first user still cannot be made: that is its own matter from
        // here on, and the other is kept.
        world.warpgate.inside().may = Permissions::NEEDED.to_vec();
        let report = world.round(&both).await;
        assert!(report.cut.is_none(), "{report:?}");
        assert_eq!(builder_has_no_key(&world), NoKey::Failed);
        assert!(world.usable(&both, NOW).is_some());
    }

    #[tokio::test]
    async fn what_going_over_a_user_failed_by_is_why_it_has_no_key_until_it_is_kept() {
        // Its name is somebody else's, and Warpgate does not have theirs removed.
        let mut world = World::new().await;
        world.warpgate.add_user(DEV, "somebody's own");
        world.warpgate.refuse("remove mk.user.alice.dev", 403);
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(matches!(failure, Failure::NameTaken), "{failure}");
        assert_eq!(no_key(&world, &staging()), NoKey::NameTaken);
        // That is this user's matter, and no other's.
        assert_eq!(builder_has_no_key(&world), NoKey::NotYet);
        // A round that is not gone through says nothing of the user, and is why nothing
        // is put right for now: that is said for as long as it is so, and then again what
        // the user itself failed by.
        world.warpgate.refuse("say which release", 502);
        world.round_at(&staging(), NOW).await.unwrap_err();
        assert_eq!(no_key(&world, &staging()), NoKey::Silent);
        world.warpgate.relent();
        world.warpgate.refuse("remove mk.user.alice.dev", 403);
        // It is said again from the moment a round finds Warpgate one to keep users at,
        // before that round has come to the user: it is the last that is known of it.
        let (keys, roles) = (world.keys.clone(), given(&staging(), NOW));
        let seen = Arc::new(Mutex::new(None));
        let saw = seen.clone();
        world.warpgate.when("list the users", move |_| {
            *saw.lock().unwrap() = Some(keys.to_log_in(DEV, &roles, at(NOW)));
        });
        world.one(&staging()).await.unwrap_err();
        assert_eq!(seen.lock().unwrap().take(), Some(Err(NoKey::NameTaken)));
        assert_eq!(no_key(&world, &staging()), NoKey::NameTaken);
        // The name is free in the end, and the user is made and kept: nothing is in its
        // way, nor is anything said to be when the policy gives more a while later.
        world.warpgate.relent();
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert!(world.usable(&staging(), NOW).is_some());
        let more = with_db_until("2026-11-19T11:00:00Z");
        assert_eq!(no_key(&world, &more), NoKey::NotYet);

        // Warpgate does not keep it as one let in by a key alone.
        let mut world = World::new().await;
        world.warpgate.refuse("save", 500);
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(matches!(failure, Failure::NotKept { .. }), "{failure}");
        assert_eq!(no_key(&world, &staging()), NoKey::NotKept);

        // Something else could not be done for it: its role could not be given.
        world.warpgate.relent();
        world.warpgate.refuse("give staging to", 500);
        let failure = world.one(&staging()).await.unwrap_err();
        assert!(matches!(failure, Failure::NotGiven { .. }), "{failure}");
        assert_eq!(no_key(&world, &staging()), NoKey::Failed);
        // A round that is overtaken gives the user nothing, and so does not find out
        // whether what it failed by before is over: that stays said.
        let more = with_db_until("2026-11-19T11:00:00Z");
        world.overtaken("list the roles of", more.clone());
        assert_eq!(world.one(&staging()).await.unwrap(), Outcome::Overtaken);
        assert_eq!(no_key(&world, &more), NoKey::Failed);

        // Its environment is given no role any more, and so is to have no user: nothing
        // is left said of why it was not what it was to be. Nor is anything said of what
        // leaving it with nothing fails by, which is no environment's matter. Given a
        // role again, the user waits for a round like any other.
        world.warpgate.relent();
        let none = policy(&[], &[]);
        world.warpgate.refuse("take", 500);
        let failure = world.one(&none).await.unwrap_err();
        assert!(matches!(failure, Failure::NotTaken(_)), "{failure}");
        assert_eq!(no_key(&world, &staging()), NoKey::NotYet);

        // The same where the round that is to leave it with nothing is not gone through:
        // what was said of the user is dropped before Warpgate is asked anything. Wanted
        // again, it has nothing in its way that was there before, from the moment a round
        // finds Warpgate one to keep users at, and until that round has come to it.
        let mut world = World::new().await;
        world.warpgate.refuse("give staging to", 500);
        world.one(&staging()).await.unwrap_err();
        assert_eq!(no_key(&world, &staging()), NoKey::Failed);
        world.warpgate.refuse("say which release", 502);
        world.round_at(&none, NOW).await.unwrap_err();
        world.warpgate.relent();
        world.warpgate.refuse("give staging to", 500);
        let (keys, roles) = (world.keys.clone(), given(&staging(), NOW));
        let seen = Arc::new(Mutex::new(None));
        let saw = seen.clone();
        world.warpgate.when("list the users", move |_| {
            *saw.lock().unwrap() = Some(keys.to_log_in(DEV, &roles, at(NOW)));
        });
        world.one(&staging()).await.unwrap_err();
        assert_eq!(seen.lock().unwrap().take(), Some(Err(NoKey::NotYet)));
        assert_eq!(no_key(&world, &staging()), NoKey::Failed);
    }

    #[tokio::test]
    async fn a_warpgate_that_says_nothing_of_a_user_is_why_it_is_not_made_what_it_is_to_be() {
        // Kept with `staging`, and then Warpgate gives no answer when the user is read:
        // nothing is known of it that was not known before, and its key is as good as it
        // was. The round is about that user alone, so nothing is asked after it, and the
        // round is gone through to its end.
        let mut world = settled().await;
        let more = with_db_until("2026-11-19T11:00:00Z");
        world.warpgate.fall_silent_to("read mk.user.alice.dev");
        let failure = world.one(&more).await.unwrap_err();
        assert!(
            matches!(failure, Failure::Warpgate(ApiError::Transport(_))),
            "{failure}"
        );
        assert!(world.usable(&staging(), NOW).is_some());
        // What the policy gives it besides by now the round could not give it, and that
        // Warpgate gave no answer is why.
        assert_eq!(no_key(&world, &more), NoKey::Silent);
        // Once it answers, the user is kept with all of it.
        world.warpgate.relent();
        assert_eq!(world.one(&more).await.unwrap(), kept());
        assert!(world.usable(&more, NOW).is_some());
        assert_eq!(no_key(&world, &staging()), NoKey::NotYet);
    }

    /// What is known of the targets those roles reach, by the names of the roles as
    /// Warpgate has them: for each that something is known of, the names of its targets.
    fn reached(world: &World, roles: &[&str]) -> Vec<(String, Vec<String>)> {
        let roles: Vec<WarpgateRole> = roles
            .iter()
            .map(|role| WarpgateRole::new(*role).unwrap())
            .collect();
        let known = world.keys.reached_by(&roles);
        let names = |targets: Vec<Reached>| targets.into_iter().map(|target| target.name);
        known
            .into_iter()
            .map(|(role, targets)| (role.as_str().to_owned(), names(targets).collect()))
            .collect()
    }

    /// The same for one role that something is known of.
    fn known_of(role: &str, targets: &[&str]) -> (String, Vec<String>) {
        let targets = targets.iter().map(|target| (*target).to_owned());
        (role.to_owned(), targets.collect())
    }

    /// A Warpgate with targets: `staging` reaches two over SSH and one over HTTP, and one
    /// whose name no login can say; `DB Admins` reaches one of the two and one of its
    /// own; `other` one that neither does.
    async fn with_targets() -> World {
        let world = World::new().await;
        let warpgate = &world.warpgate;
        warpgate.add_target("web-1", "Ssh", "the front", &["staging"]);
        warpgate.add_target("db-1", "Ssh", "", &["DB Admins", "staging"]);
        warpgate.add_target("db-2", "Ssh", "", &["DB Admins"]);
        warpgate.add_target("wiki", "Http", "", &["staging"]);
        warpgate.add_target("line\nbreak", "Ssh", "", &["staging"]);
        warpgate.add_target("", "Ssh", "", &["staging"]);
        warpgate.add_target("elsewhere", "Ssh", "", &["other"]);
        // A role called as another but for a capital is another role, to Warpgate, and
        // reaches what is its own.
        warpgate.add_role("Staging", false);
        warpgate.add_target("capital", "Ssh", "", &["Staging"]);
        world
    }

    #[tokio::test]
    async fn what_the_roles_reach_is_asked_once_a_round_has_come_to_every_user() {
        let mut world = with_targets().await;
        let all = ["DB Admins", "long-gone", "other", "staging"];
        // ProxyBox has just started: nothing is known of any role.
        assert_eq!(reached(&world, &all), []);

        // alice's `dev` holds `staging`, and a role Warpgate has none called as. What
        // `staging` reaches is asked, and nothing of a role nobody is to hold, or of one
        // that is not there. It is asked last: the user is made and holds its role by
        // then.
        let done_by_then = Arc::new(Mutex::new(None));
        let saw = done_by_then.clone();
        world.warpgate.when("list the targets of", move |inside| {
            *saw.lock().unwrap() = Some(inside.done.len());
        });
        let with_lost = policy(&["staging", "lost"], &[]);
        let report = world.round(&with_lost).await;
        assert_eq!(*done_by_then.lock().unwrap(), Some(MADE.len()));
        assert_eq!(world.warpgate.asked_targets(), ["staging"]);
        // What a login over SSH reaches and can name, in the order of the names, with
        // what is said of each.
        assert_eq!(report.targets.len(), 1, "{report:?}");
        assert_eq!(report.targets[0].role.as_str(), "staging");
        let told = report.targets[0].reached.as_ref().unwrap();
        let web = Reached {
            name: "web-1".to_owned(),
            description: "the front".to_owned(),
        };
        let db = Reached {
            name: "db-1".to_owned(),
            description: String::new(),
        };
        assert_eq!(told, &[db, web]);
        assert_eq!(
            reached(&world, &all),
            [known_of("staging", &["db-1", "web-1"])]
        );
        // Nothing of where a target is, or of how Warpgate logs in there, is kept.
        assert!(!format!("{report:?}").contains("not-for-proxybox"));

        // `db` besides: each role is asked about, in the order of the names, and what is
        // known is known by the role.
        let more = db_until(with_lost.clone(), "2026-11-19T11:00:00Z");
        world.round(&more).await;
        assert_eq!(world.warpgate.asked_targets(), ["DB Admins", "staging"]);
        assert_eq!(
            reached(&world, &all),
            [
                known_of("DB Admins", &["db-1", "db-2"]),
                known_of("staging", &["db-1", "web-1"]),
            ]
        );
        assert_eq!(
            reached(&world, &["DB Admins"]),
            [known_of("DB Admins", &["db-1", "db-2"])]
        );
        // What changes at Warpgate is told by the round after.
        world.warpgate.add_target("db-3", "Ssh", "", &["DB Admins"]);
        world.round(&more).await;
        assert_eq!(
            reached(&world, &["DB Admins"]),
            [known_of("DB Admins", &["db-1", "db-2", "db-3"])]
        );

        // The role is nobody's any more: nothing is asked of it, and what it reached is
        // for nobody to be told.
        world.warpgate.asked_targets();
        world.round(&with_lost).await;
        assert_eq!(world.warpgate.asked_targets(), ["staging"]);
        assert_eq!(
            reached(&world, &all),
            [known_of("staging", &["db-1", "web-1"])]
        );
        // A role that reaches nothing over SSH is known to reach nothing.
        world.warpgate.add_role("long-gone", false);
        world.round(&with_lost).await;
        assert_eq!(
            reached(&world, &all),
            [
                known_of("long-gone", &[]),
                known_of("staging", &["db-1", "web-1"])
            ]
        );
        // Nobody holds a role at all: nothing is asked, and nothing is left known.
        world.warpgate.asked_targets();
        world.round(&policy(&[], &[])).await;
        assert_eq!(world.warpgate.asked_targets(), nothing());
        assert_eq!(reached(&world, &all), []);
    }

    #[tokio::test]
    async fn what_a_role_reaches_is_what_the_last_round_to_ask_was_told() {
        let mut world = with_targets().await;
        let all = ["DB Admins", "staging"];
        let more = with_db_until("2026-11-19T11:00:00Z");
        let both = [
            known_of("DB Admins", &["db-1", "db-2"]),
            known_of("staging", &["db-1", "web-1"]),
        ];
        world.round(&more).await;
        assert_eq!(reached(&world, &all), both);
        world.warpgate.asked_targets();

        // Warpgate answers, and does not say what a role reaches: nothing is known of
        // that role from here on, and the other is as it was told now. The user is kept
        // all the same, and its key is one to log in with.
        world.warpgate.refuse("list the targets of DB Admins", 500);
        let report = world.round(&more).await;
        assert_eq!(report.users[0].came_to.as_ref().unwrap(), &kept());
        assert!(world.usable(&more, NOW).is_some());
        assert_eq!(world.warpgate.asked_targets(), all);
        let unsaid = &report.targets[0];
        assert_eq!(unsaid.role.as_str(), "DB Admins");
        assert!(
            matches!(unsaid.reached, Err(ApiError::Refused { status: 500, .. })),
            "{report:?}"
        );
        assert!(report.targets[1].reached.is_ok(), "{report:?}");
        assert_eq!(reached(&world, &all), both[1..]);
        // Told again, it is known again.
        world.warpgate.relent();
        world.round(&more).await;
        assert_eq!(reached(&world, &all), both);
        world.warpgate.asked_targets();

        // Warpgate gives no answer about a role: what was known of it is as good as it
        // was, and the roles after it are not asked about, each asking being a wait.
        world.warpgate.add_target("web-2", "Ssh", "", &["staging"]);
        world
            .warpgate
            .fall_silent_to("list the targets of DB Admins");
        let report = world.round(&more).await;
        assert_eq!(world.warpgate.asked_targets(), ["DB Admins"]);
        assert_eq!(report.targets.len(), 1, "{report:?}");
        assert!(
            matches!(report.targets[0].reached, Err(ApiError::Transport(_))),
            "{report:?}"
        );
        assert_eq!(reached(&world, &all), both);

        // A round that is not gone through asks nothing, and nothing is known otherwise
        // than it was: one that Warpgate did not answer, and one that was cut.
        world.warpgate.relent();
        world.warpgate.refuse("say which release", 502);
        world.round_at(&more, NOW).await.unwrap_err();
        assert_eq!(world.warpgate.asked_targets(), nothing());
        assert_eq!(reached(&world, &all), both);
        world.warpgate.relent();
        let with_builder = db_until(policy(&["staging"], &["staging"]), "2026-11-19T11:00:00Z");
        world
            .warpgate
            .when("make mk.group.infra.builder-1", |inside| {
                inside.silent_to.push(String::new());
            });
        let report = world.round(&with_builder).await;
        assert!(report.cut.is_some(), "{report:?}");
        assert_eq!(report.targets.len(), 0, "{report:?}");
        assert_eq!(world.warpgate.asked_targets(), nothing());
        assert_eq!(reached(&world, &all), both);

        // Gone through again: what changed meanwhile is told.
        world.warpgate.relent();
        world.round(&more).await;
        let with_web_2 = known_of("staging", &["db-1", "web-1", "web-2"]);
        assert_eq!(reached(&world, &all), [both[0].clone(), with_web_2.clone()]);

        // Warpgate has a role no longer that the policy gives still: nothing is asked of
        // it, there being no such role, and what it reached is no longer known.
        let gone = |(_, name, _): &(String, String, bool)| name != "DB Admins";
        world.warpgate.inside().roles.retain(gone);
        world.warpgate.asked_targets();
        world.round(&more).await;
        assert_eq!(world.warpgate.asked_targets(), ["staging"]);
        assert_eq!(reached(&world, &all), [with_web_2]);
    }

    #[test]
    fn what_is_in_the_way_is_said_by_its_kind() {
        let refused = || ApiError::Refused {
            status: 500,
            detail: "not now".to_owned(),
        };
        let silent = || ApiError::Transport("gone quiet".to_owned());
        // A round that was not gone through.
        let after = |halted: Halted| NoKey::after(&halted);
        assert_eq!(
            after(Halted::Unfit(Unfit::Token)),
            NoKey::Unfit(Unfit::Token)
        );
        assert_eq!(after(Halted::Silent(refused())), NoKey::Silent);
        assert_eq!(after(Halted::Silent(silent())), NoKey::Silent);
        assert_eq!(after(Halted::Roles(silent())), NoKey::Silent);
        assert_eq!(after(Halted::Roles(refused())), NoKey::Unread);
        let too_new = StoreError::TooNew {
            found: 99,
            known: 28,
        };
        assert_eq!(after(Halted::Noted(too_new)), NoKey::Unread);

        // A user that could not be made what it is to be.
        let of = |failure: Failure| NoKey::of(&failure);
        assert_eq!(of(Failure::Warpgate(silent())), NoKey::Silent);
        assert_eq!(of(Failure::Warpgate(refused())), NoKey::Failed);
        assert_eq!(of(Failure::NameTaken), NoKey::NameTaken);
        let not_kept = Failure::NotKept {
            why: "Warpgate answered 400: \"username\"".to_owned(),
            left: None,
        };
        assert_eq!(of(not_kept), NoKey::NotKept);
        for other in [
            Failure::Noted,
            Failure::NotGone,
            Failure::NotTaken(Vec::new()),
            Failure::NotGiven {
                what: "its key".to_owned(),
                error: refused(),
            },
        ] {
            assert_eq!(of(other), NoKey::Failed);
        }
    }

    #[tokio::test]
    async fn a_key_is_good_for_nothing_while_what_its_user_holds_is_being_changed() {
        /// Whether the key of alice's `dev` is one to log in with now, by what each of
        /// those policies gives the environment.
        fn good<const N: usize>(keys: &Keys, policies: [&Policy; N]) -> [bool; N] {
            policies.map(|policy| keys.usable(DEV, &given(policy, NOW), at(NOW)).is_some())
        }
        let until = "2026-11-19T11:00:00Z";
        let mut world = settled().await;
        let key = Some(world.key());

        // alice's request for `db` is approved, and a round sets out to give the role. At
        // the moment Warpgate is asked to, alice takes it back: the policy gives what it
        // gave before, which is what the user was last kept with. The key is not good for
        // that now. Warpgate holds the role from here on, until the round after has taken
        // it, and nothing new is to be let in by it.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (keys, saw) = (world.keys.clone(), seen.clone());
        world.warpgate.when("give DB Admins", move |_| {
            let now = good(&keys, [&staging(), &with_db_until(until)]);
            saw.lock().unwrap().push(now);
        });
        let more = with_db_until(until);
        assert_eq!(world.one(&more).await.unwrap(), kept());
        assert_eq!(*seen.lock().unwrap(), [[false, false]]);
        // Once the user is kept with the role, the key is good for what gives the role,
        // and not for what does not, until a round has taken the role.
        assert_eq!(good(&world.keys, [&staging(), &more]), [false, true]);
        assert_eq!(world.usable(&more, NOW), key);

        // The other way about: the role is being taken, and is given again meanwhile.
        seen.lock().unwrap().clear();
        let (keys, saw) = (world.keys.clone(), seen.clone());
        world.warpgate.when("take DB Admins", move |_| {
            let now = good(&keys, [&staging(), &with_db_until(until)]);
            saw.lock().unwrap().push(now);
        });
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(*seen.lock().unwrap(), [[false, false]]);
        assert_eq!(good(&world.keys, [&staging(), &more]), [true, false]);
        assert_eq!(world.usable(&staging(), NOW), key);

        // A user that a round finds as it is to be is not changed, and its key is good all
        // the while: when the user is read, and when its keys and its roles are.
        for what in [
            "read mk.user.alice.dev",
            "list the keys of",
            "list the roles of",
        ] {
            seen.lock().unwrap().clear();
            let (keys, saw) = (world.keys.clone(), seen.clone());
            world.warpgate.when(what, move |_| {
                let now = good(&keys, [&staging(), &with_db_until(until)]);
                saw.lock().unwrap().push(now);
            });
            assert_eq!(world.one(&staging()).await.unwrap(), kept());
            assert_eq!(*seen.lock().unwrap(), [[true, false]], "{what}");
        }

        // And the same where more is given after a role: Warpgate holds that role already,
        // which the policy gave when the round began, while it is asked for the next. The
        // key is not good for what the policy gave before the round.
        let mut world = World::new().await;
        let little = policy(&["lost"], &[]);
        let kept_with_little = world.one(&little).await.unwrap();
        assert!(matches!(kept_with_little, Outcome::Kept { .. }));
        assert!(world.usable(&little, NOW).is_some());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (keys, saw) = (world.keys.clone(), seen.clone());
        world.warpgate.when("give staging", move |inside| {
            let given = |done: &String| done.starts_with("give DB Admins");
            let holds_db = inside.done.iter().any(given);
            let [good] = good(&keys, [&policy(&["lost"], &[])]);
            saw.lock().unwrap().push((holds_db, good));
        });
        let much = policy(&["lost", "db", "staging"], &[]);
        let kept_with_much = world.one(&much).await.unwrap();
        assert!(matches!(kept_with_much, Outcome::Kept { .. }));
        assert_eq!(*seen.lock().unwrap(), [(true, false)]);
        assert!(world.usable(&much, NOW).is_some());
        assert_eq!(world.usable(&little, NOW), None);
    }

    #[tokio::test]
    async fn a_round_gives_nothing_to_a_user_whose_environment_is_given_otherwise_by_now() {
        let until = "2026-11-19T11:00:00Z";
        let mut world = settled().await;
        let key = Some(world.key());
        let more = with_db_until(until);
        // Whether the key of alice's `dev` is one to log in with: by what the policy gives
        // without `db`, and by what it gives with it.
        let good = |world: &World| {
            let (without, with) = (staging(), with_db_until(until));
            let good = |policy: &Policy| world.usable(policy, NOW).is_some();
            [good(&without), good(&with)]
        };
        assert_eq!(good(&world), [true, false]);

        // alice's `db` is approved, and a round is worked out that is to give the role.
        // Before the round has come to the user, alice takes it back. The round does not
        // give the role, and asks Warpgate nothing more once it has read the user. That is
        // no failure: Warpgate is not asked again how it stands.
        world.overtaken("say which release", staging());
        assert_eq!(world.one(&more).await.unwrap(), Outcome::Overtaken);
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.warpgate.calls(), 3 + 3);
        assert_eq!(world.warpgate.holds(DEV), [("staging".to_owned(), None)]);
        // The user was found otherwise than the round would have it, and no round has
        // kept it since: its key is good for nothing, whatever the policy gives, until
        // the round the change set off has found the user as it is to be.
        assert_eq!(good(&world), [false, false]);
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(good(&world), [true, false]);
        assert_eq!(world.usable(&staging(), NOW), key);

        // What changed is found out as late as when the user was read, which is when the
        // round is about to give it something.
        world.overtaken("list the roles of", staging());
        assert_eq!(world.one(&more).await.unwrap(), Outcome::Overtaken);
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(good(&world), [false, false]);

        // A role given to another end is another thing given, and so is an environment
        // that is gone by now.
        for by_now in [with_db_until("2026-11-19T12:00:00Z"), without_dev()] {
            world.overtaken("say which release", by_now);
            assert_eq!(world.one(&more).await.unwrap(), Outcome::Overtaken);
            assert_eq!(world.warpgate.done(), nothing());
        }

        // A part of the user that could not be read is said all the same: that is a
        // failure, and nothing the round, being overtaken, passes over. The key, which a
        // round has made good meanwhile, is good for nothing after it.
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(good(&world), [true, false]);
        world.warpgate.refuse("list the roles of", 500);
        world.overtaken("say which release", staging());
        let failure = world.one(&more).await.unwrap_err();
        assert!(
            matches!(
                failure,
                Failure::Warpgate(ApiError::Refused { status: 500, .. })
            ),
            "{failure}"
        );
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(good(&world), [false, false]);
        world.warpgate.relent();

        // What changed for another environment is nothing to this user: it is made what
        // the round has for it.
        let for_another = db_until(policy(&["staging"], &["staging"]), until);
        world.overtaken("say which release", for_another);
        assert_eq!(world.one(&more).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            ["give DB Admins to mk.user.alice.dev until 2026-11-19T11:00:00Z"]
        );
        assert_eq!(good(&world), [false, true]);

        // A user that is already what the round has for it is not changed, whatever the
        // policy gives by now, and is kept: with what it holds, which its key is good for,
        // and not for what the policy gives now.
        world.overtaken("say which release", staging());
        assert_eq!(world.one(&more).await.unwrap(), kept());
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(good(&world), [false, true]);

        // A user that is still to be made is not made by a round that was overtaken: its
        // environment may be to have none by now. The name stays noted, and the round
        // after forgets it, or makes the user.
        let mut world = World::new().await;
        let idle = policy(&[], &[]);
        world.overtaken("say which release", policy(&[], &[]));
        assert_eq!(world.one(&staging()).await.unwrap(), Outcome::Overtaken);
        assert_eq!(world.warpgate.user(DEV), None);
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.warpgate.calls(), 3);
        assert_eq!(world.noted(DEV).unwrap().id, None);
        assert_eq!(world.keys.line(DEV), None);
        assert_eq!(world.one(&idle).await.unwrap(), Outcome::Forgotten);
        assert_eq!(world.noted(DEV), None);
        world.overtaken("say which release", with_db_until(until));
        assert_eq!(world.one(&staging()).await.unwrap(), Outcome::Overtaken);
        assert_eq!(world.warpgate.user(DEV), None);
        assert_eq!(world.one(&more).await.unwrap(), kept());
        assert_eq!(world.warpgate.holds(DEV).len(), 2);
        assert!(world.usable(&more, NOW).is_some());
    }

    #[tokio::test]
    async fn what_a_round_is_to_take_from_a_user_it_takes_whatever_the_policy_gives_by_now() {
        let until = "2026-11-19T11:00:00Z";
        let more = with_db_until(until);
        // Whether the key of alice's `dev` is one to log in with: by what the policy gives
        // without `db`, and by what it gives with it.
        let good = |world: &World| {
            let (without, with) = (staging(), with_db_until(until));
            let good = |policy: &Policy| world.usable(policy, NOW).is_some();
            [good(&without), good(&with)]
        };
        let took_other = ["take other from mk.user.alice.dev"];

        // Somebody gave the user a role by hand, and alice's `db` is approved: a round is
        // worked out that is to take the one and give the other. Before it has come to the
        // user, alice takes `db` back. The role that is to go is taken all the same, and
        // `db` is not given.
        let mut world = settled().await;
        world.warpgate.hand_role(DEV, "other");
        world.overtaken("say which release", staging());
        assert_eq!(world.one(&more).await.unwrap(), Outcome::Overtaken);
        assert_eq!(world.warpgate.done(), took_other);
        assert_eq!(world.warpgate.holds(DEV), [("staging".to_owned(), None)]);
        assert_eq!(good(&world), [false, false]);
        // The round the change set off finds the user as it is to be.
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(good(&world), [true, false]);

        // The policy is asked once what is to be taken is taken, and so goes by what was
        // decided as late as while Warpgate was asked to take it.
        world.warpgate.hand_role(DEV, "other");
        world.overtaken("take other from", staging());
        assert_eq!(world.one(&more).await.unwrap(), Outcome::Overtaken);
        assert_eq!(world.warpgate.done(), took_other);
        assert_eq!(world.warpgate.holds(DEV), [("staging".to_owned(), None)]);
        assert_eq!(good(&world), [false, false]);

        // `db` is alice's, and then taken back: a round is worked out that is to take the
        // role. Before it has come to the user, something else changes for the same
        // environment: here `db` is alice's once more, to another end. The role is taken
        // all the same, since the policy did not give it when the round began, and is
        // not held for a round longer. Nothing was to be given, so the user is what the
        // round has for it and is kept so: its key is good for what the policy gave then,
        // and not for what it gives now, which is for the round after.
        assert_eq!(world.one(&more).await.unwrap(), kept());
        assert_eq!(good(&world), [false, true]);
        world.warpgate.done();
        let again = with_db_until("2026-11-19T12:00:00Z");
        world.overtaken("say which release", again.clone());
        assert_eq!(world.one(&staging()).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            ["take DB Admins from mk.user.alice.dev"]
        );
        assert_eq!(world.warpgate.holds(DEV), [("staging".to_owned(), None)]);
        assert_eq!(good(&world), [true, false]);
        assert_eq!(world.usable(&again, NOW), None);
        assert_eq!(world.one(&again).await.unwrap(), kept());
        assert_eq!(
            world.warpgate.done(),
            ["give DB Admins to mk.user.alice.dev until 2026-11-19T12:00:00Z"]
        );
        assert!(world.usable(&again, NOW).is_some());

        // The same where its environment is gone by now: what the round is to take is
        // taken, and the round after removes the user.
        world.warpgate.hand_role(DEV, "other");
        world.overtaken("say which release", without_dev());
        assert_eq!(world.one(&again).await.unwrap(), kept());
        assert_eq!(world.warpgate.done(), took_other);

        // What cannot be taken is a failure in such a round as in any other, and keeps
        // anything from being given before the policy is so much as asked.
        let mut world = settled().await;
        world.warpgate.hand_role(DEV, "other");
        world.warpgate.refuse("take other from", 500);
        world.overtaken("say which release", staging());
        let failure = world.one(&more).await.unwrap_err();
        assert!(matches!(failure, Failure::NotTaken(_)), "{failure}");
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.warpgate.holds(DEV).len(), 2);
        assert_eq!(good(&world), [false, false]);
    }

    #[tokio::test]
    async fn a_round_that_goes_by_what_is_no_longer_noted_leaves_the_user_alone() {
        let (dev, alice) = dev_of_alice();
        let prefix = UserPrefix::default();

        // The round says nothing is noted of the user, and by now something is.
        let world = World::new().await;
        let round = Round::of(&staging(), &prefix, &[], at(NOW));
        world.begin();
        let report = go_over(
            &world.api,
            &world.store,
            &world.keys,
            &prefix,
            &round,
            &|_| true,
            at(NOW),
        )
        .await
        .unwrap();
        let failure = report.users[0].came_to.as_ref().unwrap_err();
        assert!(matches!(failure, Failure::Noted), "{failure}");
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.warpgate.user(DEV), None);

        // The round says the user was begun, and by now what Warpgate knows it by is noted.
        let world = World::new().await;
        let mark = world.begin();
        let round = Round::of(
            &staging(),
            &prefix,
            &world.store.warpgate_users().unwrap(),
            at(NOW),
        );
        let made = world
            .warpgate
            .add_user(DEV, &description(&dev, &alice, mark));
        let id: uuid::Uuid = made.id.parse().unwrap();
        assert!(world.store.finish_warpgate_user(DEV, id).unwrap());
        let report = go_over(
            &world.api,
            &world.store,
            &world.keys,
            &prefix,
            &round,
            &|_| true,
            at(NOW),
        )
        .await
        .unwrap();
        let failure = report.users[0].came_to.as_ref().unwrap_err();
        assert!(matches!(failure, Failure::Noted), "{failure}");
        assert_eq!(world.warpgate.done(), nothing());
        assert_eq!(world.warpgate.holds(DEV), [("everyone".to_owned(), None)]);
    }

    #[test]
    fn what_could_not_be_taken_is_said_with_why() {
        fn id<Id: serde::de::DeserializeOwned>(last: u8) -> Id {
            let id = format!("30087be9-cb0f-4071-9e87-b5cb3f62b1{last:02x}");
            serde_json::from_value(json!(id)).unwrap()
        }
        let refused = || ApiError::Refused {
            status: 500,
            detail: "not now".to_owned(),
        };
        let failure = Failure::NotTaken(vec![
            (
                Take::Role {
                    role: id(1),
                    name: "DB Admins".to_owned(),
                },
                refused(),
            ),
            (
                Take::Sooner {
                    role: id(2),
                    name: "staging".to_owned(),
                    until: at("2026-11-19T10:00:00Z"),
                },
                refused(),
            ),
            (
                Take::Key {
                    key: id(3),
                    label: "theirs".to_owned(),
                },
                ApiError::Unauthorized,
            ),
        ]);
        assert_eq!(
            failure.to_string(),
            "could not be taken: the role \"DB Admins\" (Warpgate answered 500: \"not now\"), the role \"staging\" after 2026-11-19T10:00:00Z (Warpgate answered 500: \"not now\"), the key \"theirs\" (Warpgate does not take the token); nothing was given"
        );
    }

    /// A keeper for a Warpgate as [`World`] has one, over `policy` as ProxyBox shares it:
    /// the Warpgate, the policy to change, and the keeper.
    async fn keeper(policy: Policy) -> (Warpgate, SharedPolicy, Keeper) {
        let World { warpgate, api, .. } = World::new().await;
        let shared = state::shared_in_memory(policy);
        let url = "https://warpgate.example.com".to_owned();
        let keeper = Keeper::new(url, api, shared.clone(), UserPrefix::default());
        (warpgate, shared, keeper)
    }

    #[tokio::test]
    async fn each_round_goes_by_the_permission_sets_as_they_are_when_it_begins() {
        let (warpgate, shared, mut keeper) = keeper(staging()).await;
        let came_to = |report: Report| {
            let all: Vec<Outcome> = report
                .users
                .into_iter()
                .map(|user| user.came_to.unwrap())
                .collect();
            all
        };
        assert_eq!(came_to(keeper.round(at(NOW)).await.unwrap()), [kept()]);
        assert_eq!(warpgate.done(), MADE);
        // What it noted is in the store the policy is kept in.
        let noted = state::read(&shared).store().warpgate_users().unwrap();
        assert_eq!(noted.len(), 1);
        assert_eq!(noted[0].username, DEV);

        // alice asks for `db` for her environment, and it is hers for two hours: the round
        // after gives the role, until then.
        let alice = mondenkind_core::UserId::new("alice").unwrap();
        let (dev, _) = dev_of_alice();
        let ask_for_db = |id: &str, now: &str| {
            let request = RequestId::new(id).unwrap();
            let items = vec![RequestedItem::Set(set("db"))];
            let asked = PermissionRequest::new(
                request.clone(),
                dev.clone(),
                items,
                "a migration",
                None,
                at(now),
            );
            state::write(&shared)
                .submit_request(asked.unwrap())
                .unwrap();
            request
        };
        let approve = |request: &RequestId, now: &str, until: &str| {
            state::write(&shared)
                .approve_request(request, &alice, at(now), Some(at(until)), Via::AdminApi)
                .unwrap();
        };
        let request = ask_for_db("db-for-dev", NOW);
        assert_eq!(came_to(keeper.round(at(NOW)).await.unwrap()), [kept()]);
        assert_eq!(warpgate.done(), nothing());
        approve(&request, NOW, "2026-11-19T11:00:00Z");
        assert_eq!(came_to(keeper.round(at(NOW)).await.unwrap()), [kept()]);
        assert_eq!(
            warpgate.done(),
            ["give DB Admins to mk.user.alice.dev until 2026-11-19T11:00:00Z"]
        );

        // The two hours are over. A round then goes by that moment: the role is no longer
        // the environment's to hold, Warpgate has ended it by itself, and nothing is done.
        let later = "2026-11-19T11:00:01Z";
        warpgate.inside().now = at(later);
        assert_eq!(came_to(keeper.round(at(later)).await.unwrap()), [kept()]);
        assert_eq!(warpgate.done(), nothing());

        // Asked for again and given, and then taken back by alice: the round after takes
        // the role.
        let again = ask_for_db("db-again", later);
        approve(&again, later, "2026-11-19T13:00:00Z");
        assert_eq!(came_to(keeper.round(at(later)).await.unwrap()), [kept()]);
        assert_eq!(
            warpgate.done(),
            ["give DB Admins to mk.user.alice.dev until 2026-11-19T13:00:00Z"]
        );
        state::write(&shared)
            .revoke_request(&again, &alice, at(later), Via::AdminApi)
            .unwrap();
        assert_eq!(came_to(keeper.round(at(later)).await.unwrap()), [kept()]);
        assert_eq!(warpgate.done(), ["take DB Admins from mk.user.alice.dev"]);
    }

    #[tokio::test]
    async fn whoever_has_a_keepers_keys_finds_them_good_for_what_its_rounds_came_to() {
        let (warpgate, shared, mut keeper) = keeper(staging()).await;
        let keys = keeper.keys();
        let now = at(NOW);
        // The key alice's `dev` may log in with, by what the policy gives it at this
        // moment.
        let usable = || {
            let policy = state::read(&shared);
            let (dev, _) = dev_of_alice();
            let given = policy.warpgate_roles(policy.environment(&dev).unwrap(), now);
            keys.usable(DEV, &given, now)
        };
        assert_eq!(usable(), None);
        keeper.round(now).await.unwrap();
        let key = usable().unwrap();
        assert_eq!(warpgate.keys_of(DEV), [(KEY_LABEL.to_owned(), bare(&key))]);

        // What is asked for changes nothing. What is approved is the environment's from
        // that moment, and at Warpgate once a round has come to its user: in between
        // nothing is signed for it.
        let request = ask_for_db(&shared, "db-for-dev", now);
        assert_eq!(usable(), Some(key.clone()));
        approve(&shared, &request, now);
        assert_eq!(usable(), None);
        keeper.round(now).await.unwrap();
        assert_eq!(held_by_dev(&warpgate), ["DB Admins", "staging"]);
        assert_eq!(usable(), Some(key.clone()));

        // What is taken back is no longer the environment's from that moment, and held at
        // Warpgate until a round has come to its user: in between nothing is signed for it
        // either, so that the role lets nothing new in.
        revoke(&shared, &request, now);
        assert_eq!(held_by_dev(&warpgate), ["DB Admins", "staging"]);
        assert_eq!(usable(), None);
        keeper.round(now).await.unwrap();
        assert_eq!(held_by_dev(&warpgate), ["staging"]);
        assert_eq!(usable(), Some(key));
    }

    #[tokio::test]
    async fn what_is_said_of_a_user_stays_said_where_a_round_was_overtaken() {
        // alice's `dev` holds `staging`, and a set whose role Warpgate does not have: its
        // user is kept, and the role that is lacking is said of it.
        let (warpgate, shared, mut keeper) = keeper(policy(&["staging", "lost"], &[])).await;
        let now = at(NOW);
        let said = |keeper: &Keeper| -> Vec<(String, String)> {
            keeper.wrong.clone().into_iter().collect()
        };
        keeper.round(now).await.unwrap();
        let lacking = (
            format!("the user {DEV}"),
            "Warpgate has no role called long-gone".to_owned(),
        );
        assert_eq!(said(&keeper), std::slice::from_ref(&lacking));
        warpgate.done();

        // `db` is approved, and taken back once the round that is to give it has begun.
        // The round gives the user nothing, and has nothing to say of it: neither that
        // something is wrong with it, nor that what was wrong is right.
        let request = ask_for_db(&shared, "db-for-dev", now);
        approve(&shared, &request, now);
        let (policy, taken_back) = (shared.clone(), request.clone());
        warpgate.when("say which release", move |_| {
            revoke(&policy, &taken_back, now);
        });
        let report = keeper.round(now).await.unwrap();
        assert_eq!(
            report.users[0].came_to.as_ref().unwrap(),
            &Outcome::Overtaken
        );
        assert_eq!(warpgate.done(), nothing());
        assert_eq!(said(&keeper), std::slice::from_ref(&lacking));
        // The round after finds the user as it is to be, and what is said of it is what
        // was said.
        let report = keeper.round(now).await.unwrap();
        assert!(matches!(report.users[0].came_to, Ok(Outcome::Kept { .. })));
        assert_eq!(warpgate.done(), nothing());
        assert_eq!(said(&keeper), [lacking]);

        // Where nothing was wrong with the user, an overtaken round says nothing of it
        // either.
        let (warpgate, shared, mut keeper) = self::keeper(staging()).await;
        keeper.round(now).await.unwrap();
        assert_eq!(said(&keeper), []);
        let request = ask_for_db(&shared, "db-for-dev", now);
        approve(&shared, &request, now);
        let (policy, taken_back) = (shared.clone(), request.clone());
        warpgate.when("say which release", move |_| {
            revoke(&policy, &taken_back, now);
        });
        let report = keeper.round(now).await.unwrap();
        assert_eq!(
            report.users[0].came_to.as_ref().unwrap(),
            &Outcome::Overtaken
        );
        assert_eq!(said(&keeper), []);
    }

    #[tokio::test]
    async fn a_keeper_remembers_what_it_said_of_warpgate_and_of_each_user() {
        let (warpgate, _, mut keeper) = keeper(policy(&["staging", "lost"], &[])).await;
        let user = format!("the user {DEV}");
        let said = |keeper: &Keeper| {
            let wrong: Vec<(String, String)> = keeper.wrong.clone().into_iter().collect();
            (keeper.standing.clone().unwrap(), wrong)
        };

        // The name is somebody else's, and Warpgate does not have their user removed: said
        // of the environment's user, and of theirs, round after round the same. And of
        // Warpgate, that it is one to keep users at, which release, and whose the token is.
        warpgate.add_user(DEV, "somebody's own");
        warpgate.refuse("remove mk.user.alice.dev", 403);
        let taken = Failure::NameTaken.to_string();
        let theirs = (
            format!("the user {DEV:?}, not of ProxyBox's making,"),
            "could not be removed: Warpgate answered 403: \"not now\"".to_owned(),
        );
        let fit = Fit {
            version: Version::new(0, 30, 4),
            beyond: Vec::new(),
            own: Some("mondenkind".to_owned()),
        };
        for _ in 0..2 {
            keeper.round(at(NOW)).await.unwrap();
            let (standing, wrong) = said(&keeper);
            assert_eq!(standing, format!("{fit:?}"));
            assert_eq!(wrong, [theirs.clone(), (user.clone(), taken.clone())]);
        }
        // Once Warpgate has it removed, the user is made; what is said of it now is the
        // role Warpgate lacks.
        warpgate.relent();
        keeper.round(at(NOW)).await.unwrap();
        let lacking = "Warpgate has no role called long-gone".to_owned();
        assert_eq!(said(&keeper).1, [(user.clone(), lacking.clone())]);
        // Where the users cannot be read, that is said, beside what is known of the users
        // ProxyBox has noted.
        warpgate.refuse("list the users", 500);
        keeper.round(at(NOW)).await.unwrap();
        let unread = (
            "the users under ProxyBox's prefix".to_owned(),
            "could not be looked through for those ProxyBox did not make: Warpgate answered 500: \"not now\"".to_owned(),
        );
        assert_eq!(said(&keeper).1, [(user.clone(), lacking.clone()), unread]);
        warpgate.relent();
        keeper.round(at(NOW)).await.unwrap();
        assert_eq!(said(&keeper).1, [(user.clone(), lacking.clone())]);

        // A Warpgate that is none to keep users at: said of Warpgate, and nothing new of
        // the users, of which nothing is known from such a round.
        warpgate.inside().release = "v0.30.3";
        let halted = keeper.round(at(NOW)).await.unwrap_err();
        assert!(matches!(halted, Halted::Unfit(_)), "{halted}");
        let (standing, wrong) = said(&keeper);
        assert_eq!(standing, halted.to_string());
        assert_eq!(wrong, [(user.clone(), lacking)]);

        // Fit again, and with the role: nothing is wrong any more.
        warpgate.inside().release = "v0.30.4";
        warpgate.add_role("long-gone", false);
        keeper.round(at(NOW)).await.unwrap();
        let (standing, wrong) = said(&keeper);
        assert_eq!(standing, format!("{fit:?}"));
        assert_eq!(wrong, []);

        // Warpgate does not say what a role reaches: said of that role, for as long as it
        // is so. Nothing is wrong with the user for that.
        warpgate.refuse("list the targets of staging", 500);
        for _ in 0..2 {
            keeper.round(at(NOW)).await.unwrap();
            assert_eq!(
                said(&keeper).1,
                [(
                    "what the role \"staging\" reaches".to_owned(),
                    "could not be read: Warpgate answered 500: \"not now\"".to_owned()
                )]
            );
        }
        warpgate.relent();
        let report = keeper.round(at(NOW)).await.unwrap();
        assert_eq!(said(&keeper).1, []);

        // An environment whose user cannot be named at Warpgate is said by what it is
        // called itself, beside the users.
        let (dev, alice) = dev_of_alice();
        let unnamed = Unnamed {
            environment: dev,
            owner: alice,
            error: mondenkind_warpgate::Username::new("ticket-office").unwrap_err(),
        };
        keeper.say(std::slice::from_ref(&unnamed), &Ok(report));
        assert_eq!(
            said(&keeper).1,
            [(
                "environment dev of user:alice".to_owned(),
                format!("its user cannot be named at Warpgate: {}", unnamed.error)
            )]
        );
    }

    /// What a log is written to, for a test to read.
    #[derive(Clone, Default)]
    pub(crate) struct Written(Arc<Mutex<Vec<u8>>>);

    impl Written {
        /// What was written so far.
        pub(crate) fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl std::io::Write for Written {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl tracing_subscriber::fmt::MakeWriter<'_> for Written {
        type Writer = Self;

        fn make_writer(&self) -> Self {
            self.clone()
        }
    }

    #[tokio::test]
    async fn what_somebody_wrote_at_warpgate_makes_no_line_of_its_own_in_the_log() {
        let (warpgate, _, mut keeper) = keeper(staging()).await;
        // Two users under the prefix that ProxyBox did not make, each with a line break in
        // what it is called, and the first with one in what is said of it. Warpgate removes
        // the first, and refuses to remove the second, with a line break in its reason.
        warpgate.add_user("mk.gone\nFORGED name", "by hand\nFORGED description");
        warpgate.add_user("mk.stays\nFORGED name", "theirs");
        warpgate.refuse_saying("remove mk.stays", 403, "not yours\nFORGED reason");

        // The log as ProxyBox writes it, for as long as the round is gone through. All of
        // this test is on one thread, the Warpgate it speaks to included.
        let written = Written::default();
        let log = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(written.clone())
            .finish();
        let logging = tracing::subscriber::set_default(log);
        let report = keeper.round(at(NOW)).await.unwrap();
        drop(logging);
        let strangers = report.strangers.unwrap();
        let removed: Vec<bool> = strangers.iter().map(|one| one.removed.is_ok()).collect();
        assert_eq!(removed, [true, false]);

        // Each is in the log, in quotes, its line break written out: the first user's name
        // and what was said of it, where it is removed; the second's name, in what is
        // wrong after the round; and Warpgate's reason, where the call is refused and
        // again in what is wrong.
        let written = written.text();
        for (said, times) in [
            ("\"mk.gone\\nFORGED name\"", 1),
            ("\"by hand\\nFORGED description\"", 1),
            ("\"mk.stays\\nFORGED name\"", 1),
            ("\"not yours\\nFORGED reason\"", 2),
        ] {
            assert_eq!(written.matches(said).count(), times, "{said}: {written}");
        }
        // So nothing of it begins a line.
        assert!(!written.contains("\nFORGED"), "{written}");
    }

    #[tokio::test]
    async fn a_round_that_was_cut_is_said_and_says_of_nothing_that_it_is_right_again() {
        // Two users, the group's, which is gone over first, and alice's. The sets of both
        // name a role Warpgate does not have, which is said of each.
        let both = policy(&["staging", "lost"], &["staging", "lost"]);
        let (warpgate, _, mut keeper) = keeper(both).await;
        let said = |keeper: &Keeper| {
            let wrong: Vec<(String, String)> = keeper.wrong.clone().into_iter().collect();
            (keeper.standing.clone().unwrap(), wrong)
        };
        let lacking = |name: &str| {
            let what = "Warpgate has no role called long-gone";
            (format!("the user {name}"), what.to_owned())
        };
        keeper.round(at(NOW)).await.unwrap();
        let (fit, wrong) = said(&keeper);
        assert_eq!(wrong, [lacking(BUILDER), lacking(DEV)]);

        // Warpgate goes away while the first user is read: that is said of Warpgate, and
        // of that user, in place of what was said of it before. Of alice's, which the
        // round did not come to, nothing new is known, and what was said of it stays said.
        warpgate.when("read mk.group.infra.builder-1", |inside| {
            inside.silent_to.push(String::new());
        });
        let report = keeper.round(at(NOW)).await.unwrap();
        let cut = report.cut.as_ref().unwrap();
        assert_eq!(cut.left, [DEV]);
        let unanswered = report.users[0].came_to.as_ref().unwrap_err().to_string();
        let (standing, wrong) = said(&keeper);
        assert_eq!(standing, format!("cut: {}", cut.why));
        assert_ne!(standing, fit);
        assert_eq!(
            wrong,
            [(format!("the user {BUILDER}"), unanswered), lacking(DEV)]
        );

        // Still away when the next round begins: said of Warpgate, and nothing of the
        // users.
        let halted = keeper.round(at(NOW)).await.unwrap_err();
        let (standing, wrong) = said(&keeper);
        assert_eq!(standing, halted.to_string());
        assert_eq!(wrong.len(), 2, "{wrong:?}");

        // Back again, and with the role: a round gone through to its end says what is as
        // it is to be again, which is everything.
        warpgate.relent();
        warpgate.add_role("long-gone", false);
        let report = keeper.round(at(NOW)).await.unwrap();
        assert!(report.cut.is_none(), "{report:?}");
        assert_eq!(said(&keeper), (fit, Vec::new()));
    }

    #[tokio::test]
    async fn what_was_wrong_with_a_user_that_is_gone_is_not_said_to_be_right_again() {
        let (_, _, mut keeper) = keeper(staging()).await;
        let fit = Fit {
            version: Version::new(0, 30, 4),
            beyond: Vec::new(),
            own: None,
        };
        // What a round came to in which alice's user came to that, and Warpgate, asked to
        // remove `mk.tanaka`, which ProxyBox did not make, answered that.
        let round = |came_to: Result<Outcome, Failure>, removed: Result<(), ApiError>| {
            let theirs = Stranger {
                username: "mk.tanaka".to_owned(),
                description: String::new(),
                removed,
            };
            let user = GoneOver {
                username: DEV.to_owned(),
                came_to,
            };
            Ok::<Report, Halted>(Report {
                fit: fit.clone(),
                strangers: Ok(vec![theirs]),
                users: vec![user],
                cut: None,
                targets: Vec::new(),
            })
        };
        let refused = || ApiError::Refused {
            status: 403,
            detail: "not now".to_owned(),
        };
        let user = format!("the user {DEV}");
        let theirs = "the user \"mk.tanaka\", not of ProxyBox's making,".to_owned();
        let taken = News::Wrong {
            with: user.clone(),
            what: Failure::NameTaken.to_string(),
        };
        let not_removed = News::Wrong {
            with: theirs.clone(),
            what: "could not be removed: Warpgate answered 403: \"not now\"".to_owned(),
        };
        let both = || round(Err(Failure::NameTaken), Err(refused()));

        // Something is wrong with both: said. Then alice's is what it is to be, which is
        // said; and theirs is removed, which the round said when it removed it.
        assert_eq!(keeper.say(&[], &both()), [not_removed, taken.clone()]);
        assert_eq!(
            keeper.say(&[], &round(Ok(kept()), Ok(()))),
            [News::Right { with: user }]
        );
        assert_eq!(keeper.wrong, BTreeMap::new());

        // Wrong again, and then alice's is removed, or no longer noted: it is not at
        // Warpgate any more, and nothing says that it is as it is to be again. Theirs is
        // as it was said, and nothing is said of it either.
        for gone in [Outcome::Removed, Outcome::Forgotten] {
            keeper.say(&[], &both());
            assert_eq!(keeper.say(&[], &round(Ok(gone), Err(refused()))), []);
            let said: Vec<&String> = keeper.wrong.keys().collect();
            assert_eq!(said, [&theirs]);
        }
        // One that is left with nothing is there, and is as it is to be.
        assert_eq!(keeper.say(&[], &both()), [taken]);
        let stripped = keeper.say(&[], &round(Ok(Outcome::Stripped), Err(refused())));
        assert!(
            matches!(&stripped[..], [News::Right { .. }]),
            "{stripped:?}"
        );
    }

    /// alice asks for `db` for her `dev`, in the policy as ProxyBox shares it; the request.
    fn ask_for_db(shared: &SharedPolicy, id: &str, now: Timestamp) -> RequestId {
        let request = RequestId::new(id).unwrap();
        let items = vec![RequestedItem::Set(set("db"))];
        let (dev, _) = dev_of_alice();
        let asked = PermissionRequest::new(request.clone(), dev, items, "a migration", None, now);
        state::write(shared).submit_request(asked.unwrap()).unwrap();
        request
    }

    /// alice says yes to it, for an hour.
    fn approve(shared: &SharedPolicy, request: &RequestId, now: Timestamp) {
        let alice = mondenkind_core::UserId::new("alice").unwrap();
        let until = now + jiff::SignedDuration::from_hours(1);
        state::write(shared)
            .approve_request(request, &alice, now, Some(until), Via::AdminApi)
            .unwrap();
    }

    /// alice takes it back.
    fn revoke(shared: &SharedPolicy, request: &RequestId, now: Timestamp) {
        let alice = mondenkind_core::UserId::new("alice").unwrap();
        state::write(shared)
            .revoke_request(request, &alice, now, Via::AdminApi)
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_round_is_set_off_by_time_and_at_once_by_what_changes_what_the_policy_gives() {
        let shared = state::shared_in_memory(staging());
        let mut pace = Pace::new(state::read(&shared).changes());
        let began = tokio::time::Instant::now();
        // How many seconds have passed. A timer may come a millisecond late, never early.
        let passed = || began.elapsed().as_secs();
        let wait = |seconds: u64| tokio::time::advance(Duration::from_secs(seconds));

        // The first at once, and the next when the time between rounds has passed.
        assert_eq!(pace.next().await, SetOffBy::Time);
        assert_eq!(passed(), 0);
        assert_eq!(pace.next().await, SetOffBy::Time);
        assert_eq!(passed(), 30);

        // alice asks for `db`: that gives nothing yet, and sets nothing off.
        let request = ask_for_db(&shared, "db-for-dev", at(NOW));
        assert_eq!(pace.next().await, SetOffBy::Time);
        assert_eq!(passed(), 60);
        // Ten seconds on it is hers: a round at once. The next by time comes the whole
        // time after that one began.
        wait(10).await;
        approve(&shared, &request, at(NOW));
        assert_eq!(pace.next().await, SetOffBy::Change);
        assert_eq!(passed(), 70);
        assert_eq!(pace.next().await, SetOffBy::Time);
        assert_eq!(passed(), 100);

        // While a round is under way, which takes five seconds, alice takes `db` back and
        // the definitions are replaced. One round goes by both, as soon as the one under
        // way has ended, and none after it but by time.
        revoke(&shared, &request, at(NOW));
        let none = mondenkind_store::Definitions::default();
        state::write(&shared)
            .replace_definitions(none, Via::AdminApi, None)
            .unwrap();
        wait(5).await;
        assert_eq!(pace.next().await, SetOffBy::Change);
        assert_eq!(passed(), 105);
        assert_eq!(pace.next().await, SetOffBy::Time);
        assert_eq!(passed(), 135);

        // A round that took longer than the time between rounds is followed by the next
        // at once.
        wait(45).await;
        assert_eq!(pace.next().await, SetOffBy::Time);
        assert_eq!(passed(), 180);
        assert_eq!(pace.next().await, SetOffBy::Time);
        assert_eq!(passed(), 210);

        // With the policy gone, nothing can change it any more: rounds go by time alone.
        drop(shared);
        assert_eq!(pace.next().await, SetOffBy::Time);
        assert_eq!(passed(), 240);
        assert_eq!(pace.next().await, SetOffBy::Time);
        assert_eq!(passed(), 270);
    }

    /// Waits until `so` holds of the Warpgate: for ten seconds at most, which is well
    /// short of the time between two rounds.
    async fn until(warpgate: &Warpgate, what: &str, so: impl Fn(&Warpgate) -> bool) {
        let waited = async {
            while !so(warpgate) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let in_time = tokio::time::timeout(Duration::from_secs(10), waited).await;
        assert!(in_time.is_ok(), "not within ten seconds: {what}");
    }

    /// The roles the user of alice's `dev` holds at the Warpgate now, by their names; none
    /// where there is no such user.
    fn held_by_dev(warpgate: &Warpgate) -> Vec<String> {
        if warpgate.user(DEV).is_none() {
            return Vec::new();
        }
        let holds = warpgate.holds(DEV);
        holds.into_iter().map(|(role, _)| role).collect()
    }

    #[tokio::test]
    async fn what_is_approved_or_revoked_is_at_warpgate_without_waiting_for_the_time() {
        let (warpgate, shared, keeper) = keeper(staging()).await;
        let now = Timestamp::now();
        warpgate.inside().now = now;
        let running = tokio::spawn(keeper.run());

        // The first round begins at once: the user is made.
        until(&warpgate, "the user is made", |warpgate| {
            held_by_dev(warpgate) == ["staging"]
        })
        .await;

        // alice asks for `db` and it is hers: the role is given at once. She takes it
        // back: it is taken at once.
        let request = ask_for_db(&shared, "db-for-dev", now);
        approve(&shared, &request, now);
        until(&warpgate, "the role is given", |warpgate| {
            held_by_dev(warpgate) == ["DB Admins", "staging"]
        })
        .await;
        revoke(&shared, &request, now);
        until(&warpgate, "the role is taken", |warpgate| {
            held_by_dev(warpgate) == ["staging"]
        })
        .await;

        // The definitions are replaced by ones without the environment: its user is
        // removed at once.
        let none = mondenkind_store::Definitions::default();
        state::write(&shared)
            .replace_definitions(none, Via::AdminApi, None)
            .unwrap();
        until(&warpgate, "the user is removed", |warpgate| {
            warpgate.user(DEV).is_none()
        })
        .await;
        running.abort();
    }

    /// A keeper that runs, at a Warpgate where alice's `dev` has its user and holds
    /// `staging`; and then a round under way that was set off by the approval of `db` for
    /// an hour, and waits for the first answer of a Warpgate that keeps it waiting. What
    /// comes back: the Warpgate, the policy, the keeper's keys, the keeper as it runs, how
    /// many calls had come in before that round, and the moment all this goes by.
    async fn with_a_round_under_way() -> (
        Warpgate,
        SharedPolicy,
        Keys,
        tokio::task::JoinHandle<()>,
        u32,
        Timestamp,
    ) {
        let (warpgate, shared, keeper) = keeper(staging()).await;
        let keys = keeper.keys();
        let now = Timestamp::now();
        warpgate.inside().now = now;
        let running = tokio::spawn(keeper.run());
        // The user is made and kept: its key is one to log in with.
        until(&warpgate, "the user is kept", |_| {
            usable_now(&shared, &keys, now).is_some()
        })
        .await;
        assert_eq!(held_by_dev(&warpgate), ["staging"]);
        // And that round is over, or will be without asking Warpgate anything more: what
        // the user's role reaches is asked last of all, and has been.
        until(&warpgate, "what the role reaches was asked", |warpgate| {
            !warpgate.inside().asked_targets.is_empty()
        })
        .await;
        warpgate.done();

        // Warpgate keeps whoever asks waiting. alice's `db` is approved, which sets off a
        // round: it reads the policy, and waits for Warpgate's first answer.
        warpgate.hold();
        let before = warpgate.knocks();
        let request = ask_for_db(&shared, "db-for-dev", now);
        approve(&shared, &request, now);
        until(&warpgate, "a round is under way", |warpgate| {
            warpgate.knocks() > before
        })
        .await;
        (warpgate, shared, keys, running, before, now)
    }

    /// The key alice's `dev` may log in with at `now`, by what the policy gives it at this
    /// moment.
    fn usable_now(shared: &SharedPolicy, keys: &Keys, now: Timestamp) -> Option<String> {
        let policy = state::read(shared);
        let (dev, _) = dev_of_alice();
        let given = policy.warpgate_roles(policy.environment(&dev).unwrap(), now);
        keys.usable(DEV, &given, now)
    }

    #[tokio::test]
    async fn what_changes_while_a_round_is_under_way_is_for_the_next_which_begins_at_once() {
        let (warpgate, shared, _, running, _, now) = with_a_round_under_way().await;
        // While the round waits, `db` is approved once more, for two hours.
        let again = ask_for_db(&shared, "db-for-longer", now);
        let alice = mondenkind_core::UserId::new("alice").unwrap();
        let longer = now + jiff::SignedDuration::from_hours(2);
        state::write(&shared)
            .approve_request(&again, &alice, now, Some(longer), Via::AdminApi)
            .unwrap();

        // Warpgate answers again. The round under way was worked out to give the role for
        // an hour. By the time it comes to the user that is not what the policy gives, and
        // it gives nothing. The next begins as soon as that one has ended, without waiting
        // for its time, and gives the role for the two hours.
        warpgate.let_go();
        until(&warpgate, "the role is given", |warpgate| {
            !warpgate.inside().done.is_empty()
        })
        .await;
        let until_then = mondenkind_warpgate::to_the_second(longer);
        assert_eq!(
            warpgate.done(),
            [format!(
                "give DB Admins to mk.user.alice.dev until {until_then}"
            )]
        );
        running.abort();
    }

    #[tokio::test]
    async fn a_role_that_is_revoked_while_a_round_is_under_way_is_not_given_by_that_round() {
        let (warpgate, shared, keys, running, before, now) = with_a_round_under_way().await;
        let key = keys.line(DEV);
        // While the round waits, which was worked out to give the role, alice takes it
        // back. The policy gives what the user is kept with, and its key is one to log in
        // with: so the round must not give the role now, or a login that is signed at this
        // moment would be let in by it.
        let request = RequestId::new("db-for-dev").unwrap();
        revoke(&shared, &request, now);
        assert_eq!(usable_now(&shared, &keys, now), key);

        // Warpgate answers again. The round under way comes to the user and changes
        // nothing, and the round the revocation set off begins at once: six calls each.
        warpgate.let_go();
        until(&warpgate, "the round after is under way", |warpgate| {
            warpgate.knocks() >= before + 12
        })
        .await;
        // That one finds the user as it is to be, and its key is one to log in with again,
        // which it was not since the first of the two found the user otherwise than it
        // would have had it. The role was never given.
        until(&warpgate, "the user is kept again", |_| {
            usable_now(&shared, &keys, now) == key
        })
        .await;
        assert_eq!(warpgate.done(), nothing());
        assert_eq!(held_by_dev(&warpgate), ["staging"]);
        running.abort();
    }

    #[test]
    fn what_is_wrong_is_said_when_it_is_new_and_when_it_is_over() {
        let wrong = |all: &[(&str, &str)]| -> BTreeMap<String, String> {
            let owned = |(with, what): &(&str, &str)| ((*with).to_owned(), (*what).to_owned());
            all.iter().map(owned).collect()
        };
        let is_wrong = |with: &str, what: &str| News::Wrong {
            with: with.to_owned(),
            what: what.to_owned(),
        };
        let is_right = |with: &str| News::Right {
            with: with.to_owned(),
        };
        let mut said = BTreeMap::new();
        assert_eq!(news(&mut said, wrong(&[])), []);
        // New: said, each for itself. The same the round after: not said again.
        let two = [("alice", "no key"), ("bob", "name taken")];
        assert_eq!(
            news(&mut said, wrong(&two)),
            [is_wrong("alice", "no key"), is_wrong("bob", "name taken")]
        );
        assert_eq!(news(&mut said, wrong(&two)), []);
        // Wrong otherwise, wrong anew, and no longer wrong.
        assert_eq!(
            news(&mut said, wrong(&[("alice", "no role"), ("carol", "gone")])),
            [
                is_wrong("alice", "no role"),
                is_wrong("carol", "gone"),
                is_right("bob"),
            ]
        );
        assert_eq!(
            news(&mut said, wrong(&[])),
            [is_right("alice"), is_right("carol")]
        );
        assert_eq!(news(&mut said, wrong(&[])), []);
    }
}
