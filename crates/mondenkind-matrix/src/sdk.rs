//! The bot: `matrix-sdk`'s client, logged in and syncing, as the channel's [`Matrix`].
//!
//! [`Bot::open`] opens the store in the state directory, which fails only for what is wrong
//! on this machine: among it, a saved session of another account or homeserver than the
//! configuration names. [`Bot::run`] does the rest, and never ends: it restores the saved
//! session or logs in with the password and saves it, syncs once, signs its device (with the
//! account's cross-signing keys from the secret storage, given the recovery key, or with keys
//! it sets up when the account has none), joins the rooms it is invited to that the
//! definitions name, and keeps syncing. Whatever of that fails is tried again later, with a growing pause, while ProxyBox
//! serves on; posts made meanwhile fail, and the notifier logs them.
//!
//! What each sync brings from the rooms the bot is in goes to the channel, one room after the
//! other, through a queue that a single task works off: so the operations on a request are
//! taken in the order of the room's timeline, and the sync does not wait for them. After a
//! restart the first sync brings what happened while ProxyBox was down. When a room had more
//! than a sync brings, what it left out is fetched before anything of the sync is queued
//! ([`MatrixChannel::prepare_all`]); while that fails, the bot keeps what the sync brought and
//! fetches it again, and syncs on only once all of it is queued, rather than take a later
//! decision before an earlier one. It does not do the sync again: the SDK takes a sync it has
//! seen as nothing new.
//!
//! The SDK keeps where the last sync ended before the channel has handled what it brought. If
//! ProxyBox stops in between, what was not handled yet is not brought again.

use std::borrow::Cow;
use std::fs;
use std::future::Future;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use matrix_sdk::authentication::matrix::MatrixSession;
use matrix_sdk::config::SyncSettings;
use matrix_sdk::encryption::recovery::RecoveryError;
use matrix_sdk::encryption::secret_storage::SecretStorageError;
use matrix_sdk::room::MessagesOptions;
use matrix_sdk::ruma::api::Direction;
use matrix_sdk::ruma::api::client::filter::FilterDefinition;
use matrix_sdk::ruma::api::client::sync::sync_events::v3::Filter;
use matrix_sdk::ruma::api::client::uiaa;
use matrix_sdk::ruma::events::reaction::ReactionEventContent;
use matrix_sdk::ruma::events::relation::Annotation;
use matrix_sdk::ruma::events::room::member::{MembershipState, StrippedRoomMemberEvent};
use matrix_sdk::ruma::events::room::message::RoomMessageEventContent;
use matrix_sdk::ruma::{
    EventId, OwnedEventId, OwnedRoomId, OwnedTransactionId, OwnedUserId, RoomId, UInt, UserId,
};
use matrix_sdk::store::{RoomLoadSettings, StateStoreDataKey};
use matrix_sdk::sync::SyncResponse;
use matrix_sdk::{Client, Room, RoomMemberships, RoomState};
use matrix_sdk_crypto::secret_storage::DecodeError;
use mondenkind_approval::{ChannelError, DecisionHandler, Recipient};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::channel::{Gap, HistoryPage, Matrix, MatrixChannel, Prepared, RoomUpdate, edit_content};
use crate::inbound::{self, Inbound};
use crate::render::Message;

/// How the bot logs in, and where it keeps its state. Not `Debug`: the password must not end
/// up in logs.
pub struct Settings {
    /// The homeserver's address, `https://matrix.example.org`.
    pub homeserver: String,
    /// The bot's user id, `@mondenkind:example.org`.
    pub user: String,
    pub password: String,
    /// Where the session and the SDK's store are kept, the keys of the bot's device among
    /// them.
    pub state_dir: PathBuf,
    /// The account's recovery key, or the passphrase set up in its place: it opens the
    /// homeserver's secret storage, where the account's cross-signing keys are.
    pub recovery_key: Option<String>,
}

/// What keeps the bot from being opened: what is wrong on this machine.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("{path}: {source}")]
    StateDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("user {0:?} is not a Matrix user id, as in @mondenkind:example.org")]
    User(String),
    #[error("{path}: {source}")]
    Session {
        path: PathBuf,
        #[source]
        source: SessionError,
    },
    #[error("the Matrix store in {path}: {source}")]
    Store {
        path: PathBuf,
        #[source]
        source: Box<matrix_sdk::ClientBuildError>,
    },
}

/// What is wrong with a saved session.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("{0}")]
    Read(#[from] io::Error),
    #[error("not a saved session: {0}")]
    Malformed(#[from] serde_json::Error),
    /// The session is another account's, or another homeserver's: restoring it would log in
    /// as somebody else, or send its token to a server it is not for.
    #[error(
        "the session saved here is {saved_user}'s on {saved_homeserver}, and the configuration names {user} on {homeserver}; give the bot a state directory of its own, or remove this one to log in afresh"
    )]
    Mismatch {
        saved_user: String,
        saved_homeserver: String,
        user: String,
        homeserver: String,
    },
}

/// The session as it is saved: the SDK's, and the homeserver it is for.
#[derive(Serialize, Deserialize)]
struct SavedSession {
    homeserver: String,
    #[serde(flatten)]
    session: MatrixSession,
}

/// The name the bot's device is given when it logs in.
const DEVICE_NAME: &str = "mondenkind";
/// The first pause before trying again, and the longest.
const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(300);
/// The pause after a sync that failed, while the session itself holds.
const SYNC_RETRY: Duration = Duration::from_secs(5);
/// How many events of a room a sync brings at most. When a room had more, the sync says so,
/// and the channel fetches the rest.
const TIMELINE_LIMIT: u32 = 100;
/// How many events a page of a room's history has, when what a sync left out is fetched.
const HISTORY_PAGE: u32 = 100;

/// The bot's client. Cheap to clone.
#[derive(Clone)]
pub struct Bot {
    client: Client,
    homeserver: String,
    user: OwnedUserId,
    password: Arc<str>,
    recovery_key: Option<Arc<str>>,
    state_dir: PathBuf,
    /// Whether it is logged in and has synced, so that posting may work.
    ready: Arc<AtomicBool>,
}

impl Bot {
    /// Opens the store in the state directory, making the directory, readable by ProxyBox's
    /// user alone, when it is not there. Nothing is asked of the homeserver yet. A session
    /// saved there must be the configured account's, on the configured homeserver.
    pub async fn open(settings: Settings) -> Result<Self, OpenError> {
        // The SDK's HTTP client brings no TLS provider of its own: ring is ProxyBox's.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        let user = UserId::parse(&settings.user).map_err(|_| OpenError::User(settings.user))?;
        let dir = &settings.state_dir;
        let dir_error = |source| OpenError::StateDir {
            path: dir.clone(),
            source,
        };
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(dir_error)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(dir_error)?;
        let session = dir.join("session.json");
        read_session(&session, &settings.homeserver, &user).map_err(|source| {
            OpenError::Session {
                path: session,
                source,
            }
        })?;
        let store = dir.join("store");
        let client = Client::builder()
            .homeserver_url(&settings.homeserver)
            .sqlite_store(&store, None)
            .build()
            .await
            .map_err(|source| OpenError::Store {
                path: store,
                source: Box::new(source),
            })?;
        Ok(Self {
            client,
            homeserver: settings.homeserver,
            user,
            password: settings.password.into(),
            recovery_key: settings.recovery_key.map(Into::into),
            state_dir: settings.state_dir,
            ready: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Logs in, syncs and hands what comes in to `channel`, forever. `named` says whether the
    /// definitions name a room, by its id, as a group's; the bot accepts invites to those, and
    /// to no other.
    ///
    /// The future is boxed: the SDK's are deep enough that proving one `Send` takes more than
    /// the compiler's default recursion limit, which this crate raises and its users need not.
    pub fn run<H: DecisionHandler>(
        self,
        channel: MatrixChannel<H, Bot>,
        named: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let named: Arc<dyn Fn(&str) -> bool + Send + Sync> = Arc::new(named);
        Box::pin(async move {
            self.add_invite_handler(&named);
            let (queue, mut queued) = mpsc::unbounded_channel::<Prepared>();
            // One task takes what comes in, in order; the sync goes on meanwhile.
            let worker = channel.clone();
            let work = async move {
                while let Some(prepared) = queued.recv().await {
                    worker.receive(prepared).await;
                }
            };
            let connect = async move {
                // Where the last sync whose events were all handed over ended: read from the
                // store once, and kept here from then on, across reconnections.
                let mut since = None;
                let mut delay = RETRY_FIRST;
                loop {
                    let error = self
                        .session(&channel, &named, &queue, &mut since, &mut delay)
                        .await;
                    self.ready.store(false, Ordering::SeqCst);
                    warn!(%error, retry_in = ?delay, "Matrix: not connected; requests cannot be posted there until it is");
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(RETRY_MAX);
                }
            };
            tokio::select! {
                () = work => unreachable!("the queue's sender is the connection's"),
                () = connect => {}
            }
        })
    }

    /// One go at being connected: returns what ended it. `since` is where the next sync
    /// starts: `None` until it is read from the store, then `Some(None)` for a session that
    /// never synced, whose first sync brings history and is not handed over.
    async fn session<H: DecisionHandler>(
        &self,
        channel: &MatrixChannel<H, Bot>,
        named: &Arc<dyn Fn(&str) -> bool + Send + Sync>,
        queue: &mpsc::UnboundedSender<Prepared>,
        since: &mut Option<Option<String>>,
        delay: &mut Duration,
    ) -> matrix_sdk::Error {
        if let Err(error) = self.log_in().await {
            return error;
        }
        if since.is_none() {
            match self.sync_token().await {
                Ok(token) => *since = Some(token),
                Err(error) => return error,
            }
        }
        let mut connected = false;
        loop {
            let from = since.clone().flatten();
            let mut settings = sync_settings(from.as_deref());
            if !connected {
                // The first sync does not wait for news: the bot is connected once it is done.
                settings = settings.timeout(Duration::ZERO);
            }
            let response = match self.client.sync_once(settings).await {
                Ok(response) => response,
                Err(error) if is_session_lost(&error) => {
                    error!(%error, "Matrix: the homeserver no longer knows the bot's session; stop ProxyBox, remove the state directory and start it again to log in afresh");
                    return error;
                }
                Err(error) if !connected => return error,
                Err(error) => {
                    warn!(%error, "Matrix: sync failed; trying again");
                    tokio::time::sleep(SYNC_RETRY).await;
                    continue;
                }
            };
            // What the sync brought, and where it ended, are kept until all of it is queued.
            let updates = updates(&response, from.as_deref());
            if !connected {
                self.cross_sign().await;
                self.join_named(named).await;
                self.ready.store(true, Ordering::SeqCst);
                *delay = RETRY_FIRST;
                connected = true;
                info!(user = %self.user, device = ?self.client.device_id(), "Matrix: connected; approvals over Matrix");
            }
            let prepared = channel
                .prepare_all(updates, |failures| {
                    SYNC_RETRY
                        .saturating_mul(1 << failures.min(6))
                        .min(RETRY_MAX)
                })
                .await;
            for prepared in prepared {
                if queue.send(prepared).is_err() {
                    warn!("Matrix: nothing takes what comes in; it is not handled");
                }
            }
            *since = Some(Some(response.next_batch));
        }
    }

    /// Where the last sync ended, as the SDK's store keeps it.
    async fn sync_token(&self) -> Result<Option<String>, matrix_sdk::Error> {
        let value = self
            .client
            .state_store()
            .get_kv_data(StateStoreDataKey::SyncToken)
            .await?;
        Ok(value.and_then(|value| value.into_sync_token()))
    }

    /// Restores the saved session, or logs in with the password and saves it. Once logged in,
    /// the client stays so; a session that could not be saved is saved the next time.
    async fn log_in(&self) -> Result<(), matrix_sdk::Error> {
        let auth = self.client.matrix_auth();
        let path = self.session_file();
        if let Some(session) = auth.session() {
            if !path.exists() {
                self.save(&path, session)?;
            }
            return Ok(());
        }
        match read_session(&path, &self.homeserver, &self.user) {
            Ok(Some(session)) => {
                auth.restore_session(session, RoomLoadSettings::default())
                    .await?;
                info!(path = %path.display(), "Matrix: session restored");
                Ok(())
            }
            Ok(None) => {
                auth.login_username(&self.user, &self.password)
                    .initial_device_display_name(DEVICE_NAME)
                    .send()
                    .await?;
                let session = auth.session().ok_or_else(|| {
                    matrix_sdk::Error::UnknownError("no session after login".into())
                })?;
                info!(user = %session.meta.user_id, device = %session.meta.device_id, "Matrix: logged in, with a device of its own");
                self.save(&path, session)
            }
            Err(error) => Err(matrix_sdk::Error::UnknownError(
                format!("{}: {error}", path.display()).into(),
            )),
        }
    }

    fn save(&self, path: &Path, session: MatrixSession) -> Result<(), matrix_sdk::Error> {
        let saved = SavedSession {
            homeserver: self.homeserver.clone(),
            session,
        };
        save_session(path, &saved).map_err(|error| {
            matrix_sdk::Error::UnknownError(
                format!("could not save the session in {}: {error}", path.display()).into(),
            )
        })
    }

    fn session_file(&self) -> PathBuf {
        self.state_dir.join("session.json")
    }

    /// Signs the bot's device with the account's cross-signing keys, so that clients do not
    /// warn about the bot's messages. Without it the bot still works.
    ///
    /// Given the recovery key, the bot takes the keys from the homeserver's secret storage,
    /// where whoever set the account up keeps them, every time it connects: so its device is
    /// signed when another client set up cross-signing, after `state_dir` is lost, and after
    /// the keys were replaced. The bot makes neither a secret storage nor a key backup of its
    /// own; where the account has a key backup, taking the keys turns it on for the bot too.
    /// Without the recovery key, or where it does not open the secret storage, the bot sets
    /// up cross-signing when the account has none.
    ///
    /// Whether the device ended up signed is told by the device itself, as other clients see
    /// it: the secret storage may open and hold no keys, and a signature may fail to upload.
    async fn cross_sign(&self) {
        let encryption = self.client.encryption();
        if let Some(recovery_key) = &self.recovery_key {
            // Nothing of the key, or of what it opens, is logged: not even a character of it
            // that a mistake in its form would point at.
            match encryption.recovery().recover(recovery_key).await {
                Err(error) => {
                    warn!(why = %recovery_failure(&error), "Matrix: the recovery key could not be used")
                }
                // Opened, and nothing to sign with in it.
                Ok(())
                    if !encryption
                        .cross_signing_status()
                        .await
                        .is_some_and(|status| status.has_self_signing) =>
                {
                    warn!(
                        "Matrix: the recovery key opened the account's secret storage, and the cross-signing keys are not in it; turn recovery on again from a client that has them"
                    )
                }
                Ok(()) => {}
            }
        }
        if let Err(error) = encryption.bootstrap_cross_signing_if_needed(None).await {
            match error.as_uiaa_response() {
                Some(info) => {
                    let mut password = uiaa::Password::new(
                        uiaa::UserIdentifier::Matrix(uiaa::MatrixUserIdentifier::new(
                            self.user.to_string(),
                        )),
                        self.password.to_string(),
                    );
                    password.session = info.session.clone();
                    if let Err(error) = encryption
                        .bootstrap_cross_signing(Some(uiaa::AuthData::Password(password)))
                        .await
                    {
                        warn!(%error, "Matrix: could not set up cross-signing");
                    }
                }
                None => warn!(%error, "Matrix: could not set up cross-signing"),
            }
        }
        // What cannot be told is not said one way or the other: a device that is signed is not
        // to be called unsigned because the store could not be read.
        match encryption.get_own_device().await {
            Ok(Some(device)) if device.is_cross_signed_by_owner() => {
                info!("Matrix: the bot's device is cross-signed");
            }
            Ok(Some(_)) => warn!(
                "Matrix: the bot's device is not cross-signed, and clients may warn about its messages; give the bot the account's recovery key (recovery_key_file), or use an account that no other client set up (docs/matrix.md)"
            ),
            Ok(None) => warn!(
                "Matrix: could not tell whether the bot's device is cross-signed: its store does not know the device"
            ),
            Err(error) => warn!(
                %error,
                "Matrix: could not tell whether the bot's device is cross-signed"
            ),
        }
    }

    /// Joins the rooms the bot is invited to that the definitions name.
    async fn join_named(&self, named: &Arc<dyn Fn(&str) -> bool + Send + Sync>) {
        for room in self.client.invited_rooms() {
            if named(room.room_id().as_str()) {
                join(room).await;
            } else {
                debug!(room = %room.room_id(), "Matrix: invited to a room the definitions do not name; ignoring");
            }
        }
    }

    /// Accepts the invites, as they come, to the rooms the definitions name.
    fn add_invite_handler(&self, named: &Arc<dyn Fn(&str) -> bool + Send + Sync>) {
        let named = named.clone();
        let me = self.user.clone();
        self.client.add_event_handler(
            move |event: StrippedRoomMemberEvent, room: Room| {
                let named = named.clone();
                let me = me.clone();
                async move {
                    if event.state_key != me || event.content.membership != MembershipState::Invite
                    {
                        return;
                    }
                    if named(room.room_id().as_str()) {
                        tokio::spawn(join(room));
                    } else {
                        info!(room = %room.room_id(), by = %event.sender, "Matrix: invited to a room the definitions do not name; ignoring");
                    }
                }
            },
        );
    }

    /// Whether the bot is logged in and has synced, so that posts may be made.
    pub fn is_connected(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    fn joined(&self, room: &RoomId) -> Result<Room, ChannelError> {
        match self.client.get_room(room) {
            Some(room) if room.state() == RoomState::Joined => Ok(room),
            _ => Err(format!("the bot is not in room {room}").into()),
        }
    }

    fn ensure_ready(&self) -> Result<(), ChannelError> {
        if self.is_connected() {
            Ok(())
        } else {
            Err("not connected to the Matrix homeserver".into())
        }
    }

    /// The direct chat with `user`: one the account data (`m.direct`) names, which is
    /// encrypted, and which nobody but the bot and `user` is in or invited to; or a new one.
    /// A request for one person is not posted where somebody else would read it.
    async fn direct_room(&self, user: &UserId) -> Result<Room, ChannelError> {
        for room in self.client.get_dm_rooms(user) {
            if !room.latest_encryption_state().await?.is_encrypted() {
                continue;
            }
            let members = room.members(RoomMemberships::ACTIVE).await?;
            let mut others = members
                .iter()
                .map(|member| member.user_id())
                .filter(|member| *member != self.user);
            if others.next() == Some(user) && others.next().is_none() {
                return Ok(room);
            }
        }
        info!(%user, "Matrix: making an encrypted direct chat");
        Ok(self.client.create_dm(user).await?)
    }

    /// The room a group named: the bot is in it, or joins it now that it is named.
    async fn named_room(&self, id: &RoomId) -> Result<Room, ChannelError> {
        match self.client.get_room(id) {
            Some(room) if room.state() == RoomState::Joined => Ok(room),
            Some(room) if room.state() == RoomState::Invited => {
                info!(room = %id, "Matrix: joining a room the definitions name");
                room.join().await?;
                Ok(room)
            }
            _ => Err(format!("the bot is not in room {id}; invite {} to it", self.user).into()),
        }
    }
}

/// Joins `room`, trying a few times: a remote room may not be reachable at once.
async fn join(room: Room) {
    let mut delay = Duration::from_secs(2);
    for attempt in 1..=3 {
        match room.join().await {
            Ok(()) => {
                info!(room = %room.room_id(), "Matrix: joined a room the definitions name");
                return;
            }
            Err(error) => {
                warn!(room = %room.room_id(), %error, attempt, "Matrix: could not join a room the definitions name");
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
        }
    }
}

/// Why the recovery key could not be used, in words that hold nothing of the key: what is
/// wrong with its form is said once for every way it can be, as the SDK's words for some
/// point at a character of it.
fn recovery_failure(error: &RecoveryError) -> Cow<'static, str> {
    match error {
        RecoveryError::SecretStorage(SecretStorageError::SecretStorageKey(DecodeError::Mac(_))) => {
            "it is not the key, or the passphrase, that the account's secret storage was set up with"
                .into()
        }
        RecoveryError::SecretStorage(SecretStorageError::SecretStorageKey(_)) => {
            "it is not written as a recovery key; copy it again from where it was kept".into()
        }
        RecoveryError::SecretStorage(SecretStorageError::MissingKeyInfo { .. }) => {
            "the account has no secret storage: recovery was not turned on for it".into()
        }
        other => other.to_string().into(),
    }
}

/// What a sync that started at `since` brought from the rooms the bot is in, that the channel
/// may act on, and where it left events out. A sync that started nowhere brings history,
/// which is left alone.
fn updates(response: &SyncResponse, since: Option<&str>) -> Vec<RoomUpdate> {
    let Some(since) = since else {
        return Vec::new();
    };
    let mut updates = Vec::new();
    for (room, joined) in &response.rooms.joined {
        let timeline = &joined.timeline;
        let gap = match (&timeline.prev_batch, timeline.limited) {
            (Some(prev_batch), true) => Some(Gap {
                from: prev_batch.clone(),
                to: since.to_owned(),
            }),
            _ => None,
        };
        let events: Vec<Inbound> = timeline
            .events
            .iter()
            .filter_map(|event| inbound::read(event.raw()))
            .collect();
        if gap.is_some() || !events.is_empty() {
            updates.push(RoomUpdate {
                room: room.clone(),
                gap,
                events,
            });
        }
    }
    updates
}

/// What a sync asks for, from `since`: the events of each room up to [`TIMELINE_LIMIT`],
/// members as needed.
fn sync_settings(since: Option<&str>) -> SyncSettings {
    let mut filter = FilterDefinition::with_lazy_loading();
    filter.room.timeline.limit = Some(UInt::from(TIMELINE_LIMIT));
    let settings = SyncSettings::default().filter(Filter::FilterDefinition(filter));
    match since {
        Some(since) => settings.token(since),
        None => settings,
    }
}

/// Whether the homeserver says the session is gone: logged out, or its token revoked.
fn is_session_lost(error: &matrix_sdk::Error) -> bool {
    use matrix_sdk::ruma::api::error::ErrorKind;
    matches!(
        error.client_api_error_kind(),
        Some(ErrorKind::UnknownToken { .. })
    )
}

/// The session saved at `path`, if there is one, as long as it is `user`'s on `homeserver`.
fn read_session(
    path: &Path,
    homeserver: &str,
    user: &UserId,
) -> Result<Option<MatrixSession>, SessionError> {
    let json = match fs::read_to_string(path) {
        Ok(json) => json,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let saved: SavedSession = serde_json::from_str(&json)?;
    let same_server = saved.homeserver.trim_end_matches('/') == homeserver.trim_end_matches('/');
    if !same_server || saved.session.meta.user_id != user {
        return Err(SessionError::Mismatch {
            saved_user: saved.session.meta.user_id.to_string(),
            saved_homeserver: saved.homeserver,
            user: user.to_string(),
            homeserver: homeserver.to_owned(),
        });
    }
    Ok(Some(saved.session))
}

/// Writes the session to `path`, readable by ProxyBox's user alone, all at once.
fn save_session(path: &Path, session: &SavedSession) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(&serde_json::to_vec(session)?)?;
    file.sync_all()?;
    fs::rename(&tmp, path)
}

#[async_trait]
impl Matrix for Bot {
    fn me(&self) -> Option<OwnedUserId> {
        self.client.user_id().map(ToOwned::to_owned)
    }

    async fn room_for(&self, to: &Recipient) -> Result<OwnedRoomId, ChannelError> {
        self.ensure_ready()?;
        let room = match to.as_str() {
            user if user.starts_with('@') => self.direct_room(&UserId::parse(user)?).await?,
            room => self.named_room(&RoomId::parse(room)?).await?,
        };
        if !room.latest_encryption_state().await?.is_encrypted() {
            return Err(format!(
                "room {} is not encrypted; requests are posted to encrypted rooms only",
                room.room_id()
            )
            .into());
        }
        Ok(room.room_id().to_owned())
    }

    async fn send(
        &self,
        room: &RoomId,
        content: RoomMessageEventContent,
        txn: Option<OwnedTransactionId>,
    ) -> Result<OwnedEventId, ChannelError> {
        let room = self.joined(room)?;
        let mut send = room.send(content);
        if let Some(txn) = txn {
            send = send.with_transaction_id(txn);
        }
        Ok(send.await?.response.event_id)
    }

    async fn edit(
        &self,
        room: &RoomId,
        event: &EventId,
        message: &Message,
    ) -> Result<(), ChannelError> {
        self.joined(room)?
            .send(edit_content(event, message))
            .await?;
        Ok(())
    }

    async fn react(
        &self,
        room: &RoomId,
        event: &EventId,
        key: &str,
        txn: OwnedTransactionId,
    ) -> Result<OwnedEventId, ChannelError> {
        let content = ReactionEventContent::new(Annotation::new(event.to_owned(), key.to_owned()));
        let sent = self
            .joined(room)?
            .send(content)
            .with_transaction_id(txn)
            .await?;
        Ok(sent.response.event_id)
    }

    async fn redact(&self, room: &RoomId, event: &EventId) -> Result<(), ChannelError> {
        self.joined(room)?.redact(event, None, None).await?;
        Ok(())
    }

    async fn history(
        &self,
        room: &RoomId,
        from: &str,
        to: &str,
    ) -> Result<HistoryPage, ChannelError> {
        let mut options = MessagesOptions::new(Direction::Backward).from(Some(from));
        options.to = Some(to.to_owned());
        options.limit = UInt::from(HISTORY_PAGE);
        let messages = self.joined(room)?.messages(options).await?;
        let events = messages
            .chunk
            .iter()
            .filter_map(|event| inbound::read(event.raw()))
            .collect();
        // A page may be empty and the next one not: the end is where no token comes.
        Ok((events, messages.end))
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn settings(homeserver: &str, user: &str, dir: &Path) -> Settings {
        Settings {
            homeserver: homeserver.into(),
            user: user.into(),
            password: "secret".into(),
            state_dir: dir.into(),
            recovery_key: None,
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("mondenkind-matrix-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[tokio::test]
    async fn the_bot_opens_without_the_homeserver_and_keeps_its_state_to_itself() {
        // Nothing listens there: the homeserver is asked only once the bot runs.
        let dir = temp_dir("open");
        let bot = Bot::open(settings("https://127.0.0.1:1", "@bot:example.org", &dir))
            .await
            .unwrap();
        assert!(!bot.is_connected());
        assert_eq!(bot.me(), None);
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(dir.join("store").is_dir());
        // Not connected, nothing is posted.
        let error = bot
            .room_for(&Recipient::new("@alice:example.org"))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "not connected to the Matrix homeserver");

        // A directory that is there is made ProxyBox's alone.
        drop(bot);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        Bot::open(settings("https://127.0.0.1:1", "@bot:example.org", &dir))
            .await
            .unwrap();
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn what_is_wrong_on_this_machine_keeps_the_bot_from_opening() {
        let dir = temp_dir("user");
        let error = Bot::open(settings("https://127.0.0.1:1", "bot", &dir))
            .await
            .err()
            .unwrap();
        assert!(matches!(error, OpenError::User(_)), "{error}");

        // The state directory cannot be made under a file.
        let file = temp_dir("file");
        fs::write(&file, "").unwrap();
        let error = Bot::open(settings(
            "https://127.0.0.1:1",
            "@bot:example.org",
            &file.join("state"),
        ))
        .await
        .err()
        .unwrap();
        assert!(matches!(error, OpenError::StateDir { .. }), "{error}");
        fs::remove_file(&file).unwrap();
    }

    fn saved(user: &str, homeserver: &str) -> SavedSession {
        SavedSession {
            homeserver: homeserver.into(),
            session: serde_json::from_value(serde_json::json!({
                "user_id": user,
                "device_id": "ABCDEFGHIJ",
                "access_token": "token",
            }))
            .unwrap(),
        }
    }

    #[test]
    fn a_saved_session_is_readable_by_its_owner_alone() {
        let dir = temp_dir("session");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.json");
        save_session(
            &path,
            &saved("@bot:example.org", "https://matrix.example.org"),
        )
        .unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!dir.join("session.tmp").exists());
        let user = UserId::parse("@bot:example.org").unwrap();
        // A slash at the end says the same address.
        let read = read_session(&path, "https://matrix.example.org/", &user)
            .unwrap()
            .unwrap();
        assert_eq!(read.meta.device_id, "ABCDEFGHIJ");
        assert!(
            read_session(&dir.join("none.json"), "https://matrix.example.org", &user)
                .unwrap()
                .is_none()
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_session_of_another_account_or_homeserver_keeps_the_bot_from_opening() {
        let dir = temp_dir("mismatch");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.json");
        save_session(&path, &saved("@old:example.org", "https://127.0.0.1:1")).unwrap();
        let error = Bot::open(settings("https://127.0.0.1:1", "@bot:example.org", &dir))
            .await
            .err()
            .unwrap();
        assert!(
            matches!(
                &error,
                OpenError::Session {
                    source: SessionError::Mismatch { .. },
                    ..
                }
            ),
            "{error}"
        );
        assert!(
            error.to_string().ends_with(
                "the session saved here is @old:example.org's on https://127.0.0.1:1, and the configuration names @bot:example.org on https://127.0.0.1:1; give the bot a state directory of its own, or remove this one to log in afresh"
            ),
            "{error}"
        );

        // Another homeserver, whose token it is not.
        save_session(&path, &saved("@bot:example.org", "https://old.example.org")).unwrap();
        let error = Bot::open(settings("https://127.0.0.1:1", "@bot:example.org", &dir))
            .await
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("https://old.example.org"),
            "{error}"
        );

        // What is not a session at all.
        fs::write(&path, "{}").unwrap();
        let error = Bot::open(settings("https://127.0.0.1:1", "@bot:example.org", &dir))
            .await
            .err()
            .unwrap();
        assert!(
            matches!(
                &error,
                OpenError::Session {
                    source: SessionError::Malformed(_),
                    ..
                }
            ),
            "{error}"
        );

        // The same account on the same homeserver opens.
        save_session(&path, &saved("@bot:example.org", "https://127.0.0.1:1")).unwrap();
        Bot::open(settings("https://127.0.0.1:1", "@bot:example.org", &dir))
            .await
            .unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn why_a_recovery_key_could_not_be_used_holds_nothing_of_it() {
        use matrix_sdk_crypto::secret_storage::SecretStorageKey;
        let key = SecretStorageKey::new();
        let content = key.event_content().clone();
        let failure = |input: &str| {
            let error = SecretStorageKey::from_account_data(input, content.clone()).unwrap_err();
            recovery_failure(&RecoveryError::SecretStorage(
                SecretStorageError::SecretStorageKey(error),
            ))
            .into_owned()
        };
        // The key itself opens it.
        SecretStorageKey::from_account_data(&key.to_base58(), content.clone()).unwrap();
        // Another key, or a passphrase that was never set: not the account's.
        let other = SecretStorageKey::new().to_base58();
        assert_eq!(
            failure(&other),
            "it is not the key, or the passphrase, that the account's secret storage was set up with"
        );
        // A key mistyped, each in a way that is sure to be found before the key is tried: a
        // character Base58 has not, a key cut short, and one whose last byte, its parity, is
        // not what the rest makes it (the prefix, 32 bytes of zeros, and a parity of 0 where it
        // is 0x8a).
        let parity = "EsSz ygLv VP1b xF1C v7kE eBQx MxDP buG5 w25T L3b6 hfyG KkpF";
        assert!(matches!(
            SecretStorageKey::from_account_data(parity, content.clone()),
            Err(DecodeError::Parity(0x00, 0x8a))
        ));
        for input in [
            "EsTc 0OIl aaaa bbbb cccc dddd eeee ffff gggg hhhh iiii jjjj",
            "EsTc aaaa bbbb",
            parity,
        ] {
            let why = failure(input);
            assert_eq!(
                why, "it is not written as a recovery key; copy it again from where it was kept",
                "{input}"
            );
        }
        assert_eq!(
            recovery_failure(&RecoveryError::SecretStorage(
                SecretStorageError::MissingKeyInfo { key_id: None }
            )),
            "the account has no secret storage: recovery was not turned on for it"
        );
    }
}
