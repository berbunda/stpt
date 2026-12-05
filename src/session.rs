//! Sessions of the Server (Unix and Windows; PROTOCOL.md §3.2, §15).
//!
//! The store holds every Session of the Server. A Session owns its processes and
//! their output: one task reads the output, numbers it into the output buffer and
//! hands it to the Attachments, with or without any, so the processes never block on
//! a full PTY or pipe (§15.5). Attachments (terminal Channels, `attachment`) come and
//! go; the Session outlives them. Retention Policy and termination requests end
//! Sessions.

pub(crate) mod broker;
use std::collections::BTreeMap;
use std::future::pending;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

#[cfg(windows)]
use crate::process::{Child, ChildStderr, ChildStdin, ChildStdout, Pid, Signal};
#[cfg(unix)]
use nix::sys::signal::Signal;
#[cfg(unix)]
use nix::unistd::Pid;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep_until, timeout};

use crate::authorized::KeyInfo;
use crate::buffer::{Piece, Replay};
use crate::cbor::Value;
use crate::process::{self, Account, Io, Program};
use crate::pty::{Master, Pty};
use crate::session_output::Service as OutputService;
use crate::session_registry as registry;
use crate::terminal::{Command, Exit, Open, SessionId, Size};
use crate::wire::{Code, Failure, TERMINAL_DATA, TERMINAL_STDERR};

/// Retention Policy and limits (§14.10, §15.6, §15.8, §15.9, §15.11).
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    /// Output still sent after the primary process exited.
    pub exit_grace: Duration,
    /// Time between HUP or TERM and KILL when a Session is terminated.
    pub termination_grace: Duration,
    /// How long an Exited Session waits for its exit status to be delivered.
    pub exited_retention: Duration,
    pub sessions_per_account: usize,
    pub attachments_per_session: usize,
    /// How long output may wait for one Attachment before it is ended.
    pub stall_limit: Duration,
    pub buffer_size: usize,
    /// Most bytes replayed on a fresh attach.
    pub fresh_replay: usize,
}

impl Policy {
    pub const DEFAULT: Self = Self {
        exit_grace: Duration::from_secs(1),
        termination_grace: Duration::from_secs(5),
        exited_retention: Duration::from_secs(24 * 60 * 60),
        sessions_per_account: 64,
        attachments_per_session: 8,
        stall_limit: Duration::from_secs(10),
        buffer_size: 256 * 1024,
        fresh_replay: 16 * 1024,
    };
}

/// Size of one read of output; one TERMINAL_DATA carries at most this much.
const READ_SIZE: usize = 16 * 1024;

/// Longest command shown in the Session list, in bytes (§15.10).
const COMMAND_DISPLAY: usize = 256;

/// Events queued for one Attachment before the output task waits for it.
const EVENT_QUEUE: usize = 8;

/// How often Retention Policy is applied.
const REAPER_TICK: Duration = Duration::from_secs(1);

/// Longest detach timeout applied, in seconds (100 years): the deadline computed from
/// a value of the Client must stay within the range of the clocks (§15.8).
pub(crate) const MAX_DETACH_TIMEOUT: u64 = 100 * 365 * 24 * 60 * 60;

/// How long the PTY keeps the other size during a redraw, so the programs see it.
const REDRAW_PAUSE: Duration = Duration::from_millis(100);

/// After KILL, how long a termination waits for the processes before it is done
/// anyway: a process in an uninterruptible wait must not delay it (§15.6).
const AFTER_KILL: Duration = Duration::from_secs(1);

/// All Sessions of the Server, ordered by ID (§15.10).
pub struct Store {
    pub(crate) broker_lost: watch::Sender<bool>,
    pub history: Option<Arc<crate::history::Service>>,
    sessions: Mutex<BTreeMap<SessionId, Arc<Session>>>,
    registry: registry::Client,
    pub policy: Policy,
}

// Keep the name and Account quota reserved across asynchronous process startup.
struct Reservation<'a> {
    store: &'a Store,
    committed: bool,
    id: SessionId,
}
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self
                .store
                .registry
                .call(registry::REMOVE, Some(self.id), vec![]);
        }
    }
}
impl Reservation<'_> {
    fn commit(mut self, session: Arc<Session>) -> Result<(), Failure> {
        let mut handles = self.store.lock();
        self.store
            .registry
            .call(registry::COMMIT, Some(self.id), vec![])?;
        handles.insert(self.id, session);
        self.committed = true;
        Ok(())
    }
}

impl Store {
    #[cfg(test)]
    pub fn start(policy: Policy) -> Arc<Self> {
        Self::with_history(policy, None)
    }
    /// A new store; applies Retention Policy in a task of the current runtime.
    #[cfg(test)]
    pub fn with_history(
        policy: Policy,
        history: Option<Arc<crate::history::Service>>,
    ) -> Arc<Self> {
        Self::with_registry(
            policy,
            history,
            registry::Client::Local(Arc::new(Mutex::new(registry::Registry::new(policy)))),
        )
    }
    pub fn with_registry(
        policy: Policy,
        history: Option<Arc<crate::history::Service>>,
        registry: registry::Client,
    ) -> Arc<Self> {
        let store = Arc::new(Self {
            broker_lost: watch::channel(false).0,
            history,
            sessions: Mutex::new(BTreeMap::new()),
            registry,
            policy,
        });
        tokio::spawn(Self::reaper(Arc::downgrade(&store)));
        store
    }

    /// Creates a Session for `owner` and starts its program (§15.5). A failure
    /// carries the code to reject the Channel with.
    pub async fn create(
        self: &Arc<Self>,
        owner: &str,
        #[cfg(windows)] expected_sid: &str,
        creator: KeyInfo,
        proof: Value,
        open: &Open,
    ) -> Result<Arc<Session>, Failure> {
        let rejected = |reason: String| Failure::new(Code::ChannelRejected, reason);
        let name = owner.to_owned();
        #[cfg(windows)]
        let sid = expected_sid.to_owned();
        let account = tokio::task::spawn_blocking(move || {
            #[cfg(windows)]
            {
                Account::session(&name, &sid)
            }
            #[cfg(unix)]
            {
                Account::lookup(&name)
            }
        })
        .await
        .map_err(|e| rejected(e.to_string()))?;
        let account = account
            .map_err(|e| rejected(format!("Account lookup: {e}")))?
            .ok_or_else(|| rejected("the Account no longer exists".into()))?;
        #[cfg(windows)]
        if account.sid != expected_sid {
            return Err(rejected("Session account SID changed".into()));
        }

        let id = SessionId::generate();
        self.registry.call(
            registry::RESERVE,
            Some(id),
            vec![
                Value::Text(owner.into()),
                open.name.clone().map_or(Value::Null, Value::Text),
                open.detach_timeout.map_or(Value::Null, Value::Uint),
                proof,
            ],
        )?;
        let reservation = Reservation {
            store: self,
            id,
            committed: false,
        };
        let mut env = Vec::new();

        let retained = OutputService::start(
            &account,
            id,
            self.policy.buffer_size,
            open.size.is_some() && open.term.is_some(),
        )
        .await
        .map_err(|e| rejected(format!("Session output process: {e}")))?;
        let lost = retained.watch_exit();
        let history_endpoint = self.history.as_ref().and_then(|h| {
            crate::history::Endpoint::open(
                h,
                owner,
                id,
                &mut env,
                #[cfg(windows)]
                account.s4u.then_some(account.sid.as_str()),
            )
        });
        let local = crate::session_local::Endpoint::new(
            id,
            &mut env,
            #[cfg(windows)]
            account.s4u.then_some(account.sid.as_str()),
        )
        .map_err(|e| rejected(format!("Session endpoint: {e}")))?;
        let launched = broker::launch(
            &account,
            id,
            open,
            &env,
            self.policy.exit_grace,
            &self.registry,
        )
        .await
        .map_err(|e| rejected(format!("starting the program: {e}")))?;
        let session = Arc::new(Session {
            id,
            owner: owner.to_owned(),
            name: open.name.clone(),
            created: SystemTime::now(),
            creator,
            command: open.command.as_ref().map(display),
            #[cfg(unix)]
            leader: Some(Pid::from_raw(launched.leader as i32)),
            #[cfg(windows)]
            membership: launched.membership,
            account,
            io: launched.control,
            registry: self.registry.clone(),
            policy: self.policy,
            inner: Mutex::new(Inner {
                state: State::Running,

                slots: Vec::new(),
                size: open.size,
            }),
            retained: tokio::sync::Mutex::new(retained),
            reverse_end: watch::channel(false).0,
            first_attach: tokio::sync::Notify::new(),
            terminated: watch::channel(false).0,
        });
        reservation.commit(session.clone())?;
        crate::audit::Context {
            session: Some(id),
            actor: Some(Arc::new((
                owner.to_owned(),
                crate::auth::ed25519_spki(&session.creator.key).fingerprint(),
            ))),
            ..Default::default()
        }
        .event(0, "session", "created", 0);
        tracing::info!(
            account = ?owner,
            session = %id,
            name = ?session.name,
            pty = session.pty(),
            "Session created"
        );
        let watched = Arc::downgrade(&session);
        let registry = Arc::downgrade(self);
        tokio::spawn(async move {
            lost.await;
            if let (Some(s), Some(store)) = (watched.upgrade(), registry.upgrade()) {
                s.terminate(&store, true).await;
            }
        });
        tokio::spawn(
            session
                .clone()
                .run(self.clone(), launched.events, local, history_endpoint),
        );
        Ok(session)
    }

    /// The Session `id` if `owner` owns it; a foreign Session is handled exactly as
    /// an unknown one (§15.2).
    pub fn get(&self, owner: &str, id: SessionId) -> Option<Arc<Session>> {
        let handles = self.lock();
        self.owns(owner, id)
            .then(|| handles.get(&id).cloned())
            .flatten()
    }

    /// The Sessions of `owner`, ordered by ID.
    pub fn list(&self, owner: &str) -> Vec<Arc<Session>> {
        let sessions = self.lock();
        let Ok(Value::Array(ids)) =
            self.registry
                .call(registry::LIST, None, vec![Value::Text(owner.into())])
        else {
            return vec![];
        };
        ids.iter()
            .filter_map(registry::session_id)
            .filter_map(|id| sessions.get(&id).cloned())
            .collect()
    }
    fn owns(&self, owner: &str, id: SessionId) -> bool {
        matches!(
            self.registry
                .call(registry::OWNED, Some(id), vec![Value::Text(owner.into())]),
            Ok(Value::Bool(true))
        )
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<SessionId, Arc<Session>>> {
        self.sessions.lock().expect("store lock")
    }

    pub fn with_owner<T>(&self, owner: &str, id: SessionId, f: impl FnOnce(bool) -> T) -> T {
        let sessions = self.lock();
        f(sessions.contains_key(&id) && self.owns(owner, id))
    }
    fn remove(&self, id: SessionId) {
        let mut sessions = self.lock();
        let _ = self.registry.call(registry::REMOVE, Some(id), vec![]);
        sessions.remove(&id);
        if let Some(h) = &self.history {
            h.remove(id);
        }
    }

    /// Applies Retention Policy and detach timeouts (§15.8).
    async fn reaper(registry: std::sync::Weak<Self>) {
        let mut tick = tokio::time::interval(REAPER_TICK);
        loop {
            tick.tick().await;
            let Some(store) = registry.upgrade() else {
                return;
            };
            let sessions: Vec<Arc<Session>> = store.lock().values().cloned().collect();

            for session in sessions {
                let previous = {
                    let mut inner = session.lock();
                    if !matches!(inner.state, State::Running | State::Exited(_))
                        || matches!(
                            session.registry_call(registry::EXPIRE, vec![]),
                            Ok(Value::Bool(false))
                        )
                    {
                        continue;
                    }
                    session.begin_termination(&mut inner)
                };
                crate::audit::Context {
                    session: Some(session.id),
                    ..Default::default()
                }
                .event(0, "session", "expired", 0);
                tracing::info!(session = %session.id, "Retention Policy ends the Session");
                session.complete_termination(&store, previous, false).await;
            }
        }
    }
}

/// Environment variables taken from the Client (§14.6): the default allowlist.
pub(crate) fn allowed(name: &str) -> bool {
    name == "LANG" || name.starts_with("LC_")
}

/// The command for display (§15.10): an argument vector joined with spaces, at most
/// 256 bytes, cut at a character boundary.
fn display(command: &Command) -> String {
    let mut text = match command {
        Command::Line(line) => line.clone(),
        Command::Argv(argv) => argv.join(" "),
    };
    if text.len() > COMMAND_DISPLAY {
        let mut end = COMMAND_DISPLAY;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// Session state (§3.2); Starting is not visible, as a Session enters the store
/// only once its program runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Running,
    Exited(Exit),
    Terminating,
    Terminated,
}

/// What an Attachment receives from its Session.
#[derive(Debug, Clone)]
pub enum Event {
    Output(Piece),
    Exit(Exit),
}

/// Who is attached, for the Session list (§15.10).
#[derive(Debug, Clone)]
pub struct AttachmentInfo {
    pub codec: crate::channel_data::Codec,
    pub audit: crate::audit::Context,
    #[cfg(target_os = "linux")]
    pub mount: bool,
    pub reverse: Option<Arc<tokio::sync::Semaphore>>,
    pub max_size: u64,
    pub progress: std::time::Duration,
    pub peer_limit: u64,
    pub attached: SystemTime,
    pub key: KeyInfo,
    /// Its Connection, for the current remote address.
    pub connection: quinn::Connection,
}

struct Slot {
    id: u64,
    events: mpsc::Sender<Event>,
    /// Set when the Server ends the Attachment: NO_ERROR for a detach (takeover,
    /// detach request, removal), TIMEOUT for a stall (§14.10).
    end: watch::Sender<Option<Code>>,
    read_only: bool,
    size: Option<Size>,
    info: AttachmentInfo,
}

struct Inner {
    state: State,
    slots: Vec<Slot>,
    /// The size of the PTY.
    size: Option<Size>,
}

pub struct Session {
    pub id: SessionId,
    pub owner: String,
    pub name: Option<String>,
    pub created: SystemTime,
    pub creator: KeyInfo,
    /// The command for display; `None`: the login shell.
    pub command: Option<String>,
    /// The primary process: leader of the Session's process group and, with a PTY,
    /// of its terminal session.
    #[cfg(unix)]
    leader: Option<Pid>,
    #[cfg(windows)]
    membership: crate::windows_session::membership::Membership,
    account: Account,
    io: broker::Control,
    registry: registry::Client,
    policy: Policy,
    inner: Mutex<Inner>,
    retained: tokio::sync::Mutex<OutputService>,
    reverse_end: watch::Sender<bool>,
    first_attach: tokio::sync::Notify,
    terminated: watch::Sender<bool>,
}

/// An Attachment just added to a Session: what its Channel sends first, and where
/// it receives the rest.
pub struct Attachment {
    pub id: u64,
    pub read_only: bool,
    /// Output offset of the first replayed byte (§15.11).
    pub offset: u64,
    pub replay: Vec<Piece>,
    /// The exit status, if the Session has exited already.
    pub exited: Option<Exit>,
    pub events: mpsc::Receiver<Event>,
    pub end: watch::Receiver<Option<Code>>,
    /// Whether output was lost for this Client, so the screen is to be redrawn.
    pub redraw: bool,
    /// The sequence that sets the terminal modes as the programs left them (§15.11).
    pub modes: Vec<u8>,
}

/// How an Attachment wants to attach (§14.6, §15.9, §15.11).
pub struct AttachRequest {
    pub proof: Value,
    pub creator: bool,
    pub replay: Replay,
    pub read_only: bool,
    pub takeover: bool,
    pub size: Option<Size>,
    pub info: AttachmentInfo,
}

/// A snapshot of an Attachment for the Session list.
pub struct AttachmentView {
    pub id: u64,
    pub info: AttachmentInfo,
    pub read_only: bool,
    pub active: bool,
}

impl Session {
    #[cfg(windows)]
    pub(crate) fn owner_sid(&self) -> &str {
        &self.account.sid
    }
    #[cfg(target_os = "linux")]
    pub fn owns_local_process(&self, pid: i32, uid: u32) -> bool {
        pid > 0
            && self.account.uid.as_raw() == uid
            && self
                .leader
                .is_some_and(|leader| nix::unistd::getsid(Some(Pid::from_raw(pid))) == Ok(leader))
    }
    #[cfg(windows)]
    pub async fn owns_local_pid(&self, pid: u32, leader_only: bool) -> bool {
        self.membership.allows(pid, leader_only).await
    }
    #[cfg(not(windows))]
    pub(crate) fn history_pid(&self) -> Option<u32> {
        self.leader.map(|p| p.as_raw() as u32)
    }
    pub fn local_request(
        &self,
        action: crate::session_local::Action,
    ) -> Result<crate::session_local::Reply, String> {
        let result = self.route_local_request(action);
        if result.is_err() {
            crate::audit::Context {
                session: Some(self.id),
                ..Default::default()
            }
            .event(
                crate::audit::reference(),
                "client.route",
                "refused",
                Code::ChannelRejected as u64,
            );
        }
        result
    }
    fn route_local_request(
        &self,
        action: crate::session_local::Action,
    ) -> Result<crate::session_local::Reply, String> {
        let inner = self.lock();
        if inner.state != State::Running {
            return Err("Session is not running".into());
        }
        let routes = self.routed(&inner);
        let live = routes
            .into_iter()
            .filter(|s| s.info.connection.close_reason().is_none());
        if matches!(action, crate::session_local::Action::Attachments) {
            use std::fmt::Write;
            let mut ids = String::new();
            for slot in live {
                writeln!(ids, "{}", slot.id).expect("String write");
            }
            return Ok(crate::session_local::Reply::Ids(ids));
        }
        // Pin the actual Connection under the registry lock. A subsequent check
        // concerns only this tuple, even if a second Client has since attached.
        let live_ids = Value::Array(live.map(|slot| Value::Uint(slot.id)).collect());
        let target = action.target().map_or(Value::Null, Value::Uint);
        let id = match self
            .registry_call(registry::SELECT, vec![target, live_ids])
            .map_err(|e| e.to_string())?
        {
            Value::Uint(id) => id,
            Value::Text(reason) => return Err(reason),
            _ => return Err("invalid Attachment selection".into()),
        };
        let slot = inner
            .slots
            .iter()
            .find(|s| s.id == id)
            .ok_or("selected Attachment ended")?;
        let (info, end) = (slot.info.clone(), slot.end.subscribe());
        drop(inner);
        let connection = &info.connection;
        let registry = self.lock();
        if registry.state != State::Running
            || connection.close_reason().is_some()
            || !registry
                .slots
                .iter()
                .any(|s| s.id == id && s.info.connection.stable_id() == connection.stable_id())
        {
            return Err("selected Attachment ended".into());
        }
        if info.reverse.is_none() {
            return Err(format!(
                "Attachment {id}: client file access was not negotiated"
            ));
        }
        let permit = info
            .reverse
            .as_ref()
            .unwrap()
            .clone()
            .try_acquire_owned()
            .map_err(|_| "Client file Channel limit exceeded")?;
        if matches!(action, crate::session_local::Action::Mount { .. }) {
            #[cfg(target_os = "linux")]
            if info.mount {
                let target = self
                    .io
                    .mounts
                    .clone()
                    .ok_or("Session lacks a private mount namespace")?;
                return crate::reverse::mount_server::dispatch(
                    self.id,
                    id,
                    info,
                    end,
                    self.reverse_end.subscribe(),
                    target,
                    permit,
                );
            }
            return Err("Client directory mount was not negotiated".into());
        }
        crate::reverse::dispatch(
            self.id,
            id,
            info,
            end,
            self.reverse_end.subscribe(),
            action,
            permit,
        )
    }
    pub fn pty(&self) -> bool {
        self.io.pty
    }

    pub fn state(&self) -> State {
        self.lock().state
    }

    pub fn attachments(&self) -> Vec<AttachmentView> {
        let inner = self.lock();
        let active = self
            .registry_call(registry::ACTIVE, vec![])
            .ok()
            .and_then(|v| v.as_uint());
        let views = self.routed(&inner).into_iter().map(|slot| AttachmentView {
            id: slot.id,
            info: slot.info.clone(),
            read_only: slot.read_only,
            active: active == Some(slot.id),
        });
        views.collect()
    }

    /// When Retention Policy or the detach timeout removes the Session, as Unix
    /// time (§15.10).
    pub fn removal(&self) -> Option<SystemTime> {
        let ms = self
            .registry_call(registry::REMAINING, vec![])
            .ok()?
            .as_uint()?;
        SystemTime::now().checked_add(Duration::from_millis(ms))
    }
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("session lock")
    }
    fn registry_call(&self, op: u64, args: Vec<Value>) -> Result<Value, Failure> {
        self.registry.call(op, Some(self.id), args)
    }
    fn routed<'a>(&self, inner: &'a Inner) -> Vec<&'a Slot> {
        let Ok(Value::Array(ids)) = self.registry_call(registry::ROUTES, vec![]) else {
            return vec![];
        };
        ids.iter()
            .filter_map(Value::as_uint)
            .filter_map(|id| inner.slots.iter().find(|s| s.id == id))
            .collect()
    }
    fn targets(&self, inner: &Inner) -> Vec<(u64, mpsc::Sender<Event>)> {
        self.routed(inner)
            .into_iter()
            .map(|s| (s.id, s.events.clone()))
            .collect()
    }
    pub fn writable(&self, id: u64) -> bool {
        self.registry_call(registry::WRITABLE, vec![Value::Uint(id)])
            .is_ok()
    }

    /// Adds an Attachment (§15.9): checks state and limits, ends the others for a
    /// takeover, computes the replay (§15.11) and registers the Attachment in one
    /// step, so live output follows the replay without gap or overlap.
    pub async fn attach(
        &self,
        request: AttachRequest,
        id: SessionId,
        account: &str,
    ) -> Result<Attachment, Failure> {
        // Keep publishing and attaching ordered until the live subscription is installed.
        let retained = self.retained.lock().await;
        let snapshot = retained
            .replay(request.replay, id, account)
            .await
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Failure::new(Code::SessionNotFound, "attach: no such Session")
                } else {
                    Failure::new(Code::InternalError, format!("Session output process: {e}"))
                }
            })?
            .ok_or_else(|| {
                Failure::new(
                    Code::ChannelRejected,
                    "resume offset beyond the end of output",
                )
            })?;
        let offset = snapshot.offset;
        let mut inner = self.lock();
        if !matches!(inner.state, State::Running | State::Exited(_)) {
            return Err(Failure::new(Code::SessionNotFound, "Session is ending"));
        }
        self.registry_call(
            registry::ATTACH,
            vec![
                Value::Text(account.into()),
                Value::Uint(snapshot.attachment),
                Value::Bool(request.read_only),
                Value::Bool(request.takeover),
                request.proof,
                Value::Bool(request.creator),
            ],
        )?;
        if request.takeover {
            for slot in inner.slots.drain(..) {
                let _ = slot.end.send(Some(Code::NoError));
            }
        }
        let lost = match request.replay {
            Replay::Fresh(_) => true,
            Replay::Resume(from) => offset > from,
        };
        let id = snapshot.attachment;
        let (events_tx, events) = mpsc::channel(EVENT_QUEUE);
        let (end_tx, end) = watch::channel(None);
        inner.slots.push(Slot {
            id,
            events: events_tx,
            end: end_tx,
            read_only: request.read_only,
            size: request.size,
            info: request.info,
        });
        if !request.read_only
            && let Some(size) = request.size
        {
            self.apply_size(&mut inner, size);
        }
        let exited = match inner.state {
            State::Exited(exit) => Some(exit),
            _ => None,
        };
        self.first_attach.notify_one();
        Ok(Attachment {
            id,
            read_only: request.read_only,
            offset,
            replay: snapshot.pieces,
            exited,
            events,
            end,
            redraw: lost && exited.is_none() && self.pty(),
            modes: snapshot.modes,
        })
    }

    /// Ends Attachment `id` from the Session's side: its Client detached, its
    /// Connection is gone, or the Server ended it.
    pub fn detach(&self, id: u64) {
        let mut inner = self.lock();
        if let Some(position) = inner.slots.iter().position(|s| s.id == id) {
            inner.slots.remove(position);
        }
        let _ = self.registry_call(registry::DETACH, vec![Value::Uint(id)]);
    }

    /// Ends Attachment `id` as a detach by the Server with `code` (§14.10); false if
    /// there is no such Attachment.
    pub fn end_attachment(&self, id: u64, code: Code) -> bool {
        let mut inner = self.lock();
        let Some(position) = inner.slots.iter().position(|s| s.id == id) else {
            return false;
        };
        let slot = inner.slots.remove(position);
        let _ = slot.end.send(Some(code));
        let _ = self.registry_call(registry::DETACH, vec![Value::Uint(id)]);
        true
    }

    /// Ends every Attachment as a detach by the Server (§15.9).
    pub fn end_all_attachments(&self) {
        let mut inner = self.lock();
        for slot in inner.slots.drain(..) {
            let _ = slot.end.send(Some(Code::NoError));
        }
        let _ = self.registry_call(registry::CLEAR, vec![]);
    }

    fn apply_size(&self, inner: &mut Inner, size: Size) {
        if self.io.pty && inner.size != Some(size) {
            if let Err(e) = self.io.resize(size) {
                tracing::debug!(error = %e, "PTY resize failed");
                return;
            }
            inner.size = Some(size);
        }
    }

    /// Makes Attachment `id` the active one: its size applies (§15.9).
    fn activate(&self, inner: &mut Inner, id: u64) -> bool {
        if self
            .registry_call(registry::ACTIVATE, vec![Value::Uint(id)])
            .is_err()
        {
            return false;
        }
        if let Some(size) = inner.slots.iter().find(|s| s.id == id).and_then(|s| s.size) {
            self.apply_size(inner, size);
        }
        true
    }

    /// Input from Attachment `id`; it becomes the active one.
    pub async fn input(&self, id: u64, data: &[u8]) {
        if !self.activate(&mut self.lock(), id) {
            return;
        }
        let _ = self.io.write(data).await;
    }

    pub async fn close_input(&self) {
        let _ = self.io.eof().await;
    }

    /// The new size of Attachment `id`, which becomes the active one (§14.8, §15.9).
    pub fn resize(&self, id: u64, size: Size) {
        let mut inner = self.lock();
        if let Some(slot) = inner.slots.iter_mut().find(|s| s.id == id) {
            slot.size = Some(size);
        }
        self.activate(&mut inner, id);
    }

    /// Sends a signal with the permissions of the Account: with a PTY to its
    /// foreground process group, else to the group of the command (§14.9).
    pub async fn signal(&self, signal: Signal) {
        self.io.signal(signal, false).await;
    }

    /// Makes full-screen programs redraw the screen for a new Client (§15.11): the
    /// PTY is one row smaller for a moment, as most redraw completely only when the
    /// size really changes; each change sends SIGWINCH to the foreground group.
    pub async fn redraw(&self) {
        if !self.io.pty {
            return;
        };
        let Some(size) = self.lock().size else {
            return;
        };
        let rows = if size.rows > 1 {
            size.rows - 1
        } else {
            size.rows + 1
        };
        if let Err(e) = self.io.resize(Size { rows, ..size }) {
            tracing::debug!(error = %e, "PTY resize failed");
            return;
        }
        tokio::time::sleep(REDRAW_PAUSE).await;
        // Unless an Attachment set another size meanwhile.
        let inner = self.lock();
        if inner.size == Some(size)
            && let Err(e) = self.io.resize(size)
        {
            tracing::debug!(error = %e, "PTY resize failed");
        }
    }

    /// The Client of an Attachment confirmed the exit status (its FIN after
    /// TERMINAL_EXIT): an Exited Session becomes Terminated (§15.7).
    pub fn exit_delivered(&self, store: &Store) {
        let mut inner = self.lock();
        if let State::Exited(_) = inner.state {
            inner.state = State::Terminated;
            drop(inner);
            self.finish(store, "exit status delivered");
        }
    }

    /// Terminates the Session (§15.6) and returns once it is Terminated: an Exited
    /// one at once; a Running one after its processes ended (HUP to the groups of its
    /// terminal session, or TERM to its process group; KILL after the grace period or
    /// at once with `force`).
    pub async fn terminate(self: &Arc<Self>, store: &Arc<Store>, force: bool) {
        let mut terminated = self.terminated.subscribe();
        let previous = self.begin_termination(&mut self.lock());
        self.complete_termination(store, previous, force).await;
        let _ = terminated.wait_for(|t| *t).await;
    }

    fn begin_termination(&self, inner: &mut Inner) -> State {
        let previous = inner.state;
        let _ = self.registry_call(registry::END, vec![]);
        match previous {
            State::Running => {
                inner.state = State::Terminating;
                self.reverse_end.send_replace(true);
            }
            State::Exited(_) => {
                inner.state = State::Terminated;
                for slot in inner.slots.drain(..) {
                    let _ = slot.end.send(Some(Code::NoError));
                }
            }
            State::Terminating | State::Terminated => {}
        }
        previous
    }

    async fn complete_termination(
        self: &Arc<Self>,
        store: &Arc<Store>,
        previous: State,
        force: bool,
    ) {
        match previous {
            State::Exited(_) => self.finish(store, "removed"),
            State::Running => {
                // Runs on even if the requester goes away.
                tokio::spawn(self.clone().escalate(store.clone(), force));
            }
            State::Terminating if force => self.signal_all(Signal::SIGKILL).await,
            State::Terminating | State::Terminated => {}
        }
    }

    async fn escalate(self: Arc<Self>, store: Arc<Store>, force: bool) {
        let mut terminated = self.terminated.subscribe();
        if !force {
            let first = if self.pty() {
                Signal::SIGHUP
            } else {
                Signal::SIGTERM
            };
            self.signal_all(first).await;
            let grace = self.policy.termination_grace;
            if timeout(grace, terminated.wait_for(|t| *t)).await.is_ok() {
                return;
            }
        }
        self.signal_all(Signal::SIGKILL).await;
        if timeout(AFTER_KILL, terminated.wait_for(|t| *t))
            .await
            .is_err()
        {
            tracing::warn!(session = %self.id, "processes did not end after KILL");
            self.lock().state = State::Terminated;
            self.finish(&store, "terminated, processes left");
        }
    }

    /// Signals every process group of the Session: with a PTY all groups of its
    /// terminal session, else the group of the command.
    async fn signal_all(&self, signal: Signal) {
        self.io.signal(signal, true).await;
    }

    /// The Session is Terminated: it leaves the store, and with its last reference
    /// its PTY is closed (§15.7).
    fn finish(&self, store: &Store, how: &str) {
        store.remove(self.id);
        self.terminated.send_replace(true);
        crate::audit::Context {
            session: Some(self.id),
            ..Default::default()
        }
        .event(0, "session", "removed", 0);
        tracing::info!(session = %self.id, how, "Session ended");
    }

    /// Reads the output until the program has exited, then makes the Session
    /// Exited, or Terminated if it was being terminated.
    async fn run(
        self: Arc<Self>,
        store: Arc<Store>,
        mut events: broker::Events,
        local: crate::session_local::Endpoint,
        history_endpoint: Option<crate::history::Endpoint>,
    ) {
        let exit = {
            let reporter = async {
                if let Some(ep) = history_endpoint {
                    ep.serve(&self).await;
                }
                std::future::pending::<()>().await
            };
            let pump = self.pump(&mut events);
            tokio::pin!(pump);
            let service = async {
                self.first_attach.notified().await;
                if let Err(error) = local.serve(&self).await {
                    tracing::warn!(%error,"Session command endpoint stopped");
                }
                std::future::pending::<()>().await
            };
            // Pin the producer identity before the pump can reap its process.
            tokio::select! {biased; ()=reporter=>unreachable!(), exit=&mut pump=>exit, ()=service=>unreachable!()}
        };
        let exit = match exit {
            Ok(exit) => exit,
            Err(error) => {
                tracing::error!(session = %self.id, %error, "Session OS broker lost");
                store.broker_lost.send_replace(true);
                return;
            }
        };
        let (targets, terminated) = {
            let mut inner = self.lock();
            self.reverse_end.send_replace(true);
            let terminated = match inner.state {
                State::Running => {
                    inner.state = State::Exited(exit);
                    let _ = self.registry_call(registry::EXIT, vec![]);
                    false
                }
                State::Terminating => {
                    inner.state = State::Terminated;
                    true
                }
                // Removed already: nobody is told any more.
                State::Exited(_) | State::Terminated => return,
            };
            (self.targets(&inner), terminated)
        };
        crate::audit::Context {
            session: Some(self.id),
            ..Default::default()
        }
        .event(0, "process", "exited", 0);
        tracing::info!(session = %self.id, ?exit, "program exited");
        self.deliver(targets, Event::Exit(exit)).await;
        if terminated {
            self.finish(&store, "terminated");
        }
    }

    /// Sends output until its end, or until the grace period after the program
    /// exited has passed (§14.10).
    async fn pump(&self, events: &mut broker::Events) -> std::io::Result<Exit> {
        loop {
            match events.next().await? {
                Event::Output(piece) => {
                    if self.publish(piece).await.is_err() {
                        self.signal_all(Signal::SIGKILL).await;
                    }
                }
                Event::Exit(exit) => return Ok(exit),
            }
        }
    }

    /// Numbers a piece of output into the buffer and hands it to every Attachment.
    async fn publish(&self, piece: Piece) -> std::io::Result<()> {
        let targets = {
            let retained = self.retained.lock().await;
            retained.push(piece.clone()).await?;
            crate::audit::recording::output(&self.owner, self.id, self.pty(), &piece);
            self.targets(&self.lock())
        };
        self.deliver(targets, Event::Output(piece)).await;
        Ok(())
    }

    /// Hands `event` to the Attachments, at the pace of the slowest; one that takes
    /// longer than the stall limit is ended with TIMEOUT (§15.9).
    async fn deliver(&self, targets: Vec<(u64, mpsc::Sender<Event>)>, event: Event) {
        for (id, events) in targets {
            let sent = timeout(self.policy.stall_limit, events.send(event.clone())).await;
            if sent.is_err() && self.end_attachment(id, Code::Timeout) {
                tracing::info!(session = %self.id, attachment = id, "Attachment stalled");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reaper_releases_registry_after_server_shutdown() {
        let store = Store::start(Policy::DEFAULT);
        let registry = Arc::downgrade(&store);
        tokio::task::yield_now().await;
        drop(store);
        assert!(registry.upgrade().is_none());
    }

    #[test]
    fn command_display_is_cut_at_a_character_boundary() {
        let argv = Command::Argv(vec!["ls".into(), "-l".into()]);
        assert_eq!(display(&argv), "ls -l");
        let long = Command::Line("ж".repeat(200));
        let shown = display(&long);
        assert_eq!(shown.len(), 256);
        assert!(shown.chars().all(|c| c == 'ж'));
        let odd = Command::Line(format!("a{}", "ж".repeat(200)));
        assert_eq!(display(&odd).len(), 255);
    }
}
