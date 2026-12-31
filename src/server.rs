//! Server role: `stpt server`.

#[cfg(target_os = "linux")]
pub(crate) mod launcher;
#[cfg(target_os = "linux")]
mod sandbox;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use quinn::{Connection, Endpoint, Incoming};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout, timeout_at};

use crate::auth::{self, AuthRequest};
use crate::authorization_service::{Grant, Service};
#[cfg(test)]
use crate::authorized::Authorizer;
use crate::authorized::{KeyInfo, Right};
use crate::cli::Common;
use crate::config::{self, ServerConfig};
use crate::control::{self, Sender, State};
use crate::error::Error;
use crate::hello::{ClientHello, ServerHello};
use crate::identity::ServerKey;
use crate::logging::{self, Role};
use crate::quic;
use crate::session::{Policy, Store};

use crate::wire::{self, Code, DEFAULT_MESSAGE_LIMIT, Failure, StreamError};

/// Native Unix PTY and Windows ConPTY backends provide Server mode.
pub const AVAILABLE: bool = cfg!(any(unix, windows));

/// Failed authentication attempts per Connection (§13.4).
const MAX_FAILED_ATTEMPTS: u32 = 6;

/// Concurrent Channels per Connection besides the control Channel (§14.5).
const MAX_CHANNELS: u32 = 10;

/// Deadlines of a Connection (§13.3).
#[derive(Debug, Clone, Copy)]
pub struct Deadlines {
    /// CLIENT_HELLO received after the TLS handshake.
    pub hello: Duration,
    /// Connection Authenticated after it became Established.
    pub auth: Duration,
    /// A failed attempt is answered no earlier than this after its AUTH_REQUEST, so
    /// the response time does not depend on the reason of the failure (§12.4).
    pub failure_delay: Duration,
}

impl Deadlines {
    pub const DEFAULT: Self = Self {
        hello: Duration::from_secs(10),
        auth: Duration::from_secs(60),
        failure_delay: Duration::from_millis(300),
    };
}

impl Default for Deadlines {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// What the Connections of a Server share.
pub struct Shared {
    pub forwarding: crate::forwarding::Config,
    pub forward_budget: Arc<crate::forwarding::runtime::Global>,
    pub file_workers: crate::files::WorkerPool,
    pub file_resume: Arc<crate::file_resume::Store>,
    pub max_file_size: u64,
    pub file_timeout: Duration,
    pub max_file_channels: u32,
    pub deadlines: Deadlines,
    pub authorizer: Service,
    pub store: Arc<Store>,
}

/// Runs the Server; with `print_fingerprint` only prints the fingerprint of its key.
pub fn run(
    listen: Option<SocketAddr>,
    print_fingerprint: bool,
    common: &Common,
) -> Result<ExitCode, Error> {
    if !AVAILABLE {
        return Err(Error::ServerUnavailable);
    }
    let (config, path) = config::load_server(common.config.as_deref())?;
    logging::init(
        Role::Server,
        logging::level(Role::Server, common.verbose, common.quiet, config.log_level),
    );
    config::log_source(path.as_deref());

    let supervised = config.restartable_transport;
    if config.transport_account.is_some() && !supervised {
        return Err(Error::Certificate(std::io::Error::other(
            "transport_account requires restartable_transport",
        )));
    }
    if print_fingerprint {
        let key = transport_key(&config, false)?;
        println!("{}", key.public_key().fingerprint());
        return Ok(ExitCode::SUCCESS);
    }
    let listen = listen_address(listen, &config)?;
    #[cfg(target_os = "linux")]
    let (listener, _factory) = {
        let address = listen;
        let listener = if supervised {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(Error::Certificate)?
                .block_on(crate::listener_broker::open(address))
        } else {
            quic::bind_udp(address, false)
        }
        .map_err(|source| quic::Error::Bind {
            addr: address,
            source,
        })?;
        // Cache the namespace probe before the Server loses mount privileges.
        crate::fuse_mount::available();
        let factory = launcher::start().map_err(Error::Certificate)?;
        sandbox::install(supervised, !config.forwarding.accounts.is_empty())
            .map_err(Error::Certificate)?;
        (listener, factory)
    };
    let key = if supervised {
        None
    } else {
        Some(transport_key(&config, false)?)
    };
    let keys_dir = config
        .authorized_keys
        .clone()
        .unwrap_or_else(|| config::server_directory().join("authorized_keys"));
    tracing::info!(path = %keys_dir.display(), "authorized keys directory");
    let policy = Policy {
        exit_grace: config.exit_grace.unwrap_or(Policy::DEFAULT.exit_grace),
        ..Policy::DEFAULT
    };

    if (config.recording.is_some() || config.history.is_some()) && config.audit.is_none() {
        return Err(Error::Audit(std::io::Error::other(
            "content capture requires the policy event journal [audit]",
        )));
    }
    if let Some(audit) = config.audit {
        crate::audit::start(audit).map_err(Error::Audit)?;
    }
    let recorder = if config.recording.is_some() {
        Some(
            crate::audit::recording::start(path.as_deref().unwrap().to_owned())
                .map_err(Error::Audit)?,
        )
    } else {
        None
    };
    let history = if config.history.is_some() {
        Some(crate::history::Service::start(path.as_ref().unwrap().clone()).map_err(Error::Audit)?)
    } else {
        None
    };
    let result = quic::runtime()?.block_on(async {
        let authorizer = Service::start(
            &keys_dir,
            path.as_deref(),
            config.authorization_account.as_deref(),
        )
        .await
        .map_err(Error::Certificate)?;
        #[cfg(target_os = "linux")]
        launcher::pin(&authorizer.broker_key).map_err(Error::Certificate)?;
        let shared = Arc::new(Shared {
            forwarding: config.forwarding.clone(),
            forward_budget: Default::default(),
            file_workers: crate::files::WorkerPool::new(
                config
                    .max_file_channels
                    .unwrap_or(crate::files::DEFAULT_SERVER_CAP),
            ),
            file_resume: Default::default(),
            max_file_size: config
                .max_file_size
                .unwrap_or(crate::file_protocol::DEFAULT_MAX_SIZE),
            file_timeout: Duration::from_secs(config.file_timeout.unwrap_or(60)),
            max_file_channels: config
                .max_file_channels
                .unwrap_or(crate::files::DEFAULT_SERVER_CAP),
            deadlines: Deadlines::DEFAULT,
            store: Store::with_registry(
                policy,
                history,
                crate::session_registry::Client::Remote(authorizer.clone()),
            ),
            authorizer,
        });
        let expiry = {
            let store = shared.file_resume.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    store.expire();
                }
            })
        };
        let signal = stop_signal().map_err(Error::Signals)?;
        let mut broker_lost = shared.store.broker_lost.subscribe();
        let mut authority_lost = false;
        let stop = async {
            tokio::select! {
                _ = broker_lost.wait_for(|lost| *lost) => ("Session OS broker lost", Code::InternalError),
                () = shared.authorizer.lost() => {
                    tracing::error!("authorization service lost");
                    authority_lost = true;
                    ("authorization service lost", Code::InternalError)
                }
                signal = signal => (signal, Code::ServerShutdown),
            }
        };
        let reload = tokio::spawn(reload_certificates(shared.clone()));
        if supervised{
            #[cfg(windows)]
            let listener = quic::bind_udp(listen, true).map_err(|source| quic::Error::Bind { addr: listen, source })?;
            #[cfg(all(unix, not(target_os = "linux")))]
            let listener = crate::listener_broker::open(listen).await.map_err(|source| quic::Error::Bind { addr: listen, source })?;
            crate::transport_process::supervise(listener,path.as_deref(),config.transport_account.as_deref(),shared.clone(),stop).await.map_err(Error::Certificate)?;
        }else{
            #[cfg(target_os="linux")]
            let endpoint=quic::listen_on(listen,listener,key.as_ref().unwrap(),config.transport_profile)?;
            #[cfg(not(target_os="linux"))]
            let endpoint=quic::listen_profile(listen,key.as_ref().unwrap(),config.transport_profile)?;
            let local=endpoint.local_addr().map_err(|source|quic::Error::Bind{addr:listen,source})?;
            tracing::info!(listen=%local,"listening");
            #[cfg(windows)]
            crate::windows_service::ready();
            tokio::select!{()=serve(endpoint.clone(),shared.clone())=>{}, (signal,code)=stop=>shut_down(&endpoint,signal,code).await}
        }
        {
            reload.abort();
            expiry.abort();
            shared.file_resume.clear();
        }
        if timeout(
            Duration::from_secs(3),
            shared
                .file_workers
                .global()
                .acquire_many_owned(crate::files::GLOBAL_WORKER_CAP),
        )
        .await
        .is_err()
        {
            tracing::warn!(
                "file workers did not finish shutdown cleanup; private staging may remain"
            );
        }
        Ok(if authority_lost || *shared.store.broker_lost.borrow() {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        })
    });
    drop(recorder);
    crate::audit::stop();
    result
}

/// A single reader builds a complete generation off the async I/O threads.
async fn reload_certificates(shared: Arc<Shared>) {
    let mut last_error = None;
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        match shared.authorizer.reload().await {
            Ok(changed) => {
                if changed || last_error.is_some() {
                    tracing::info!("certificate policy loaded");
                }
                last_error = None;
            }
            Err(e) => {
                let reason = e.to_string();
                if last_error.as_ref() != Some(&reason) {
                    tracing::warn!(%reason, "certificate policy reload failed; retaining last generation");
                    last_error = Some(reason);
                }
            }
        }
    }
}

/// Longest wait for the Clients to learn of the shutdown.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(3);

/// Waits for TERM (systemd stopping the service) or INT (Ctrl+C in the foreground);
/// returns the name of the signal. Set up before the Server listens.
#[cfg(unix)]
fn stop_signal() -> std::io::Result<impl Future<Output = &'static str>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = term.recv() => "TERM",
            _ = int.recv() => "INT",
        }
    })
}

/// Console termination events are handled within the OS shutdown deadline.
#[cfg(windows)]
fn stop_signal() -> std::io::Result<impl Future<Output = &'static str>> {
    let console = if crate::windows_service::active() {
        None
    } else {
        Some((
            crate::console::termination()?,
            tokio::signal::windows::ctrl_c()?,
        ))
    };
    Ok(async move {
        let Some((terminating, mut interrupt)) = console else {
            return crate::windows_service::stop().await;
        };
        tokio::select! {signal=terminating=>signal,_=interrupt.recv()=>"INT"}
    })
}

/// Use INTERNAL_ERROR on service loss and SERVER_SHUTDOWN for signals. Wait until the
/// Clients are told. The Sessions end with the process: their PTYs are closed, so
/// Unix processes receive SIGHUP; Windows Jobs terminate their process trees.
async fn shut_down(endpoint: &Endpoint, signal: &str, code: Code) {
    tracing::info!(signal, "shutting down");
    endpoint.close(code.varint(), b"");
    let _ = timeout(SHUTDOWN_WAIT, endpoint.wait_idle()).await;
}

async fn serve(endpoint: Endpoint, shared: Arc<Shared>) {
    let limits = crate::preauth::Limits::default();
    while let Some((incoming, slot)) = limits.next(&endpoint).await {
        tokio::spawn(connection(incoming, shared.clone(), slot));
    }
}

/// One Connection: TLS handshake, HELLO, user authentication, then the
/// Authenticated Connection. Every rejection is logged with its exact reason; the
/// Client gets the code only.
async fn connection(incoming: Incoming, shared: Arc<Shared>, slot: crate::preauth::Permit) {
    let audit = crate::audit::Context {
        connection: Some(crate::audit::reference()),
        ..Default::default()
    };
    let remote = incoming.remote_address();
    let handshake_deadline = slot.deadline(crate::preauth::HANDSHAKE_IDLE);
    let connection = match timeout_at(handshake_deadline, quic::accept(incoming)).await {
        Ok(Ok(connection)) => connection,
        result => {
            let timeout = matches!(
                result,
                Err(_)
                    | Ok(Err(quic::Error::Connection(
                        quinn::ConnectionError::TimedOut
                    )))
            );
            audit.event(
                0,
                "handshake",
                if timeout { "timeout" } else { "failed" },
                if timeout {
                    Code::Timeout
                } else {
                    Code::ProtocolViolation
                } as u64,
            );
            tracing::info!(%remote, "handshake failed");
            return;
        }
    };
    tracing::debug!(%remote, "TLS handshake completed");
    established(connection, shared, audit, Some(slot)).await;
}

pub(crate) async fn established(
    connection: Connection,
    shared: Arc<Shared>,
    mut audit: crate::audit::Context,
    slot: Option<crate::preauth::Permit>,
) {
    let Err(end) = serve_connection(&connection, &shared, &mut audit, slot).await;
    let reason = match &end {
        End::Lost(quinn::ConnectionError::TimedOut) => Code::Timeout as u64,
        End::Lost(_) => 0,
        End::Close(f) => f.code as u64,
    };
    audit.event(0, "connection", "closed", reason);
    match end {
        // The current address: the Connection may have migrated since the handshake.
        End::Lost(_) => {
            let remote = crate::transport_process::remote(&connection);
            tracing::info!(%remote, "Connection closed");
        }
        End::Close(failure) => {
            connection.close(failure.code.varint(), b"");
            tracing::info!(
                remote = %crate::transport_process::remote(&connection),
                code = failure.code.name(),
                "Connection closed by the Server"
            );
        }
    }
}

/// How a Connection ends on the Server.
enum End {
    /// Closed by the Client or lost.
    Lost(quinn::ConnectionError),
    /// The Server closes it.
    Close(Failure),
}

impl From<Failure> for End {
    fn from(failure: Failure) -> Self {
        Self::Close(failure)
    }
}

impl From<StreamError> for End {
    fn from(error: StreamError) -> Self {
        match error {
            StreamError::Lost(reason) => Self::Lost(reason),
            other => Self::Close(control_failure(other)),
        }
    }
}

fn stage_deadline(
    connection: &Connection,
    slot: &mut Option<crate::preauth::Permit>,
    stage: crate::preauth::Stage,
    maximum_idle: Duration,
) -> Result<Instant, End> {
    if let Some(slot) = slot {
        if !slot.advance(stage) {
            return Err(Failure::new(Code::LimitExceeded, "pre-authentication stage limit").into());
        }
        return Ok(slot.deadline(maximum_idle));
    }
    if let Some(absolute) = crate::transport_process::preauth_stage(connection, stage) {
        return Ok((Instant::now() + maximum_idle).min(absolute));
    }
    // In-process test peers enter through `established` without a public permit.
    Ok(Instant::now() + maximum_idle)
}

async fn negotiate(
    connection: &Connection,
    shared: &Shared,
    deadline: Instant,
) -> Result<(quinn::SendStream, quinn::RecvStream, ServerHello, u64), End> {
    let deadlines = shared.deadlines;
    let (mut send, recv, message) = timeout_at(deadline, async {
        let (send, mut recv) = connection.accept_bi().await.map_err(StreamError::Lost)?;
        // §8.1: control messages go before Channel data.
        let _ = send.set_priority(control::CONTROL_PRIORITY);
        let message = control_message(&mut recv, State::Handshaking).await?;
        Ok::<_, End>((send, recv, message))
    })
    .await
    .map_err(|_| {
        Failure::new(
            Code::Timeout,
            format!("no CLIENT_HELLO within {} s", deadlines.hello.as_secs_f32()),
        )
    })??;
    let hello = ClientHello::from_message(&message)?;
    let mut answer = ServerHello::answer_with_files(&hello, shared.max_file_channels)?;
    if shared.authorizer.offers_ca() {
        answer.auth_methods.push(auth::CERTIFICATE);
    }
    if !shared.forwarding.accounts.is_empty()
        && let Some(offer) = crate::forwarding::selected(&hello.capabilities)
    {
        let mut selected = offer;
        selected.rules = selected.rules.min(8);
        selected.flows = selected.flows.min(64);
        selected.modes.retain(|m| {
            shared
                .forwarding
                .accounts
                .values()
                .any(|p| p.modes().contains(m))
        });
        if !selected.modes.is_empty() {
            answer
                .capabilities
                .push((crate::forwarding::CAP, selected.value()));
        }
    }
    #[cfg(target_os = "linux")]
    let answer = {
        let mut answer = answer;
        if crate::hello::mount(&hello.capabilities) && crate::fuse_mount::available() {
            answer.capabilities.push((3, crate::cbor::Value::Uint(1)));
        }
        answer
    };
    let peer_limit = hello.limits.max_message;
    timeout_at(
        deadline,
        wire::write_message(&mut send, &answer.to_message(), peer_limit),
    )
    .await
    .map_err(|_| Failure::new(Code::Timeout, "CLIENT_HELLO response deadline"))??;
    Ok((send, recv, answer, peer_limit))
}

/// Runs a Connection until it ends.
async fn serve_connection(
    connection: &Connection,
    shared: &Arc<Shared>,
    audit: &mut crate::audit::Context,
    mut slot: Option<crate::preauth::Permit>,
) -> Result<Infallible, End> {
    let deadlines = shared.deadlines;
    let hello_operation = crate::audit::reference();
    let hello_deadline = stage_deadline(
        connection,
        &mut slot,
        crate::preauth::Stage::Hello,
        deadlines.hello,
    )?;
    let (mut send, mut recv, answer, peer_limit) = negotiate(connection, shared, hello_deadline)
        .await
        .inspect_err(|end| {
            let code = match end {
                End::Close(f) => f.code,
                End::Lost(quinn::ConnectionError::TimedOut) => Code::Timeout,
                End::Lost(_) => Code::ChannelRejected,
            };
            audit.event(
                hello_operation,
                "handshake",
                if code == Code::Timeout {
                    "timeout"
                } else {
                    "failed"
                },
                code as u64,
            );
        })?;
    audit.event(hello_operation, "connection", "established", 0);
    tracing::info!(remote = %crate::transport_process::remote(connection),version = format_args!("{:#x}",answer.version),"Connection established");
    let control = Control {
        connection,
        send: &mut send,
        recv: &mut recv,
        peer_limit,
    };
    let auth_deadline = stage_deadline(
        connection,
        &mut slot,
        crate::preauth::Stage::Authentication,
        deadlines.auth.min(crate::preauth::AUTH_IDLE),
    )?;
    let (key, account, rights) =
        authenticate(control, shared, &answer.auth_methods, auth_deadline, audit).await?;
    #[cfg(any(target_os = "linux", windows))]
    let worker = timeout_at(auth_deadline, crate::connection_worker::Worker::start())
        .await
        .map_err(|_| authentication_timeout())?
        .inspect_err(|e| tracing::warn!(reason=%e,"Connection worker admission failed"))?;
    #[cfg(any(target_os = "linux", windows))]
    let parser = worker.bind(connection.clone());
    let client_files = timeout_at(
        auth_deadline,
        rights.permits(connection, Right::ClientFiles, &account),
    )
    .await
    .map_err(|_| authentication_timeout())??;
    timeout_at(
        auth_deadline,
        wire::write_message(&mut send, &auth::result_message(true), peer_limit),
    )
    .await
    .map_err(|_| authentication_timeout())??;
    rights.monitor(connection.clone());
    tracing::info!(
        remote = %crate::transport_process::remote(connection),
        account = ?account,
        key = %crate::identity::Fingerprint(key.key),
        label = ?key.label,
        "Connection authenticated"
    );
    // §8.2, §14.5: Channels become available.
    let forwarding_streams =
        crate::forwarding::selected(&answer.capabilities).map_or(0, |s| (s.rules + s.flows) as u32);
    drop(slot);
    crate::transport_process::credit(connection, 1 + MAX_CHANNELS + forwarding_streams);
    let codec = crate::channel_data::Codec {
        #[cfg(any(target_os = "linux", windows))]
        worker: Some(parser.clone()),
    };
    let context = ChannelContext {
        cover: crate::cover::selected(&answer.capabilities),
        codec: codec.clone(),
        #[cfg(any(target_os = "linux", windows))]
        parser: parser.clone(),
        rights: rights.clone(),
        audit: audit.clone(),
        ordinary: Arc::new(tokio::sync::Semaphore::new(MAX_CHANNELS as usize)),
        forwarding: crate::forwarding::selected(&answer.capabilities).map(|selection| {
            let mut state = crate::forwarding::runtime::State::new(
                connection.clone(),
                peer_limit,
                selection,
                Some(account.clone()),
                Some(
                    shared
                        .forwarding
                        .accounts
                        .get(&account)
                        .cloned()
                        .unwrap_or_default(),
                ),
                shared.forward_budget.clone(),
            );
            let settings = Arc::get_mut(&mut state).unwrap();
            settings.audit = audit.clone();
            settings.codec = codec.clone();
            state
        }),
        #[cfg(target_os = "linux")]
        mount: client_files && crate::hello::mount(&answer.capabilities),
        reverse: crate::hello::reverse_limit(&answer.capabilities)
            .filter(|_| client_files)
            .map(|_| std::sync::Arc::new(tokio::sync::Semaphore::new(1))),
        file_workers: shared.file_workers.clone(),
        file_resume: shared.file_resume.clone(),
        max_file_size: shared.max_file_size,
        file_timeout: shared.file_timeout,
        files: crate::files::selected(&answer.capabilities)
            .map(|max| crate::files::Budget::new(max as u32)),
        account: account.clone(),
        key,
        peer_limit,
        store: shared.store.clone(),
    };
    tokio::spawn(accept_channels(connection.clone(), context));

    // §8.4: requests run concurrently; their results go out in the order they are
    // ready, through one writer of the control stream.
    enum Reply {
        Ordinary(wire::Message),
        History(crate::history::Page),
    }
    let (results, mut ready) = mpsc::channel::<(Option<u64>, Reply)>(MAX_OUTSTANDING);
    let outstanding = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    let completed = outstanding.clone();
    let writer_connection = connection.clone();
    tokio::spawn(async move {
        while let Some((id, result)) = ready.recv().await {
            let sent = match result {
                Reply::Ordinary(m) => wire::write_message(&mut send, &m, peer_limit).await,
                Reply::History(page) => page.write(&mut send).await,
            };
            if sent.is_err() {
                return;
            }
            if let Some(id) = id {
                completed.lock().unwrap().remove(&id);
            }
        }
        // Kept until the Connection ends: dropping it would end the control stream.
        writer_connection.closed().await;
    });
    let context = Arc::new(crate::requests::Context {
        audit: audit.clone(),
        store: shared.store.clone(),
        account: account.clone(),
        peer_limit,
    });
    let history_selected = crate::history::selected(&answer.capabilities);
    loop {
        #[cfg(any(target_os = "linux", windows))]
        let message = parser
            .read(&mut recv, crate::connection_worker::Operation::Control)
            .await?
            .ok_or_else(|| Failure::violation("control stream ended"))?;
        #[cfg(not(any(target_os = "linux", windows)))]
        let message = read_control(&mut recv).await?;
        let check = control::check_request(message.kind, history_selected);
        if let Err(f) = check {
            if message.kind == wire::SESSION_HISTORY {
                audit.event(
                    crate::audit::reference(),
                    "history.read",
                    "refused",
                    f.code as u64,
                );
            }
            return Err(f.into());
        }
        debug_assert!(control::is_request(message.kind));
        let id = control::request_id(&message)?;
        let request = crate::requests::parse(&message)?;
        let admitted = {
            let mut outstanding = outstanding.lock().unwrap();
            if outstanding.contains(&id) {
                return Err(Failure::violation(format!("request ID {id} in use")).into());
            }
            outstanding.len() < MAX_OUTSTANDING && outstanding.insert(id)
        };
        let (right, event) = match &request {
            crate::requests::Request::History { .. } => (Right::History, "history.read"),
            crate::requests::Request::List { .. } => (Right::List, "session.list"),
            crate::requests::Request::Terminate { .. } => (Right::Manage, "session.terminate"),
            crate::requests::Request::Detach { .. } => (Right::Manage, "session.detach"),
        };
        let refusal = if !admitted {
            Some(Code::LimitExceeded)
        } else if !rights.permits(connection, right, &context.account).await? {
            Some(Code::ChannelRejected)
        } else {
            None
        };
        if let Some(code) = refusal {
            audit.event(crate::audit::reference(), event, "refused", code as u64);
            let _ = results
                .send((
                    admitted.then_some(id),
                    Reply::Ordinary(control::request_result(id, code)),
                ))
                .await;
            continue;
        }
        tracing::debug!(remote = %crate::transport_process::remote(connection), kind = message.kind, id, "request");
        let results = results.clone();
        let context = context.clone();
        tokio::spawn(async move {
            let result = match request {
                crate::requests::Request::History { session, after } => Reply::History(
                    crate::history::Page::prepare(id, session, after, &context).await,
                ),
                other => Reply::Ordinary(crate::requests::handle(id, other, &context).await),
            };
            let _ = results.send((Some(id), result)).await;
        });
    }
}

/// Requests of a Connection without a result yet (§8.4).
const MAX_OUTSTANDING: usize = 16;

/// The control stream of an Established Connection.
struct Control<'a> {
    connection: &'a Connection,
    send: &'a mut quinn::SendStream,
    recv: &'a mut quinn::RecvStream,
    peer_limit: u64,
}

fn authentication_timeout() -> Failure {
    Failure::new(Code::Timeout, "pre-authentication deadline")
}

/// User authentication (§12) until `deadline`: AUTH_REQUEST after AUTH_REQUEST, each
/// decided by the Authorizer; failures are answered after the failure delay, and the
/// last allowed failure closes the Connection with AUTH_FAILED.
async fn authenticate(
    control: Control<'_>,
    shared: &Arc<Shared>,
    offered: &[u64],
    deadline: Instant,
    audit: &mut crate::audit::Context,
) -> Result<(KeyInfo, String, Grant), End> {
    let deadlines = shared.deadlines;
    let remote = crate::transport_process::remote(control.connection);
    let exporter = crate::transport_process::binding(control.connection)?;
    let mut failures = 0;
    loop {
        let message = timeout_at(deadline, control_message(control.recv, State::Established))
            .await
            .map_err(|_| {
                audit.event(0, "authentication", "timeout", Code::Timeout as u64);
                authentication_timeout()
            })??;
        let received = Instant::now();
        let request = AuthRequest::from_message(&message)?;
        if !offered.contains(&request.method) {
            return Err(Failure::violation(format!(
                "authentication method {} was not offered",
                request.method
            ))
            .into());
        }
        let decision = match timeout_at(deadline, shared.authorizer.login(&request, exporter)).await
        {
            Ok(decision) => decision?,
            Err(_) => {
                audit.event(0, "authentication", "timeout", Code::Timeout as u64);
                return Err(authentication_timeout().into());
            }
        };
        let op = crate::audit::reference();
        let admitted = if decision.is_some() {
            match timeout_at(deadline, audit.admit(op, "authentication")).await {
                Ok(admitted) => admitted,
                Err(_) => {
                    audit.event(0, "authentication", "timeout", Code::Timeout as u64);
                    return Err(authentication_timeout().into());
                }
            }
        } else {
            false
        };
        let success = match decision {
            Some((grant, label)) if admitted => {
                let fingerprint = request.public_key().fingerprint();
                audit.actor = Some(Arc::new((request.account.clone(), fingerprint)));
                audit.event(op, "authentication", "accepted", 0);
                Some((
                    KeyInfo {
                        key: fingerprint.0,
                        label,
                    },
                    request.account,
                    grant,
                ))
            }
            _ => {
                failures += 1;
                audit.event(op, "authentication", "refused", Code::AuthFailed as u64);
                tracing::info!(
                    %remote,
                    attempt = failures,
                    "authentication failed"
                );
                if timeout_at(deadline, sleep_until(received + deadlines.failure_delay))
                    .await
                    .is_err()
                {
                    audit.event(0, "authentication", "timeout", Code::Timeout as u64);
                    return Err(authentication_timeout().into());
                }
                if failures >= MAX_FAILED_ATTEMPTS {
                    return Err(Failure::new(Code::AuthFailed, "too many failed attempts").into());
                }
                None
            }
        };
        if let Some(accepted) = success {
            return Ok(accepted);
        }
        timeout_at(
            deadline,
            wire::write_message(
                control.send,
                &auth::result_message(false),
                control.peer_limit,
            ),
        )
        .await
        .map_err(|_| authentication_timeout())??;
    }
}

/// What the Channels of an Authenticated Connection need to know.
#[derive(Clone)]
struct ChannelContext {
    cover: bool,
    codec: crate::channel_data::Codec,
    #[cfg(any(target_os = "linux", windows))]
    parser: crate::connection_worker::Parser,
    rights: Grant,
    audit: crate::audit::Context,
    ordinary: Arc<tokio::sync::Semaphore>,
    forwarding: Option<Arc<crate::forwarding::runtime::State>>,
    #[cfg(target_os = "linux")]
    mount: bool,
    reverse: Option<std::sync::Arc<tokio::sync::Semaphore>>,
    file_workers: crate::files::WorkerPool,
    file_resume: Arc<crate::file_resume::Store>,
    max_file_size: u64,
    file_timeout: Duration,
    files: Option<crate::files::Budget>,
    account: String,
    key: KeyInfo,
    peer_limit: u64,
    store: Arc<Store>,
}

/// Streams the Client opens on an Authenticated Connection: each must start with
/// CHANNEL_OPEN (§8.3). Terminal and negotiated file Channels are dispatched;
/// unknown kinds are rejected without closing the Connection.
async fn accept_channels(connection: Connection, context: ChannelContext) {
    while let Ok((send, recv)) = connection.accept_bi().await {
        tokio::spawn(open_channel(
            connection.clone(),
            send,
            recv,
            context.clone(),
        ));
    }
}

#[cfg_attr(not(unix), allow(unused_variables))]
async fn open_channel(
    connection: Connection,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    context: ChannelContext,
) {
    use crate::channel_open::Opening;
    let remote = crate::transport_process::remote(&connection);
    let opening = tokio::time::timeout(crate::forwarding::OPEN, async {
        #[cfg(any(target_os = "linux", windows))]
        let opening = context
            .parser
            .read(&mut recv, crate::connection_worker::Operation::ChannelOpen)
            .await?
            .as_ref()
            .map(Opening::from_reply);
        #[cfg(not(any(target_os = "linux", windows)))]
        let opening = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
            .await?
            .as_ref()
            .map(|m| Ok::<_, Failure>(Opening::parse(m)));
        opening.transpose().map_err(StreamError::from)
    })
    .await;
    let opening = match opening {
        Ok(r) => r,
        Err(_) => {
            let _ = send.reset(Code::Timeout.varint());
            let _ = recv.stop(Code::Timeout.varint());
            return;
        }
    };
    if let Ok(Some(message)) = &opening {
        let gated = match message {
            Opening::Other(crate::files::KIND) if context.files.is_some() => {
                Some((Right::Files, "file.open"))
            }
            Opening::Rule(_) | Opening::Flow(_) if context.forwarding.is_some() => {
                Some((Right::Forward, "channel.open"))
            }
            _ => None,
        };
        if let Some((right, event)) = gated
            && !match context
                .rights
                .permits(&connection, right, &context.account)
                .await
            {
                Ok(allowed) => allowed,
                Err(failure) => {
                    connection.close(failure.code.varint(), b"");
                    return;
                }
            }
        {
            context.audit.event(
                crate::audit::reference(),
                event,
                "refused",
                Code::ChannelRejected as u64,
            );
            let _ = send.reset(Code::ChannelRejected.varint());
            let _ = recv.stop(Code::ChannelRejected.varint());
            return;
        }
    }
    let _ordinary = match &opening {
        Ok(Some(m)) if !matches!(m, Opening::Rule(_) | Opening::Flow(_)) => {
            match context.ordinary.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => {
                    let event = match m {
                        Opening::Terminal(_) => "terminal.open",
                        Opening::Other(crate::files::KIND) => "file.open",
                        _ => "channel.open",
                    };
                    context.audit.event(
                        crate::audit::reference(),
                        event,
                        "refused",
                        Code::LimitExceeded as u64,
                    );
                    let _ = send.reset(Code::LimitExceeded.varint());
                    let _ = recv.stop(Code::LimitExceeded.varint());
                    return;
                }
            }
        }
        _ => None,
    };
    let failure = match opening {
        Ok(Some(message)) => match message {
            Opening::Rule(_) | Opening::Flow(_) => {
                if let Some(state) = context.forwarding {
                    state.dispatch_open(send, recv, message).await;
                    return;
                }
                Failure::violation("forwarding without selected capability")
            }
            Opening::Other(crate::files::KIND) => match &context.files {
                None => Failure::violation("file Channel without negotiated capability"),
                Some(budget) => {
                    let result = crate::files::serve_account(
                        send,
                        recv,
                        context.peer_limit,
                        budget,
                        crate::files::Service {
                            codec: context.codec,
                            audit: &context.audit,
                            account: &context.account,
                            max_size: context.max_file_size,
                            timeout: context.file_timeout,
                            workers: context.file_workers.clone(),
                            resume: context.file_resume.clone(),
                        },
                    )
                    .await;

                    match result {
                        Ok(()) => return,
                        Err(failure) => failure,
                    }
                }
            },
            Opening::Terminal(open) => {
                if matches!(&open, Ok(o) if o.cover && !context.cover) {
                    connection.close(Code::ProtocolViolation.varint(), b"");
                    return;
                }
                let channel = crate::attachment::Channel {
                    codec: context.codec,
                    rights: context.rights,
                    audit: context.audit,
                    #[cfg(target_os = "linux")]
                    mount: context.mount,
                    reverse: context.reverse,
                    max_size: context.max_file_size,
                    progress: context.file_timeout,
                    send,
                    recv,
                    peer_limit: context.peer_limit,
                    account: context.account,
                    key: context.key,
                    connection: connection.clone(),
                };
                match crate::attachment::serve(channel, open, &context.store).await {
                    Ok(()) => return,
                    Err(failure) => failure,
                }
            }
            Opening::InvalidEnvelope(failure) => failure,
            Opening::Other(3) => Failure::violation("client initiated a Server-only Channel"),
            Opening::Other(kind) => {
                tracing::info!(%remote, kind, "Channel of unknown kind rejected");
                let code = Code::ChannelRejected.varint();
                let _ = send.reset(code);
                let _ = recv.stop(code);
                return;
            }
        },
        Ok(None) => Failure::violation("Channel stream ended before CHANNEL_OPEN"),
        Err(StreamError::Failure(failure)) => failure,
        // The Client gave up the stream, or the Connection is gone.
        Err(StreamError::Reset(_) | StreamError::Lost(_)) => return,
    };
    connection.close(failure.code.varint(), b"");
    tracing::info!(
        %remote,
        code = failure.code.name(),
        "Connection closed by the Server"
    );
}

/// The next message on the control stream, permitted from the Client in `state`;
/// the end of the stream is an error (§8.1).
async fn control_message(
    recv: &mut quinn::RecvStream,
    state: State,
) -> Result<wire::Message, StreamError> {
    let message = read_control(recv).await?;
    control::check(message.kind, Sender::Client, state)?;
    Ok(message)
}
async fn read_control(recv: &mut quinn::RecvStream) -> Result<wire::Message, StreamError> {
    wire::read_message(recv, DEFAULT_MESSAGE_LIMIT)
        .await?
        .ok_or_else(|| Failure::violation("control stream ended").into())
}

/// Failure for a stream error other than a lost Connection.
fn control_failure(error: StreamError) -> Failure {
    match error {
        StreamError::Failure(failure) => failure,
        StreamError::Reset(code) => Failure::violation(format!("control stream reset ({code})")),
        StreamError::Lost(reason) => {
            Failure::new(Code::InternalError, format!("Connection lost: {reason}"))
        }
    }
}

/// Loads the Server Identity key, creating it at the first start (§9.1).
pub(crate) fn transport_key(
    config: &ServerConfig,
    _public_child: bool,
) -> Result<ServerKey, Error> {
    #[cfg(any(windows, target_os = "linux"))]
    if let Some(signer) = &config.tls_signer {
        return crate::tls_signer::transport_key(signer, config, _public_child)
            .map_err(Error::Certificate);
    }
    server_key(config)
}

pub(crate) fn server_key(config: &ServerConfig) -> Result<ServerKey, Error> {
    let path = config
        .identity_key
        .clone()
        .unwrap_or_else(|| config::server_directory().join("server_key"));
    let algorithm = config.signature_algorithm().map_err(Error::Certificate)?;
    let (key, created) = if let Some(chain) = &config.certificate_chain {
        let key = crate::identity::load(&path)?;
        if key.public_key().server_algorithm() != Some(algorithm) {
            return Err(Error::Certificate(std::io::Error::other(
                "Server certificate key conflicts with transport_profile",
            )));
        }
        (key.with_chain(chain).map_err(Error::Certificate)?, false)
    } else {
        ServerKey::load_or_create(&path, algorithm)?
    };
    let fingerprint = key.public_key().fingerprint();
    if created {
        tracing::info!(path = %path.display(), %fingerprint, "Server key created");
    } else {
        tracing::info!(path = %path.display(), %fingerprint, "Server key");
    }
    Ok(key)
}

/// An explicit CLI listener overrides the configured listener.
fn listen_address(
    cli: Option<SocketAddr>,
    config: &ServerConfig,
) -> Result<SocketAddr, config::Error> {
    cli.or(config.listen).ok_or(config::Error::MissingListen)
}

#[cfg(test)]
mod tests {
    include!("pl006_server.rs");
    include!("pl009_server.rs");
    include!("forwarding/server_review.rs");
    include!("audit/server_review.rs");
    include!("audit/recording_review.rs");
    include!("history/review.rs");
    use super::*;
    use crate::auth::UserKey;
    use crate::authorized::Accounts;
    use crate::cbor::Value;
    use crate::hello::WIRE_VERSION;
    use crate::tls::{Expected, ServerKeyCheck};
    use crate::wire::{Message, SERVER_HELLO, frame};

    const SHORT: Deadlines = Deadlines {
        hello: Duration::from_millis(300),
        auth: Duration::from_millis(300),
        failure_delay: Duration::from_millis(50),
    };

    const FAST_FAILURES: Deadlines = Deadlines {
        failure_delay: Duration::from_millis(50),
        ..Deadlines::DEFAULT
    };

    /// The only Account of a test Server.
    struct Only(Vec<String>);

    impl Accounts for Only {
        fn exists(&self, name: &str) -> bool {
            self.0.iter().any(|account| account == name)
        }
    }

    /// A Client Connection to a test Server, which serves every Connection with one
    /// store and authorizes `user` for one Account, `alice` unless chosen otherwise.
    #[cfg_attr(not(unix), allow(dead_code))]
    struct Peer {
        keys_dir: Option<std::path::PathBuf>,
        endpoint: Endpoint,
        connection: Connection,
        user: Arc<UserKey>,
        account: String,
        addr: SocketAddr,
        server_key: crate::identity::PublicKey,
    }

    impl Peer {
        async fn start(deadlines: Deadlines) -> Self {
            Self::start_as(deadlines, "alice").await
        }

        async fn start_as(deadlines: Deadlines, account: &str) -> Self {
            Self::with_accounts(deadlines, account, &[], Store::start(Policy::DEFAULT)).await
        }

        async fn with_accounts(
            deadlines: Deadlines,
            account: &str,
            others: &[&str],
            store: Arc<Store>,
        ) -> Self {
            Self::serve_accounts(account, others, |authorizer| Shared {
                forwarding: Default::default(),
                forward_budget: Default::default(),
                file_workers: crate::files::WorkerPool::new(crate::files::DEFAULT_SERVER_CAP),
                file_resume: Default::default(),
                max_file_size: crate::file_protocol::DEFAULT_MAX_SIZE,
                file_timeout: Duration::from_secs(60),
                max_file_channels: crate::files::DEFAULT_SERVER_CAP,
                deadlines,
                authorizer,
                store,
            })
            .await
        }

        #[cfg(unix)]
        async fn start_with(policy: Policy, account: &str) -> Self {
            let store = Store::start(policy);
            Self::serve(Deadlines::DEFAULT, account, |authorizer| Shared {
                forwarding: Default::default(),
                forward_budget: Default::default(),
                file_workers: crate::files::WorkerPool::new(crate::files::DEFAULT_SERVER_CAP),
                file_resume: Default::default(),
                max_file_size: crate::file_protocol::DEFAULT_MAX_SIZE,
                file_timeout: Duration::from_secs(60),
                max_file_channels: crate::files::DEFAULT_SERVER_CAP,
                deadlines: Deadlines::DEFAULT,
                authorizer,
                store,
            })
            .await
        }

        async fn serve(
            _deadlines: Deadlines,
            account: &str,
            shared: impl FnOnce(Service) -> Shared,
        ) -> Self {
            Self::serve_accounts(account, &[], shared).await
        }

        async fn serve_accounts(
            account: &str,
            others: &[&str],
            shared: impl FnOnce(Service) -> Shared,
        ) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static SERVERS: AtomicUsize = AtomicUsize::new(0);
            let key = ServerKey::generate();
            let server = quic::listen("127.0.0.1:0".parse().unwrap(), &key).unwrap();
            let addr = server.local_addr().unwrap();
            let user = Arc::new(UserKey::generate());
            let dir = std::env::temp_dir().join(format!(
                "stpt-server-keys-{}-{}",
                std::process::id(),
                SERVERS.fetch_add(1, Ordering::Relaxed)
            ));
            crate::authorized::test_support::keys_file(
                &dir,
                account,
                &format!("{} test\n", user.public_key().to_base64()),
            );
            let accounts = std::iter::once(account)
                .chain(others.iter().copied())
                .map(str::to_owned)
                .collect();
            let authorizer = Authorizer::new(dir.clone(), Box::new(Only(accounts)));
            let shared = Arc::new(shared(Service::test(authorizer)));
            let versions = crate::hello::supported_versions();
            tokio::spawn(async move {
                let limits = crate::preauth::Limits::default();
                while let Some((incoming, slot)) = limits.next(&server).await {
                    tokio::spawn(
                        crate::hello::TEST_VERSIONS
                            .scope(versions, connection(incoming, shared.clone(), slot)),
                    );
                }
            });
            let mut peer = Self::connect(addr, key.public_key(), user, account).await;
            peer.keys_dir = Some(dir);
            peer
        }

        async fn connect(
            addr: SocketAddr,
            server_key: crate::identity::PublicKey,
            user: Arc<UserKey>,
            account: &str,
        ) -> Self {
            let endpoint = quic::client(addr).unwrap();
            let check = ServerKeyCheck::new(Expected {
                stored: Some(server_key.clone()),
                fingerprint: None,
            });
            let connection = quic::connect(&endpoint, addr, "localhost", check)
                .await
                .unwrap();
            Self {
                endpoint,
                keys_dir: None,
                connection,
                user,
                account: account.to_owned(),
                addr,
                server_key,
            }
        }

        /// Another Connection to the same Server with the same key.
        #[cfg_attr(not(unix), allow(dead_code))]
        async fn again(&self) -> Self {
            Self::connect(
                self.addr,
                self.server_key.clone(),
                self.user.clone(),
                &self.account,
            )
            .await
        }

        /// Opens the control stream and exchanges HELLO.
        async fn hello(&self) -> (quinn::SendStream, quinn::RecvStream) {
            let (mut send, mut recv) = self.connection.open_bi().await.unwrap();
            send.write_all(&hello_frame(&ClientHello::ours()))
                .await
                .unwrap();
            wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            (send, recv)
        }

        /// HELLO and successful authentication for the Account of the Server.
        async fn authenticated(&self) -> (quinn::SendStream, quinn::RecvStream) {
            let (mut send, mut recv) = self.hello().await;
            send.write_all(&self.request(&self.user, &self.account))
                .await
                .unwrap();
            assert!(auth_result(&mut recv).await);
            (send, recv)
        }

        async fn authenticated_files(&self, max: u64) -> (quinn::SendStream, quinn::RecvStream) {
            let (mut send, mut recv) = self.connection.open_bi().await.unwrap();
            let offer = ClientHello::with_files(max);
            send.write_all(&hello_frame(&offer)).await.unwrap();
            let message = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            let answer = ServerHello::from_message(&message).unwrap();
            answer.check(&offer).unwrap();
            assert_eq!(
                crate::files::selected(&answer.capabilities),
                Some(max.min(u64::from(crate::files::DEFAULT_SERVER_CAP)))
            );
            send.write_all(&self.request(&self.user, &self.account))
                .await
                .unwrap();
            assert!(auth_result(&mut recv).await);
            (send, recv)
        }

        /// AUTH_REQUEST of `key` for `account`, signed for this Connection.
        fn request(&self, key: &UserKey, account: &str) -> Vec<u8> {
            let exporter = auth::exporter(&self.connection).unwrap();
            frame(&key.request(&exporter, account).to_message().encode())
        }

        /// The error code the Server closed the Connection with.
        async fn closed_with(&self) -> Option<Code> {
            match self.connection.closed().await {
                quinn::ConnectionError::ApplicationClosed(close) => {
                    Code::from_value(close.error_code.into_inner())
                }
                other => panic!("{other:?}"),
            }
        }
    }

    fn hello_frame(hello: &ClientHello) -> Vec<u8> {
        frame(&hello.to_message().encode())
    }

    async fn auth_result(recv: &mut quinn::RecvStream) -> bool {
        let message = wire::read_message(recv, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        auth::result_from_message(&message).unwrap()
    }

    #[tokio::test]
    async fn authentication_then_unknown_channels_rejected() {
        let peer = Peer::start(Deadlines::default()).await;
        let (mut send, mut recv) = peer.authenticated().await;

        // §8.2: the Client may open Channels now; an unknown kind is rejected with
        // CHANNEL_REJECTED (§8.3), and the Connection stays.
        for kind in [77, 0] {
            let (mut channel, mut channel_recv) = peer.connection.open_bi().await.unwrap();
            channel
                .write_all(&frame(&channel_open(kind).encode()))
                .await
                .unwrap();
            let mut buf = [0u8; 1];
            match channel_recv.read(&mut buf).await {
                Err(quinn::ReadError::Reset(code)) => {
                    assert_eq!(code, Code::ChannelRejected.varint());
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(request(&mut send, &mut recv, 1).await, LIST_RESULT);

        // The Account of a Connection never changes (§12.4).
        send.write_all(&peer.request(&peer.user, "alice"))
            .await
            .unwrap();
        assert_eq!(peer.closed_with().await, Some(Code::ProtocolViolation));
    }

    fn channel_open(kind: u64) -> Message {
        Message::new(wire::CHANNEL_OPEN, vec![(0, Value::Uint(kind))])
    }

    /// Session requests are available on both Server platforms.
    const LIST_RESULT: Code = Code::NoError;

    /// Sends SESSION_LIST with request ID `id`; returns the error code of its result.
    async fn request(send: &mut quinn::SendStream, recv: &mut quinn::RecvStream, id: u64) -> Code {
        let list = Message::new(wire::SESSION_LIST, vec![(0, Value::Uint(id))]);
        send.write_all(&frame(&list.encode())).await.unwrap();
        let result = wire::read_message(recv, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.kind, wire::REQUEST_RESULT);
        assert_eq!(result.field(0), Some(&Value::Uint(id)));
        Code::from_value(result.field(1).and_then(Value::as_uint).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn requests_get_results_and_keep_the_connection() {
        let peer = Peer::start(Deadlines::default()).await;
        let (mut send, mut recv) = peer.authenticated().await;
        for id in [7, 8, u64::MAX] {
            assert_eq!(request(&mut send, &mut recv, id).await, LIST_RESULT);
        }
    }

    #[tokio::test]
    async fn authority_rechecks_the_connection_at_admission() {
        let a = Peer::start(Deadlines::default()).await;
        let b = Peer::connect(a.addr, a.server_key.clone(), a.user.clone(), &a.account).await;
        let service = Service::test(Authorizer::new(
            a.keys_dir.clone().unwrap(),
            Box::new(Only(vec![a.account.clone()])),
        ));
        let binding = auth::exporter(&a.connection).unwrap();
        let request = a.user.request(&binding, &a.account);
        let (grant, _) = service.login(&request, binding).await.unwrap().unwrap();
        assert!(
            grant
                .permits(&a.connection, Right::List, &a.account)
                .await
                .unwrap()
        );
        assert!(
            !grant
                .permits(&b.connection, Right::List, &a.account)
                .await
                .unwrap()
        );
        assert!(
            service
                .login(&request, auth::exporter(&b.connection).unwrap())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn key_rights_are_bound_to_each_authenticated_connection() {
        let owner = Peer::start(Deadlines::default()).await;
        let (mut owner_send, mut owner_recv) = owner.authenticated().await;
        let key = Arc::new(UserKey::generate());
        let entries = |allowed| {
            format!(
                "{} owner\nallow={} {} observer\n",
                owner.user.public_key().to_base64(),
                allowed,
                key.public_key().to_base64()
            )
        };
        let install = |allowed| {
            crate::authorized::test_support::keys_file(
                owner.keys_dir.as_ref().unwrap(),
                &owner.account,
                &entries(allowed),
            )
        };
        install("list");
        let observer = Peer::connect(
            owner.addr,
            owner.server_key.clone(),
            key.clone(),
            &owner.account,
        )
        .await;
        let (mut send, mut recv) = observer.authenticated_files(1).await;
        let target = crate::terminal::SessionId([8; 16]);
        for open in [
            channel_open(crate::files::KIND),
            crate::terminal::Open::default().to_message(),
            crate::terminal::Open {
                session: Some(target),
                ..Default::default()
            }
            .to_message(),
        ] {
            let (mut tx, mut rx) = observer.connection.open_bi().await.unwrap();
            tx.write_all(&frame(&open.encode())).await.unwrap();
            assert!(
                matches!(rx.read(&mut [0;1]).await, Err(quinn::ReadError::Reset(code)) if code == Code::ChannelRejected.varint())
            );
        }
        for m in [
            crate::listing::detach_request(1, target, None),
            crate::listing::terminate_request(2, target, true),
        ] {
            send.write_all(&frame(&m.encode())).await.unwrap();
            let result = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(result.field(0), m.field(0));
            assert_eq!(
                result.field(1),
                Some(&Value::Uint(Code::ChannelRejected as u64))
            );
        }
        install("none");
        assert_eq!(request(&mut send, &mut recv, 3).await, Code::NoError);
        let fresh = observer.again().await;
        let (mut tx, mut rx) = fresh.authenticated().await;
        assert_eq!(request(&mut tx, &mut rx, 1).await, Code::ChannelRejected);
        assert_eq!(
            request(&mut owner_send, &mut owner_recv, 1).await,
            Code::NoError
        );
    }

    /// File Channels use the real authenticated Connection dispatcher on both OSes.
    #[tokio::test]
    async fn file_channels_limit_close_and_control_independence() {
        timeout(Duration::from_secs(5), async {
            let peer = Peer::start(Deadlines::default()).await;
            let (mut control_send, mut control_recv) = peer.authenticated_files(2).await;
            let budget = crate::files::Budget::new(3); // Bypass local cap to exercise Server enforcement.
            let open = || crate::files::Channel::open(&peer.connection, DEFAULT_MESSAGE_LIMIT, &budget, Duration::from_secs(1));
            let first = open().await.unwrap();
            let second = open().await.unwrap();
            assert!(matches!(open().await, Err(StreamError::Reset(code)) if code == Code::LimitExceeded.varint()));
            assert_eq!(request(&mut control_send, &mut control_recv, 1).await, LIST_RESULT);
            first.close().await.unwrap();
            // The Server may still be processing the FIN ACK when a new stream arrives.
            let next = loop {
                match open().await {
                    Ok(channel) => break channel,
                    Err(StreamError::Reset(code)) if code == Code::LimitExceeded.varint() => tokio::task::yield_now().await,
                    Err(error) => panic!("{error:?}"),
                }
            };
            drop(second); // Explicit stream cancellation; the Connection remains live.
            next.close().await.unwrap();
            assert_eq!(request(&mut control_send, &mut control_recv, 2).await, LIST_RESULT);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn channel_open_client_role_and_missing_capabilities() {
        for (name, open, _) in crate::parser_fuzz::channel_open_cases() {
            if control::channel_kind(&open) == Ok(control::TERMINAL) {
                continue;
            }
            timeout(Duration::from_secs(3), async {
                let peer = Peer::start(Deadlines::default()).await;
                let (_send, _recv) = peer.authenticated().await;
                let (mut send, _recv) = peer.connection.open_bi().await.unwrap();
                send.write_all(&frame(&open.encode())).await.unwrap();
                assert_eq!(
                    peer.closed_with().await,
                    Some(Code::ProtocolViolation),
                    "{name}"
                );
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn invalid_messages_on_ready_file_channel_close_connection() {
        for message in [
            crate::file_protocol::result(0, crate::file_protocol::Status::Ok, None),
            crate::file_protocol::accepted(0, 6, 1),
            Message::new(
                crate::file_protocol::ENTRIES,
                vec![
                    (0, Value::Uint(0)),
                    (
                        1,
                        Value::Array(vec![Value::Array(vec![
                            Value::Bytes(b"entry".to_vec()),
                            Value::Map(vec![(Value::Uint(0), Value::Uint(2))]),
                        ])]),
                    ),
                ],
            ),
            Message::new(wire::CHANNEL_OPEN, vec![]),
            Message::new(wire::FILES_READY, vec![]),
            Message::new(wire::TERMINAL_DATA, vec![]),
            Message::new(0x4008, vec![]),
        ] {
            timeout(Duration::from_secs(3), async {
                let peer = Peer::start(Deadlines::default()).await;
                let (_send, _recv) = peer.authenticated_files(1).await;
                let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
                send.write_all(&frame(&channel_open(crate::files::KIND).encode()))
                    .await
                    .unwrap();
                assert_eq!(
                    wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                        .await
                        .unwrap()
                        .unwrap()
                        .kind,
                    wire::FILES_READY
                );
                send.write_all(&frame(&message.encode())).await.unwrap();
                assert_eq!(peer.closed_with().await, Some(Code::ProtocolViolation));
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn unavailable_file_worker_aborts_only_its_channel() {
        timeout(Duration::from_secs(3), async {
            let peer = Peer::start_as(Deadlines::default(),"stpt-missing-worker-account").await;
            let (mut control_send, mut control_recv) = peer.authenticated_files(1).await;
            let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
            send.write_all(&frame(&channel_open(crate::files::KIND).encode())).await.unwrap();
            assert_eq!(wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT).await.unwrap().unwrap().kind, wire::FILES_READY);
            // Account disappearance after authentication must not affect control traffic.
            let path = Value::Array(vec![Value::Uint(0), Value::Array(vec![])]);
            let operation = Message::new(wire::FILE_REQUEST, vec![(0, Value::Uint(0)), (1, Value::Uint(3)), (2, path)]);
            send.write_all(&frame(&operation.encode())).await.unwrap();
            assert!(matches!(wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT).await, Err(StreamError::Reset(code)) if code == Code::ChannelRejected.varint()));
            assert_eq!(request(&mut control_send, &mut control_recv, 3).await, LIST_RESULT);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn session_detach_and_terminate_ownership() {
        use crate::terminal::{Command, Open, SessionId};
        #[cfg(windows)]
        let owner = crate::process::Account::current_name().unwrap();
        #[cfg(unix)]
        let owner = nix::unistd::User::from_uid(nix::unistd::geteuid())
            .unwrap()
            .unwrap()
            .name;
        let foreign = "rj002-other";
        let store = Store::start(Policy::DEFAULT);
        let peer =
            Peer::with_accounts(Deadlines::default(), &owner, &[foreign], store.clone()).await;
        let other_key = Arc::new(UserKey::generate());
        crate::authorized::test_support::keys_file(
            peer.keys_dir.as_ref().unwrap(),
            foreign,
            &format!("{} other\n", other_key.public_key().to_base64()),
        );
        let other = Peer::connect(peer.addr, peer.server_key.clone(), other_key, foreign).await;
        let mut own_control = peer.authenticated().await;
        let mut other_control = other.authenticated().await;
        let channel = async |client: &Peer, open: Open| {
            let (mut send, mut recv) = client.connection.open_bi().await.unwrap();
            wire::write_message(&mut send, &open.to_message(), DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap();
            let msg = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            let attached = crate::terminal::Attached::from_message(&msg).unwrap();
            (send, recv, attached)
        };
        let open = Open {
            command: Some(Command::Line(
                if cfg!(windows) {
                    "Start-Sleep -Seconds 30"
                } else {
                    "sleep 30"
                }
                .into(),
            )),
            ..Default::default()
        };
        let (_a, mut a_output, created) = channel(&peer, open).await;
        let a = created.attachment;
        let session = store.get(&owner, created.session).unwrap();
        let unknown = SessionId::generate();
        assert_ne!(session.id, unknown);
        let attach = async |client: &Peer| {
            let (send, recv, attached) = channel(
                client,
                Open {
                    session: Some(session.id),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(attached.session, session.id);
            (send, recv, attached.attachment)
        };
        let second = peer.again().await;
        let _second_control = second.authenticated().await;
        let (_b, mut b_output, b) = attach(&second).await;
        let third = peer.again().await;
        let _third_control = third.authenticated().await;
        let (_c, mut c_output, c) = attach(&third).await;
        let ids = || {
            session
                .attachments()
                .iter()
                .map(|view| view.id)
                .collect::<std::collections::BTreeSet<_>>()
        };
        let detach = async |ctrl: &mut (quinn::SendStream, quinn::RecvStream),
                            rid,
                            sid,
                            attachment,
                            code| {
            let msg = crate::listing::detach_request(rid, sid, attachment);
            wire::write_message(&mut ctrl.0, &msg, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap();
            let result = wire::read_message(&mut ctrl.1, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(result, control::request_result(rid, code));
        };
        detach(
            &mut other_control,
            10,
            session.id,
            Some(b),
            Code::SessionNotFound,
        )
        .await;
        detach(
            &mut other_control,
            11,
            session.id,
            None,
            Code::SessionNotFound,
        )
        .await;
        detach(&mut own_control, 10, unknown, None, Code::SessionNotFound).await;
        detach(
            &mut own_control,
            11,
            session.id,
            Some(0),
            Code::AttachmentNotFound,
        )
        .await;
        assert_eq!(ids(), [a, b, c].into());
        detach(&mut own_control, 12, session.id, Some(b), Code::NoError).await;
        let fin = async |recv: &mut quinn::RecvStream| {
            assert!(
                timeout(
                    Duration::from_secs(3),
                    wire::read_message(recv, DEFAULT_MESSAGE_LIMIT)
                )
                .await
                .unwrap()
                .unwrap()
                .is_none()
            );
        };
        fin(&mut b_output).await;
        assert_eq!(ids(), [a, c].into());
        detach(
            &mut own_control,
            13,
            session.id,
            Some(b),
            Code::AttachmentNotFound,
        )
        .await;
        detach(&mut own_control, 14, session.id, None, Code::NoError).await;
        fin(&mut a_output).await;
        fin(&mut c_output).await;
        assert!(ids().is_empty());
        assert_eq!(session.state(), crate::session::State::Running);
        let (_again, _output, next) = attach(&peer).await;
        assert_eq!(ids(), [next].into());
        for (control, id, target, expected) in [
            (&mut other_control, 1, session.id, Code::SessionNotFound),
            (&mut own_control, 2, unknown, Code::SessionNotFound),
        ] {
            let request = crate::listing::terminate_request(id, target, true);
            wire::write_message(&mut control.0, &request, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap();
            let result = wire::read_message(&mut control.1, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(result, control::request_result(id, expected));
            assert_eq!(session.state(), crate::session::State::Running);
        }
        let request = crate::listing::terminate_request(3, session.id, true);
        wire::write_message(&mut own_control.0, &request, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap();
        let result = wire::read_message(&mut own_control.1, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result, control::request_result(3, Code::NoError));
        assert!(store.get(&owner, session.id).is_none());
    }

    #[tokio::test]
    async fn control_violations_after_authentication() {
        let violation = Some(Code::ProtocolViolation);
        let after = async |message: Message| {
            let peer = Peer::start(Deadlines::default()).await;
            let (mut send, _recv) = peer.authenticated().await;
            send.write_all(&frame(&message.encode())).await.unwrap();
            peer.closed_with().await
        };
        let rid = (0, Value::Uint(1));
        let sid = (1, Value::Bytes(vec![4; 16]));
        for fields in [
            vec![sid.clone()],
            vec![rid.clone()],
            vec![(0, Value::Nint(0)), sid.clone()],
            vec![rid.clone(), (1, Value::Text("0".repeat(32)))],
            vec![rid.clone(), (1, Value::Bytes(vec![0; 15]))],
            vec![rid.clone(), (1, Value::Bytes(vec![0; 17]))],
        ] {
            assert_eq!(
                after(Message::new(wire::SESSION_DETACH, fields.clone())).await,
                violation
            );
            assert_eq!(
                after(Message::new(wire::SESSION_TERMINATE, fields)).await,
                violation
            );
        }
        for (kind, invalid) in [
            (wire::SESSION_TERMINATE, Value::Uint(1)),
            (wire::SESSION_DETACH, Value::Bool(false)),
            (wire::SESSION_DETACH, Value::Nint(0)),
        ] {
            assert_eq!(
                after(Message::new(
                    kind,
                    vec![rid.clone(), sid.clone(), (2, invalid)]
                ))
                .await,
                violation
            );
        }
        let cases = [
            Message::new(wire::SESSION_LIST, vec![]),
            control::request_result(1, Code::NoError),
            Message::new(wire::REQUEST_RESULT, vec![(0, Value::Uint(1))]),
            Message::new(wire::TERMINAL_DATA, vec![]),
            channel_open(control::TERMINAL),
            Message::new(999, vec![]),
        ];
        for message in cases {
            assert_eq!(after(message.clone()).await, violation, "{message:?}");
        }
    }

    #[tokio::test]
    async fn channel_must_start_with_channel_open() {
        let violation = Some(Code::ProtocolViolation);
        let first = async |bytes: Vec<u8>| {
            let peer = Peer::start(Deadlines::default()).await;
            let (_send, _recv) = peer.authenticated().await;
            let (mut channel, _channel_recv) = peer.connection.open_bi().await.unwrap();
            channel.write_all(&bytes).await.unwrap();
            channel.finish().unwrap();
            peer.closed_with().await
        };
        let data = Message::new(wire::TERMINAL_DATA, vec![(0, Value::Bytes(vec![1]))]);
        assert_eq!(first(frame(&data.encode())).await, violation);
        let no_kind = Message::new(wire::CHANNEL_OPEN, vec![]);
        assert_eq!(first(frame(&no_kind.encode())).await, violation);
        assert_eq!(first(vec![0x9f]).await, violation);
    }

    #[tokio::test]
    async fn failed_attempts_are_uniform_and_limited() {
        let peer = Peer::start(FAST_FAILURES).await;
        let (mut send, mut recv) = peer.hello().await;
        let stranger = UserKey::generate();
        let exporter = auth::exporter(&peer.connection).unwrap();
        let mut relayed = peer.user.request(&[0u8; 32], "alice");
        relayed.signature = peer.user.request(&[1u8; 32], "alice").signature;
        let attempts = [
            peer.request(&stranger, "alice"),
            peer.request(&peer.user, "bob"),
            peer.request(&peer.user, "../alice"),
            frame(&relayed.to_message().encode()),
            frame(
                &stranger
                    .request(&exporter, &"x".repeat(256))
                    .to_message()
                    .encode(),
            ),
        ];
        for attempt in attempts {
            let start = Instant::now();
            send.write_all(&attempt).await.unwrap();
            assert!(!auth_result(&mut recv).await);
            assert!(start.elapsed() >= FAST_FAILURES.failure_delay);
        }
        send.write_all(&peer.request(&stranger, "alice"))
            .await
            .unwrap();
        assert_eq!(peer.closed_with().await, Some(Code::AuthFailed));
    }

    #[tokio::test]
    async fn auth_request_format_error_closes_but_invalid_proof_allows_retry() {
        {
            let peer = Peer::start(FAST_FAILURES).await;
            let (mut send, mut recv) = peer.hello().await;
            let exporter = auth::exporter(&peer.connection).unwrap();
            let mut request = peer.user.request(&exporter, "alice");

            request.signature.fill(0);

            send.write_all(&frame(&request.to_message().encode()))
                .await
                .unwrap();
            let refusal = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(refusal, auth::result_message(false));
            send.write_all(&peer.request(&peer.user, "alice"))
                .await
                .unwrap();
            assert!(auth_result(&mut recv).await);

            let peer = Peer::start(FAST_FAILURES).await;
            let (mut send, _recv) = peer.hello().await;
            let mut malformed = request.to_message();
            let required = 3;
            malformed.body.retain(|(k, _)| *k != Value::Uint(required));
            send.write_all(&frame(&malformed.encode())).await.unwrap();
            assert_eq!(peer.closed_with().await, Some(Code::ProtocolViolation));
        }
    }

    #[tokio::test]
    async fn invalid_authentication_requests() {
        let violation = Some(Code::ProtocolViolation);
        let after = async |bytes: Vec<u8>| {
            let peer = Peer::start(Deadlines::default()).await;
            let (mut send, _recv) = peer.hello().await;
            send.write_all(&bytes).await.unwrap();
            peer.closed_with().await
        };
        let user = UserKey::generate();
        let mut other_method = user.request(&[0u8; 32], "alice");
        other_method.method = 3;
        assert_eq!(
            after(frame(&other_method.to_message().encode())).await,
            violation
        );
        let session_list = Message::new(31, vec![]);
        assert_eq!(after(frame(&session_list.encode())).await, violation);
        let long = user.request(&[0u8; 32], &"x".repeat(257));
        assert_eq!(
            after(frame(&long.to_message().encode())).await,
            Some(Code::LimitExceeded)
        );
    }

    #[tokio::test]
    async fn hello_then_authentication_deadline() {
        let peer = Peer::start(SHORT).await;
        let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
        let offer = ClientHello::ours();
        send.write_all(&hello_frame(&offer)).await.unwrap();
        let message = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        let answer = ServerHello::from_message(&message).unwrap();
        answer.check(&offer).unwrap();
        assert_eq!(answer.version, WIRE_VERSION);
        assert_eq!(answer.auth_methods, [crate::hello::AUTH_PUBLICKEY_ML_DSA]);
        assert_eq!(peer.closed_with().await, Some(Code::Timeout));
    }

    #[tokio::test]
    async fn failed_authentication_does_not_extend_deadline() {
        let peer = Peer::start(SHORT).await;
        let (mut send, mut recv) = peer.hello().await;
        let stranger = UserKey::generate();
        let started = Instant::now();
        for _ in 0..3 {
            send.write_all(&peer.request(&stranger, "alice"))
                .await
                .unwrap();
            assert!(!auth_result(&mut recv).await);
        }
        assert_eq!(peer.closed_with().await, Some(Code::Timeout));
        assert!(started.elapsed() < SHORT.auth + SHORT.failure_delay * 2);
    }

    #[tokio::test]
    async fn no_hello_times_out() {
        let peer = Peer::start(SHORT).await;
        assert_eq!(peer.closed_with().await, Some(Code::Timeout));
    }

    #[tokio::test]
    async fn partial_hello_does_not_extend_deadline() {
        let peer = Peer::start(SHORT).await;
        let (mut send, _recv) = peer.connection.open_bi().await.unwrap();
        // A two-byte frame with only its array prefix keeps the read incomplete.
        send.write_all(&[2, 0x82]).await.unwrap();
        assert_eq!(peer.closed_with().await, Some(Code::Timeout));
    }

    /// Sends `bytes` as the first data on the control stream; returns the close code.
    async fn first_bytes(bytes: &[u8]) -> Option<Code> {
        let peer = Peer::start(Deadlines::default()).await;
        let (mut send, _recv) = peer.connection.open_bi().await.unwrap();
        send.write_all(bytes).await.unwrap();
        peer.closed_with().await
    }

    #[tokio::test]
    async fn pl005_server() {
        use crate::hello::TEST_VERSIONS;
        use crate::protocol_vectors::{DEPRECATED, F, GREASE, TRANSITIONS};
        for &(offered, enabled, expected) in TRANSITIONS.iter().chain(
            [
                (&[GREASE, F][..], &[F][..], Some(F)),
                (&[DEPRECATED, F], &[F], Some(F)),
                (&[DEPRECATED], &[F], None),
                (&[0, GREASE, 0x8000_0000, F], &[F], Some(F)),
                (&[0, GREASE, 0x8000_0000], &[F], None),
            ]
            .iter(),
        ) {
            let peer = TEST_VERSIONS
                .scope(enabled, Peer::start(Deadlines::DEFAULT))
                .await;
            let offer = ClientHello {
                versions: offered.to_vec(),
                capabilities: vec![],
                limits: Default::default(),
            };
            let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
            send.write_all(&hello_frame(&offer)).await.unwrap();
            let Some(version) = expected else {
                assert_eq!(
                    peer.closed_with().await,
                    Some(Code::VersionNegotiationFailed)
                );
                continue;
            };
            let reply = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            let answer = ServerHello::from_message(&reply).unwrap();
            assert_eq!(answer.version, version);
            assert!(
                answer
                    .auth_methods
                    .contains(&crate::hello::AUTH_PUBLICKEY_ML_DSA)
            );
            send.write_all(&peer.request(&peer.user, &peer.account))
                .await
                .unwrap();
            assert!(auth_result(&mut recv).await);
        }
        let oversized = ClientHello {
            versions: vec![WIRE_VERSION, 1 << 32],
            ..ClientHello::ours()
        };
        assert_eq!(
            first_bytes(&hello_frame(&oversized)).await,
            Some(Code::ProtocolViolation)
        );
    }

    #[tokio::test]
    async fn client_hello_fields_and_negotiation() {
        use Value::{Array, Map, Null, Text, Uint};
        let version = Array(vec![Uint(WIRE_VERSION)]);
        for fields in [
            vec![(1, Map(vec![])), (2, Map(vec![]))],
            vec![(0, Array(vec![]))],
            vec![(0, Uint(WIRE_VERSION))],
            vec![(0, Array(vec![Uint(WIRE_VERSION), Text("1".into())]))],
            vec![(0, version.clone()), (1, Null)],
            vec![(0, version.clone()), (1, Map(vec![(Value::Nint(0), Null)]))],
            vec![(0, version.clone()), (2, Array(vec![]))],
            vec![
                (0, version.clone()),
                (2, Map(vec![(Text("0".into()), Null)])),
            ],
            vec![
                (0, version.clone()),
                (2, Map(vec![(Uint(0), Text("65535".into()))])),
            ],
            vec![
                (0, version),
                (2, Map(vec![(Uint(0), Uint(DEFAULT_MESSAGE_LIMIT - 1))])),
            ],
        ] {
            let message = Message::new(wire::CLIENT_HELLO, fields);
            assert_eq!(
                first_bytes(&frame(&message.encode())).await,
                Some(Code::ProtocolViolation),
                "{message:?}"
            );
        }
        let peer = Peer::start(Deadlines::default()).await;
        let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
        let offer = ClientHello {
            versions: vec![0x0A0A_0A0A, 0xFF00_0002, WIRE_VERSION, 1],
            capabilities: Vec::new(),
            limits: Default::default(),
        };
        let bytes = hello_frame(&offer);
        send.write_all(&bytes).await.unwrap();
        let reply = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        let answer = ServerHello::from_message(&reply).unwrap();
        answer.check(&offer).unwrap();
        assert_eq!(answer.version, WIRE_VERSION);
        send.write_all(&bytes).await.unwrap();
        assert_eq!(peer.closed_with().await, Some(Code::ProtocolViolation));
    }

    #[tokio::test]
    async fn client_hello_after_authentication_is_rejected() {
        let peer = Peer::start(Deadlines::default()).await;
        let (mut send, _recv) = peer.authenticated().await;
        send.write_all(&hello_frame(&ClientHello::ours()))
            .await
            .unwrap();
        assert_eq!(peer.closed_with().await, Some(Code::ProtocolViolation));
    }

    #[tokio::test]
    async fn invalid_first_messages() {
        let violation = Some(Code::ProtocolViolation);
        let server_hello = Message::new(SERVER_HELLO, vec![(0, crate::cbor::Value::Uint(1))]);
        assert_eq!(first_bytes(&frame(&server_hello.encode())).await, violation);
        assert_eq!(first_bytes(&frame(&[0x9f, 0x01, 0xff])).await, violation);
        assert_eq!(first_bytes(&[0x00]).await, violation);
        // Length 65536 announced: refused before the payload arrives.
        assert_eq!(
            first_bytes(&[0x80, 0x01, 0x00, 0x00]).await,
            Some(Code::LimitExceeded)
        );
        let unknown = ClientHello {
            versions: vec![0xFF00_0009, 0x2A2A_2A2A],
            ..ClientHello::ours()
        };
        assert_eq!(
            first_bytes(&hello_frame(&unknown)).await,
            Some(Code::VersionNegotiationFailed)
        );
    }

    /// HELLO exchange, then `after` on the control stream; returns the close code.
    async fn after_hello(after: impl AsyncFnOnce(&mut quinn::SendStream)) -> Option<Code> {
        let peer = Peer::start(Deadlines::default()).await;
        let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
        send.write_all(&hello_frame(&ClientHello::ours()))
            .await
            .unwrap();
        wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        after(&mut send).await;
        peer.closed_with().await
    }

    #[tokio::test]
    async fn control_stream_violations_after_hello() {
        let violation = Some(Code::ProtocolViolation);
        let second = async |send: &mut quinn::SendStream| {
            send.write_all(&hello_frame(&ClientHello::ours()))
                .await
                .unwrap();
        };
        assert_eq!(after_hello(second).await, violation);
        let finish = async |send: &mut quinn::SendStream| send.finish().unwrap();
        assert_eq!(after_hello(finish).await, violation);
        let reset = async |send: &mut quinn::SendStream| {
            send.reset(quinn::VarInt::from_u32(0)).unwrap();
        };
        assert_eq!(after_hello(reset).await, violation);
    }

    #[test]
    fn listen_requires_explicit_address() {
        assert!(listen_address(None, &ServerConfig::default()).is_err());
    }

    #[test]
    fn listen_precedence() {
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let config = ServerConfig {
            listen: Some(b),
            ..Default::default()
        };
        assert_eq!(listen_address(Some(a), &config).unwrap(), a);
        assert_eq!(listen_address(None, &config).unwrap(), b);
    }

    #[test]
    fn available_on_primary_platforms() {
        const { assert!(AVAILABLE) };
    }

    /// Terminal Channels (§14) against a Server that serves the Account of the test.
    #[cfg(unix)]
    mod terminal_channel {
        use super::*;
        use crate::terminal::{self, Attached, Command, Exit, Open, SessionId, Size};

        const SIZE: Size = Size {
            columns: 80,
            rows: 24,
            width: 0,
            height: 0,
        };

        const FAST: Policy = Policy {
            exit_grace: Duration::from_millis(300),
            termination_grace: Duration::from_millis(500),
            stall_limit: Duration::from_millis(500),
            ..Policy::DEFAULT
        };

        fn me() -> String {
            let uid = nix::unistd::geteuid();
            nix::unistd::User::from_uid(uid).unwrap().unwrap().name
        }

        /// An Authenticated Connection; the control stream stays open.
        struct Authenticated {
            peer: Peer,
            control: (quinn::SendStream, quinn::RecvStream),
        }

        async fn authenticated() -> Authenticated {
            authenticated_with(FAST).await
        }

        async fn authenticated_with(policy: Policy) -> Authenticated {
            let peer = Peer::start_with(policy, &me()).await;
            let control = peer.authenticated().await;
            Authenticated { peer, control }
        }

        impl Authenticated {
            /// Another Authenticated Connection to the same Server.
            async fn again(&self) -> Authenticated {
                let peer = self.peer.again().await;
                let control = peer.authenticated().await;
                Authenticated { peer, control }
            }

            async fn attach(&self, open: Open) -> (quinn::SendStream, quinn::RecvStream) {
                self.open(&open).await
            }

            async fn open(&self, open: &Open) -> (quinn::SendStream, quinn::RecvStream) {
                let (mut send, recv) = self.peer.connection.open_bi().await.unwrap();
                write(&mut send, &open.to_message()).await;
                (send, recv)
            }
        }

        async fn write(send: &mut quinn::SendStream, message: &Message) {
            send.write_all(&frame(&message.encode())).await.unwrap();
        }

        fn command(line: &str, pty: bool) -> Open {
            Open {
                term: pty.then(|| "xterm".to_owned()),
                size: pty.then_some(SIZE),
                command: Some(Command::Line(line.to_owned())),
                ..Open::default()
            }
        }

        async fn covered_peer(peer: Peer) -> Authenticated {
            use crate::cover;
            let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
            let mut hello = ClientHello::ours();
            hello.capabilities.push(cover::OFFER);
            send.write_all(&hello_frame(&hello)).await.unwrap();
            let answer = ServerHello::from_message(
                &wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            assert!(cover::selected(&answer.capabilities));
            send.write_all(&peer.request(&peer.user, &peer.account))
                .await
                .unwrap();
            assert!(auth_result(&mut recv).await);
            Authenticated {
                peer,
                control: (send, recv),
            }
        }

        #[tokio::test]
        async fn rj005_rejected_takeover_preserves_pipe() {
            let a = authenticated().await;
            let (mut send, mut recv) = a.open(&command("read x; echo got-$x", false)).await;
            let created = attached(&mut recv).await;
            let b = covered_peer(a.peer.again().await).await;
            let (_request, mut rejected) = b
                .attach(Open {
                    cover: true,
                    takeover: Some(true),
                    ..attach_to(created.session)
                })
                .await;
            assert_eq!(reset(&mut rejected).await, Code::ChannelRejected);
            write(&mut send, &terminal::data(wire::TERMINAL_DATA, b"abc\n")).await;
            let (out, _, exit) = output(&mut recv).await;
            assert_eq!(exit, Exit::Code(0));
            assert!(out.contains("got-abc"));
        }

        #[tokio::test]
        async fn rj005_detach_and_wrong_mode() {
            let a = covered_peer(Peer::start_with(FAST, &me()).await).await;
            let (mut send, mut recv) = a
                .open(&Open {
                    cover: true,
                    ..command(LOOP, true)
                })
                .await;
            let created = attached(&mut recv).await;
            let b = covered_peer(a.peer.again().await).await;
            let (mut other, mut second) = b
                .attach(Open {
                    cover: true,
                    ..attach_to(created.session)
                })
                .await;
            attached(&mut second).await;
            send.finish().unwrap();
            while let Some(m) = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
            {
                crate::cover::data(&m, true).unwrap();
            }
            write(&mut other, &terminal::data(wire::TERMINAL_DATA, b"x")).await;
            assert_eq!(b.peer.closed_with().await, Some(Code::ProtocolViolation));
        }

        #[tokio::test]
        async fn pl009_plain_attachment_after_cover_selection() {
            timeout(
                Duration::from_secs(10),
                crate::hello::TEST_VERSIONS.scope(&[1], async {
                    let a = covered_peer(Peer::start_with(FAST, &me()).await).await;
                    let (mut tx, mut rx) = a.open(&command("echo plain; read value", true)).await;
                    attached(&mut rx).await;
                    until(&mut rx, "plain").await;
                    write(&mut tx, &crate::cover::cell(b"x")).await;
                    assert_eq!(a.peer.closed_with().await, Some(Code::ProtocolViolation));
                }),
            )
            .await
            .unwrap();
        }

        #[tokio::test]
        async fn rj005_real_pty() {
            use crate::cover;
            let auth = covered_peer(Peer::start_with(FAST, &me()).await).await;
            let open = Open {
                cover: true,
                ..command("read value; echo rj005-$value", true)
            };
            let (mut input, mut output) = auth.open(&open).await;
            attached(&mut output).await;
            let idle = wire::read_message(&mut output, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            assert!(cover::data(&idle, true).unwrap().is_empty());
            write(&mut input, &cover::cell(&[])).await;
            write(&mut input, &cover::cell(b"ok\n")).await;
            let mut result = Vec::new();
            for _ in 0..100 {
                let m = wire::read_message(&mut output, DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap()
                    .unwrap();
                if m.kind == wire::TERMINAL_EXIT {
                    assert_eq!(Exit::from_message(&m).unwrap(), Exit::Code(0));
                    input.finish().unwrap();
                    assert!(String::from_utf8_lossy(&result).contains("rj005-ok"));
                    return;
                }
                result.extend_from_slice(cover::data(&m, true).unwrap());
            }
            panic!("missing exit");
        }

        async fn attached(recv: &mut quinn::RecvStream) -> Attached {
            let message = wire::read_message(recv, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            Attached::from_message(&message).unwrap()
        }

        /// The code the Server reset the Channel with.
        async fn reset(recv: &mut quinn::RecvStream) -> Code {
            match wire::read_message(recv, DEFAULT_MESSAGE_LIMIT).await {
                Err(StreamError::Reset(code)) => Code::from_value(code.into_inner()).unwrap(),
                other => panic!("{other:?}"),
            }
        }

        /// Output and error output until TERMINAL_EXIT, which the Server's FIN follows.
        async fn output(recv: &mut quinn::RecvStream) -> (String, String, Exit) {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            loop {
                let message = wire::read_message(recv, DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap()
                    .unwrap();
                match message.kind {
                    wire::TERMINAL_DATA => out.extend(terminal::data_of(&message).unwrap()),
                    wire::TERMINAL_STDERR => err.extend(terminal::data_of(&message).unwrap()),
                    wire::TERMINAL_EXIT => {
                        let exit = Exit::from_message(&message).unwrap();
                        let end = wire::read_message(recv, DEFAULT_MESSAGE_LIMIT).await;
                        assert!(end.unwrap().is_none(), "FIN after TERMINAL_EXIT");
                        let text = |b| String::from_utf8(b).unwrap();
                        return (text(out), text(err), exit);
                    }
                    kind => panic!("message type {kind}"),
                }
            }
        }

        #[tokio::test]
        async fn command_on_pty() {
            let a = authenticated().await;
            let (_send, mut recv) = a.open(&command("echo hi; exit 3", true)).await;
            let attached = attached(&mut recv).await;
            assert_eq!((attached.attachment, attached.offset), (1, 0));
            assert_eq!(
                output(&mut recv).await,
                ("hi\r\n".into(), "".into(), Exit::Code(3))
            );
        }

        #[tokio::test]
        async fn input_on_pty_is_echoed() {
            let a = authenticated().await;
            let (mut send, mut recv) = a.open(&command("read x; echo got $x", true)).await;
            attached(&mut recv).await;
            write(&mut send, &terminal::data(wire::TERMINAL_DATA, b"abc\n")).await;
            let (out, _, exit) = output(&mut recv).await;
            assert_eq!(out, "abc\r\ngot abc\r\n");
            assert_eq!(exit, Exit::Code(0));
        }

        /// Reads output until it contains `text`.
        async fn until(recv: &mut quinn::RecvStream, text: &str) {
            let mut out = Vec::new();
            while !String::from_utf8_lossy(&out).contains(text) {
                let message = wire::read_message(recv, DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap()
                    .unwrap();
                out.extend(terminal::data_of(&message).unwrap());
            }
        }

        const LOOP: &str = "echo ready; while :; do sleep 0.1; done";

        #[tokio::test]
        async fn signals_reach_the_program() {
            for pty in [true, false] {
                for (id, name) in [
                    (1, "INT"),
                    (2, "QUIT"),
                    (3, "HUP"),
                    (4, "TERM"),
                    (5, "KILL"),
                    (6, "USR1"),
                    (7, "USR2"),
                ] {
                    timeout(Duration::from_secs(8), async {
                        let a = authenticated().await;
                        let (line, expected) = if id == 5 {
                            (
                                LOOP.to_owned(),
                                Exit::Signal {
                                    id,
                                    core_dumped: false,
                                },
                            )
                        } else {
                            (format!("trap 'exit 42' {name}; {LOOP}"), Exit::Code(42))
                        };
                        let (mut send, mut recv) = a.open(&command(&line, pty)).await;
                        attached(&mut recv).await;
                        until(&mut recv, "ready").await;
                        if !pty {
                            write(&mut send, &terminal::eof()).await;
                        }
                        write(&mut send, &terminal::signal(id)).await;
                        assert_eq!(output(&mut recv).await.2, expected, "{name}, PTY={pty}");
                    })
                    .await
                    .unwrap_or_else(|_| panic!("timeout for {name}, PTY={pty}"));
                }
            }
        }

        #[tokio::test]
        async fn resize_applies_between_inputs() {
            let a = authenticated().await;
            let (mut send, mut recv) = a.open(&command("stty size; read x; stty size", true)).await;
            attached(&mut recv).await;
            let message = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(terminal::data_of(&message).unwrap(), b"24 80\r\n");
            let size = Size {
                columns: 132,
                rows: 43,
                width: 0,
                height: 0,
            };
            write(&mut send, &size.resize_message()).await;
            write(&mut send, &terminal::data(wire::TERMINAL_DATA, b"\n")).await;
            let (out, _, exit) = output(&mut recv).await;
            assert_eq!(out, "\r\n43 132\r\n");
            assert_eq!(exit, Exit::Code(0));
        }

        #[tokio::test]
        async fn command_with_pipes() {
            let a = authenticated().await;
            let (mut send, mut recv) = a.open(&command("cat; echo err >&2; exit 5", false)).await;
            attached(&mut recv).await;
            write(&mut send, &terminal::data(wire::TERMINAL_DATA, b"abc")).await;
            write(&mut send, &terminal::eof()).await;
            assert_eq!(
                output(&mut recv).await,
                ("abc".into(), "err\n".into(), Exit::Code(5))
            );
        }

        #[tokio::test]
        async fn file_channel_close_does_not_end_terminal_session() {
            timeout(Duration::from_secs(5), async {
                let peer = Peer::start_with(FAST, &me()).await;
                let control = peer.authenticated_files(1).await;
                let a = Authenticated { peer, control };
                let budget = crate::files::Budget::new(1);
                let files = crate::files::Channel::open(
                    &a.peer.connection,
                    DEFAULT_MESSAGE_LIMIT,
                    &budget,
                    Duration::from_secs(1),
                )
                .await
                .unwrap();
                let (mut send, mut recv) = a.open(&command("cat", false)).await;
                attached(&mut recv).await;
                files.close().await.unwrap();
                write(
                    &mut send,
                    &terminal::data(wire::TERMINAL_DATA, b"still running"),
                )
                .await;
                write(&mut send, &terminal::eof()).await;
                assert_eq!(
                    output(&mut recv).await,
                    ("still running".into(), "".into(), Exit::Code(0))
                );
            })
            .await
            .unwrap();
        }

        #[tokio::test]
        async fn session_id_in_environment_and_signal_exit() {
            let a = authenticated().await;
            let (_send, mut recv) = a
                .open(&command(
                    "printf %s \"$STPT_SESSION\"; kill -KILL $$",
                    false,
                ))
                .await;
            let attached = attached(&mut recv).await;
            let (out, _, exit) = output(&mut recv).await;
            assert_eq!(out, attached.session.to_string());
            let killed = Exit::Signal {
                id: 5,
                core_dumped: false,
            };
            assert_eq!(exit, killed);
        }

        #[tokio::test]
        async fn rejected_channels_keep_the_connection() {
            let a = authenticated().await;
            let attach = Open {
                session: Some(SessionId([1; 16])),
                ..Open::default()
            };
            let (_s, mut recv) = a.open(&attach).await;
            assert_eq!(reset(&mut recv).await, Code::SessionNotFound);

            let mut bad_term = command("true", true);
            bad_term.term = Some("x;y".into());
            let (_s, mut recv) = a.open(&bad_term).await;
            assert_eq!(reset(&mut recv).await, Code::ChannelRejected);

            let mut many = command("true", false);
            many.env = (0..65).map(|i| (format!("V{i}"), String::new())).collect();
            let (_s, mut recv) = a.open(&many).await;
            assert_eq!(reset(&mut recv).await, Code::LimitExceeded);

            let (_s, mut recv) = a.open(&command("exit 1", false)).await;
            attached(&mut recv).await;
            assert_eq!(output(&mut recv).await.2, Exit::Code(1));
        }

        #[tokio::test]
        async fn client_violations_close_the_connection() {
            let violation = Some(Code::ProtocolViolation);
            let after = async |pty: bool, messages: Vec<Message>| {
                let a = authenticated().await;
                let (mut send, mut recv) = a.open(&command("sleep 5", pty)).await;
                attached(&mut recv).await;
                for message in messages {
                    write(&mut send, &message).await;
                }
                a.peer.closed_with().await
            };
            let data = terminal::data(wire::TERMINAL_DATA, b"x");
            let empty = Message::new(wire::TERMINAL_DATA, vec![(0, Value::Bytes(vec![]))]);
            let cases = [
                (true, vec![terminal::eof()]),
                (true, vec![empty]),
                (
                    false,
                    vec![terminal::data(wire::TERMINAL_STDERR, &[0, 0xff])],
                ),
                (true, vec![Exit::Code(0).to_message()]),
                // Report-only and unknown signal ids (§14.9).
                (true, vec![terminal::signal(8)]),
                (
                    false,
                    vec![Message::new(
                        wire::TERMINAL_SIGNAL,
                        vec![(0, Value::Text("1".into()))],
                    )],
                ),
                (false, vec![terminal::signal(0)]),
                (false, vec![terminal::signal(99)]),
                (
                    true,
                    vec![Message::new(
                        wire::TERMINAL_RESIZE,
                        vec![(1, Value::Uint(80))],
                    )],
                ),
                (false, vec![SIZE.resize_message()]),
                (false, vec![terminal::eof(), data]),
                (false, vec![terminal::eof(), terminal::eof()]),
                (false, vec![channel_open(control::TERMINAL)]),
            ];
            for (pty, messages) in cases {
                assert_eq!(
                    after(pty, messages.clone()).await,
                    violation,
                    "{messages:?}"
                );
            }
        }

        /// Reads output until it contains `text`; returns all output read.
        async fn read_until(recv: &mut quinn::RecvStream, text: &str) -> Vec<u8> {
            let mut out = Vec::new();
            while !String::from_utf8_lossy(&out).contains(text) {
                let message = wire::read_message(recv, DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap()
                    .unwrap();
                out.extend(terminal::data_of(&message).unwrap());
            }
            out
        }

        /// Ends the Client's direction and checks that the Server ends its own
        /// without TERMINAL_EXIT (§14.10).
        async fn detach(send: &mut quinn::SendStream, recv: &mut quinn::RecvStream) {
            send.finish().unwrap();
            while let Some(message) = wire::read_message(recv, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
            {
                assert!(
                    matches!(message.kind, wire::TERMINAL_DATA | wire::TERMINAL_STDERR),
                    "detach must end without TERMINAL_EXIT, got {}",
                    message.kind
                );
            }
        }

        #[tokio::test]
        async fn detach_allows_output_already_queued_before_fin() {
            let a = authenticated().await;
            let (mut send, mut recv) = a
                .open(&command(
                    "printf ready; sleep 0.02; printf queued; while :; do sleep 0.1; done",
                    false,
                ))
                .await;
            attached(&mut recv).await;
            read_until(&mut recv, "ready").await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            detach(&mut send, &mut recv).await;
        }

        fn attach_to(session: SessionId) -> Open {
            Open {
                session: Some(session),
                size: Some(SIZE),
                ..Open::default()
            }
        }

        /// Attaches until the Server answers SESSION_NOT_FOUND, at most 3 s.
        async fn gone(a: &Authenticated, session: SessionId) {
            let start = Instant::now();
            loop {
                let (_send, mut recv) = a.attach(attach_to(session)).await;
                match wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT).await {
                    Err(StreamError::Reset(code)) if code == Code::SessionNotFound.varint() => {
                        return;
                    }
                    _ => assert!(start.elapsed() < Duration::from_secs(3), "Session stays"),
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }

        /// Sends a request on the control stream and returns its result.
        async fn ask(a: &mut Authenticated, request: &Message) -> Message {
            let (send, recv) = &mut a.control;
            write(send, request).await;
            wire::read_message(recv, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap()
        }

        fn code_of(result: &Message) -> Code {
            Code::from_value(result.field(1).and_then(Value::as_uint).unwrap()).unwrap()
        }

        #[tokio::test]
        async fn session_list_selection_and_pagination() {
            use crate::listing;
            let mut a = authenticated().await;
            let (_first_input, mut first_output) = a.open(&command(LOOP, true)).await;
            let first = attached(&mut first_output).await.session;
            let (_second_input, mut second_output) = a.open(&command(LOOP, true)).await;
            let second = attached(&mut second_output).await.session;
            let mut ids = [first, second];
            ids.sort();
            let [low, high] = ids;
            let cases = [
                (None, None, vec![low, high]),
                (None, Some(low), vec![high]),
                (None, Some(high), vec![]),
                (Some(high), None, vec![high]),
                (Some(high), Some(low), vec![high]),
                (Some(low), Some(low), vec![]),
                (Some(low), Some(high), vec![]),
            ];
            for (id, (only, after, expected)) in cases.into_iter().enumerate() {
                let request = listing::list_request(id as u64, only, after);
                let result = ask(&mut a, &request).await;
                assert_eq!(code_of(&result), Code::NoError);
                let (entries, more) = listing::list_of(&result, after).unwrap();
                assert!(!more);
                assert_eq!(entries.iter().map(|e| e.id).collect::<Vec<_>>(), expected);
            }
        }

        #[tokio::test]
        async fn list_detach_and_terminate_requests() {
            use crate::listing::{self, RUNNING};
            let mut a = authenticated().await;
            let named = Open {
                name: Some("work".into()),
                ..command(LOOP, true)
            };
            let (_send_a, mut recv_a) = a.open(&named).await;
            let created = attached(&mut recv_a).await;
            read_until(&mut recv_a, "ready").await;
            let b = a.again().await;
            let (_send_b, mut recv_b) = b.attach(attach_to(created.session)).await;
            attached(&mut recv_b).await;

            let result = ask(&mut a, &listing::list_request(1, None, None)).await;
            assert_eq!(code_of(&result), Code::NoError);
            let (sessions, more) = listing::list_of(&result, None).unwrap();
            assert!(!more);
            let [session] = sessions.as_slice() else {
                panic!("{sessions:?}")
            };
            assert_eq!(session.id, created.session);
            assert_eq!(session.name.as_deref(), Some("work"));
            assert_eq!((session.state, session.pty), (RUNNING, true));
            assert_eq!(session.command.as_deref(), Some(LOOP));
            assert_eq!(session.key, a.peer.user.public_key().fingerprint().0);
            let ids: Vec<(u64, bool)> = session
                .attachments
                .iter()
                .map(|a| (a.id, a.active))
                .collect();
            assert_eq!(ids, [(1, false), (2, true)]);

            // Detach one Attachment: its Client sees a detach by the Server.
            let detach = listing::detach_request(2, created.session, Some(2));
            assert_eq!(code_of(&ask(&mut a, &detach).await), Code::NoError);
            loop {
                match wire::read_message(&mut recv_b, DEFAULT_MESSAGE_LIMIT).await {
                    Ok(Some(_)) => continue,
                    Ok(None) => break,
                    other => panic!("{other:?}"),
                }
            }
            let unknown = listing::detach_request(3, created.session, Some(99));
            assert_eq!(
                code_of(&ask(&mut a, &unknown).await),
                Code::AttachmentNotFound
            );

            // Terminate: HUP ends the shell; the Attachment gets the exit status.
            let terminate = listing::terminate_request(4, created.session, false);
            assert_eq!(code_of(&ask(&mut a, &terminate).await), Code::NoError);
            let hangup = Exit::Signal {
                id: 3,
                core_dumped: false,
            };
            assert_eq!(output(&mut recv_a).await.2, hangup);
            let result = ask(&mut a, &listing::list_request(5, None, None)).await;
            assert!(listing::list_of(&result, None).unwrap().0.is_empty());
            let again = listing::terminate_request(6, created.session, false);
            assert_eq!(code_of(&ask(&mut a, &again).await), Code::SessionNotFound);
            let only = listing::list_request(7, Some(created.session), None);
            assert_eq!(code_of(&ask(&mut a, &only).await), Code::SessionNotFound);
        }

        #[tokio::test]
        async fn termination_escalates_and_request_ids_are_unique() {
            use crate::listing;
            let mut a = authenticated().await;
            let line = format!("trap '' TERM; {LOOP}");
            let (_send, mut recv) = a.open(&command(&line, false)).await;
            let created = attached(&mut recv).await;
            read_until(&mut recv, "ready").await;
            // TERM is ignored: KILL follows after the grace period (500 ms here).
            let start = Instant::now();
            let terminate = listing::terminate_request(1, created.session, false);
            assert_eq!(code_of(&ask(&mut a, &terminate).await), Code::NoError);
            assert!(start.elapsed() >= FAST.termination_grace);
            let killed = Exit::Signal {
                id: 5,
                core_dumped: false,
            };
            assert_eq!(output(&mut recv).await.2, killed);

            // A request ID still without a result must not be used again (§8.4).
            let (_send, mut recv) = a.open(&command(&line, false)).await;
            let second = attached(&mut recv).await;
            read_until(&mut recv, "ready").await;
            let terminate = listing::terminate_request(2, second.session, false);
            let (send, _) = &mut a.control;
            write(send, &terminate).await;
            write(send, &terminate).await;
            assert_eq!(a.peer.closed_with().await, Some(Code::ProtocolViolation));
        }

        #[tokio::test]
        async fn detach_keeps_the_session_and_attach_replays() {
            let a = authenticated().await;
            let line = "echo one; read x; echo got $x; exit 4";
            let (mut send, mut recv) = a.open(&command(line, true)).await;
            let created = attached(&mut recv).await;
            read_until(&mut recv, "one").await;
            detach(&mut send, &mut recv).await;

            // The same Connection attaches again; the output from its start is replayed.
            let (mut send, mut recv) = a.attach(attach_to(created.session)).await;
            let again = attached(&mut recv).await;
            assert_eq!(again.session, created.session);
            assert_eq!((again.attachment, again.offset), (2, 0));
            read_until(&mut recv, "one\r\n").await;
            write(&mut send, &terminal::data(wire::TERMINAL_DATA, b"abc\n")).await;
            let (out, _, exit) = output(&mut recv).await;
            assert!(out.ends_with("got abc\r\n"), "{out}");
            assert_eq!(exit, Exit::Code(4));
            // The Client's FIN confirms the exit status: the Session is removed.
            send.finish().unwrap();
            gone(&a, created.session).await;
        }

        #[tokio::test]
        async fn attach_restores_modes_and_redraws() {
            let a = authenticated().await;
            let line = format!("printf '\\033[?1049h\\033[?25l'; trap 'echo winch' WINCH; {LOOP}");
            let (mut send, mut recv) = a.open(&command(&line, true)).await;
            let created = attached(&mut recv).await;
            assert!(created.modes.is_empty());
            read_until(&mut recv, "ready").await;
            detach(&mut send, &mut recv).await;

            let (_send, mut recv) = a.attach(attach_to(created.session)).await;
            let again = attached(&mut recv).await;
            assert_eq!(again.modes, b"\x1b[?25l\x1b[?1049h");
            // The size changes for a moment: the program sees SIGWINCH.
            read_until(&mut recv, "winch").await;
        }

        #[tokio::test]
        async fn fresh_replay_shows_only_the_current_screen() {
            let a = authenticated().await;
            let line = format!(
                "echo before; printf '\\033[?1049hinside\\n\\033[?1049l'; echo after; {LOOP}"
            );
            let (mut send, mut recv) = a.open(&command(&line, true)).await;
            let created = attached(&mut recv).await;
            read_until(&mut recv, "ready").await;
            detach(&mut send, &mut recv).await;

            let (_send, mut recv) = a.attach(attach_to(created.session)).await;
            let again = attached(&mut recv).await;
            assert!(again.modes.is_empty());
            let replay = String::from_utf8(read_until(&mut recv, "ready").await).unwrap();
            assert!(replay.starts_with("after\r\n"), "{replay:?}");
        }

        #[tokio::test]
        async fn resume_continues_without_gap() {
            let a = authenticated().await;
            let line = "echo line1; sleep 0.3; echo line2; echo line3; read x";
            let (mut send, mut recv) = a.open(&command(line, true)).await;
            let created = attached(&mut recv).await;
            let received = read_until(&mut recv, "line1\r\n").await;
            detach(&mut send, &mut recv).await;
            tokio::time::sleep(Duration::from_millis(600)).await;

            let resume = Open {
                resume: Some(received.len() as u64),
                ..attach_to(created.session)
            };
            let (_send, mut recv) = a.attach(resume).await;
            let again = attached(&mut recv).await;
            assert_eq!(again.offset, received.len() as u64);
            let rest = read_until(&mut recv, "line3\r\n").await;
            assert!(rest.starts_with(b"line2\r\nline3\r\n"), "{rest:?}");

            let beyond = Open {
                resume: Some(1 << 40),
                ..attach_to(created.session)
            };
            let b = a.again().await;
            let (_send, mut recv) = b.attach(beyond).await;
            assert_eq!(reset(&mut recv).await, Code::ChannelRejected);
        }

        #[tokio::test]
        async fn attachments_share_output_and_input() {
            let a = authenticated().await;
            let line = "read x; echo got $x; read y; echo got $y";
            let (mut send_a, mut recv_a) = a.open(&command(line, true)).await;
            let created = attached(&mut recv_a).await;
            let b = a.again().await;
            let (mut send_b, mut recv_b) = b.attach(attach_to(created.session)).await;
            assert_eq!(attached(&mut recv_b).await.attachment, 2);

            write(&mut send_a, &terminal::data(wire::TERMINAL_DATA, b"one\n")).await;
            read_until(&mut recv_a, "got one").await;
            read_until(&mut recv_b, "got one").await;
            write(&mut send_b, &terminal::data(wire::TERMINAL_DATA, b"two\n")).await;
            read_until(&mut recv_a, "got two").await;
            read_until(&mut recv_b, "got two").await;

            // One Channel per Session and Connection (§14.3).
            let (_send, mut recv) = b.attach(attach_to(created.session)).await;
            assert_eq!(reset(&mut recv).await, Code::ChannelRejected);
        }

        #[tokio::test]
        async fn takeover_and_read_only() {
            let a = authenticated().await;
            let (_send_a, mut recv_a) = a.open(&command(LOOP, true)).await;
            let created = attached(&mut recv_a).await;
            read_until(&mut recv_a, "ready").await;

            // A read-only Attachment must not send input.
            let b = a.again().await;
            let read_only = Open {
                read_only: Some(true),
                ..attach_to(created.session)
            };
            let (mut send_b, mut recv_b) = b.attach(read_only).await;
            attached(&mut recv_b).await;
            write(&mut send_b, &terminal::data(wire::TERMINAL_DATA, b"x")).await;
            assert_eq!(b.peer.closed_with().await, Some(Code::ProtocolViolation));

            // A takeover ends the other Attachments as a detach by the Server.
            let c = a.again().await;
            let takeover = Open {
                takeover: Some(true),
                ..attach_to(created.session)
            };
            let (_send_c, mut recv_c) = c.attach(takeover).await;
            attached(&mut recv_c).await;
            loop {
                match wire::read_message(&mut recv_a, DEFAULT_MESSAGE_LIMIT).await {
                    Ok(Some(message)) => assert_eq!(message.kind, wire::TERMINAL_DATA),
                    Ok(None) => break,
                    other => panic!("{other:?}"),
                }
            }
        }

        #[tokio::test]
        async fn attach_to_an_exited_session() {
            let a = authenticated().await;
            let (mut send, mut recv) = a
                .open(&command("sleep 0.3; echo done; exit 2", false))
                .await;
            let created = attached(&mut recv).await;
            detach(&mut send, &mut recv).await;
            tokio::time::sleep(Duration::from_millis(1000)).await;

            let (mut send, mut recv) = a.attach(attach_to(created.session)).await;
            attached(&mut recv).await;
            assert_eq!(
                output(&mut recv).await,
                ("done\n".into(), "".into(), Exit::Code(2))
            );
            send.finish().unwrap();
            gone(&a, created.session).await;
        }

        #[tokio::test]
        async fn detach_timeout_zero_ends_with_hangup() {
            let marker = std::env::temp_dir().join(format!("stpt-hup-{}", std::process::id()));
            let _ = std::fs::remove_file(&marker);
            let line = format!("trap 'echo hup > {}; exit' HUP; {LOOP}", marker.display());
            let a = authenticated().await;
            let open = Open {
                detach_timeout: Some(0),
                ..command(&line, true)
            };
            let (mut send, mut recv) = a.open(&open).await;
            let created = attached(&mut recv).await;
            read_until(&mut recv, "ready").await;
            detach(&mut send, &mut recv).await;
            let start = Instant::now();
            while !marker.exists() {
                assert!(start.elapsed() < Duration::from_secs(5), "no SIGHUP");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            std::fs::remove_file(&marker).unwrap();
            gone(&a, created.session).await;
        }

        /// A Client on a new socket: its Connection and Attachment continue, and the
        /// Session list shows the current address (§15.10, §15.12).
        #[tokio::test]
        async fn migration_keeps_the_attachment() {
            use crate::listing;
            let mut a = authenticated().await;
            let (mut send, mut recv) = a.open(&command("cat", false)).await;
            let created = attached(&mut recv).await;
            let before = a.peer.endpoint.local_addr().unwrap().port();
            quic::rebind(&a.peer.endpoint, a.peer.addr).unwrap();
            let after = a.peer.endpoint.local_addr().unwrap().port();
            assert_ne!(before, after);

            write(&mut send, &terminal::data(wire::TERMINAL_DATA, b"moved\n")).await;
            read_until(&mut recv, "moved").await;

            let result = ask(&mut a, &listing::list_request(1, None, None)).await;
            let (sessions, _) = listing::list_of(&result, None).unwrap();
            assert_eq!(sessions[0].id, created.session);
            let attachments = &sessions[0].attachments;
            assert_eq!(attachments.len(), 1);
            assert_eq!(attachments[0].id, created.attachment);
            assert_eq!(attachments[0].address.unwrap().port(), after);
        }

        /// A timeout too large for a clock must not break the Session or the reaper.
        #[tokio::test]
        async fn huge_detach_timeout_is_harmless() {
            use crate::listing;
            let mut a = authenticated().await;
            let open = Open {
                detach_timeout: Some(u64::MAX),
                ..command(LOOP, true)
            };
            let (mut send, mut recv) = a.open(&open).await;
            let created = attached(&mut recv).await;
            read_until(&mut recv, "ready").await;
            detach(&mut send, &mut recv).await;
            // More than a tick of the reaper.
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let result = ask(&mut a, &listing::list_request(1, None, None)).await;
            let (sessions, _) = listing::list_of(&result, None).unwrap();
            assert!(sessions.iter().any(|s| s.id == created.session));
            let (_send, mut recv) = a.attach(attach_to(created.session)).await;
            attached(&mut recv).await;
        }

        #[tokio::test]
        async fn names_and_limits() {
            let a = authenticated_with(Policy {
                sessions_per_account: 2,
                ..FAST
            })
            .await;
            let named = Open {
                name: Some("work".into()),
                ..command(LOOP, false)
            };
            let (_s1, mut recv) = a.open(&named).await;
            attached(&mut recv).await;
            let (_s2, mut recv) = a.open(&named).await;
            assert_eq!(reset(&mut recv).await, Code::SessionNameInUse);
            let (_s3, mut recv) = a.open(&command(LOOP, false)).await;
            attached(&mut recv).await;
            let (_s4, mut recv) = a.open(&command(LOOP, false)).await;
            assert_eq!(reset(&mut recv).await, Code::LimitExceeded);
        }

        #[tokio::test]
        async fn stalled_attachment_is_ended() {
            let a = authenticated().await;
            let (_send_a, mut recv_a) = a.open(&command("yes", true)).await;
            let created = attached(&mut recv_a).await;
            // The first Client reads everything; the second never reads.
            tokio::spawn(async move {
                while let Ok(Some(_)) = wire::read_message(&mut recv_a, DEFAULT_MESSAGE_LIMIT).await
                {
                }
            });
            let b = a.again().await;
            let (_send_b, mut recv_b) = b.attach(attach_to(created.session)).await;
            // Reading after a fixed delay can restore credit before the
            // stall deadline and keep the unbounded producer alive forever.
            let reset = tokio::time::timeout(Duration::from_secs(15), recv_b.received_reset())
                .await
                .expect("stalled attachment did not reset")
                .unwrap();
            assert_eq!(reset, Some(Code::Timeout.varint()));
        }

        #[tokio::test]
        async fn background_process_does_not_hold_the_exit() {
            let a = authenticated().await;
            let (_send, mut recv) = a.open(&command("sleep 30 & echo bg; exit 7", true)).await;
            attached(&mut recv).await;
            let start = Instant::now();
            let (out, _, exit) = output(&mut recv).await;
            assert!(start.elapsed() < Duration::from_secs(3));
            assert_eq!((out.as_str(), exit), ("bg\r\n", Exit::Code(7)));
        }
    }
}
