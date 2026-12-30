//! Restartable public QUIC endpoint. Application streams cross inherited pipes
//! using a private Quinn endpoint so the Session service retains its stream API.
mod link;
#[cfg(target_os = "linux")]
pub(crate) mod sandbox;
#[cfg(windows)]
mod windows;
use crate::{
    auth, config,
    identity::{PublicKey, ServerKey},
    quic, server, tls,
    wire::{Code, Failure},
};
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    path::Path,
    process::Stdio,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
};
#[cfg(windows)]
pub(crate) use windows::{TASK_ROLE, task_entry};

pub(crate) const ROLE: &str = "__stpt-transport";
const STARTUP: Duration = Duration::from_secs(15);
struct Peer {
    binding: [u8; 32],
    address: SocketAddr,
    deadline: tokio::time::Instant,
    updates: mpsc::UnboundedSender<u32>,
}
static PEERS: LazyLock<Mutex<HashMap<usize, Peer>>> = LazyLock::new(Default::default);

const STAGE_HELLO: u32 = u32::MAX;
const STAGE_AUTHENTICATION: u32 = u32::MAX - 1;

pub(crate) fn remote(c: &Connection) -> SocketAddr {
    PEERS
        .lock()
        .unwrap()
        .get(&c.stable_id())
        .map_or_else(|| c.remote_address(), |p| p.address)
}
pub(crate) fn binding(c: &Connection) -> Result<[u8; 32], Failure> {
    if let Some(p) = PEERS.lock().unwrap().get(&c.stable_id()) {
        return Ok(p.binding);
    }
    auth::exporter(c)
}
pub(crate) fn credit(c: &Connection, n: u32) {
    c.set_max_concurrent_bi_streams(n.into());
    if let Some(p) = PEERS.lock().unwrap().get(&c.stable_id()) {
        let _ = p.updates.send(n);
    }
}

/// Tell the restartable public listener which pre-authentication partition owns
/// its permit. The returned absolute deadline was measured by that listener.
pub(crate) fn preauth_stage(
    c: &Connection,
    stage: crate::preauth::Stage,
) -> Option<tokio::time::Instant> {
    let peers = PEERS.lock().unwrap();
    let peer = peers.get(&c.stable_id())?;
    let update = match stage {
        crate::preauth::Stage::Handshake => return Some(peer.deadline),
        crate::preauth::Stage::Hello => STAGE_HELLO,
        crate::preauth::Stage::Authentication => STAGE_AUTHENTICATION,
    };
    peer.updates.send(update).ok()?;
    Some(peer.deadline)
}
fn err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
fn private_endpoint(socket: Arc<link::Link>, identity: Option<&ServerKey>) -> io::Result<Endpoint> {
    let conf = identity.map(|key| {
        let tls = quic::server_crypto(tls::server_config(key));
        let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(tls));
        let mut transport = quic::transport(1);
        transport.max_concurrent_uni_streams(1u32.into());
        cfg.transport_config(Arc::new(transport));
        cfg
    });
    #[cfg(all(feature = "rl010", debug_assertions, not(test)))]
    return crate::rl010::observe(
        Default::default(),
        conf,
        socket,
        if identity.is_some() { "core" } else { "link" },
    );
    #[cfg(not(all(feature = "rl010", debug_assertions, not(test))))]
    Endpoint::new_with_abstract_socket(
        Default::default(),
        conf,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
}
async fn write_address(send: &mut SendStream, addr: SocketAddr) -> io::Result<()> {
    let text = addr.to_string();
    send.write_u8(text.len() as u8).await?;
    send.write_all(text.as_bytes()).await.map_err(err)
}
async fn read_address(recv: &mut RecvStream) -> io::Result<SocketAddr> {
    let n = recv.read_u8().await? as usize;
    let mut buf = [0; 64];
    if n > buf.len() {
        return Err(err("invalid transport address"));
    }
    recv.read_exact(&mut buf[..n]).await.map_err(err)?;
    std::str::from_utf8(&buf[..n])
        .map_err(err)?
        .parse()
        .map_err(err)
}

async fn core(incoming: quinn::Incoming, shared: Arc<server::Shared>) -> io::Result<()> {
    let c = incoming.await.map_err(err)?;
    let mut updates = tokio::time::timeout(STARTUP, c.accept_uni())
        .await?
        .map_err(err)?;
    let (exporter, addr, remaining) = match tokio::time::timeout(STARTUP, async {
        match updates.read_u8().await? {
            0 => {
                let code = if updates.read_u8().await? == 1 {
                    Code::Timeout
                } else {
                    Code::ProtocolViolation
                };
                let remote = read_address(&mut updates).await?;
                crate::audit::Context {
                    connection: Some(crate::audit::reference()),
                    ..Default::default()
                }
                .event(0, "handshake", "failed", code as u64);
                tracing::info!(%remote,"TLS handshake failed");
                Ok(None)
            }
            1 => {
                let mut exporter = [0; 32];
                updates.read_exact(&mut exporter).await.map_err(err)?;
                let address = read_address(&mut updates).await?;
                let remaining = Duration::from_millis(updates.read_u64().await?);
                Ok(Some((exporter, address, remaining)))
            }
            _ => Err(err("invalid transport registration")),
        }
    })
    .await??
    {
        Some(registration) => registration,
        None => return Ok(()),
    };
    let deadline = tokio::time::Instant::now() + remaining.min(crate::preauth::ABSOLUTE);
    let (outbound, mut updates_out) = mpsc::unbounded_channel();
    let id = c.stable_id();
    PEERS.lock().unwrap().insert(
        id,
        Peer {
            binding: exporter,
            address: addr,
            deadline,
            updates: outbound,
        },
    );
    let addresses = async {
        while let Ok(addr) = read_address(&mut updates).await {
            if let Some(p) = PEERS.lock().unwrap().get_mut(&id) {
                p.address = addr;
            }
        }
    };
    let stream_limits = async {
        let mut send = c.open_uni().await.map_err(err)?;
        while let Some(n) = updates_out.recv().await {
            send.write_u32(n).await?;
        }
        Ok::<(), io::Error>(())
    };
    let audit = crate::audit::Context {
        connection: Some(crate::audit::reference()),
        ..Default::default()
    };
    let established = server::established(c.clone(), shared, audit, None);
    tokio::pin!(established);
    let metadata_closed = tokio::select! {
        _=addresses=>true,
        _=stream_limits=>true,
        _=&mut established=>false
    };
    if metadata_closed {
        if c.close_reason().is_none() {
            c.close(Code::InternalError.varint(), b"");
        }
        established.await;
    }
    PEERS.lock().unwrap().remove(&id);
    Ok(())
}

pub(crate) async fn supervise(
    listener: std::net::UdpSocket,
    path: Option<&Path>,
    account: Option<&str>,
    shared: Arc<server::Shared>,
    stop: impl Future<Output = (&'static str, Code)>,
) -> io::Result<()> {
    let listen = listener.local_addr()?;
    let key = ServerKey::generate();
    tokio::pin!(stop);
    let mut started = false;
    loop {
        let launched = tokio::select! {_= &mut stop=>return Ok(()),result=start_child(&listener,path,account,&key)=>result};
        let PublicTransport {
            #[cfg(windows)]
                job: _job,
            mut child,
            socket,
            ended,
            pid,
        } = match launched {
            Ok(child) => child,
            Err(error) if started => {
                tracing::warn!(%error,"transport restart failed");
                tokio::select! {_= &mut stop=>return Ok(()),_=tokio::time::sleep(Duration::from_secs(1))=>{}}
                continue;
            }
            Err(error) => return Err(error),
        };
        started = true;
        let core_endpoint = private_endpoint(socket, Some(&key))?;
        tracing::info!(listen=%listen,"listening");
        tracing::info!(pid, "QUIC transport ready");
        #[cfg(windows)]
        crate::windows_service::ready();
        let accept = async {
            while let Some(incoming) = core_endpoint.accept().await {
                let shared = shared.clone();
                tokio::spawn(async move {
                    let _ = core(incoming, shared).await;
                });
            }
        };
        let reason = tokio::select! {(_, code)= &mut stop=>Some(code),_=ended=>None,_=accept=>None};
        let stopping = reason.is_some();
        core_endpoint.close(reason.unwrap_or(Code::InternalError).varint(), b"");
        if stopping {
            let _ = tokio::time::timeout(Duration::from_secs(1), core_endpoint.wait_idle()).await;
        }
        if let Some(child) = &mut child {
            let _ = child.start_kill();
            child.wait().await?;
        }
        if stopping {
            return Ok(());
        }
        tracing::warn!("QUIC transport exited; restarting");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

struct PublicTransport {
    #[cfg(windows)]
    job: Arc<crate::process::Job>,
    child: Option<tokio::process::Child>,
    socket: Arc<link::Link>,
    ended: tokio::sync::oneshot::Receiver<()>,
    pid: u32,
}

async fn start_child(
    listener: &std::net::UdpSocket,
    path: Option<&Path>,
    account: Option<&str>,
    key: &ServerKey,
) -> io::Result<PublicTransport> {
    let listen = listener.local_addr()?;
    #[cfg(windows)]
    if let Some(sid) = account {
        return tokio::time::timeout(
            STARTUP,
            windows::start(
                listener,
                sid,
                key,
                path.ok_or_else(|| err("missing transport config"))?,
            ),
        )
        .await?;
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    if account.is_some() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    #[cfg(target_os = "linux")]
    let image = std::path::PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let image = std::env::current_exe()?;
    let mut cmd = tokio::process::Command::new(image);
    #[cfg(target_os = "linux")]
    unsafe {
        cmd.pre_exec(|| {
            use nix::libc;
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    #[cfg(target_os = "linux")]
    if let Some(name) = account {
        use nix::{libc, unistd};
        let u = unistd::User::from_name(name)?.ok_or_else(|| err("unknown transport_account"))?;
        if u.uid.is_root() || u.uid == unistd::geteuid() || u.gid.as_raw() == 0 {
            return Err(err(
                "transport_account requires a distinct non-root UID and non-root GID",
            ));
        }
        cmd.env_clear().stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setresgid(u.gid.as_raw(), u.gid.as_raw(), u.gid.as_raw()) != 0
                    || libc::setresuid(u.uid.as_raw(), u.uid.as_raw(), u.uid.as_raw()) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = listener.as_raw_fd();
        cmd.env("STPT_LISTENER_FD", fd.to_string());
        // pre_exec runs in the forked child after the descriptor allowlist above.
        unsafe {
            cmd.pre_exec(move || {
                if nix::libc::fcntl(fd, nix::libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    cmd.arg(ROLE)
        .arg(listen.to_string())
        .arg(key.public_key().to_base64())
        .args(path);
    #[cfg(windows)]
    cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    if account.is_none() {
        cmd.stderr(Stdio::inherit());
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    #[cfg(windows)]
    let job = {
        let job = windows::contain_child(&child)?;
        let info = crate::listener_broker::export(
            listener,
            child.id().ok_or_else(|| err("missing child PID"))?,
        )?;
        child.stdin.as_mut().unwrap().write_all(&info).await?;
        job
    };
    let mut input = child.stdout.take().unwrap();
    let port = tokio::time::timeout(STARTUP, input.read_u16()).await??;
    if port == 0 || (listen.port() != 0 && listen.port() != port) {
        return Err(err("invalid transport port"));
    }
    let pid = child
        .id()
        .ok_or_else(|| err("transport exited during startup"))?;
    let (socket, ended) = link::Link::start(input, child.stdin.take().unwrap(), true);
    Ok(PublicTransport {
        #[cfg(windows)]
        job,
        child: Some(child),
        pid,
        socket,
        ended,
    })
}

pub(crate) fn child() -> io::Result<()> {
    let mut args = std::env::args_os().skip(2);
    let listen = args
        .next()
        .and_then(|s| s.to_str()?.parse().ok())
        .ok_or_else(|| err("missing listen address"))?;
    let pin = args
        .next()
        .and_then(|s| PublicKey::from_base64(s.to_str()?))
        .ok_or_else(|| err("missing private endpoint key"))?;
    let path = args.next().map(std::path::PathBuf::from);
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd;
        use tokio::net::unix::pipe::{Receiver, Sender};
        // Install Landlock on the only runtime thread before Quinn can poll UDP.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let input = Receiver::from_owned_fd(io::stdin().as_fd().try_clone_to_owned()?)?;
                let output = Sender::from_owned_fd(io::stdout().as_fd().try_clone_to_owned()?)?;
                public_endpoint(listen, pin, path.as_deref(), input, output).await
            })
    }
    #[cfg(not(target_os = "linux"))]
    quic::runtime().map_err(err)?.block_on(public_endpoint(
        listen,
        pin,
        path.as_deref(),
        tokio::io::stdin(),
        tokio::io::stdout(),
    ))
}

async fn public_endpoint(
    listen: SocketAddr,
    pin: PublicKey,
    path: Option<&Path>,
    input: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    mut output: impl tokio::io::AsyncWrite + Unpin + Send + 'static,
) -> io::Result<()> {
    let (socket, input) = crate::listener_broker::receive(input).await?;
    if socket.local_addr()? != listen {
        return Err(err("unexpected inherited UDP address"));
    }
    let (config, _) = config::load_server(path).map_err(err)?;
    if let Some(account) = &config.transport_account {
        #[cfg(target_os = "linux")]
        {
            use nix::unistd::{User, geteuid, getuid};
            let uid = User::from_name(account)?
                .ok_or_else(|| err("unknown transport_account"))?
                .uid;
            if uid.is_root()
                || uid != getuid()
                || uid != geteuid()
                || !nix::sys::prctl::get_no_new_privs()?
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let status = std::fs::read_to_string("/proc/self/status")?;
            for field in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
                if status
                    .lines()
                    .find_map(|line| line.strip_prefix(field))
                    .is_none_or(|v| v.trim() != "0000000000000000")
                {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
            }
        }
        #[cfg(windows)]
        windows::check_account(account)?;
    }
    let key = server::transport_key(&config, true).map_err(err)?;
    let endpoint = quic::listen_on(listen, socket, &key, config.transport_profile).map_err(err)?;
    // The single-thread runtime cannot poll the new endpoint until the next await.
    #[cfg(target_os = "linux")]
    sandbox::install(false)?;
    output.write_u16(endpoint.local_addr()?.port()).await?;
    output.flush().await?;
    let (socket, ended) = link::Link::start(input, output, false);
    let mut private = private_endpoint(socket, None)?;
    let check = tls::ServerKeyCheck::new(tls::Expected {
        stored: Some(pin),
        fingerprint: None,
    });
    let crypto = quic::client_crypto(tls::client_config(check));
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quic::transport(128);
    transport.max_concurrent_uni_streams(1u32.into());
    cfg.transport_config(Arc::new(transport));
    private.set_default_client_config(cfg);
    let accept = async {
        let limits = crate::preauth::Limits::default();
        while let Some((incoming, slot)) = limits.next(&endpoint).await {
            let private = private.clone();
            tokio::spawn(async move {
                if let Err(error) = bridge(incoming, private, slot).await {
                    tracing::debug!(%error,"transport relay ended");
                }
            });
        }
    };
    tokio::select! {_=ended=>{},_=accept=>{}}
    Ok(())
}

async fn bridge(
    incoming: quinn::Incoming,
    private: Endpoint,
    mut slot: crate::preauth::Permit,
) -> io::Result<()> {
    let remote = incoming.remote_address();
    let absolute = slot.absolute_deadline();
    let handshake_deadline = slot.deadline(crate::preauth::HANDSHAKE_IDLE);
    let handshake = match tokio::time::timeout_at(handshake_deadline, quic::accept(incoming)).await
    {
        Ok(handshake) => handshake,
        Err(_) => Err(quic::Error::Connection(quinn::ConnectionError::TimedOut)),
    };
    let mut stage_deadline = None;
    if handshake.is_ok() {
        if !slot.advance(crate::preauth::Stage::Hello) {
            if let Ok(outer) = handshake {
                outer.close(Code::LimitExceeded.varint(), b"");
            }
            return Ok(());
        }
        stage_deadline = Some(slot.deadline(crate::preauth::HELLO_IDLE));
    }
    let setup_deadline = stage_deadline.unwrap_or(handshake_deadline);
    let connecting = private
        .connect(link::address(true), "localhost")
        .map_err(err)?;
    let inner = tokio::time::timeout_at(setup_deadline, connecting)
        .await
        .map_err(err)?
        .map_err(err)?;
    let mut metadata = tokio::time::timeout_at(setup_deadline, inner.open_uni())
        .await
        .map_err(err)?
        .map_err(err)?;
    let outer = match handshake {
        Ok(c) => c,
        Err(e) => {
            tokio::time::timeout_at(handshake_deadline, async {
                metadata.write_u8(0).await?;
                metadata
                    .write_u8(u8::from(matches!(
                        e,
                        quic::Error::Connection(quinn::ConnectionError::TimedOut)
                    )))
                    .await?;
                write_address(&mut metadata, remote).await?;
                metadata.finish().map_err(err)
            })
            .await
            .map_err(err)??;
            let _ = tokio::time::timeout_at(handshake_deadline, inner.closed()).await;
            return Ok(());
        }
    };
    let remaining = absolute.saturating_duration_since(tokio::time::Instant::now());
    let remaining_millis = remaining.as_millis().min(u64::MAX as u128) as u64;
    let mut last = outer.remote_address();
    tokio::time::timeout_at(stage_deadline.unwrap(), async {
        metadata.write_u8(1).await?;
        metadata
            .write_all(&auth::exporter(&outer).map_err(err)?)
            .await
            .map_err(err)?;
        write_address(&mut metadata, last).await?;
        metadata.write_u64(remaining_millis).await
    })
    .await
    .map_err(err)??;
    let mut credit = tokio::time::timeout_at(stage_deadline.unwrap(), inner.accept_uni())
        .await
        .map_err(err)?
        .map_err(err)?;
    let addresses = async {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            tick.tick().await;
            let addr = outer.remote_address();
            if addr != last {
                if write_address(&mut metadata, addr).await.is_err() {
                    return;
                }
                last = addr;
            }
        }
    };
    let outer_streams = streams(&outer, &inner);
    let inner_streams = streams(&inner, &outer);
    tokio::pin!(addresses, outer_streams, inner_streams);
    let mut slot = Some(slot);
    let mut close = None;
    loop {
        let current_deadline = stage_deadline;
        let idle = async move {
            if let Some(deadline) = current_deadline {
                tokio::time::sleep_until(deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            _=idle=>{close=Some(Code::Timeout);break},
            update=credit.read_u32()=>{
                let Ok(update)=update else {break};
                let stage=match update {
                    STAGE_HELLO=>Some(crate::preauth::Stage::Hello),
                    STAGE_AUTHENTICATION=>Some(crate::preauth::Stage::Authentication),
                    _=>None,
                };
                if let Some(stage)=stage {
                    if let Some(active)=slot.as_mut()
                        && active.stage()!=stage
                    {
                        if !active.advance(stage) {
                            close=Some(Code::LimitExceeded);
                            break;
                        }
                        stage_deadline=Some(active.deadline(stage.idle()));
                    }
                } else {
                    // Only the core grants additional streams after authentication.
                    if update > 1 {
                        drop(slot.take());
                        stage_deadline=None;
                    }
                    outer.set_max_concurrent_bi_streams(update.into());
                }
            },
            _=outer.closed()=>break,
            _=inner.closed()=>break,
            _=&mut addresses=>break,
            _=&mut outer_streams=>break,
            _=&mut inner_streams=>break,
        }
    }
    if let Some(code) = close {
        outer.close(code.varint(), b"");
        inner.close(code.varint(), b"");
    } else {
        match (outer.close_reason(), inner.close_reason()) {
            (Some(e), _) => propagate(&inner, e),
            (_, Some(e)) => propagate(&outer, e),
            _ => {
                outer.close(Code::InternalError.varint(), b"");
                inner.close(Code::InternalError.varint(), b"");
            }
        }
    }
    Ok(())
}
fn propagate(c: &Connection, reason: quinn::ConnectionError) {
    match reason {
        quinn::ConnectionError::ApplicationClosed(end) => c.close(end.error_code, &end.reason),
        _ => c.close(Code::InternalError.varint(), b""),
    }
}
async fn streams(from: &Connection, to: &Connection) -> quinn::ConnectionError {
    loop {
        let (a, b) = match from.accept_bi().await {
            Ok(stream) => stream,
            Err(e) => return e,
        };
        let (c, d) = match to.open_bi().await {
            Ok(stream) => stream,
            Err(e) => return e,
        };
        tokio::spawn(copy(b, c));
        tokio::spawn(copy(d, a));
    }
}
async fn copy(mut recv: RecvStream, mut send: SendStream) {
    let stopped = send.stopped();
    let relay = async {
        loop {
            match recv.read_chunk(16384, true).await {
                Ok(Some(chunk)) => {
                    if let Err(e) = send.write_chunk(chunk.bytes).await {
                        if let quinn::WriteError::Stopped(code) = e {
                            let _ = recv.stop(code);
                        }
                        return;
                    }
                }
                Ok(None) => {
                    let _ = send.finish();
                    return;
                }
                Err(quinn::ReadError::Reset(code)) => {
                    let _ = send.reset(code);
                    return;
                }
                Err(_) => {
                    let _ = send.reset(Code::InternalError.varint());
                    return;
                }
            }
        }
    };
    tokio::select! {_=relay=>{},r=stopped=>if let Ok(Some(code))=r{let _=recv.stop(code);}}
}
