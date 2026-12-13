//! A single-use OS broker holds the native command and its PTY or pipes.
use super::*;
use crate::wire::Message;
use std::io;

enum SessionIo {
    #[cfg(unix)]
    Pty(Arc<Master>),
    #[cfg(windows)]
    Pty(crate::windows_session::PtyInput),
    Pipes(tokio::sync::Mutex<Option<ChildStdin>>),
}

/// Output of the program: the PTY master, or standard output and error.
enum Output {
    Pty(Arc<Master>),
    Pipes {
        stdout: Option<ChildStdout>,
        stderr: Option<ChildStderr>,
        err_buf: Vec<u8>,
    },
}

impl Output {
    /// The next piece of output; `None` at the end of all output. Cancel safe:
    /// nothing is read unless it is returned.
    async fn next(&mut self, buf: &mut [u8]) -> std::io::Result<Option<Piece>> {
        match self {
            Self::Pty(master) => match master.read(buf).await? {
                0 => Ok(None),
                n => Ok(Some((TERMINAL_DATA, buf[..n].into()))),
            },
            Self::Pipes {
                stdout,
                stderr,
                err_buf,
            } => loop {
                let (kind, n) = tokio::select! {
                    n = read(stdout, buf), if stdout.is_some() => (TERMINAL_DATA, n?),
                    n = read(stderr, err_buf), if stderr.is_some() => (TERMINAL_STDERR, n?),
                    else => return Ok(None),
                };
                if n == 0 {
                    match kind {
                        TERMINAL_DATA => *stdout = None,
                        _ => *stderr = None,
                    }
                    continue;
                }
                let data = if kind == TERMINAL_DATA {
                    &buf[..n]
                } else {
                    &err_buf[..n]
                };
                return Ok(Some((kind, data.into())));
            },
        }
    }
}

async fn read(
    pipe: &mut Option<impl tokio::io::AsyncRead + Unpin>,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    match pipe {
        Some(pipe) => pipe.read(buf).await,
        None => pending().await,
    }
}

use crate::cbor;
use aws_lc_rs::{
    digest,
    rand::SystemRandom,
    signature::{self, Ed25519KeyPair},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::process::Stdio;

pub(crate) const ROLE: &str = "__stpt-session-os-broker";
const READY: u8 = 0xf9;
const MAX_FRAME: usize = 160 * 1024;
const STARTUP: Duration = Duration::from_secs(20);
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
pub(crate) fn signer() -> io::Result<Ed25519KeyPair> {
    let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(error)?;
    Ed25519KeyPair::from_pkcs8(der.as_ref()).map_err(error)
}

fn manifest(
    id: SessionId,
    owner: &str,
    scope: &str,
    challenge: SessionId,
    launch: &[u8],
) -> Vec<u8> {
    cbor::encode(&Value::Array(vec![
        Value::Text(ROLE.into()),
        registry::id_value(id),
        Value::Text(owner.into()),
        Value::Text(scope.into()),
        registry::id_value(challenge),
        Value::Bytes(digest::digest(&digest::SHA256, launch).as_ref().into()),
    ]))
}
async fn frame(input: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let n = input.read_u32().await? as usize;
    if !(1..=MAX_FRAME).contains(&n) {
        return Err(invalid());
    }
    let mut data = vec![0; n];
    input.read_exact(&mut data).await?;
    Ok(data)
}
async fn send(out: &mut (impl tokio::io::AsyncWrite + Unpin), data: &[u8]) -> io::Result<()> {
    if !(1..=MAX_FRAME).contains(&data.len()) {
        return Err(invalid());
    }
    out.write_u32(data.len() as u32).await?;
    out.write_all(data).await?;
    out.flush().await
}

pub(super) struct Launched {
    pub control: Control,
    pub events: Events,
    #[cfg(unix)]
    pub leader: u32,
    #[cfg(windows)]
    pub membership: crate::windows_session::membership::Membership,
}
pub(super) struct Events(tokio::process::ChildStdout);
impl Events {
    pub async fn next(&mut self) -> io::Result<Event> {
        let m = Message::decode(&frame(&mut self.0).await?).map_err(error)?;
        match m.kind {
            TERMINAL_DATA | TERMINAL_STDERR => Ok(Event::Output((
                m.kind,
                crate::terminal::data_of(&m).map_err(error)?.to_vec().into(),
            ))),
            crate::wire::TERMINAL_EXIT => Ok(Event::Exit(Exit::from_message(&m).map_err(error)?)),
            _ => Err(invalid()),
        }
    }
}
struct Input {
    bytes: Vec<u8>,
    ack: Option<tokio::sync::oneshot::Sender<io::Result<()>>>,
}
pub(super) struct Control {
    #[cfg(target_os = "linux")]
    pub mounts: Option<crate::fuse_mount::broker::Client>,
    pub pty: bool,
    input: mpsc::Sender<Input>,
    signals: tokio::sync::Mutex<tokio::process::ChildStdin>,
}
impl Control {
    pub async fn write(&self, data: &[u8]) -> io::Result<()> {
        let size = READ_SIZE;
        #[cfg(test)]
        let size = size.min(crate::audit::recording::review_write_size(data).max(1));
        for piece in data.chunks(size) {
            self.input(crate::terminal::data(TERMINAL_DATA, piece))
                .await?;
            #[cfg(test)]
            if size == 1 && data == b"xy" && piece == b"x" {
                crate::audit::recording::SHORT_WRITE
                    .get()
                    .unwrap()
                    .notified()
                    .await;
            }
        }
        Ok(())
    }
    async fn input(&self, msg: Message) -> io::Result<()> {
        let (ack, rx) = tokio::sync::oneshot::channel();
        self.input
            .send(Input {
                bytes: msg.encode(),
                ack: Some(ack),
            })
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        rx.await.map_err(|_| io::ErrorKind::BrokenPipe)?
    }
    pub async fn eof(&self) -> io::Result<()> {
        self.input(crate::terminal::eof()).await
    }
    pub fn resize(&self, size: Size) -> io::Result<()> {
        self.input
            .try_send(Input {
                bytes: size.resize_message().encode(),
                ack: None,
            })
            .map_err(error)
    }
    pub async fn signal(&self, signal: Signal, all: bool) {
        #[cfg(unix)]
        let id = crate::terminal::signal_id(signal as i32) as u8;
        #[cfg(windows)]
        let id = signal as u8;
        // A single byte is a whole request, including the target selector.
        let _ = self
            .signals
            .lock()
            .await
            .write_u8(id | if all { 0x80 } else { 0 })
            .await;
    }
}

pub(super) async fn launch(
    account: &Account,
    id: SessionId,
    open: &Open,
    env: &[(String, String)],
    grace: Duration,
    registry: &registry::Client,
) -> io::Result<Launched> {
    #[cfg(unix)]
    let scope = account.uid.to_string();
    #[cfg(windows)]
    let scope = account.sid.clone();
    #[cfg(test)]
    static TEST_KEY: std::sync::LazyLock<Ed25519KeyPair> =
        std::sync::LazyLock::new(|| signer().unwrap());
    let key = match registry {
        registry::Client::Remote(s) => s.broker_key,
        #[cfg(test)]
        registry::Client::Local(_) => {
            use signature::KeyPair;
            TEST_KEY.public_key().as_ref().try_into().unwrap()
        }
    };
    #[cfg(target_os = "linux")]
    let image = std::path::PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let image = std::env::current_exe()?;
    let mut cmd = tokio::process::Command::new(image);
    #[cfg(not(test))]
    cmd.arg(ROLE);
    #[cfg(test)]
    cmd.args([
        "--exact",
        "session::broker::child_entry",
        "--ignored",
        "--nocapture",
    ]);
    cmd.env("STPT_BROKER_VERIFY", STANDARD.encode(key));
    #[cfg(windows)]
    cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    #[cfg(target_os = "linux")]
    let mounts = crate::fuse_mount::available()
        .then(crate::fuse_mount::broker::pair)
        .transpose()?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let mount_fd = mounts.as_ref().map(|(_, socket)| socket.as_raw_fd());
        let local = env
            .iter()
            .find(|(k, _)| k == "STPT_LOCAL_FD")
            .map(|(_, v)| v.parse::<i32>().map_err(error))
            .transpose()?;
        cmd.env_remove("STPT_BROKER_LOCAL_FD");
        if let Some(fd) = local {
            cmd.env("STPT_BROKER_LOCAL_FD", fd.to_string());
        }
        if let Some(fd) = mount_fd {
            cmd.env("STPT_BROKER_MOUNTS", fd.to_string());
        } else {
            cmd.env_remove("STPT_BROKER_MOUNTS");
        }
        // Only the private mount channel and this command's local API descriptor cross exec.
        unsafe {
            cmd.pre_exec(move || {
                if nix::libc::syscall(
                    nix::libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    nix::libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                for fd in [mount_fd, local].into_iter().flatten() {
                    if nix::libc::fcntl(fd, nix::libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    let verifier = crate::windows_session::membership::Pending::new(id, &account.sid)?;
    let fields = vec![
        Value::Text(account.name.clone()),
        Value::Text(scope.clone()),
        registry::id_value(id),
        Value::Bytes(open.to_message().encode()),
        Value::Array(
            env.iter()
                .filter(|(k, _)| k != "STPT_LOCAL_FD")
                .map(|(k, v)| Value::Array(vec![Value::Text(k.clone()), Value::Text(v.clone())]))
                .collect(),
        ),
        Value::Uint(grace.as_nanos().try_into().map_err(error)?),
        #[cfg(windows)]
        registry::id_value(verifier.challenge),
    ];
    let payload = cbor::encode(&Value::Array(fields));
    let (reader, writer) = std::io::pipe()?;
    #[cfg(target_os = "linux")]
    let remote = if crate::server::launcher::active() {
        use std::os::fd::AsRawFd;
        let mount = mounts.as_ref().map(|(_, socket)| socket.as_raw_fd());
        let local = env
            .iter()
            .find(|(k, _)| k == "STPT_LOCAL_FD")
            .map(|(_, v)| v.parse::<i32>().map_err(error))
            .transpose()?;
        Some(crate::server::launcher::launch(&reader, mount, local).await?)
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let remote = None;
    let (child, pid, mut ctrl, mut out) = if let Some((pid, ctrl, out)) = remote {
        (None, pid, ctrl, out)
    } else {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(reader))
            .kill_on_drop(true)
            .spawn()?;
        let pid = child.id().ok_or_else(invalid)?;
        let ctrl = child.stdin.take().ok_or_else(invalid)?;
        let out = child.stdout.take().ok_or_else(invalid)?;
        (Some(child), pid, ctrl, out)
    };
    let leader = timeout(STARTUP, async {
        let first = out.read_u8().await?;
        #[cfg(test)]
        let first = {
            let mut b = first;
            for _ in 0..256 {
                if b == READY {
                    break;
                }
                b = out.read_u8().await?
            }
            b
        };
        if first != READY {
            return Err(invalid());
        }
        let mut nonce = [0; 16];
        out.read_exact(&mut nonce).await?;
        let m = manifest(id, &account.name, &scope, SessionId(nonce), &payload);
        let sig = match registry {
            registry::Client::Remote(s) => s.approve_broker(&m).await?,
            #[cfg(test)]
            registry::Client::Local(_) => TEST_KEY.sign(&m).as_ref().to_vec(),
        };
        if sig.len() != 64 {
            return Err(denied());
        }
        ctrl.write_all(&sig).await?;
        send(&mut ctrl, &payload).await?;
        match out.read_u8().await? {
            READY => out.read_u32().await,
            0 => Err(error(
                String::from_utf8_lossy(&frame(&mut out).await?).into_owned(),
            )),
            _ => Err(invalid()),
        }
    })
    .await??;
    #[cfg(windows)]
    let membership = timeout(STARTUP, verifier.accept()).await??;
    tracing::info!(session=%id,account=?account.name,leader,pid,"Session OS broker ready");
    if let Some(mut child) = child {
        tokio::spawn(async move {
            let _ = child.wait().await;
        });
    }
    #[cfg(unix)]
    let fd: std::os::fd::OwnedFd = writer.into();
    #[cfg(windows)]
    let fd: std::os::windows::io::OwnedHandle = writer.into();
    let mut writer = tokio::fs::File::from_std(std::fs::File::from(fd));
    let (input, mut rx) = mpsc::channel::<Input>(16);
    tokio::spawn(async move {
        while let Some(input) = rx.recv().await {
            let result = send(&mut writer, &input.bytes).await;
            let failed = result.is_err();
            if let Some(ack) = input.ack {
                let _ = ack.send(result);
            }
            if failed {
                break;
            }
        }
    });
    Ok(Launched {
        control: Control {
            #[cfg(target_os = "linux")]
            mounts: mounts.map(|(client, _)| client),
            pty: open.size.is_some(),
            input,
            signals: tokio::sync::Mutex::new(ctrl),
        },
        events: Events(out),
        #[cfg(unix)]
        leader,
        #[cfg(windows)]
        membership,
    })
}

struct Launch {
    account: Account,
    #[cfg(windows)]
    id: SessionId,
    open: Open,
    env: Vec<(String, String)>,
    grace: Duration,
    #[cfg(windows)]
    challenge: SessionId,
}
impl Launch {
    fn verify(payload: &[u8], nonce: SessionId, sig: &[u8]) -> io::Result<Self> {
        use Value::{Array, Bytes, Text, Uint};
        let Array(fields) = cbor::decode(payload).map_err(error)? else {
            return Err(invalid());
        };
        let [
            Text(owner),
            Text(scope),
            id,
            Bytes(open),
            Array(environment),
            Uint(grace),
            extra @ ..,
        ] = fields.as_slice()
        else {
            return Err(invalid());
        };
        let id = registry::session_id(id).ok_or_else(invalid)?;
        let key = STANDARD
            .decode(std::env::var("STPT_BROKER_VERIFY").map_err(error)?)
            .map_err(error)?;
        signature::UnparsedPublicKey::new(&signature::ED25519, key)
            .verify(&manifest(id, owner, scope, nonce, payload), sig)
            .map_err(|_| denied())?;
        #[cfg(unix)]
        let account = Account::lookup(owner)?
            .filter(|a| a.uid.to_string() == *scope)
            .ok_or_else(denied)?;
        #[cfg(windows)]
        let account = {
            let a = Account::session(owner, scope)?.ok_or_else(denied)?;
            if a.s4u {
                crate::windows_session::check_local_account(owner, scope)?;
            }
            a
        };
        let open = Open::from_message(&Message::decode(open).map_err(error)?).map_err(error)?;
        if open.session.is_some() || *grace > 60_000_000_000 {
            return Err(invalid());
        }
        let mut env = process::system_environment(&process::SYSTEM_ENVIRONMENT);
        env.extend(open.env.iter().filter(|(k, _)| allowed(k)).cloned());
        env.push(("STPT_SESSION".into(), id.to_string()));
        #[cfg(target_os = "linux")]
        if let Some(value) = std::env::var_os("STPT_BROKER_LOCAL_FD") {
            let fd: i32 = value.to_str().ok_or_else(invalid)?.parse().map_err(error)?;
            if fd <= 2 {
                return Err(invalid());
            }
            if unsafe { nix::libc::fcntl(fd, nix::libc::F_SETFD, nix::libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
            env.push(("STPT_LOCAL_FD".into(), fd.to_string()));
        }
        for pair in environment {
            let Array(pair) = pair else {
                return Err(invalid());
            };
            let [Text(k), Text(v)] = pair.as_slice() else {
                return Err(invalid());
            };
            if !matches!(
                k.as_str(),
                "STPT_HISTORY_SERVER_PID" | "STPT_HISTORY_ENDPOINT"
            ) {
                return Err(invalid());
            }
            env.push((k.clone(), v.clone()));
        }
        #[cfg(windows)]
        let [challenge] = extra else {
            return Err(invalid());
        };
        #[cfg(unix)]
        if !extra.is_empty() {
            return Err(invalid());
        }
        Ok(Self {
            account,
            #[cfg(windows)]
            id,
            open,
            env,
            grace: Duration::from_nanos(*grace),
            #[cfg(windows)]
            challenge: registry::session_id(challenge).ok_or_else(invalid)?,
        })
    }
}
struct Native {
    child: Child,
    input: SessionIo,
    output: Output,
}
impl Launch {
    async fn start(
        &self,
        #[cfg(target_os = "linux")] namespace: Option<Arc<std::fs::File>>,
    ) -> io::Result<Native> {
        let program = match &self.open.command {
            None => Program::LoginShell,
            Some(Command::Line(s)) => Program::Shell(s.clone()),
            Some(Command::Argv(v)) => Program::Argv(v.clone()),
        };
        #[cfg(target_os = "linux")]
        let spawn =
            |io| process::spawn_in(&self.account, &program, &self.env, io, namespace.clone());
        #[cfg(not(target_os = "linux"))]
        let spawn = |io| process::spawn(&self.account, &program, &self.env, io);
        let native = self.open.size.zip(self.open.term.as_ref());
        #[cfg(windows)]
        let native = native.filter(|_| !self.account.s4u);
        if let Some((size, term)) = native {
            let Pty { master, slave } = Pty::open(size)?;
            let child = spawn(Io::Pty {
                slave,
                term: term.clone(),
            })?;
            let master = Arc::new(master);
            #[cfg(unix)]
            let input = SessionIo::Pty(master.clone());
            #[cfg(windows)]
            let input = SessionIo::Pty(crate::windows_session::PtyInput::Native(master.clone()));
            return Ok(Native {
                child,
                input,
                output: Output::Pty(master),
            });
        }
        let mut child = spawn(Io::Pipes)?;
        #[cfg(windows)]
        if self.account.s4u {
            let history = self
                .env
                .iter()
                .find(|(k, _)| k == "STPT_HISTORY_SERVER_PID")
                .map(|(_, v)| v.parse().map_err(error))
                .transpose()?
                .unwrap_or(0);
            let request = crate::windows_session::command_request(
                &self.open,
                self.id,
                self.grace,
                self.challenge,
                history,
            );
            send(child.stdin.as_mut().ok_or_else(invalid)?, &request).await?;
            if child.stdout.as_mut().ok_or_else(invalid)?.read_u8().await?
                != crate::windows_session::READY
            {
                return Err(invalid());
            }
            if self.open.size.is_some() {
                drop(child.stderr.take());
            }
        }
        let stdin = child.stdin.take();
        #[cfg(windows)]
        let input = if self.open.size.is_some() {
            SessionIo::Pty(crate::windows_session::PtyInput::relay(
                stdin.ok_or_else(invalid)?,
            ))
        } else {
            SessionIo::Pipes(tokio::sync::Mutex::new(stdin))
        };
        #[cfg(unix)]
        let input = SessionIo::Pipes(tokio::sync::Mutex::new(stdin));
        let output = Output::Pipes {
            stdout: child.stdout.take(),
            stderr: child.stderr.take(),
            err_buf: vec![0; READ_SIZE],
        };
        Ok(Native {
            child,
            input,
            output,
        })
    }
}

async fn feed(input: &SessionIo) -> io::Result<()> {
    #[cfg(unix)]
    let fd = {
        use std::os::fd::AsFd;
        io::stderr().as_fd().try_clone_to_owned()?
    };
    #[cfg(windows)]
    let fd = {
        use std::os::windows::io::AsHandle;
        io::stderr().as_handle().try_clone_to_owned()?
    };
    #[cfg(target_os = "linux")]
    let mut pipe = tokio::net::unix::pipe::Receiver::from_owned_fd(fd)?;
    #[cfg(not(target_os = "linux"))]
    let mut pipe = tokio::fs::File::from_std(std::fs::File::from(fd));
    loop {
        let msg = Message::decode(&frame(&mut pipe).await?).map_err(error)?;
        match (&input, msg.kind) {
            (SessionIo::Pty(master), TERMINAL_DATA) => {
                let _ = master
                    .write_all(crate::terminal::data_of(&msg).map_err(error)?)
                    .await;
            }
            (SessionIo::Pty(master), crate::wire::TERMINAL_RESIZE) => {
                master.resize(Size::from_resize(&msg).map_err(error)?)?
            }
            (SessionIo::Pipes(stdin), TERMINAL_DATA) => {
                let mut guard = stdin.lock().await;
                if let Some(pipe) = guard.as_mut()
                    && pipe
                        .write_all(crate::terminal::data_of(&msg).map_err(error)?)
                        .await
                        .is_err()
                {
                    *guard = None
                }
            }
            (SessionIo::Pipes(stdin), crate::wire::TERMINAL_EOF) => {
                stdin.lock().await.take();
            }
            _ => return Err(invalid()),
        }
    }
}

async fn deliver(
    account: &Account,
    leader: Pid,
    input: &SessionIo,
    signal: Signal,
    all: bool,
) -> io::Result<()> {
    if !all && let SessionIo::Pty(master) = input {
        #[cfg(windows)]
        if signal == Signal::SIGINT {
            return master.write_all(&[3]).await;
        }
        #[cfg(unix)]
        {
            let group = master.foreground_group()?;
            if group.as_raw() <= 0 {
                return Err(invalid());
            }
            #[cfg(target_os = "linux")]
            return process::signal_group_sync(account, group, signal);
            #[cfg(not(target_os = "linux"))]
            return process::signal_group(account, group, signal).await;
        }
    }
    let groups = if all && matches!(input, SessionIo::Pty(_)) {
        #[cfg(target_os = "linux")]
        {
            broker_groups(leader)?
        }
        #[cfg(not(target_os = "linux"))]
        {
            process::groups_in_session(leader)
        }
    } else {
        vec![leader]
    };
    for group in groups {
        #[cfg(target_os = "linux")]
        process::signal_group_sync(account, group, signal)?;
        #[cfg(not(target_os = "linux"))]
        process::signal_group(account, group, signal).await?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn broker_groups(leader: Pid) -> io::Result<Vec<Pid>> {
    let mut groups = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir("/proc")? {
        let Some(pid) = entry?
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
        else {
            continue;
        };
        let pid = Pid::from_raw(pid);
        if let Ok(group) = nix::unistd::getpgid(Some(pid))
            && nix::unistd::getsid(Some(pid)) == Ok(leader)
        {
            groups.insert(group);
        }
    }
    Ok(groups.into_iter().collect())
}

#[cfg(target_os = "linux")]
fn confine(all_threads: bool) -> io::Result<()> {
    use nix::libc;
    nix::sys::prctl::set_no_new_privs()?;
    // Only enumeration of process ids. Session and group IDs come from the kernel.
    crate::linux_sandbox::filesystem_rules([(std::path::Path::new("/proc"), 1 << 3)])?;
    crate::linux_sandbox::filter_with_arguments(
        &[
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_readv,
            libc::SYS_writev,
            libc::SYS_close,
            libc::SYS_fcntl,
            libc::SYS_fstat,
            libc::SYS_newfstatat,
            libc::SYS_statx,
            libc::SYS_openat,
            libc::SYS_getdents64,
            libc::SYS_getsid,
            libc::SYS_getpgid,
            libc::SYS_geteuid,
            libc::SYS_getpid,
            libc::SYS_gettid,
            libc::SYS_epoll_ctl,
            libc::SYS_epoll_pwait,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_epoll_wait,
            libc::SYS_wait4,
            libc::SYS_waitid,
            libc::SYS_kill,
            libc::SYS_pidfd_send_signal,
            libc::SYS_setgroups,
            libc::SYS_setgid,
            libc::SYS_setuid,
            libc::SYS_set_robust_list,
            libc::SYS_rt_sigprocmask,
            libc::SYS_rt_sigreturn,
            libc::SYS_clock_gettime,
            libc::SYS_futex,
            libc::SYS_brk,
            libc::SYS_mmap,
            libc::SYS_munmap,
            libc::SYS_mremap,
            libc::SYS_madvise,
            libc::SYS_mprotect,
            libc::SYS_exit,
            libc::SYS_exit_group,
        ],
        false,
        all_threads,
        &[
            (libc::SYS_ioctl, 1, libc::TIOCGPGRP as u32),
            (libc::SYS_ioctl, 1, libc::TIOCSWINSZ as u32),
            (
                libc::SYS_clone,
                0,
                (libc::CLONE_CHILD_SETTID | libc::CLONE_CHILD_CLEARTID | libc::SIGCHLD) as u32,
            ),
            (libc::SYS_clone, 0, libc::SIGCHLD as u32),
        ],
    )
}

async fn supervise(
    native: Native,
    launch: &Launch,
    ctrl: &mut (impl tokio::io::AsyncRead + Unpin),
    out: &mut (impl tokio::io::AsyncWrite + Unpin),
) -> io::Result<()> {
    let Native {
        mut child,
        input,
        mut output,
    } = native;
    let pid = child.id().ok_or_else(invalid)?;
    let leader = Pid::from_raw(pid as i32);
    #[cfg(windows)]
    let membership = if !launch.account.s4u {
        Some(
            crate::windows_session::membership::connect(
                launch.id,
                &launch.account.sid,
                &launch.challenge.0,
            )
            .await?,
        )
    } else {
        None
    };
    out.write_u8(READY).await?;
    out.write_u32(pid).await?;
    out.flush().await?;
    let run = async {
        let mut reaped = false;
        let input_task = feed(&input);
        tokio::pin!(input_task);
        let mut feed_open = true;
        let (exited, mut exit) = watch::channel(None);
        let wait = async {
            let mut connected = true;
            let status = loop {
                tokio::select! {
                    result=child.wait()=>break result?,
                    byte=ctrl.read_u8(),if connected=>{
                        match byte{
                            Ok(b) if (1..=7).contains(&(b&0x7f))=>{
                                let number=crate::terminal::platform_signal(u64::from(b&0x7f)).ok_or_else(invalid)?;
                                let sig=Signal::try_from(number).map_err(|_|invalid())?;
                                let _=deliver(&launch.account,leader,&input,sig,b&0x80!=0).await;
                            }
                            _=>{connected=false;deliver(&launch.account,leader,&input,Signal::SIGKILL,true).await?;}
                        }
                    }
                    _=&mut input_task,if feed_open=>{feed_open=false;}
                }
            };
            reaped = true;
            exited.send_replace(Some(Instant::now() + launch.grace));
            Ok::<_, io::Error>(Exit::from_status(status))
        };
        let drain = async {
            let mut buf = vec![0; READ_SIZE];
            loop {
                let deadline = *exit.borrow_and_update();
                let next = tokio::select! {
                    result=output.next(&mut buf)=>result?,
                    _=exit.changed(),if deadline.is_none()=>continue,
                    _=async{if let Some(d)=deadline{sleep_until(d).await}else{pending().await}}=>break,
                };
                let Some((kind, bytes)) = next else { break };
                send(out, &crate::terminal::data(kind, &bytes).encode()).await?;
            }
            Ok::<_, io::Error>(())
        };
        let result = tokio::try_join!(wait, drain);
        if result.is_err() && !reaped {
            let _ = deliver(&launch.account, leader, &input, Signal::SIGKILL, true).await;
            let _ = child.wait().await;
        }
        #[cfg(windows)]
        if let SessionIo::Pty(master) = &input {
            master.close();
        }
        let (status, ()) = result?;
        send(out, &status.to_message().encode()).await
    };
    #[cfg(windows)]
    if let Some(pipe) = membership {
        return crate::windows_session::membership::supervise(pipe, pid, run).await;
    }
    run.await
}

async fn run() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    use std::os::fd::AsFd;
    #[cfg(target_os = "linux")]
    let mut ctrl =
        tokio::net::unix::pipe::Receiver::from_owned_fd(io::stdin().as_fd().try_clone_to_owned()?)?;
    #[cfg(target_os = "linux")]
    let mut out =
        tokio::net::unix::pipe::Sender::from_owned_fd(io::stdout().as_fd().try_clone_to_owned()?)?;
    #[cfg(not(target_os = "linux"))]
    let mut ctrl = tokio::io::stdin();
    #[cfg(not(target_os = "linux"))]
    let mut out = tokio::io::stdout();
    let nonce = SessionId::generate();
    out.write_u8(READY).await?;
    out.write_all(&nonce.0).await?;
    out.flush().await?;
    let mut sig = [0; 64];
    ctrl.read_exact(&mut sig).await?;
    let payload = frame(&mut ctrl).await?;
    let launch = Launch::verify(&payload, nonce, &sig)?;
    #[cfg(target_os = "linux")]
    let mounts = crate::fuse_mount::broker::inherited()?;
    let native = match launch
        .start(
            #[cfg(target_os = "linux")]
            mounts.as_ref().map(|(_, ns)| ns.clone()),
        )
        .await
    {
        Ok(native) => native,
        Err(e) => {
            out.write_u8(0).await?;
            send(&mut out, e.to_string().as_bytes()).await?;
            return Err(e);
        }
    };
    #[cfg(target_os = "linux")]
    let mut custodian = mounts
        .map(|(socket, ns)| {
            crate::fuse_mount::broker::start_custodian(
                socket,
                ns,
                native.child.id().ok_or_else(invalid)?,
                launch.account.uid.as_raw(),
            )
        })
        .transpose()?;
    #[cfg(target_os = "linux")]
    confine(true)?;
    let result = supervise(native, &launch, &mut ctrl, &mut out).await;
    #[cfg(target_os = "linux")]
    if let Some(ref mut child) = custodian {
        drop(child.stdin.take());
        if !child.wait().await?.success() {
            return Err(error("mount custodian failed"));
        }
    }
    result
}
pub(crate) fn entry() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    let mut builder = tokio::runtime::Builder::new_current_thread();
    #[cfg(not(target_os = "linux"))]
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    #[cfg(not(target_os = "linux"))]
    builder.worker_threads(2);
    let Ok(rt) = builder.enable_all().build() else {
        return std::process::ExitCode::FAILURE;
    };
    let result = rt.block_on(run());
    rt.shutdown_background();
    if result.is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}
#[cfg(test)]
#[test]
#[ignore = "OS broker subprocess entry point"]
fn child_entry() {
    std::process::exit(if entry() == std::process::ExitCode::SUCCESS {
        0
    } else {
        1
    })
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn broker_sandbox_denies_files_sockets_and_unrelated_ioctls() {
    // Confine only this disposable thread in the shared test harness.
    std::thread::spawn(|| {
        std::fs::File::open("/proc/self/status").unwrap();
        confine(false).unwrap();
        assert!(std::fs::read_dir("/proc").unwrap().next().is_some());
        assert_eq!(
            std::fs::File::open("/proc/self/status")
                .unwrap_err()
                .raw_os_error(),
            Some(nix::libc::EACCES)
        );
        assert_eq!(
            std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap_err()
                .raw_os_error(),
            Some(nix::libc::EPERM)
        );
        assert_eq!(
            unsafe {
                nix::libc::ioctl(
                    -1,
                    nix::libc::TIOCGWINSZ,
                    std::ptr::null_mut::<nix::libc::winsize>(),
                )
            },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(nix::libc::EPERM)
        );
    })
    .join()
    .unwrap();
}
