//! Private transport-to-authority IPC. Connection workers have neither endpoint.
use crate::{
    auth::AuthRequest,
    authorized::{Authorizer, Right, Rights, SystemAccounts},
    config,
    wire::{Code, Failure, Message},
};
use aws_lc_rs::{hmac, rand::SystemRandom};
use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
};

#[cfg(target_os = "linux")]
mod sandbox;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod passwd;

#[cfg(unix)]
pub(crate) fn account_uid(name: &str) -> Option<nix::unistd::Uid> {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    if passwd::needs_refresh() {
        return passwd::lookup(name);
    }
    nix::unistd::User::from_name(name)
        .ok()
        .flatten()
        .map(|u| u.uid)
}

pub(crate) const ROLE: &str = "__stpt-authorization-service";
const BROKER_LAUNCH: u8 = 5;
const REGISTRY: u8 = 4;
const LOGIN: u8 = 1;
const CHECK: u8 = 2;
const RELOAD: u8 = 3;
const LIMIT: usize = crate::wire::DEFAULT_MESSAGE_LIMIT as usize + 33;
const DEADLINE: Duration = Duration::from_secs(10);
// Two policy bytes followed by an HMAC-SHA256 tag. Only the authority holds the key.
type Ticket = [u8; 34];
type Binding = [u8; 32];

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn unavailable() -> Failure {
    Failure::new(Code::InternalError, "authorization service unavailable")
}

struct Authority {
    broker_signer: aws_lc_rs::signature::Ed25519KeyPair,
    registry: crate::session_registry::Registry,
    #[cfg(windows)]
    served_sid: String,
    #[cfg(windows)]
    session_accounts: std::collections::BTreeMap<String, String>,
    policy: Authorizer,
    key: hmac::Key,
    config: PathBuf,
    seen_config: bool,
}

impl Authority {
    fn new(policy: Authorizer, config: PathBuf, seen_config: bool) -> io::Result<Self> {
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
            .map_err(|_| io::Error::other("authorization key generation failed"))?;
        Ok(Self {
            broker_signer: crate::session::broker::signer()?,
            registry: crate::session_registry::Registry::new(crate::session::Policy::DEFAULT),
            #[cfg(windows)]
            served_sid: crate::windows_security::current_sid_text()?,
            #[cfg(windows)]
            session_accounts: Default::default(),
            policy,
            key,
            config,
            seen_config,
        })
    }

    fn login(&self, binding: &Binding, request: &AuthRequest) -> Vec<u8> {
        let Ok(accepted) = self.policy.decide(request, binding) else {
            return vec![0];
        };
        let bits = match accepted.rights {
            Rights::Unrestricted => u16::MAX,
            Rights::Allow(bits) => bits,
        };
        #[cfg(windows)]
        let (sid, bits) = match self.session_accounts.get(&accepted.account) {
            Some(sid) => (
                sid,
                bits & ((1 << Right::Create as u8)
                    | (1 << Right::Attach as u8)
                    | (1 << Right::List as u8)
                    | (1 << Right::Manage as u8)
                    | (1 << Right::History as u8)),
            ),
            None => (&self.served_sid, bits),
        };
        #[cfg(windows)]
        let subject = format!("{}\0{}", accepted.account, sid);
        #[cfg(not(windows))]
        let subject = accepted.account;
        let ticket = self.issue(binding, bits, &subject);
        let mut reply = vec![1];
        reply.extend_from_slice(binding);
        reply.extend(ticket);
        #[cfg(windows)]
        {
            reply.extend_from_slice(sid.as_bytes());
            reply.push(0);
        }
        reply.extend_from_slice(accepted.label.as_deref().unwrap_or("").as_bytes());
        reply
    }

    fn issue(&self, binding: &Binding, bits: u16, account: &str) -> Ticket {
        let mut context = hmac::Context::with_key(&self.key);
        context.update(binding);
        context.update(&bits.to_be_bytes());
        context.update(account.as_bytes());
        let mut ticket = [0; 34];
        ticket[..2].copy_from_slice(&bits.to_be_bytes());
        ticket[2..].copy_from_slice(context.sign().as_ref());
        ticket
    }

    fn permits(&self, binding: &Binding, ticket: &Ticket, right: u8, account: &str) -> bool {
        Self::verify(&self.key, binding, ticket, right, account)
    }
    fn verify(
        key: &hmac::Key,
        binding: &Binding,
        ticket: &Ticket,
        right: u8,
        account: &str,
    ) -> bool {
        let mut signed = binding.to_vec();
        signed.extend_from_slice(&ticket[..2]);
        signed.extend_from_slice(account.as_bytes());
        hmac::verify(key, &signed, &ticket[2..]).is_ok()
            && Right::from_tag(right).is_some_and(|r| {
                Rights::Allow(u16::from_be_bytes([ticket[0], ticket[1]])).permits(r)
            })
    }

    fn reload(&mut self) -> io::Result<Vec<u8>> {
        let policies = match config::load_ca_policy(&self.config) {
            Err(config::Error::Read { source, .. })
                if !self.seen_config && source.kind() == io::ErrorKind::NotFound =>
            {
                return Ok(vec![1, 0, 0]);
            }
            r => r.map_err(|e| io::Error::other(e.to_string()))?,
        };
        let changed = self.policy.replace_ca(policies)?;
        self.seen_config = true;
        Ok(vec![
            1,
            u8::from(changed),
            u8::from(self.policy.offers_ca()),
        ])
    }

    fn dispatch(&mut self, request: &[u8]) -> io::Result<Vec<u8>> {
        if let Some(fields) = request.strip_prefix(&[BROKER_LAUNCH]) {
            return Ok(if self.registry.approve_broker(fields) {
                self.broker_signer.sign(fields).as_ref().to_vec()
            } else {
                vec![]
            });
        }
        if let Some(fields) = request.strip_prefix(&[REGISTRY]) {
            let key = &self.key;
            return Ok(self.registry.exchange(fields, |proof, owner, right| {
                let Some((binding, tail)) = proof.split_first_chunk::<32>() else {
                    return false;
                };
                let Some((ticket, sid)) = tail.split_first_chunk::<34>() else {
                    return false;
                };
                #[cfg(windows)]
                let subject = {
                    let Ok(sid) = std::str::from_utf8(sid) else {
                        return false;
                    };
                    format!("{owner}\0{sid}")
                };
                #[cfg(not(windows))]
                let subject = {
                    if !sid.is_empty() {
                        return false;
                    }
                    owner
                };
                #[cfg(windows)]
                let subject = subject.as_str();
                Self::verify(key, binding, ticket, right as u8, subject)
            }));
        }
        if request == [RELOAD] {
            return Ok(self.reload().unwrap_or_else(error_reply));
        }
        let (&op, fields) = request.split_first().ok_or_else(invalid)?;
        let (binding, fields) = fields.split_first_chunk::<32>().ok_or_else(invalid)?;
        match op {
            LOGIN => {
                let msg = Message::decode(fields).map_err(|e| io::Error::other(e.to_string()))?;
                if msg.kind != crate::wire::AUTH_REQUEST {
                    return Err(invalid());
                }
                let request =
                    AuthRequest::from_message(&msg).map_err(|e| io::Error::other(e.to_string()))?;
                Ok(self.login(binding, &request))
            }
            CHECK => {
                let (ticket, fields) = fields.split_first_chunk::<34>().ok_or_else(invalid)?;
                let (right, account) = fields.split_first().ok_or_else(invalid)?;
                let account = std::str::from_utf8(account).map_err(|_| invalid())?;
                Ok(vec![self.permits(binding, ticket, *right, account) as u8])
            }
            _ => Err(invalid()),
        }
    }
}

fn error_reply(e: impl std::fmt::Display) -> Vec<u8> {
    let mut bytes = vec![0];
    bytes.extend(e.to_string().bytes().take(1024));
    bytes
}

fn send(out: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    out.write_all(&(bytes.len() as u32).to_be_bytes())?;
    out.write_all(bytes)?;
    out.flush()
}

fn require_denial<T>(result: io::Result<T>, operation: &str) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(e) => Err(io::Error::other(format!("{operation}: {e}"))),
        Ok(_) => Err(io::Error::other(format!(
            "authorization account can {operation}"
        ))),
    }
}

pub(crate) fn run() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    nix::sys::prctl::set_dumpable(false)?;
    let mut args = std::env::args_os().skip(2);
    let dir = args.next().ok_or_else(invalid)?;
    let audit = args.next().ok_or_else(invalid)?;
    let served_account = args.next().ok_or_else(invalid)?;
    #[cfg(windows)]
    let served_sid = args
        .next()
        .and_then(|v| v.into_string().ok())
        .ok_or_else(invalid)?;
    let expected_identity = args.next().ok_or_else(invalid)?;
    let path = args.next().map(PathBuf::from);
    let mut out = io::stdout().lock();
    let start = || -> io::Result<Authority> {
        if expected_identity != "-" {
            #[cfg(unix)]
            crate::pki::DEDICATED_READER.store(true, Ordering::Relaxed);
            #[cfg(windows)]
            crate::windows_security::DEDICATED_READER.store(true, Ordering::Relaxed);
            #[cfg(windows)]
            if crate::windows_security::current_sid_text()?
                != expected_identity.to_str().ok_or_else(invalid)?
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            #[cfg(target_os = "linux")]
            if nix::unistd::geteuid().to_string()
                != expected_identity.to_str().ok_or_else(invalid)?
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        #[cfg(windows)]
        let mut session_accounts = std::collections::BTreeMap::new();
        let policies = match &path {
            Some(p) => {
                let config = config::load_server(Some(p))
                    .map_err(|e| io::Error::other(e.to_string()))?
                    .0;
                if expected_identity != "-" {
                    let key = config
                        .identity_key
                        .unwrap_or_else(|| config::server_directory().join("server_key"));
                    crate::pki::check_policy(&std::fs::File::open(p)?)?;
                    #[cfg(windows)]
                    let can_read = {
                        use std::os::windows::fs::OpenOptionsExt;
                        crate::windows_security::check(Path::new(&dir))?;
                        std::fs::OpenOptions::new()
                            .access_mode(windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA)
                            .open(key)
                    };
                    #[cfg(not(windows))]
                    let can_read = std::fs::File::open(key);
                    require_denial(can_read, "read Server key")?;
                    require_denial(
                        std::fs::OpenOptions::new().write(true).open(p),
                        "write Server policy",
                    )?;
                    #[cfg(target_os = "linux")]
                    if nix::unistd::access(Path::new(&dir), nix::unistd::AccessFlags::W_OK).is_ok()
                    {
                        return Err(io::Error::other(
                            "authorization account can change authorized_keys directory",
                        ));
                    }
                }
                #[cfg(windows)]
                {
                    session_accounts = config.windows_session_accounts;
                    for (name, sid) in &session_accounts {
                        crate::windows_session::check_local_account(name, sid)?;
                        if served_account.to_str() == Some(name) || sid == &served_sid {
                            return Err(invalid());
                        }
                    }
                }
                config.user_ca
            }
            None => Vec::new(),
        };
        let accounts = SystemAccounts::new(audit == "audit");
        #[cfg(windows)]
        let accounts = accounts.for_transport(
            served_account.into_string().map_err(|_| invalid())?,
            session_accounts.keys().cloned().collect(),
        );
        #[cfg(not(windows))]
        let _ = served_account;
        let config_path = path.clone().unwrap_or_else(config::server_path);
        #[cfg(target_os = "linux")]
        sandbox::restrict_files(&config_path, Path::new(&dir), &policies)?;
        let policy = Authorizer::new(dir.into(), Box::new(accounts));
        policy.replace_ca(policies)?;
        let service = Authority::new(policy, config_path, path.is_some())?;
        #[cfg(windows)]
        let service = Authority {
            served_sid,
            session_accounts,
            ..service
        };
        Ok(service)
    };
    let mut authority = match start() {
        Ok(a) => a,
        Err(e) => {
            send(&mut out, &error_reply(e))?;
            return Ok(());
        }
    };
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    #[cfg(target_os = "linux")]
    let (reader_started, wait_for_reader) = std::sync::mpsc::sync_channel(0);
    #[cfg(target_os = "linux")]
    let (release_reader, confined) = std::sync::mpsc::sync_channel(0);
    std::thread::Builder::new().spawn(move || {
        let mut input = io::stdin().lock();
        // glibc and Rust must finish thread startup before TSYNC. No IPC
        // frame is parsed until both threads have entered the filter.
        #[cfg(target_os = "linux")]
        if reader_started.send(()).is_err() || confined.recv().is_err() {
            return;
        }
        while let Ok(request) = read_request(&mut input) {
            if tx.send(request).is_err() {
                break;
            }
        }
    })?;
    #[cfg(target_os = "linux")]
    wait_for_reader.recv().map_err(io::Error::other)?;
    // The reader inherits Landlock. TSYNC covers it and the dispatcher before
    // the parent receives readiness and can send its first request.
    #[cfg(target_os = "linux")]
    if let Err(error) = sandbox::install_filter() {
        send(&mut out, &error_reply(error))?;
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    release_reader.send(()).map_err(io::Error::other)?;
    let mut ready = vec![1, authority.policy.offers_ca() as u8];
    ready.extend(std::process::id().to_be_bytes());
    use aws_lc_rs::signature::KeyPair;
    ready.extend(authority.broker_signer.public_key().as_ref());
    send(&mut out, &ready)?;
    let mut tick = std::time::Instant::now() + Duration::from_secs(1);
    loop {
        let now = std::time::Instant::now();
        if now >= tick {
            authority.registry.expire(now);
            tick = now + Duration::from_secs(1);
        }
        match rx.recv_timeout(tick.saturating_duration_since(now)) {
            Ok(request) => send(&mut out, &authority.dispatch(&request)?)?,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

fn read_request(input: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    input.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if !(1..=LIMIT).contains(&n) {
        return Err(invalid());
    }
    let mut data = vec![0; n];
    input.read_exact(&mut data)?;
    Ok(data)
}

struct Job {
    request: Vec<u8>,
    answer: oneshot::Sender<Vec<u8>>,
}
#[derive(Clone)]
pub(crate) struct Service {
    pub(crate) broker_key: [u8; 32],
    executor: tokio::runtime::Handle,
    queue: mpsc::Sender<Job>,
    offers_ca: Arc<AtomicBool>,
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
type Replies = tokio::net::UnixStream;
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
type Replies = tokio::process::ChildStdout;

async fn reply(input: &mut Replies, _op: Option<&u8>) -> io::Result<Vec<u8>> {
    let n = input.read_u32().await? as usize;
    // At most one fixed-path lookup inside the original RPC deadline.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    let n = if n == 0 && matches!(_op.copied(), Some(LOGIN | BROKER_LAUNCH)) {
        passwd::provide(input)?;
        input.read_u32().await? as usize
    } else {
        n
    };
    if !(1..=LIMIT).contains(&n) {
        return Err(invalid());
    }
    let mut bytes = vec![0; n];
    input.read_exact(&mut bytes).await?;
    Ok(bytes)
}

impl Service {
    pub(crate) async fn lost(&self) {
        self.queue.closed().await;
    }

    pub(crate) async fn start(
        dir: &Path,
        path: Option<&Path>,
        account: Option<&str>,
    ) -> io::Result<Self> {
        let dir = dir.to_owned();
        let path = path.map(Path::to_owned);
        let account = account.map(str::to_owned);
        let (ready, rx) = oneshot::channel();
        std::thread::Builder::new()
            .name("stpt-authority-ipc".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = ready.send(Err(e));
                        return;
                    }
                };
                runtime.block_on(async move {
                    match Self::connect(&dir, path.as_deref(), account.as_deref()).await {
                        Ok((service, driver)) => {
                            let _ = ready.send(Ok(service));
                            let _ = driver.await;
                        }
                        Err(e) => {
                            let _ = ready.send(Err(e));
                        }
                    }
                });
            })?;
        rx.await
            .map_err(|_| io::Error::other("authorization IPC startup stopped"))?
    }

    async fn connect(
        dir: &Path,
        path: Option<&Path>,
        account: Option<&str>,
    ) -> io::Result<(Self, tokio::task::JoinHandle<()>)> {
        #[cfg(target_os = "linux")]
        let image = PathBuf::from("/proc/self/exe");
        #[cfg(not(target_os = "linux"))]
        let image = std::env::current_exe()?;
        #[cfg(unix)]
        let audit = crate::audit::enabled();
        #[cfg(not(unix))]
        let audit = false;
        let mut cmd = tokio::process::Command::new(&image);
        let mut identity = String::from("-");
        #[cfg(target_os = "linux")]
        let user = account
            .map(|name| {
                nix::unistd::User::from_name(name)?
                    .ok_or_else(|| io::Error::other("unknown authorization account"))
            })
            .transpose()?;
        #[cfg(target_os = "linux")]
        if let Some(u) = &user {
            if u.uid.is_root() || u.uid == nix::unistd::geteuid() {
                return Err(io::Error::other(
                    "authorization account must have a distinct non-root UID",
                ));
            }
            identity = u.uid.to_string();
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        if account.is_some() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        #[cfg(not(windows))]
        let served = "-";
        #[cfg(windows)]
        let served = crate::process::Account::current_name()?;
        #[cfg(windows)]
        if let Some(sid) = account {
            if !sid.starts_with("S-1-5-21-")
                || !sid[9..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
                || sid == crate::windows_security::current_sid_text()?
            {
                return Err(io::Error::other(
                    "authorization_account must be a distinct local user SID",
                ));
            }
            identity = sid.to_owned();
        }
        let mut args = vec![
            std::ffi::OsString::from(ROLE),
            dir.into(),
            if audit { "audit" } else { "plain" }.into(),
            served.into(),
            #[cfg(windows)]
            crate::windows_security::current_sid_text()?.into(),
            identity.into(),
        ];
        args.extend(path.map(|p| p.as_os_str().to_owned()));
        #[cfg(windows)]
        if let Some(sid) = account {
            let config = path.ok_or_else(invalid)?;
            cmd = windows_launcher(&image, &args, config, sid)?;
        } else {
            cmd.args(&args);
        }
        #[cfg(not(windows))]
        cmd.args(&args);
        #[cfg(windows)]
        cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(target_os = "linux")]
        unsafe {
            cmd.pre_exec(move || {
                if let Some(u) = &user
                    && (nix::libc::setgroups(0, std::ptr::null()) != 0
                        || nix::libc::setgid(u.gid.as_raw()) != 0
                        || nix::libc::setuid(u.uid.as_raw()) != 0)
                {
                    return Err(io::Error::last_os_error());
                }
                if nix::libc::syscall(
                    nix::libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    nix::libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                nix::sys::prctl::set_no_new_privs().map_err(io::Error::from)
            });
        }
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        let mut input = {
            let (parent, child) = std::os::unix::net::UnixStream::pair()?;
            cmd.stdout(Stdio::from(std::os::fd::OwnedFd::from(child)));
            parent.set_nonblocking(true)?;
            Replies::from_std(parent)?
        };
        let mut child = cmd.spawn()?;
        drop(cmd);
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        let mut input = child.stdout.take().unwrap();
        let mut output = child.stdin.take().unwrap();
        let ready = tokio::time::timeout(DEADLINE, reply(&mut input, None)).await?;
        #[cfg(windows)]
        let ready = match ready {
            Err(e) if account.is_some() && e.kind() == io::ErrorKind::UnexpectedEof => {
                // A failed Windows logon child may close the pipe before its
                // readiness frame. Never retry under the transport identity.
                let status =
                    tokio::time::timeout(std::time::Duration::from_secs(2), child.wait()).await;
                let detail = match status {
                    Ok(Ok(status)) if status.code().is_some() => {
                        format!("exit 0x{:08X}", status.code().unwrap() as u32)
                    }
                    _ => "closed startup pipe".to_owned(),
                };
                return Err(io::Error::other(format!(
                    "authorization service failed before readiness ({detail}). Check the Windows logon session and account permissions"
                )));
            }
            result => result,
        };
        let ready = ready?;
        let (offers, pid, broker_key) = match ready.as_slice() {
            [1, enabled @ 0..=1, a, b, c, d, key @ ..] if key.len() == 32 => (
                *enabled != 0,
                u32::from_be_bytes([*a, *b, *c, *d]),
                key.try_into().unwrap(),
            ),
            [0, reason @ ..] => {
                return Err(io::Error::other(
                    String::from_utf8_lossy(reason).into_owned(),
                ));
            }
            _ => return Err(invalid()),
        };
        tracing::debug!(pid, "Authorization service ready");
        let (queue, mut jobs) = mpsc::channel::<Job>(64);
        let driver = tokio::spawn(async move {
            loop {
                let job = tokio::select! {
                    _ = child.wait() => break,
                    j = jobs.recv() => match j { Some(j) => j, None => break },
                };
                if job.answer.is_closed() {
                    continue;
                }
                let exchange = async {
                    output.write_u32(job.request.len() as u32).await?;
                    output.write_all(&job.request).await?;
                    output.flush().await?;
                    reply(&mut input, job.request.first()).await
                };
                let Ok(Ok(bytes)) = tokio::time::timeout(DEADLINE, exchange).await else {
                    break;
                };
                let _ = job.answer.send(bytes);
            }
        });
        Ok((
            Self {
                broker_key,
                executor: tokio::runtime::Handle::current(),
                queue,
                offers_ca: Arc::new(AtomicBool::new(offers)),
            },
            driver,
        ))
    }

    #[cfg(test)]
    pub(crate) fn test(policy: Authorizer) -> Self {
        let offers = policy.offers_ca();
        let mut authority = Authority::new(policy, PathBuf::new(), false).unwrap();
        let (queue, mut jobs) = mpsc::channel::<Job>(64);
        use aws_lc_rs::signature::KeyPair;
        let broker_key = authority
            .broker_signer
            .public_key()
            .as_ref()
            .try_into()
            .unwrap();
        tokio::task::spawn_blocking(move || {
            while let Some(job) = jobs.blocking_recv() {
                let _ = job.answer.send(authority.dispatch(&job.request).unwrap());
            }
        });
        Self {
            broker_key,
            executor: tokio::runtime::Handle::current(),
            queue,
            offers_ca: Arc::new(AtomicBool::new(offers)),
        }
    }

    pub(crate) fn offers_ca(&self) -> bool {
        self.offers_ca.load(Ordering::Acquire)
    }

    async fn rpc(&self, request: Vec<u8>) -> Result<Vec<u8>, Failure> {
        let (answer, rx) = oneshot::channel();
        tokio::time::timeout(DEADLINE, async {
            self.queue
                .send(Job { request, answer })
                .await
                .map_err(|_| unavailable())?;
            rx.await.map_err(|_| unavailable())
        })
        .await
        .map_err(|_| unavailable())?
    }

    pub(crate) fn registry(&self, data: Vec<u8>) -> Result<Vec<u8>, Failure> {
        let mut request = vec![REGISTRY];
        request.extend(data);
        let service = self.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.executor.spawn(async move {
            let (answer, result) = oneshot::channel();
            let reply = async {
                service
                    .queue
                    .send(Job { request, answer })
                    .await
                    .map_err(|_| unavailable())?;
                result.await.map_err(|_| unavailable())
            }
            .await;
            let _ = tx.send(reply);
        });
        rx.recv().map_err(|_| unavailable())?
    }

    pub(crate) async fn approve_broker(&self, manifest: &[u8]) -> io::Result<Vec<u8>> {
        let mut req = vec![BROKER_LAUNCH];
        req.extend(manifest);
        self.rpc(req)
            .await
            .map_err(|e| io::Error::other(e.to_string()))
    }

    pub(crate) async fn reload(&self) -> io::Result<bool> {
        let response = self
            .rpc(vec![RELOAD])
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        match response.as_slice() {
            [1, changed @ 0..=1, offers @ 0..=1] => {
                self.offers_ca.store(*offers != 0, Ordering::Release);
                Ok(*changed != 0)
            }
            [0, reason @ ..] => Err(io::Error::other(
                String::from_utf8_lossy(reason).into_owned(),
            )),
            _ => Err(invalid()),
        }
    }

    pub(crate) async fn login(
        &self,
        request: &AuthRequest,
        binding: Binding,
    ) -> Result<Option<(Grant, Option<String>)>, Failure> {
        let mut bytes = vec![LOGIN];
        bytes.extend(binding);
        bytes.extend(request.to_message().encode());
        let result = self.rpc(bytes).await?;
        if result == [0] {
            return Ok(None);
        }
        let Some((1, fields)) = result.split_first() else {
            return Err(unavailable());
        };
        let (bound, fields) = fields.split_first_chunk::<32>().ok_or_else(unavailable)?;
        if *bound != binding {
            return Err(unavailable());
        }
        let (ticket, label) = fields.split_first_chunk::<34>().ok_or_else(unavailable)?;
        #[cfg(windows)]
        let (sid, label) = {
            let end = label.iter().position(|&b| b == 0).ok_or_else(unavailable)?;
            let sid = std::str::from_utf8(&label[..end]).map_err(|_| unavailable())?;
            (sid.to_owned(), &label[end + 1..])
        };
        let label = if label.is_empty() {
            None
        } else {
            Some(
                crate::authorized::validate_label(
                    std::str::from_utf8(label).map_err(|_| unavailable())?,
                )
                .map_err(|_| unavailable())?,
            )
        };
        Ok(Some((
            Grant {
                #[cfg(windows)]
                sid,
                service: self.clone(),
                ticket: *ticket,
            },
            label,
        )))
    }
}

#[derive(Clone)]
pub(crate) struct Grant {
    #[cfg(windows)]
    pub(crate) sid: String,
    service: Service,
    ticket: Ticket,
}

impl Grant {
    pub(crate) fn registry_proof(
        &self,
        connection: &quinn::Connection,
    ) -> Result<crate::cbor::Value, Failure> {
        let mut bytes = crate::transport_process::binding(connection)?.to_vec();
        bytes.extend(self.ticket);
        #[cfg(windows)]
        bytes.extend(self.sid.bytes());
        Ok(crate::cbor::Value::Bytes(bytes))
    }

    pub(crate) async fn permits(
        &self,
        connection: &quinn::Connection,
        right: Right,
        account: &str,
    ) -> Result<bool, Failure> {
        let mut request = vec![CHECK];
        request.extend(crate::transport_process::binding(connection)?);
        request.extend(self.ticket);
        request.push(right as u8);
        request.extend_from_slice(account.as_bytes());
        #[cfg(windows)]
        {
            request.push(0);
            request.extend_from_slice(self.sid.as_bytes());
        }
        match self.service.rpc(request).await?.as_slice() {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(unavailable()),
        }
    }

    pub(crate) fn monitor(&self, connection: quinn::Connection) {
        let queue = self.service.queue.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = connection.closed() => {},
                _ = queue.closed() => connection.close(Code::InternalError.varint(), b""),
            }
        });
    }
}

#[cfg(windows)]
fn windows_launcher(
    image: &Path,
    args: &[std::ffi::OsString],
    config: &Path,
    sid: &str,
) -> io::Result<tokio::process::Command> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    // All arguments are individual Win32 path/name values, never PowerShell source.
    let mut line = Vec::new();
    for arg in args {
        let arg = arg.to_str().ok_or_else(invalid)?;
        if arg.contains(['"', '\0']) {
            return Err(invalid());
        }
        let trailing = arg.len() - arg.trim_end_matches('\\').len();
        line.push(format!("\u{22}{arg}{}\u{22}", "\\".repeat(trailing)));
    }
    let script = include_str!(concat!(env!("OUT_DIR"), "/authorization_launcher.ps1"));
    let encoded = STANDARD.encode(
        script
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    let system = std::env::var_os("SystemRoot").ok_or_else(invalid)?;
    let mut cmd = tokio::process::Command::new(
        PathBuf::from(system).join("System32/WindowsPowerShell/v1.0/powershell.exe"),
    );
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        &encoded,
    ])
    .env("STPT_AUTH_IMAGE", image)
    .env("STPT_AUTH_ARGS", line.join(" "))
    .env("STPT_AUTH_SID", sid)
    .env(
        "STPT_AUTH_CREDENTIAL",
        config.with_file_name(format!("authorization-{sid}.xml")),
    );
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn grant_checks_the_exporter_policy_and_issuing_service() {
        let authority = || {
            Authority::new(
                Authorizer::new(PathBuf::new(), Box::new(SystemAccounts::new(false))),
                PathBuf::new(),
                false,
            )
            .unwrap()
        };
        let service = authority();
        let a = [0x42; 32];
        let b = [0x71; 32];
        let mut ticket = service.issue(&a, 1 << Right::List as u8, "owner");
        assert!(service.permits(&a, &ticket, Right::List as u8, "owner"));
        assert!(!service.permits(&a, &ticket, Right::List as u8, "foreign"));
        assert!(!service.permits(&a, &ticket, Right::Manage as u8, "owner"));
        assert!(!service.permits(&b, &ticket, Right::List as u8, "owner"));
        assert!(!authority().permits(&a, &ticket, Right::List as u8, "owner"));
        ticket[..2].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(!service.permits(&a, &ticket, Right::Manage as u8, "owner"));
    }
}
