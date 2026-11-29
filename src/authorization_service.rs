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

pub(crate) const ROLE: &str = "__stpt-authorization-service";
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
        let ticket = self.issue(binding, bits);
        let mut reply = vec![1];
        reply.extend_from_slice(binding);
        reply.extend(ticket);
        reply.extend_from_slice(accepted.label.as_deref().unwrap_or("").as_bytes());
        reply
    }

    fn issue(&self, binding: &Binding, bits: u16) -> Ticket {
        let mut context = hmac::Context::with_key(&self.key);
        context.update(binding);
        context.update(&bits.to_be_bytes());
        let mut ticket = [0; 34];
        ticket[..2].copy_from_slice(&bits.to_be_bytes());
        ticket[2..].copy_from_slice(context.sign().as_ref());
        ticket
    }

    fn permits(&self, binding: &Binding, ticket: &Ticket, right: u8) -> bool {
        let mut signed = [0; 34];
        signed[..32].copy_from_slice(binding);
        signed[32..].copy_from_slice(&ticket[..2]);
        hmac::verify(&self.key, &signed, &ticket[2..]).is_ok()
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
                let (ticket, [right]) = fields.split_first_chunk::<34>().ok_or_else(invalid)?
                else {
                    return Err(invalid());
                };
                Ok(vec![self.permits(binding, ticket, *right) as u8])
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

pub(crate) fn run() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    nix::sys::prctl::set_dumpable(false)?;
    let mut args = std::env::args_os().skip(2);
    let dir = args.next().ok_or_else(invalid)?;
    let audit = args.next().ok_or_else(invalid)?;
    let path = args.next().map(PathBuf::from);
    let mut out = io::stdout().lock();
    let start = || -> io::Result<Authority> {
        let policies = match &path {
            Some(p) => {
                config::load_server(Some(p))
                    .map_err(|e| io::Error::other(e.to_string()))?
                    .0
                    .user_ca
            }
            None => Vec::new(),
        };
        let policy = Authorizer::new(dir.into(), Box::new(SystemAccounts::new(audit == "audit")));
        policy.replace_ca(policies)?;
        Authority::new(
            policy,
            path.clone().unwrap_or_else(config::server_path),
            path.is_some(),
        )
    };
    let mut authority = match start() {
        Ok(a) => a,
        Err(e) => {
            send(&mut out, &error_reply(e))?;
            return Ok(());
        }
    };
    send(&mut out, &[1, authority.policy.offers_ca() as u8])?;
    let mut input = io::stdin().lock();
    loop {
        let mut len = [0; 4];
        if input.read(&mut len[..1])? == 0 {
            return Ok(());
        }
        input.read_exact(&mut len[1..])?;
        let n = u32::from_be_bytes(len) as usize;
        if !(1..=LIMIT).contains(&n) {
            return Err(invalid());
        }
        let mut request = vec![0; n];
        input.read_exact(&mut request)?;
        send(&mut out, &authority.dispatch(&request)?)?;
    }
}

struct Job {
    request: Vec<u8>,
    answer: oneshot::Sender<Vec<u8>>,
}
#[derive(Clone)]
pub(crate) struct Service {
    queue: mpsc::Sender<Job>,
    offers_ca: Arc<AtomicBool>,
}

async fn reply(input: &mut tokio::process::ChildStdout) -> io::Result<Vec<u8>> {
    let n = input.read_u32().await? as usize;
    if !(1..=1025).contains(&n) {
        return Err(invalid());
    }
    let mut bytes = vec![0; n];
    input.read_exact(&mut bytes).await?;
    Ok(bytes)
}

impl Service {
    pub(crate) async fn start(dir: &Path, path: Option<&Path>) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let image = PathBuf::from("/proc/self/exe");
        #[cfg(not(target_os = "linux"))]
        let image = std::env::current_exe()?;
        #[cfg(unix)]
        let audit = crate::audit::enabled();
        #[cfg(not(unix))]
        let audit = false;
        let mut cmd = tokio::process::Command::new(image);
        #[cfg(windows)]
        cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        cmd.arg(ROLE)
            .arg(dir)
            .arg(if audit { "audit" } else { "plain" })
            .args(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(target_os = "linux")]
        unsafe {
            cmd.pre_exec(|| {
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
        let mut child = cmd.spawn()?;
        let mut input = child.stdout.take().unwrap();
        let mut output = child.stdin.take().unwrap();
        let ready = tokio::time::timeout(DEADLINE, reply(&mut input)).await??;
        let offers = match ready.as_slice() {
            [1, enabled @ 0..=1] => *enabled != 0,
            [0, reason @ ..] => {
                return Err(io::Error::other(
                    String::from_utf8_lossy(reason).into_owned(),
                ));
            }
            _ => return Err(invalid()),
        };
        tracing::debug!(pid = child.id().unwrap(), "Authorization service ready");
        let (queue, mut jobs) = mpsc::channel::<Job>(64);
        tokio::spawn(async move {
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
                    reply(&mut input).await
                };
                let Ok(Ok(bytes)) = tokio::time::timeout(DEADLINE, exchange).await else {
                    break;
                };
                let _ = job.answer.send(bytes);
            }
        });
        Ok(Self {
            queue,
            offers_ca: Arc::new(AtomicBool::new(offers)),
        })
    }

    #[cfg(test)]
    pub(crate) fn test(policy: Authorizer) -> Self {
        let offers = policy.offers_ca();
        let mut authority = Authority::new(policy, PathBuf::new(), false).unwrap();
        let (queue, mut jobs) = mpsc::channel::<Job>(64);
        tokio::task::spawn_blocking(move || {
            while let Some(job) = jobs.blocking_recv() {
                let _ = job.answer.send(authority.dispatch(&job.request).unwrap());
            }
        });
        Self {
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
                service: self.clone(),
                ticket: *ticket,
            },
            label,
        )))
    }
}

#[derive(Clone)]
pub(crate) struct Grant {
    service: Service,
    ticket: Ticket,
}

impl Grant {
    pub(crate) async fn permits(
        &self,
        connection: &quinn::Connection,
        right: Right,
    ) -> Result<bool, Failure> {
        let mut request = vec![CHECK];
        request.extend(crate::auth::exporter(connection)?);
        request.extend(self.ticket);
        request.push(right as u8);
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
        let mut ticket = service.issue(&a, 1 << Right::List as u8);
        assert!(service.permits(&a, &ticket, Right::List as u8));
        assert!(!service.permits(&a, &ticket, Right::Manage as u8));
        assert!(!service.permits(&b, &ticket, Right::List as u8));
        assert!(!authority().permits(&a, &ticket, Right::List as u8));
        ticket[..2].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(!service.permits(&a, &ticket, Right::Manage as u8));
    }
}
