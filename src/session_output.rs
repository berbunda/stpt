//! Retained output belongs to the Session's Account process. Its two inherited pipes
//! live for the Session lifetime and are never installed in a Connection worker.
use crate::{
    buffer::{OutputBuffer, Piece, Replay},
    modes::Modes,
    process::Account,
    terminal::SessionId,
    wire::{TERMINAL_DATA, TERMINAL_STDERR},
};
use std::{
    io::{self, Read, Write},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
};

pub(crate) const ROLE: &str = "__stpt-session-output";
const READY: u8 = 0xfa;
const PUSH: u8 = 1;
const FRESH: u8 = 2;
const RESUME: u8 = 3;
const MAX_PIECE: usize = 16384;
const MAX_BUFFER: usize = 256 * 1024;
const DEADLINE: Duration = Duration::from_secs(10);

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn byte(r: &mut impl Read) -> io::Result<u8> {
    let mut b = [0];
    r.read_exact(&mut b)?;
    Ok(b[0])
}
fn number(r: &mut impl Read) -> io::Result<u64> {
    let mut b = [0; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_be_bytes(b))
}
fn valid_kind(k: u8) -> io::Result<u64> {
    match u64::from(k) {
        k @ (TERMINAL_DATA | TERMINAL_STDERR) => Ok(k),
        _ => Err(invalid()),
    }
}
fn read_scope(input: &mut impl Read) -> io::Result<(SessionId, String)> {
    let mut id = [0; 16];
    input.read_exact(&mut id)?;
    let mut len = [0; 2];
    input.read_exact(&mut len)?;
    let len = u16::from_be_bytes(len) as usize;
    if !(1..=crate::auth::MAX_ACCOUNT_LEN).contains(&len) {
        return Err(invalid());
    }
    let mut bytes = vec![0; len];
    input.read_exact(&mut bytes)?;
    Ok((
        SessionId(id),
        String::from_utf8(bytes).map_err(|_| invalid())?,
    ))
}
async fn write_scope(
    input: &mut tokio::process::ChildStdin,
    id: SessionId,
    account: &str,
) -> io::Result<()> {
    if !(1..=crate::auth::MAX_ACCOUNT_LEN).contains(&account.len()) {
        return Err(invalid());
    }
    input.write_all(&id.0).await?;
    input.write_u16(account.len() as u16).await?;
    input.write_all(account.as_bytes()).await
}

pub(crate) fn run() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    out.write_all(&[READY])?;
    out.flush()?;
    let capacity = usize::try_from(number(&mut input)?).map_err(|_| invalid())?;
    if capacity > MAX_BUFFER {
        return Err(invalid());
    }
    let pty = match byte(&mut input)? {
        0 => false,
        1 => true,
        _ => return Err(invalid()),
    };
    let scope = read_scope(&mut input)?;
    #[cfg(unix)]
    let own = nix::unistd::User::from_name(&scope.1)?
        .is_some_and(|user| user.uid == nix::unistd::geteuid());
    #[cfg(windows)]
    let own = {
        let expected = crate::windows_security::current_sid_text()?;
        let mut sid = vec![0; expected.len()];
        let mut length = [0; 2];
        input.read_exact(&mut length)?;
        if usize::from(u16::from_be_bytes(length)) != sid.len() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        input.read_exact(&mut sid)?;
        sid == expected.as_bytes() && Account::current_name()? == scope.1
    };
    if !own {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    out.write_all(&[READY])?;
    out.flush()?;
    let mut next_attachment = 1u64;
    let mut buffer = OutputBuffer::new(capacity);
    let mut modes = Modes::new();
    let mut op = [0];
    while input.read(&mut op)? != 0 {
        match op[0] {
            PUSH => {
                let kind = valid_kind(byte(&mut input)?)?;
                let n = number(&mut input)?;
                if !(1..=MAX_PIECE as u64).contains(&n) {
                    return Err(invalid());
                }
                let mut b = vec![0; n as usize];
                input.read_exact(&mut b)?;
                if pty && let Some(i) = modes.feed(&b) {
                    buffer.screen_starts(buffer.end() + i as u64);
                }
                buffer.push(kind, b.into());
                out.write_all(&[0])?;
            }
            kind @ (FRESH | RESUME) => {
                let n = number(&mut input)?;
                let request = if kind == FRESH {
                    Replay::Fresh(n.min(capacity as u64) as usize)
                } else {
                    Replay::Resume(n)
                };
                if read_scope(&mut input)? != scope {
                    out.write_all(&[2])?;
                } else if let Ok((offset, pieces)) = buffer.replay(request) {
                    out.write_all(&[0])?;
                    out.write_all(&next_attachment.to_be_bytes())?;
                    next_attachment = next_attachment.checked_add(1).ok_or_else(invalid)?;
                    out.write_all(&offset.to_be_bytes())?;
                    let m = modes.restore();
                    out.write_all(&(m.len() as u32).to_be_bytes())?;
                    out.write_all(&m)?;
                    for (k, b) in pieces {
                        out.write_all(&[k as u8])?;
                        out.write_all(&(b.len() as u32).to_be_bytes())?;
                        out.write_all(&b)?;
                    }
                    out.write_all(&[0])?;
                } else {
                    out.write_all(&[1])?;
                }
            }
            _ => return Err(invalid()),
        }
        out.flush()?;
    }
    Ok(())
}

pub(crate) struct Snapshot {
    pub attachment: u64,
    pub offset: u64,
    pub pieces: Vec<Piece>,
    pub modes: Vec<u8>,
}
enum Request {
    Push(Piece),
    Replay(Replay, SessionId, String),
}
struct Job {
    request: Request,
    reply: oneshot::Sender<io::Result<Option<Snapshot>>>,
}
pub(crate) struct Service(mpsc::Sender<Job>, tokio::sync::watch::Receiver<()>);

impl Service {
    pub(crate) async fn start(
        account: &Account,
        id: SessionId,
        capacity: usize,
        pty: bool,
    ) -> io::Result<Self> {
        if capacity > MAX_BUFFER {
            return Err(invalid());
        }
        #[cfg(not(test))]
        let mut command = account.worker_command(ROLE)?;
        #[cfg(test)]
        let mut command = account.worker_command("--exact")?;
        #[cfg(test)]
        command.args(["session_output::child_entry", "--nocapture"]);
        command.stderr(std::process::Stdio::null());
        let mut child = command.spawn()?;
        let mut input = child.stdin.take().ok_or_else(invalid)?;
        let mut output = child.stdout.take().ok_or_else(invalid)?;
        tokio::time::timeout(DEADLINE, async {
            // The libtest child writes a short banner before its readiness byte.
            let first = output.read_u8().await?;
            #[cfg(test)]
            let mut first = first;
            #[cfg(test)]
            for _ in 0..256 {
                if first == READY {
                    break;
                }
                first = output.read_u8().await?;
            }
            if first != READY {
                return Err(invalid());
            }
            input.write_u64(capacity as u64).await?;
            input.write_u8(u8::from(pty)).await?;
            write_scope(&mut input, id, &account.name).await?;
            #[cfg(windows)]
            {
                input
                    .write_u16(u16::try_from(account.sid.len()).map_err(|_| invalid())?)
                    .await?;
                input.write_all(account.sid.as_bytes()).await?;
            }
            input.flush().await?;
            if output.read_u8().await? != READY {
                return Err(invalid());
            }
            Ok(())
        })
        .await??;
        tracing::debug!(account=?account.name, pid=child.id(), "Session output service ready");
        let (tx, mut rx) = mpsc::channel::<Job>(8);
        let (lifetime, exit) = tokio::sync::watch::channel(());
        tokio::spawn(async move {
            let _lifetime = lifetime;
            let mut last_attachment = 0;
            while let Some(job) = tokio::select! { j=rx.recv()=>j,_=child.wait()=>None } {
                let result = tokio::time::timeout(
                    DEADLINE,
                    exchange(&mut input, &mut output, job.request, capacity),
                )
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
                let result = result.and_then(|snapshot| {
                    if let Some(s) = &snapshot {
                        if s.attachment <= last_attachment {
                            return Err(invalid());
                        }
                        last_attachment = s.attachment;
                    }
                    Ok(snapshot)
                });
                let failed = result
                    .as_ref()
                    .is_err_and(|e| e.kind() != io::ErrorKind::NotFound);
                let _ = job.reply.send(result);
                if failed {
                    break;
                }
            }
        });
        Ok(Self(tx, exit))
    }
    pub(crate) fn watch_exit(&self) -> impl Future<Output = ()> + use<> {
        let mut exit = self.1.clone();
        async move {
            let _ = exit.changed().await;
        }
    }
    async fn call(&self, request: Request) -> io::Result<Option<Snapshot>> {
        let (reply, rx) = oneshot::channel();
        self.0
            .send(Job { request, reply })
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        rx.await.map_err(|_| io::ErrorKind::BrokenPipe)?
    }
    pub(crate) async fn push(&self, piece: Piece) -> io::Result<()> {
        self.call(Request::Push(piece)).await.map(|_| ())
    }
    pub(crate) async fn replay(
        &self,
        replay: Replay,
        id: SessionId,
        account: &str,
    ) -> io::Result<Option<Snapshot>> {
        self.call(Request::Replay(replay, id, account.to_owned()))
            .await
    }
}
async fn exchange(
    input: &mut tokio::process::ChildStdin,
    output: &mut tokio::process::ChildStdout,
    request: Request,
    capacity: usize,
) -> io::Result<Option<Snapshot>> {
    match request {
        Request::Push((kind, b)) => {
            input.write_all(&[PUSH, kind as u8]).await?;
            input.write_u64(b.len() as u64).await?;
            input.write_all(&b).await?;
            input.flush().await?;
            if output.read_u8().await? != 0 {
                return Err(invalid());
            }
            Ok(None)
        }
        Request::Replay(r, id, account) => {
            let (op, n) = match r {
                Replay::Fresh(n) => (FRESH, n as u64),
                Replay::Resume(n) => (RESUME, n),
            };
            input.write_u8(op).await?;
            input.write_u64(n).await?;
            write_scope(input, id, &account).await?;
            input.flush().await?;
            match output.read_u8().await? {
                1 => return Ok(None),
                2 => return Err(io::ErrorKind::NotFound.into()),
                0 => {}
                _ => return Err(invalid()),
            };
            let attachment = output.read_u64().await?;
            let offset = output.read_u64().await?;
            let n = output.read_u32().await? as usize;
            if n > 4096 {
                return Err(invalid());
            }
            let mut modes = vec![0; n];
            output.read_exact(&mut modes).await?;
            let mut remaining = capacity;
            let mut pieces = Vec::new();
            loop {
                let k = output.read_u8().await?;
                if k == 0 {
                    break;
                }
                let kind = valid_kind(k)?;
                let n = output.read_u32().await? as usize;
                if !(1..=remaining.min(MAX_PIECE)).contains(&n) {
                    return Err(invalid());
                }
                remaining -= n;
                let mut b = vec![0; n];
                output.read_exact(&mut b).await?;
                pieces.push((kind, b.into()));
            }
            Ok(Some(Snapshot {
                attachment,
                offset,
                pieces,
                modes,
            }))
        }
    }
}
#[cfg(test)]
#[test]
fn child_entry() {
    if std::env::args().any(|arg| arg == "--exact")
        && std::env::args().any(|arg| arg == "session_output::child_entry")
    {
        std::process::exit(if run().is_ok() { 0 } else { 1 });
    }
}

#[cfg(test)]
#[tokio::test]
async fn account_process_refuses_another_owner_or_session_on_its_own_pipe() {
    #[cfg(windows)]
    let name = Account::current_name().unwrap();
    #[cfg(unix)]
    let name = nix::unistd::User::from_uid(nix::unistd::geteuid())
        .unwrap()
        .unwrap()
        .name;
    let user = Account::lookup(&name).unwrap().unwrap();
    let id = SessionId::generate();
    let service = Service::start(&user, id, 1024, false).await.unwrap();
    service
        .push((TERMINAL_DATA, b"retained".as_slice().into()))
        .await
        .unwrap();
    for (requested, account) in [
        (id, "foreign-account"),
        (SessionId::generate(), name.as_str()),
    ] {
        let response = service.replay(Replay::Resume(0), requested, account).await;
        assert!(response.is_err_and(|e| e.kind() == io::ErrorKind::NotFound));
    }
    for attachment in 1..=2 {
        let replay = service
            .replay(Replay::Resume(0), id, &name)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(replay.attachment, attachment);
        assert_eq!(replay.pieces[0].1.as_ref(), b"retained");
    }
}
