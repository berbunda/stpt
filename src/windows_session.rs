//! Task Scheduler runs the fixed worker action under a provisioned S4U Account.
//! Each activation creates local pipes for one replay process or command. The
//! transport relay verifies their owner before sending Session data.
use crate::{
    process::{self, Account, Io, Program},
    terminal::{Command, Open, SessionId},
    windows_pipe, windows_security,
    wire::Message,
};
use std::{io, os::windows::io::AsHandle, path::PathBuf, process::Stdio, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::time::{sleep, timeout};
pub(crate) mod membership;

pub(crate) const WORKER: &str = "__stpt-session-s4u";
pub(crate) const CLIENT: &str = "__stpt-session-relay";
const START: Duration = Duration::from_secs(8);
const CHUNK: usize = 16384;
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
pub(crate) fn valid_user_sid(s: &str) -> bool {
    s.starts_with("S-1-5-21-")
        && s.len() <= 184
        && s[9..].bytes().all(|c| c == b'-' || c.is_ascii_digit())
        && windows_pipe::sid(s).is_ok()
}
pub(crate) fn check_local_account(name: &str, expected_sid: &str) -> io::Result<()> {
    use windows_sys::Win32::{
        Security::{LookupAccountSidW, SidTypeUser},
        System::WindowsProgramming::GetComputerNameW,
    };
    if !valid_user_sid(expected_sid) {
        return Err(invalid());
    }
    let sid = windows_pipe::sid(expected_sid)?;
    let mut account = [0u16; 257];
    let mut domain = [0u16; 256];
    let mut computer = [0u16; 256];
    let mut account_len = account.len() as u32;
    let mut domain_len = domain.len() as u32;
    let mut computer_len = computer.len() as u32;
    let mut kind = 0;
    // On success the three lengths exclude the terminating NUL.
    unsafe {
        if GetComputerNameW(computer.as_mut_ptr(), &mut computer_len) == 0
            || LookupAccountSidW(
                std::ptr::null(),
                sid.0,
                account.as_mut_ptr(),
                &mut account_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut kind,
            ) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    let domain = String::from_utf16(&domain[..domain_len as usize]).map_err(|_| invalid())?;
    let computer = String::from_utf16(&computer[..computer_len as usize]).map_err(|_| invalid())?;
    if kind != SidTypeUser
        || !domain.eq_ignore_ascii_case(&computer)
        || !account[..account_len as usize]
            .iter()
            .copied()
            .eq(name.encode_utf16())
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}
pub(crate) const READY: u8 = 0xfa;
pub(crate) fn command_request(
    open: &Open,
    id: SessionId,
    grace: Duration,
    verifier: &membership::Pending,
    history: bool,
) -> Vec<u8> {
    let mut request = grace.as_nanos().to_be_bytes().to_vec();
    request.extend(id.0);
    request.extend(verifier.challenge.0);
    request.extend(if history { std::process::id() } else { 0 }.to_be_bytes());
    request.extend(
        Open {
            command: open.command.clone(),
            size: open.size,
            term: open.term.clone(),
            env: open
                .env
                .iter()
                .filter(|(k, _)| crate::session::allowed(k))
                .cloned()
                .collect(),
            ..Default::default()
        }
        .to_message()
        .encode(),
    );
    request
}
fn stdio(h: impl AsHandle) -> io::Result<tokio::fs::File> {
    Ok(tokio::fs::File::from_std(std::fs::File::from(
        h.as_handle().try_clone_to_owned()?,
    )))
}
pub(crate) fn entry(role: &str) -> i32 {
    let run = || -> io::Result<i32> {
        let mut args = std::env::args().skip(2);
        let sid = args.next().ok_or_else(invalid)?;
        let arg = args.next().ok_or_else(invalid)?;
        if args.next().is_some() {
            return Err(invalid());
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let result = rt.block_on(async {
            if role == WORKER {
                worker(&sid, &arg).await.map(|()| 0)
            } else {
                client(&sid, &arg).await
            }
        });
        // A console stdin read may still be blocked after the command exits.
        rt.shutdown_background();
        result
    };
    run().unwrap_or_else(|e| {
        eprintln!("Session IPC: {e}");
        1
    })
}
fn pipes(id: &SessionId) -> (String, String) {
    let ctrl = format!(r"\\.\pipe\stpt-s4u-{id}");
    (format!("{ctrl}-stdin"), ctrl)
}
async fn client(sid: &str, request: &str) -> io::Result<i32> {
    if !valid_user_sid(sid) {
        return Err(invalid());
    }
    let id = SessionId::generate();
    let (input, ctrl) = pipes(&id);
    let system = PathBuf::from(std::env::var_os("SystemRoot").ok_or_else(invalid)?);
    let mut launch =
        tokio::process::Command::new(system.join("System32/WindowsPowerShell/v1.0/powershell.exe"));
    launch.args(["-NoProfile","-NonInteractive","-Command",
        "$ErrorActionPreference='Stop'; $s=New-Object -ComObject Schedule.Service; $s.Connect(); $t=$s.GetFolder('\\').GetTask(('STPT-Session-'+$env:STPT_SID)); if($t.Definition.Principal.LogonType -ne 2){throw 'Expected S4U task'}; $null=$t.Run($env:STPT_INSTANCE)"])
        .env("STPT_SID",sid).env("STPT_INSTANCE",id.to_string()).stdin(Stdio::null()).stdout(Stdio::null())
        .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW).kill_on_drop(true);
    let (mut control, mut input) = timeout(START, async {
        let status = launch.status().await?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "S4U task launch failed ({status})"
            )));
        }
        let ctrl = loop {
            match windows_pipe::connect(&ctrl, sid).await {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    sleep(Duration::from_millis(25)).await
                }
                r => break r?,
            }
        };
        Ok((ctrl, windows_pipe::connect(&input, sid).await?))
    })
    .await??;
    let mut stdin = stdio(io::stdin())?;
    let mut stdout = stdio(io::stdout())?;
    let data = match request {
        "replay" => Vec::new(),
        "command" => read_request(&mut stdin).await?,
        _ => return Err(invalid()),
    };
    control.write_u32(data.len() as u32).await?;
    control.write_all(&data).await?;
    if request == "command" {
        if control.read_u8().await? != READY {
            return Err(invalid());
        }
        stdout.write_u8(READY).await?;
        stdout.flush().await?;
    }
    let pump = async move {
        let _ = tokio::io::copy(&mut stdin, &mut input).await;
        drop(input);
        std::future::pending::<()>().await
    };
    let mut stderr = stdio(io::stderr())?;
    let response = async {
        let mut buf = vec![0; CHUNK];
        loop {
            let tag = control.read_u8().await?;
            let n = control.read_u32().await?;
            if tag == 3 {
                control.write_u8(1).await?;
                return Ok(n as i32);
            }
            if n == 0 || n as usize > buf.len() {
                return Err(invalid());
            }
            let b = &mut buf[..n as usize];
            control.read_exact(b).await?;
            let stream = match tag {
                1 => &mut stdout,
                2 => &mut stderr,
                _ => return Err(invalid()),
            };
            stream.write_all(b).await?;
            stream.flush().await?;
        }
    };
    tokio::select! {r=response=>r,()=pump=>unreachable!()}
}
async fn worker(transport: &str, instance: &str) -> io::Result<()> {
    let id: SessionId = instance.parse().map_err(|_| invalid())?;
    let owner = windows_security::current_sid_text()?;
    let (input, name) = pipes(&id);
    let mut control = windows_pipe::listen(&name, &owner, transport)?;
    let input = windows_pipe::listen(&input, &owner, transport)?;
    let request = timeout(START, async {
        tokio::try_join!(control.connect(), input.connect())?;
        read_request(&mut control).await
    })
    .await??;
    let me = Account::lookup(&Account::current_name()?)?.ok_or_else(invalid)?;
    if request.is_empty() {
        let mut replay = me.worker_command(crate::session_output::ROLE)?;
        let mut child = replay.stderr(Stdio::piped()).spawn()?;
        let stdin = child.stdin.take().ok_or_else(invalid)?;
        let stdout = child.stdout.take().ok_or_else(invalid)?;
        let stderr = child.stderr.take().ok_or_else(invalid)?;
        bridge(
            control,
            pipe_input(input, stdin),
            Output::Pipe(stdout),
            stderr,
            child.wait(),
            START,
        )
        .await
    } else {
        let (grace, request) = request.split_first_chunk::<16>().ok_or_else(invalid)?;
        let grace = Duration::from_nanos(
            u64::try_from(u128::from_be_bytes(*grace)).map_err(|_| invalid())?,
        );
        if grace > Duration::from_secs(60) {
            return Err(invalid());
        }
        let (id, request) = request.split_first_chunk::<16>().ok_or_else(invalid)?;
        let (challenge, request) = request.split_first_chunk::<16>().ok_or_else(invalid)?;
        let (history_pid, request) = request.split_first_chunk::<4>().ok_or_else(invalid)?;
        let checks = membership::connect(SessionId(*id), transport, challenge).await?;
        let msg = Message::decode(request).map_err(|_| invalid())?;
        let mut open = Open::from_message(&msg).map_err(|_| invalid())?;
        if open.env.iter().any(|(n, _)| !crate::session::allowed(n)) {
            return Err(invalid());
        }
        open.env
            .push(("STPT_SESSION".into(), SessionId(*id).to_string()));
        let history_pid = u32::from_be_bytes(*history_pid);
        if history_pid != 0 {
            open.env.push((
                "STPT_HISTORY_ENDPOINT".into(),
                format!(r"\\.\pipe\stpt-history-{}", SessionId(*id)),
            ));
            open.env
                .push(("STPT_HISTORY_SERVER_PID".into(), history_pid.to_string()));
        }
        let program = match open.command {
            None => Program::LoginShell,
            Some(Command::Line(s)) => Program::Shell(s),
            Some(Command::Argv(a)) => Program::Argv(a),
        };
        if let (Some(size), Some(term)) = (open.size, open.term) {
            let pty = crate::pty::Pty::open(size)?;
            let mut child = process::spawn(
                &me,
                &program,
                &open.env,
                Io::Pty {
                    slave: pty.slave,
                    term,
                },
            )?;
            control.write_u8(READY).await?;
            return membership::supervise(
                checks,
                child.id().ok_or_else(invalid)?,
                bridge(
                    control,
                    pty_input(input, &pty.master),
                    Output::<tokio::io::Empty>::Console(&pty.master),
                    tokio::io::empty(),
                    child.wait(),
                    grace,
                ),
            )
            .await;
        }
        let mut child = process::spawn(&me, &program, &open.env, Io::Pipes)?;
        control.write_u8(READY).await?;
        let stdin = child.stdin.take().ok_or_else(invalid)?;
        let stdout = child.stdout.take().ok_or_else(invalid)?;
        let stderr = child.stderr.take().ok_or_else(invalid)?;
        membership::supervise(
            checks,
            child.id().ok_or_else(invalid)?,
            bridge(
                control,
                pipe_input(input, stdin),
                Output::Pipe(stdout),
                stderr,
                child.wait(),
                grace,
            ),
        )
        .await
    }
}
async fn read_request(input: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let n = input.read_u32().await? as usize;
    if n > 131072 {
        return Err(invalid());
    }
    let mut data = vec![0; n];
    input.read_exact(&mut data).await?;
    Ok(data)
}
async fn bridge(
    control: NamedPipeServer,
    receive: impl Future<Output = io::Result<()>>,
    mut stdout: Output<'_, impl AsyncRead + Unpin>,
    mut stderr: impl AsyncRead + Unpin,
    exit: impl Future<Output = io::Result<std::process::ExitStatus>>,
    grace: Duration,
) -> io::Result<()> {
    let (mut rd, mut wr) = tokio::io::split(control);
    let send = async {
        tokio::pin!(exit);
        let mut status = None;
        let mut deadline = None;
        let (mut out, mut err) = (vec![0; CHUNK], vec![0; CHUNK]);
        let (mut end_out, mut end_err) = (false, false);
        while !end_out || !end_err {
            let grace_over = async {
                match deadline {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending::<()>().await,
                }
            };
            let (kind, data) = tokio::select! {
                ()=grace_over=>break,
                result=&mut exit,if status.is_none()=>{status=Some(result?);deadline=Some(tokio::time::Instant::now()+grace);continue}
                n=stdout.read(&mut out),if !end_out=>{let n=n?;end_out=n==0;(1,&out[..n])},
                n=stderr.read(&mut err),if !end_err=>{let n=n?;end_err=n==0;(2,&err[..n])},
            };
            if !data.is_empty() {
                wr.write_u8(kind).await?;
                wr.write_u32(data.len() as u32).await?;
                wr.write_all(data).await?;
            }
        }
        let status = match status {
            Some(s) => s,
            None => exit.await?,
        };
        wr.write_u8(3).await?;
        wr.write_u32(status.code().unwrap_or(1) as u32).await?;
        Ok::<(), io::Error>(())
    };
    // Losing the transport drops the supervised child and its kill-on-close Job.
    tokio::select! { biased; r=rd.read_u8()=>{r?;return Err(invalid())},r=send=>r?,r=receive=>return r}
    if timeout(START, rd.read_u8()).await?? != 1 {
        return Err(invalid());
    }
    Ok(())
}

enum Output<'a, R> {
    Console(&'a crate::pty::Master),
    Pipe(R),
}
impl<R: AsyncRead + Unpin> Output<'_, R> {
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Console(master) => master.read(buf).await,
            Self::Pipe(pipe) => pipe.read(buf).await,
        }
    }
}
async fn pipe_input(
    mut input: NamedPipeServer,
    mut stdin: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    let _ = tokio::io::copy(&mut input, &mut stdin).await;
    drop(stdin);
    std::future::pending().await
}
async fn pty_input(mut input: NamedPipeServer, master: &crate::pty::Master) -> io::Result<()> {
    let mut buffer = vec![0; CHUNK];
    loop {
        let n = input.read_u32().await? as usize;
        if n == 0 {
            master.resize(crate::terminal::Size {
                columns: input.read_u16().await?,
                rows: input.read_u16().await?,
                width: 0,
                height: 0,
            })?;
        } else {
            let data = buffer.get_mut(..n).ok_or_else(invalid)?;
            input.read_exact(data).await?;
            master.write_all(data).await?;
        }
    }
}

pub(crate) enum PtyInput {
    Native(std::sync::Arc<crate::pty::Master>),
    Relay(RelayInput),
}
pub(crate) struct RelayInput {
    frames: tokio::sync::mpsc::Sender<Frame>,
    writer: tokio::task::JoinHandle<()>,
}
struct Frame {
    bytes: Vec<u8>,
    done: Option<tokio::sync::oneshot::Sender<io::Result<()>>>,
}
impl PtyInput {
    pub(crate) fn relay(mut stdin: process::ChildStdin) -> Self {
        let (frames, mut rx) = tokio::sync::mpsc::channel::<Frame>(16);
        let writer = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                let result = async {
                    stdin.write_all(&frame.bytes).await?;
                    stdin.flush().await
                }
                .await;
                let failed = result.is_err();
                if let Some(done) = frame.done {
                    let _ = done.send(result);
                }
                if failed {
                    break;
                }
            }
        });
        Self::Relay(RelayInput { frames, writer })
    }
    pub(crate) async fn write_all(&self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Native(master) => master.write_all(data).await,
            Self::Relay(r) => {
                for piece in data.chunks(CHUNK) {
                    let mut bytes = (piece.len() as u32).to_be_bytes().to_vec();
                    bytes.extend_from_slice(piece);
                    let (done, reply) = tokio::sync::oneshot::channel();
                    r.frames
                        .send(Frame {
                            bytes,
                            done: Some(done),
                        })
                        .await
                        .map_err(|_| io::ErrorKind::BrokenPipe)?;
                    reply.await.map_err(|_| io::ErrorKind::BrokenPipe)??;
                }
                Ok(())
            }
        }
    }
    pub(crate) fn resize(&self, size: crate::terminal::Size) -> io::Result<()> {
        match self {
            Self::Native(master) => master.resize(size),
            Self::Relay(r) => {
                if size.columns > i16::MAX as u16 || size.rows > i16::MAX as u16 {
                    return Err(invalid());
                }
                let mut bytes = 0u32.to_be_bytes().to_vec();
                bytes.extend(size.columns.to_be_bytes());
                bytes.extend(size.rows.to_be_bytes());
                r.frames
                    .try_send(Frame { bytes, done: None })
                    .map_err(|e| io::Error::other(e.to_string()))
            }
        }
    }
    pub(crate) fn close(&self) {
        match self {
            Self::Native(master) => master.close(),
            Self::Relay(r) => r.writer.abort(),
        }
    }
}
