//! One private verifier connection per command. The worker holding the actual
//! Job answers only for its own tree. Pipe callers never choose the PID to check.
use super::{START, invalid};
use crate::{process, terminal::SessionId, windows_pipe, windows_security};
use std::io;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{NamedPipeClient, NamedPipeServer},
    sync::Mutex,
    time::timeout,
};

fn name(id: SessionId) -> String {
    format!(r"\\.\pipe\stpt-membership-{id}")
}
pub(crate) struct Pending {
    pipe: NamedPipeServer,
    pub(crate) challenge: SessionId,
}
impl Pending {
    pub(crate) fn new(id: SessionId, owner: &str) -> io::Result<Self> {
        Ok(Self {
            pipe: windows_pipe::listen(&name(id), &windows_security::current_sid_text()?, owner)?,
            challenge: SessionId::generate(),
        })
    }
    pub(crate) async fn accept(mut self) -> io::Result<Membership> {
        self.pipe.connect().await?;
        let mut reply = [0; 16];
        self.pipe.read_exact(&mut reply).await?;
        if reply != self.challenge.0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Membership(Mutex::new(Some(self.pipe))))
    }
}
pub(crate) struct Membership(Mutex<Option<NamedPipeServer>>);
impl Membership {
    pub(crate) async fn allows(&self, pid: u32, leader_only: bool) -> bool {
        let mut guard = self.0.lock().await;
        // A cancelled or timed-out exchange drops this pipe. Its response must
        // never be consumed by a later caller checking a different PID.
        let Some(mut pipe) = guard.take() else {
            return false;
        };
        let answer = timeout(crate::session_local::TIMEOUT, async {
            pipe.write_u8(u8::from(leader_only)).await?;
            pipe.write_u32(pid).await?;
            pipe.read_u8().await
        })
        .await;
        match answer {
            Ok(Ok(value @ 0..=1)) => {
                *guard = Some(pipe);
                value == 1
            }
            _ => false,
        }
    }
}
pub(crate) async fn connect(
    id: SessionId,
    transport: &str,
    challenge: &[u8; 16],
) -> io::Result<NamedPipeClient> {
    let mut pipe = timeout(START, windows_pipe::connect(&name(id), transport)).await??;
    pipe.write_all(challenge).await?;
    Ok(pipe)
}
pub(crate) async fn supervise<T>(
    mut pipe: NamedPipeClient,
    leader: u32,
    command: impl Future<Output = T>,
) -> T {
    let checks = async {
        loop {
            let only = match pipe.read_u8().await? {
                0 => false,
                1 => true,
                _ => return Err::<(), _>(invalid()),
            };
            let pid = pipe.read_u32().await?;
            let allowed = (!only || pid == leader)
                && process::in_session_job(process::Pid::from_raw(leader as i32), pid);
            pipe.write_u8(u8::from(allowed)).await?;
        }
    };
    tokio::pin!(command);
    tokio::select! { result=&mut command=>result, _=checks=>command.await }
}
