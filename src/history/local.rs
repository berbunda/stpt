//! One local, non-inherited listener per opted-in Session. The locator is public.
//! Authority comes from the kernel peer PID, pinned original leader and Session.
use super::{MAX_LINE, Service, SessionId};
use crate::session::Session;
use std::{io, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub struct Endpoint {
    host: Arc<Service>,
    id: SessionId,
    registered: bool,
    #[cfg(target_os = "linux")]
    listener: tokio::net::UnixListener,
    #[cfg(windows)]
    listener: tokio::net::windows::named_pipe::NamedPipeServer,
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        if self.registered {
            self.host.remove(self.id)
        }
    }
}
impl Endpoint {
    pub fn open(
        host: &Arc<Service>,
        owner: &str,
        id: SessionId,
        env: &mut Vec<(String, String)>,
        #[cfg(windows)] peer_sid: Option<&str>,
    ) -> Option<Self> {
        if !host.register(owner, id) {
            return None;
        }
        let result = Self::bind(
            host.clone(),
            id,
            env,
            #[cfg(windows)]
            peer_sid,
        );
        if result.is_err() {
            host.remove(id);
            super::loss(id)
        }
        result.ok()
    }
    fn bind(
        host: Arc<Service>,
        id: SessionId,
        env: &mut Vec<(String, String)>,
        #[cfg(windows)] peer_sid: Option<&str>,
    ) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let (name, listener) = {
            use std::os::{
                fd::AsRawFd,
                linux::net::SocketAddrExt,
                unix::net::{SocketAddr, UnixListener},
            };
            let name = format!("stpt-history-{}", SessionId::generate());
            let socket =
                UnixListener::bind_addr(&SocketAddr::from_abstract_name(name.as_bytes())?)?;
            if unsafe { nix::libc::listen(socket.as_raw_fd(), 1) } < 0 {
                return Err(io::Error::last_os_error());
            }
            socket.set_nonblocking(true)?;
            (name, tokio::net::UnixListener::from_std(socket)?)
        };
        #[cfg(windows)]
        let (name, listener) = {
            let locator = if peer_sid.is_some() {
                id
            } else {
                SessionId::generate()
            };
            let name = format!(r"\\.\pipe\stpt-history-{locator}");
            let pipe = if let Some(sid) = peer_sid {
                crate::windows_pipe::listen(
                    &name,
                    &crate::windows_security::current_sid_text()?,
                    sid,
                )?
            } else {
                tokio::net::windows::named_pipe::ServerOptions::new()
                    .first_pipe_instance(true)
                    .reject_remote_clients(true)
                    .max_instances(1)
                    .in_buffer_size(8192)
                    .out_buffer_size(1)
                    .create(&name)?
            };
            (name, pipe)
        };
        #[cfg(any(target_os = "linux", windows))]
        {
            env.push(("STPT_HISTORY_ENDPOINT".into(), name));
            env.push((
                "STPT_HISTORY_SERVER_PID".into(),
                std::process::id().to_string(),
            ));
            Ok(Self {
                host,
                id,
                registered: true,
                listener,
            })
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = (host, id, env);
            Err(io::ErrorKind::Unsupported.into())
        }
    }
    pub async fn serve(mut self, session: &Session) {
        self.registered = false;
        #[cfg(not(windows))]
        let Some(pid) = session.history_pid() else {
            return;
        };
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            let raw = unsafe { nix::libc::syscall(nix::libc::SYS_pidfd_open, pid, 0) };
            if raw < 0 {
                return;
            }
            let leader = unsafe { OwnedFd::from_raw_fd(raw as i32) };
            let live = || {
                let mut p = nix::libc::pollfd {
                    fd: leader.as_raw_fd(),
                    events: nix::libc::POLLIN,
                    revents: 0,
                };
                unsafe { nix::libc::poll(&mut p, 1, 0) == 0 }
            };
            while let Ok((mut stream, _)) = self.listener.accept().await {
                let Ok(cred) = stream.peer_cred() else {
                    continue;
                };
                if live()
                    && cred.pid() == Some(pid as i32)
                    && session.owns_local_process(pid as i32, cred.uid())
                {
                    receive(&self.host, session, &mut stream, || {
                        std::future::ready(live())
                    })
                    .await;
                }
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::{
                Foundation::ERROR_NO_DATA, System::Pipes::GetNamedPipeClientProcessId,
            };
            loop {
                if let Err(e) = self.listener.connect().await {
                    if e.raw_os_error() == Some(ERROR_NO_DATA as i32) {
                        let _ = self.listener.disconnect();
                        continue;
                    }
                    break;
                }
                let mut peer = 0;
                if unsafe { GetNamedPipeClientProcessId(self.listener.as_raw_handle(), &mut peer) }
                    != 0
                    && session.owns_local_pid(peer, true).await
                {
                    receive(&self.host, session, &mut self.listener, || {
                        session.owns_local_pid(peer, true)
                    })
                    .await;
                }
                let _ = self.listener.disconnect();
            }
        }
    }
}
async fn receive<S: AsyncRead + AsyncWrite + Unpin, F: Future<Output = bool> + Send>(
    host: &Arc<Service>,
    session: &Session,
    stream: &mut S,
    live: impl FnOnce() -> F + Send,
) {
    let Some(generation) = host.generation(&session.owner) else {
        return;
    };
    let Some(permit) = host.intake(&session.owner) else {
        super::loss(session.id);
        return;
    };
    let frame = tokio::time::timeout(Duration::from_secs(2), async {
        // All three assertions are required: submitted, history-eligible and
        // positive echo evidence for every contributing editor fragment.
        if stream.read_u8().await? != 7 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let size = stream.read_u16().await? as usize;
        if !(1..=MAX_LINE).contains(&size) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut data = vec![0; size];
        stream.read_exact(&mut data).await?;
        Ok::<_, io::Error>(data)
    })
    .await;
    let Ok(Ok(data)) = frame else { return };
    if !live().await {
        return;
    }
    let host = host.clone();
    let owner = session.owner.clone();
    let id = session.id;
    let ok = tokio::task::spawn_blocking(move || {
        let _hold = permit;
        host.report(&owner, id, generation, &data)
    })
    .await
    .unwrap_or(false);
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        stream.write_u8(u8::from(ok)).await?;
        // Let a Windows reader consume the acknowledgement before disconnect.
        stream.read_u8().await
    })
    .await;
}
