//! Unix listener bootstrap and platform-specific socket handoff to the transport.
use std::{io, net::UdpSocket};
#[cfg(unix)]
use std::{net::SocketAddr, process::Stdio, time::Duration};

#[cfg(unix)]
pub(crate) const ROLE: &str = "__stpt-listener-os-broker";

#[cfg(unix)]
pub(crate) async fn open(addr: SocketAddr) -> io::Result<UdpSocket> {
    let (pid, socket) = tokio::time::timeout(Duration::from_secs(15), bootstrap(addr)).await??;
    let bound = socket.local_addr()?;
    if bound.ip() != addr.ip()
        || bound.port() == 0
        || (addr.port() != 0 && bound.port() != addr.port())
    {
        return Err(io::Error::other("unexpected broker listener address"));
    }
    tracing::info!(%bound,pid,"listener OS broker bound UDP socket");
    Ok(socket)
}

#[cfg(unix)]
async fn bootstrap(addr: SocketAddr) -> io::Result<(u32, UdpSocket)> {
    #[cfg(target_os = "linux")]
    let image = std::path::PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let image = std::env::current_exe()?;
    let mut cmd = tokio::process::Command::new(image);
    // The parent reports a single bind error, including in quiet mode.
    cmd.arg(ROLE)
        .arg(addr.to_string())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let channel = {
        use std::os::{fd::OwnedFd, unix::net::UnixStream};
        let (reader, writer) = UnixStream::pair()?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(OwnedFd::from(writer)));
        reader
    };
    let mut child = cmd.spawn()?;
    let pid = child
        .id()
        .ok_or_else(|| io::Error::other("listener broker exited"))?;
    if !child.wait().await?.success() {
        return Err(io::Error::other(format!(
            "listener broker could not bind {addr}"
        )));
    }
    let socket = unix::receive_right(channel)?;
    Ok((pid, socket))
}

#[cfg(unix)]
pub(crate) fn run() -> io::Result<()> {
    let mut args = std::env::args().skip(2);
    let addr: SocketAddr = args
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or(io::ErrorKind::InvalidInput)?;
    if args.next().is_some() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let socket = crate::quic::bind_udp(addr, true)?;
    unix::send_right(&socket)
}

#[cfg(unix)]
mod unix {
    use super::*;
    use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
    use std::{
        io::{IoSlice, IoSliceMut},
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::net::UnixStream,
        },
    };

    pub(super) fn send_right(socket: &UdpSocket) -> io::Result<()> {
        let fds = [socket.as_raw_fd()];
        sendmsg::<()>(
            io::stdout().as_raw_fd(),
            &[IoSlice::new(&[1])],
            &[ControlMessage::ScmRights(&fds)],
            MsgFlags::empty(),
            None,
        )?;
        Ok(())
    }
    pub(super) fn receive_right(channel: UnixStream) -> io::Result<UdpSocket> {
        let mut tag = [0];
        let mut iov = [IoSliceMut::new(&mut tag)];
        let mut control = nix::cmsg_space!([i32; 1]);
        let msg = recvmsg::<()>(
            channel.as_raw_fd(),
            &mut iov,
            Some(&mut control),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )?;
        let mut received = Vec::new();
        for c in msg.cmsgs()? {
            if let ControlMessageOwned::ScmRights(fds) = c {
                for fd in fds {
                    // SCM_RIGHTS installed a new descriptor in this process.
                    received.push(unsafe { OwnedFd::from_raw_fd(fd) });
                }
            }
        }
        if msg
            .flags
            .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
            || msg.bytes != 1
            || tag != [1]
            || received.len() != 1
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(UdpSocket::from(received.pop().unwrap()))
    }
}

pub(crate) async fn receive<R: tokio::io::AsyncRead + Unpin>(
    input: R,
) -> io::Result<(UdpSocket, R)> {
    #[cfg(unix)]
    {
        use std::os::fd::{FromRawFd, OwnedFd};
        let fd: i32 = std::env::var("STPT_LISTENER_FD")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|n: &i32| *n > 2)
            .ok_or(io::ErrorKind::InvalidInput)?;
        // Duplicate into an owned descriptor and seal the inherited descriptor against exec.
        let fd = unsafe {
            if nix::libc::fcntl(fd, nix::libc::F_SETFD, nix::libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            let raw = nix::libc::fcntl(fd, nix::libc::F_DUPFD_CLOEXEC, 3);
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(raw)
        };
        Ok((UdpSocket::from(fd), input))
    }
    #[cfg(windows)]
    {
        let mut input = input;
        Ok((import(&mut input).await?, input))
    }
}

#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::*;
#[cfg(windows)]
type SocketInfo = [u8; size_of::<WSAPROTOCOL_INFOW>()];

#[cfg(windows)]
pub(crate) fn export(socket: &UdpSocket, target: u32) -> io::Result<SocketInfo> {
    use std::os::windows::io::AsRawSocket;
    let mut info = std::mem::MaybeUninit::<WSAPROTOCOL_INFOW>::zeroed();
    // Winsock fills a caller-owned buffer for exactly the requested process.
    unsafe {
        if WSADuplicateSocketW(socket.as_raw_socket() as usize, target, info.as_mut_ptr()) != 0 {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
        Ok(info.as_ptr().cast::<SocketInfo>().read())
    }
}
#[cfg(windows)]
async fn import(input: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<UdpSocket> {
    use std::os::windows::io::FromRawSocket;
    use tokio::io::AsyncReadExt;
    let mut info = [0; size_of::<WSAPROTOCOL_INFOW>()];
    input.read_exact(&mut info).await?;
    static WINSOCK: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    let status = *WINSOCK.get_or_init(|| unsafe { WSAStartup(0x0202, &mut WSADATA::default()) });
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    unsafe {
        let info = info.as_ptr().cast::<WSAPROTOCOL_INFOW>().read_unaligned();
        let raw = WSASocketW(
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            &info,
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        );
        if raw == INVALID_SOCKET {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
        Ok(UdpSocket::from_raw_socket(raw as _))
    }
}
