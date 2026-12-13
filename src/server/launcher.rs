//! Session broker factory. Only this process can start a broker outside the
//! Server domain. Its verification key is pinned once, before accepting peers.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use nix::sys::socket::{
    self, AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType,
};
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::{net::UnixStream, process::CommandExt};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

pub(crate) const ROLE: &str = "__stpt-session-launcher";
static CHANNEL: OnceLock<UnixStream> = OnceLock::new();

pub(super) struct Factory(std::process::Child);

impl Drop for Factory {
    fn drop(&mut self) {
        if let Some(channel) = CHANNEL.get() {
            let _ = channel.shutdown(std::net::Shutdown::Both);
        }
        let _ = self.0.wait();
    }
}

pub(super) fn start() -> io::Result<Factory> {
    let (parent, child) = socket::socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )?;
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg(ROLE)
        .stdin(Stdio::from(child))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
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
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    CHANNEL
        .set(parent.into())
        .map_err(|_| io::Error::other("duplicate Session launcher"))?;
    Ok(Factory(child))
}
pub(super) fn pin(key: &[u8; 32]) -> io::Result<()> {
    let mut channel = CHANNEL.get().ok_or(io::ErrorKind::NotConnected)?;
    channel.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    channel.write_all(key)?;
    let mut ack = [0];
    channel.read_exact(&mut ack)?;
    if ack != [1] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

pub(crate) fn active() -> bool {
    CHANNEL.get().is_some()
}

pub(crate) async fn launch(
    input: &std::io::PipeReader,
    mount: Option<i32>,
    local: Option<i32>,
) -> io::Result<(u32, tokio::process::ChildStdin, tokio::process::ChildStdout)> {
    let (ctrl, writer) = std::io::pipe()?;
    let (reader, out) = std::io::pipe()?;
    let (reply, peer) = UnixStream::pair()?;
    reply.set_nonblocking(true)?;
    let mut reply = tokio::net::UnixStream::from_std(reply)?;
    let mut fds = vec![
        peer.as_raw_fd(),
        ctrl.as_raw_fd(),
        out.as_raw_fd(),
        input.as_raw_fd(),
    ];
    fds.extend(mount);
    fds.extend(local);
    let flags = u8::from(mount.is_some()) | (u8::from(local.is_some()) << 1);
    socket::sendmsg::<()>(
        CHANNEL
            .get()
            .ok_or(io::ErrorKind::NotConnected)?
            .as_raw_fd(),
        &[IoSlice::new(&[flags])],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::MSG_NOSIGNAL | MsgFlags::MSG_DONTWAIT,
        None,
    )?;
    drop(peer);
    let mut pid = [0; 4];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::io::AsyncReadExt::read_exact(&mut reply, &mut pid),
    )
    .await??;
    Ok((
        u32::from_be_bytes(pid),
        tokio::process::ChildStdin::from_std(OwnedFd::from(writer).into())?,
        tokio::process::ChildStdout::from_std(OwnedFd::from(reader).into())?,
    ))
}

pub(crate) fn run() -> io::Result<()> {
    use nix::sys::signal::{SigHandler, Signal, signal};
    nix::sys::prctl::set_dumpable(false)?;
    // The supervisor owns the control pipes; the kernel reaps exited brokers.
    unsafe {
        signal(Signal::SIGCHLD, SigHandler::SigIgn)?;
    }
    let mut key = [0; 32];
    io::stdin().read_exact(&mut key)?;
    let key = STANDARD.encode(key);
    socket::send(0, &[1], MsgFlags::MSG_NOSIGNAL)?;
    loop {
        let mut flags = [0];
        let mut iov = [IoSliceMut::new(&mut flags)];
        let mut control = nix::cmsg_space!([i32; 6]);
        let msg =
            socket::recvmsg::<()>(0, &mut iov, Some(&mut control), MsgFlags::MSG_CMSG_CLOEXEC)?;
        let mut fds = Vec::new();
        for c in msg.cmsgs()? {
            if let ControlMessageOwned::ScmRights(raw) = c {
                fds.extend(
                    raw.into_iter()
                        .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) }),
                );
            }
        }
        if msg.bytes == 0 {
            return Ok(());
        }
        if msg
            .flags
            .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
        {
            continue;
        }
        let flags = flags[0];
        if flags > 3 || fds.len() != 4 + flags.count_ones() as usize {
            continue;
        }
        let mut fds = fds.into_iter();
        let mut reply = UnixStream::from(fds.next().unwrap());
        let mut cmd = Command::new("/proc/self/exe");
        cmd.arg(crate::session::broker::ROLE)
            .env("STPT_BROKER_VERIFY", &key)
            .stdin(Stdio::from(fds.next().unwrap()))
            .stdout(Stdio::from(fds.next().unwrap()))
            .stderr(Stdio::from(fds.next().unwrap()));
        let mut inherited = Vec::new();
        for (bit, name) in [(1, "STPT_BROKER_MOUNTS"), (2, "STPT_BROKER_LOCAL_FD")] {
            cmd.env_remove(name);
            if flags & bit != 0 {
                let fd = fds.next().unwrap();
                cmd.env(name, fd.as_raw_fd().to_string());
                inherited.push(fd);
            }
        }
        unsafe {
            cmd.pre_exec(move || {
                // SIGCHLD must have its usual disposition for the broker's own children.
                signal(Signal::SIGCHLD, SigHandler::SigDfl)?;
                for fd in &inherited {
                    if nix::libc::fcntl(fd.as_raw_fd(), nix::libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        if let Ok(child) = cmd.spawn() {
            // A disconnected requester drops its control pipe, retiring the broker.
            let _ = reply.write_all(&child.id().to_be_bytes());
        }
    }
}
