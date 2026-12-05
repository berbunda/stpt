//! One inherited command socket per Session, one lifetime stream per admitted mount.
//! Only the broker selects the namespace, command leader, mount path and abort file.
use super::Target;
use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
use std::{
    fs::File,
    io::{self, IoSlice, IoSliceMut},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::net::{UnixDatagram, UnixStream},
    },
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest},
    net::{UnixDatagram as Datagram, UnixStream as Stream},
    sync::watch,
    task::JoinSet,
};

#[derive(Clone)]
pub struct Client(Arc<UnixDatagram>);

pub fn pair() -> io::Result<(Client, UnixDatagram)> {
    let (a, b) = UnixDatagram::pair()?;
    a.set_nonblocking(true)?;
    Ok((Client(Arc::new(a)), b))
}
pub struct Mount {
    pub lease: Stream,
    pub data: Stream,
    pub path: String,
}
impl Client {
    pub async fn open(&self, kind: u64) -> io::Result<Mount> {
        let kind = u8::try_from(kind).map_err(io::Error::other)?;
        let (lease, peer) = UnixStream::pair()?;
        let (data, worker) = UnixStream::pair()?;
        let fds = [peer.as_raw_fd(), worker.as_raw_fd()];
        sendmsg::<()>(
            self.0.as_raw_fd(),
            &[IoSlice::new(&[kind])],
            &[ControlMessage::ScmRights(&fds)],
            MsgFlags::MSG_NOSIGNAL,
            None,
        )?;
        drop((peer, worker));
        lease.set_nonblocking(true)?;
        data.set_nonblocking(true)?;
        let mut lease = Stream::from_std(lease)?;
        let len = usize::from(lease.read_u8().await?);
        let mut path = vec![0; len];
        lease.read_exact(&mut path).await?;
        Ok(Mount {
            lease,
            data: Stream::from_std(data)?,
            path: String::from_utf8(path).map_err(io::Error::other)?,
        })
    }
}
pub fn inherited() -> io::Result<Option<(Datagram, Arc<File>)>> {
    let Some(value) = std::env::var_os("STPT_BROKER_MOUNTS") else {
        return Ok(None);
    };
    let fd: i32 = value
        .to_str()
        .and_then(|v| v.parse().ok())
        .filter(|n: &i32| *n > 2)
        .ok_or(io::ErrorKind::InvalidInput)?;
    if unsafe { nix::libc::fcntl(fd, nix::libc::F_SETFD, nix::libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // The launcher passed ownership of its dedicated socket across exec.
    let socket = unsafe { UnixDatagram::from_raw_fd(fd) };
    socket.set_nonblocking(true)?;
    Ok(Some((Datagram::from_std(socket)?, super::namespace()?)))
}
struct Request {
    kind: u64,
    lease: Stream,
    data: UnixStream,
}
fn receive(socket: &Datagram) -> io::Result<Request> {
    let mut tag = [0];
    let mut iov = [IoSliceMut::new(&mut tag)];
    // Linux permits up to SCM_MAX_FD (253) per message. Take ownership
    // even of extra descriptors so rejection closes all of them.
    let mut control = nix::cmsg_space!([i32; 253]);
    let msg = recvmsg::<()>(
        socket.as_raw_fd(),
        &mut iov,
        Some(&mut control),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )?;
    let mut rights = Vec::new();
    for ancillary in msg.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = ancillary {
            for fd in fds {
                // recvmsg installed fresh descriptors owned by this receiver.
                rights.push(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }
    if msg.bytes != 1
        || msg
            .flags
            .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
        || tag[0] > 1
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let [lease, data]: [OwnedFd; 2] = rights.try_into().map_err(|_| io::ErrorKind::InvalidData)?;
    for fd in [&lease, &data] {
        let socket = socket2::SockRef::from(fd);
        if socket.r#type()? != socket2::Type::STREAM
            || socket.peer_addr()?.domain() != socket2::Domain::UNIX
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    let lease = UnixStream::from(lease);
    lease.set_nonblocking(true)?;
    Ok(Request {
        kind: u64::from(tag[0]),
        lease: Stream::from_std(lease)?,
        data: UnixStream::from(data),
    })
}

async fn mount(
    target: Arc<Target>,
    request: Request,
    mut stop: watch::Receiver<()>,
) -> io::Result<()> {
    let Request {
        kind,
        mut lease,
        data,
    } = request;
    let mut worker = target.spawn(kind, data)?;
    let mut ready = worker
        .child
        .stderr
        .take()
        .ok_or(io::ErrorKind::BrokenPipe)?;
    let (mut lifetime, mut reply) = lease.split();
    let use_mount = async {
        if ready.read_u8().await? != 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        worker.arm()?;
        reply
            .write_u8(worker.path.len().try_into().map_err(io::Error::other)?)
            .await?;
        reply.write_all(worker.path.as_bytes()).await?;
        worker.child.wait().await?;
        Ok(())
    };
    let result = tokio::select! {biased;
        _=stop.changed()=>Ok(()),
        _=lifetime.read_u8()=>Ok(()),
        r=use_mount=>r,
    };
    worker.stop();
    worker.child.wait().await?;
    result
}

pub async fn serve(
    socket: Datagram,
    target: Target,
    command: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    tokio::pin!(command);
    let target = Arc::new(target);
    let mut tasks = JoinSet::new();
    let (stop, ending) = watch::channel(());
    let mut accepting = true;
    let result = loop {
        tokio::select! {
            biased;
            result = &mut command => break result,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            request = socket.async_io(Interest::READABLE, || receive(&socket)), if accepting => {
                match request {
                    Ok(request) if tasks.len() < 32 => {tasks.spawn(mount(target.clone(),request,ending.clone()));}
                    Ok(_) => {} // Dropping the request closes this caller's lease.
                    Err(_) => accepting=false, // Fence this mount channel while continuing to supervise the command.
                }
            }
        }
    };
    drop(stop);
    while tasks.join_next().await.is_some() {}
    result
}
