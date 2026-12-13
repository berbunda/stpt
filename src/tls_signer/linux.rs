use super::*;
use nix::unistd::{Uid, User};
use tokio::net::{UnixListener, UnixStream};

pub(super) fn uid(name: &str) -> io::Result<Uid> {
    Ok(User::from_name(name)?
        .ok_or_else(|| io::Error::other("unknown TLS signer or transport account"))?
        .uid)
}
pub(super) fn check_identity(c: &Config, signer: bool) -> io::Result<()> {
    endpoint(c)?;
    let signing = uid(&c.signer_account)?;
    let transport = uid(&c.transport_account)?;
    if signing == transport
        || transport.is_root()
        || Uid::effective() != if signer { signing } else { transport }
    {
        return Err(denied());
    }
    Ok(())
}
pub(super) async fn connect(c: &Config, peer_uid: u32) -> io::Result<UnixStream> {
    let stream = UnixStream::connect(format!("\0{}", endpoint(c)?)).await?;
    if stream.peer_cred()?.uid() != peer_uid {
        return Err(denied());
    }
    Ok(stream)
}
// The single-thread runtime already owns the listener and the key is in memory.
fn confine() -> io::Result<()> {
    use nix::libc;
    nix::sys::prctl::set_no_new_privs()?;
    crate::linux_sandbox::filesystem([])?;
    crate::linux_sandbox::syscall_filter(
        &[
            libc::SYS_accept4,
            libc::SYS_getsockopt,
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_recvfrom,
            libc::SYS_sendto,
            libc::SYS_close,
            libc::SYS_epoll_ctl,
            libc::SYS_epoll_pwait,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_epoll_wait,
            libc::SYS_clock_gettime,
            libc::SYS_getrandom,
            libc::SYS_getpid,
            libc::SYS_futex,
            libc::SYS_brk,
            libc::SYS_mmap,
            libc::SYS_munmap,
            libc::SYS_madvise,
            libc::SYS_mremap,
            libc::SYS_mprotect,
            libc::SYS_rt_sigreturn,
            libc::SYS_exit,
            libc::SYS_exit_group,
        ],
        false,
        true,
    )
}
pub(super) async fn serve(c: &Config, key: &ServerKey, algo: ServerAlgorithm) -> io::Result<()> {
    nix::sys::prctl::set_dumpable(false)?;
    let peer = uid(&c.transport_account)?.as_raw();
    let listener = UnixListener::bind(format!("\0{}", endpoint(c)?))?;
    confine()?;
    eprintln!("TLS signer ready");
    loop {
        let (s, _) = listener.accept().await?;
        if s.peer_cred()?.uid() == peer {
            let _ = tokio::time::timeout(DEADLINE, serve_one(s, key, algo)).await;
        }
    }
}
