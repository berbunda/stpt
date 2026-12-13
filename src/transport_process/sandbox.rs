//! Post-bootstrap policy for the Linux public endpoint and its optional signing IPC thread.
use crate::linux_sandbox;
use nix::libc;
use std::io;

pub(crate) fn install(signing_ipc: bool) -> io::Result<()> {
    nix::sys::prctl::set_no_new_privs()?;
    linux_sandbox::filesystem([])?;
    linux_sandbox::syscall_filter(transport_calls(), signing_ipc, false)
}

fn transport_calls() -> &'static [libc::c_long] {
    &[
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_recvmmsg,
        libc::SYS_sendmmsg,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_getsockopt,
        libc::SYS_setsockopt,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_epoll_wait,
        libc::SYS_fcntl,
        libc::SYS_clock_gettime,
        libc::SYS_getrandom,
        libc::SYS_futex,
        libc::SYS_sched_yield,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_brk,
        libc::SYS_mremap,
        libc::SYS_mprotect,
        libc::SYS_madvise,
        libc::SYS_getpid,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigprocmask,
        libc::SYS_sigaltstack,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enforces_both_layers() {
        // Landlock and seccomp apply permanently to this disposable thread.
        std::thread::spawn(|| {
            std::fs::File::open("/dev/null").unwrap();
            nix::sys::prctl::set_no_new_privs().unwrap();
            linux_sandbox::filesystem([]).unwrap();
            assert_eq!(
                std::fs::File::open("/dev/null").unwrap_err().raw_os_error(),
                Some(libc::EACCES)
            );
            linux_sandbox::syscall_filter(transport_calls(), false, false).unwrap();
            assert_eq!(
                unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) },
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        })
        .join()
        .unwrap();
    }
}
