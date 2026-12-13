//! The authority reads live policy files and the system Account database.
//! Output uses inherited pipes. NSS may use local Unix service sockets.
use crate::linux_sandbox;
use nix::libc;
use std::io;
use std::path::{Path, PathBuf};

fn directory(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn policy_location(file: &Path) -> io::Result<PathBuf> {
    let parent = directory(file);
    match parent.canonicalize() {
        // A top-level config or bundle grants access to that file alone.
        Ok(directory) if directory.parent().is_none() => Ok(file.to_owned()),
        Ok(directory) => Ok(directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(parent.to_owned()),
        Err(error) => Err(error),
    }
}

pub(super) fn restrict_files(
    config: &Path,
    keys: &Path,
    policies: &[crate::authorized::CaPolicy],
) -> io::Result<()> {
    // Bind policy directories so atomic replacement of a file under the
    // same directory works. Do not widen a missing path to its ancestor.
    let mut paths = std::collections::BTreeSet::<PathBuf>::new();
    let config_location = policy_location(config)?;
    for path in [
        config_location.as_path(),
        keys,
        Path::new("/etc/passwd"),
        Path::new("/etc/nsswitch.conf"),
        Path::new("/etc/ld.so.cache"),
        Path::new("/usr/lib"),
        Path::new("/lib"),
        Path::new("/usr/lib64"),
        Path::new("/lib64"),
    ] {
        if path.try_exists()? {
            let canonical = path.canonicalize()?;
            if canonical.parent().is_none() {
                return Err(io::Error::other(
                    "authorization read scope cannot be the filesystem root",
                ));
            }
            paths.insert(canonical);
        }
    }
    for policy in policies {
        paths.insert(policy_location(&policy.bundle)?);
    }
    linux_sandbox::filesystem(paths.iter().map(PathBuf::as_path))
}

pub(super) fn install_filter() -> io::Result<()> {
    linux_sandbox::syscall_filter(CALLS, true, true)
}

const CALLS: &[libc::c_long] = &[
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_close,
    libc::SYS_openat,
    libc::SYS_fstat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_lseek,
    libc::SYS_pread64,
    libc::SYS_getuid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getegid,
    libc::SYS_getpid,
    libc::SYS_gettid,
    libc::SYS_clock_gettime,
    libc::SYS_getrandom,
    libc::SYS_futex,
    libc::SYS_sched_yield,
    libc::SYS_brk,
    libc::SYS_mmap,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_madvise,
    libc::SYS_mprotect,
    libc::SYS_rt_sigreturn,
    libc::SYS_rt_sigprocmask,
    libc::SYS_sigaltstack,
    libc::SYS_exit,
    libc::SYS_exit_group,
    // Unix NSS daemons (e.g. nscd) exchange requests over a connected socket.
    libc::SYS_sendto,
    libc::SYS_recvfrom,
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_getsockopt,
    libc::SYS_ppoll,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_poll,
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn confines_policy_reads_and_denies_new_network_sockets() {
        let root = std::env::temp_dir().join(format!("stpt-auth-sandbox-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let policy = root.join("policy");
        fs::create_dir(&policy).unwrap();
        let permitted = policy.join("server.toml");
        let outside = root.join("unrelated");
        fs::write(&permitted, b"policy").unwrap();
        fs::write(&outside, b"outside").unwrap();
        std::os::unix::fs::symlink(&outside, policy.join("link")).unwrap();
        let probe = std::thread::spawn(move || {
            nix::sys::prctl::set_no_new_privs().unwrap();
            restrict_files(&permitted, &policy, &[]).unwrap();
            assert_eq!(fs::read(&permitted).unwrap(), b"policy");
            for path in [outside, policy.join("link")] {
                assert_eq!(
                    fs::File::open(path).unwrap_err().raw_os_error(),
                    Some(libc::EACCES)
                );
            }
            assert_eq!(
                fs::OpenOptions::new()
                    .write(true)
                    .open(permitted)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EACCES)
            );
            // Use this disposable test thread; the live service uses TSYNC.
            linux_sandbox::syscall_filter(CALLS, true, false).unwrap();
            assert_eq!(
                std::net::UdpSocket::bind("127.0.0.1:0")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EPERM)
            );
        })
        .join();
        fs::remove_dir_all(root).unwrap();
        probe.unwrap();
    }
}
