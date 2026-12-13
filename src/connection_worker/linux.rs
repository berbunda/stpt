use super::*;
use nix::libc;
use std::process::Stdio;
use tokio::process::{ChildStdin, ChildStdout, Command};

pub(super) struct Child {
    process: tokio::process::Child,
    pub input: ChildStdin,
    pub output: ChildStdout,
}
impl Child {
    pub fn id(&self) -> u32 {
        self.process.id().unwrap()
    }
}
pub(super) async fn spawn() -> io::Result<Child> {
    #[cfg(not(test))]
    let args = &[ROLE][..];
    #[cfg(test)]
    let args = &["--exact", "connection_worker::parser_entry", "--nocapture"][..];
    launch(args)
}

fn launch(args: &[&str]) -> io::Result<Child> {
    let mut cmd = Command::new("/proc/self/exe");
    cmd.args(args);
    cmd.env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    // Preserve the exec-error pipe until exec and close all other inherited descriptors there.
    let parent = nix::unistd::getpid().as_raw();
    unsafe {
        cmd.pre_exec(move || {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::geteuid() == 0
                && (libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(65534) != 0
                    || libc::setuid(65534) != 0)
            {
                return Err(io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(io::ErrorKind::Interrupted.into());
            }
            nix::sys::prctl::set_no_new_privs()?;
            Ok(())
        });
    }
    let mut process = cmd.spawn()?;
    Ok(Child {
        input: process.stdin.take().unwrap(),
        output: process.stdout.take().unwrap(),
        process,
    })
}

pub(super) fn verify_or_confine() -> io::Result<()> {
    // seccomp_data.arch includes the ABI and endianness. Never interpret foreign syscall numbers.
    let arch = if cfg!(all(target_arch = "x86_64", target_pointer_width = "64")) {
        0xc000003e
    } else if cfg!(all(target_arch = "aarch64", target_endian = "little")) {
        0xc00000b7
    } else {
        return Err(io::ErrorKind::Unsupported.into());
    };
    if !nix::sys::prctl::get_no_new_privs()? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let stmt = |code, k| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let eq = |k, jt, jf| libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt,
        jf,
        k,
    };
    let load = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
    let ret = (libc::BPF_RET | libc::BPF_K) as u16;
    let mut filter = vec![
        stmt(load, 4),
        eq(arch, 1, 0),
        stmt(ret, libc::SECCOMP_RET_KILL_PROCESS),
        stmt(load, 0),
    ];
    let reject = stmt(ret, libc::SECCOMP_RET_ERRNO | libc::EACCES as u32);
    let allow = stmt(ret, libc::SECCOMP_RET_ALLOW);
    // seccomp_data.args starts at offset 16. These two ABIs are little-endian.
    // read and write get exactly one descriptor each, even if a library opened another.
    for (nr, fd) in [(libc::SYS_read, 0), (libc::SYS_write, 1)] {
        filter.extend([
            eq(nr as u32, 0, 4),
            stmt(load, 16),
            eq(fd, 0, 1),
            allow,
            reject,
        ]);
    }
    // Anonymous allocator mappings only. BPF_JSET examines mmap's fourth argument.
    filter.extend([
        eq(libc::SYS_mmap as u32, 0, 4),
        stmt(load, 40),
        libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: libc::MAP_ANONYMOUS as u32,
        },
        allow,
        reject,
    ]);
    for nr in [
        libc::SYS_brk,
        libc::SYS_mremap,
        libc::SYS_munmap,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_rt_sigreturn,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ] {
        filter.extend([eq(nr as u32, 0, 1), allow]);
    }
    filter.push(reject);
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // The parser needs only its inherited pipes. Install Landlock before
    // seccomp closes off the setup syscalls and before advertising readiness.
    #[cfg(test)]
    let readable = std::fs::File::open("/dev/null")?;
    crate::linux_sandbox::filesystem([])?;
    #[cfg(test)]
    {
        drop(readable);
        assert_eq!(
            std::fs::File::open("/dev/null").unwrap_err().raw_os_error(),
            Some(libc::EACCES)
        );
    }
    crate::linux_sandbox::install_program(&mut filter, true)?;
    #[cfg(test)]
    {
        // The same loader and filter run in each live libtest worker. A bad fd would
        // normally give EBADF; EACCES proves the kernel rejected the operation first.
        let mut byte = 0u8;
        for fd in [1, 3, 99] {
            assert_eq!(unsafe { libc::read(fd, (&raw mut byte).cast(), 1) }, -1);
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::EACCES)
            );
        }
        assert_eq!(
            std::fs::File::open("/proc/self/fd/0")
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EACCES)
        );
        assert_eq!(
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EACCES)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const PROBE: &str = "connection_worker::linux::tests::descriptor_probe";

    #[test]
    fn descriptor_probe() {
        if !std::env::args().any(|a| a == PROBE) {
            return;
        }
        verify_or_confine().unwrap();
        let mut input = io::stdin().lock();
        let mut out = io::stdout().lock();
        let mut pid = [0; 4];
        input.read_exact(&mut pid).unwrap();
        let pid = u32::from_be_bytes(pid);
        for resource in ["fd/0", "fd/1", "mem"] {
            let path = format!("/proc/{pid}/{resource}");
            assert_eq!(
                std::fs::File::open(path).unwrap_err().raw_os_error(),
                Some(libc::EACCES)
            );
        }
        out.write_all(&[READY]).unwrap();
        out.flush().unwrap();
        input.read_exact(&mut [0]).unwrap();
        std::process::exit(0);
    }

    #[tokio::test]
    async fn both_workers_deny_sibling_descriptors() {
        let args = ["--exact", PROBE, "--nocapture"];
        let mut children = [launch(&args).unwrap(), launch(&args).unwrap()];
        let ids = children.each_ref().map(Child::id);
        tokio::time::timeout(DEADLINE, async {
            for (i, child) in children.iter_mut().enumerate() {
                child
                    .input
                    .write_all(&ids[1 - i].to_be_bytes())
                    .await
                    .unwrap();
                // libtest's stdout banner precedes the probe's acknowledgement.
                while child.output.read_u8().await.unwrap() != READY {}
            }
            for child in &mut children {
                child.input.write_all(&[1]).await.unwrap();
            }
            for child in &mut children {
                assert!(child.process.wait().await.unwrap().success());
            }
        })
        .await
        .unwrap();
    }
}
