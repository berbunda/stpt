//! Kernel policy installation shared by the Linux service roles.
use nix::libc;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub(crate) fn filesystem<'a>(readable: impl IntoIterator<Item = &'a Path>) -> io::Result<()> {
    filesystem_rules(readable.into_iter().map(|p| (p, 1 << 2)))
}

pub(crate) fn filesystem_rules<'a>(
    ruleset: impl IntoIterator<Item = (&'a Path, u64)>,
) -> io::Result<()> {
    // The first ruleset attribute is the 64-bit filesystem mask. An empty
    // ruleset denies every handled right unless explicitly granted below.
    let abi = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0usize, 0usize, 1u32) };
    if abi < 0 {
        return Err(io::Error::last_os_error());
    }
    if abi < 3 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "STPT requires Landlock ABI 3 (TRUNCATE)",
        ));
    }
    // ABI 3 handles bits 0..=14, ABI 5 adds IOCTL_DEV.
    let rights: u64 = (1 << if abi >= 5 { 16 } else { 15 }) - 1;
    filesystem_mask(rights, ruleset)
}

pub(crate) fn filesystem_mask<'a>(
    rights: u64,
    ruleset: impl IntoIterator<Item = (&'a Path, u64)>,
) -> io::Result<()> {
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &rights,
            size_of::<u64>(),
            0u32,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let rules = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    // UAPI struct landlock_path_beneath_attr is packed. READ_FILE alone
    // permits opening known names, without directory listing or mutation.
    #[repr(C, packed)]
    struct PathRule {
        access: u64,
        parent_fd: i32,
    }
    for (path, access) in ruleset {
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(path)?;
        let rule = PathRule {
            access,
            parent_fd: handle.as_raw_fd(),
        };
        if unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                rules.as_raw_fd(),
                1u32,
                &rule,
                0u32,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rules.as_raw_fd(), 0u32) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn syscall_filter(
    calls: &[libc::c_long],
    unix_socket: bool,
    all_threads: bool,
) -> io::Result<()> {
    filter_with_arguments(calls, unix_socket, all_threads, &[])
}

// Match the low word of an integer syscall argument. Each entry grants a
// single call/value pair; a mismatch continues to the next rule.
pub(crate) fn filter_with_arguments(
    calls: &[libc::c_long],
    unix_socket: bool,
    all_threads: bool,
    arguments: &[(libc::c_long, u8, u32)],
) -> io::Result<()> {
    let arch = if cfg!(all(target_arch = "x86_64", target_pointer_width = "64")) {
        0xc000003e
    } else if cfg!(all(target_arch = "aarch64", target_endian = "little")) {
        0xc00000b7
    } else {
        return Err(io::ErrorKind::Unsupported.into());
    };
    let instruction = |code: u32, jt, jf, k| libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    let load = |offset| instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, offset);
    let eq = |k, jt, jf| instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, jt, jf, k);
    let ret = |action| instruction(libc::BPF_RET | libc::BPF_K, 0, 0, action);
    let allow = ret(libc::SECCOMP_RET_ALLOW);
    let deny = ret(libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
    let mut filter = vec![
        load(4),
        eq(arch, 1, 0),
        ret(libc::SECCOMP_RET_KILL_PROCESS),
        load(0),
    ];
    if unix_socket {
        // Only AF_UNIX is needed for local service IPC.
        filter.extend([
            eq(libc::SYS_socket as u32, 0, 4),
            load(16),
            eq(libc::AF_UNIX as u32, 0, 1),
            allow,
            deny,
        ]);
        filter.extend([eq(libc::SYS_connect as u32, 0, 1), allow]);
    }
    for &(nr, index, value) in arguments {
        filter.extend([
            eq(nr as u32, 0, 4),
            load(16 + 8 * u32::from(index)),
            eq(value, 0, 1),
            allow,
            load(0),
        ]);
    }
    for &nr in calls {
        filter.extend([eq(nr as u32, 0, 1), allow]);
    }
    filter.push(deny);
    install_program(&mut filter, all_threads)
}

pub(crate) fn install_program(
    filter: &mut [libc::sock_filter],
    all_threads: bool,
) -> io::Result<()> {
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    let result = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            if all_threads {
                libc::SECCOMP_FILTER_FLAG_TSYNC
            } else {
                0
            },
            &program,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if result > 0 {
        return Err(io::Error::other(format!(
            "seccomp could not synchronize thread {result}"
        )));
    }
    Ok(())
}
