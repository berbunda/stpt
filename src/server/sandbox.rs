//! A shared baseline for Server threads, role executables and their runtimes.
//! Interactive commands start through the separately pinned Session launcher.
use nix::libc;
use std::io;
use std::os::unix::{ffi::OsStrExt, fs::FileExt};
use std::path::{Path, PathBuf};

fn interpreter(image: &std::fs::File) -> io::Result<Option<PathBuf>> {
    // Read PT_INTERP from the running ELF64 image, including alternate libc installations.
    let mut elf = [0; 64];
    image.read_exact_at(&mut elf, 0)?;
    if &elf[..6] != b"\x7fELF\x02\x01" {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let offset = u64::from_le_bytes(elf[32..40].try_into().unwrap());
    let size = u16::from_le_bytes(elf[54..56].try_into().unwrap());
    let count = u16::from_le_bytes(elf[56..58].try_into().unwrap());
    for i in 0..count {
        let mut ph = [0; 56];
        image.read_exact_at(&mut ph, offset + u64::from(i) * u64::from(size))?;
        if u32::from_le_bytes(ph[..4].try_into().unwrap()) == 3 {
            let len = u64::from_le_bytes(ph[32..40].try_into().unwrap());
            if !(2..=4096).contains(&len) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut path = vec![0; len as usize];
            image.read_exact_at(&mut path, u64::from_le_bytes(ph[8..16].try_into().unwrap()))?;
            let name = std::ffi::CStr::from_bytes_with_nul(&path).map_err(io::Error::other)?;
            return Ok(Some(PathBuf::from(std::ffi::OsStr::from_bytes(
                name.to_bytes(),
            ))));
        }
    }
    Ok(None)
}

pub(super) fn install(supervised: bool, forwarding: bool) -> io::Result<()> {
    nix::sys::prctl::set_no_new_privs()?;
    let image = Path::new("/proc/self/exe");
    let loader = interpreter(&std::fs::File::open(image)?)?;
    // EXECUTE, MAKE_CHAR, MAKE_BLOCK. Regular files remain available for
    // audit rotation, history and the Account file worker's dynamic paths.
    crate::linux_sandbox::filesystem_mask(
        1 | (1 << 6) | (1 << 11) | (1 << 13),
        std::iter::once(image)
            .chain(loader.as_deref())
            .map(|p| (p, 1))
            // REFER is denied by default even if omitted from handled_access_fs.
            .chain(std::iter::once((Path::new("/"), 1 << 13))),
    )?;
    seccomp(supervised, forwarding)
}

fn seccomp(supervised: bool, forwarding: bool) -> io::Result<()> {
    let arch = if cfg!(all(target_arch = "x86_64", target_pointer_width = "64")) {
        0xc000003e
    } else if cfg!(all(target_arch = "aarch64", target_endian = "little")) {
        0xc00000b7
    } else {
        return Err(io::ErrorKind::Unsupported.into());
    };
    let op = |code: u32, k, jt, jf| libc::sock_filter {
        code: code as u16,
        k,
        jt,
        jf,
    };
    let load = |offset| op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, offset, 0, 0);
    let eq = |k, jt, jf| op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, k, jt, jf);
    let ret = |value| op(libc::BPF_RET | libc::BPF_K, value, 0, 0);
    let bits = |mask| op(libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K, mask, 0, 1);
    let deny = ret(libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
    let allow = ret(libc::SECCOMP_RET_ALLOW);
    let mut code = vec![
        load(4),
        eq(arch, 1, 0),
        ret(libc::SECCOMP_RET_KILL_PROCESS),
        load(0),
        bits(0x40000000),
        deny,
    ]; // x32 syscall namespace
    for nr in [
        libc::SYS_ptrace,
        libc::SYS_process_vm_writev,
        libc::SYS_process_vm_readv,
        libc::SYS_pidfd_getfd,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_setns,
        libc::SYS_unshare,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_mount_setattr,
        libc::SYS_fsopen,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_fsconfig,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_reboot,
        libc::SYS_open_by_handle_at,
        libc::SYS_swapon,
        libc::SYS_swapoff,
    ] {
        code.extend([eq(nr as u32, 0, 1), deny]);
    }
    let namespaces = libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWCGROUP;
    code.extend([
        eq(libc::SYS_clone3 as u32, 0, 1),
        ret(libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32),
        eq(libc::SYS_clone as u32, 0, 3),
        load(16),
        bits(namespaces as u32),
        deny,
        load(0),
    ]);
    // Only the combined Server needs public datagram socket creation.
    // Both modes need IPv4 TCP for loopback Session file and mount requests.
    code.extend([
        eq(libc::SYS_socket as u32, 1, 0),
        allow,
        load(16),
        eq(libc::AF_UNIX as u32, 0, 1),
        allow,
        eq(libc::AF_NETLINK as u32, 0, 4),
        load(32),
        eq(libc::NETLINK_ROUTE as u32, 0, 1),
        allow,
        deny,
        eq(libc::AF_INET as u32, 0, 5),
        load(24),
        op(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, 0xf, 0, 0),
        eq(libc::SOCK_STREAM as u32, 0, 1),
        allow,
        load(16),
        eq(libc::AF_INET as u32, 2, 0),
        eq(libc::AF_INET6 as u32, 1, 0),
        deny,
        load(24),
        op(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, 0xf, 0, 0),
    ]);
    if !supervised || forwarding {
        code.extend([eq(libc::SOCK_DGRAM as u32, 0, 1), allow]);
    }
    if forwarding {
        code.extend([eq(libc::SOCK_STREAM as u32, 0, 1), allow]);
    }
    code.push(deny);
    crate::linux_sandbox::install_program(&mut code, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn server_profiles() {
        const MODE: &str = "STPT_TEST_SERVER_SANDBOX_MODE";
        if let Ok(mode) = std::env::var(MODE) {
            let supervised = mode.starts_with("supervised");
            let forwarding = mode.ends_with("+forward");
            install(supervised, forwarding).unwrap();
            let error = Command::new("/bin/true").status().unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EACCES));
            let check = |result: io::Result<()>, allowed| {
                if allowed {
                    result.unwrap();
                } else {
                    assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EPERM));
                }
            };
            check(
                std::net::UdpSocket::bind("127.0.0.1:0").map(drop),
                !supervised || forwarding,
            );
            std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            check(std::net::TcpListener::bind("[::1]:0").map(drop), forwarding);
        } else {
            for mode in [
                "combined",
                "supervised",
                "combined+forward",
                "supervised+forward",
            ] {
                assert!(
                    Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", "server::sandbox::tests::server_profiles"])
                        .env(MODE, mode)
                        .status()
                        .unwrap()
                        .success(),
                    "{mode}"
                );
            }
        }
    }
}
