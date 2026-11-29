use super::*;
use nix::unistd::{Gid, Uid, chown, setgroups};
use std::os::{
    fd::OwnedFd,
    unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
};

// Numeric identities in a disposable container. No host account creation.
fn uid(index: usize) -> u32 {
    [61001, 61002][index]
}
pub(super) fn prepare(dir: &Path) {
    assert!(
        Uid::effective().is_root(),
        "run os-isolation in a disposable Linux container as root"
    );
    fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o711)).unwrap();
}
pub(super) struct Endpoint(UnixListener);
impl Endpoint {
    pub(super) fn new(dir: &Path, name: &str, role: Option<usize>) -> Self {
        let path = dir.join(name);
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        if let Some(i) = role {
            chown(
                &path,
                Some(Uid::from_raw(uid(i))),
                Some(Gid::from_raw(uid(i))),
            )
            .unwrap();
        }
        Self(listener)
    }
    pub(super) fn accept(&self) -> File {
        File::from(OwnedFd::from(self.0.accept().unwrap().0))
    }
}
pub(super) fn connect(dir: &Path, name: &str) -> io::Result<File> {
    Ok(File::from(OwnedFd::from(UnixStream::connect(
        dir.join(name),
    )?)))
}

pub(super) fn spawn(dir: &Path, index: usize, id: u64, pids: [u32; 3]) -> std::process::Child {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.arg("os-worker")
        .arg(dir)
        .arg(index.to_string())
        .arg(id.to_string())
        .args(pids.map(|p| p.to_string()))
        .stdin(Stdio::null())
        .env_clear();
    let target = uid(index);
    // SAFETY: only credential and prctl syscalls before exec.
    unsafe {
        cmd.pre_exec(move || {
            setgroups(&[])?;
            nix::unistd::setgid(Gid::from_raw(target))?;
            nix::unistd::setuid(Uid::from_raw(target))?;
            nix::sys::prctl::set_no_new_privs()?;
            Ok(())
        });
    }
    cmd.spawn().unwrap()
}
pub(super) fn check_identity(index: usize) {
    assert_eq!(Uid::effective().as_raw(), uid(index));
    assert_eq!(Gid::effective().as_raw(), uid(index));
    assert!(nix::unistd::getgroups().unwrap().is_empty());
    let status = fs::read_to_string("/proc/self/status").unwrap();
    assert!(status.lines().any(|l| {
        l.split_once(':')
            .is_some_and(|(k, v)| k == "CapEff" && u64::from_str_radix(v.trim(), 16) == Ok(0))
    }));
    assert!(nix::sys::prctl::get_no_new_privs().unwrap());
    // Before opening its assigned socket, only stdio and read_dir's own fd exist.
    let count = fs::read_dir("/proc/self/fd").unwrap().count();
    assert_eq!(count, 4, "unexpected inherited descriptor");
}
pub(super) fn check_process(pid: u32) {
    denied(
        fs::read_dir(format!("/proc/{pid}/fd")),
        "service descriptor table",
    );
    denied(
        File::open(format!("/proc/{pid}/mem")),
        "service address space",
    );
}
pub(super) fn wait(mut child: std::process::Child) {
    assert!(child.wait().unwrap().success());
}

pub(super) fn pid(child: &std::process::Child) -> u32 {
    child.id()
}
