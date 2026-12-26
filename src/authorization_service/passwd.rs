//! Landlock pins the original passwd inode. After replacement the authority
//! requests one read-only descriptor, never a path or a UID from the parent.
use nix::{
    libc,
    sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg},
    unistd::Uid,
};
use std::{
    fs::{self, File, Metadata},
    io::{self, IoSlice, IoSliceMut},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    },
};

const PATH: &str = "/etc/passwd";
const MAX: u64 = 8 * 1024 * 1024;

pub(super) fn needs_refresh() -> bool {
    matches!(File::open(PATH),Err(e) if e.kind()==io::ErrorKind::PermissionDenied)
}

fn safe(m: &Metadata) -> bool {
    m.is_file() && m.uid() == 0 && m.mode() & 0o026 == 0o004 && (1..=MAX).contains(&m.len())
}

pub(super) fn provide(channel: &tokio::net::UnixStream) -> io::Result<()> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(PATH)
        .ok()
        .filter(|f| f.metadata().is_ok_and(|m| safe(&m)));
    let fd = file.as_ref().map(AsRawFd::as_raw_fd);
    let rights = [ControlMessage::ScmRights(fd.as_slice())];
    let tag = [u8::from(fd.is_some())];
    sendmsg::<()>(
        channel.as_raw_fd(),
        &[IoSlice::new(&tag)],
        if fd.is_some() { &rights } else { &[] },
        MsgFlags::MSG_NOSIGNAL,
        None,
    )?;
    Ok(())
}

fn receive() -> io::Result<File> {
    let mut tag = [0];
    let mut iov = [IoSliceMut::new(&mut tag)];
    let mut control = nix::cmsg_space!([i32; 2]);
    let msg = recvmsg::<()>(
        libc::STDOUT_FILENO,
        &mut iov,
        Some(&mut control),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )?;
    let mut files = Vec::new();
    for c in msg.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = c {
            for fd in fds {
                // SCM_RIGHTS installed a fresh descriptor owned by this process.
                files.push(unsafe { File::from_raw_fd(fd) });
            }
        }
    }
    if msg
        .flags
        .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
        || msg.bytes != 1
        || tag != [1]
        || files.len() != 1
    {
        return Err(super::invalid());
    }
    Ok(files.remove(0))
}

fn files_first(config: &str) -> bool {
    let mut entries = config.lines().filter_map(|line| {
        let (key, value) = line.split('#').next()?.split_once(':')?;
        (key.trim() == "passwd").then_some(value)
    });
    let Some(entry) = entries.next() else {
        return false;
    };
    let mut sources = entry.split_whitespace();
    sources.next() == Some("files")
        && !sources.any(|s| s.starts_with('['))
        && entries.next().is_none()
}

fn current(m: &Metadata) -> bool {
    fs::symlink_metadata(PATH).is_ok_and(|live| {
        safe(&live)
            && m.dev() == live.dev()
            && m.ino() == live.ino()
            && m.len() == live.len()
            && m.ctime() == live.ctime()
            && m.ctime_nsec() == live.ctime_nsec()
    })
}

pub(super) fn lookup(name: &str) -> Option<Uid> {
    if !files_first(&fs::read_to_string("/etc/nsswitch.conf").ok()?) {
        return None;
    }
    // Only the dispatcher uses stdout. A zero-length frame requests a descriptor.
    super::send(&mut io::stdout().lock(), &[]).ok()?;
    let file = receive().ok()?;
    let m = file.metadata().ok()?;
    if !safe(&m) || !current(&m) {
        return None;
    }
    // Positional reads ignore the sender's shared file offset.
    let mut data = vec![0; m.len() as usize];
    file.read_exact_at(&mut data, 0).ok()?;
    let uid = parse(&mut data, name)?;
    current(&m).then_some(uid)
}

fn parse(data: &mut [u8], name: &str) -> Option<Uid> {
    if data.is_empty() || data.contains(&0) || name.is_empty() || name.starts_with(['+', '-']) {
        return None;
    }
    // glibc parses the same records as the files NSS module. The stream
    // borrows data until fclose. All returned strings point into buf.
    unsafe {
        let stream = libc::fmemopen(data.as_mut_ptr().cast(), data.len(), c"r".as_ptr());
        if stream.is_null() {
            return None;
        }
        let mut buf = vec![0 as libc::c_char; 65536];
        let mut record = std::mem::zeroed::<libc::passwd>();
        let mut result = std::ptr::null_mut();
        let mut uid = None;
        while libc::fgetpwent_r(
            stream,
            &mut record,
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        ) == 0
            && !result.is_null()
        {
            if std::ffi::CStr::from_ptr(record.pw_name).to_bytes() == name.as_bytes() {
                uid = Some(Uid::from_raw(record.pw_uid));
                break;
            }
        }
        libc::fclose(stream);
        uid
    }
}

#[test]
fn refreshed_files_policy() {
    assert!(files_first("passwd: files systemd # local"));
    for line in [
        "passwd: sss files",
        "passwd: files [SUCCESS=continue]",
        "passwd: files\npasswd: ldap",
        "group: files",
    ] {
        assert!(!files_first(line));
    }
    let mut data = b"root:x:0:0::/:/bin/sh\nalice:x:1001:1001::/:/bin/sh\n".to_vec();
    assert_eq!(parse(&mut data, "alice"), Some(Uid::from_raw(1001)));
    assert!(parse(&mut data, "root").unwrap().is_root());
    assert_eq!(parse(&mut data, "ali"), None);
}
