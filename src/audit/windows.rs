//! A local administrator runs the collector under a separate security context.
//! Only this process opens the spool. The kernel identifies the selected producer.
use super::Storage;
use crate::windows_security::{Local, check_audit_handle, sddl};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::{
    ffi::OsStrExt,
    fs::{MetadataExt, OpenOptionsExt},
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{Pipes::*, Threading::*},
};

fn handle(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }
}
fn pipe_name(pid: u32, service: &str) -> String {
    format!(r"\\.\pipe\stpt.{service}.{pid}")
}
fn proof_name(pid: u32, service: &str, digest: &blake3::Hash) -> String {
    format!("{}.{}", pipe_name(pid, service), digest.to_hex())
}
// Bind each individual record to its producer PID. Possession of a duplicate
// of the duplex transport handle must not grant authority to append other bytes.
fn proof_pipe(service: &str, digest: &blake3::Hash) -> io::Result<OwnedHandle> {
    let sd = sddl("D:P(A;;GA;;;BA)(A;;GA;;;SY)(A;;GA;;;OW)")?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let name: Vec<_> = proof_name(std::process::id(), service, digest)
        .encode_utf16()
        .chain(Some(0))
        .collect();
    handle(unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64,
            64,
            0,
            &sa,
        )
    })
}
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unprotected Windows audit endpoint",
    )
}
fn elevated(process: HANDLE) -> io::Result<bool> {
    unsafe {
        let mut raw = std::ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut raw) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = handle(raw)?;
        let mut value = TOKEN_ELEVATION::default();
        let mut size = 0;
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&mut value as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(value.TokenIsElevated != 0)
    }
}
pub(super) struct Producer(Option<File>, bool);
impl Producer {
    pub fn connect() -> io::Result<Self> {
        Self::connect_service(false)
    }
    pub(super) fn connect_service(recording: bool) -> io::Result<Self> {
        Ok(Self(
            Some(connect_pipe(if recording { "recording" } else { "audit" })?),
            recording,
        ))
    }
}
pub(crate) fn connect_pipe(service: &'static str) -> io::Result<File> {
    if elevated(unsafe { GetCurrentProcess() })? {
        return Err(denied());
    }
    let pid = std::process::id();
    let _ = writeln!(
        io::stderr(),
        "stpt: waiting for local {} collector for Server PID {pid}",
        service
    );
    let until = Instant::now() + Duration::from_secs(60);
    let file = loop {
        match OpenOptions::new()
            .access_mode(GENERIC_READ | GENERIC_WRITE)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(pipe_name(pid, service))
        {
            Ok(f) => break f,
            Err(e) if Instant::now() < until && matches!(e.raw_os_error(), Some(2 | 231)) => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(e) => return Err(io::Error::other(format!("open collector pipe: {e}"))),
        }
    };
    // A hostile ordinary user cannot create an object owned by BA or SYSTEM.
    unsafe {
        let mut owner = std::ptr::null_mut();
        let mut descriptor = std::ptr::null_mut();
        let s = GetSecurityInfo(
            file.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        );
        if s != 0 {
            return Err(io::Error::other(format!(
                "check collector owner: {}",
                io::Error::from_raw_os_error(s as i32)
            )));
        }
        let _sd = Local(descriptor);
        if owner.is_null()
            || (IsWellKnownSid(owner, WinBuiltinAdministratorsSid) == 0
                && IsWellKnownSid(owner, WinLocalSystemSid) == 0)
        {
            return Err(denied());
        }
    }
    Ok(file)
}
impl Producer {
    pub fn append(&mut self, line: &str) -> io::Result<()> {
        if self.0.is_none() {
            // Only maintenance and payload-free loss notices wait for a new
            // recorder. Never carry an admitted content chunk across reconnect.
            if self.1 && line != "tick\n" && !line.starts_with("gap ") {
                return Err(io::Error::other("recording collector unavailable"));
            }
            *self = Self::connect_service(self.1)?;
        }
        let pipe = self.0.as_mut().unwrap();
        let digest = blake3::hash(line.as_bytes());
        let _proof = proof_pipe(if self.1 { "recording" } else { "audit" }, &digest)?;
        let n = u16::try_from(line.len()).map_err(io::Error::other)?;
        let mut ack = [0; 33];
        let result = pipe
            .write_all(&n.to_be_bytes())
            .and_then(|()| pipe.write_all(line.as_bytes()))
            .and_then(|()| pipe.read_exact(&mut ack));
        if let Err(error) = result {
            self.0 = None;
            return Err(error);
        }
        if &ack[1..] != digest.as_bytes() {
            self.0 = None;
            return Err(denied());
        }
        if ack[0] == 1 {
            Ok(())
        } else {
            Err(io::Error::other("collector did not persist record"))
        }
    }
}

// Pin each traversed component against rename and reject reparse traversal.
pub(crate) fn pin_directories(directory: &Path, private: bool) -> io::Result<Vec<File>> {
    if !matches!(directory.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
        || !directory.is_absolute()
        || directory
            .components()
            .any(|p| matches!(p, Component::ParentDir))
    {
        return Err(denied());
    }
    let mut pins = Vec::new();
    for path in directory.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let f = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let m = f.metadata()?;
        if !m.is_dir() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(denied());
        }
        pins.push(f);
    }
    crate::windows_security::check_admin_handle(pins.last().ok_or_else(denied)?, private)?;
    Ok(pins)
}
pub(super) fn rotate(current: &Path, previous: &Path) -> io::Result<()> {
    let wide = |p: &Path| {
        p.as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>()
    };
    let (from, to) = (wide(current), wide(previous));
    if unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
pub(super) fn open(path: &Path) -> io::Result<File> {
    let sd = sddl("O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)")?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let name: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            FILE_APPEND_DATA | GENERIC_WRITE | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            &sa,
            OPEN_ALWAYS,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    let mut f = File::from(handle(raw)?);
    check_audit_handle(&f)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if !f.metadata()?.is_file() || info.nNumberOfLinks != 1 {
        return Err(denied());
    }
    // The collector exclusively owns the writer lock and no other writer shares this file.
    std::io::Seek::seek(&mut f, std::io::SeekFrom::End(0))?;
    Ok(f)
}
pub(crate) fn collect(pid: u32, directory: PathBuf, limit: u64) -> io::Result<()> {
    collect_service(pid, directory, limit, false)
}
pub(crate) fn collect_service(
    pid: u32,
    directory: PathBuf,
    limit: u64,
    recording: bool,
) -> io::Result<()> {
    if limit < 4096 || !elevated(unsafe { GetCurrentProcess() })? {
        return Err(denied());
    }
    let pins = pin_directories(&directory, true)?;
    let lock = open(&directory.join(if recording {
        "recorder.lock"
    } else {
        "writer.lock"
    }))?;
    lock.try_lock()?;
    let storage = Storage { directory, limit };
    let service = if recording { "recording" } else { "audit" };
    let (mut pipe, process) = accept_pipe(pid, service)?;
    loop {
        let mut size = [0; 2];
        match pipe.read(&mut size[..1]) {
            Ok(0) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
            r => {
                r?;
            }
        }
        pipe.read_exact(&mut size[1..])?;
        let n = u16::from_be_bytes(size) as usize;
        if !(1..=if recording { 56 * 1024 } else { 2048 }).contains(&n) {
            return Err(denied());
        }
        let mut bytes = vec![0; n];
        pipe.read_exact(&mut bytes)?;
        let line = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
        if !line.ends_with('\n')
            || !line[..n - 1]
                .bytes()
                .all(|b| b == b' ' || b.is_ascii_graphic())
        {
            return Err(denied());
        }
        let digest = blake3::hash(&bytes);
        check_proof(pid, service, &process, &digest)?;
        let ok = check_audit_handle(pins.last().unwrap())
            .and_then(|()| {
                if recording {
                    super::recording::persist(&storage.directory, storage.limit, line)
                } else {
                    storage.append(line)
                }
            })
            .is_ok();
        let mut ack = [0; 33];
        ack[0] = u8::from(ok);
        ack[1..].copy_from_slice(digest.as_bytes());
        pipe.write_all(&ack)?;
    }
}

fn accept_pipe(pid: u32, service: &'static str) -> io::Result<(File, OwnedHandle)> {
    if !elevated(unsafe { GetCurrentProcess() })? {
        return Err(denied());
    }
    let process = handle(unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    })?;
    if elevated(process.as_raw_handle())? {
        return Err(denied());
    }
    // Exactly one instance. Neither the pipe DACL nor its BA owner is writable by AU.
    let sd = sddl("O:BAD:P(A;;GA;;;BA)(A;;GA;;;SY)(A;;GRGW;;;AU)S:(ML;;NW;;;ME)")?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let name: Vec<_> = pipe_name(pid, service)
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let raw = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_REJECT_REMOTE_CLIENTS | PIPE_NOWAIT,
            1,
            4096,
            4096,
            0,
            &sa,
        )
    };
    let pipe = File::from(handle(raw)?);
    loop {
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_TIMEOUT {
            return Err(denied());
        }
        if unsafe { ConnectNamedPipe(raw, std::ptr::null_mut()) } == 0
            && io::Error::last_os_error().raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32)
        {
            if io::Error::last_os_error().raw_os_error() == Some(ERROR_PIPE_LISTENING as i32) {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            return Err(io::Error::last_os_error());
        }
        let mut actual = 0;
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_TIMEOUT {
            return Err(denied());
        }
        if unsafe { GetNamedPipeClientProcessId(raw, &mut actual) } != 0 && actual == pid {
            break;
        }
        unsafe {
            DisconnectNamedPipe(raw);
        }
    }
    let mode = PIPE_WAIT | PIPE_READMODE_BYTE;
    if unsafe { SetNamedPipeHandleState(raw, &mode, std::ptr::null(), std::ptr::null()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((pipe, process))
}
fn check_proof(
    pid: u32,
    service: &str,
    process: &OwnedHandle,
    digest: &blake3::Hash,
) -> io::Result<()> {
    let proof = OpenOptions::new()
        .write(true)
        .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS)
        .open(proof_name(pid, service, digest))?;
    let mut origin = 0;
    if unsafe { GetNamedPipeServerProcessId(proof.as_raw_handle(), &mut origin) } == 0
        || origin != pid
        || unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_TIMEOUT
    {
        return Err(denied());
    }
    Ok(())
}
pub(crate) fn history_exchange(pipe: &mut File, request: &[u8]) -> io::Result<Vec<u8>> {
    let digest = blake3::hash(request);
    let _proof = proof_pipe("history", &digest)?;
    pipe.write_all(&(request.len() as u16).to_be_bytes())?;
    pipe.write_all(request)?;
    read_packet(pipe)
}
fn read_packet(pipe: &mut File) -> io::Result<Vec<u8>> {
    let mut length = [0; 2];
    pipe.read_exact(&mut length)?;
    let length = u16::from_be_bytes(length) as usize;
    if length > 4608 {
        return Err(denied());
    }
    let mut data = vec![0; length];
    pipe.read_exact(&mut data)?;
    Ok(data)
}
pub(crate) fn history_collector(pid: u32) -> io::Result<()> {
    let (mut pipe, process) = accept_pipe(pid, "history")?;
    let vault = crate::history::crypto::Key::generate()?;
    loop {
        let request = match read_packet(&mut pipe) {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
                ) =>
            {
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        check_proof(pid, "history", &process, &blake3::hash(&request))?;
        let reply = crate::history::crypto::answer(&vault, &request).unwrap_or_default();
        pipe.write_all(&(reply.len() as u16).to_be_bytes())?;
        pipe.write_all(&reply)?;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    // Run the ordinary producer and the elevated collector as separate processes.
    // The fixture name is tied to the pinned producer PID; no user-supplied deletion path.
    fn fixture(pid: u32) -> PathBuf {
        PathBuf::from(std::env::var_os("ProgramData").unwrap())
            .join(format!("stpt-rh001-native-{pid}"))
    }
    #[test]
    #[ignore = "requires an elevated companion collector"]
    fn native_producer() {
        let pid = std::process::id();
        let mut sink = Producer::connect().unwrap();
        for i in 0..180 {
            sink.append(&format!(
                "1234 native-test {i} 0 connection established 0 - - - - -\n"
            ))
            .unwrap();
        }
        assert_eq!(
            File::open(fixture(pid).join("events")).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(
            OpenOptions::new()
                .append(true)
                .open(fixture(pid).join("events"))
                .is_err()
        );
    }
    #[test]
    #[ignore = "requires an elevated recording collector"]
    fn rh002_native_producer() {
        let policy = fixture(std::process::id())
            .with_extension("policy")
            .join("server.toml");
        let deadline = Instant::now() + Duration::from_secs(55);
        while !std::fs::read_to_string(&policy).is_ok_and(|s| s.ends_with('\n')) {
            assert!(
                Instant::now() < deadline,
                "collector did not publish the policy"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        let worker = crate::audit::recording::start(policy.clone()).unwrap();
        assert!(OpenOptions::new().append(true).open(policy).is_err());
        for i in 0..4u8 {
            let mut bytes = vec![0x1b; 8192];
            bytes[0] = b'0' + i;
            crate::audit::recording::output(
                "alice",
                crate::terminal::SessionId([1; 16]),
                false,
                &(crate::wire::TERMINAL_STDERR, bytes.into()),
            );
        }
        drop(worker);
        let path = fixture(std::process::id()).join("transcript");
        assert_eq!(
            File::open(&path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(OpenOptions::new().append(true).open(path).is_err());
    }

    #[test]
    #[ignore = "requires elevation and --skip=producer-PID"]
    fn native_collector() {
        let pid = std::env::args()
            .find_map(|a| {
                a.strip_prefix("--skip=producer-")
                    .and_then(|pid| pid.parse().ok())
            })
            .unwrap();
        let dir = fixture(pid);
        let sd = sddl("O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)").unwrap();
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let name: Vec<_> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        assert_ne!(
            unsafe { CreateDirectoryW(name.as_ptr(), &sa) },
            0,
            "{}",
            io::Error::last_os_error()
        );
        if std::env::args().any(|v| v == "--skip=recording") {
            let policy_dir = dir.with_extension("policy");
            let descriptor =
                sddl("O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;GRGX;;;AU)").unwrap();
            let attrs = SECURITY_ATTRIBUTES {
                lpSecurityDescriptor: descriptor.0,
                ..sa
            };
            let wide = |p: &Path| {
                p.as_os_str()
                    .encode_wide()
                    .chain(Some(0))
                    .collect::<Vec<_>>()
            };
            assert_ne!(
                unsafe { CreateDirectoryW(wide(&policy_dir).as_ptr(), &attrs) },
                0
            );
            let policy = policy_dir.join("server.toml");
            let mut file = File::from(
                handle(unsafe {
                    CreateFileW(
                        wide(&policy).as_ptr(),
                        GENERIC_WRITE,
                        0,
                        &attrs,
                        CREATE_NEW,
                        FILE_ATTRIBUTE_NORMAL,
                        std::ptr::null_mut(),
                    )
                })
                .unwrap(),
            );
            file.write_all(b"[recording]\ndisclosed_output_accounts = ['alice']\n")
                .unwrap();
            drop(file);
            collect_service(pid, dir.clone(), 65536, true).unwrap();
            let path = dir.join("transcript");
            let lines = std::fs::read_to_string(&path).unwrap();
            assert!(
                lines.contains("out stderr 3")
                    && !lines.contains("out stderr 0")
                    && lines.len() <= 65536
            );
            assert!(!dir.join("events").exists());
            std::fs::remove_file(path).unwrap();
            std::fs::remove_file(dir.join("recorder.lock")).unwrap();
            std::fs::remove_dir(dir).unwrap();
            std::fs::remove_file(policy).unwrap();
            std::fs::remove_dir(policy_dir).unwrap();
            return;
        }
        let publication = std::env::args().any(|v| v == "--skip=publication");
        collect(pid, dir.clone(), if publication { 65536 } else { 4096 }).unwrap();
        let current = std::fs::read_to_string(dir.join("events")).unwrap();
        if publication {
            assert!(
                current.contains("file.write completed 0")
                    && current.contains("file.write failed 3"),
                "{current}"
            );
            assert!(!current.contains("private-name-rh001"));
        } else {
            assert!(current.contains("native-test 179 "));
            assert!(
                std::fs::metadata(dir.join("events.previous"))
                    .unwrap()
                    .len()
                    <= 4096
            );
        }
        // Simulate an unsafe replacement between opens. The first append must fail
        // even though the collector can itself write the replacement.
        let active = dir.join("events");
        std::fs::rename(&active, dir.join("checked")).unwrap();
        let sd = sddl("O:BAD:P(A;;GA;;;BA)(A;;GA;;;SY)(A;;GR;;;AU)").unwrap();
        let attrs = SECURITY_ATTRIBUTES {
            lpSecurityDescriptor: sd.0,
            ..sa
        };
        let name: Vec<_> = active.as_os_str().encode_wide().chain(Some(0)).collect();
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_WRITE,
                0,
                &attrs,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        drop(handle(raw).unwrap());
        assert!(
            Storage {
                directory: dir.clone(),
                limit: 4096
            }
            .append("must never be written")
            .is_err()
        );
        assert_eq!(std::fs::metadata(active).unwrap().len(), 0);
        for name in ["events", "events.previous", "writer.lock", "checked"] {
            let path = dir.join(name);
            if path.exists() {
                std::fs::remove_file(path).unwrap();
            }
        }
        std::fs::remove_dir(dir).unwrap();
    }
}
