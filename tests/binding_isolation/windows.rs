use super::*;
use crate::windows_security::{Local, sddl};
use std::os::windows::{
    ffi::OsStrExt,
    fs::OpenOptionsExt,
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{Pipes::*, Threading::*},
};

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}
#[track_caller]
fn ok(result: i32) {
    assert_ne!(result, 0, "{}", io::Error::last_os_error());
}
fn token(rights: u32) -> OwnedHandle {
    unsafe {
        let mut raw = null_mut();
        ok(OpenProcessToken(GetCurrentProcess(), rights, &mut raw));
        OwnedHandle::from_raw_handle(raw)
    }
}
fn role(dir: &Path, index: usize) -> String {
    let value = u64::from_str_radix(
        dir.file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .strip_prefix("stpt-iso-")
            .unwrap(),
        16,
    )
    .unwrap();
    format!(
        "S-1-5-21-{}-{}-42-{}",
        value as u32,
        value >> 32,
        1001 + index
    )
}
fn descriptor(grant: Option<String>) -> Local {
    let primary = token(TOKEN_QUERY);
    unsafe {
        let mut size = 0;
        GetTokenInformation(primary.as_raw_handle(), TokenUser, null_mut(), 0, &mut size);
        let mut user = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
        ok(GetTokenInformation(
            primary.as_raw_handle(),
            TokenUser,
            user.as_mut_ptr().cast(),
            size,
            &mut size,
        ));
        let mut sid = null_mut();
        ok(ConvertSidToStringSidW(
            (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
            &mut sid,
        ));
        let _sid = Local(sid.cast());
        let mut len = 0;
        while *sid.add(len) != 0 {
            len += 1;
        }
        let user = String::from_utf16(std::slice::from_raw_parts(sid, len)).unwrap();
        sddl(&format!(
            "D:P(A;;RC;;;OW)(A;;GA;;;SY)(A;;GA;;;{user}){}",
            grant.unwrap_or_default()
        ))
        .unwrap()
    }
}
fn set_acl(handle: HANDLE, kind: SE_OBJECT_TYPE) {
    let sd = descriptor(None);
    unsafe {
        let (mut present, mut acl, mut defaulted) = (0, null_mut(), 0);
        ok(GetSecurityDescriptorDacl(
            sd.0,
            &mut present,
            &mut acl,
            &mut defaulted,
        ));
        assert!(present != 0 && !acl.is_null());
        let err = SetSecurityInfo(
            handle,
            kind,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null_mut(),
        );
        assert_eq!(err, 0, "setting fixture DACL");
    }
}
pub(super) fn prepare(dir: &Path) {
    let sd = descriptor(None);
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    unsafe {
        ok(CreateDirectoryW(wide(dir.as_os_str()).as_ptr(), &sa));
    }
}
pub(super) fn protect(dir: &Path, pids: [u32; 3]) {
    let file = fs::OpenOptions::new()
        .access_mode(WRITE_DAC | READ_CONTROL)
        .open(dir.join("server.key"))
        .unwrap();
    set_acl(file.as_raw_handle(), SE_FILE_OBJECT);
    for pid in pids {
        unsafe {
            let handle = OpenProcess(WRITE_DAC, 0, pid);
            assert!(!handle.is_null(), "{}", io::Error::last_os_error());
            let handle = OwnedHandle::from_raw_handle(handle);
            set_acl(handle.as_raw_handle(), SE_KERNEL_OBJECT);
        }
    }
}
fn pipe_name(dir: &Path, name: &str) -> String {
    format!(
        r"\\.\pipe\{}-{name}",
        dir.file_name().unwrap().to_str().unwrap()
    )
}
pub(super) struct Endpoint {
    server: File,
    _spare: File,
}
impl Endpoint {
    pub(super) fn new(dir: &Path, name: &str, index: Option<usize>) -> Self {
        // FILE_APPEND_DATA aliases FILE_CREATE_PIPE_INSTANCE on a named pipe.
        let client_rights = (FILE_GENERIC_READ | FILE_GENERIC_WRITE) & !FILE_CREATE_PIPE_INSTANCE;
        let sd = descriptor(index.map(|i| format!("(A;;{client_rights:#x};;;{})", role(dir, i))));
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let path = wide(pipe_name(dir, name).as_ref());
        let instance = |flags| unsafe {
            let h = CreateNamedPipeW(
                path.as_ptr(),
                PIPE_ACCESS_DUPLEX | flags,
                PIPE_REJECT_REMOTE_CLIENTS,
                2,
                4096,
                4096,
                0,
                &sa,
            );
            assert_ne!(h, INVALID_HANDLE_VALUE, "{}", io::Error::last_os_error());
            File::from_raw_handle(h)
        };
        Self {
            server: instance(FILE_FLAG_FIRST_PIPE_INSTANCE),
            _spare: instance(0),
        }
    }
    pub(super) fn accept(&self) -> File {
        if unsafe { ConnectNamedPipe(self.server.as_raw_handle(), null_mut()) } == 0 {
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(ERROR_PIPE_CONNECTED as i32)
            );
        }
        self.server.try_clone().unwrap()
    }
}
pub(super) fn connect(dir: &Path, name: &str) -> io::Result<File> {
    fs::OpenOptions::new()
        .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE)
        .open(pipe_name(dir, name))
}
fn sid(s: &str) -> Local {
    let mut raw = null_mut();
    unsafe {
        ok(ConvertStringSidToSidW(wide(s.as_ref()).as_ptr(), &mut raw));
    }
    Local(raw)
}
pub(super) fn spawn(dir: &Path, index: usize, id: u64, pids: [u32; 3]) -> OwnedHandle {
    let base = token(TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY);
    let sids = [sid(&role(dir, index)), sid("S-1-1-0"), sid("S-1-5-32-545")];
    let restrict = sids.each_ref().map(|s| SID_AND_ATTRIBUTES {
        Sid: s.0,
        Attributes: 0,
    });
    let exe = std::env::current_exe().unwrap();
    let mut command = wide(
        format!(
            r#""{}" os-worker "{}" {index} {id} {} {} {}"#,
            exe.display(),
            dir.display(),
            pids[0],
            pids[1],
            pids[2]
        )
        .as_ref(),
    );
    unsafe {
        let mut raw = null_mut();
        ok(CreateRestrictedToken(
            base.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE,
            0,
            null(),
            0,
            null(),
            restrict.len() as u32,
            restrict.as_ptr(),
            &mut raw,
        ));
        let restricted = OwnedHandle::from_raw_handle(raw);
        let start = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut process = PROCESS_INFORMATION::default();
        let sd = descriptor(None);
        let security = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        ok(CreateProcessAsUserW(
            restricted.as_raw_handle(),
            wide(exe.as_os_str()).as_ptr(),
            command.as_mut_ptr(),
            &security,
            &security,
            0,
            0,
            null(),
            null(),
            &start,
            &mut process,
        ));
        drop(OwnedHandle::from_raw_handle(process.hThread));
        OwnedHandle::from_raw_handle(process.hProcess)
    }
}
pub(super) fn check_identity(index: usize) {
    // GetCurrentProcessToken pseudo-handle carries TOKEN_QUERY on the calling process token.
    let primary = -4isize as HANDLE;
    let dir = PathBuf::from(std::env::args_os().nth(2).unwrap());
    unsafe {
        ok(IsTokenRestricted(primary));
        let mut size = 0;
        GetTokenInformation(primary, TokenRestrictedSids, null_mut(), 0, &mut size);
        let mut buffer = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
        ok(GetTokenInformation(
            primary,
            TokenRestrictedSids,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        ));
        let groups = &*buffer.as_ptr().cast::<TOKEN_GROUPS>();
        let groups = std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
        for i in 0..2 {
            let expected = sid(&role(&dir, i));
            assert_eq!(
                groups
                    .iter()
                    .any(|group| EqualSid(group.Sid, expected.0) != 0),
                i == index
            );
        }
    }
}
pub(super) fn check_dacl(dir: &Path, foreign: &str) {
    for target in [
        dir.join("server.key"),
        PathBuf::from(pipe_name(dir, foreign)),
        PathBuf::from(pipe_name(dir, "authority")),
    ] {
        denied(
            fs::OpenOptions::new().access_mode(WRITE_DAC).open(target),
            "change protected DACL",
        );
    }
}
pub(super) fn check_process(pid: u32) {
    for access in [PROCESS_DUP_HANDLE, PROCESS_VM_READ, WRITE_DAC] {
        let h = unsafe { OpenProcess(access, 0, pid) };
        denied(
            if h.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Ok(unsafe { OwnedHandle::from_raw_handle(h) })
            },
            "service process",
        );
    }
}
pub(super) fn wait(child: OwnedHandle) {
    unsafe {
        assert_eq!(
            WaitForSingleObject(child.as_raw_handle(), 10000),
            WAIT_OBJECT_0
        );
        let mut status = 0;
        ok(GetExitCodeProcess(child.as_raw_handle(), &mut status));
        assert_eq!(status, 0, "worker exit code {status:#x}");
    }
}

pub(super) fn pid(child: &OwnedHandle) -> u32 {
    unsafe { GetProcessId(child.as_raw_handle()) }
}
