use super::*;
use crate::process::{Attributes, Job};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::{
    ffi::OsStr,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr::{null, null_mut},
    sync::Arc,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::ConvertStringSidToSidW, *},
    System::Threading::*,
};

pub(super) struct Child {
    process: OwnedHandle,
    #[cfg(test)]
    pipe_handle: OwnedHandle,
    _job: Arc<Job>,

    pub input: tokio::io::WriteHalf<tokio::net::windows::named_pipe::NamedPipeServer>,
    pub output: tokio::io::ReadHalf<tokio::net::windows::named_pipe::NamedPipeServer>,
}
impl Child {
    pub fn id(&self) -> u32 {
        unsafe { GetProcessId(self.process.as_raw_handle()) }
    }
}
fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}
fn sid(s: &str) -> io::Result<crate::windows_security::Local> {
    let mut raw = null_mut();
    if unsafe { ConvertStringSidToSidW(wide(s.as_ref()).as_ptr(), &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(crate::windows_security::Local(raw))
}
fn restricted() -> io::Result<(OwnedHandle, String)> {
    let mut nonce = [0; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| io::Error::other("random worker identity"))?;
    let mut name = String::from("S-1-5-21");
    for n in nonce.as_chunks::<4>().0 {
        name.push_str(&format!("-{}", u32::from_ne_bytes(*n)));
    }
    name.push_str("-1001");
    let sids = [sid(&name)?, sid("S-1-5-32-545")?, sid("S-1-1-0")?];
    let list = sids.each_ref().map(|s| SID_AND_ATTRIBUTES {
        Sid: s.0,
        Attributes: 0,
    });
    let mut base = null_mut();
    let mut raw = null_mut();
    unsafe {
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
            &mut base,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let base = OwnedHandle::from_raw_handle(base);
        if CreateRestrictedToken(
            base.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE,
            0,
            null(),
            0,
            null(),
            list.len() as u32,
            list.as_ptr(),
            &mut raw,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let restricted = OwnedHandle::from_raw_handle(raw);
        let low = sid("S-1-16-4096")?;
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: low.0,
                Attributes: 32, /* SE_GROUP_INTEGRITY */
            },
        };
        if SetTokenInformation(
            raw,
            TokenIntegrityLevel,
            (&raw const label).cast(),
            (size_of_val(&label) as u32) + GetLengthSid(low.0),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok((restricted, name))
    }
}
pub(super) async fn spawn() -> io::Result<Child> {
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    let (process, job, pipe, expected_pid) = {
        let (token, role) =
            restricted().map_err(|e| io::Error::other(format!("restricting token: {e}")))?;
        let name = format!(r"\\.\pipe\stpt.connection.{role}");
        let owner = crate::windows_security::current_sid_text()?;
        let sd = crate::windows_security::sddl(&format!(
            "D:P(A;;RC;;;OW)(A;;GA;;;SY)(A;;GA;;;{owner})(A;;0x0012019b;;;{role})S:(ML;;NW;;;LW)"
        ))?;
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let pipe = unsafe {
            ServerOptions::new()
                .first_pipe_instance(true)
                .max_instances(1)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(&name, (&raw mut sa).cast())
                .map_err(|e| io::Error::other(format!("creating private pipe: {e}")))?
        };
        let job = Job::new(Some(1))?;
        let job_handle = job.0.as_raw_handle();
        let mut attrs = Attributes::new()?;
        attrs.set(
            PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
            (&raw const job_handle).cast(),
            size_of_val(&job_handle),
        )?;
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of_val(&startup) as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.lpAttributeList = attrs.ptr;
        let exe = std::env::current_exe()?;
        let app = wide(exe.as_os_str());
        #[cfg(not(test))]
        let args = ROLE;
        #[cfg(test)]
        let args = "--exact connection_worker::parser_entry --nocapture";
        let mut cmd = wide(format!("stpt {args}").as_ref());
        let root =
            std::env::var_os("SystemRoot").ok_or_else(|| io::Error::other("missing SystemRoot"))?;
        let mut env = wide(format!("STPT_TRANSPORT_PID={}", std::process::id()).as_ref());
        env.extend(wide(format!("STPT_WORKER_PIPE={name}").as_ref()));
        let mut root_var = std::ffi::OsString::from("SystemRoot=");
        root_var.push(&root);
        env.extend(wide(&root_var));
        env.push(0);
        let cwd = wide(std::path::Path::new(&root).join("System32").as_os_str());
        let process_sd = crate::windows_security::sddl(&format!(
            "D:P(A;;RC;;;OW)(A;;GA;;;SY)(A;;GA;;;{owner})"
        ))?;
        let security = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: process_sd.0,
            bInheritHandle: 0,
        };
        let mut info = PROCESS_INFORMATION::default();
        let process = unsafe {
            if CreateProcessAsUserW(
                token.as_raw_handle(),
                app.as_ptr(),
                cmd.as_mut_ptr(),
                &security,
                &security,
                0,
                DETACHED_PROCESS | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                env.as_ptr().cast(),
                cwd.as_ptr(),
                &startup.StartupInfo,
                &mut info,
            ) == 0
            {
                return Err(io::Error::other(format!(
                    "creating worker: {}",
                    io::Error::last_os_error()
                )));
            }
            drop(OwnedHandle::from_raw_handle(info.hThread));
            OwnedHandle::from_raw_handle(info.hProcess)
        };
        (process, job, pipe, info.dwProcessId)
    };
    tokio::time::timeout(DEADLINE, async {
        tokio::select! {
            connected=pipe.connect()=>connected,
            code=async {
                loop {
                    if unsafe{WaitForSingleObject(process.as_raw_handle(),0)}!=WAIT_TIMEOUT {break;}
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let mut code=0;
                unsafe{GetExitCodeProcess(process.as_raw_handle(),&mut code)};
                code
            }=> Err(io::Error::other(format!("worker exited at startup ({code:#x})"))),
        }
    })
    .await??;
    let mut pid = 0;
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0
        || pid != expected_pid
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(test)]
    let pipe_handle =
        unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(pipe.as_raw_handle()) }
            .try_clone_to_owned()?;
    let (output, input) = tokio::io::split(pipe);
    Ok(Child {
        process,
        _job: job,
        input,
        output,
        #[cfg(test)]
        pipe_handle,
    })
}
pub(super) fn channel() -> io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
        SYNCHRONIZE,
    };
    if unsafe { IsTokenRestricted(-4isize as HANDLE) } == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Refuse admission if an installation's transport process DACL grants this token
    // access to other Connections or lets it change the DACL.
    let parent = std::env::var("STPT_TRANSPORT_PID")
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(io::ErrorKind::InvalidInput)?;
    for right in [
        PROCESS_DUP_HANDLE,
        PROCESS_VM_READ,
        0x0004_0000, /* WRITE_DAC */
    ] {
        let h = unsafe { OpenProcess(right, 0, parent) };
        if !h.is_null() {
            drop(unsafe { OwnedHandle::from_raw_handle(h) });
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if io::Error::last_os_error().raw_os_error() != Some(ERROR_ACCESS_DENIED as i32) {
            return Err(io::Error::other(
                "could not verify transport process isolation",
            ));
        }
    }
    let pipe = std::env::var_os("STPT_WORKER_PIPE").ok_or(io::ErrorKind::InvalidInput)?;
    std::fs::OpenOptions::new()
        .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE)
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(pipe)
}

#[cfg(test)]
impl Child {
    pub fn check_pipe_access(&self, target: &Self, expected: bool) {
        use windows_sys::Win32::{
            Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            Storage::FileSystem::*,
        };
        // AccessCheck evaluates the actual connected pipe, including when no listening instance is free.
        unsafe {
            let mut raw = null_mut();
            assert_ne!(
                OpenProcessToken(
                    self.process.as_raw_handle(),
                    TOKEN_DUPLICATE | TOKEN_QUERY,
                    &mut raw
                ),
                0
            );
            let token = OwnedHandle::from_raw_handle(raw);
            assert_ne!(
                DuplicateToken(token.as_raw_handle(), SecurityImpersonation, &mut raw),
                0
            );
            let impersonation = OwnedHandle::from_raw_handle(raw);
            let mut descriptor = null_mut();
            assert_eq!(
                GetSecurityInfo(
                    target.pipe_handle.as_raw_handle(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION
                        | LABEL_SECURITY_INFORMATION
                        | GROUP_SECURITY_INFORMATION
                        | DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    &mut descriptor
                ),
                0
            );
            let _sd = crate::windows_security::Local(descriptor);
            let mapping = GENERIC_MAPPING {
                GenericRead: FILE_GENERIC_READ,
                GenericWrite: FILE_GENERIC_WRITE,
                GenericExecute: FILE_GENERIC_EXECUTE,
                GenericAll: FILE_ALL_ACCESS,
            };
            let mut privileges = PRIVILEGE_SET::default();
            let mut size = size_of_val(&privileges) as u32;
            let (mut granted, mut access) = (0, 0);
            assert_ne!(
                AccessCheck(
                    descriptor,
                    impersonation.as_raw_handle(),
                    FILE_READ_DATA | FILE_WRITE_DATA,
                    &mapping,
                    &mut privileges,
                    &mut size,
                    &mut granted,
                    &mut access
                ),
                0
            );
            assert_eq!(access != 0, expected);
        }
    }
}
