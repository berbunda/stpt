//! A fixed, least-privilege S4U task owns the public endpoint. Its local pipe
//! is scoped to one activation and owned by the launching supervisor.
use super::*;
use crate::process::Job;
use crate::{terminal::SessionId, windows_pipe, windows_security, windows_session};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::{
    Foundation::{DuplicateHandle, LUID},
    Security::*,
    System::{
        JobObjects::*,
        Pipes::GetNamedPipeClientProcessId,
        SystemServices::JOB_OBJECT_ASSIGN_PROCESS,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

pub(crate) const TASK_ROLE: &str = "__stpt-transport-s4u";

fn pipe_name(instance: SessionId) -> String {
    format!(r"\\.\pipe\stpt-network-{instance}")
}

pub(super) fn check_account(expected: &str) -> io::Result<()> {
    let owner = windows_security::current_sid_text()?;
    if owner != expected {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    windows_session::check_local_account(&crate::process::Account::current_name()?, expected)?;
    // Reject elevated and split administrator tokens and privileges beyond
    // those normally assigned to an interactive standard Windows user.
    unsafe {
        let mut raw = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) == 0 {
            return Err(io::Error::last_os_error());
        }
        let handle = OwnedHandle::from_raw_handle(raw);
        let token = handle.as_raw_handle();
        let mut elevation = TOKEN_ELEVATION::default();
        let mut kind = 0i32;
        let mut size = 0;
        if GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of_val(&elevation) as u32,
            &mut size,
        ) == 0
            || GetTokenInformation(
                token,
                TokenElevationType,
                (&raw mut kind).cast(),
                size_of_val(&kind) as u32,
                &mut size,
            ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        if elevation.TokenIsElevated != 0 || kind != TokenElevationTypeDefault {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut allowed = Vec::new();
        for name in [
            SE_CHANGE_NOTIFY_NAME,
            SE_INC_WORKING_SET_NAME,
            SE_TIME_ZONE_NAME,
            SE_SHUTDOWN_NAME,
            SE_UNDOCK_NAME,
        ] {
            let mut luid = LUID::default();
            if LookupPrivilegeValueW(std::ptr::null(), name, &mut luid) == 0 {
                return Err(io::Error::last_os_error());
            }
            allowed.push((luid.HighPart, luid.LowPart));
        }
        let mut buf = [0u64; 128];
        if GetTokenInformation(
            token,
            TokenPrivileges,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &mut size,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let p = buf.as_ptr().cast::<TOKEN_PRIVILEGES>();
        let privileges = std::slice::from_raw_parts(
            std::ptr::addr_of!((*p).Privileges).cast::<LUID_AND_ATTRIBUTES>(),
            (*p).PrivilegeCount as usize,
        );
        if privileges
            .iter()
            .any(|entry| !allowed.contains(&(entry.Luid.HighPart, entry.Luid.LowPart)))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

pub(super) async fn start(
    listener: &std::net::UdpSocket,
    sid: &str,
    key: &ServerKey,
    config: &Path,
) -> io::Result<PublicTransport> {
    let listen = listener.local_addr()?;
    if !windows_session::valid_user_sid(sid) || windows_security::current_sid_text()? == sid {
        return Err(err("transport_account must be a distinct local user SID"));
    }
    let instance = SessionId::generate();
    let supervisor = windows_security::current_sid_text()?;
    let mut pipe = windows_pipe::listen(&pipe_name(instance), &supervisor, sid)?;
    let system = std::env::var_os("SystemRoot").ok_or_else(|| err("missing SystemRoot"))?;
    let status = tokio::process::Command::new(
        Path::new(&system).join("System32/WindowsPowerShell/v1.0/powershell.exe"),
    )
    .args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        include_str!(concat!(env!("OUT_DIR"), "/start_network.ps1")),
    ])
    .env("STPT_SID", sid)
    .env("STPT_INSTANCE", instance.to_string())
    .env("STPT_SUPERVISOR_SID", supervisor)
    .env("STPT_NETWORK_IMAGE", std::env::current_exe()?)
    .env("STPT_NETWORK_CONFIG", std::path::absolute(config)?)
    .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .kill_on_drop(true)
    .status()
    .await?;
    if !status.success() {
        return Err(err("network S4U task failed to start"));
    }
    pipe.connect().await?;
    let mut pid = 0;
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Keep the kernel-reported destination process object alive during the handoff.
    let target = unsafe {
        windows_sys::Win32::System::Threading::OpenProcess(
            windows_sys::Win32::System::Threading::PROCESS_DUP_HANDLE,
            0,
            pid,
        )
    };
    if target.is_null() {
        return Err(io::Error::last_os_error());
    }
    let target = unsafe { OwnedHandle::from_raw_handle(target) };
    let job = Job::new(Some(1))?;
    let mut remote = std::ptr::null_mut();
    // Only the pinned recipient can use this non-inheritable assignment handle.
    if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            job.0.as_raw_handle(),
            target.as_raw_handle(),
            &mut remote,
            JOB_OBJECT_ASSIGN_PROCESS,
            0,
            0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let remote_value = remote as usize as u64;
    pipe.write_u64(remote_value).await?;
    if pipe.read_u8().await? != 1 {
        return Err(err("network Job assignment failed"));
    }
    verify_transport_member(&job, pid)?;
    tracing::debug!(pid, "transport Job membership verified");
    for text in [listen.to_string(), key.public_key().to_base64()] {
        pipe.write_u16(text.len().try_into().map_err(err)?).await?;
        pipe.write_all(text.as_bytes()).await?;
    }
    pipe.write_all(&crate::listener_broker::export(listener, pid)?)
        .await?;
    let port = pipe.read_u16().await?;
    if port == 0 || (listen.port() != 0 && listen.port() != port) {
        return Err(err("invalid transport port"));
    }
    let (input, output) = tokio::io::split(pipe);
    let (socket, ended) = link::Link::start(input, output, true);
    Ok(PublicTransport {
        job,
        child: None,
        socket,
        ended,
        pid,
    })
}

fn verify_transport_member(job: &Job, pid: u32) -> io::Result<()> {
    let mut members = JOBOBJECT_BASIC_PROCESS_ID_LIST::default();
    if unsafe {
        QueryInformationJobObject(
            job.0.as_raw_handle(),
            JobObjectBasicProcessIdList,
            (&raw mut members).cast(),
            size_of_val(&members) as u32,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if members.NumberOfAssignedProcesses != 1
        || members.NumberOfProcessIdsInList != 1
        || members.ProcessIdList[0] != pid as usize
    {
        return Err(err("unexpected network Job member"));
    }
    Ok(())
}

pub(super) fn contain_child(child: &tokio::process::Child) -> io::Result<Arc<Job>> {
    let process = child
        .raw_handle()
        .ok_or_else(|| err("missing transport handle"))?;
    let job = Job::new(Some(1))?;
    if unsafe { AssignProcessToJobObject(job.0.as_raw_handle(), process) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

pub(crate) fn task_entry() -> io::Result<()> {
    let mut args = std::env::args_os().skip(2);
    let supervisor = args
        .next()
        .and_then(|v| v.into_string().ok())
        .ok_or_else(|| err("missing supervisor SID"))?;
    let instance: SessionId = args
        .next()
        .and_then(|v| v.into_string().ok())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| err("missing task instance"))?;
    let path = args.next().ok_or_else(|| err("missing transport config"))?;
    let owner = windows_security::current_sid_text()?;
    if args.next().is_some() || owner == supervisor {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    check_account(&owner)?;
    // Only the launching supervisor needs a cross-account socket duplication
    // right on this network process. The reverse direction gets no grant.
    crate::windows_pipe::sid(&supervisor)?;
    let sd = windows_security::sddl(&format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{owner})(A;;0x40;;;{supervisor})"
    ))?;
    if unsafe {
        SetKernelObjectSecurity(
            GetCurrentProcess(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd.0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    quic::runtime().map_err(err)?.block_on(async {
        let (listen, pin, pipe) = tokio::time::timeout(STARTUP, async {
            let mut pipe = windows_pipe::connect(&pipe_name(instance), &supervisor).await?;
            let remote = usize::try_from(pipe.read_u64().await?).map_err(err)?;
            if remote == 0 || remote == usize::MAX {
                return Err(err("invalid network Job handle"));
            }
            {
                // The verified supervisor owns the pipe and duplicated this handle into us.
                let job = unsafe { OwnedHandle::from_raw_handle(remote as _) };
                if unsafe { AssignProcessToJobObject(job.as_raw_handle(), GetCurrentProcess()) }
                    == 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            pipe.write_u8(1).await?;
            let mut fields = Vec::new();
            for _ in 0..2 {
                let n = pipe.read_u16().await?;
                if n > 4096 {
                    return Err(err("oversized transport field"));
                }
                let mut field = vec![0; usize::from(n)];
                pipe.read_exact(&mut field).await?;
                fields.push(String::from_utf8(field).map_err(err)?);
            }
            Ok::<_, io::Error>((
                fields[0].parse().map_err(err)?,
                PublicKey::from_base64(&fields[1]).ok_or_else(|| err("bad endpoint key"))?,
                pipe,
            ))
        })
        .await??;
        let (input, output) = tokio::io::split(pipe);
        public_endpoint(listen, pin, Some(Path::new(&path)), input, output).await
    })
}
