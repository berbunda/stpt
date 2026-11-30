use crate::windows_security::{self, Local};
use std::{io, time::Duration};
use std::{
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, IntoRawHandle},
    },
    ptr,
};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Foundation::ERROR_PIPE_BUSY,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
};

pub(crate) fn sid(text: &str) -> io::Result<Local> {
    if !text.starts_with("S-1-5-") || !text[6..].bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let mut raw = ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Local(raw))
}
const PIPE_ACCESS: u32 = 0x0012019b; // data, attributes, READ_CONTROL, SYNCHRONIZE; excludes creating pipe instances.

pub(crate) fn open_local(name: &str) -> io::Result<NamedPipeClient> {
    let file = std::fs::OpenOptions::new()
        .access_mode(PIPE_ACCESS)
        .custom_flags(FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS)
        .open(name)?;
    unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }
}

pub(crate) async fn connect(name: &str, owner_sid: &str) -> io::Result<NamedPipeClient> {
    let file = loop {
        match std::fs::OpenOptions::new()
            .access_mode(PIPE_ACCESS)
            .custom_flags(FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(name)
        {
            Ok(f) => break f,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(Duration::from_millis(5)).await
            }
            Err(e) => return Err(e),
        }
    };
    let expected = sid(owner_sid)?;
    unsafe {
        let mut owner = ptr::null_mut();
        let mut desc = ptr::null_mut();
        let status = GetSecurityInfo(
            file.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut desc,
        );
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let _descriptor = Local(desc);
        if owner.is_null() || EqualSid(owner, expected.0) == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        NamedPipeClient::from_raw_handle(file.into_raw_handle())
    }
}

pub(crate) fn listen(name: &str, owner: &str, peer: &str) -> io::Result<NamedPipeServer> {
    sid(owner)?;
    sid(peer)?;
    let descriptor = windows_security::sddl(&format!(
        "O:{}D:P(A;;GA;;;{})(A;;0x{PIPE_ACCESS:x};;;{})",
        owner, owner, peer
    ))?;
    let mut security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .max_instances(1)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, (&raw mut security).cast())
    }
}
