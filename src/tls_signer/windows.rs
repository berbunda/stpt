use super::*;
use crate::windows_security::{self, Local};
use std::{
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, IntoRawHandle},
    },
    ptr,
};
use tokio::net::windows::named_pipe::{NamedPipeClient, ServerOptions};
use windows_sys::Win32::{
    Foundation::ERROR_PIPE_BUSY,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
};

fn sid(text: &str) -> io::Result<Local> {
    if !text.starts_with("S-1-5-") || !text[6..].bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return Err(invalid());
    }
    let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let mut raw = ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Local(raw))
}
pub(super) fn check_identity(c: &Config, signer: bool) -> io::Result<()> {
    endpoint(c)?;
    let a = sid(&c.signer_account)?;
    let b = sid(&c.transport_account)?;
    if unsafe { EqualSid(a.0, b.0) } != 0
        || windows_security::current_sid_text()?
            != *(if signer {
                &c.signer_account
            } else {
                &c.transport_account
            })
    {
        return Err(denied());
    }
    Ok(())
}
fn name(c: &Config) -> io::Result<String> {
    Ok(format!(r"\\.\pipe\{}", endpoint(c)?))
}
const PIPE_ACCESS: u32 = 0x0012019b; // data, attributes, READ_CONTROL, SYNCHRONIZE; excludes creating pipe instances.

pub(super) async fn connect(c: &Config) -> io::Result<NamedPipeClient> {
    let name = name(c)?;
    let file = loop {
        match std::fs::OpenOptions::new()
            .access_mode(PIPE_ACCESS)
            .custom_flags(FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(&name)
        {
            Ok(f) => break f,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(Duration::from_millis(5)).await
            }
            Err(e) => return Err(e),
        }
    };
    let expected = sid(&c.signer_account)?;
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
            return Err(denied());
        }
        NamedPipeClient::from_raw_handle(file.into_raw_handle())
    }
}

pub(super) async fn serve(c: &Config, key: &ServerKey, algo: ServerAlgorithm) -> io::Result<()> {
    let name = name(c)?;
    let pipe = {
        let descriptor = windows_security::sddl(&format!(
            "O:{}D:P(A;;GA;;;{})(A;;0x{PIPE_ACCESS:x};;;{})",
            c.signer_account, c.signer_account, c.transport_account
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
                .create_with_security_attributes_raw(name, (&raw mut security).cast())?
        }
    };
    let mut pipe = pipe;
    eprintln!("TLS signer ready");
    loop {
        pipe.connect().await?;
        let _ = tokio::time::timeout(DEADLINE, serve_one(&mut pipe, key, algo)).await;
        pipe.disconnect()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn successive_requests_use_the_authenticated_pipe() {
        let c = Config {
            endpoint: format!("test-{}", std::process::id()),
            signer_account: windows_security::current_sid_text().unwrap(),
            transport_account: "S-1-5-32-545".into(),
        };
        let key = ServerKey::generate();
        let public = key.public_key().as_spki().to_vec();
        let settings = c.clone();
        let service =
            tokio::spawn(async move { serve(&settings, &key, ServerAlgorithm::Ed25519).await });
        tokio::task::yield_now().await;
        let result = tokio::time::timeout(DEADLINE, async {
            assert_eq!(exchange(&c, &[PUBLIC]).await.unwrap(), public);
            let mut request = vec![32; 33];
            let signature = exchange(&c, &request).await.unwrap();
            assert_eq!(signature.len(), 64);
            request[0] = 1;
            assert!(exchange(&c, &request).await.is_err());
            assert_eq!(exchange(&c, &[PUBLIC]).await.unwrap(), public);
        })
        .await;
        service.abort();
        result.unwrap();
    }
}
