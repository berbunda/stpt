use super::*;
use crate::{
    windows_pipe::{self, sid},
    windows_security,
};
use tokio::net::windows::named_pipe::NamedPipeClient;
use windows_sys::Win32::Security::EqualSid;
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
pub(super) async fn connect(c: &Config) -> io::Result<NamedPipeClient> {
    windows_pipe::connect(&name(c)?, &c.signer_account).await
}
pub(super) async fn serve(c: &Config, key: &ServerKey, algo: ServerAlgorithm) -> io::Result<()> {
    let mut pipe = windows_pipe::listen(&name(c)?, &c.signer_account, &c.transport_account)?;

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
        for algorithm in [ServerAlgorithm::MlDsa65, ServerAlgorithm::MlDsa87] {
            check_pipe(algorithm).await;
        }
    }

    async fn check_pipe(algorithm: ServerAlgorithm) {
        let c = Config {
            endpoint: format!("test-{}-{}", std::process::id(), algorithm.signature_len()),
            signer_account: windows_security::current_sid_text().unwrap(),
            transport_account: "S-1-5-32-545".into(),
        };
        let key = ServerKey::generate_for(algorithm);
        let public = key.public_key().as_spki().to_vec();
        let settings = c.clone();
        let service = tokio::spawn(async move { serve(&settings, &key, algorithm).await });
        tokio::task::yield_now().await;
        let result = tokio::time::timeout(DEADLINE, async {
            assert_eq!(exchange(&c, &[PUBLIC]).await.unwrap(), public);
            let mut request = vec![32; 33];
            let signature = exchange(&c, &request).await.unwrap();
            assert_eq!(signature.len(), algorithm.signature_len());
            request[0] = 1;
            assert!(exchange(&c, &request).await.is_err());
            assert_eq!(exchange(&c, &[PUBLIC]).await.unwrap(), public);
        })
        .await;
        service.abort();
        result.unwrap();
    }
}
