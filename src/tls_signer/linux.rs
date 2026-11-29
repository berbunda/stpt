use super::*;
use nix::unistd::{Uid, User};
use tokio::net::{UnixListener, UnixStream};

fn uid(name: &str) -> io::Result<Uid> {
    Ok(User::from_name(name)?
        .ok_or_else(|| io::Error::other("unknown TLS signer or transport account"))?
        .uid)
}
pub(super) fn check_identity(c: &Config, signer: bool) -> io::Result<()> {
    endpoint(c)?;
    let signing = uid(&c.signer_account)?;
    let transport = uid(&c.transport_account)?;
    if signing == transport
        || transport.is_root()
        || Uid::effective() != if signer { signing } else { transport }
    {
        return Err(denied());
    }
    Ok(())
}
pub(super) async fn connect(c: &Config) -> io::Result<UnixStream> {
    let stream = UnixStream::connect(format!("\0{}", endpoint(c)?)).await?;
    if stream.peer_cred()?.uid() != uid(&c.signer_account)?.as_raw() {
        return Err(denied());
    }
    Ok(stream)
}
pub(super) async fn serve(c: &Config, key: &ServerKey, algo: ServerAlgorithm) -> io::Result<()> {
    nix::sys::prctl::set_dumpable(false)?;
    let peer = uid(&c.transport_account)?.as_raw();
    let listener = UnixListener::bind(format!("\0{}", endpoint(c)?))?;
    eprintln!("TLS signer ready");
    loop {
        let (s, _) = listener.accept().await?;
        if s.peer_cred()?.uid() == peer {
            let _ = tokio::time::timeout(DEADLINE, serve_one(s, key, algo)).await;
        }
    }
}
