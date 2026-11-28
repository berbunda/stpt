//! The Windows collector holds the per-run storage key outside the Session token.
//! Each answer also uses a fresh reply key, so a duplicated transport handle
//! alone cannot read a decrypted command or substitute a successful response.
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use std::io;

pub struct Key(LessSafeKey);
fn invalid() -> io::Error {
    io::Error::other("history storage unavailable")
}
impl Key {
    fn new(secret: &[u8]) -> io::Result<Self> {
        Ok(Self(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, secret).map_err(|_| invalid())?,
        )))
    }
    pub fn generate() -> io::Result<Self> {
        let mut secret = [0; 32];
        SystemRandom::new()
            .fill(&mut secret)
            .map_err(|_| invalid())?;
        Self::new(&secret)
    }
    pub fn transform(&self, seal: bool, binding: &[u8], data: &[u8]) -> io::Result<Vec<u8>> {
        if seal {
            let mut nonce = [0; 12];
            SystemRandom::new()
                .fill(&mut nonce)
                .map_err(|_| invalid())?;
            let mut bytes = data.to_vec();
            self.0
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(binding),
                    &mut bytes,
                )
                .map_err(|_| invalid())?;
            let mut result = nonce.to_vec();
            result.extend(bytes);
            Ok(result)
        } else {
            let nonce = data.get(..12).ok_or_else(invalid)?.try_into().unwrap();
            let mut bytes = data[12..].to_vec();
            let text = self
                .0
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(binding),
                    &mut bytes,
                )
                .map_err(|_| invalid())?;
            Ok(text.to_vec())
        }
    }
}
pub enum Vault {
    #[cfg(any(not(windows), test))]
    Local(Key),
    #[cfg(windows)]
    Collector(std::sync::Mutex<Option<std::fs::File>>),
}
impl Vault {
    pub fn start() -> io::Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self::Collector(std::sync::Mutex::new(Some(
                crate::audit::windows::connect_pipe("history")?,
            ))))
        }
        #[cfg(not(windows))]
        {
            Ok(Self::Local(Key::generate()?))
        }
    }
    pub fn transform(&self, seal: bool, binding: &[u8; 24], data: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            #[cfg(any(not(windows), test))]
            Self::Local(key) => key.transform(seal, binding, data),
            #[cfg(windows)]
            Self::Collector(lock) => {
                let mut lock = lock.lock().unwrap();
                let pipe = lock.as_mut().ok_or_else(invalid)?;
                let mut secret = [0; 32];
                SystemRandom::new()
                    .fill(&mut secret)
                    .map_err(|_| invalid())?;
                let mut request = vec![u8::from(seal)];
                request.extend(secret);
                request.extend(binding);
                request.extend(data);
                let reply = match crate::audit::windows::history_exchange(pipe, &request) {
                    Ok(result) => result,
                    Err(e) => {
                        *lock = None;
                        return Err(e);
                    }
                };
                Key::new(&secret)?.transform(false, binding, &reply)
            }
        }
    }
}
#[cfg(windows)]
pub fn answer(key: &Key, request: &[u8]) -> io::Result<Vec<u8>> {
    if !(58..=57 + 4096 + 28).contains(&request.len()) || request[0] > 1 {
        return Err(invalid());
    }
    let binding = &request[33..57];
    let data = key.transform(request[0] == 1, binding, &request[57..])?;
    Key::new(&request[1..33])?.transform(true, binding, &data)
}
