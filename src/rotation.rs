//! Planned Ed25519 Server key transitions (PROTOCOL.md §9.4).
use std::path::Path;

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::SignatureScheme;

use crate::auth::{ed25519_raw, ed25519_spki};
use crate::destination::Address;
use crate::error::Error;
use crate::identity::{self, PublicKey};

fn signed(address: &Address, old: &[u8; 32], new: &[u8; 32]) -> Vec<u8> {
    let mut bytes = b"STPT server rotation v1\0".to_vec();
    bytes.extend(address.to_string().bytes());
    bytes.push(0);
    bytes.extend(old);
    bytes.extend(new);
    bytes
}

pub fn issue(address: &Address, predecessor: &Path, successor: &Path) -> Result<String, Error> {
    let old = identity::load(predecessor)?;
    let new = identity::load(successor)?;
    let old_raw = ed25519_raw(&old.public_key())
        .ok_or(Error::Rotation("rotation proofs require Ed25519 keys"))?;
    let new_raw = ed25519_raw(&new.public_key())
        .ok_or(Error::Rotation("rotation proofs require Ed25519 keys"))?;
    if old_raw == new_raw {
        return Err(Error::Rotation("successor must be a fresh key"));
    }
    let signer = old
        .certified()
        .key
        .choose_scheme(&[SignatureScheme::ED25519])
        .ok_or(Error::Rotation("cannot sign with the predecessor"))?;
    let signature = signer
        .sign(&signed(address, &old_raw, &new_raw))
        .map_err(|_| Error::Rotation("signing failed"))?;
    let mut proof = new_raw.to_vec();
    proof.extend(signature);
    Ok(STANDARD.encode(proof))
}

pub fn verify(address: &Address, old: &PublicKey, proof: &str) -> Result<PublicKey, Error> {
    let mut bytes = [0; 96];
    if proof.len() != 128 || STANDARD.decode_slice(proof, &mut bytes).ok() != Some(96) {
        return Err(Error::Rotation("invalid proof encoding"));
    }
    let new = bytes[..32].try_into().expect("fixed length");
    let old = ed25519_raw(old).ok_or(Error::Rotation("stored key is not Ed25519"))?;
    if old == new {
        return Err(Error::Rotation("successor equals the stored key"));
    }
    UnparsedPublicKey::new(&ED25519, old)
        .verify(&signed(address, &old, &new), &bytes[32..])
        .map_err(|_| Error::Rotation("proof does not verify against the stored key and address"))?;
    Ok(ed25519_spki(&new))
}
