//! Profile-bound Server key transitions (PROTOCOL.md §9.4).
use std::path::Path;

use aws_lc_rs::signature::{ML_DSA_65, ML_DSA_87, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::STANDARD};

use crate::destination::Address;
use crate::error::Error;
use crate::identity::{self, PublicKey, ServerAlgorithm};

fn signed(address: &Address, old: &PublicKey, new: &PublicKey) -> Vec<u8> {
    let mut bytes = b"STPT server rotation v2\0".to_vec();
    bytes.extend(address.to_string().bytes());
    bytes.push(0);
    bytes.extend(old.as_spki());
    bytes.extend(new.as_spki());
    bytes
}

fn transition(old: &PublicKey, new: &PublicKey) -> Result<ServerAlgorithm, Error> {
    let algorithm = old
        .server_algorithm()
        .ok_or(Error::Rotation("legacy pin requires trust migrate"))?;
    if new.server_algorithm() != Some(algorithm) {
        return Err(Error::Rotation("profile changes require trust migrate"));
    }
    if old == new {
        return Err(Error::Rotation("successor must be a fresh key"));
    }
    Ok(algorithm)
}

pub fn issue(address: &Address, predecessor: &Path, successor: &Path) -> Result<String, Error> {
    let old = identity::load(predecessor)?;
    let previous = old.public_key();
    let new = identity::load(successor)?.public_key();
    let algorithm = transition(&previous, &new)?;
    let signer = old
        .certified()
        .key
        .choose_scheme(&[algorithm.scheme()])
        .ok_or(Error::Rotation("cannot sign with the predecessor"))?;
    let signature = signer
        .sign(&signed(address, &previous, &new))
        .map_err(|_| Error::Rotation("signing failed"))?;
    let mut proof = new.as_spki().to_vec();
    proof.extend(signature);
    Ok(STANDARD.encode(proof))
}

pub fn verify(address: &Address, old: &PublicKey, proof: &str) -> Result<PublicKey, Error> {
    let algorithm = old
        .server_algorithm()
        .ok_or(Error::Rotation("legacy pin requires trust migrate"))?;
    let size = old.as_spki().len() + algorithm.signature_len();
    let invalid = Error::Rotation("invalid proof encoding");
    if proof.len() != size.div_ceil(3) * 4 {
        return Err(invalid);
    }
    let bytes = STANDARD
        .decode(proof)
        .ok()
        .filter(|b| b.len() == size)
        .ok_or(invalid)?;
    let (spki, signature) = bytes.split_at(old.as_spki().len());
    let new = PublicKey::from_spki(spki);
    transition(old, &new)?;
    let verifier = match algorithm {
        ServerAlgorithm::MlDsa65 => &ML_DSA_65,
        ServerAlgorithm::MlDsa87 => &ML_DSA_87,
    };
    // server_algorithm validated the complete 22-byte RFC 9881 prefix.
    UnparsedPublicKey::new(verifier, &old.as_spki()[22..])
        .verify(&signed(address, old, &new), signature)
        .map_err(|_| Error::Rotation("proof does not verify against the stored key and address"))?;
    Ok(new)
}
