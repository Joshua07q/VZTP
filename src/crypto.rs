// Cryptographic helpers for mutual-signature flows.
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use blake3::Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use zeroize::Zeroize;

pub fn generate_keypair() -> (SigningKey, VerifyingKey) {
    let mut csprng = OsRng;
    let sk = SigningKey::generate(&mut csprng);
    let vk = sk.verifying_key();
    (sk, vk)
}

pub fn pubkey_b64(vk: &VerifyingKey) -> String {
    B64.encode(vk.to_bytes())
}

pub fn signing_key_from_b64(sk_b64: &str) -> Result<SigningKey> {
    let bytes = B64.decode(sk_b64).context("invalid base64 secret key")?;
    if bytes.len() != 32 {
        return Err(anyhow!("expected 32-byte ed25519 secret key seed"));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    let sk = SigningKey::from_bytes(&seed);
    seed.zeroize();
    Ok(sk)
}

pub fn verifying_key_from_b64(pk_b64: &str) -> Result<VerifyingKey> {
    let bytes = B64.decode(pk_b64).context("invalid base64 public key")?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("expected 32-byte ed25519 public key"))?;
    Ok(VerifyingKey::from_bytes(&arr)?)
}

pub fn secret_seed_b64(sk: &SigningKey) -> String {
    // Store seed (32 bytes) not expanded secret.
    B64.encode(sk.to_bytes())
}

pub fn hash_json<T: Serialize>(val: &T) -> Result<String> {
    let s = serde_json::to_string(val)?;
    Ok(hash_str(&s))
}

pub fn hash_str(s: &str) -> String {
    let mut h = Hasher::new();
    h.update(s.as_bytes());
    h.finalize().to_hex().to_string()
}

pub fn sign_json<T: Serialize>(sk: &SigningKey, val: &T) -> Result<String> {
    let bytes = serde_json::to_vec(val)?;
    let sig: Signature = sk.sign(&bytes);
    Ok(B64.encode(sig.to_bytes()))
}

pub fn verify_json<T: Serialize>(pk: &VerifyingKey, sig_b64: &str, val: &T) -> Result<()> {
    let bytes = serde_json::to_vec(val)?;
    let sig_bytes = B64.decode(sig_b64).context("invalid signature base64")?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("expected 64-byte ed25519 signature"))?;
    let sig = Signature::from_bytes(&sig_arr);
    pk.verify_strict(&bytes, &sig)?;
    Ok(())
}

pub fn nonce_b64() -> String {
    let mut n = [0u8; 16];
    let mut rng = OsRng;
    rng.fill_bytes(&mut n);
    B64.encode(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_verify_roundtrip() {
        #[derive(serde::Serialize)]
        struct Msg {
            a: u32,
            b: String,
        }

        let (sk, vk) = generate_keypair();
        let msg = Msg {
            a: 42,
            b: "hello".to_string(),
        };
        let sig = sign_json(&sk, &msg).unwrap();
        verify_json(&vk, &sig, &msg).unwrap();
    }

    #[test]
    fn ed25519_verify_fails_on_tamper() {
        #[derive(serde::Serialize)]
        struct Msg {
            a: u32,
        }

        let (sk, vk) = generate_keypair();
        let msg = Msg { a: 1 };
        let sig = sign_json(&sk, &msg).unwrap();
        let tampered = Msg { a: 2 };
        assert!(verify_json(&vk, &sig, &tampered).is_err());
    }
}
