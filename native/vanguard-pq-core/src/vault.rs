//! Post-Quantum Signed & Encrypted Purple-Team Evidence Vault (`.vpq` binary envelope).
//!
//! Wire Format (Authenticate-Then-Decapsulate):
//!   [0..4]     Magic "VPQ1"
//!   [4..6]     Version = 1 (u16 LE)
//!   [6..8]     Flags = 0x0003 (ML-KEM-768 + SLH-DSA-SHAKE-128f + ChaCha20-Poly1305)
//!   [8..1096]  ML-KEM-768 Ciphertext (1,088 bytes)
//!   [1096..1108] ChaCha20-Poly1305 Nonce (12 bytes)
//!   [1108..1124] Poly1305 Tag (16 bytes)
//!   [1124..1128] Ciphertext Payload Length L (u32 LE)
//!   [1128..1128+L] Encrypted Evidence Payload
//!   [1128+L..1128+L+17088] FIPS 205 SLH-DSA-SHAKE-128f Signature over bytes [0..1128+L]

use crate::aead::{aead_open, aead_seal, derive_vault_key, fill_os_random};
use crate::mlkem768::{self, CT_BYTES, DK_BYTES, EK_BYTES};
use crate::slhdsa::{self, PK_BYTES, SIG_BYTES, SK_BYTES};

pub const MAGIC: &[u8; 4] = b"VPQ1";
pub const HEADER_FIXED: usize = 4 + 2 + 2 + CT_BYTES + 12 + 16 + 4; // 1,128 bytes
pub const VAULT_CTX: &[u8] = b"VANGUARD-PQ-EVIDENCE-VAULT-V1";

pub fn seal_evidence(
    recipient_kem_ek: &[u8; EK_BYTES],
    signer_slh_sk: &[u8; SK_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let (kem_ct, ss) = mlkem768::encaps(recipient_kem_ek)?;
    let mut nonce = [0u8; 12];
    fill_os_random(&mut nonce)?;

    let sym_key = derive_vault_key(&ss, VAULT_CTX, &nonce);
    let (ct_payload, tag) = aead_seal(&sym_key, &nonce, aad, plaintext);

    let body_len = HEADER_FIXED + ct_payload.len();
    let mut bundle = Vec::with_capacity(body_len + SIG_BYTES);
    bundle.extend_from_slice(MAGIC);
    bundle.extend_from_slice(&1u16.to_le_bytes());
    bundle.extend_from_slice(&0x0003u16.to_le_bytes());
    bundle.extend_from_slice(&kem_ct);
    bundle.extend_from_slice(&nonce);
    bundle.extend_from_slice(&tag);
    bundle.extend_from_slice(&(ct_payload.len() as u32).to_le_bytes());
    bundle.extend_from_slice(&ct_payload);

    // Sign header + KEM CT + nonce + tag + payload + AAD binding via SHAKE256 digest inside SLH-DSA
    let mut sign_input = Vec::with_capacity(bundle.len() + aad.len() + 4);
    sign_input.extend_from_slice(&(aad.len() as u32).to_le_bytes());
    sign_input.extend_from_slice(aad);
    sign_input.extend_from_slice(&bundle);

    let sig = slhdsa::sign(signer_slh_sk, &sign_input, VAULT_CTX, false)?;
    bundle.extend_from_slice(&sig);
    Ok(bundle)
}

pub fn open_evidence(
    recipient_kem_dk: &[u8; DK_BYTES],
    signer_slh_pk: &[u8; PK_BYTES],
    aad: &[u8],
    bundle: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if bundle.len() < HEADER_FIXED + SIG_BYTES {
        return Err("bundle too short for VPQ1 envelope");
    }
    if &bundle[0..4] != MAGIC {
        return Err("invalid VPQ1 magic header");
    }
    let version = u16::from_le_bytes(bundle[4..6].try_into().unwrap());
    if version != 1 {
        return Err("unsupported VPQ1 version");
    }
    let ct_len = u32::from_le_bytes(bundle[1124..1128].try_into().unwrap()) as usize;
    let body_len = HEADER_FIXED + ct_len;
    if bundle.len() != body_len + SIG_BYTES {
        return Err("VPQ1 bundle length mismatch");
    }

    // 1. Authenticate-then-decapsulate: verify FIPS 205 SLH-DSA-SHAKE-128f signature FIRST!
    let body = &bundle[0..body_len];
    let sig = &bundle[body_len..];
    let mut sign_input = Vec::with_capacity(body.len() + aad.len() + 4);
    sign_input.extend_from_slice(&(aad.len() as u32).to_le_bytes());
    sign_input.extend_from_slice(aad);
    sign_input.extend_from_slice(body);

    if !slhdsa::verify(signer_slh_pk, &sign_input, VAULT_CTX, sig) {
        return Err("FIPS 205 SLH-DSA-SHAKE-128f signature verification FAILED (tamper detected)");
    }

    // 2. Decapsulate FIPS 203 ML-KEM-768 shared secret
    let kem_ct: &[u8; CT_BYTES] = bundle[8..1096].try_into().unwrap();
    let nonce: &[u8; 12] = bundle[1096..1108].try_into().unwrap();
    let tag: &[u8; 16] = bundle[1108..1124].try_into().unwrap();
    let ct_payload = &bundle[1128..body_len];

    let ss = mlkem768::decaps(recipient_kem_dk, kem_ct);
    let sym_key = derive_vault_key(&ss, VAULT_CTX, nonce);

    // 3. Decrypt & verify RFC 8439 ChaCha20-Poly1305 AEAD tag
    aead_open(&sym_key, nonce, aad, ct_payload, tag)
}
