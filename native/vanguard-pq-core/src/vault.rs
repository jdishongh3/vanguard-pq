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
use crate::keccak::zeroize_bytes;
use crate::mlkem768::{self, CT_BYTES, DK_BYTES, EK_BYTES};
use crate::slhdsa::{self, PK_BYTES, SIG_BYTES, SK_BYTES};

pub const MAGIC: &[u8; 4] = b"VPQ1";
pub const VERSION_V1: u16 = 1;
pub const EXPECTED_FLAGS: u16 = 0x0003;
pub const HEADER_FIXED: usize = 4 + 2 + 2 + CT_BYTES + 12 + 16 + 4; // 1,128 bytes
pub const VAULT_CTX: &[u8] = b"VANGUARD-PQ-EVIDENCE-VAULT-V1";

pub fn seal_evidence(
    recipient_kem_ek: &[u8; EK_BYTES],
    signer_slh_sk: &[u8; SK_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let pt_len_u32 = u32::try_from(plaintext.len()).map_err(|_| "VPQ1 plaintext exceeds u32::MAX")?;
    let aad_len_u32 = u32::try_from(aad.len()).map_err(|_| "VPQ1 AAD exceeds u32::MAX")?;

    let (kem_ct, mut ss) = mlkem768::encaps(recipient_kem_ek)?;
    let mut nonce = [0u8; 12];
    fill_os_random(&mut nonce)?;

    let mut sym_key = derive_vault_key(&ss, VAULT_CTX, &nonce);
    zeroize_bytes(&mut ss);
    let (ct_payload, tag) = aead_seal(&sym_key, &nonce, aad, plaintext);
    zeroize_bytes(&mut sym_key);

    let body_len = HEADER_FIXED
        .checked_add(ct_payload.len())
        .ok_or("VPQ1 bundle size overflow")?;
    let total_len = body_len
        .checked_add(SIG_BYTES)
        .ok_or("VPQ1 bundle size overflow")?;

    let mut bundle = Vec::with_capacity(total_len);
    bundle.extend_from_slice(MAGIC);
    bundle.extend_from_slice(&VERSION_V1.to_le_bytes());
    bundle.extend_from_slice(&EXPECTED_FLAGS.to_le_bytes());
    bundle.extend_from_slice(&kem_ct);
    bundle.extend_from_slice(&nonce);
    bundle.extend_from_slice(&tag);
    bundle.extend_from_slice(&pt_len_u32.to_le_bytes());
    bundle.extend_from_slice(&ct_payload);

    // Zero-copy stream: sign aad_len || aad || bundle[0..body_len] with FIPS 205 SLH-DSA-SHAKE-128f
    let aad_len_le = aad_len_u32.to_le_bytes();
    let sig = slhdsa::sign_parts(signer_slh_sk, &[&aad_len_le, aad, &bundle], VAULT_CTX, false)?;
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
    if version != VERSION_V1 {
        return Err("unsupported VPQ1 version");
    }
    let flags = u16::from_le_bytes(bundle[6..8].try_into().unwrap());
    if flags != EXPECTED_FLAGS {
        return Err("unsupported VPQ1 algorithm flags");
    }
    let ct_len = u32::from_le_bytes(bundle[1124..1128].try_into().unwrap()) as usize;
    let body_len = HEADER_FIXED
        .checked_add(ct_len)
        .ok_or("VPQ1 bundle length overflow")?;
    let expected_len = body_len
        .checked_add(SIG_BYTES)
        .ok_or("VPQ1 bundle length overflow")?;
    if bundle.len() != expected_len {
        return Err("VPQ1 bundle length mismatch");
    }
    let aad_len_u32 = u32::try_from(aad.len()).map_err(|_| "VPQ1 AAD exceeds u32::MAX")?;
    let aad_len_le = aad_len_u32.to_le_bytes();

    // 1. Authenticate-then-decapsulate: verify FIPS 205 SLH-DSA-SHAKE-128f signature FIRST!
    let body = &bundle[0..body_len];
    let sig = &bundle[body_len..];
    if !slhdsa::verify_parts(signer_slh_pk, &[&aad_len_le, aad, body], VAULT_CTX, sig) {
        return Err("FIPS 205 SLH-DSA-SHAKE-128f signature verification FAILED (tamper detected)");
    }

    // 2. Validate decapsulation key (FIPS 203 Section 7.3) and decapsulate shared secret
    if !mlkem768::validate_dk(recipient_kem_dk) {
        return Err("invalid ML-KEM-768 decapsulation key (FIPS 203 Section 7.3 check failed)");
    }
    let kem_ct: &[u8; CT_BYTES] = bundle[8..1096].try_into().unwrap();
    let nonce: &[u8; 12] = bundle[1096..1108].try_into().unwrap();
    let tag: &[u8; 16] = bundle[1108..1124].try_into().unwrap();
    let ct_payload = &bundle[1128..body_len];

    let mut ss = mlkem768::decaps(recipient_kem_dk, kem_ct);
    let mut sym_key = derive_vault_key(&ss, VAULT_CTX, nonce);
    zeroize_bytes(&mut ss);

    // 3. Decrypt & verify RFC 8439 ChaCha20-Poly1305 AEAD tag
    let res = aead_open(&sym_key, nonce, aad, ct_payload, tag);
    zeroize_bytes(&mut sym_key);
    res
}
