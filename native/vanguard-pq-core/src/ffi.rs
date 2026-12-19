//! Minimal `extern "C"` FFI boundary for Python `ctypes` (`libvanguard_pq.so`).
//!
//! All core cryptography (keccak, aead, mlkem768, slhdsa, vault) and correlation logic
//! live in 100% safe Rust; `unsafe` is strictly isolated to raw pointer conversion at this boundary.

#![allow(unsafe_code, clippy::not_unsafe_ptr_arg_deref)]

use std::slice;
use std::time::Instant;

use crate::aead::{aead_open, aead_seal};
use crate::correlator::{benchmark_correlator, correlate_tsv};
use crate::keccak::{hex_encode, sha256, sha3_256};
use crate::mlkem768::{self, CT_BYTES, DK_BYTES, EK_BYTES, SS_BYTES};
use crate::slhdsa::{self, PK_BYTES, SIG_BYTES, SK_BYTES};
use crate::vault::{open_evidence, seal_evidence};

fn alloc_out_buf(data: Vec<u8>, out_ptr: *mut *mut u8, out_len: *mut usize) -> i32 {
    let mut boxed = data.into_boxed_slice();
    let len = boxed.len();
    let ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    unsafe {
        *out_ptr = ptr;
        *out_len = len;
    }
    0
}

#[no_mangle]
pub extern "C" fn vpq_free_buf(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    unsafe {
        let _ = Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len));
    }
}

#[no_mangle]
pub extern "C" fn vpq_mlkem768_keygen(ek_out: *mut u8, dk_out: *mut u8) -> i32 {
    let Ok((ek, dk)) = mlkem768::keygen() else {
        return -1;
    };
    unsafe {
        slice::from_raw_parts_mut(ek_out, EK_BYTES).copy_from_slice(&ek);
        slice::from_raw_parts_mut(dk_out, DK_BYTES).copy_from_slice(&dk);
    }
    0
}

#[no_mangle]
pub extern "C" fn vpq_mlkem768_encaps(ek_ptr: *const u8, ct_out: *mut u8, ss_out: *mut u8) -> i32 {
    let ek: [u8; EK_BYTES] = unsafe { slice::from_raw_parts(ek_ptr, EK_BYTES) }
        .try_into()
        .unwrap();
    let Ok((ct, ss)) = mlkem768::encaps(&ek) else {
        return -1;
    };
    unsafe {
        slice::from_raw_parts_mut(ct_out, CT_BYTES).copy_from_slice(&ct);
        slice::from_raw_parts_mut(ss_out, SS_BYTES).copy_from_slice(&ss);
    }
    0
}

#[no_mangle]
pub extern "C" fn vpq_mlkem768_decaps(dk_ptr: *const u8, ct_ptr: *const u8, ss_out: *mut u8) -> i32 {
    let dk: [u8; DK_BYTES] = unsafe { slice::from_raw_parts(dk_ptr, DK_BYTES) }
        .try_into()
        .unwrap();
    let ct: [u8; CT_BYTES] = unsafe { slice::from_raw_parts(ct_ptr, CT_BYTES) }
        .try_into()
        .unwrap();
    let ss = mlkem768::decaps(&dk, &ct);
    unsafe {
        slice::from_raw_parts_mut(ss_out, SS_BYTES).copy_from_slice(&ss);
    }
    0
}

#[no_mangle]
pub extern "C" fn vpq_slhdsa_keygen(pk_out: *mut u8, sk_out: *mut u8) -> i32 {
    let Ok((pk, sk)) = slhdsa::keygen() else {
        return -1;
    };
    unsafe {
        slice::from_raw_parts_mut(pk_out, PK_BYTES).copy_from_slice(&pk);
        slice::from_raw_parts_mut(sk_out, SK_BYTES).copy_from_slice(&sk);
    }
    0
}

#[no_mangle]
pub extern "C" fn vpq_slhdsa_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
) -> i32 {
    let sk: [u8; SK_BYTES] = unsafe { slice::from_raw_parts(sk_ptr, SK_BYTES) }
        .try_into()
        .unwrap();
    let msg = unsafe { slice::from_raw_parts(msg_ptr, msg_len) };
    let Ok(sig) = slhdsa::sign(&sk, msg, &[], false) else {
        return -1;
    };
    unsafe {
        slice::from_raw_parts_mut(sig_out, SIG_BYTES).copy_from_slice(&sig);
    }
    0
}

#[no_mangle]
pub extern "C" fn vpq_slhdsa_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> i32 {
    let pk: [u8; PK_BYTES] = unsafe { slice::from_raw_parts(pk_ptr, PK_BYTES) }
        .try_into()
        .unwrap();
    let msg = unsafe { slice::from_raw_parts(msg_ptr, msg_len) };
    let sig = unsafe { slice::from_raw_parts(sig_ptr, SIG_BYTES) };
    if slhdsa::verify(&pk, msg, &[], sig) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn vpq_vault_seal(
    ek_ptr: *const u8,
    sk_ptr: *const u8,
    aad_ptr: *const u8,
    aad_len: usize,
    pt_ptr: *const u8,
    pt_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let ek: [u8; EK_BYTES] = unsafe { slice::from_raw_parts(ek_ptr, EK_BYTES) }
        .try_into()
        .unwrap();
    let sk: [u8; SK_BYTES] = unsafe { slice::from_raw_parts(sk_ptr, SK_BYTES) }
        .try_into()
        .unwrap();
    let aad = unsafe { slice::from_raw_parts(aad_ptr, aad_len) };
    let pt = unsafe { slice::from_raw_parts(pt_ptr, pt_len) };
    match seal_evidence(&ek, &sk, aad, pt) {
        Ok(bundle) => alloc_out_buf(bundle, out_ptr, out_len),
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn vpq_vault_open(
    dk_ptr: *const u8,
    pk_ptr: *const u8,
    aad_ptr: *const u8,
    aad_len: usize,
    bundle_ptr: *const u8,
    bundle_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let dk: [u8; DK_BYTES] = unsafe { slice::from_raw_parts(dk_ptr, DK_BYTES) }
        .try_into()
        .unwrap();
    let pk: [u8; PK_BYTES] = unsafe { slice::from_raw_parts(pk_ptr, PK_BYTES) }
        .try_into()
        .unwrap();
    let aad = unsafe { slice::from_raw_parts(aad_ptr, aad_len) };
    let bundle = unsafe { slice::from_raw_parts(bundle_ptr, bundle_len) };
    match open_evidence(&dk, &pk, aad, bundle) {
        Ok(pt) => alloc_out_buf(pt, out_ptr, out_len),
        Err(msg) => {
            let _ = alloc_out_buf(msg.as_bytes().to_vec(), out_ptr, out_len);
            -1
        }
    }
}

#[no_mangle]
pub extern "C" fn vpq_correlate_json(
    tsv_ptr: *const u8,
    tsv_len: usize,
    enabled_mask: u32,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let bytes = unsafe { slice::from_raw_parts(tsv_ptr, tsv_len) };
    let tsv = String::from_utf8_lossy(bytes);
    let json = correlate_tsv(&tsv, enabled_mask);
    alloc_out_buf(json.into_bytes(), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn vpq_bench_json(out_ptr: *mut *mut u8, out_len: *mut usize) -> i32 {
    // 1. ML-KEM-768 KeyGen / Encaps / Decaps average over 50 iterations
    let kem_iters = 50usize;
    let t_kg = Instant::now();
    let mut last_pair = mlkem768::keygen_internal(&[0x11; 32], &[0x22; 32]);
    for i in 0..kem_iters {
        last_pair = mlkem768::keygen_internal(&[i as u8; 32], &[0xaa; 32]);
    }
    let kem_kg_us = (t_kg.elapsed().as_secs_f64() * 1e6) / (kem_iters as f64);

    let t_enc = Instant::now();
    let mut last_ct = [0u8; CT_BYTES];
    for i in 0..kem_iters {
        let (ct, _) = mlkem768::encaps_internal(&last_pair.0, &[i as u8; 32]).unwrap();
        last_ct = ct;
    }
    let kem_enc_us = (t_enc.elapsed().as_secs_f64() * 1e6) / (kem_iters as f64);

    let t_dec = Instant::now();
    for _ in 0..kem_iters {
        let _ = mlkem768::decaps(&last_pair.1, &last_ct);
    }
    let kem_dec_us = (t_dec.elapsed().as_secs_f64() * 1e6) / (kem_iters as f64);

    // 2. SLH-DSA-SHAKE-128f KeyGen / Sign / Verify
    let t_skg = Instant::now();
    let (spk, ssk) = slhdsa::derive_keypair_from_seed(b"vanguard-bench");
    let slh_kg_ms = t_skg.elapsed().as_secs_f64() * 1e3;

    let msg = b"Vanguard-PQ Benchmark Purple-Team Exercise Receipt";
    let t_sign = Instant::now();
    let sig = slhdsa::sign(&ssk, msg, &[], true).unwrap();
    let slh_sign_ms = t_sign.elapsed().as_secs_f64() * 1e3;

    let t_ver = Instant::now();
    let ver_ok = slhdsa::verify(&spk, msg, &[], &sig);
    let slh_ver_ms = t_ver.elapsed().as_secs_f64() * 1e3;

    // 3. ChaCha20-Poly1305 AEAD throughput on 256 KB buffer
    let payload = vec![0x5au8; 262_144];
    let t_aead = Instant::now();
    let (ct, tag) = aead_seal(&[0x33; 32], &[0x44; 12], b"aad", &payload);
    let _ = aead_open(&[0x33; 32], &[0x44; 12], b"aad", &ct, &tag).unwrap();
    let aead_mb_s = (0.5 / t_aead.elapsed().as_secs_f64().max(1e-9)).min(99999.0);

    // 4. Native Correlator throughput on 100,000 events
    let (eps, hits) = benchmark_correlator(100_000);

    let json = format!(
        "{{\"mlkem768_keygen_us\":{:.1},\"mlkem768_encaps_us\":{:.1},\"mlkem768_decaps_us\":{:.1},\"slhdsa_keygen_ms\":{:.2},\"slhdsa_sign_ms\":{:.2},\"slhdsa_verify_ms\":{:.2},\"slhdsa_verified\":{},\"aead_mb_per_sec\":{:.1},\"correlator_eps\":{:.0},\"correlator_hits\":{},\"ek_bytes\":{},\"ct_bytes\":{},\"slh_pk_bytes\":{},\"slh_sig_bytes\":{}}}",
        kem_kg_us,
        kem_enc_us,
        kem_dec_us,
        slh_kg_ms,
        slh_sign_ms,
        slh_ver_ms,
        ver_ok,
        aead_mb_s,
        eps,
        hits,
        EK_BYTES,
        CT_BYTES,
        PK_BYTES,
        SIG_BYTES
    );
    alloc_out_buf(json.into_bytes(), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn vpq_self_audit_json(out_ptr: *mut *mut u8, out_len: *mut usize) -> i32 {
    let mut items = Vec::new();
    let mut passed = 0usize;

    // 1. NIST FIPS 202 SHA3-256("abc")
    let s3 = hex_encode(&sha3_256(&[b"abc"]));
    let ok1 = s3 == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";
    if ok1 { passed += 1; }
    items.push(format!("{{\"id\":\"PQ-01\",\"name\":\"NIST FIPS 202 SHA3-256 Vector\",\"passed\":{},\"detail\":\"SHA3-256(abc)={}\"}}", ok1, &s3[..24]));

    // 2. NIST FIPS 180-4 SHA-256("abc")
    let s2 = hex_encode(&sha256(b"abc"));
    let ok2 = s2 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    if ok2 { passed += 1; }
    items.push(format!("{{\"id\":\"PQ-02\",\"name\":\"NIST FIPS 180-4 SHA-256 Vector\",\"passed\":{},\"detail\":\"SHA256(abc)={}\"}}", ok2, &s2[..24]));

    // 3. ML-KEM-768 Round-Trip + IND-CCA2 Implicit Rejection
    let (ek, dk) = mlkem768::keygen_internal(&[0x42; 32], &[0x99; 32]);
    let (mut ct, ss1) = mlkem768::encaps_internal(&ek, &[0x77; 32]).unwrap();
    let ss2 = mlkem768::decaps(&dk, &ct);
    ct[10] ^= 0x01;
    let ss_rej = mlkem768::decaps(&dk, &ct);
    let ok3 = ss1 == ss2 && ss1 != ss_rej;
    if ok3 { passed += 1; }
    items.push(format!("{{\"id\":\"PQ-03\",\"name\":\"FIPS 203 ML-KEM-768 Encaps/Decaps + FO Implicit Rejection\",\"passed\":{},\"detail\":\"Valid SS match={}, 1-bit tampered CT rejected={}\"}}", ok3, ss1 == ss2, ss1 != ss_rej));

    // 4. ML-KEM-768 Malformed EK Rejection (coeff >= 3329)
    let mut bad_ek = ek;
    bad_ek[0] = 0xff;
    bad_ek[1] = 0x0f; // coeff0 = 4095 >= 3329
    let ok4 = mlkem768::encaps_internal(&bad_ek, &[0x11; 32]).is_err();
    if ok4 { passed += 1; }
    items.push(format!("{{\"id\":\"PQ-04\",\"name\":\"FIPS 203 Malformed Encapsulation Key Guard (coeff >= 3329)\",\"passed\":{},\"detail\":\"Invalid coeff=4095 rejected before encryption\"}}", ok4));

    // 5. SLH-DSA-SHAKE-128f Sign + Verify + 1-Bit Signature Forge Rejection
    let (spk, ssk) = slhdsa::derive_keypair_from_seed(b"audit-slh");
    let mut sig = slhdsa::sign(&ssk, b"purple-team-receipt", &[], true).unwrap();
    let v_ok = slhdsa::verify(&spk, b"purple-team-receipt", &[], &sig);
    sig[400] ^= 0x80;
    let v_tamper = slhdsa::verify(&spk, b"purple-team-receipt", &[], &sig);
    let ok5 = v_ok && !v_tamper;
    if ok5 { passed += 1; }
    items.push(format!("{{\"id\":\"PQ-05\",\"name\":\"FIPS 205 SLH-DSA-SHAKE-128f Sign/Verify + Bit-Flip Defense\",\"passed\":{},\"detail\":\"17,088 B stateless sig valid={}, 1-bit flip rejected={}\"}}", ok5, v_ok, !v_tamper));

    // 6. VPQ1 Vault Seal/Open + Authenticate-Then-Decapsulate Tamper Rejection
    let mut bundle = seal_evidence(&ek, &ssk, b"exercise:42", b"SECRET PURPLE TEAM FINDINGS").unwrap();
    let opened = open_evidence(&dk, &spk, b"exercise:42", &bundle).unwrap();
    bundle[100] ^= 0x01; // tamper KEM ciphertext byte
    let tampered = open_evidence(&dk, &spk, b"exercise:42", &bundle).is_err();
    let ok6 = opened == b"SECRET PURPLE TEAM FINDINGS" && tampered;
    if ok6 { passed += 1; }
    items.push(format!("{{\"id\":\"PQ-06\",\"name\":\"VPQ1 Post-Quantum Vault Seal/Open + Tamper Rejection\",\"passed\":{},\"detail\":\"ML-KEM-768+SLH-DSA+ChaCha20-Poly1305 verified & tamper blocked\"}}", ok6));

    // 7. RFC 8439 ChaCha20-Poly1305 AAD Tamper Rejection
    let (a_ct, a_tag) = aead_seal(&[0x07; 32], &[0x08; 12], b"aad-v1", b"payload");
    let a_ok = aead_open(&[0x07; 32], &[0x08; 12], b"aad-v1", &a_ct, &a_tag).is_ok();
    let a_bad = aead_open(&[0x07; 32], &[0x08; 12], b"aad-v2", &a_ct, &a_tag).is_err();
    let ok7 = a_ok && a_bad;
    if ok7 { passed += 1; }
    items.push(format!("{{\"id\":\"PQ-07\",\"name\":\"RFC 8439 ChaCha20-Poly1305 AEAD AAD Binding\",\"passed\":{},\"detail\":\"Valid AAD={}, mutated AAD rejected={}\"}}", ok7, a_ok, a_bad));

    let json = format!(
        "{{\"total\":{},\"passed\":{},\"checks\":[{}]}}",
        items.len(),
        passed,
        items.join(",")
    );
    alloc_out_buf(json.into_bytes(), out_ptr, out_len)
}
