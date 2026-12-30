//! `vanguard-pq-core` — Zero-Dependency Rust Post-Quantum Cryptography & Purple-Team
//! Detection Engine backing the Vanguard-PQ Linux Desktop GUI (`libvanguard_pq.so`).

#![deny(unsafe_code)]

pub mod aead;
pub mod correlator;
pub mod ffi;
pub mod keccak;
pub mod mlkem768;
pub mod slhdsa;
pub mod vault;

#[cfg(test)]
mod tests {
    use crate::aead::{aead_open, aead_seal};
    use crate::correlator::{correlate_tsv, wilson_95_ci};
    use crate::keccak::{hex_encode, sha256, sha3_256, sha3_512};
    use crate::mlkem768;
    use crate::slhdsa;
    use crate::vault::{open_evidence, seal_evidence};

    #[test]
    fn test_nist_fips_202_and_180_4_vectors() {
        assert_eq!(
            hex_encode(&sha3_256(&[b""])),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex_encode(&sha3_256(&[b"abc"])),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex_encode(&sha3_512(&[b"abc"])),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_rfc_8439_chacha20_poly1305_aead() {
        // Official RFC 8439 Section 2.8.2 test vector
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let aad: [u8; 12] = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let (ct, tag) = aead_seal(&key, &nonce, &aad, pt);
        assert_eq!(hex_encode(&tag), "1ae10b594f09e26a7e902ecbd0600691");
        let dec = aead_open(&key, &nonce, &aad, &ct, &tag).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn test_fips_203_mlkem768_roundtrip_and_fo_rejection() {
        for seed in 0u8..12 {
            let (ek, dk) = mlkem768::keygen_internal(&[seed; 32], &[seed ^ 0x5a; 32]);
            let (mut ct, ss1) = mlkem768::encaps_internal(&ek, &[seed.wrapping_add(1); 32]).unwrap();
            let ss2 = mlkem768::decaps(&dk, &ct);
            assert_eq!(ss1, ss2);
            ct[seed as usize * 17] ^= 0x40;
            let ss_bad = mlkem768::decaps(&dk, &ct);
            assert_ne!(ss1, ss_bad);
        }
    }

    #[test]
    fn test_fips_205_slhdsa_shake_128f_sign_verify_and_tamper() {
        let (pk, sk) = slhdsa::derive_keypair_from_seed(b"test-fips-205");
        let msg = b"Vanguard-PQ FIPS 205 Stateless Hash-Based Signature Verification";
        let mut sig = slhdsa::sign(&sk, msg, &[], true).unwrap();
        assert_eq!(sig.len(), slhdsa::SIG_BYTES);
        assert!(slhdsa::verify(&pk, msg, &[], &sig));
        assert!(!slhdsa::verify(&pk, b"tampered-message", &[], &sig));
        sig[1024] ^= 0x01;
        assert!(!slhdsa::verify(&pk, msg, &[], &sig));
    }

    #[test]
    fn test_vpq1_post_quantum_vault_seal_open_and_tamper() {
        let (ek, dk) = mlkem768::keygen_internal(&[0x11; 32], &[0x22; 32]);
        let (pk, sk) = slhdsa::derive_keypair_from_seed(b"vault-signer");
        let pt = b"{\"exercise\":\"PQC-HNDL-01\",\"coverage\":0.9444}";
        let mut bundle = seal_evidence(&ek, &sk, b"report:v1", pt).unwrap();
        let dec = open_evidence(&dk, &pk, b"report:v1", &bundle).unwrap();
        assert_eq!(dec, pt);
        // Wrong AAD must fail signature check
        assert!(open_evidence(&dk, &pk, b"report:v2", &bundle).is_err());
        // Flipped payload byte must fail signature check
        let idx = bundle.len() - slhdsa::SIG_BYTES - 1;
        bundle[idx] ^= 0x01;
        assert!(open_evidence(&dk, &pk, b"report:v1", &bundle).is_err());
    }

    #[test]
    fn test_correlator_and_wilson_ci() {
        let tsv = "100\tcrypto_tls\tclassical_tls_hndl\t1\t1\tnginx\tTLS 1.2 RSA-2048\n\
                   200\tagent_guard\ttier3_no_hitl\t1\t1\tagent-01\tTier-3 wire\n\
                   300\tnet_flow\tbenign_ping\t0\t1\thost\thealthcheck\n";
        let json = correlate_tsv(tsv, 0x3ffff);
        assert!(json.contains("\"tp\":2"));
        assert!(json.contains("\"fp\":0"));
        assert!(json.contains("\"fn\":0"));
        let (lo, hi) = wilson_95_ci(18, 18);
        assert!(lo > 0.80 && hi <= 1.0);
    }

    #[test]
    fn test_mlkem_constant_time_barrett_and_compress_exhaustive() {
        for d in [1u32, 4, 10] {
            let mask = (1u64 << d) - 1;
            for x in 0..mlkem768::Q {
                let expected = (((((x as u64) << d) + (mlkem768::Q as u64 / 2)) / (mlkem768::Q as u64)) & mask) as u32;
                assert_eq!(mlkem768::compress(x, d), expected, "compress mismatch x={x} d={d}");
            }
        }
        for x in [
            i32::MIN,
            i32::MIN + 1,
            -22_151_168,
            -11_075_584,
            -3330,
            -3329,
            -3328,
            -1,
            0,
            1,
            3328,
            3329,
            3330,
            11_075_584,
            22_151_168,
            i32::MAX - 1,
            i32::MAX,
        ] {
            let expected = x.rem_euclid(mlkem768::Q);
            assert_eq!(mlkem768::mod_q(x), expected, "mod_q mismatch x={x}");
        }
    }

    #[test]
    fn test_mlkem_validate_dk_and_ct_eq_mask() {
        use crate::keccak::{ct_eq_mask, shake256_into, shake256_short_16};

        assert_eq!(ct_eq_mask(b"abc", b"abc"), 0xff);
        assert_eq!(ct_eq_mask(b"abc", b"abd"), 0x00);
        assert_eq!(ct_eq_mask(b"abc", b"ab"), 0x00);

        // Verify shake256_short_16 matches shake256_into across all lengths 0..=150
        for len in 0..=150usize {
            let data: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(37) ^ 0x5a) as u8).collect();
            let split = len / 2;
            let fast = shake256_short_16(&[&data[..split], &data[split..]]);
            let mut ref_out = [0u8; 16];
            shake256_into(&[&data[..split], &data[split..]], &mut ref_out);
            assert_eq!(fast, ref_out, "shake256_short_16 mismatch at len={len}");
        }

        let (_ek, dk) = mlkem768::keygen_internal(&[0x31; 32], &[0x32; 32]);
        assert!(mlkem768::validate_dk(&dk));

        let mut bad_h = dk;
        bad_h[2336] ^= 0x01;
        assert!(!mlkem768::validate_dk(&bad_h));

        let mut bad_ek_in_dk = dk;
        bad_ek_in_dk[1152] = 0xff;
        bad_ek_in_dk[1153] = 0x0f;
        assert!(!mlkem768::validate_dk(&bad_ek_in_dk));

        let mut bad_dk_pke = dk;
        bad_dk_pke[0] = 0xff;
        bad_dk_pke[1] = 0x0f;
        assert!(!mlkem768::validate_dk(&bad_dk_pke));
    }

    #[test]
    fn test_aead_streaming_edge_lengths_and_vault_hardening() {
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 12];
        for &aad_len in &[0usize, 1, 15, 16, 17, 31, 32] {
            for &pt_len in &[0usize, 1, 15, 16, 17, 63, 64, 65] {
                let aad: Vec<u8> = (0..aad_len).map(|i| i as u8).collect();
                let pt: Vec<u8> = (0..pt_len).map(|i| (i ^ 0xa5) as u8).collect();
                let (ct, tag) = aead_seal(&key, &nonce, &aad, &pt);
                let dec = aead_open(&key, &nonce, &aad, &ct, &tag).unwrap();
                assert_eq!(dec, pt);
            }
        }

        // Empty plaintext and empty AAD vault roundtrip + flags/dk rejection
        let (ek, dk) = mlkem768::keygen_internal(&[0x55; 32], &[0x66; 32]);
        let (pk, sk) = slhdsa::derive_keypair_from_seed(b"vault-edge");
        let bundle = seal_evidence(&ek, &sk, b"", b"").unwrap();
        let dec = open_evidence(&dk, &pk, b"", &bundle).unwrap();
        assert!(dec.is_empty());

        let mut bad_flags = bundle.clone();
        bad_flags[6] = 0x00;
        assert_eq!(
            open_evidence(&dk, &pk, b"", &bad_flags).unwrap_err(),
            "unsupported VPQ1 algorithm flags"
        );

        let mut bad_dk = dk;
        bad_dk[2336] ^= 0x80;
        assert!(open_evidence(&bad_dk, &pk, b"", &bundle).is_err());
    }

    #[test]
    fn test_correlator_rfc8259_control_chars_and_tsv_edge_cases() {
        // Control chars (\x00, \x08, \x0c, \x1b), empty leading ts_ms tab, and embedded tab in message
        let tsv = "\tCRYPTO_TLS\tPre_Classical_TLS_HNDL_Post\t1\t1\tact\x08or\x1b[31m\tmsg\x00with\x0ctab\there\n";
        let json = correlate_tsv(tsv, 0x3ffff);
        assert!(json.contains("\"tp\":1"), "json={json}");
        assert!(!json.contains('\x00'));
        assert!(!json.contains('\x08'));
        assert!(!json.contains('\x0c'));
        assert!(!json.contains('\x1b'));
        assert!(json.contains("\\u0000"));
        assert!(json.contains("\\u001b"));
        assert!(json.contains("\\b"));
        assert!(json.contains("\\f"));
        assert!(json.contains("tab\\there"));
    }

    #[test]
    fn test_ffi_null_pointer_safety() {
        use std::ptr::{null, null_mut};
        assert_eq!(crate::ffi::vpq_mlkem768_keygen(null_mut(), null_mut()), -1);
        assert_eq!(crate::ffi::vpq_mlkem768_encaps(null(), null_mut(), null_mut()), -1);
        assert_eq!(crate::ffi::vpq_mlkem768_decaps(null(), null(), null_mut()), -1);
        assert_eq!(crate::ffi::vpq_slhdsa_keygen(null_mut(), null_mut()), -1);
        assert_eq!(crate::ffi::vpq_slhdsa_sign(null(), null(), 0, null_mut()), -1);
        assert_eq!(crate::ffi::vpq_slhdsa_verify(null(), null(), 0, null()), 0);
        assert_eq!(
            crate::ffi::vpq_vault_seal(null(), null(), null(), 0, null(), 0, null_mut(), null_mut()),
            -1
        );
        assert_eq!(
            crate::ffi::vpq_vault_open(null(), null(), null(), 0, null(), 0, null_mut(), null_mut()),
            -1
        );
        assert_eq!(crate::ffi::vpq_correlate_json(null(), 5, 0x3ffff, null_mut(), null_mut()), -1);
        assert_eq!(crate::ffi::vpq_bench_json(null_mut(), null_mut()), -1);
        assert_eq!(crate::ffi::vpq_self_audit_json(null_mut(), null_mut()), -1);
        // Zero-length NULL input to correlator is handled safely
        let mut out_ptr = null_mut();
        let mut out_len = 0usize;
        assert_eq!(crate::ffi::vpq_correlate_json(null(), 0, 0x3ffff, &mut out_ptr, &mut out_len), 0);
        assert!(!out_ptr.is_null() && out_len > 0);
        crate::ffi::vpq_free_buf(out_ptr, out_len);
    }

    #[test]
    fn test_pass2_direct_lane_shake_and_fail_closed_correlator_metrics() {
        use crate::keccak::{shake256_64_16, shake256_80_16, shake256_into};

        let a = [0x11u8; 16];
        let b = [0x22u8; 32];
        let c = [0x33u8; 16];
        let d = [0x44u8; 16];

        let mut ref64 = [0u8; 16];
        shake256_into(&[&a, &b, &c], &mut ref64);
        assert_eq!(shake256_64_16(&a, &b, &c), ref64);

        let mut ref80 = [0u8; 16];
        shake256_into(&[&a, &b, &c, &d], &mut ref80);
        assert_eq!(shake256_80_16(&a, &b, &c, &d), ref80);

        // Fail-closed correlator on empty stream and all-disabled mask
        let empty_json = correlate_tsv("", 0x3ffff);
        assert!(empty_json.contains("\"precision\":0.0000"), "empty_json={empty_json}");
        assert!(empty_json.contains("\"recall\":0.0000"), "empty_json={empty_json}");
        assert!(empty_json.contains("\"f1\":0.0000"), "empty_json={empty_json}");

        // wilson_95_ci clamps successes > total (never emits NaN)
        let (lo, hi) = wilson_95_ci(25, 18);
        assert!(lo.is_finite() && hi.is_finite() && lo <= hi && hi <= 1.0);
    }
}
