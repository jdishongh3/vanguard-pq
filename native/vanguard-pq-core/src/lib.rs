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
}
