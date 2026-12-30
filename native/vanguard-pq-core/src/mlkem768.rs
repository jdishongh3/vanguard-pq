//! Exact NIST FIPS 203 `ML-KEM-768` (Module-Lattice-Based Key-Encapsulation Mechanism).
//!
//! Bit-exact interoperable with OpenSSL 3.6.5 (`ML-KEM-768`, OID 2.16.840.1.101.3.4.4.2):
//!   - Parameters: n = 256, k = 3, q = 3329, eta1 = 2, eta2 = 2, du = 10, dv = 4
//!   - Encapsulation Key (EK): 1,184 bytes (1,206 bytes with X.509 SPKI DER header)
//!   - Decapsulation Key (DK): 2,400 bytes
//!   - Ciphertext (CT):        1,088 bytes
//!   - Shared Secret (SS):        32 bytes
//!   - IND-CCA2 Fujisaki-Okamoto transform with constant-time implicit rejection.

use crate::aead::fill_os_random;
use crate::keccak::{ct_eq, ct_eq_mask, sha3_256, sha3_512, shake256_into, zeroize_bytes, Sponge};

pub const Q: i32 = 3329;
pub const N: usize = 256;
pub const K: usize = 3;
pub const EK_BYTES: usize = 1184;
pub const DK_BYTES: usize = 2400;
pub const CT_BYTES: usize = 1088;
pub const SS_BYTES: usize = 32;

/// OpenSSL 3.6.5 / RFC 9629 SubjectPublicKeyInfo DER header for ML-KEM-768 (22 bytes).
pub const MLKEM768_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x04, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x04, 0x02, 0x03, 0x82, 0x04, 0xa1, 0x00,
];

/// Exact FIPS 203 Zeta table: 17^{BitRev7(i)} mod 3329 for i = 0..127.
const ZETAS: [i32; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746,
    296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
    289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915,
    2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
    17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641,
    1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594,
    2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

/// Gamma table for BaseCaseMultiply: 17^{2*BitRev7(i) + 1} mod 3329 for i = 0..127.
const GAMMAS: [i32; 128] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279,
    1703, 1626, 1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642,
    939, 2390, 2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684,
    1063, 2266, 319, 3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735,
    2804, 525, 1092, 2237, 403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
];

type Poly = [i32; N];

/// Branchless constant-time Barrett reduction modulo q = 3329 (exact over all i32).
/// Eliminates variable-time hardware division instructions (KyberSlash hardening).
#[inline]
pub(crate) fn mod_q(x: i32) -> i32 {
    const BARRETT_V: i64 = 82_570_714; // floor(2^38 / 3329); remainder = 38
    let x64 = x as i64;
    let q_est = (x64 * BARRETT_V) >> 38;
    let mut r = x64 - q_est * (Q as i64);
    let neg_mask = r >> 63; // -1 if r < 0 else 0
    r += (Q as i64) & neg_mask;
    let ge_mask = ((Q as i64) - 1 - r) >> 63; // -1 if r >= Q else 0
    r -= (Q as i64) & ge_mask;
    r as i32
}

/// Branchless constant-time addition modulo q = 3329 for inputs a, b in [0, Q - 1].
#[inline]
fn add_q(a: i32, b: i32) -> i32 {
    let d = a + b - Q;
    d + (Q & (d >> 31))
}

/// Branchless constant-time subtraction modulo q = 3329 for inputs a, b in [0, Q - 1].
#[inline]
fn sub_q(a: i32, b: i32) -> i32 {
    let d = a - b;
    d + (Q & (d >> 31))
}

/// FIPS 203 Algorithm 9: NTT(f)
fn ntt(f: &mut Poly) {
    let mut i = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = mod_q(zeta * f[j + len]);
                f[j + len] = sub_q(f[j], t);
                f[j] = add_q(f[j], t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// FIPS 203 Algorithm 10: NTT^-1(f_hat)
fn intt(f: &mut Poly) {
    let mut i = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = ZETAS[i];
            i = i.wrapping_sub(1);
            for j in start..start + len {
                let t = f[j];
                f[j] = add_q(t, f[j + len]);
                f[j + len] = mod_q((f[j + len] - t) * zeta);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    // Multiply by 128^-1 mod 3329 = 3303
    for c in f.iter_mut() {
        *c = mod_q(*c * 3303);
    }
}

/// FIPS 203 Algorithm 11 & 12: MultiplyNTTs(f, g)
fn multiply_ntts(f: &Poly, g: &Poly) -> Poly {
    let mut h = [0i32; N];
    for i in 0..128 {
        let a0 = f[2 * i];
        let a1 = f[2 * i + 1];
        let b0 = g[2 * i];
        let b1 = g[2 * i + 1];
        let gamma = GAMMAS[i];
        h[2 * i] = mod_q(a0 * b0 + mod_q(a1 * b1) * gamma);
        h[2 * i + 1] = mod_q(a0 * b1 + a1 * b0);
    }
    h
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..N {
        out[i] = add_q(a[i], b[i]);
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i32; N];
    for i in 0..N {
        out[i] = sub_q(a[i], b[i]);
    }
    out
}

/// FIPS 203 Algorithm 7: SampleNTT(rho || j || i)
/// Squeezes full 168-byte SHAKE128 blocks (56 triples per squeeze) to avoid per-3-byte call overhead.
fn sample_ntt(rho: &[u8; 32], col: u8, row: u8) -> Poly {
    let mut sp = Sponge::shake128();
    sp.absorb(rho);
    sp.absorb(&[col, row]);
    let mut a = [0i32; N];
    let mut j = 0usize;
    let mut block = [0u8; 168];
    while j < N {
        sp.squeeze(&mut block);
        for tri in block.as_chunks::<3>().0 {
            let d1 = (tri[0] as i32) + 256 * ((tri[1] as i32) & 0x0f);
            let d2 = ((tri[1] as i32) >> 4) + 16 * (tri[2] as i32);
            if d1 < Q {
                a[j] = d1;
                j += 1;
                if j == N {
                    break;
                }
            }
            if d2 < Q {
                a[j] = d2;
                j += 1;
                if j == N {
                    break;
                }
            }
        }
    }
    a
}

/// FIPS 203 Algorithm 8: SamplePolyCBD_2(PRF_2(sigma, N_byte))
fn sample_poly_cbd2(sigma: &[u8; 32], nonce: u8) -> Poly {
    let mut buf = [0u8; 128];
    shake256_into(&[sigma, &[nonce]], &mut buf);
    let mut f = [0i32; N];
    for (i, coeff) in f.iter_mut().enumerate() {
        let bit_idx = 4 * i;
        let byte = buf[bit_idx / 8];
        let shift = bit_idx % 8;
        let nib = (byte >> shift) & 0x0f;
        let x = ((nib & 1) + ((nib >> 1) & 1)) as i32;
        let y = (((nib >> 2) & 1) + ((nib >> 3) & 1)) as i32;
        *coeff = mod_q(x - y);
    }
    f
}

/// Constant-time Compress_d(x) = round((2^d / q) * x) mod 2^d for d in {1, 4, 10}.
/// Uses exact Barrett magic multiplication (zero division instructions — KyberSlash1/2 defense).
#[inline]
pub(crate) fn compress(x: i32, d: u32) -> u32 {
    const COMPRESS_M: u64 = 10_321_340; // ceil(2^35 / 3329)
    let xu = mod_q(x) as u64;
    let num = (xu << d) + (Q as u64 / 2);
    (((num * COMPRESS_M) >> 35) & ((1u64 << d) - 1)) as u32
}

/// Decompress_d(y) = round((q / 2^d) * y)
#[inline]
fn decompress(y: u32, d: u32) -> i32 {
    let num = (y as u64) * (Q as u64) + (1u64 << (d - 1));
    (num >> d) as i32
}

fn byte_encode_12(f: &Poly) -> [u8; 384] {
    let mut out = [0u8; 384];
    for i in 0..128 {
        let a = mod_q(f[2 * i]) as u32;
        let b = mod_q(f[2 * i + 1]) as u32;
        out[3 * i] = (a & 0xff) as u8;
        out[3 * i + 1] = (((a >> 8) & 0x0f) | ((b & 0x0f) << 4)) as u8;
        out[3 * i + 2] = ((b >> 4) & 0xff) as u8;
    }
    out
}

fn byte_decode_12(bytes: &[u8]) -> Poly {
    let mut f = [0i32; N];
    for i in 0..128 {
        let b0 = bytes[3 * i] as i32;
        let b1 = bytes[3 * i + 1] as i32;
        let b2 = bytes[3 * i + 2] as i32;
        f[2 * i] = b0 | ((b1 & 0x0f) << 8);
        f[2 * i + 1] = (b1 >> 4) | (b2 << 4);
    }
    f
}

fn encode_u10(f: &Poly) -> [u8; 320] {
    let mut out = [0u8; 320];
    for i in 0..64 {
        let c0 = compress(f[4 * i], 10);
        let c1 = compress(f[4 * i + 1], 10);
        let c2 = compress(f[4 * i + 2], 10);
        let c3 = compress(f[4 * i + 3], 10);
        out[5 * i] = (c0 & 0xff) as u8;
        out[5 * i + 1] = (((c0 >> 8) & 0x03) | ((c1 & 0x3f) << 2)) as u8;
        out[5 * i + 2] = (((c1 >> 6) & 0x0f) | ((c2 & 0x0f) << 4)) as u8;
        out[5 * i + 3] = (((c2 >> 4) & 0x3f) | ((c3 & 0x03) << 6)) as u8;
        out[5 * i + 4] = ((c3 >> 2) & 0xff) as u8;
    }
    out
}

fn decode_u10(bytes: &[u8]) -> Poly {
    let mut f = [0i32; N];
    for i in 0..64 {
        let b0 = bytes[5 * i] as u32;
        let b1 = bytes[5 * i + 1] as u32;
        let b2 = bytes[5 * i + 2] as u32;
        let b3 = bytes[5 * i + 3] as u32;
        let b4 = bytes[5 * i + 4] as u32;
        let c0 = b0 | ((b1 & 0x03) << 8);
        let c1 = (b1 >> 2) | ((b2 & 0x0f) << 6);
        let c2 = (b2 >> 4) | ((b3 & 0x3f) << 4);
        let c3 = (b3 >> 6) | (b4 << 2);
        f[4 * i] = decompress(c0, 10);
        f[4 * i + 1] = decompress(c1, 10);
        f[4 * i + 2] = decompress(c2, 10);
        f[4 * i + 3] = decompress(c3, 10);
    }
    f
}

fn encode_v4(f: &Poly) -> [u8; 128] {
    let mut out = [0u8; 128];
    for i in 0..128 {
        let c0 = compress(f[2 * i], 4);
        let c1 = compress(f[2 * i + 1], 4);
        out[i] = (c0 | (c1 << 4)) as u8;
    }
    out
}

fn decode_v4(bytes: &[u8]) -> Poly {
    let mut f = [0i32; N];
    for i in 0..128 {
        let b = bytes[i] as u32;
        f[2 * i] = decompress(b & 0x0f, 4);
        f[2 * i + 1] = decompress(b >> 4, 4);
    }
    f
}

fn decode_msg(m: &[u8; 32]) -> Poly {
    let mut f = [0i32; N];
    for i in 0..256 {
        let bit = ((m[i / 8] >> (i % 8)) & 1) as u32;
        f[i] = decompress(bit, 1);
    }
    f
}

fn encode_msg(f: &Poly) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..256 {
        let bit = compress(f[i], 1) as u8;
        out[i / 8] |= bit << (i % 8);
    }
    out
}

fn kpke_keygen(d: &[u8; 32]) -> ([u8; EK_BYTES], [u8; 1152]) {
    let mut g = sha3_512(&[d, &[K as u8]]);
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g[0..32]);
    sigma.copy_from_slice(&g[32..64]);
    zeroize_bytes(&mut g);

    let mut a_hat = [[[0i32; N]; K]; K];
    for (i, row) in a_hat.iter_mut().enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            *cell = sample_ntt(&rho, j as u8, i as u8);
        }
    }

    let mut s_hat = [[0i32; N]; K];
    let mut e_hat = [[0i32; N]; K];
    let mut nonce = 0u8;
    for s in &mut s_hat {
        *s = sample_poly_cbd2(&sigma, nonce);
        ntt(s);
        nonce += 1;
    }
    for e in &mut e_hat {
        *e = sample_poly_cbd2(&sigma, nonce);
        ntt(e);
        nonce += 1;
    }
    zeroize_bytes(&mut sigma);

    let mut t_hat = [[0i32; N]; K];
    for i in 0..K {
        let mut acc = e_hat[i];
        for j in 0..K {
            let prod = multiply_ntts(&a_hat[i][j], &s_hat[j]);
            acc = poly_add(&acc, &prod);
        }
        t_hat[i] = acc;
    }

    let mut ek_pke = [0u8; EK_BYTES];
    let mut dk_pke = [0u8; 1152];
    for i in 0..K {
        ek_pke[i * 384..(i + 1) * 384].copy_from_slice(&byte_encode_12(&t_hat[i]));
        dk_pke[i * 384..(i + 1) * 384].copy_from_slice(&byte_encode_12(&s_hat[i]));
    }
    ek_pke[1152..1184].copy_from_slice(&rho);
    (ek_pke, dk_pke)
}

fn kpke_encrypt(ek_pke: &[u8; EK_BYTES], m: &[u8; 32], r_seed: &[u8; 32]) -> [u8; CT_BYTES] {
    let mut t_hat = [[0i32; N]; K];
    for i in 0..K {
        t_hat[i] = byte_decode_12(&ek_pke[i * 384..(i + 1) * 384]);
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek_pke[1152..1184]);

    let mut a_hat = [[[0i32; N]; K]; K];
    for (i, row) in a_hat.iter_mut().enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            *cell = sample_ntt(&rho, j as u8, i as u8);
        }
    }

    let mut y_hat = [[0i32; N]; K];
    let mut e1 = [[0i32; N]; K];
    let mut nonce = 0u8;
    for y in &mut y_hat {
        *y = sample_poly_cbd2(r_seed, nonce);
        ntt(y);
        nonce += 1;
    }
    for e in &mut e1 {
        *e = sample_poly_cbd2(r_seed, nonce);
        nonce += 1;
    }
    let e2 = sample_poly_cbd2(r_seed, nonce);

    // u = INTT(A^T * y_hat) + e1
    let mut u = [[0i32; N]; K];
    for i in 0..K {
        let mut acc = [0i32; N];
        for j in 0..K {
            let prod = multiply_ntts(&a_hat[j][i], &y_hat[j]);
            acc = poly_add(&acc, &prod);
        }
        intt(&mut acc);
        u[i] = poly_add(&acc, &e1[i]);
    }

    // v = INTT(t_hat^T * y_hat) + e2 + Decompress_1(m)
    let mut v_acc = [0i32; N];
    for i in 0..K {
        let prod = multiply_ntts(&t_hat[i], &y_hat[i]);
        v_acc = poly_add(&v_acc, &prod);
    }
    intt(&mut v_acc);
    let mu = decode_msg(m);
    let v = poly_add(&poly_add(&v_acc, &e2), &mu);

    let mut ct = [0u8; CT_BYTES];
    for i in 0..K {
        ct[i * 320..(i + 1) * 320].copy_from_slice(&encode_u10(&u[i]));
    }
    ct[960..1088].copy_from_slice(&encode_v4(&v));
    ct
}

fn kpke_decrypt(dk_pke: &[u8], ct: &[u8; CT_BYTES]) -> [u8; 32] {
    let mut u = [[0i32; N]; K];
    let mut s_hat = [[0i32; N]; K];
    for i in 0..K {
        u[i] = decode_u10(&ct[i * 320..(i + 1) * 320]);
        ntt(&mut u[i]);
        s_hat[i] = byte_decode_12(&dk_pke[i * 384..(i + 1) * 384]);
    }
    let v = decode_v4(&ct[960..1088]);

    let mut su = [0i32; N];
    for i in 0..K {
        let prod = multiply_ntts(&s_hat[i], &u[i]);
        su = poly_add(&su, &prod);
    }
    intt(&mut su);
    let w = poly_sub(&v, &su);
    encode_msg(&w)
}

/// FIPS 203 Section 7.2 Encapsulation Key Validation (modulus check < 3329).
pub fn validate_ek(ek: &[u8; EK_BYTES]) -> bool {
    for i in 0..K {
        let poly = byte_decode_12(&ek[i * 384..(i + 1) * 384]);
        for &c in &poly {
            if !(0..Q).contains(&c) {
                return false;
            }
        }
    }
    true
}

/// FIPS 203 Section 7.3 Decapsulation Key Validation:
/// verifies `dk_pke` coefficients < 3329, embedded `ek` modulus check, and `H(ek) == dk[2336..2368]`.
pub fn validate_dk(dk: &[u8; DK_BYTES]) -> bool {
    for i in 0..K {
        let poly = byte_decode_12(&dk[i * 384..(i + 1) * 384]);
        for &c in &poly {
            if !(0..Q).contains(&c) {
                return false;
            }
        }
    }
    let ek: &[u8; EK_BYTES] = dk[1152..2336].try_into().unwrap();
    if !validate_ek(ek) {
        return false;
    }
    let expected_h = sha3_256(&[ek]);
    ct_eq(&expected_h, &dk[2336..2368])
}

/// FIPS 203 Algorithm 16: ML-KEM.KeyGen_internal(d, z)
pub fn keygen_internal(d: &[u8; 32], z: &[u8; 32]) -> ([u8; EK_BYTES], [u8; DK_BYTES]) {
    let (ek, mut dk_pke) = kpke_keygen(d);
    let h_ek = sha3_256(&[&ek]);
    let mut dk = [0u8; DK_BYTES];
    dk[0..1152].copy_from_slice(&dk_pke);
    dk[1152..2336].copy_from_slice(&ek);
    dk[2336..2368].copy_from_slice(&h_ek);
    dk[2368..2400].copy_from_slice(z);
    zeroize_bytes(&mut dk_pke);
    (ek, dk)
}

/// FIPS 203 Algorithm 19: ML-KEM.KeyGen()
pub fn keygen() -> Result<([u8; EK_BYTES], [u8; DK_BYTES]), &'static str> {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    fill_os_random(&mut d)?;
    fill_os_random(&mut z)?;
    let pair = keygen_internal(&d, &z);
    zeroize_bytes(&mut d);
    zeroize_bytes(&mut z);
    Ok(pair)
}

/// FIPS 203 Algorithm 17: ML-KEM.Encaps_internal(ek, m)
pub fn encaps_internal(ek: &[u8; EK_BYTES], m: &[u8; 32]) -> Result<([u8; CT_BYTES], [u8; SS_BYTES]), &'static str> {
    if !validate_ek(ek) {
        return Err("invalid ML-KEM-768 encapsulation key (coeff >= 3329)");
    }
    let h_ek = sha3_256(&[ek]);
    let mut g = sha3_512(&[m, &h_ek]);
    let mut ss = [0u8; SS_BYTES];
    let mut r = [0u8; 32];
    ss.copy_from_slice(&g[0..32]);
    r.copy_from_slice(&g[32..64]);
    let ct = kpke_encrypt(ek, m, &r);
    zeroize_bytes(&mut g);
    zeroize_bytes(&mut r);
    Ok((ct, ss))
}

/// FIPS 203 Algorithm 20: ML-KEM.Encaps(ek)
pub fn encaps(ek: &[u8; EK_BYTES]) -> Result<([u8; CT_BYTES], [u8; SS_BYTES]), &'static str> {
    let mut m = [0u8; 32];
    fill_os_random(&mut m)?;
    let res = encaps_internal(ek, &m);
    zeroize_bytes(&mut m);
    res
}

/// FIPS 203 Algorithm 18 / 21: ML-KEM.Decaps(dk, c) with branchless constant-time implicit rejection.
pub fn decaps(dk: &[u8; DK_BYTES], ct: &[u8; CT_BYTES]) -> [u8; SS_BYTES] {
    let dk_pke = &dk[0..1152];
    let ek: &[u8; EK_BYTES] = dk[1152..2336].try_into().unwrap();
    let h_ek = &dk[2336..2368];
    let z = &dk[2368..2400];

    let mut m_prime = kpke_decrypt(dk_pke, ct);
    let mut g = sha3_512(&[&m_prime, h_ek]);
    let mut k_prime = [0u8; SS_BYTES];
    let mut r_prime = [0u8; 32];
    k_prime.copy_from_slice(&g[0..32]);
    r_prime.copy_from_slice(&g[32..64]);

    let mut k_bar = [0u8; SS_BYTES];
    shake256_into(&[z, ct], &mut k_bar);

    let ct_prime = kpke_encrypt(ek, &m_prime, &r_prime);
    let mask = ct_eq_mask(ct, &ct_prime);

    let mut ss = [0u8; SS_BYTES];
    for i in 0..SS_BYTES {
        ss[i] = (k_prime[i] & mask) | (k_bar[i] & !mask);
    }

    zeroize_bytes(&mut m_prime);
    zeroize_bytes(&mut g);
    zeroize_bytes(&mut k_prime);
    zeroize_bytes(&mut r_prime);
    zeroize_bytes(&mut k_bar);
    ss
}

/// Wrap raw 1,184-byte ML-KEM-768 EK into a 1,206-byte X.509 SPKI DER for OpenSSL 3.6.5 interop.
pub fn ek_to_spki_der(ek: &[u8; EK_BYTES]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MLKEM768_SPKI_PREFIX.len() + EK_BYTES);
    out.extend_from_slice(&MLKEM768_SPKI_PREFIX);
    out.extend_from_slice(ek);
    out
}

/// Extract raw 1,184-byte ML-KEM-768 EK from a 1,206-byte OpenSSL 3.6.5 SPKI DER.
pub fn ek_from_spki_der(der: &[u8]) -> Result<[u8; EK_BYTES], &'static str> {
    if der.len() != MLKEM768_SPKI_PREFIX.len() + EK_BYTES || !der.starts_with(&MLKEM768_SPKI_PREFIX) {
        return Err("invalid ML-KEM-768 SPKI DER");
    }
    let mut ek = [0u8; EK_BYTES];
    ek.copy_from_slice(&der[MLKEM768_SPKI_PREFIX.len()..]);
    if !validate_ek(&ek) {
        return Err("invalid ML-KEM-768 coefficients in SPKI DER");
    }
    Ok(ek)
}
