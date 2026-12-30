//! Exact RFC 8439 ChaCha20-Poly1305 AEAD & OS Entropy / Deterministic CSPRNG.
//! Zero external crates, 100% safe Rust.

use std::fs::File;
use std::io::Read;

use crate::keccak::{ct_eq, shake256_into, zeroize_bytes};

#[inline]
fn quarter_round(st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    st[a] = st[a].wrapping_add(st[b]);
    st[d] ^= st[a];
    st[d] = st[d].rotate_left(16);
    st[c] = st[c].wrapping_add(st[d]);
    st[b] ^= st[c];
    st[b] = st[b].rotate_left(12);
    st[a] = st[a].wrapping_add(st[b]);
    st[d] ^= st[a];
    st[d] = st[d].rotate_left(8);
    st[c] = st[c].wrapping_add(st[d]);
    st[b] ^= st[c];
    st[b] = st[b].rotate_left(7);
}

pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let initial = state;
    for _ in 0..10 {
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);
        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = state[i].wrapping_add(initial[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let blocks = data.len().div_ceil(64);
    let max_blocks = (u32::MAX as usize).saturating_sub(counter as usize).saturating_add(1);
    assert!(blocks <= max_blocks, "ChaCha20 32-bit block counter overflow");

    let mut out = vec![0u8; data.len()];
    let mut ctr = counter;
    let (in_chunks, in_rem) = data.as_chunks::<64>();
    let (out_chunks, out_rem) = out.as_chunks_mut::<64>();
    for (ci, co) in in_chunks.iter().zip(out_chunks.iter_mut()) {
        let ks = chacha20_block(key, ctr, nonce);
        ctr = ctr.wrapping_add(1);
        for i in 0..64 {
            co[i] = ci[i] ^ ks[i];
        }
    }
    if !in_rem.is_empty() {
        let ks = chacha20_block(key, ctr, nonce);
        for (o, (&b, &k)) in out_rem.iter_mut().zip(in_rem.iter().zip(ks.iter())) {
            *o = b ^ k;
        }
    }
    out
}

/// Zero-allocation streaming RFC 8439 Poly1305 MAC using 26-bit limb arithmetic (mod 2^130 - 5).
struct Poly1305 {
    r0: u64,
    r1: u64,
    r2: u64,
    r3: u64,
    r4: u64,
    s1: u64,
    s2: u64,
    s3: u64,
    s4: u64,
    h0: u64,
    h1: u64,
    h2: u64,
    h3: u64,
    h4: u64,
    pad: [u32; 4],
}

impl Poly1305 {
    fn new(otk: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&otk[0..16]);
        r_bytes[3] &= 15;
        r_bytes[7] &= 15;
        r_bytes[11] &= 15;
        r_bytes[15] &= 15;
        r_bytes[4] &= 252;
        r_bytes[8] &= 252;
        r_bytes[12] &= 252;

        let t0 = u32::from_le_bytes(r_bytes[0..4].try_into().unwrap()) as u64;
        let t1 = u32::from_le_bytes(r_bytes[4..8].try_into().unwrap()) as u64;
        let t2 = u32::from_le_bytes(r_bytes[8..12].try_into().unwrap()) as u64;
        let t3 = u32::from_le_bytes(r_bytes[12..16].try_into().unwrap()) as u64;

        let r0 = t0 & 0x03ff_ffff;
        let r1 = ((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff;
        let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff;
        let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff;
        let r4 = t3 >> 8;

        let pad = [
            u32::from_le_bytes(otk[16..20].try_into().unwrap()),
            u32::from_le_bytes(otk[20..24].try_into().unwrap()),
            u32::from_le_bytes(otk[24..28].try_into().unwrap()),
            u32::from_le_bytes(otk[28..32].try_into().unwrap()),
        ];

        Self {
            r0,
            r1,
            r2,
            r3,
            r4,
            s1: r1 * 5,
            s2: r2 * 5,
            s3: r3 * 5,
            s4: r4 * 5,
            h0: 0,
            h1: 0,
            h2: 0,
            h3: 0,
            h4: 0,
            pad,
        }
    }

    #[inline]
    fn process_block(&mut self, block: &[u8; 17]) {
        let b0 = u32::from_le_bytes(block[0..4].try_into().unwrap()) as u64;
        let b1 = u32::from_le_bytes(block[4..8].try_into().unwrap()) as u64;
        let b2 = u32::from_le_bytes(block[8..12].try_into().unwrap()) as u64;
        let b3 = u32::from_le_bytes(block[12..16].try_into().unwrap()) as u64;
        let b4 = block[16] as u64;

        let h0 = self.h0 + (b0 & 0x03ff_ffff);
        let h1 = self.h1 + (((b0 >> 26) | (b1 << 6)) & 0x03ff_ffff);
        let h2 = self.h2 + (((b1 >> 20) | (b2 << 12)) & 0x03ff_ffff);
        let h3 = self.h3 + (((b2 >> 14) | (b3 << 18)) & 0x03ff_ffff);
        let h4 = self.h4 + ((b3 >> 8) | (b4 << 24));

        let d0 = h0 * self.r0 + h1 * self.s4 + h2 * self.s3 + h3 * self.s2 + h4 * self.s1;
        let mut d1 = h0 * self.r1 + h1 * self.r0 + h2 * self.s4 + h3 * self.s3 + h4 * self.s2;
        let mut d2 = h0 * self.r2 + h1 * self.r1 + h2 * self.r0 + h3 * self.s4 + h4 * self.s3;
        let mut d3 = h0 * self.r3 + h1 * self.r2 + h2 * self.r1 + h3 * self.r0 + h4 * self.s4;
        let mut d4 = h0 * self.r4 + h1 * self.r3 + h2 * self.r2 + h3 * self.r1 + h4 * self.r0;

        let mut c = d0 >> 26;
        let mut nh0 = d0 & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        let mut nh1 = d1 & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        let nh2 = d2 & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        let nh3 = d3 & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        let nh4 = d4 & 0x03ff_ffff;
        nh0 += c * 5;
        c = nh0 >> 26;
        nh0 &= 0x03ff_ffff;
        nh1 += c;

        self.h0 = nh0;
        self.h1 = nh1;
        self.h2 = nh2;
        self.h3 = nh3;
        self.h4 = nh4;
    }

    #[inline]
    fn update_full_block(&mut self, chunk16: &[u8]) {
        let mut block = [0u8; 17];
        block[..16].copy_from_slice(chunk16);
        block[16] = 1;
        self.process_block(&block);
    }

    /// Feed `data` padded with zero bytes to the next 16-byte boundary (RFC 8439 Section 2.8).
    fn update_padded16(&mut self, data: &[u8]) {
        let (chunks, rem) = data.as_chunks::<16>();
        for chunk in chunks {
            self.update_full_block(chunk);
        }
        if !rem.is_empty() {
            let mut block = [0u8; 17];
            block[..rem.len()].copy_from_slice(rem);
            block[16] = 1;
            self.process_block(&block);
        }
    }

    fn finalize(self) -> [u8; 16] {
        let (mut h0, mut h1, mut h2, mut h3, mut h4) = (self.h0, self.h1, self.h2, self.h3, self.h4);

        // Final carry propagation and conditional subtraction of p = 2^130 - 5
        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 63).wrapping_sub(1);
        let nmask = !mask;
        h0 = (h0 & nmask) | (g0 & mask);
        h1 = (h1 & nmask) | (g1 & mask);
        h2 = (h2 & nmask) | (g2 & mask);
        h3 = (h3 & nmask) | (g3 & mask);
        h4 = (h4 & nmask) | (g4 & mask);

        let f0 = ((h0) | (h1 << 26)) as u32 as u64 + self.pad[0] as u64;
        let f1 = (((h1 >> 6) | (h2 << 20)) as u32 as u64) + self.pad[1] as u64 + (f0 >> 32);
        let f2 = (((h2 >> 12) | (h3 << 14)) as u32 as u64) + self.pad[2] as u64 + (f1 >> 32);
        let f3 = (((h3 >> 18) | (h4 << 8)) as u32 as u64) + self.pad[3] as u64 + (f2 >> 32);

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
        tag
    }
}

/// Exact RFC 8439 Poly1305 MAC using 26-bit limb arithmetic (mod 2^130 - 5).
pub fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(otk);
    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;
        mac.process_block(&block);
    }
    mac.finalize()
}

fn poly1305_aead_tag(otk: &[u8; 32], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(otk);
    mac.update_padded16(aad);
    mac.update_padded16(ct);
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    mac.update_full_block(&lens);
    mac.finalize()
}

pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[0..32]);
    let ct = chacha20_xor(key, 1, nonce, plaintext);
    let tag = poly1305_aead_tag(&otk, aad, &ct);
    zeroize_bytes(&mut block0);
    zeroize_bytes(&mut otk);
    (ct, tag)
}

pub fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, &'static str> {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[0..32]);
    let expected = poly1305_aead_tag(&otk, aad, ciphertext);
    zeroize_bytes(&mut block0);
    zeroize_bytes(&mut otk);
    if !ct_eq(&expected, tag) {
        return Err("RFC 8439 ChaCha20-Poly1305 authentication tag mismatch");
    }
    Ok(chacha20_xor(key, 1, nonce, ciphertext))
}

/// Read cryptographically secure random bytes from Linux `/dev/urandom`.
pub fn fill_os_random(out: &mut [u8]) -> Result<(), &'static str> {
    let mut f = File::open("/dev/urandom").map_err(|_| "failed to open /dev/urandom")?;
    f.read_exact(out).map_err(|_| "failed to read /dev/urandom")
}

/// Derive a 32-byte symmetric key from ML-KEM shared secret + context via SHAKE256 KDF.
pub fn derive_vault_key(shared_secret: &[u8; 32], domain: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    shake256_into(&[b"VANGUARD-PQ-KDF-V1:", domain, salt, shared_secret], &mut key);
    key
}
