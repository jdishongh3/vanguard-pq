//! Exact NIST FIPS 202 (Keccak-f[1600]: SHA3-256, SHA3-512, SHAKE128, SHAKE256)
//! and NIST FIPS 180-4 (SHA-256 + HMAC-SHA256) — zero external dependencies.

const RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808A, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808B, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008A, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000A,
    0x0000_0000_8000_808B, 0x8000_0000_0000_008B, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800A, 0x8000_0000_8000_000A,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

#[inline]
pub fn keccak_f1600(st: &mut [u64; 25]) {
    let [mut a0, mut a1, mut a2, mut a3, mut a4, mut a5, mut a6, mut a7, mut a8, mut a9, mut a10, mut a11, mut a12, mut a13, mut a14, mut a15, mut a16, mut a17, mut a18, mut a19, mut a20, mut a21, mut a22, mut a23, mut a24] =
        *st;

    for &rc in &RC {
        // Theta
        let c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
        let c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
        let c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
        let c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
        let c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;

        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);

        a0 ^= d0; a5 ^= d0; a10 ^= d0; a15 ^= d0; a20 ^= d0;
        a1 ^= d1; a6 ^= d1; a11 ^= d1; a16 ^= d1; a21 ^= d1;
        a2 ^= d2; a7 ^= d2; a12 ^= d2; a17 ^= d2; a22 ^= d2;
        a3 ^= d3; a8 ^= d3; a13 ^= d3; a18 ^= d3; a23 ^= d3;
        a4 ^= d4; a9 ^= d4; a14 ^= d4; a19 ^= d4; a24 ^= d4;

        // Rho + Pi (register-resident, compile-time rotate immediates)
        let b00 = a0;
        let b01 = a6.rotate_left(44);
        let b02 = a12.rotate_left(43);
        let b03 = a18.rotate_left(21);
        let b04 = a24.rotate_left(14);
        let b05 = a3.rotate_left(28);
        let b06 = a9.rotate_left(20);
        let b07 = a10.rotate_left(3);
        let b08 = a16.rotate_left(45);
        let b09 = a22.rotate_left(61);
        let b10 = a1.rotate_left(1);
        let b11 = a7.rotate_left(6);
        let b12 = a13.rotate_left(25);
        let b13 = a19.rotate_left(8);
        let b14 = a20.rotate_left(18);
        let b15 = a4.rotate_left(27);
        let b16 = a5.rotate_left(36);
        let b17 = a11.rotate_left(10);
        let b18 = a17.rotate_left(15);
        let b19 = a23.rotate_left(56);
        let b20 = a2.rotate_left(62);
        let b21 = a8.rotate_left(55);
        let b22 = a14.rotate_left(39);
        let b23 = a15.rotate_left(41);
        let b24 = a21.rotate_left(2);

        // Chi + Iota
        a0 = (b00 ^ ((!b01) & b02)) ^ rc;
        a1 = b01 ^ ((!b02) & b03);
        a2 = b02 ^ ((!b03) & b04);
        a3 = b03 ^ ((!b04) & b00);
        a4 = b04 ^ ((!b00) & b01);

        a5 = b05 ^ ((!b06) & b07);
        a6 = b06 ^ ((!b07) & b08);
        a7 = b07 ^ ((!b08) & b09);
        a8 = b08 ^ ((!b09) & b05);
        a9 = b09 ^ ((!b05) & b06);

        a10 = b10 ^ ((!b11) & b12);
        a11 = b11 ^ ((!b12) & b13);
        a12 = b12 ^ ((!b13) & b14);
        a13 = b13 ^ ((!b14) & b10);
        a14 = b14 ^ ((!b10) & b11);

        a15 = b15 ^ ((!b16) & b17);
        a16 = b16 ^ ((!b17) & b18);
        a17 = b17 ^ ((!b18) & b19);
        a18 = b18 ^ ((!b19) & b15);
        a19 = b19 ^ ((!b15) & b16);

        a20 = b20 ^ ((!b21) & b22);
        a21 = b21 ^ ((!b22) & b23);
        a22 = b22 ^ ((!b23) & b24);
        a23 = b23 ^ ((!b24) & b20);
        a24 = b24 ^ ((!b20) & b21);
    }

    *st = [
        a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19,
        a20, a21, a22, a23, a24,
    ];
}

/// Streaming Keccak sponge for SHA3-256, SHA3-512, SHAKE128, and SHAKE256.
#[derive(Clone)]
pub struct Sponge {
    state: [u64; 25],
    buf: [u8; 200],
    pos: usize,
    rate: usize,
    domain: u8,
    squeezing: bool,
}

impl Sponge {
    pub fn shake128() -> Self {
        Self::new(168, 0x1F)
    }

    pub fn shake256() -> Self {
        Self::new(136, 0x1F)
    }

    pub fn sha3_256() -> Self {
        Self::new(136, 0x06)
    }

    pub fn sha3_512() -> Self {
        Self::new(72, 0x06)
    }

    #[inline]
    fn new(rate: usize, domain: u8) -> Self {
        Self {
            state: [0u64; 25],
            buf: [0u8; 200],
            pos: 0,
            rate,
            domain,
            squeezing: false,
        }
    }

    #[inline]
    fn xor_block(&mut self) {
        let lanes = self.rate / 8;
        for i in 0..lanes {
            let w = u64::from_le_bytes(self.buf[i * 8..i * 8 + 8].try_into().unwrap());
            self.state[i] ^= w;
        }
        keccak_f1600(&mut self.state);
    }

    #[inline]
    fn extract_block(&mut self) {
        let lanes = self.rate / 8;
        for i in 0..lanes {
            self.buf[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_le_bytes());
        }
    }

    #[inline]
    pub fn absorb(&mut self, mut data: &[u8]) {
        debug_assert!(!self.squeezing);
        while !data.is_empty() {
            let take = (self.rate - self.pos).min(data.len());
            self.buf[self.pos..self.pos + take].copy_from_slice(&data[..take]);
            self.pos += take;
            data = &data[take..];
            if self.pos == self.rate {
                self.xor_block();
                self.pos = 0;
            }
        }
    }

    #[inline]
    pub fn finalize_absorb(&mut self) {
        if self.squeezing {
            return;
        }
        for b in &mut self.buf[self.pos..self.rate] {
            *b = 0;
        }
        self.buf[self.pos] ^= self.domain;
        self.buf[self.rate - 1] ^= 0x80;
        self.xor_block();
        self.extract_block();
        self.pos = 0;
        self.squeezing = true;
    }

    #[inline]
    pub fn squeeze(&mut self, mut out: &mut [u8]) {
        if !self.squeezing {
            self.finalize_absorb();
        }
        while !out.is_empty() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.extract_block();
                self.pos = 0;
            }
            let take = (self.rate - self.pos).min(out.len());
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            out = &mut out[take..];
        }
    }
}

pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut sp = Sponge::sha3_256();
    for p in parts {
        sp.absorb(p);
    }
    let mut out = [0u8; 32];
    sp.squeeze(&mut out);
    out
}

pub fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut sp = Sponge::sha3_512();
    for p in parts {
        sp.absorb(p);
    }
    let mut out = [0u8; 64];
    sp.squeeze(&mut out);
    out
}

pub fn shake256_into(parts: &[&[u8]], out: &mut [u8]) {
    let mut sp = Sponge::shake256();
    for p in parts {
        sp.absorb(p);
    }
    sp.squeeze(out);
}

pub fn shake256_vec(parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    shake256_into(parts, &mut out);
    out
}

/// Direct-lane single-block SHAKE256 -> 16B for exact 64-byte inputs (16B + 32B + 16B: SLH-DSA F & PRF).
#[inline]
pub fn shake256_64_16(a: &[u8; 16], b: &[u8; 32], c: &[u8; 16]) -> [u8; 16] {
    let mut state = [0u64; 25];
    state[0] = u64::from_le_bytes(a[0..8].try_into().unwrap());
    state[1] = u64::from_le_bytes(a[8..16].try_into().unwrap());
    state[2] = u64::from_le_bytes(b[0..8].try_into().unwrap());
    state[3] = u64::from_le_bytes(b[8..16].try_into().unwrap());
    state[4] = u64::from_le_bytes(b[16..24].try_into().unwrap());
    state[5] = u64::from_le_bytes(b[24..32].try_into().unwrap());
    state[6] = u64::from_le_bytes(c[0..8].try_into().unwrap());
    state[7] = u64::from_le_bytes(c[8..16].try_into().unwrap());
    state[8] = 0x1F;
    state[16] = 0x8000_0000_0000_0000;
    keccak_f1600(&mut state);

    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&state[0].to_le_bytes());
    out[8..16].copy_from_slice(&state[1].to_le_bytes());
    out
}

/// Direct-lane single-block SHAKE256 -> 16B for exact 80-byte inputs (16B + 32B + 16B + 16B: SLH-DSA H).
#[inline]
pub fn shake256_80_16(a: &[u8; 16], b: &[u8; 32], c: &[u8; 16], d: &[u8; 16]) -> [u8; 16] {
    let mut state = [0u64; 25];
    state[0] = u64::from_le_bytes(a[0..8].try_into().unwrap());
    state[1] = u64::from_le_bytes(a[8..16].try_into().unwrap());
    state[2] = u64::from_le_bytes(b[0..8].try_into().unwrap());
    state[3] = u64::from_le_bytes(b[8..16].try_into().unwrap());
    state[4] = u64::from_le_bytes(b[16..24].try_into().unwrap());
    state[5] = u64::from_le_bytes(b[24..32].try_into().unwrap());
    state[6] = u64::from_le_bytes(c[0..8].try_into().unwrap());
    state[7] = u64::from_le_bytes(c[8..16].try_into().unwrap());
    state[8] = u64::from_le_bytes(d[0..8].try_into().unwrap());
    state[9] = u64::from_le_bytes(d[8..16].try_into().unwrap());
    state[10] = 0x1F;
    state[16] = 0x8000_0000_0000_0000;
    keccak_f1600(&mut state);

    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&state[0].to_le_bytes());
    out[8..16].copy_from_slice(&state[1].to_le_bytes());
    out
}

/// Fast single-block SHAKE256 -> 16-byte digest for short inputs (< 136 bytes).
/// Avoids extracting the full 136-byte rate block when only 16 bytes are needed (SLH-DSA hot loop).
#[inline]
pub fn shake256_short_16(parts: &[&[u8]]) -> [u8; 16] {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    if total >= 136 {
        let mut out = [0u8; 16];
        shake256_into(parts, &mut out);
        return out;
    }
    let mut buf = [0u8; 136];
    let mut pos = 0usize;
    for p in parts {
        buf[pos..pos + p.len()].copy_from_slice(p);
        pos += p.len();
    }
    buf[pos] ^= 0x1F;
    buf[135] ^= 0x80;

    let mut state = [0u64; 25];
    for i in 0..17 {
        state[i] = u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap());
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&state[0].to_le_bytes());
    out[8..16].copy_from_slice(&state[1].to_le_bytes());
    out
}

// =============================================================================
// NIST FIPS 180-4 SHA-256 (for ledger chaining & compliance fingerprints)
// =============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, &word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Constant-time equality mask: returns `0xff` if slices match, `0x00` otherwise.
/// Uses pure bitwise arithmetic with `black_box` to avoid secret-dependent branches.
#[inline]
pub fn ct_eq_mask(a: &[u8], b: &[u8]) -> u8 {
    if a.len() != b.len() {
        return 0x00;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    let diff = std::hint::black_box(diff);
    ((diff as u16).wrapping_sub(1) >> 8) as u8
}

#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    ct_eq_mask(a, b) == 0xff
}

/// Safe best-effort secret scrubbing with optimization barrier and compiler fence.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}
