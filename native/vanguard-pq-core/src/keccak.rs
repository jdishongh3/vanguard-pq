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

const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

const PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

#[inline]
pub fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                st[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[PI[i]] = st[i].rotate_left(RHO[i]);
        }
        for y in 0..5 {
            let row = 5 * y;
            let b0 = b[row];
            let b1 = b[row + 1];
            let b2 = b[row + 2];
            let b3 = b[row + 3];
            let b4 = b[row + 4];
            st[row] = b0 ^ ((!b1) & b2);
            st[row + 1] = b1 ^ ((!b2) & b3);
            st[row + 2] = b2 ^ ((!b3) & b4);
            st[row + 3] = b3 ^ ((!b4) & b0);
            st[row + 4] = b4 ^ ((!b0) & b1);
        }
        st[0] ^= rc;
    }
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

    fn xor_block(&mut self) {
        let lanes = self.rate / 8;
        for i in 0..lanes {
            let w = u64::from_le_bytes(self.buf[i * 8..i * 8 + 8].try_into().unwrap());
            self.state[i] ^= w;
        }
        keccak_f1600(&mut self.state);
    }

    fn extract_block(&mut self) {
        let lanes = self.rate / 8;
        for i in 0..lanes {
            self.buf[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_le_bytes());
        }
    }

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

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
