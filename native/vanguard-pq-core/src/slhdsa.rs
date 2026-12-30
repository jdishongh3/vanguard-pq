//! Exact NIST FIPS 205 `SLH-DSA-SHAKE-128f` (Stateless Hash-Based Digital Signature Standard).
//!
//! Bit-exact interoperable with OpenSSL 3.6.5 (`SLH-DSA-SHAKE-128f`, OID 2.16.840.1.101.3.4.3.27):
//!   - Parameters (FIPS 205 Table 2): `n=16, h=66, d=22, h'=3, a=6, k=33, lg_w=4 (w=16), len=35, m=34`
//!   - Public Key  (PK):  32 bytes (`PK.seed || PK.root`; 50 bytes with SPKI DER)
//!   - Secret Key  (SK):  64 bytes (`SK.seed || SK.prf || PK.seed || PK.root`; 84 bytes PKCS#8 DER)
//!   - Signature  (SIG): 17,088 bytes (`R(16) || SIG_FORS(3696) || SIG_HT(13376)`)
//!   - Security: 128-bit post-quantum stateless hash-based signature (zero lattice assumptions!).

use crate::aead::fill_os_random;
use crate::keccak::{ct_eq, shake256_64_16, shake256_80_16, shake256_vec, zeroize_bytes, Sponge};

pub const N: usize = 16;
pub const H_TOTAL: usize = 66;
pub const D: usize = 22;
pub const H_PRIME: usize = 3; // H_TOTAL / D
pub const A: usize = 6;       // FORS tree height
pub const K_FORS: usize = 33; // number of FORS trees
pub const W: usize = 16;      // Winternitz parameter (lg_w = 4)
pub const LEN1: usize = 32;   // 2 * N
pub const LEN2: usize = 3;
pub const LEN: usize = 35;    // LEN1 + LEN2
pub const M_DIGEST: usize = 34; // ceil(33*6/8)=25 + ceil((66-3)/8)=8 + ceil(3/8)=1

pub const PK_BYTES: usize = 32;
pub const SK_BYTES: usize = 64;
pub const SIG_BYTES: usize = 17_088;

/// OpenSSL 3.6.5 SPKI DER header (18 bytes) for SLH-DSA-SHAKE-128f.
pub const SLHDSA_SPKI_PREFIX: [u8; 18] = [
    0x30, 0x30, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1b,
    0x03, 0x21, 0x00,
];

/// OpenSSL 3.6.5 PKCS#8 DER header (20 bytes) for SLH-DSA-SHAKE-128f.
pub const SLHDSA_PKCS8_PREFIX: [u8; 20] = [
    0x30, 0x52, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x03, 0x1b, 0x04, 0x40,
];

const ADRS_WOTS_HASH: u32 = 0;
const ADRS_WOTS_PK: u32 = 1;
const ADRS_TREE: u32 = 2;
const ADRS_FORS_TREE: u32 = 3;
const ADRS_FORS_ROOTS: u32 = 4;
const ADRS_WOTS_PRF: u32 = 5;
const ADRS_FORS_PRF: u32 = 6;

#[derive(Clone, Copy)]
struct Adrs([u8; 32]);

impl Adrs {
    fn new() -> Self {
        Self([0u8; 32])
    }

    fn set_layer(&mut self, layer: u32) {
        self.0[0..4].copy_from_slice(&layer.to_be_bytes());
    }

    fn set_tree(&mut self, tree: u64) {
        // 12-byte big-endian tree address at bytes 4..16 (top 4 bytes zero for 63-bit tree idx)
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    fn set_type_and_clear(&mut self, ty: u32) {
        self.0[16..20].copy_from_slice(&ty.to_be_bytes());
        self.0[20..32].fill(0);
    }

    fn set_keypair(&mut self, kp: u32) {
        self.0[20..24].copy_from_slice(&kp.to_be_bytes());
    }

    fn get_keypair(&self) -> u32 {
        u32::from_be_bytes(self.0[20..24].try_into().unwrap())
    }

    fn set_chain(&mut self, chain: u32) {
        self.0[24..28].copy_from_slice(&chain.to_be_bytes());
    }

    fn set_tree_height(&mut self, h: u32) {
        self.0[24..28].copy_from_slice(&h.to_be_bytes());
    }

    fn set_hash(&mut self, hash: u32) {
        self.0[28..32].copy_from_slice(&hash.to_be_bytes());
    }

    fn set_tree_index(&mut self, idx: u32) {
        self.0[28..32].copy_from_slice(&idx.to_be_bytes());
    }
}

// =============================================================================
// FIPS 205 Section 11.1 SHAKE256 Tweakable Hash Instantiations
// =============================================================================

#[inline]
fn f_hash(pk_seed: &[u8; N], adrs: &Adrs, m1: &[u8; N]) -> [u8; N] {
    shake256_64_16(pk_seed, &adrs.0, m1)
}

#[inline]
fn h_hash(pk_seed: &[u8; N], adrs: &Adrs, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    shake256_80_16(pk_seed, &adrs.0, left, right)
}

#[inline]
fn t_l_hash(pk_seed: &[u8; N], adrs: &Adrs, parts: &[[u8; N]]) -> [u8; N] {
    let mut sp = Sponge::shake256();
    sp.absorb(pk_seed);
    sp.absorb(&adrs.0);
    for p in parts {
        sp.absorb(p);
    }
    let mut out = [0u8; N];
    sp.squeeze(&mut out);
    out
}

#[inline]
fn prf(pk_seed: &[u8; N], sk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    shake256_64_16(pk_seed, &adrs.0, sk_seed)
}

fn prf_msg_parts(sk_prf: &[u8; N], opt_rand: &[u8; N], ctx: &[u8], msg_parts: &[&[u8]]) -> [u8; N] {
    let mut sp = Sponge::shake256();
    sp.absorb(sk_prf);
    sp.absorb(opt_rand);
    sp.absorb(&[0x00, ctx.len() as u8]);
    sp.absorb(ctx);
    for part in msg_parts {
        sp.absorb(part);
    }
    let mut out = [0u8; N];
    sp.squeeze(&mut out);
    out
}

fn h_msg_parts(
    r: &[u8; N],
    pk_seed: &[u8; N],
    pk_root: &[u8; N],
    ctx: &[u8],
    msg_parts: &[&[u8]],
) -> [u8; M_DIGEST] {
    let mut sp = Sponge::shake256();
    sp.absorb(r);
    sp.absorb(pk_seed);
    sp.absorb(pk_root);
    sp.absorb(&[0x00, ctx.len() as u8]);
    sp.absorb(ctx);
    for part in msg_parts {
        sp.absorb(part);
    }
    let mut out = [0u8; M_DIGEST];
    sp.squeeze(&mut out);
    out
}

// =============================================================================
// FIPS 205 Section 5: WOTS+ One-Time Signatures
// =============================================================================

fn chain(x: &[u8; N], start: u32, steps: u32, pk_seed: &[u8; N], adrs: &mut Adrs) -> [u8; N] {
    let mut tmp = *x;
    for j in start..start + steps {
        adrs.set_hash(j);
        tmp = f_hash(pk_seed, adrs, &tmp);
    }
    tmp
}

fn base_2b_4_wots(msg: &[u8; N]) -> [u32; LEN] {
    let mut out = [0u32; LEN];
    let mut csum: u32 = 0;
    for i in 0..N {
        let hi = (msg[i] >> 4) as u32;
        let lo = (msg[i] & 0x0f) as u32;
        out[2 * i] = hi;
        out[2 * i + 1] = lo;
        csum += (W as u32 - 1) - hi;
        csum += (W as u32 - 1) - lo;
    }
    // len2 = 3 base-16 digits (12 bits): big-endian nibbles of csum
    out[LEN1] = (csum >> 8) & 0x0f;
    out[LEN1 + 1] = (csum >> 4) & 0x0f;
    out[LEN1 + 2] = csum & 0x0f;
    out
}

fn wots_pk_gen(sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_keypair(adrs.get_keypair());

    let mut hash_adrs = *adrs;
    let mut tmp = [[0u8; N]; LEN];
    for (i, slot) in tmp.iter_mut().enumerate() {
        sk_adrs.set_chain(i as u32);
        let sk = prf(pk_seed, sk_seed, &sk_adrs);
        hash_adrs.set_chain(i as u32);
        *slot = chain(&sk, 0, (W - 1) as u32, pk_seed, &mut hash_adrs);
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.set_keypair(adrs.get_keypair());
    t_l_hash(pk_seed, &pk_adrs, &tmp)
}

fn wots_sign(msg: &[u8; N], sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs) -> [[u8; N]; LEN] {
    let lengths = base_2b_4_wots(msg);
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_keypair(adrs.get_keypair());

    let mut hash_adrs = *adrs;
    let mut sig = [[0u8; N]; LEN];
    for i in 0..LEN {
        sk_adrs.set_chain(i as u32);
        let sk = prf(pk_seed, sk_seed, &sk_adrs);
        hash_adrs.set_chain(i as u32);
        sig[i] = chain(&sk, 0, lengths[i], pk_seed, &mut hash_adrs);
    }
    sig
}

fn wots_pk_from_sig(sig: &[[u8; N]; LEN], msg: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    let lengths = base_2b_4_wots(msg);
    let mut hash_adrs = *adrs;
    let mut tmp = [[0u8; N]; LEN];
    for i in 0..LEN {
        hash_adrs.set_chain(i as u32);
        tmp[i] = chain(&sig[i], lengths[i], (W as u32 - 1) - lengths[i], pk_seed, &mut hash_adrs);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.set_keypair(adrs.get_keypair());
    t_l_hash(pk_seed, &pk_adrs, &tmp)
}

// =============================================================================
// FIPS 205 Section 6: XMSS Subtree (height h' = 3 -> 8 leaves!)
// =============================================================================

fn xmss_node(sk_seed: &[u8; N], idx: u32, height: u32, pk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    if height == 0 {
        let mut a = *adrs;
        a.set_type_and_clear(ADRS_WOTS_HASH);
        a.set_keypair(idx);
        return wots_pk_gen(sk_seed, pk_seed, &a);
    }
    let lnode = xmss_node(sk_seed, 2 * idx, height - 1, pk_seed, adrs);
    let rnode = xmss_node(sk_seed, 2 * idx + 1, height - 1, pk_seed, adrs);
    let mut a = *adrs;
    a.set_type_and_clear(ADRS_TREE);
    a.set_tree_height(height);
    a.set_tree_index(idx);
    h_hash(pk_seed, &a, &lnode, &rnode)
}

fn xmss_sign(
    msg: &[u8; N],
    sk_seed: &[u8; N],
    idx: u32,
    pk_seed: &[u8; N],
    adrs: &Adrs,
) -> ([[u8; N]; LEN], [[u8; N]; H_PRIME]) {
    let mut auth = [[0u8; N]; H_PRIME];
    for (j, slot) in auth.iter_mut().enumerate() {
        let k = (idx >> j) ^ 1;
        *slot = xmss_node(sk_seed, k, j as u32, pk_seed, adrs);
    }
    let mut a = *adrs;
    a.set_type_and_clear(ADRS_WOTS_HASH);
    a.set_keypair(idx);
    let sig = wots_sign(msg, sk_seed, pk_seed, &a);
    (sig, auth)
}

fn xmss_pk_from_sig(
    idx: u32,
    wots_sig: &[[u8; N]; LEN],
    auth: &[[u8; N]; H_PRIME],
    msg: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &Adrs,
) -> [u8; N] {
    let mut a = *adrs;
    a.set_type_and_clear(ADRS_WOTS_HASH);
    a.set_keypair(idx);
    let mut node = wots_pk_from_sig(wots_sig, msg, pk_seed, &a);

    a.set_type_and_clear(ADRS_TREE);
    for (k, sibling) in auth.iter().enumerate() {
        a.set_tree_height((k + 1) as u32);
        if ((idx >> k) & 1) == 0 {
            a.set_tree_index(idx >> (k + 1));
            node = h_hash(pk_seed, &a, &node, sibling);
        } else {
            a.set_tree_index(idx >> (k + 1));
            node = h_hash(pk_seed, &a, sibling, &node);
        }
    }
    node
}

// =============================================================================
// FIPS 205 Section 8: FORS Few-Time Signatures (k = 33 trees, a = 6 -> 64 leaves)
// =============================================================================

fn fors_sk_gen(sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs, idx: u32) -> [u8; N] {
    let mut a = *adrs;
    a.set_type_and_clear(ADRS_FORS_PRF);
    a.set_keypair(adrs.get_keypair());
    a.set_tree_height(0);
    a.set_tree_index(idx);
    prf(pk_seed, sk_seed, &a)
}

fn fors_node(sk_seed: &[u8; N], idx: u32, height: u32, pk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    if height == 0 {
        let sk = fors_sk_gen(sk_seed, pk_seed, adrs, idx);
        let mut a = *adrs;
        a.set_tree_height(0);
        a.set_tree_index(idx);
        return f_hash(pk_seed, &a, &sk);
    }
    let lnode = fors_node(sk_seed, 2 * idx, height - 1, pk_seed, adrs);
    let rnode = fors_node(sk_seed, 2 * idx + 1, height - 1, pk_seed, adrs);
    let mut a = *adrs;
    a.set_tree_height(height);
    a.set_tree_index(idx);
    h_hash(pk_seed, &a, &lnode, &rnode)
}

fn base_2b_fors_indices(md: &[u8]) -> [u32; K_FORS] {
    // FIPS 205 Algorithm 4: base_2^b(X, b=6, out_len=33) big-endian bit stream
    let mut out = [0u32; K_FORS];
    let mut in_idx = 0usize;
    let mut bits = 0u32;
    let mut total = 0u32;
    for slot in &mut out {
        while bits < A as u32 {
            total = (total << 8) | (md[in_idx] as u32);
            in_idx += 1;
            bits += 8;
        }
        bits -= A as u32;
        *slot = (total >> bits) & ((1u32 << A) - 1);
    }
    out
}

fn fors_sign(md: &[u8], sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs, out: &mut Vec<u8>) {
    let indices = base_2b_fors_indices(md);
    for (i, &idx) in indices.iter().enumerate() {
        let base_offset = (i as u32) << A;
        let sk = fors_sk_gen(sk_seed, pk_seed, adrs, base_offset + idx);
        out.extend_from_slice(&sk);
        for j in 0..A {
            let s = (idx >> j) ^ 1;
            let auth_node = fors_node(sk_seed, ((i as u32) << (A - j)) + s, j as u32, pk_seed, adrs);
            out.extend_from_slice(&auth_node);
        }
    }
}

fn fors_pk_from_sig(sig_fors: &[u8], md: &[u8], pk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    let indices = base_2b_fors_indices(md);
    let mut roots = [[0u8; N]; K_FORS];
    let stride = (1 + A) * N;
    for (i, &idx) in indices.iter().enumerate() {
        let base_off = i * stride;
        let sk: &[u8; N] = sig_fors[base_off..base_off + N].try_into().unwrap();
        let mut a = *adrs;
        a.set_tree_height(0);
        a.set_tree_index(((i as u32) << A) + idx);
        let mut node = f_hash(pk_seed, &a, sk);

        for j in 0..A {
            let auth_off = base_off + (1 + j) * N;
            let sibling: &[u8; N] = sig_fors[auth_off..auth_off + N].try_into().unwrap();
            a.set_tree_height((j + 1) as u32);
            a.set_tree_index(((i as u32) << (A - j - 1)) + (idx >> (j + 1)));
            if ((idx >> j) & 1) == 0 {
                node = h_hash(pk_seed, &a, &node, sibling);
            } else {
                node = h_hash(pk_seed, &a, sibling, &node);
            }
        }
        roots[i] = node;
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
    pk_adrs.set_keypair(adrs.get_keypair());
    t_l_hash(pk_seed, &pk_adrs, &roots)
}

// =============================================================================
// FIPS 205 Section 9 & 10: SLH-DSA-SHAKE-128f Pure-Mode API
// =============================================================================

/// FIPS 205 Algorithm 18: slh_keygen_internal(SK.seed, SK.prf, PK.seed)
pub fn keygen_internal(
    sk_seed: &[u8; N],
    sk_prf: &[u8; N],
    pk_seed: &[u8; N],
) -> ([u8; PK_BYTES], [u8; SK_BYTES]) {
    let mut adrs = Adrs::new();
    adrs.set_layer((D - 1) as u32);
    let pk_root = xmss_node(sk_seed, 0, H_PRIME as u32, pk_seed, &adrs);

    let mut pk = [0u8; PK_BYTES];
    pk[0..N].copy_from_slice(pk_seed);
    pk[N..2 * N].copy_from_slice(&pk_root);

    let mut sk = [0u8; SK_BYTES];
    sk[0..N].copy_from_slice(sk_seed);
    sk[N..2 * N].copy_from_slice(sk_prf);
    sk[2 * N..3 * N].copy_from_slice(pk_seed);
    sk[3 * N..4 * N].copy_from_slice(&pk_root);
    (pk, sk)
}

/// FIPS 205 Algorithm 21: slh_keygen()
pub fn keygen() -> Result<([u8; PK_BYTES], [u8; SK_BYTES]), &'static str> {
    let mut seed_buf = [0u8; 3 * N];
    fill_os_random(&mut seed_buf)?;
    let pair = {
        let sk_seed: &[u8; N] = seed_buf[0..N].try_into().unwrap();
        let sk_prf: &[u8; N] = seed_buf[N..2 * N].try_into().unwrap();
        let pk_seed: &[u8; N] = seed_buf[2 * N..3 * N].try_into().unwrap();
        keygen_internal(sk_seed, sk_prf, pk_seed)
    };
    zeroize_bytes(&mut seed_buf);
    Ok(pair)
}

fn split_digest(digest: &[u8; M_DIGEST]) -> (&[u8], u64, u32) {
    // md: first 25 bytes (ceil(33*6/8))
    // tmp_idx_tree: next 8 bytes -> mod 2^63
    // tmp_idx_leaf: last 1 byte  -> mod 2^3
    let md = &digest[0..25];
    let tree_raw = u64::from_be_bytes(digest[25..33].try_into().unwrap());
    let idx_tree = tree_raw & ((1u64 << 63) - 1);
    let idx_leaf = (digest[33] as u32) & ((1u32 << H_PRIME) - 1);
    (md, idx_tree, idx_leaf)
}

/// Streaming zero-copy Pure-Mode SLH-DSA-SHAKE-128f Sign over multipart message slices.
pub(crate) fn sign_parts(
    sk: &[u8; SK_BYTES],
    msg_parts: &[&[u8]],
    ctx: &[u8],
    deterministic: bool,
) -> Result<Vec<u8>, &'static str> {
    if ctx.len() > 255 {
        return Err("SLH-DSA context exceeds 255 bytes");
    }
    let sk_seed: &[u8; N] = sk[0..N].try_into().unwrap();
    let sk_prf: &[u8; N] = sk[N..2 * N].try_into().unwrap();
    let pk_seed: &[u8; N] = sk[2 * N..3 * N].try_into().unwrap();
    let pk_root: &[u8; N] = sk[3 * N..4 * N].try_into().unwrap();

    let mut opt_rand = *pk_seed;
    if !deterministic {
        fill_os_random(&mut opt_rand)?;
    }

    let r = prf_msg_parts(sk_prf, &opt_rand, ctx, msg_parts);
    zeroize_bytes(&mut opt_rand);
    let digest = h_msg_parts(&r, pk_seed, pk_root, ctx, msg_parts);
    let (md, mut idx_tree, mut idx_leaf) = split_digest(&digest);

    let mut sig = Vec::with_capacity(SIG_BYTES);
    sig.extend_from_slice(&r);

    // 1. FORS signature
    let mut adrs = Adrs::new();
    adrs.set_tree(idx_tree);
    adrs.set_type_and_clear(ADRS_FORS_TREE);
    adrs.set_keypair(idx_leaf);
    let fors_start = sig.len();
    fors_sign(md, sk_seed, pk_seed, &adrs, &mut sig);
    let mut root = fors_pk_from_sig(&sig[fors_start..], md, pk_seed, &adrs);

    // 2. Hypertree signature (d = 22 XMSS layers)
    for j in 0..D {
        let mut ht_adrs = Adrs::new();
        ht_adrs.set_layer(j as u32);
        ht_adrs.set_tree(idx_tree);
        let (wots_sig, auth) = xmss_sign(&root, sk_seed, idx_leaf, pk_seed, &ht_adrs);
        for s in &wots_sig {
            sig.extend_from_slice(s);
        }
        for a in &auth {
            sig.extend_from_slice(a);
        }
        if j + 1 < D {
            root = xmss_pk_from_sig(idx_leaf, &wots_sig, &auth, &root, pk_seed, &ht_adrs);
            idx_leaf = (idx_tree & ((1u64 << H_PRIME) - 1)) as u32;
            idx_tree >>= H_PRIME;
        }
    }

    debug_assert_eq!(sig.len(), SIG_BYTES);
    Ok(sig)
}

/// FIPS 205 Algorithm 19 + 22: Pure-Mode SLH-DSA-SHAKE-128f Sign.
pub fn sign(sk: &[u8; SK_BYTES], msg: &[u8], ctx: &[u8], deterministic: bool) -> Result<Vec<u8>, &'static str> {
    sign_parts(sk, &[msg], ctx, deterministic)
}

/// Streaming zero-copy Pure-Mode SLH-DSA-SHAKE-128f Verify over multipart message slices.
pub(crate) fn verify_parts(pk: &[u8; PK_BYTES], msg_parts: &[&[u8]], ctx: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SIG_BYTES || ctx.len() > 255 {
        return false;
    }
    let pk_seed: &[u8; N] = pk[0..N].try_into().unwrap();
    let pk_root: &[u8; N] = pk[N..2 * N].try_into().unwrap();
    let r: &[u8; N] = sig[0..N].try_into().unwrap();

    let digest = h_msg_parts(r, pk_seed, pk_root, ctx, msg_parts);
    let (md, mut idx_tree, mut idx_leaf) = split_digest(&digest);

    let fors_len = K_FORS * (1 + A) * N;
    let sig_fors = &sig[N..N + fors_len];

    let mut adrs = Adrs::new();
    adrs.set_tree(idx_tree);
    adrs.set_type_and_clear(ADRS_FORS_TREE);
    adrs.set_keypair(idx_leaf);
    let mut node = fors_pk_from_sig(sig_fors, md, pk_seed, &adrs);

    let mut off = N + fors_len;
    let xmss_sig_len = (LEN + H_PRIME) * N;
    for j in 0..D {
        let mut ht_adrs = Adrs::new();
        ht_adrs.set_layer(j as u32);
        ht_adrs.set_tree(idx_tree);

        let mut wots_sig = [[0u8; N]; LEN];
        for i in 0..LEN {
            wots_sig[i].copy_from_slice(&sig[off + i * N..off + (i + 1) * N]);
        }
        let mut auth = [[0u8; N]; H_PRIME];
        let auth_base = off + LEN * N;
        for i in 0..H_PRIME {
            auth[i].copy_from_slice(&sig[auth_base + i * N..auth_base + (i + 1) * N]);
        }
        off += xmss_sig_len;

        node = xmss_pk_from_sig(idx_leaf, &wots_sig, &auth, &node, pk_seed, &ht_adrs);
        idx_leaf = (idx_tree & ((1u64 << H_PRIME) - 1)) as u32;
        idx_tree >>= H_PRIME;
    }

    ct_eq(&node, pk_root)
}

/// FIPS 205 Algorithm 20 + 24: Pure-Mode SLH-DSA-SHAKE-128f Verify.
pub fn verify(pk: &[u8; PK_BYTES], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    verify_parts(pk, &[msg], ctx, sig)
}

pub fn pk_to_spki_der(pk: &[u8; PK_BYTES]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SLHDSA_SPKI_PREFIX.len() + PK_BYTES);
    out.extend_from_slice(&SLHDSA_SPKI_PREFIX);
    out.extend_from_slice(pk);
    out
}

pub fn sk_to_pkcs8_der(sk: &[u8; SK_BYTES]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SLHDSA_PKCS8_PREFIX.len() + SK_BYTES);
    out.extend_from_slice(&SLHDSA_PKCS8_PREFIX);
    out.extend_from_slice(sk);
    out
}

pub fn pk_from_spki_der(der: &[u8]) -> Result<[u8; PK_BYTES], &'static str> {
    if der.len() != SLHDSA_SPKI_PREFIX.len() + PK_BYTES || !der.starts_with(&SLHDSA_SPKI_PREFIX) {
        return Err("invalid SLH-DSA-SHAKE-128f SPKI DER");
    }
    let mut pk = [0u8; PK_BYTES];
    pk.copy_from_slice(&der[SLHDSA_SPKI_PREFIX.len()..]);
    Ok(pk)
}

pub fn sk_from_pkcs8_der(der: &[u8]) -> Result<[u8; SK_BYTES], &'static str> {
    if der.len() != SLHDSA_PKCS8_PREFIX.len() + SK_BYTES || !der.starts_with(&SLHDSA_PKCS8_PREFIX) {
        return Err("invalid SLH-DSA-SHAKE-128f PKCS#8 DER");
    }
    let mut sk = [0u8; SK_BYTES];
    sk.copy_from_slice(&der[SLHDSA_PKCS8_PREFIX.len()..]);
    Ok(sk)
}

/// Deterministic helper used for tests/benchmarks.
pub fn derive_keypair_from_seed(seed: &[u8]) -> ([u8; PK_BYTES], [u8; SK_BYTES]) {
    let raw = shake256_vec(&[b"SLH-DSA-TEST-SEED:", seed], 3 * N);
    let sk_seed: &[u8; N] = raw[0..N].try_into().unwrap();
    let sk_prf: &[u8; N] = raw[N..2 * N].try_into().unwrap();
    let pk_seed: &[u8; N] = raw[2 * N..3 * N].try_into().unwrap();
    keygen_internal(sk_seed, sk_prf, pk_seed)
}
