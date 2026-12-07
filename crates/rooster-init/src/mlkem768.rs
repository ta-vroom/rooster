//! Pure-Rust FIPS 203 ML-KEM-768 implementation (including Keccak-f[1600] SHA-3 / SHAKE).

use std::fs::File;
use std::io::{self, Read};
use zeroize::{Zeroize, Zeroizing};

pub const EK_LEN: usize = 1184;
pub const CT_LEN: usize = 1088;
pub const SS_LEN: usize = 32;

const K: usize = 3;
const Q: u16 = 3329;
const Q_U32: u32 = 3329;

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        // Theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }

        // Rho and Pi
        let mut x = 1usize;
        let mut y = 0usize;
        let mut current = state[x + 5 * y];
        for t in 0..24u32 {
            let rot = ((t + 1) * (t + 2) / 2) % 64;
            let next_x = y;
            let next_y = (2 * x + 3 * y) % 5;
            let temp = state[next_x + 5 * next_y];
            state[next_x + 5 * next_y] = current.rotate_left(rot);
            current = temp;
            x = next_x;
            y = next_y;
        }

        // Chi
        for y in 0..5 {
            let row = [
                state[5 * y],
                state[1 + 5 * y],
                state[2 + 5 * y],
                state[3 + 5 * y],
                state[4 + 5 * y],
            ];
            for x in 0..5 {
                state[x + 5 * y] = row[x] ^ ((!row[(x + 1) % 5]) & row[(x + 2) % 5]);
            }
        }

        // Iota
        state[0] ^= rc;
    }
}

struct KeccakSponge {
    state: [u64; 25],
    rate: usize,
    pos: usize,
}

impl KeccakSponge {
    fn new(rate: usize) -> Self {
        Self {
            state: [0u64; 25],
            rate,
            pos: 0,
        }
    }

    fn absorb(&mut self, data: &[u8]) {
        for &b in data {
            let idx = self.pos;
            self.state[idx >> 3] ^= (b as u64) << ((idx & 7) * 8);
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    fn finalize_pad(&mut self, domain: u8) {
        let idx = self.pos;
        self.state[idx >> 3] ^= (domain as u64) << ((idx & 7) * 8);
        let last = self.rate - 1;
        self.state[last >> 3] ^= 0x80u64 << ((last & 7) * 8);
        keccak_f1600(&mut self.state);
        self.pos = 0;
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        for byte in out.iter_mut() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            let idx = self.pos;
            *byte = ((self.state[idx >> 3] >> ((idx & 7) * 8)) & 0xff) as u8;
            self.pos += 1;
        }
    }
}

impl Drop for KeccakSponge {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut sponge = KeccakSponge::new(136);
    sponge.absorb(data);
    sponge.finalize_pad(0x06);
    let mut out = [0u8; 32];
    sponge.squeeze(&mut out);
    out
}

fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut sponge = KeccakSponge::new(72);
    sponge.absorb(data);
    sponge.finalize_pad(0x06);
    let mut out = [0u8; 64];
    sponge.squeeze(&mut out);
    out
}

fn shake256(data: &[u8], out: &mut [u8]) {
    let mut sponge = KeccakSponge::new(136);
    sponge.absorb(data);
    sponge.finalize_pad(0x1f);
    sponge.squeeze(out);
}

struct Shake128(KeccakSponge);

impl Shake128 {
    fn init(seed: &[u8]) -> Self {
        let mut sponge = KeccakSponge::new(168);
        sponge.absorb(seed);
        sponge.finalize_pad(0x1f);
        Self(sponge)
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}

const fn bit_rev7(x: usize) -> usize {
    let mut r = 0usize;
    let mut i = 0usize;
    while i < 7 {
        r = (r << 1) | ((x >> i) & 1);
        i += 1;
    }
    r
}

const fn mod_pow_q(base: u32, exp: usize) -> u16 {
    let mut res = 1u32;
    let mut b = base % Q_U32;
    let mut e = exp;
    while e > 0 {
        if (e & 1) == 1 {
            res = (res * b) % Q_U32;
        }
        b = (b * b) % Q_U32;
        e >>= 1;
    }
    res as u16
}

const fn compute_zetas() -> [u16; 128] {
    let mut out = [0u16; 128];
    let mut i = 0usize;
    while i < 128 {
        out[i] = mod_pow_q(17, bit_rev7(i));
        i += 1;
    }
    out
}

const fn compute_zetas_base() -> [u16; 128] {
    let mut out = [0u16; 128];
    let mut i = 0usize;
    while i < 128 {
        out[i] = mod_pow_q(17, 2 * bit_rev7(i) + 1);
        i += 1;
    }
    out
}

const ZETAS: [u16; 128] = compute_zetas();
const ZETAS_BASE: [u16; 128] = compute_zetas_base();

#[derive(Clone, Copy)]
struct Poly([u16; 256]);

impl Poly {
    const ZERO: Self = Self([0u16; 256]);

    fn add(&self, rhs: &Self) -> Self {
        let mut out = [0u16; 256];
        for (dst, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(&rhs.0)) {
            let s = a + b;
            *dst = if s >= Q { s - Q } else { s };
        }
        Self(out)
    }

    #[cfg(test)]
    fn sub(&self, rhs: &Self) -> Self {
        let mut out = [0u16; 256];
        for (dst, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(&rhs.0)) {
            *dst = (a + Q - b) % Q;
        }
        Self(out)
    }

    fn ntt(&mut self) {
        let mut k = 1usize;
        let mut len = 128usize;
        while len >= 2 {
            let mut start = 0usize;
            while start < 256 {
                let zeta = ZETAS[k] as u32;
                k += 1;
                for j in start..start + len {
                    let t = ((zeta * (self.0[j + len] as u32)) % Q_U32) as u16;
                    let fj = self.0[j];
                    self.0[j + len] = if fj >= t { fj - t } else { fj + Q - t };
                    let sum = fj + t;
                    self.0[j] = if sum >= Q { sum - Q } else { sum };
                }
                start += 2 * len;
            }
            len >>= 1;
        }
    }

    fn inv_ntt(&mut self) {
        let mut k = 127usize;
        let mut len = 2usize;
        while len <= 128 {
            let mut start = 0usize;
            while start < 256 {
                let zeta = ZETAS[k] as u32;
                k = k.wrapping_sub(1);
                for j in start..start + len {
                    let t = self.0[j];
                    let fjl = self.0[j + len];
                    let sum = t + fjl;
                    self.0[j] = if sum >= Q { sum - Q } else { sum };
                    let diff = if fjl >= t { fjl - t } else { fjl + Q - t };
                    self.0[j + len] = ((zeta * (diff as u32)) % Q_U32) as u16;
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        // Multiply by 128^-1 mod 3329 = 3303
        for coeff in self.0.iter_mut() {
            *coeff = (((*coeff as u32) * 3303) % Q_U32) as u16;
        }
    }

    fn mul_ntts(&self, rhs: &Self) -> Self {
        let mut out = [0u16; 256];
        for (i, &gamma) in ZETAS_BASE.iter().enumerate() {
            let a0 = self.0[2 * i] as u32;
            let a1 = self.0[2 * i + 1] as u32;
            let b0 = rhs.0[2 * i] as u32;
            let b1 = rhs.0[2 * i + 1] as u32;
            let g = gamma as u32;
            let c0 = (a0 * b0 + ((a1 * b1) % Q_U32) * g) % Q_U32;
            let c1 = (a0 * b1 + a1 * b0) % Q_U32;
            out[2 * i] = c0 as u16;
            out[2 * i + 1] = c1 as u16;
        }
        Self(out)
    }
}

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

fn sample_ntt(seed: &[u8; 34]) -> Poly {
    let mut xof = Shake128::init(seed);
    let mut out = [0u16; 256];
    let mut j = 0usize;
    let mut buf = [0u8; 168];
    while j < 256 {
        xof.squeeze(&mut buf);
        let mut pos = 0usize;
        while pos + 3 <= buf.len() && j < 256 {
            let b0 = buf[pos] as u16;
            let b1 = buf[pos + 1] as u16;
            let b2 = buf[pos + 2] as u16;
            pos += 3;
            let d1 = b0 | ((b1 & 0x0f) << 8);
            let d2 = (b1 >> 4) | (b2 << 4);
            if d1 < Q {
                out[j] = d1;
                j += 1;
            }
            if d2 < Q && j < 256 {
                out[j] = d2;
                j += 1;
            }
        }
    }
    Poly(out)
}

fn prf_eta2(sigma: &[u8; 32], n: u8) -> Zeroizing<[u8; 128]> {
    let mut input = Zeroizing::new([0u8; 33]);
    input[..32].copy_from_slice(sigma);
    input[32] = n;
    let mut out = Zeroizing::new([0u8; 128]);
    shake256(&*input, &mut *out);
    out
}

fn sample_poly_cbd2(bytes: &[u8; 128]) -> Poly {
    let mut out = [0u16; 256];
    for (idx, &b) in bytes.iter().enumerate() {
        let x0 = ((b & 1) + ((b >> 1) & 1)) as u16;
        let y0 = (((b >> 2) & 1) + ((b >> 3) & 1)) as u16;
        out[2 * idx] = if x0 >= y0 { x0 - y0 } else { x0 + Q - y0 };

        let x1 = (((b >> 4) & 1) + ((b >> 5) & 1)) as u16;
        let y1 = (((b >> 6) & 1) + ((b >> 7) & 1)) as u16;
        out[2 * idx + 1] = if x1 >= y1 { x1 - y1 } else { x1 + Q - y1 };
    }
    Poly(out)
}

#[inline]
fn compress(x: u16, d: u32) -> u16 {
    let mask = (1u32 << d) - 1;
    let val = (((x as u32) << d) + (Q_U32 / 2)) / Q_U32;
    (val & mask) as u16
}

#[inline]
fn decompress(y: u16, d: u32) -> u16 {
    let val = ((y as u32) * Q_U32 + (1u32 << (d - 1))) >> d;
    (val % Q_U32) as u16
}

fn byte_encode(coeffs: &[u16; 256], d: usize, out: &mut [u8]) {
    out.fill(0);
    let mut bit_pos = 0usize;
    for &c in coeffs {
        for b in 0..d {
            let bit = ((c >> b) & 1) as u8;
            out[bit_pos >> 3] |= bit << (bit_pos & 7);
            bit_pos += 1;
        }
    }
}

fn byte_decode(bytes: &[u8], d: usize, check_mod_q: bool) -> io::Result<Poly> {
    let mut out = [0u16; 256];
    let mut bit_pos = 0usize;
    for slot in out.iter_mut() {
        let mut val = 0u16;
        for b in 0..d {
            let bit = ((bytes[bit_pos >> 3] >> (bit_pos & 7)) & 1) as u16;
            val |= bit << b;
            bit_pos += 1;
        }
        if check_mod_q && val >= Q {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ML-KEM-768 encapsulation key coefficient >= q",
            ));
        }
        *slot = val;
    }
    Ok(Poly(out))
}

fn kpke_encrypt(ek_pke: &[u8], m: &[u8; 32], r: &[u8; 32]) -> io::Result<[u8; CT_LEN]> {
    if ek_pke.len() != EK_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid ML-KEM-768 encapsulation key length",
        ));
    }

    let mut t_hat = [Poly::ZERO; K];
    for (i, poly) in t_hat.iter_mut().enumerate() {
        *poly = byte_decode(&ek_pke[384 * i..384 * (i + 1)], 12, true)?;
    }
    let rho = &ek_pke[384 * K..EK_LEN];

    let mut y = Zeroizing::new([Poly::ZERO; K]);
    let mut e1 = Zeroizing::new([Poly::ZERO; K]);
    let mut n = 0u8;
    for poly in y.iter_mut() {
        let prf = prf_eta2(r, n);
        n += 1;
        *poly = sample_poly_cbd2(&prf);
        poly.ntt();
    }
    for poly in e1.iter_mut() {
        let prf = prf_eta2(r, n);
        n += 1;
        *poly = sample_poly_cbd2(&prf);
    }
    let e2 = Zeroizing::new(sample_poly_cbd2(&prf_eta2(r, n)));

    let mut ct = [0u8; CT_LEN];
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);

    for i in 0..K {
        let mut acc = Poly::ZERO;
        seed[32] = i as u8;
        for j in 0..K {
            seed[33] = j as u8;
            let a_t_ij = sample_ntt(&seed);
            acc = acc.add(&a_t_ij.mul_ntts(&y[j]));
        }
        acc.inv_ntt();
        let u_i = acc.add(&e1[i]);
        let mut compressed = [0u16; 256];
        for (dst, &c) in compressed.iter_mut().zip(&u_i.0) {
            *dst = compress(c, 10);
        }
        byte_encode(&compressed, 10, &mut ct[320 * i..320 * (i + 1)]);
    }

    let mut v_acc = Poly::ZERO;
    for (tj, yj) in t_hat.iter().zip(y.iter()) {
        v_acc = v_acc.add(&tj.mul_ntts(yj));
    }
    v_acc.inv_ntt();

    let m_poly = byte_decode(m, 1, false)?;
    let mut mu = [0u16; 256];
    for (dst, &mb) in mu.iter_mut().zip(&m_poly.0) {
        *dst = decompress(mb, 1);
    }
    let v = v_acc.add(&e2).add(&Poly(mu));
    let mut v_comp = [0u16; 256];
    for (dst, &vc) in v_comp.iter_mut().zip(&v.0) {
        *dst = compress(vc, 4);
    }
    byte_encode(&v_comp, 4, &mut ct[320 * K..CT_LEN]);

    Ok(ct)
}

/// FIPS 203 ML-KEM.Encaps_internal(ek, m).
pub fn encaps_deterministic(
    ek: &[u8],
    m: &[u8; 32],
) -> io::Result<([u8; CT_LEN], Zeroizing<[u8; SS_LEN]>)> {
    if ek.len() != EK_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid ML-KEM-768 encapsulation key length {} (expected {EK_LEN})",
                ek.len()
            ),
        ));
    }

    let h_ek = sha3_256(ek);
    let mut g_in = Zeroizing::new([0u8; 64]);
    g_in[..32].copy_from_slice(m);
    g_in[32..].copy_from_slice(&h_ek);
    let kr = Zeroizing::new(sha3_512(&*g_in));

    let mut k_out = Zeroizing::new([0u8; SS_LEN]);
    k_out.copy_from_slice(&kr[..32]);
    let mut r = Zeroizing::new([0u8; 32]);
    r.copy_from_slice(&kr[32..]);

    let ct = kpke_encrypt(ek, m, &r)?;
    Ok((ct, k_out))
}

/// FIPS 203 ML-KEM.Encaps(ek) using `/dev/urandom` randomness.
pub fn encaps(ek: &[u8]) -> io::Result<([u8; CT_LEN], Zeroizing<[u8; SS_LEN]>)> {
    let mut m = Zeroizing::new([0u8; 32]);
    let mut f = File::open("/dev/urandom")?;
    f.read_exact(&mut *m)?;
    encaps_deterministic(ek, &m)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DK_LEN: usize = 2400;

    fn keygen_deterministic(d: &[u8; 32], z: &[u8; 32]) -> ([u8; EK_LEN], Zeroizing<[u8; DK_LEN]>) {
        let mut d_in = [0u8; 33];
        d_in[..32].copy_from_slice(d);
        d_in[32] = K as u8;
        let g = sha3_512(&d_in);
        let rho: [u8; 32] = g[..32].try_into().unwrap();
        let sigma: [u8; 32] = g[32..].try_into().unwrap();

        let mut s = [Poly::ZERO; K];
        let mut e = [Poly::ZERO; K];
        let mut n = 0u8;
        for poly in s.iter_mut() {
            *poly = sample_poly_cbd2(&prf_eta2(&sigma, n));
            poly.ntt();
            n += 1;
        }
        for poly in e.iter_mut() {
            *poly = sample_poly_cbd2(&prf_eta2(&sigma, n));
            poly.ntt();
            n += 1;
        }

        let mut ek = [0u8; EK_LEN];
        let mut dk = Zeroizing::new([0u8; DK_LEN]);
        let mut seed = [0u8; 34];
        seed[..32].copy_from_slice(&rho);

        for i in 0..K {
            let mut t_i = Poly::ZERO;
            seed[33] = i as u8;
            for (j, sj) in s.iter().enumerate() {
                seed[32] = j as u8;
                let a_ij = sample_ntt(&seed);
                t_i = t_i.add(&a_ij.mul_ntts(sj));
            }
            t_i = t_i.add(&e[i]);
            byte_encode(&t_i.0, 12, &mut ek[384 * i..384 * (i + 1)]);
            byte_encode(&s[i].0, 12, &mut dk[384 * i..384 * (i + 1)]);
        }
        ek[384 * K..EK_LEN].copy_from_slice(&rho);

        let h_ek = sha3_256(&ek);
        dk[1152..1152 + EK_LEN].copy_from_slice(&ek);
        dk[1152 + EK_LEN..1152 + EK_LEN + 32].copy_from_slice(&h_ek);
        dk[1152 + EK_LEN + 32..DK_LEN].copy_from_slice(z);
        (ek, dk)
    }

    fn decaps(dk: &[u8; DK_LEN], ct: &[u8; CT_LEN]) -> Zeroizing<[u8; SS_LEN]> {
        let dk_pke = &dk[..1152];
        let ek_pke = &dk[1152..1152 + EK_LEN];
        let h_ek = &dk[1152 + EK_LEN..1152 + EK_LEN + 32];
        let z = &dk[1152 + EK_LEN + 32..DK_LEN];

        let mut u = [Poly::ZERO; K];
        for (i, ui) in u.iter_mut().enumerate() {
            let dec = byte_decode(&ct[320 * i..320 * (i + 1)], 10, false).unwrap();
            let mut vals = [0u16; 256];
            for (dst, &dc) in vals.iter_mut().zip(&dec.0) {
                *dst = decompress(dc, 10);
            }
            *ui = Poly(vals);
            ui.ntt();
        }
        let v_dec = byte_decode(&ct[320 * K..CT_LEN], 4, false).unwrap();
        let mut v_vals = [0u16; 256];
        for (dst, &vc) in v_vals.iter_mut().zip(&v_dec.0) {
            *dst = decompress(vc, 4);
        }
        let v = Poly(v_vals);

        let mut s_u = Poly::ZERO;
        for (i, ui) in u.iter().enumerate() {
            let s_i = byte_decode(&dk_pke[384 * i..384 * (i + 1)], 12, false).unwrap();
            s_u = s_u.add(&s_i.mul_ntts(ui));
        }
        s_u.inv_ntt();
        let w = v.sub(&s_u);
        let mut m_bits = [0u16; 256];
        for (dst, &wc) in m_bits.iter_mut().zip(&w.0) {
            *dst = compress(wc, 1);
        }
        let mut m = [0u8; 32];
        byte_encode(&m_bits, 1, &mut m);

        let mut g_in = [0u8; 64];
        g_in[..32].copy_from_slice(&m);
        g_in[32..].copy_from_slice(h_ek);
        let kr = sha3_512(&g_in);
        let k_prime = &kr[..32];
        let r_prime: [u8; 32] = kr[32..].try_into().unwrap();

        let mut j_in = [0u8; 32 + CT_LEN];
        j_in[..32].copy_from_slice(z);
        j_in[32..].copy_from_slice(ct);
        let mut k_bar = [0u8; 32];
        shake256(&j_in, &mut k_bar);

        let c_prime = kpke_encrypt(ek_pke, &m, &r_prime).unwrap();
        let mut diff = 0u8;
        for i in 0..CT_LEN {
            diff |= ct[i] ^ c_prime[i];
        }
        let valid = diff == 0;
        let mut out = Zeroizing::new([0u8; SS_LEN]);
        if valid {
            out.copy_from_slice(k_prime);
        } else {
            out.copy_from_slice(&k_bar);
        }
        out
    }

    fn hex_to_vec(hex: &str) -> Vec<u8> {
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn nist_sha3_and_shake_vectors() {
        // NIST FIPS 202 empty string & "abc" test vectors
        assert_eq!(
            sha3_256(b"").as_slice(),
            hex_to_vec("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
                .as_slice()
        );
        assert_eq!(
            sha3_256(b"abc").as_slice(),
            hex_to_vec("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
                .as_slice()
        );
        assert_eq!(
            sha3_512(b"").as_slice(),
            hex_to_vec(
                "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
                 15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
            )
            .as_slice()
        );
        let mut s128 = Shake128::init(b"");
        let mut out128 = [0u8; 32];
        s128.squeeze(&mut out128);
        assert_eq!(
            out128.as_slice(),
            hex_to_vec("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
                .as_slice()
        );
        let mut out256 = [0u8; 32];
        shake256(b"abc", &mut out256);
        assert_eq!(
            out256.as_slice(),
            hex_to_vec("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739")
                .as_slice()
        );
    }

    #[test]
    fn mlkem768_keygen_encaps_decaps_roundtrip() {
        let d = [0x11u8; 32];
        let z = [0x22u8; 32];
        let m = [0x33u8; 32];
        let (ek, dk) = keygen_deterministic(&d, &z);
        let (ct, ss_enc) = encaps_deterministic(&ek, &m).unwrap();
        let ss_dec = decaps(&dk, &ct);
        assert_eq!(&*ss_enc, &*ss_dec);

        // Implicit rejection on modified ciphertext
        let mut bad_ct = ct;
        bad_ct[0] ^= 0x01;
        let ss_bad = decaps(&dk, &bad_ct);
        assert_ne!(&*ss_enc, &*ss_bad);

        // Encapsulation key coefficient >= q must be rejected
        let mut bad_ek = ek;
        bad_ek[0] = 0xff;
        bad_ek[1] = 0x0f; // 4095 >= 3329
        assert!(encaps_deterministic(&bad_ek, &m).is_err());
    }
}
