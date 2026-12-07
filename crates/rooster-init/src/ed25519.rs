//! Pure-Rust RFC 8032 Ed25519 implementation over Curve25519 (Edwards form).

use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

const MASK51: u64 = (1u64 << 51) - 1;

/// Field prime p = 2^255 - 19 in 5x51-bit limbs.
const P_LIMBS: [u64; 5] = [
    0x0007_ffff_ffff_ffed,
    0x0007_ffff_ffff_ffff,
    0x0007_ffff_ffff_ffff,
    0x0007_ffff_ffff_ffff,
    0x0007_ffff_ffff_ffff,
];

/// Curve order L = 2^252 + 27742317777372353535851937790883648493 (little-endian u64 limbs).
const L_LIMBS: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

/// Field element in F_p where p = 2^255 - 19, stored as 5 x 51-bit limbs.
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// Curve constant d = -121665 / 121666 mod p.
    const D: Self = Self([
        0x0003_4dca_1359_78a3,
        0x0001_a828_3b15_6ebd,
        0x0005_e7a2_6001_c029,
        0x0007_39c6_63a0_3cbb,
        0x0005_2036_cee2_b6ff,
    ]);

    /// sqrt(-1) mod p = 2^((p-1)/4) mod p.
    const SQRT_M1: Self = Self([
        0x0006_1b27_4a0e_a0b0,
        0x0000_d5a5_fc8f_189d,
        0x0007_ef5e_9cbd_0c60,
        0x0007_8595_a680_4c9e,
        0x0002_b832_4804_fc1d,
    ]);

    fn reduce_partial(&self) -> Self {
        let mut t = [0u128; 5];
        for (dst, &src) in t.iter_mut().zip(&self.0) {
            *dst = src as u128;
        }
        for _ in 0..3 {
            for i in 0..4 {
                let c = t[i] >> 51;
                t[i] &= MASK51 as u128;
                t[i + 1] += c;
            }
            let c = t[4] >> 51;
            t[4] &= MASK51 as u128;
            t[0] += c * 19;
        }
        Self([
            t[0] as u64,
            t[1] as u64,
            t[2] as u64,
            t[3] as u64,
            t[4] as u64,
        ])
    }

    fn canonical(&self) -> Self {
        let mut r = self.reduce_partial().0;
        let mut sub = [0i64; 5];
        let mut borrow = 0i64;
        for i in 0..5 {
            let diff = (r[i] as i64) - (P_LIMBS[i] as i64) - borrow;
            if diff < 0 {
                sub[i] = diff + (1i64 << 51);
                borrow = 1;
            } else {
                sub[i] = diff;
                borrow = 0;
            }
        }
        if borrow == 0 {
            for i in 0..5 {
                r[i] = sub[i] as u64;
            }
        }
        Self(r)
    }

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut out = [0u64; 5];
        let mut bit_pos = 0usize;
        for slot in &mut out {
            let mut v = 0u64;
            for b in 0..51 {
                let g = bit_pos + b;
                let byte = bytes[g >> 3];
                let bit = (byte >> (g & 7)) & 1;
                v |= (bit as u64) << b;
            }
            *slot = v;
            bit_pos += 51;
        }
        Self(out)
    }

    fn to_bytes(self) -> [u8; 32] {
        let r = self.canonical().0;
        let mut out = [0u8; 32];
        let mut bit_pos = 0usize;
        for &limb in &r {
            for b in 0..51 {
                if bit_pos >= 255 {
                    break;
                }
                let bit = ((limb >> b) & 1) as u8;
                out[bit_pos >> 3] |= bit << (bit_pos & 7);
                bit_pos += 1;
            }
        }
        out
    }

    fn add(&self, rhs: &Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce_partial()
    }

    fn sub(&self, rhs: &Self) -> Self {
        let r = rhs.canonical();
        // Add 2*p to avoid underflow, then subtract canonical r
        let mut out = [0u64; 5];
        for i in 0..5 {
            out[i] = self.0[i] + (P_LIMBS[i] * 2) - r.0[i];
        }
        Self(out).reduce_partial()
    }

    fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(&self, rhs: &Self) -> Self {
        let a = self.reduce_partial().0;
        let b = rhs.reduce_partial().0;
        let mut t = [0u128; 5];
        for (i, &ai) in a.iter().enumerate() {
            for (j, &bj) in b.iter().enumerate() {
                let prod = (ai as u128) * (bj as u128);
                if i + j < 5 {
                    t[i + j] += prod;
                } else {
                    t[i + j - 5] += prod * 19;
                }
            }
        }
        for _ in 0..3 {
            for i in 0..4 {
                let c = t[i] >> 51;
                t[i] &= MASK51 as u128;
                t[i + 1] += c;
            }
            let c = t[4] >> 51;
            t[4] &= MASK51 as u128;
            t[0] += c * 19;
        }
        Self([
            t[0] as u64,
            t[1] as u64,
            t[2] as u64,
            t[3] as u64,
            t[4] as u64,
        ])
    }

    fn square(&self) -> Self {
        self.mul(self)
    }

    fn pow_p_minus_2(&self) -> Self {
        // p - 2 = 2^255 - 21
        let mut p_minus_2 = P_LIMBS;
        p_minus_2[0] -= 2; // 0x7fffffffffeb
        let mut res = Self::ONE;
        let mut base = *self;
        for limb in p_minus_2 {
            for bit in 0..51 {
                if (limb >> bit) & 1 == 1 {
                    res = res.mul(&base);
                }
                base = base.square();
            }
        }
        res
    }

    /// Computes x^((p - 5) / 8) mod p, where (p - 5) / 8 = 2^252 - 3.
    fn pow_p5_8(&self) -> Self {
        // 2^252 - 3 = [0x7fffffffffffd, 0x7ffffffffffff, 0x7ffffffffffff, 0x7ffffffffffff, 0x0ffffffffffff]
        // Wait: 51 * 4 + 48 = 252 bits!
        // Let's compute by explicit bit loop for exactness: 2^252 - 3 has bits 0, 2..251 set and bit 1 clear.
        let mut res = Self::ONE;
        let mut base = *self;
        for bit in 0..252 {
            if bit != 1 {
                res = res.mul(&base);
            }
            base = base.square();
        }
        res
    }

    fn is_zero(&self) -> bool {
        self.canonical().0 == [0, 0, 0, 0, 0]
    }

    fn is_negative(&self) -> bool {
        (self.canonical().0[0] & 1) == 1
    }

    fn eq_mod_p(&self, other: &Self) -> bool {
        self.canonical().0 == other.canonical().0
    }

    fn cswap(swap: u64, a: &mut Self, b: &mut Self) {
        let mask = 0u64.wrapping_sub(swap);
        for i in 0..5 {
            let dummy = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= dummy;
            b.0[i] ^= dummy;
        }
    }
}

/// Extended homogeneous coordinates `(X : Y : Z : T)` with `x = X/Z`, `y = Y/Z`, `x*y = T/Z`.
#[derive(Clone, Copy)]
struct ExtPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtPoint {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn base_point() -> Self {
        // RFC 8032 Section 5.1 base point B
        let by_bytes: [u8; 32] = [
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66,
        ];
        Self::from_bytes(&by_bytes).expect("valid Ed25519 base point")
    }

    fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let sign = (bytes[31] >> 7) & 1;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;

        // Reject non-canonical y >= p per RFC 8032 §5.1.3
        let y_fe = Fe::from_bytes(&y_bytes);
        if y_fe.to_bytes() != y_bytes {
            return None;
        }

        let y2 = y_fe.square();
        let u = y2.sub(&Fe::ONE);
        let v = Fe::D.mul(&y2).add(&Fe::ONE);
        let v3 = v.square().mul(&v);
        let v7 = v3.square().mul(&v);
        let mut x = u.mul(&v3).mul(&u.mul(&v7).pow_p5_8());

        let vx2 = v.mul(&x.square());
        if !vx2.eq_mod_p(&u) {
            if vx2.eq_mod_p(&u.neg()) {
                x = x.mul(&Fe::SQRT_M1);
            } else {
                return None;
            }
        }

        if x.is_zero() && sign == 1 {
            return None;
        }
        if (x.is_negative() as u8) != sign {
            x = x.neg();
        }

        let t = x.mul(&y_fe);
        Some(Self {
            x,
            y: y_fe,
            z: Fe::ONE,
            t,
        })
    }

    fn to_bytes(self) -> [u8; 32] {
        let z_inv = self.z.pow_p_minus_2();
        let x = self.x.mul(&z_inv);
        let y = self.y.mul(&z_inv);
        let mut out = y.to_bytes();
        if x.is_negative() {
            out[31] |= 0x80;
        }
        out
    }

    fn add(&self, q: &Self) -> Self {
        let a = self.y.sub(&self.x).mul(&q.y.sub(&q.x));
        let b = self.y.add(&self.x).mul(&q.y.add(&q.x));
        let c = self.t.mul(&Fe::D).mul(&q.t);
        let c = c.add(&c);
        let d = self.z.mul(&q.z);
        let d = d.add(&d);
        let e = b.sub(&a);
        let f = d.sub(&c);
        let g = d.add(&c);
        let h = b.add(&a);

        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    fn double(&self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square();
        let c = c.add(&c);
        let h = a.add(&b);
        let e = h.sub(&self.x.add(&self.y).square());
        let g = a.sub(&b);
        let f = c.add(&g);

        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    fn scalar_mul_le_bytes(&self, scalar: &[u8; 32]) -> Self {
        let mut acc = Self::IDENTITY;
        for byte in scalar.iter().rev() {
            for bit in (0..8).rev() {
                acc = acc.double();
                if (byte >> bit) & 1 == 1 {
                    acc = acc.add(self);
                }
            }
        }
        acc
    }

    fn eq_projective(&self, other: &Self) -> bool {
        let lhs_x = self.x.mul(&other.z);
        let rhs_x = other.x.mul(&self.z);
        let lhs_y = self.y.mul(&other.z);
        let rhs_y = other.y.mul(&self.z);
        lhs_x.eq_mod_p(&rhs_x) && lhs_y.eq_mod_p(&rhs_y)
    }
}

fn clamp_scalar(h_prefix: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut s = Zeroizing::new([0u8; 32]);
    s.copy_from_slice(&h_prefix[..32]);
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    s
}

fn l_gte(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] < b[i] {
            return false;
        }
        if a[i] > b[i] {
            return true;
        }
    }
    true
}

fn l_sub(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for i in 0..4 {
        let ai = a[i] as u128;
        let bi = (b[i] as u128) + borrow;
        if ai >= bi {
            out[i] = (ai - bi) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + ai - bi) as u64;
            borrow = 1;
        }
    }
    (out, borrow as u64)
}

fn l_add_mod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    let (subbed, borrow) = l_sub(&out, &L_LIMBS);
    if carry != 0 || borrow == 0 {
        subbed
    } else {
        out
    }
}

fn l_mul_mod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut acc = [0u64; 4];
    for limb in b.iter().rev() {
        for bit in (0..64).rev() {
            acc = l_add_mod(&acc, &acc);
            if (limb >> bit) & 1 == 1 {
                acc = l_add_mod(&acc, a);
            }
        }
    }
    acc
}

fn scalar_from_le_32(bytes: &[u8; 32]) -> [u64; 4] {
    let limbs = [
        u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
    ];
    if l_gte(&limbs, &L_LIMBS) {
        l_sub(&limbs, &L_LIMBS).0
    } else {
        limbs
    }
}

fn scalar_from_le_64_mod_l(bytes: &[u8; 64]) -> [u64; 4] {
    let mut acc = [0u64; 4];
    for byte in bytes.iter().rev() {
        for bit in (0..8).rev() {
            acc = l_add_mod(&acc, &acc);
            if (byte >> bit) & 1 == 1 {
                acc = l_add_mod(&acc, &[1, 0, 0, 0]);
            }
        }
    }
    acc
}

fn scalar_to_le_32(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&limbs[0].to_le_bytes());
    out[8..16].copy_from_slice(&limbs[1].to_le_bytes());
    out[16..24].copy_from_slice(&limbs[2].to_le_bytes());
    out[24..32].copy_from_slice(&limbs[3].to_le_bytes());
    out
}

/// Derives the 32-byte Ed25519 public key from a 32-byte private seed.
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let h_arr: [u8; 64] = Sha512::digest(seed).into();
    let h = Zeroizing::new(h_arr);
    let s = clamp_scalar(&h[..32]);
    ExtPoint::base_point().scalar_mul_le_bytes(&s).to_bytes()
}

/// Signs `msg` using the 32-byte Ed25519 private `seed` per RFC 8032 §5.1.6.
pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let h_arr: [u8; 64] = Sha512::digest(seed).into();
    let h = Zeroizing::new(h_arr);
    let s = clamp_scalar(&h[..32]);
    let prefix = &h[32..64];

    let a_bytes = ExtPoint::base_point().scalar_mul_le_bytes(&s).to_bytes();

    let mut r_hasher = Sha512::new();
    r_hasher.update(prefix);
    r_hasher.update(msg);
    let r_digest: [u8; 64] = r_hasher.finalize().into();
    let r_scalar = scalar_from_le_64_mod_l(&r_digest);
    let r_scalar_bytes = scalar_to_le_32(&r_scalar);
    let r_point = ExtPoint::base_point()
        .scalar_mul_le_bytes(&r_scalar_bytes)
        .to_bytes();

    let mut k_hasher = Sha512::new();
    k_hasher.update(r_point);
    k_hasher.update(a_bytes);
    k_hasher.update(msg);
    let k_digest: [u8; 64] = k_hasher.finalize().into();
    let k_scalar = scalar_from_le_64_mod_l(&k_digest);

    let s_scalar = scalar_from_le_32(&s);
    let sig_s = l_add_mod(&r_scalar, &l_mul_mod(&k_scalar, &s_scalar));

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_point);
    sig[32..].copy_from_slice(&scalar_to_le_32(&sig_s));
    sig
}

/// Verifies a 64-byte Ed25519 signature over `msg` against a 32-byte public key per RFC 8032 §5.1.7.
pub fn ed25519_verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Some(a_pt) = ExtPoint::from_bytes(pubkey) else {
        return false;
    };
    let r_bytes: [u8; 32] = sig[..32].try_into().unwrap();
    let Some(r_pt) = ExtPoint::from_bytes(&r_bytes) else {
        return false;
    };

    let s_bytes: [u8; 32] = sig[32..64].try_into().unwrap();
    let s_limbs = [
        u64::from_le_bytes(s_bytes[0..8].try_into().unwrap()),
        u64::from_le_bytes(s_bytes[8..16].try_into().unwrap()),
        u64::from_le_bytes(s_bytes[16..24].try_into().unwrap()),
        u64::from_le_bytes(s_bytes[24..32].try_into().unwrap()),
    ];
    if l_gte(&s_limbs, &L_LIMBS) {
        return false;
    }

    let mut k_hasher = Sha512::new();
    k_hasher.update(r_bytes);
    k_hasher.update(pubkey);
    k_hasher.update(msg);
    let k_digest: [u8; 64] = k_hasher.finalize().into();
    let k_scalar = scalar_to_le_32(&scalar_from_le_64_mod_l(&k_digest));

    let lhs = ExtPoint::base_point().scalar_mul_le_bytes(&s_bytes);
    let rhs = r_pt.add(&a_pt.scalar_mul_le_bytes(&k_scalar));
    lhs.eq_projective(&rhs)
}

/// Computes the X25519 scalar multiplication per RFC 7748 Section 5.
pub fn x25519(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = Zeroizing::new(*scalar);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let mut u_masked = *u_bytes;
    u_masked[31] &= 0x7f;
    let x_1 = Fe::from_bytes(&u_masked);

    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap = 0u64;
    let a24 = Fe([121665, 0, 0, 0, 0]);

    for t in (0..255).rev() {
        let k_t = ((k[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= k_t;
        Fe::cswap(swap, &mut x_2, &mut x_3);
        Fe::cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(&z_2);
        let aa = a.square();
        let b = x_2.sub(&z_2);
        let bb = b.square();
        let e = aa.sub(&bb);
        let c = x_3.add(&z_3);
        let d = x_3.sub(&z_3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x_3 = da.add(&cb).square();
        z_3 = x_1.mul(&da.sub(&cb).square());
        x_2 = aa.mul(&bb);
        z_2 = e.mul(&aa.add(&a24.mul(&e)));
    }

    Fe::cswap(swap, &mut x_2, &mut x_3);
    Fe::cswap(swap, &mut z_2, &mut z_3);

    x_2.mul(&z_2.pow_p_minus_2()).to_bytes()
}

/// Computes the X25519 public key from a 32-byte private scalar.
pub fn x25519_public_key(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_vec(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc8032_test_vectors() {
        // TEST 1: empty message
        let sk1: [u8; 32] =
            hex_to_vec("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .unwrap();
        let pk1: [u8; 32] =
            hex_to_vec("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .try_into()
                .unwrap();
        let sig1_expected: [u8; 64] = hex_to_vec(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .try_into()
        .unwrap();

        assert_eq!(ed25519_public_key(&sk1), pk1);
        let sig1 = ed25519_sign(&sk1, b"");
        assert_eq!(sig1, sig1_expected);
        assert!(ed25519_verify(&pk1, b"", &sig1));
        assert!(!ed25519_verify(&pk1, b"x", &sig1));

        // TEST 2: 1-byte message 0x72
        let sk2: [u8; 32] =
            hex_to_vec("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
                .try_into()
                .unwrap();
        let pk2: [u8; 32] =
            hex_to_vec("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
                .try_into()
                .unwrap();
        let sig2_expected: [u8; 64] = hex_to_vec(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        .try_into()
        .unwrap();
        assert_eq!(ed25519_public_key(&sk2), pk2);
        let sig2 = ed25519_sign(&sk2, &[0x72]);
        assert_eq!(sig2, sig2_expected);
        assert!(ed25519_verify(&pk2, &[0x72], &sig2));

        // TEST 3: 2-byte message 0xaf82
        let sk3: [u8; 32] =
            hex_to_vec("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
                .try_into()
                .unwrap();
        let pk3: [u8; 32] =
            hex_to_vec("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
                .try_into()
                .unwrap();
        let sig3_expected: [u8; 64] = hex_to_vec(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        )
        .try_into()
        .unwrap();
        assert_eq!(ed25519_public_key(&sk3), pk3);
        let sig3 = ed25519_sign(&sk3, &[0xaf, 0x82]);
        assert_eq!(sig3, sig3_expected);
        assert!(ed25519_verify(&pk3, &[0xaf, 0x82], &sig3));

        // Invalid signature rejection
        let mut bad_sig = sig3;
        bad_sig[63] ^= 0x01;
        assert!(!ed25519_verify(&pk3, &[0xaf, 0x82], &bad_sig));
    }

    #[test]
    fn rfc7748_x25519_test_vectors() {
        // RFC 7748 Section 6.1 test vector 1
        let k1: [u8; 32] =
            hex_to_vec("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
                .try_into()
                .unwrap();
        let u1: [u8; 32] =
            hex_to_vec("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
                .try_into()
                .unwrap();
        let out1: [u8; 32] =
            hex_to_vec("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
                .try_into()
                .unwrap();
        assert_eq!(x25519(&k1, &u1), out1);

        // RFC 7748 Section 6.1 test vector 2 (high bit set on u)
        let k2: [u8; 32] =
            hex_to_vec("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")
                .try_into()
                .unwrap();
        let u2: [u8; 32] =
            hex_to_vec("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
                .try_into()
                .unwrap();
        let out2: [u8; 32] =
            hex_to_vec("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")
                .try_into()
                .unwrap();
        assert_eq!(x25519(&k2, &u2), out2);

        // RFC 7748 Section 6.1 Diffie-Hellman exchange
        let alice_sk: [u8; 32] =
            hex_to_vec("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .try_into()
                .unwrap();
        let alice_pk_expected: [u8; 32] =
            hex_to_vec("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
                .try_into()
                .unwrap();
        let bob_sk: [u8; 32] =
            hex_to_vec("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                .try_into()
                .unwrap();
        let bob_pk_expected: [u8; 32] =
            hex_to_vec("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .try_into()
                .unwrap();
        let shared_expected: [u8; 32] =
            hex_to_vec("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
                .try_into()
                .unwrap();

        let alice_pk = x25519_public_key(&alice_sk);
        let bob_pk = x25519_public_key(&bob_sk);
        assert_eq!(alice_pk, alice_pk_expected);
        assert_eq!(bob_pk, bob_pk_expected);
        assert_eq!(x25519(&alice_sk, &bob_pk), shared_expected);
        assert_eq!(x25519(&bob_sk, &alice_pk), shared_expected);
    }
}
