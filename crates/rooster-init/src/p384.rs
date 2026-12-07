//! Pure-Rust NIST P-384 (secp384r1) ECDH and RFC 6979 ECDSA-SHA384 implementation.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha384;
use std::fs::File;
use std::io::{self, Read};
use zeroize::{Zeroize, Zeroizing};

/// NIST P-384 prime modulus: p = 2^384 - 2^128 - 2^96 + 2^32 - 1 (little-endian limbs).
const P: [u64; 6] = [
    0x0000_0000_ffff_ffff,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// -p^-1 mod 2^64 = (2^32 + 1).
const P_INV: u64 = 0x0000_0001_0000_0001;

/// Curve order n (little-endian limbs).
const N: [u64; 6] = [
    0xecec_196a_ccc5_2973,
    0x581a_0db2_48b0_a77a,
    0xc763_4d81_f437_2ddf,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// R mod p = 2^384 mod p (Montgomery representation of 1).
const R_MOD_P: [u64; 6] = [
    0xffff_ffff_0000_0001,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0001,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
];

/// R^2 mod p = (2^384)^2 mod p, computed at compile time.
const R2_MOD_P: [u64; 6] = compute_r2_mod_p();

/// Curve parameter b (big-endian bytes).
const B_BYTES: [u8; 48] = [
    0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b, 0xe3, 0xf8, 0x2d, 0x19,
    0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a,
    0xc6, 0x56, 0x39, 0x8d, 0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef,
];

/// Base point Gx.
const GX_BYTES: [u8; 48] = [
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74,
    0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38,
    0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7,
];

/// Base point Gy.
const GY_BYTES: [u8; 48] = [
    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29,
    0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0,
    0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
];

const fn cmp_limbs(a: &[u64; 6], b: &[u64; 6]) -> core::cmp::Ordering {
    let mut i = 6;
    while i > 0 {
        i -= 1;
        if a[i] < b[i] {
            return core::cmp::Ordering::Less;
        }
        if a[i] > b[i] {
            return core::cmp::Ordering::Greater;
        }
    }
    core::cmp::Ordering::Equal
}

const fn gte_limbs(a: &[u64; 6], b: &[u64; 6]) -> bool {
    !matches!(cmp_limbs(a, b), core::cmp::Ordering::Less)
}

const fn is_zero_limbs(a: &[u64; 6]) -> bool {
    (a[0] | a[1] | a[2] | a[3] | a[4] | a[5]) == 0
}

const fn add_limbs(a: &[u64; 6], b: &[u64; 6]) -> ([u64; 6], u64) {
    let mut out = [0u64; 6];
    let mut carry = 0u128;
    let mut i = 0;
    while i < 6 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
        i += 1;
    }
    (out, carry as u64)
}

const fn sub_limbs(a: &[u64; 6], b: &[u64; 6]) -> ([u64; 6], u64) {
    let mut out = [0u64; 6];
    let mut borrow = 0u128;
    let mut i = 0;
    while i < 6 {
        let ai = a[i] as u128;
        let bi = (b[i] as u128) + borrow;
        if ai >= bi {
            out[i] = (ai - bi) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + ai - bi) as u64;
            borrow = 1;
        }
        i += 1;
    }
    (out, borrow as u64)
}

const fn reduce_p(a: [u64; 6], carry: u64) -> [u64; 6] {
    let (subbed, borrow) = sub_limbs(&a, &P);
    if carry != 0 || borrow == 0 { subbed } else { a }
}

const fn fe_add_raw(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    let (sum, carry) = add_limbs(a, b);
    reduce_p(sum, carry)
}

const fn compute_r2_mod_p() -> [u64; 6] {
    let mut acc = R_MOD_P;
    let mut i = 0;
    while i < 384 {
        acc = fe_add_raw(&acc, &acc);
        i += 1;
    }
    acc
}

fn limbs_from_be_bytes(bytes: &[u8; 48]) -> [u64; 6] {
    [
        u64::from_be_bytes(bytes[40..48].try_into().unwrap()),
        u64::from_be_bytes(bytes[32..40].try_into().unwrap()),
        u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
        u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
    ]
}

fn limbs_to_be_bytes(limbs: &[u64; 6]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[0..8].copy_from_slice(&limbs[5].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[4].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[3].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[2].to_be_bytes());
    out[32..40].copy_from_slice(&limbs[1].to_be_bytes());
    out[40..48].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

/// Field element in F_p stored in Montgomery form (`a * R mod p`).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Fe([u64; 6]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0, 0]);
    const ONE: Self = Self(R_MOD_P);

    fn from_bytes(bytes: &[u8; 48]) -> Option<Self> {
        let limbs = limbs_from_be_bytes(bytes);
        if gte_limbs(&limbs, &P) {
            return None;
        }
        Some(Self(limbs).mul(&Self(R2_MOD_P)))
    }

    fn to_bytes(self) -> [u8; 48] {
        let normal = self.mul(&Self([1, 0, 0, 0, 0, 0]));
        limbs_to_be_bytes(&normal.0)
    }

    fn is_zero(&self) -> bool {
        is_zero_limbs(&self.0)
    }

    fn add(&self, rhs: &Self) -> Self {
        Self(fe_add_raw(&self.0, &rhs.0))
    }

    fn sub(&self, rhs: &Self) -> Self {
        let (diff, borrow) = sub_limbs(&self.0, &rhs.0);
        if borrow != 0 {
            let (fixed, _) = add_limbs(&diff, &P);
            Self(fixed)
        } else {
            Self(diff)
        }
    }

    fn double(&self) -> Self {
        self.add(self)
    }

    /// CIOS Montgomery multiplication: computes `a * b * R^-1 mod p`.
    fn mul(&self, rhs: &Self) -> Self {
        let mut t = [0u64; 7];

        for &a in &self.0 {
            let mut c = 0u128;
            for (slot, &b) in t.iter_mut().zip(&rhs.0) {
                let prod = (a as u128) * (b as u128) + (*slot as u128) + c;
                *slot = prod as u64;
                c = prod >> 64;
            }
            let sum = (t[6] as u128) + c;
            t[6] = sum as u64;
            let carry2 = (sum >> 64) as u64;

            let m = t[0].wrapping_mul(P_INV);
            let mut c = ((m as u128) * (P[0] as u128) + (t[0] as u128)) >> 64;
            for j in 1..6 {
                let prod = (m as u128) * (P[j] as u128) + (t[j] as u128) + c;
                t[j - 1] = prod as u64;
                c = prod >> 64;
            }
            let sum = (t[6] as u128) + c;
            t[5] = sum as u64;
            t[6] = carry2 + ((sum >> 64) as u64);
        }

        Self(reduce_p([t[0], t[1], t[2], t[3], t[4], t[5]], t[6]))
    }

    fn square(&self) -> Self {
        self.mul(self)
    }

    fn square_n(&self, n: usize) -> Self {
        let mut r = *self;
        for _ in 0..n {
            r = r.square();
        }
        r
    }

    /// Multiplicative inverse in F_p via addition chain for
    /// `p - 2 = 2^384 - 2^128 - 2^96 + 2^32 - 3`.
    fn invert(&self) -> Self {
        let f2 = self.square().mul(self);
        let f3 = f2.square().mul(self);
        let f6 = f3.square_n(3).mul(&f3);
        let f12 = f6.square_n(6).mul(&f6);
        let f15 = f12.square_n(3).mul(&f3);
        let f30 = f15.square_n(15).mul(&f15);
        let f32 = f30.square_n(2).mul(&f2);
        let f64 = f32.square_n(32).mul(&f32);
        let f128 = f64.square_n(64).mul(&f64);
        let f255 = f128
            .square_n(64)
            .mul(&f64)
            .square_n(32)
            .mul(&f32)
            .square_n(30)
            .mul(&f30)
            .square()
            .mul(self);

        let r = f255.square_n(33).mul(&f32);
        let r = r.square_n(94).mul(&f30);
        r.square_n(2).mul(self)
    }
}

#[derive(Clone, Copy)]
struct JacobianPoint {
    x: Fe,
    y: Fe,
    z: Fe,
}

impl JacobianPoint {
    const INFINITY: Self = Self {
        x: Fe::ONE,
        y: Fe::ONE,
        z: Fe::ZERO,
    };

    fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }

    fn from_affine_bytes(x_bytes: &[u8; 48], y_bytes: &[u8; 48]) -> Option<Self> {
        let x = Fe::from_bytes(x_bytes)?;
        let y = Fe::from_bytes(y_bytes)?;
        let b = Fe::from_bytes(&B_BYTES)?;

        // Verify y^2 == x^3 - 3x + b (mod p)
        let lhs = y.square();
        let x2 = x.square();
        let x3 = x2.mul(&x);
        let three_x = x.double().add(&x);
        let rhs = x3.sub(&three_x).add(&b);
        if lhs != rhs {
            return None;
        }

        Some(Self { x, y, z: Fe::ONE })
    }

    fn to_affine_bytes(self) -> Option<([u8; 48], [u8; 48])> {
        if self.is_infinity() {
            return None;
        }
        let z_inv = self.z.invert();
        let z_inv2 = z_inv.square();
        let z_inv3 = z_inv2.mul(&z_inv);
        let x = self.x.mul(&z_inv2).to_bytes();
        let y = self.y.mul(&z_inv3).to_bytes();
        Some((x, y))
    }

    /// Jacobian doubling for a = -3 (`dbl-2001-b`).
    fn double(&self) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::INFINITY;
        }

        let delta = self.z.square();
        let gamma = self.y.square();
        let beta = self.x.mul(&gamma);
        let alpha = self.x.sub(&delta).mul(&self.x.add(&delta));
        let alpha = alpha.double().add(&alpha);

        let four_beta = beta.double().double();
        let eight_beta = four_beta.double();
        let x3 = alpha.square().sub(&eight_beta);

        let z3 = self.y.add(&self.z).square().sub(&gamma).sub(&delta);

        let gamma2 = gamma.square();
        let eight_gamma2 = gamma2.double().double().double();
        let y3 = alpha.mul(&four_beta.sub(&x3)).sub(&eight_gamma2);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// General Jacobian point addition (`add-2007-bl`).
    fn add(&self, other: &Self) -> Self {
        if self.is_infinity() {
            return *other;
        }
        if other.is_infinity() {
            return *self;
        }

        let z1z1 = self.z.square();
        let z2z2 = other.z.square();
        let u1 = self.x.mul(&z2z2);
        let u2 = other.x.mul(&z1z1);
        let s1 = self.y.mul(&other.z).mul(&z2z2);
        let s2 = other.y.mul(&self.z).mul(&z1z1);

        let h = u2.sub(&u1);
        let r = s2.sub(&s1).double();

        if h.is_zero() {
            if r.is_zero() {
                return self.double();
            }
            return Self::INFINITY;
        }

        let i = h.double().square();
        let j = h.mul(&i);
        let v = u1.mul(&i);

        let x3 = r.square().sub(&j).sub(&v.double());
        let y3 = r.mul(&v.sub(&x3)).sub(&s1.mul(&j).double());
        let z3 = self.z.add(&other.z).square().sub(&z1z1).sub(&z2z2).mul(&h);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Mixed Jacobian-affine addition (`madd-2007-bl`).
    fn add_affine(&self, x2: &Fe, y2: &Fe) -> Self {
        if self.is_infinity() {
            return Self {
                x: *x2,
                y: *y2,
                z: Fe::ONE,
            };
        }

        let z1z1 = self.z.square();
        let u2 = x2.mul(&z1z1);
        let s2 = y2.mul(&self.z).mul(&z1z1);
        let h = u2.sub(&self.x);
        let hh = h.square();
        let i = hh.double().double();
        let j = h.mul(&i);
        let r = s2.sub(&self.y).double();

        if h.is_zero() {
            if r.is_zero() {
                return self.double();
            }
            return Self::INFINITY;
        }

        let v = self.x.mul(&i);
        let x3 = r.square().sub(&j).sub(&v.double());
        let y3 = r.mul(&v.sub(&x3)).sub(&self.y.mul(&j).double());
        let z3 = self.z.add(&h).square().sub(&z1z1).sub(&hh);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn scalar_mul(&self, scalar_limbs: &[u64; 6]) -> Self {
        if self.is_infinity() || scalar_limbs.iter().all(|&l| l == 0) {
            return Self::INFINITY;
        }

        let mut table = [Self::INFINITY; 15];
        table[0] = *self;
        table[1] = self.double();
        for i in 2..15 {
            table[i] = table[i - 1].add(self);
        }

        let mut prod = [Fe::ONE; 15];
        prod[0] = table[0].z;
        for i in 1..15 {
            prod[i] = prod[i - 1].mul(&table[i].z);
        }
        let mut inv = prod[14].invert();
        let mut affine = [(Fe::ZERO, Fe::ZERO); 15];
        for i in (0..15).rev() {
            let zi_inv = if i == 0 { inv } else { inv.mul(&prod[i - 1]) };
            inv = inv.mul(&table[i].z);
            let z2 = zi_inv.square();
            let z3 = z2.mul(&zi_inv);
            affine[i] = (table[i].x.mul(&z2), table[i].y.mul(&z3));
        }

        let mut acc = Self::INFINITY;
        for limb in scalar_limbs.iter().rev() {
            for shift in (0..64).step_by(4).rev() {
                if !acc.is_infinity() {
                    acc = acc.double().double().double().double();
                }
                let win = ((limb >> shift) & 0xf) as usize;
                if win != 0 {
                    let (ax, ay) = &affine[win - 1];
                    acc = acc.add_affine(ax, ay);
                }
            }
        }
        acc
    }
}

pub struct SecretKey {
    scalar: [u64; 6],
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.scalar.zeroize();
    }
}

impl SecretKey {
    pub fn from_bytes(bytes: &[u8; 48]) -> io::Result<Self> {
        let limbs = limbs_from_be_bytes(bytes);
        if is_zero_limbs(&limbs) || gte_limbs(&limbs, &N) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid P-384 secret scalar",
            ));
        }
        Ok(Self { scalar: limbs })
    }

    pub fn to_be_bytes(&self) -> Zeroizing<[u8; 48]> {
        Zeroizing::new(limbs_to_be_bytes(&self.scalar))
    }

    pub fn generate() -> io::Result<Self> {
        let mut f = File::open("/dev/urandom")?;
        let mut buf = Zeroizing::new([0u8; 48]);
        loop {
            f.read_exact(&mut *buf)?;
            if let Ok(sk) = Self::from_bytes(&buf) {
                return Ok(sk);
            }
        }
    }

    pub fn public_key(&self) -> io::Result<([u8; 48], [u8; 48])> {
        let g = JacobianPoint::from_affine_bytes(&GX_BYTES, &GY_BYTES)
            .ok_or_else(|| io::Error::other("internal P-384 generator invalid"))?;
        let pub_pt = g.scalar_mul(&self.scalar);
        pub_pt
            .to_affine_bytes()
            .ok_or_else(|| io::Error::other("P-384 public key is point at infinity"))
    }

    pub fn ecdh(&self, peer_x: &[u8; 48], peer_y: &[u8; 48]) -> io::Result<Zeroizing<[u8; 48]>> {
        let peer = JacobianPoint::from_affine_bytes(peer_x, peer_y).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "peer P-384 public key is not on curve",
            )
        })?;
        let shared = peer.scalar_mul(&self.scalar);
        let (x, _y) = shared.to_affine_bytes().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "P-384 ECDH produced point at infinity",
            )
        })?;
        Ok(Zeroizing::new(x))
    }
}

fn reduce_n(a: [u64; 6], carry: u64) -> [u64; 6] {
    let (subbed, borrow) = sub_limbs(&a, &N);
    if carry != 0 || borrow == 0 { subbed } else { a }
}

fn add_mod_n(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    let (sum, carry) = add_limbs(a, b);
    reduce_n(sum, carry)
}

fn mul_mod_n(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    let mut acc = [0u64; 6];
    for limb in b.iter().rev() {
        for bit in (0..64).rev() {
            acc = add_mod_n(&acc, &acc);
            if (limb >> bit) & 1 == 1 {
                acc = add_mod_n(&acc, a);
            }
        }
    }
    acc
}

fn inv_mod_n(a: &[u64; 6]) -> [u64; 6] {
    let (n_minus_2, _) = sub_limbs(&N, &[2, 0, 0, 0, 0, 0]);
    let mut res = [1u64, 0, 0, 0, 0, 0];
    let mut base = *a;
    for limb in n_minus_2 {
        for bit in 0..64 {
            if (limb >> bit) & 1 == 1 {
                res = mul_mod_n(&res, &base);
            }
            base = mul_mod_n(&base, &base);
        }
    }
    res
}

fn reduce_be_48_mod_n(bytes: &[u8; 48]) -> [u64; 6] {
    let limbs = limbs_from_be_bytes(bytes);
    if gte_limbs(&limbs, &N) {
        sub_limbs(&limbs, &N).0
    } else {
        limbs
    }
}

fn hmac_sha384_chunks(key: &[u8], chunks: &[&[u8]]) -> [u8; 48] {
    let mut mac =
        <Hmac<Sha384> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key size");
    for c in chunks {
        mac.update(c);
    }
    mac.finalize().into_bytes().into()
}

/// Deterministic RFC 6979 ECDSA-P384 signing over a 48-byte SHA-384 digest.
/// Returns `(r, s)` as 48-byte big-endian integers.
pub fn ecdsa_sign(priv_key: &[u8; 48], msg_hash: &[u8; 48]) -> io::Result<([u8; 48], [u8; 48])> {
    let d_sk = SecretKey::from_bytes(priv_key)?;
    let z = reduce_be_48_mod_n(msg_hash);
    let g = JacobianPoint::from_affine_bytes(&GX_BYTES, &GY_BYTES)
        .ok_or_else(|| io::Error::other("internal P-384 generator invalid"))?;

    // RFC 6979 Section 3.2 with SHA-384
    let mut v = [0x01u8; 48];
    let mut k_hmac = Zeroizing::new([0x00u8; 48]);
    let z_bytes = limbs_to_be_bytes(&z);

    *k_hmac = hmac_sha384_chunks(&*k_hmac, &[&v, &[0x00], priv_key, &z_bytes]);
    v = hmac_sha384_chunks(&*k_hmac, &[&v]);
    *k_hmac = hmac_sha384_chunks(&*k_hmac, &[&v, &[0x01], priv_key, &z_bytes]);
    v = hmac_sha384_chunks(&*k_hmac, &[&v]);

    loop {
        v = hmac_sha384_chunks(&*k_hmac, &[&v]);

        let mut k_cand_bytes = Zeroizing::new(v);
        if let Ok(k_sk) = SecretKey::from_bytes(&k_cand_bytes)
            && let Some((rx, _)) = g.scalar_mul(&k_sk.scalar).to_affine_bytes()
        {
            let r = reduce_be_48_mod_n(&rx);
            if !is_zero_limbs(&r) {
                let k_inv = inv_mod_n(&k_sk.scalar);
                let rd = mul_mod_n(&r, &d_sk.scalar);
                let z_plus_rd = add_mod_n(&z, &rd);
                let s = mul_mod_n(&k_inv, &z_plus_rd);
                if !is_zero_limbs(&s) {
                    return Ok((limbs_to_be_bytes(&r), limbs_to_be_bytes(&s)));
                }
            }
        }
        k_cand_bytes.zeroize();

        *k_hmac = hmac_sha384_chunks(&*k_hmac, &[&v, &[0x00]]);
        v = hmac_sha384_chunks(&*k_hmac, &[&v]);
    }
}

/// Verifies an ECDSA-P384 signature `(r, s)` over a 48-byte digest against a 97-byte uncompressed point (`0x04 || x || y`).
pub fn ecdsa_verify(
    pub_uncompressed_97: &[u8],
    msg_hash: &[u8; 48],
    r_bytes: &[u8; 48],
    s_bytes: &[u8; 48],
) -> bool {
    if pub_uncompressed_97.len() != 97 || pub_uncompressed_97[0] != 0x04 {
        return false;
    }
    let Ok(qx) = <[u8; 48]>::try_from(&pub_uncompressed_97[1..49]) else {
        return false;
    };
    let Ok(qy) = <[u8; 48]>::try_from(&pub_uncompressed_97[49..97]) else {
        return false;
    };
    let Some(q) = JacobianPoint::from_affine_bytes(&qx, &qy) else {
        return false;
    };
    let Some(g) = JacobianPoint::from_affine_bytes(&GX_BYTES, &GY_BYTES) else {
        return false;
    };

    let r = limbs_from_be_bytes(r_bytes);
    let s = limbs_from_be_bytes(s_bytes);
    if is_zero_limbs(&r) || gte_limbs(&r, &N) || is_zero_limbs(&s) || gte_limbs(&s, &N) {
        return false;
    }

    let z = reduce_be_48_mod_n(msg_hash);
    let w = inv_mod_n(&s);
    let u1 = mul_mod_n(&z, &w);
    let u2 = mul_mod_n(&r, &w);

    let pt = g.scalar_mul(&u1).add(&q.scalar_mul(&u2));
    let Some((px, _)) = pt.to_affine_bytes() else {
        return false;
    };
    let v = reduce_be_48_mod_n(&px);
    v == r
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    fn hex_to_48(hex: &str) -> [u8; 48] {
        assert_eq!(hex.len(), 96);
        let mut out = [0u8; 48];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn rfc5903_p384_ecdh_test_vector() {
        // RFC 5903 Section 8.2 (384-bit Random ECP Group)
        let d_i = hex_to_48(
            "099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655\
             E35B538041E649EE3FAEF896783AB194",
        );
        let g_ix = hex_to_48(
            "667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6\
             DE3AC808ACB4BDB4C88732AEE95F41AA",
        );
        let g_iy = hex_to_48(
            "9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38E\
             EB9FCFF3C2C947DAE69B4C634573A81C",
        );

        let d_r = hex_to_48(
            "41CB0779B4BDB85D47846725FBEC3C9430FAB46CC8DC5060855CC9BDA0AA2942\
             E0308312916B8ED2960E4BD55A7448FC",
        );
        let g_rx = hex_to_48(
            "E558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D\
             0D1AC43A0336DEF96FDA41D0774A3571",
        );
        let g_ry = hex_to_48(
            "DCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FF\
             F83FA40142209DFF5EAAD96DB9E6386C",
        );

        let expected_shared = hex_to_48(
            "11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4\
             D603135569B9E9D09CF5D4A270F59746",
        );

        let sk_i = SecretKey::from_bytes(&d_i).unwrap();
        let (pub_ix, pub_iy) = sk_i.public_key().unwrap();
        assert_eq!(pub_ix, g_ix);
        assert_eq!(pub_iy, g_iy);

        let sk_r = SecretKey::from_bytes(&d_r).unwrap();
        let (pub_rx, pub_ry) = sk_r.public_key().unwrap();
        assert_eq!(pub_rx, g_rx);
        assert_eq!(pub_ry, g_ry);

        let shared_ir = sk_i.ecdh(&g_rx, &g_ry).unwrap();
        let shared_ri = sk_r.ecdh(&g_ix, &g_iy).unwrap();
        assert_eq!(*shared_ir, expected_shared);
        assert_eq!(*shared_ri, expected_shared);
    }

    #[test]
    fn rejects_invalid_scalars_and_off_curve_points() {
        assert!(SecretKey::from_bytes(&[0u8; 48]).is_err());
        assert!(SecretKey::from_bytes(&[0xffu8; 48]).is_err());
        let n_bytes = limbs_to_be_bytes(&N);
        assert!(SecretKey::from_bytes(&n_bytes).is_err());

        let mut one = [0u8; 48];
        one[47] = 1;
        let sk = SecretKey::from_bytes(&one).unwrap();
        assert_eq!(sk.public_key().unwrap(), (GX_BYTES, GY_BYTES));

        let mut bad_y = GY_BYTES;
        bad_y[47] ^= 1;
        assert!(sk.ecdh(&GX_BYTES, &bad_y).is_err());

        let p_bytes = limbs_to_be_bytes(&P);
        assert!(sk.ecdh(&p_bytes, &GY_BYTES).is_err());
    }

    #[test]
    fn ecdsa_p384_sign_and_verify_roundtrip() {
        // RFC 6979 Appendix A.2.6 (ECDSA, 384 Bits, SHA-384, "sample")
        let priv_bytes = hex_to_48(
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8\
             96D5724E4C70A825F872C9EA60D2EDF5",
        );
        let sk = SecretKey::from_bytes(&priv_bytes).unwrap();
        let (px, py) = sk.public_key().unwrap();
        let mut pub97 = [0u8; 97];
        pub97[0] = 0x04;
        pub97[1..49].copy_from_slice(&px);
        pub97[49..97].copy_from_slice(&py);

        let digest: [u8; 48] = Sha384::digest(b"sample").into();
        let (r, s) = ecdsa_sign(&priv_bytes, &digest).unwrap();

        // RFC 6979 Appendix A.2.6 (ECDSA, 384 Bits, SHA-384, "sample")
        assert_eq!(
            r,
            hex_to_48(
                "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C\
                 81A648152E44ACF96E36DD1E80FABE46"
            )
        );
        assert_eq!(
            s,
            hex_to_48(
                "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F\
                 A329C145786E679E7B82C71A38628AC8"
            )
        );

        assert!(ecdsa_verify(&pub97, &digest, &r, &s));

        let mut bad_digest = digest;
        bad_digest[0] ^= 0x01;
        assert!(!ecdsa_verify(&pub97, &bad_digest, &r, &s));

        let mut bad_s = s;
        bad_s[47] ^= 0x01;
        assert!(!ecdsa_verify(&pub97, &digest, &r, &bad_s));
    }

    #[test]
    fn field_invert_and_windowed_scalar_mul_are_consistent() {
        for sample in [
            Fe::ONE,
            Fe::from_bytes(&GX_BYTES).unwrap(),
            Fe::from_bytes(&GY_BYTES).unwrap(),
            Fe([
                0xdead_beef_cafe_babe,
                0x0123_4567_89ab_cdef,
                0xfedc_ba98_7654_3210,
                0x1122_3344_5566_7788,
                0x99aa_bbcc_ddee_ff00,
                0x0011_2233_4455_6677,
            ]),
        ] {
            let inv = sample.invert();
            assert!(sample.mul(&inv) == Fe::ONE);
        }

        let k1 = [
            0x1234_5678_9abc_def0,
            0x0fed_cba9_8765_4321,
            0x1111,
            0x2222,
            0x3333,
            0x4444,
        ];
        let k2 = [
            0x0102_0304_0506_0708,
            0x1020_3040_5060_7080,
            0x5555,
            0x6666,
            0x7777,
            0x8888,
        ];
        let mut sum = [0u64; 6];
        let mut carry = 0u128;
        for i in 0..6 {
            let s = u128::from(k1[i]) + u128::from(k2[i]) + carry;
            sum[i] = s as u64;
            carry = s >> 64;
        }
        let g = JacobianPoint::from_affine_bytes(&GX_BYTES, &GY_BYTES).unwrap();
        let p_sum = g.scalar_mul(&sum).to_affine_bytes().unwrap();
        let p_add = g
            .scalar_mul(&k1)
            .add(&g.scalar_mul(&k2))
            .to_affine_bytes()
            .unwrap();
        assert_eq!(p_sum, p_add);
    }
}
