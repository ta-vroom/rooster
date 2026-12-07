#[cfg(any(feature = "ssh", test))]
use hmac::{Hmac, KeyInit, Mac};
#[cfg(any(feature = "ssh", test))]
use sha2::Sha256;
use std::fs::File;
use std::io::{self, Read};
use zeroize::{Zeroize, Zeroizing};

/// NIST P-256 prime modulus: p = 2^256 - 2^224 + 2^192 + 2^96 - 1 (little-endian limbs).
const P: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

/// Curve order n (little-endian limbs).
const N: [u64; 4] = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

/// R mod p = 2^256 mod p (Montgomery representation of 1).
const R_MOD_P: [u64; 4] = [
    0x0000_0000_0000_0001,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_fffe,
];

/// R^2 mod p = (2^256)^2 mod p, computed at compile time.
const R2_MOD_P: [u64; 4] = compute_r2_mod_p();

/// Curve parameter b (big-endian bytes -> little-endian limbs).
const B_BYTES: [u8; 32] = [
    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
    0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
];

/// Base point Gx.
const GX_BYTES: [u8; 32] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
];

/// Base point Gy.
const GY_BYTES: [u8; 32] = [
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

const fn cmp_limbs(a: &[u64; 4], b: &[u64; 4]) -> core::cmp::Ordering {
    let mut i = 4;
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

const fn gte_limbs(a: &[u64; 4], b: &[u64; 4]) -> bool {
    !matches!(cmp_limbs(a, b), core::cmp::Ordering::Less)
}

const fn is_zero_limbs(a: &[u64; 4]) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

const fn add_limbs(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    let mut i = 0;
    while i < 4 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
        i += 1;
    }
    (out, carry as u64)
}

const fn sub_limbs(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    let mut i = 0;
    while i < 4 {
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

const fn reduce_p(a: [u64; 4], carry: u64) -> [u64; 4] {
    let (subbed, borrow) = sub_limbs(&a, &P);
    if carry != 0 || borrow == 0 { subbed } else { a }
}

const fn fe_add_raw(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (sum, carry) = add_limbs(a, b);
    reduce_p(sum, carry)
}

const fn compute_r2_mod_p() -> [u64; 4] {
    let mut acc = R_MOD_P;
    let mut i = 0;
    while i < 256 {
        acc = fe_add_raw(&acc, &acc);
        i += 1;
    }
    acc
}

fn limbs_from_be_bytes(bytes: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
        u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
    ]
}

fn limbs_to_be_bytes(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&limbs[3].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[2].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[1].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

/// Field element in F_p stored in Montgomery form (`a * R mod p`).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Fe([u64; 4]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self(R_MOD_P);

    fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let limbs = limbs_from_be_bytes(bytes);
        if gte_limbs(&limbs, &P) {
            return None;
        }
        Some(Self(limbs).mul(&Self(R2_MOD_P)))
    }

    fn to_bytes(self) -> [u8; 32] {
        let normal = self.mul(&Self([1, 0, 0, 0]));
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

    #[cfg(any(feature = "clevis", test))]
    fn neg(&self) -> Self {
        if self.is_zero() {
            Self::ZERO
        } else {
            let (diff, _) = sub_limbs(&P, &self.0);
            Self(diff)
        }
    }

    /// CIOS Montgomery multiplication: computes `a * b * R^-1 mod p`.
    /// Because `P[0] == u64::MAX`, `-p^-1 mod 2^64 == 1`, so `m = t[0]`.
    fn mul(&self, rhs: &Self) -> Self {
        let mut t = [0u64; 5];

        for &a in &self.0 {
            // t += a * rhs
            let mut c = 0u128;
            for (slot, &b) in t.iter_mut().zip(&rhs.0) {
                let prod = (a as u128) * (b as u128) + (*slot as u128) + c;
                *slot = prod as u64;
                c = prod >> 64;
            }
            let sum = (t[4] as u128) + c;
            t[4] = sum as u64;
            let carry2 = (sum >> 64) as u64;

            // Montgomery reduction step
            let m = t[0];
            let mut c = ((m as u128) * (P[0] as u128) + (t[0] as u128)) >> 64;
            for j in 1..4 {
                let prod = (m as u128) * (P[j] as u128) + (t[j] as u128) + c;
                t[j - 1] = prod as u64;
                c = prod >> 64;
            }
            let sum = (t[4] as u128) + c;
            t[3] = sum as u64;
            t[4] = carry2 + ((sum >> 64) as u64);
        }

        Self(reduce_p([t[0], t[1], t[2], t[3]], t[4]))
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
    /// `p - 2 = 0xffffffff_00000001_00000000_00000000_00000000_ffffffff_ffffffff_fffffffd`.
    fn invert(&self) -> Self {
        let f2 = self.square().mul(self);
        let f3 = f2.square().mul(self);
        let f6 = f3.square_n(3).mul(&f3);
        let f12 = f6.square_n(6).mul(&f6);
        let f15 = f12.square_n(3).mul(&f3);
        let f30 = f15.square_n(15).mul(&f15);
        let f32 = f30.square_n(2).mul(&f2);

        let r = f32.square_n(32).mul(self);
        let r = r.square_n(128).mul(&f32);
        let r = r.square_n(32).mul(&f32);
        let r = r.square_n(30).mul(&f30);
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

    fn from_affine_bytes(x_bytes: &[u8; 32], y_bytes: &[u8; 32]) -> Option<Self> {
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

    fn to_affine_bytes(self) -> Option<([u8; 32], [u8; 32])> {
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
        let alpha = alpha.double().add(&alpha); // 3 * (X1 - Z1^2) * (X1 + Z1^2)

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

    /// General Jacobian point addition (`add-2007-bl`, handling identity and P == +-Q).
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

    fn scalar_mul(&self, scalar_limbs: &[u64; 4]) -> Self {
        if self.is_infinity() || scalar_limbs.iter().all(|&l| l == 0) {
            return Self::INFINITY;
        }

        let mut table = [Self::INFINITY; 15];
        table[0] = *self;
        table[1] = self.double();
        for i in 2..15 {
            table[i] = table[i - 1].add(self);
        }

        // Normalize 1P..15P to affine coordinates using Montgomery's batch inversion.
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
    scalar: [u64; 4],
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.scalar.zeroize();
    }
}

impl SecretKey {
    pub fn from_bytes(bytes: &[u8; 32]) -> io::Result<Self> {
        let limbs = limbs_from_be_bytes(bytes);
        if is_zero_limbs(&limbs) || gte_limbs(&limbs, &N) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid P-256 secret scalar",
            ));
        }
        Ok(Self { scalar: limbs })
    }

    pub fn generate() -> io::Result<Self> {
        let mut f = File::open("/dev/urandom")?;
        let mut buf = Zeroizing::new([0u8; 32]);
        loop {
            f.read_exact(&mut *buf)?;
            if let Ok(sk) = Self::from_bytes(&buf) {
                return Ok(sk);
            }
        }
    }

    pub fn public_key(&self) -> io::Result<([u8; 32], [u8; 32])> {
        let g = JacobianPoint::from_affine_bytes(&GX_BYTES, &GY_BYTES)
            .ok_or_else(|| io::Error::other("internal P-256 generator invalid"))?;
        let pub_pt = g.scalar_mul(&self.scalar);
        pub_pt
            .to_affine_bytes()
            .ok_or_else(|| io::Error::other("P-256 public key is point at infinity"))
    }

    #[cfg(any(feature = "fido2", feature = "ssh", test))]
    pub fn ecdh(&self, peer_x: &[u8; 32], peer_y: &[u8; 32]) -> io::Result<Zeroizing<[u8; 32]>> {
        let peer = JacobianPoint::from_affine_bytes(peer_x, peer_y).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "peer P-256 public key is not on curve",
            )
        })?;
        let shared = peer.scalar_mul(&self.scalar);
        let (x, _y) = shared.to_affine_bytes().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "P-256 ECDH produced point at infinity",
            )
        })?;
        Ok(Zeroizing::new(x))
    }

    #[cfg(any(feature = "clevis", test))]
    pub fn scalar_mul_point(
        &self,
        px: &[u8; 32],
        py: &[u8; 32],
    ) -> io::Result<([u8; 32], [u8; 32])> {
        let pt = JacobianPoint::from_affine_bytes(px, py).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "P-256 point is not on curve")
        })?;
        pt.scalar_mul(&self.scalar)
            .to_affine_bytes()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "P-256 scalar multiplication produced point at infinity",
                )
            })
    }
}

#[cfg(any(feature = "clevis", test))]
pub fn point_add(
    ax: &[u8; 32],
    ay: &[u8; 32],
    bx: &[u8; 32],
    by: &[u8; 32],
) -> io::Result<([u8; 32], [u8; 32])> {
    let a = JacobianPoint::from_affine_bytes(ax, ay).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "P-256 point A is not on curve")
    })?;
    let b = JacobianPoint::from_affine_bytes(bx, by).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "P-256 point B is not on curve")
    })?;
    a.add(&b).to_affine_bytes().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "P-256 point addition produced point at infinity",
        )
    })
}

#[cfg(any(feature = "clevis", test))]
pub fn point_sub(
    ax: &[u8; 32],
    ay: &[u8; 32],
    bx: &[u8; 32],
    by: &[u8; 32],
) -> io::Result<([u8; 32], [u8; 32])> {
    let a = JacobianPoint::from_affine_bytes(ax, ay).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "P-256 point A is not on curve")
    })?;
    let b = JacobianPoint::from_affine_bytes(bx, by).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "P-256 point B is not on curve")
    })?;
    let neg_b = JacobianPoint {
        x: b.x,
        y: b.y.neg(),
        z: b.z,
    };
    a.add(&neg_b).to_affine_bytes().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "P-256 point subtraction produced point at infinity",
        )
    })
}

#[cfg(any(feature = "ssh", test))]
fn reduce_n(a: [u64; 4], carry: u64) -> [u64; 4] {
    let (subbed, borrow) = sub_limbs(&a, &N);
    if carry != 0 || borrow == 0 { subbed } else { a }
}

#[cfg(any(feature = "ssh", test))]
fn add_mod_n(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (sum, carry) = add_limbs(a, b);
    reduce_n(sum, carry)
}

#[cfg(any(feature = "ssh", test))]
fn mul_mod_n(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut acc = [0u64; 4];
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

#[cfg(any(feature = "ssh", test))]
fn inv_mod_n(a: &[u64; 4]) -> [u64; 4] {
    let (n_minus_2, _) = sub_limbs(&N, &[2, 0, 0, 0]);
    let mut res = [1u64, 0, 0, 0];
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

#[cfg(any(feature = "ssh", test))]
fn reduce_be_32_mod_n(bytes: &[u8; 32]) -> [u64; 4] {
    let limbs = limbs_from_be_bytes(bytes);
    if gte_limbs(&limbs, &N) {
        sub_limbs(&limbs, &N).0
    } else {
        limbs
    }
}

#[cfg(any(feature = "ssh", test))]
fn hmac_sha256_chunks(key: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key size");
    for c in chunks {
        mac.update(c);
    }
    mac.finalize().into_bytes().into()
}

/// Deterministic RFC 6979 ECDSA-P256 signing over a 32-byte SHA-256 digest.
/// Returns `(r, s)` as 32-byte big-endian integers.
#[cfg(any(feature = "ssh", test))]
pub fn ecdsa_sign(priv_key: &[u8; 32], msg_hash: &[u8; 32]) -> io::Result<([u8; 32], [u8; 32])> {
    let d_sk = SecretKey::from_bytes(priv_key)?;
    let z = reduce_be_32_mod_n(msg_hash);
    let g = JacobianPoint::from_affine_bytes(&GX_BYTES, &GY_BYTES)
        .ok_or_else(|| io::Error::other("internal P-256 generator invalid"))?;

    // RFC 6979 Section 3.2 with SHA-256
    let mut v = [0x01u8; 32];
    let mut k_hmac = Zeroizing::new([0x00u8; 32]);
    let z_bytes = limbs_to_be_bytes(&z);

    *k_hmac = hmac_sha256_chunks(&*k_hmac, &[&v, &[0x00], priv_key, &z_bytes]);
    v = hmac_sha256_chunks(&*k_hmac, &[&v]);
    *k_hmac = hmac_sha256_chunks(&*k_hmac, &[&v, &[0x01], priv_key, &z_bytes]);
    v = hmac_sha256_chunks(&*k_hmac, &[&v]);

    loop {
        v = hmac_sha256_chunks(&*k_hmac, &[&v]);

        let mut k_cand_bytes = Zeroizing::new(v);
        if let Ok(k_sk) = SecretKey::from_bytes(&k_cand_bytes)
            && let Some((rx, _)) = g.scalar_mul(&k_sk.scalar).to_affine_bytes()
        {
            let r = reduce_be_32_mod_n(&rx);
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

        *k_hmac = hmac_sha256_chunks(&*k_hmac, &[&v, &[0x00]]);
        v = hmac_sha256_chunks(&*k_hmac, &[&v]);
    }
}

/// Verifies an ECDSA-P256 signature `(r, s)` over a 32-byte digest against a 65-byte uncompressed point (`0x04 || x || y`).
#[cfg(any(feature = "ssh", test))]
pub fn ecdsa_verify(
    pub_uncompressed_65: &[u8],
    msg_hash: &[u8; 32],
    r_bytes: &[u8; 32],
    s_bytes: &[u8; 32],
) -> bool {
    if pub_uncompressed_65.len() != 65 || pub_uncompressed_65[0] != 0x04 {
        return false;
    }
    let Ok(qx) = <[u8; 32]>::try_from(&pub_uncompressed_65[1..33]) else {
        return false;
    };
    let Ok(qy) = <[u8; 32]>::try_from(&pub_uncompressed_65[33..65]) else {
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

    let z = reduce_be_32_mod_n(msg_hash);
    let w = inv_mod_n(&s);
    let u1 = mul_mod_n(&z, &w);
    let u2 = mul_mod_n(&r, &w);

    let pt = g.scalar_mul(&u1).add(&q.scalar_mul(&u2));
    let Some((px, _)) = pt.to_affine_bytes() else {
        return false;
    };
    let v = reduce_be_32_mod_n(&px);
    v == r
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    fn hex_to_32(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn rfc5903_p256_ecdh_test_vector() {
        // RFC 5903 Section 8.1 (256-bit Random ECP Group)
        let d_i = hex_to_32("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433");
        let g_ix = hex_to_32("DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180");
        let g_iy = hex_to_32("5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3");

        let d_r = hex_to_32("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53");
        let g_rx = hex_to_32("D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63");
        let g_ry = hex_to_32("56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB");

        let expected_shared =
            hex_to_32("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE");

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
        assert!(SecretKey::from_bytes(&[0u8; 32]).is_err());
        assert!(SecretKey::from_bytes(&[0xffu8; 32]).is_err());
        let n_bytes = limbs_to_be_bytes(&N);
        assert!(SecretKey::from_bytes(&n_bytes).is_err());

        let sk = SecretKey::from_bytes(&hex_to_32(
            "0000000000000000000000000000000000000000000000000000000000000001",
        ))
        .unwrap();
        assert_eq!(sk.public_key().unwrap(), (GX_BYTES, GY_BYTES));

        // Perturb Gy by 1 -> off-curve
        let mut bad_y = GY_BYTES;
        bad_y[31] ^= 1;
        assert!(sk.ecdh(&GX_BYTES, &bad_y).is_err());

        // Coordinate >= p -> rejected
        let p_bytes = limbs_to_be_bytes(&P);
        assert!(sk.ecdh(&p_bytes, &GY_BYTES).is_err());
    }

    #[test]
    fn ecdsa_sign_and_verify_roundtrip() {
        let priv_bytes =
            hex_to_32("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let sk = SecretKey::from_bytes(&priv_bytes).unwrap();
        let (px, py) = sk.public_key().unwrap();
        let mut pub65 = [0u8; 65];
        pub65[0] = 0x04;
        pub65[1..33].copy_from_slice(&px);
        pub65[33..65].copy_from_slice(&py);

        let digest: [u8; 32] = Sha256::digest(b"sample").into();
        let (r, s) = ecdsa_sign(&priv_bytes, &digest).unwrap();

        // RFC 6979 P-256 SHA-256("sample") expected test vector
        assert_eq!(
            r,
            hex_to_32("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716")
        );
        assert_eq!(
            s,
            hex_to_32("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")
        );

        assert!(ecdsa_verify(&pub65, &digest, &r, &s));

        // Tampered digest fails
        let mut bad_digest = digest;
        bad_digest[0] ^= 0x01;
        assert!(!ecdsa_verify(&pub65, &bad_digest, &r, &s));

        // Tampered signature fails
        let mut bad_s = s;
        bad_s[31] ^= 0x01;
        assert!(!ecdsa_verify(&pub65, &digest, &r, &bad_s));
    }

    #[test]
    fn ecmr_blinding_and_unblinding_matches_ecdh() {
        // Server key S = d_s * G, provision ephemeral E = d_e * G, blinding key e
        let d_s = SecretKey::from_bytes(&hex_to_32(
            "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433",
        ))
        .unwrap();
        let (sx, sy) = d_s.public_key().unwrap();

        let d_e = SecretKey::from_bytes(&hex_to_32(
            "C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53",
        ))
        .unwrap();
        let (ex, ey) = d_e.public_key().unwrap();

        let e_blind = SecretKey::from_bytes(&hex_to_32(
            "11223344556677889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF",
        ))
        .unwrap();
        let (ep_x, ep_y) = e_blind.public_key().unwrap();

        // Blind: X = E + e*G
        let (xx, xy) = point_add(&ex, &ey, &ep_x, &ep_y).unwrap();
        // Server: Y = d_s * X
        let (yx, yy) = d_s.scalar_mul_point(&xx, &xy).unwrap();
        // Client unblind: B = e * S, Z = Y - B = d_s * E
        let (bx, by) = e_blind.scalar_mul_point(&sx, &sy).unwrap();
        let (zx, _zy) = point_sub(&yx, &yy, &bx, &by).unwrap();

        let expected = d_e.ecdh(&sx, &sy).unwrap();
        assert_eq!(zx, *expected);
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
            ]),
        ] {
            let inv = sample.invert();
            assert!(sample.mul(&inv) == Fe::ONE);
        }

        let k1 = [0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321, 0x1111, 0x2222];
        let k2 = [0x0102_0304_0506_0708, 0x1020_3040_5060_7080, 0x3333, 0x4444];
        let mut sum = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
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
