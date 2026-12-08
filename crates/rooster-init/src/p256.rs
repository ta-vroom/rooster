//! NIST P-256 (secp256r1) ECDH, point arithmetic, and ECDSA-SHA256 backed by `p256`.

#[cfg(any(feature = "ssh", test))]
use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use p256::elliptic_curve::sec1::ToEncodedPoint;
#[cfg(any(feature = "clevis", test))]
use p256::{AffinePoint, ProjectivePoint};
use p256::{PublicKey, SecretKey as InnerSecretKey};
use std::fs::File;
use std::io::{self, Read};
use zeroize::Zeroizing;

pub struct SecretKey {
    inner: InnerSecretKey,
}

fn parse_public_key_coords(px: &[u8; 32], py: &[u8; 32]) -> io::Result<PublicKey> {
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(px);
    sec1[33..65].copy_from_slice(py);
    PublicKey::from_sec1_bytes(&sec1)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "P-256 point is not on curve"))
}

fn encode_public_key_coords(pk: &PublicKey) -> io::Result<([u8; 32], [u8; 32])> {
    let pt = pk.to_encoded_point(false);
    let bytes = pt.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(io::Error::other("P-256 point is point at infinity"));
    }
    let x: [u8; 32] = bytes[1..33].try_into().unwrap();
    let y: [u8; 32] = bytes[33..65].try_into().unwrap();
    Ok((x, y))
}

#[cfg(any(feature = "clevis", test))]
fn encode_projective_coords(pt: ProjectivePoint, op: &str) -> io::Result<([u8; 32], [u8; 32])> {
    let affine = AffinePoint::from(pt);
    let pk = PublicKey::from_affine(affine).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("P-256 {op} produced point at infinity"),
        )
    })?;
    encode_public_key_coords(&pk)
}

impl SecretKey {
    pub fn from_bytes(bytes: &[u8; 32]) -> io::Result<Self> {
        let inner = InnerSecretKey::from_slice(bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid P-256 secret scalar")
        })?;
        Ok(Self { inner })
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
        encode_public_key_coords(&self.inner.public_key())
    }

    #[cfg(any(feature = "fido2", feature = "ssh", test))]
    pub fn ecdh(&self, peer_x: &[u8; 32], peer_y: &[u8; 32]) -> io::Result<Zeroizing<[u8; 32]>> {
        let peer_pk = parse_public_key_coords(peer_x, peer_y)?;
        let shared =
            p256::ecdh::diffie_hellman(self.inner.to_nonzero_scalar(), peer_pk.as_affine());
        let out: [u8; 32] = (*shared.raw_secret_bytes()).into();
        Ok(Zeroizing::new(out))
    }

    #[cfg(any(feature = "clevis", test))]
    pub fn scalar_mul_point(
        &self,
        px: &[u8; 32],
        py: &[u8; 32],
    ) -> io::Result<([u8; 32], [u8; 32])> {
        let pk = parse_public_key_coords(px, py)?;
        let pt = ProjectivePoint::from(pk.as_affine()) * *self.inner.to_nonzero_scalar();
        encode_projective_coords(pt, "scalar multiplication")
    }
}

#[cfg(any(feature = "clevis", test))]
pub fn point_add(
    ax: &[u8; 32],
    ay: &[u8; 32],
    bx: &[u8; 32],
    by: &[u8; 32],
) -> io::Result<([u8; 32], [u8; 32])> {
    let a = parse_public_key_coords(ax, ay)?;
    let b = parse_public_key_coords(bx, by)?;
    let sum = ProjectivePoint::from(a.as_affine()) + ProjectivePoint::from(b.as_affine());
    encode_projective_coords(sum, "point addition")
}

#[cfg(any(feature = "clevis", test))]
pub fn point_sub(
    ax: &[u8; 32],
    ay: &[u8; 32],
    bx: &[u8; 32],
    by: &[u8; 32],
) -> io::Result<([u8; 32], [u8; 32])> {
    let a = parse_public_key_coords(ax, ay)?;
    let b = parse_public_key_coords(bx, by)?;
    let diff = ProjectivePoint::from(a.as_affine()) - ProjectivePoint::from(b.as_affine());
    encode_projective_coords(diff, "point subtraction")
}

/// Deterministic RFC 6979 ECDSA-P256 signing over a 32-byte SHA-256 digest.
/// Returns `(r, s)` as 32-byte big-endian integers.
#[cfg(any(feature = "ssh", test))]
pub fn ecdsa_sign(priv_key: &[u8; 32], msg_hash: &[u8; 32]) -> io::Result<([u8; 32], [u8; 32])> {
    let signing_key = SigningKey::from_slice(priv_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid P-256 secret scalar"))?;
    let sig: Signature = signing_key
        .sign_prehash(msg_hash)
        .map_err(|e| io::Error::other(format!("ECDSA-P256 sign failed: {e}")))?;
    let (r, s) = sig.split_bytes();
    Ok((r.into(), s.into()))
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
    let Ok(vk) = VerifyingKey::from_sec1_bytes(pub_uncompressed_65) else {
        return false;
    };
    let Ok(sig) = Signature::from_scalars(*r_bytes, *s_bytes) else {
        return false;
    };
    vk.verify_prehash(msg_hash, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    const P_BYTES: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ];
    const N_BYTES: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    const GX_BYTES: [u8; 32] = [
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96,
    ];
    const GY_BYTES: [u8; 32] = [
        0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
        0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf,
        0x51, 0xf5,
    ];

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
        assert!(SecretKey::from_bytes(&N_BYTES).is_err());

        let sk = SecretKey::from_bytes(&hex_to_32(
            "0000000000000000000000000000000000000000000000000000000000000001",
        ))
        .unwrap();
        assert_eq!(sk.public_key().unwrap(), (GX_BYTES, GY_BYTES));

        let mut bad_y = GY_BYTES;
        bad_y[31] ^= 1;
        assert!(sk.ecdh(&GX_BYTES, &bad_y).is_err());

        assert!(sk.ecdh(&P_BYTES, &GY_BYTES).is_err());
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

        assert_eq!(
            r,
            hex_to_32("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716")
        );
        assert!(ecdsa_verify(&pub65, &digest, &r, &s));

        // RFC 6979 raw high-S vector also verifies cleanly.
        let rfc_s = hex_to_32("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8");
        assert!(ecdsa_verify(&pub65, &digest, &r, &rfc_s));

        let mut bad_digest = digest;
        bad_digest[0] ^= 0x01;
        assert!(!ecdsa_verify(&pub65, &bad_digest, &r, &s));

        let mut bad_s = s;
        bad_s[31] ^= 0x01;
        assert!(!ecdsa_verify(&pub65, &digest, &r, &bad_s));
    }

    #[test]
    fn ecmr_blinding_and_unblinding_matches_ecdh() {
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

        let (xx, xy) = point_add(&ex, &ey, &ep_x, &ep_y).unwrap();
        let (yx, yy) = d_s.scalar_mul_point(&xx, &xy).unwrap();
        let (bx, by) = e_blind.scalar_mul_point(&sx, &sy).unwrap();
        let (zx, _zy) = point_sub(&yx, &yy, &bx, &by).unwrap();

        let expected = d_e.ecdh(&sx, &sy).unwrap();
        assert_eq!(zx, *expected);
    }
}
