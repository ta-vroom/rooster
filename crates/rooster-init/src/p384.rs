//! NIST P-384 (secp384r1) ECDH and ECDSA-SHA384 backed by `p384`.

use p384::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use p384::elliptic_curve::sec1::ToEncodedPoint;
use p384::{PublicKey, SecretKey as InnerSecretKey};
use std::fs::File;
use std::io::{self, Read};
use zeroize::Zeroizing;

pub struct SecretKey {
    inner: InnerSecretKey,
}

fn parse_public_key_coords(px: &[u8; 48], py: &[u8; 48]) -> io::Result<PublicKey> {
    let mut sec1 = [0u8; 97];
    sec1[0] = 0x04;
    sec1[1..49].copy_from_slice(px);
    sec1[49..97].copy_from_slice(py);
    PublicKey::from_sec1_bytes(&sec1)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "P-384 point is not on curve"))
}

fn encode_public_key_coords(pk: &PublicKey) -> io::Result<([u8; 48], [u8; 48])> {
    let pt = pk.to_encoded_point(false);
    let bytes = pt.as_bytes();
    if bytes.len() != 97 || bytes[0] != 0x04 {
        return Err(io::Error::other("P-384 point is point at infinity"));
    }
    let x: [u8; 48] = bytes[1..49].try_into().unwrap();
    let y: [u8; 48] = bytes[49..97].try_into().unwrap();
    Ok((x, y))
}

impl SecretKey {
    pub fn from_bytes(bytes: &[u8; 48]) -> io::Result<Self> {
        let inner = InnerSecretKey::from_slice(bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid P-384 secret scalar")
        })?;
        Ok(Self { inner })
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

    pub fn to_be_bytes(&self) -> Zeroizing<[u8; 48]> {
        Zeroizing::new(self.inner.to_bytes().into())
    }

    pub fn public_key(&self) -> io::Result<([u8; 48], [u8; 48])> {
        encode_public_key_coords(&self.inner.public_key())
    }

    pub fn ecdh(&self, peer_x: &[u8; 48], peer_y: &[u8; 48]) -> io::Result<Zeroizing<[u8; 48]>> {
        let peer_pk = parse_public_key_coords(peer_x, peer_y)?;
        let shared =
            p384::ecdh::diffie_hellman(self.inner.to_nonzero_scalar(), peer_pk.as_affine());
        let out: [u8; 48] = (*shared.raw_secret_bytes()).into();
        Ok(Zeroizing::new(out))
    }
}

/// Deterministic RFC 6979 ECDSA-P384 signing over a 48-byte SHA-384 digest.
/// Returns `(r, s)` as 48-byte big-endian integers.
pub fn ecdsa_sign(priv_key: &[u8; 48], msg_hash: &[u8; 48]) -> io::Result<([u8; 48], [u8; 48])> {
    let signing_key = SigningKey::from_slice(priv_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid P-384 secret scalar"))?;
    let sig: Signature = signing_key
        .sign_prehash(msg_hash)
        .map_err(|e| io::Error::other(format!("ECDSA-P384 sign failed: {e}")))?;
    let (r, s) = sig.split_bytes();
    Ok((r.into(), s.into()))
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
    let Ok(vk) = VerifyingKey::from_sec1_bytes(pub_uncompressed_97) else {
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
    use sha2::{Digest, Sha384};

    const P_BYTES: [u8; 48] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
        0xff, 0xff, 0xff,
    ];
    const N_BYTES: [u8; 48] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37,
        0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc,
        0xc5, 0x29, 0x73,
    ];
    const GX_BYTES: [u8; 48] = [
        0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad,
        0x74, 0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54,
        0x2a, 0x38, 0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72,
        0x76, 0x0a, 0xb7,
    ];
    const GY_BYTES: [u8; 48] = [
        0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc,
        0x29, 0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0,
        0xb8, 0xc0, 0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90,
        0xea, 0x0e, 0x5f,
    ];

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
        assert!(SecretKey::from_bytes(&N_BYTES).is_err());

        let mut one = [0u8; 48];
        one[47] = 1;
        let sk = SecretKey::from_bytes(&one).unwrap();
        assert_eq!(sk.public_key().unwrap(), (GX_BYTES, GY_BYTES));

        let mut bad_y = GY_BYTES;
        bad_y[47] ^= 1;
        assert!(sk.ecdh(&GX_BYTES, &bad_y).is_err());

        assert!(sk.ecdh(&P_BYTES, &GY_BYTES).is_err());
    }

    #[test]
    fn ecdsa_p384_sign_and_verify_roundtrip() {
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
}
