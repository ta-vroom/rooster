//! FIPS 203 ML-KEM-768 encapsulation backed by `ml-kem`.

use ml_kem::kem::EncapsulationKey;
use ml_kem::{EncapsulateDeterministic, Encoded, EncodedSizeUser, MlKem768Params};
use std::fs::File;
use std::io::{self, Read};
use zeroize::Zeroizing;

pub const EK_LEN: usize = 1184;
pub const CT_LEN: usize = 1088;
pub const SS_LEN: usize = 32;

const Q: u16 = 3329;

fn validate_encapsulation_key_modulus(ek: &[u8]) -> io::Result<()> {
    // FIPS 203 §7.2 encapsulation key modulus check: each 12-bit coefficient < q.
    for chunk in ek[..1152].as_chunks::<3>().0 {
        let c0 = u16::from(chunk[0]) | ((u16::from(chunk[1]) & 0x0f) << 8);
        let c1 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
        if c0 >= Q || c1 >= Q {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid ML-KEM-768 encapsulation key coefficient >= q",
            ));
        }
    }
    Ok(())
}

/// FIPS 203 ML-KEM.Encaps_internal(ek, m).
pub fn encaps_deterministic(
    ek: &[u8],
    m: &[u8; 32],
) -> io::Result<([u8; CT_LEN], Zeroizing<[u8; SS_LEN]>)> {
    let ek_arr: [u8; EK_LEN] = ek.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid ML-KEM-768 encapsulation key length {} (expected {EK_LEN})",
                ek.len()
            ),
        )
    })?;
    validate_encapsulation_key_modulus(&ek_arr)?;

    let encoded: Encoded<EncapsulationKey<MlKem768Params>> = ek_arr.into();
    let ek_obj = EncapsulationKey::<MlKem768Params>::from_bytes(&encoded);
    let (ct, ss) = ek_obj
        .encapsulate_deterministic(&(*m).into())
        .map_err(|_| io::Error::other("ML-KEM-768 encapsulation failed"))?;

    let ct_bytes: [u8; CT_LEN] = ct.as_slice().try_into().unwrap();
    let ss_bytes: [u8; SS_LEN] = ss.as_slice().try_into().unwrap();
    Ok((ct_bytes, Zeroizing::new(ss_bytes)))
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
    use ml_kem::kem::Decapsulate;
    use ml_kem::{KemCore, MlKem768};

    #[test]
    fn mlkem768_keygen_encaps_decaps_roundtrip() {
        let d = [0x11u8; 32];
        let z = [0x22u8; 32];
        let m = [0x33u8; 32];
        let (dk, ek_obj) = MlKem768::generate_deterministic(&d.into(), &z.into());
        let ek: [u8; EK_LEN] = ek_obj.as_bytes().as_slice().try_into().unwrap();

        let (ct, ss_enc) = encaps_deterministic(&ek, &m).unwrap();
        let ss_dec = dk.decapsulate(&ct.into()).unwrap();
        assert_eq!(&*ss_enc, ss_dec.as_slice());

        // Implicit rejection on modified ciphertext
        let mut bad_ct = ct;
        bad_ct[0] ^= 0x01;
        let ss_bad = dk.decapsulate(&bad_ct.into()).unwrap();
        assert_ne!(&*ss_enc, ss_bad.as_slice());

        // Encapsulation key coefficient >= q must be rejected
        let mut bad_ek = ek;
        bad_ek[0] = 0xff;
        bad_ek[1] = 0x0f; // 4095 >= 3329
        assert!(encaps_deterministic(&bad_ek, &m).is_err());
    }
}
