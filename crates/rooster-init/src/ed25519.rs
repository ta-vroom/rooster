//! RFC 8032 Ed25519 and RFC 7748 X25519 backed by `ed25519-dalek` and `x25519-dalek`.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519 as dalek_x25519};

/// Derives the 32-byte Ed25519 public key from a 32-byte private seed.
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Signs `msg` using the 32-byte Ed25519 private `seed` per RFC 8032 §5.1.6.
pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    SigningKey::from_bytes(seed).sign(msg).to_bytes()
}

/// Verifies a 64-byte Ed25519 signature over `msg` against a 32-byte public key per RFC 8032 §5.1.7.
pub fn ed25519_verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let signature = Signature::from_bytes(sig);
    vk.verify(msg, &signature).is_ok()
}

/// Computes the X25519 scalar multiplication per RFC 7748 Section 5.
pub fn x25519(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    dalek_x25519(*scalar, *u_bytes)
}

/// Computes the X25519 public key from a 32-byte private scalar.
pub fn x25519_public_key(scalar: &[u8; 32]) -> [u8; 32] {
    dalek_x25519(*scalar, X25519_BASEPOINT_BYTES)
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

        let mut bad_sig = sig3;
        bad_sig[63] ^= 0x01;
        assert!(!ed25519_verify(&pk3, &[0xaf, 0x82], &bad_sig));
    }

    #[test]
    fn rfc7748_x25519_test_vectors() {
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
