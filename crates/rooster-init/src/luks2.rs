use crate::log::Logger;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256, Block};
use argon2::{Algorithm, Argon2, Block as Argon2Block, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use pbkdf2::pbkdf2_hmac;
use serde::Deserialize;
use sha2::block_api::compress256;
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, HashSet};
use std::io::{self, Read, Seek, SeekFrom};
use xts_mode::{Xts128, get_tweak_default};
use zeroize::{Zeroize, Zeroizing};

const LUKS_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const LUKS1_HDR_LEN: usize = 592;
const LUKS1_NUM_KEYS: usize = 8;
const LUKS1_DIGEST_SIZE: usize = 20;
const LUKS1_SALT_SIZE: usize = 32;
const LUKS1_KEY_ENABLED: u32 = 0x00AC_71F3;
const LUKS2_BIN_HDR_LEN: usize = 4096;
const LUKS2_MAX_HDR_LEN: usize = 4 * 1024 * 1024;
const LUKS2_CSUM_OFFSET: usize = 448;
const LUKS2_CSUM_LEN: usize = 64;
const LUKS_SECTOR_SIZE: usize = 512;
#[cfg(any(feature = "clevis", test))]
const LUKSMETA_MAGIC: &[u8; 8] = b"LUKSMETA";
#[cfg(any(feature = "clevis", test))]
const CLEVIS_LUKSMETA_UUID: [u8; 16] = [
    0xcb, 0x6e, 0x89, 0x04, 0x81, 0xff, 0x40, 0xda, 0xa8, 0x4a, 0x07, 0xab, 0x9a, 0xb5, 0x71, 0x5e,
];

#[derive(Debug, Clone)]
pub struct Luks2Header {
    pub label: Option<String>,
    pub uuid: String,
    pub metadata: Luks2Metadata,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Luks2Metadata {
    #[serde(default)]
    pub keyslots: BTreeMap<String, Keyslot>,
    #[serde(default)]
    pub segments: BTreeMap<String, Segment>,
    #[serde(default)]
    pub digests: BTreeMap<String, DigestEntry>,
    #[serde(default)]
    pub tokens: BTreeMap<String, serde_json::Value>,
}

#[cfg(any(feature = "tpm2", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tpm2Token {
    pub id: String,
    pub keyslots: Vec<String>,
    pub blob: Vec<u8>,
    pub pcrs: Vec<u8>,
    pub pcr_bank: String,
    pub primary_alg: String,
    pub policy_hash: Option<String>,
    pub pin: bool,
}

#[cfg(any(feature = "fido2", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fido2Token {
    pub id: String,
    pub keyslots: Vec<String>,
    pub credential: Vec<u8>,
    pub salt: Vec<u8>,
    pub rp: String,
    pub client_pin_required: bool,
    pub up_required: bool,
    pub uv_required: Option<bool>,
}

#[cfg(any(feature = "clevis", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClevisToken {
    pub id: String,
    pub keyslots: Vec<String>,
    pub jwe: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks1Keyslot {
    pub index: usize,
    pub active: bool,
    pub iterations: u32,
    pub salt: [u8; LUKS1_SALT_SIZE],
    pub key_material_offset_sectors: u32,
    pub stripes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks1Header {
    pub cipher_name: String,
    pub cipher_mode: String,
    pub hash_spec: String,
    pub payload_offset_sectors: u32,
    pub key_bytes: u32,
    pub mk_digest: [u8; LUKS1_DIGEST_SIZE],
    pub mk_digest_salt: [u8; LUKS1_SALT_SIZE],
    pub mk_digest_iter: u32,
    pub uuid: String,
    pub keyslots: Vec<Luks1Keyslot>,
}

#[derive(Debug, Clone)]
pub enum LuksHeader {
    V1(Luks1Header),
    V2(Luks2Header),
}

impl LuksHeader {
    pub fn uuid(&self) -> &str {
        match self {
            LuksHeader::V1(h) => &h.uuid,
            LuksHeader::V2(h) => &h.uuid,
        }
    }

    pub fn label(&self) -> Option<&str> {
        match self {
            LuksHeader::V1(_) => None,
            LuksHeader::V2(h) => h.label.as_deref(),
        }
    }

    pub fn version(&self) -> u16 {
        match self {
            LuksHeader::V1(_) => 1,
            LuksHeader::V2(_) => 2,
        }
    }

    #[cfg(feature = "clevis")]
    pub fn clevis_tokens<R: Read + Seek>(&self, header_reader: &mut R) -> Vec<ClevisToken> {
        match self {
            LuksHeader::V1(h) => {
                let limit = u64::from(h.payload_offset_sectors).saturating_mul(512);
                parse_luksmeta_clevis_tokens(header_reader, limit).unwrap_or_default()
            }
            LuksHeader::V2(h) => h.clevis_tokens(),
        }
    }

    pub(crate) fn max_argon2_block_count(&self) -> usize {
        let LuksHeader::V2(h2) = self else {
            return 0;
        };
        let mut max_blocks = 0usize;
        for (_, slot) in ordered_luks2_keyslots(h2, None) {
            if slot.kind != "luks2" {
                continue;
            }
            let (Some(area), Some(kdf)) = (&slot.area, &slot.kdf) else {
                continue;
            };
            if kdf.kind != "argon2id" && kdf.kind != "argon2i" {
                continue;
            }
            let (Some(memory), Some(time), Some(cpus)) = (kdf.memory, kdf.time, kdf.cpus) else {
                continue;
            };
            if let Ok(params) = Params::new(memory, time, cpus, Some(area.key_size)) {
                max_blocks = max_blocks.max(params.block_count());
            }
        }
        max_blocks
    }
}

fn parse_token_keyslots(val: &serde_json::Value) -> Vec<String> {
    val.get("keyslots")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.as_str()
                        .map(ToString::to_string)
                        .or_else(|| item.as_u64().map(|n| n.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

impl Luks2Header {
    #[cfg(any(feature = "tpm2", test))]
    pub fn tpm2_tokens(&self) -> Vec<Tpm2Token> {
        let mut out = Vec::new();
        for (id, val) in &self.metadata.tokens {
            if val.get("type").and_then(|v| v.as_str()) != Some("systemd-tpm2") {
                continue;
            }
            let Some(blob_b64) = val.get("tpm2-blob").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(blob) = BASE64.decode(blob_b64.as_bytes()) else {
                continue;
            };

            let keyslots = parse_token_keyslots(val);

            let pcrs = val
                .get("tpm2-pcrs")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| item.as_u64().and_then(|n| u8::try_from(n).ok()))
                        .collect()
                })
                .unwrap_or_default();

            let pcr_bank = val
                .get("tpm2-pcr-bank")
                .and_then(|v| v.as_str())
                .unwrap_or("sha256")
                .to_string();

            let primary_alg = val
                .get("tpm2-primary-alg")
                .and_then(|v| v.as_str())
                .unwrap_or("ecc")
                .to_string();

            let policy_hash = val
                .get("tpm2-policy-hash")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);

            let pin = val
                .get("tpm2-pin")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            out.push(Tpm2Token {
                id: id.clone(),
                keyslots,
                blob,
                pcrs,
                pcr_bank,
                primary_alg,
                policy_hash,
                pin,
            });
        }
        out
    }

    #[cfg(any(feature = "fido2", test))]
    pub fn fido2_tokens(&self) -> Vec<Fido2Token> {
        let mut out = Vec::new();
        for (id, val) in &self.metadata.tokens {
            if val.get("type").and_then(|v| v.as_str()) != Some("systemd-fido2") {
                continue;
            }
            let Some(cred_b64) = val.get("fido2-credential").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(credential) = BASE64.decode(cred_b64.as_bytes()) else {
                continue;
            };
            if credential.is_empty() {
                continue;
            }
            let Some(salt_b64) = val.get("fido2-salt").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(salt) = BASE64.decode(salt_b64.as_bytes()) else {
                continue;
            };
            if salt.is_empty() {
                continue;
            }

            let keyslots = parse_token_keyslots(val);
            let rp = val
                .get("fido2-rp")
                .and_then(|v| v.as_str())
                .unwrap_or("io.systemd.cryptsetup")
                .to_string();
            let client_pin_required = val
                .get("fido2-clientPin-required")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let up_required = val
                .get("fido2-up-required")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let uv_required = match val.get("fido2-uv-required") {
                Some(serde_json::Value::Bool(b)) => Some(*b),
                Some(serde_json::Value::String(s)) => match s.as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                },
                _ => None,
            };

            out.push(Fido2Token {
                id: id.clone(),
                keyslots,
                credential,
                salt,
                rp,
                client_pin_required,
                up_required,
                uv_required,
            });
        }
        out
    }

    #[cfg(any(feature = "clevis", test))]
    pub fn clevis_tokens(&self) -> Vec<ClevisToken> {
        let mut out = Vec::new();
        for (id, val) in &self.metadata.tokens {
            if val.get("type").and_then(|v| v.as_str()) != Some("clevis") {
                continue;
            }
            let Some(jwe) = val.get("jwe") else {
                continue;
            };
            if !jwe.is_object() && !jwe.is_string() {
                continue;
            }
            let keyslots = parse_token_keyslots(val);
            out.push(ClevisToken {
                id: id.clone(),
                keyslots,
                jwe: jwe.clone(),
            });
        }
        out
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Keyslot {
    #[serde(rename = "type")]
    pub kind: String,
    pub key_size: Option<usize>,
    pub area: Option<KeyslotArea>,
    pub kdf: Option<Kdf>,
    pub af: Option<Af>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KeyslotArea {
    #[serde(rename = "type")]
    pub kind: String,
    pub offset: String,
    pub size: String,
    pub encryption: String,
    pub key_size: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Kdf {
    #[serde(rename = "type")]
    pub kind: String,
    pub salt: String,
    pub time: Option<u32>,
    pub memory: Option<u32>,
    pub cpus: Option<u32>,
    pub hash: Option<String>,
    pub iterations: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Af {
    #[serde(rename = "type")]
    pub kind: String,
    pub stripes: usize,
    pub hash: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Segment {
    #[serde(rename = "type")]
    pub kind: String,
    pub offset: String,
    pub size: String,
    #[serde(default)]
    pub iv_tweak: Option<String>,
    pub encryption: String,
    #[serde(default = "default_sector_size")]
    pub sector_size: u32,
}

fn default_sector_size() -> u32 {
    512
}

#[derive(Debug, Clone, Deserialize)]
pub struct DigestEntry {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub keyslots: Vec<String>,
    #[serde(default)]
    pub segments: Vec<String>,
    pub hash: Option<String>,
    pub iterations: Option<u32>,
    pub salt: String,
    pub digest: String,
}

#[derive(Debug)]
pub struct UnlockedVolume {
    pub luks_version: u16,
    pub volume_key: Zeroizing<Vec<u8>>,
    pub luks_uuid: String,
    pub cipher: String,
    pub data_offset_bytes: u64,
    pub data_size_bytes: Option<u64>,
    pub iv_tweak: u64,
    pub sector_size: u32,
}

fn parse_c_str(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let s = String::from_utf8_lossy(&bytes[..end]).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

const SHA1_INIT: [u32; 5] = [
    0x6745_2301,
    0xEFCD_AB89,
    0x98BA_DCFE,
    0x1032_5476,
    0xC3D2_E1F0,
];

#[inline]
fn sha1_compress(h: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let [mut a, mut b, mut c, mut d, mut e] = *h;
    for (i, &wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
            _ => (b ^ c ^ d, 0xCA62_C1D6u32),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
}

fn sha1_finalize_block(mut h: [u32; 5], data: &[u8], prefix_bytes: u64) -> [u8; 20] {
    let mut block = [0u8; 64];
    let mut offset = 0usize;
    while data.len() - offset >= 64 {
        block.copy_from_slice(&data[offset..offset + 64]);
        sha1_compress(&mut h, &block);
        offset += 64;
    }
    let rem = data.len() - offset;
    block.fill(0);
    block[..rem].copy_from_slice(&data[offset..]);
    block[rem] = 0x80;
    if rem >= 56 {
        sha1_compress(&mut h, &block);
        block.fill(0);
    }
    let total_bits = prefix_bytes.wrapping_add(data.len() as u64).wrapping_mul(8);
    block[56..64].copy_from_slice(&total_bits.to_be_bytes());
    sha1_compress(&mut h, &block);

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub(crate) fn sha1_digest(data: &[u8]) -> [u8; 20] {
    sha1_finalize_block(SHA1_INIT, data, 0)
}

struct HmacSha1Midstate {
    ipad: [u32; 5],
    opad: [u32; 5],
}

impl Drop for HmacSha1Midstate {
    fn drop(&mut self) {
        self.ipad.zeroize();
        self.opad.zeroize();
    }
}

impl HmacSha1Midstate {
    fn new(key: &[u8]) -> Self {
        let mut k_block = Zeroizing::new([0u8; 64]);
        if key.len() > 64 {
            let hashed = sha1_digest(key);
            k_block[..20].copy_from_slice(&hashed);
        } else {
            k_block[..key.len()].copy_from_slice(key);
        }

        let mut pad = Zeroizing::new([0u8; 64]);
        for (dst, &b) in pad.iter_mut().zip(k_block.iter()) {
            *dst = b ^ 0x36;
        }
        let mut ipad = SHA1_INIT;
        sha1_compress(&mut ipad, &pad);

        for (dst, &b) in pad.iter_mut().zip(k_block.iter()) {
            *dst = b ^ 0x5c;
        }
        let mut opad = SHA1_INIT;
        sha1_compress(&mut opad, &pad);

        Self { ipad, opad }
    }

    #[inline]
    fn mac_block_20(&self, msg: &[u8; 20]) -> [u8; 20] {
        const LEN_BITS_BYTES: [u8; 8] = 672u64.to_be_bytes();
        let mut block = [0u8; 64];
        block[..20].copy_from_slice(msg);
        block[20] = 0x80;
        block[56..64].copy_from_slice(&LEN_BITS_BYTES);

        let mut inner_h = self.ipad;
        sha1_compress(&mut inner_h, &block);

        block.fill(0);
        for (i, word) in inner_h.iter().enumerate() {
            block[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        block[20] = 0x80;
        block[56..64].copy_from_slice(&LEN_BITS_BYTES);

        let mut outer_h = self.opad;
        sha1_compress(&mut outer_h, &block);

        let mut out = [0u8; 20];
        for (i, word) in outer_h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn mac_slice(&self, data: &[u8]) -> [u8; 20] {
        let inner_hash = sha1_finalize_block(self.ipad, data, 64);
        sha1_finalize_block(self.opad, &inner_hash, 64)
    }
}

fn pbkdf2_hmac_sha1(pass: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let state = HmacSha1Midstate::new(pass);
    let mut block_idx = 1u32;
    let mut offset = 0usize;
    let mut salt_buf = Zeroizing::new(Vec::with_capacity(salt.len() + 4));
    while offset < out.len() {
        salt_buf.clear();
        salt_buf.extend_from_slice(salt);
        salt_buf.extend_from_slice(&block_idx.to_be_bytes());

        let mut u = state.mac_slice(&salt_buf);
        let mut t = u;
        for _ in 1..iterations {
            u = state.mac_block_20(&u);
            for (dst, &src) in t.iter_mut().zip(u.iter()) {
                *dst ^= src;
            }
        }
        let take = (out.len() - offset).min(20);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        block_idx = block_idx.wrapping_add(1);
    }
}

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

fn sha256_finalize_with_prefix(mut state: [u32; 8], data: &[u8], prefix_bytes: u64) -> [u32; 8] {
    let (chunks, rem) = data.as_chunks::<64>();
    compress256(&mut state, chunks);
    let mut block = [0u8; 64];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] = 0x80;
    let total_bits = (prefix_bytes + data.len() as u64) * 8;
    if rem.len() >= 56 {
        compress256(&mut state, std::slice::from_ref(&block));
        block.fill(0);
    }
    block[56..64].copy_from_slice(&total_bits.to_be_bytes());
    compress256(&mut state, std::slice::from_ref(&block));
    block.zeroize();
    state
}

fn pbkdf2_hmac_sha256_fast(pass: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    const LEN_BITS_96: [u8; 8] = 768u64.to_be_bytes();

    let mut k_block = Zeroizing::new([0u8; 64]);
    if pass.len() > 64 {
        let digest = Sha256::digest(pass);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..pass.len()].copy_from_slice(pass);
    }

    let mut pad = Zeroizing::new([0u8; 64]);
    for (dst, &b) in pad.iter_mut().zip(k_block.iter()) {
        *dst = b ^ 0x36;
    }
    let mut ipad = SHA256_INIT;
    compress256(&mut ipad, std::slice::from_ref(&*pad));

    for (dst, &b) in pad.iter_mut().zip(k_block.iter()) {
        *dst = b ^ 0x5c;
    }
    let mut opad = SHA256_INIT;
    compress256(&mut opad, std::slice::from_ref(&*pad));

    let mut inner_block = [0u8; 64];
    inner_block[32] = 0x80;
    inner_block[56..64].copy_from_slice(&LEN_BITS_96);

    let mut outer_block = [0u8; 64];
    outer_block[32] = 0x80;
    outer_block[56..64].copy_from_slice(&LEN_BITS_96);

    let mut salt_buf = Zeroizing::new(Vec::with_capacity(salt.len() + 4));
    let mut block_idx = 1u32;
    let mut offset = 0usize;

    while offset < out.len() {
        salt_buf.clear();
        salt_buf.extend_from_slice(salt);
        salt_buf.extend_from_slice(&block_idx.to_be_bytes());

        let mut inner_h = sha256_finalize_with_prefix(ipad, &salt_buf, 64);
        for (dst, &w) in outer_block[..32]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(inner_h.iter())
        {
            *dst = w.to_be_bytes();
        }
        let mut u = opad;
        compress256(&mut u, std::slice::from_ref(&outer_block));
        let mut t = u;

        for _ in 1..iterations {
            for (dst, &w) in inner_block[..32]
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(u.iter())
            {
                *dst = w.to_be_bytes();
            }
            inner_h = ipad;
            compress256(&mut inner_h, std::slice::from_ref(&inner_block));

            for (dst, &w) in outer_block[..32]
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(inner_h.iter())
            {
                *dst = w.to_be_bytes();
            }
            u = opad;
            compress256(&mut u, std::slice::from_ref(&outer_block));

            for (dst, &src) in t.iter_mut().zip(u.iter()) {
                *dst ^= src;
            }
        }

        let mut chunk_bytes = [0u8; 32];
        for (dst, &w) in chunk_bytes.as_chunks_mut::<4>().0.iter_mut().zip(t.iter()) {
            *dst = w.to_be_bytes();
        }
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&chunk_bytes[..take]);
        chunk_bytes.zeroize();
        u.zeroize();
        t.zeroize();
        inner_h.zeroize();

        offset += take;
        block_idx = block_idx.wrapping_add(1);
    }

    ipad.zeroize();
    opad.zeroize();
    inner_block.zeroize();
    outer_block.zeroize();
}

fn compute_hash(alg: &str, data: &[u8]) -> io::Result<Vec<u8>> {
    match alg {
        "sha1" => Ok(sha1_digest(data).to_vec()),
        "sha256" => Ok(Sha256::digest(data).to_vec()),
        "sha512" => Ok(Sha512::digest(data).to_vec()),
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported LUKS hash algorithm: {other}"),
        )),
    }
}

fn derive_pbkdf2(
    hash: &str,
    pass: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> io::Result<()> {
    if iterations == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PBKDF2 iterations cannot be zero",
        ));
    }
    match hash {
        "sha1" => {
            pbkdf2_hmac_sha1(pass, salt, iterations, out);
            Ok(())
        }
        "sha256" => {
            pbkdf2_hmac_sha256_fast(pass, salt, iterations, out);
            Ok(())
        }
        "sha512" => {
            pbkdf2_hmac::<Sha512>(pass, salt, iterations, out);
            Ok(())
        }
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported PBKDF2 hash algorithm: {other}"),
        )),
    }
}

fn parse_luks1_header_from_buf(hdr: &[u8; LUKS1_HDR_LEN]) -> io::Result<Luks1Header> {
    if &hdr[0..6] != LUKS_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a LUKS1 header (bad magic)",
        ));
    }
    let version = u16::from_be_bytes([hdr[6], hdr[7]]);
    if version != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported LUKS version {version} (expected 1)"),
        ));
    }

    let cipher_name = parse_c_str(&hdr[8..40])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing LUKS1 cipher_name"))?;
    let cipher_mode = parse_c_str(&hdr[40..72])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing LUKS1 cipher_mode"))?;
    let hash_spec = parse_c_str(&hdr[72..104])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing LUKS1 hash_spec"))?;
    let payload_offset_sectors = u32::from_be_bytes(hdr[104..108].try_into().unwrap());
    let key_bytes = u32::from_be_bytes(hdr[108..112].try_into().unwrap());
    if key_bytes == 0 || key_bytes > 512 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid LUKS1 key_bytes: {key_bytes}"),
        ));
    }
    let mk_digest: [u8; LUKS1_DIGEST_SIZE] = hdr[112..132].try_into().unwrap();
    let mk_digest_salt: [u8; LUKS1_SALT_SIZE] = hdr[132..164].try_into().unwrap();
    let mk_digest_iter = u32::from_be_bytes(hdr[164..168].try_into().unwrap());
    let uuid = parse_c_str(&hdr[168..208])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing LUKS1 UUID"))?;

    let mut keyslots = Vec::with_capacity(LUKS1_NUM_KEYS);
    for idx in 0..LUKS1_NUM_KEYS {
        let off = 208 + idx * 48;
        let active_raw = u32::from_be_bytes(hdr[off..off + 4].try_into().unwrap());
        let iterations = u32::from_be_bytes(hdr[off + 4..off + 8].try_into().unwrap());
        let salt: [u8; LUKS1_SALT_SIZE] = hdr[off + 8..off + 40].try_into().unwrap();
        let key_material_offset_sectors =
            u32::from_be_bytes(hdr[off + 40..off + 44].try_into().unwrap());
        let stripes = u32::from_be_bytes(hdr[off + 44..off + 48].try_into().unwrap());
        keyslots.push(Luks1Keyslot {
            index: idx,
            active: active_raw == LUKS1_KEY_ENABLED,
            iterations,
            salt,
            key_material_offset_sectors,
            stripes,
        });
    }

    Ok(Luks1Header {
        cipher_name,
        cipher_mode,
        hash_spec,
        payload_offset_sectors,
        key_bytes,
        mk_digest,
        mk_digest_salt,
        mk_digest_iter,
        uuid,
        keyslots,
    })
}

fn parse_luks2_header_from_prefix<R: Read>(
    reader: &mut R,
    bin_hdr: &[u8; LUKS2_BIN_HDR_LEN],
) -> io::Result<Luks2Header> {
    if &bin_hdr[0..6] != LUKS_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a LUKS2 header (bad magic)",
        ));
    }

    let version = u16::from_be_bytes([bin_hdr[6], bin_hdr[7]]);
    if version != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported LUKS version {version} (expected 2)"),
        ));
    }

    let hdr_size = u64::from_be_bytes(bin_hdr[8..16].try_into().unwrap());
    if hdr_size < LUKS2_BIN_HDR_LEN as u64 || hdr_size > LUKS2_MAX_HDR_LEN as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid LUKS2 header size: {hdr_size}"),
        ));
    }

    let _seqid = u64::from_be_bytes(bin_hdr[16..24].try_into().unwrap());
    let label = parse_c_str(&bin_hdr[24..72]);
    let csum_alg = parse_c_str(&bin_hdr[72..104]).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing LUKS2 checksum algorithm",
        )
    })?;
    let uuid = parse_c_str(&bin_hdr[168..208])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing LUKS2 UUID"))?;

    let mut full_hdr = vec![0u8; hdr_size as usize];
    full_hdr[..LUKS2_BIN_HDR_LEN].copy_from_slice(bin_hdr);
    if full_hdr.len() > LUKS2_BIN_HDR_LEN {
        reader.read_exact(&mut full_hdr[LUKS2_BIN_HDR_LEN..])?;
    }

    let stored_csum = full_hdr[LUKS2_CSUM_OFFSET..LUKS2_CSUM_OFFSET + LUKS2_CSUM_LEN].to_vec();
    full_hdr[LUKS2_CSUM_OFFSET..LUKS2_CSUM_OFFSET + LUKS2_CSUM_LEN].fill(0);

    let computed_csum = compute_hash(&csum_alg, &full_hdr)?;
    if computed_csum.len() > LUKS2_CSUM_LEN
        || !ct_eq(&stored_csum[..computed_csum.len()], &computed_csum)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "LUKS2 header checksum mismatch",
        ));
    }

    let json_slice = &full_hdr[LUKS2_BIN_HDR_LEN..];
    let json_end = json_slice
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(json_slice.len());
    let metadata: Luks2Metadata = serde_json::from_slice(&json_slice[..json_end])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("LUKS2 JSON: {e}")))?;

    Ok(Luks2Header {
        label,
        uuid,
        metadata,
    })
}

#[cfg(test)]
pub fn parse_luks2_header<R: Read + Seek>(reader: &mut R) -> io::Result<Luks2Header> {
    reader.seek(SeekFrom::Start(0))?;
    let mut bin_hdr = [0u8; LUKS2_BIN_HDR_LEN];
    reader.read_exact(&mut bin_hdr)?;
    parse_luks2_header_from_prefix(reader, &bin_hdr)
}

pub fn parse_luks_header<R: Read + Seek>(reader: &mut R) -> io::Result<LuksHeader> {
    reader.seek(SeekFrom::Start(0))?;
    let mut prefix_buf = [0u8; LUKS2_BIN_HDR_LEN];
    let mut done = 0usize;
    while done < prefix_buf.len() {
        match reader.read(&mut prefix_buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    if done < 6 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated LUKS header",
        ));
    }
    if &prefix_buf[0..6] != LUKS_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a LUKS header (bad magic)",
        ));
    }
    if done < 8 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated LUKS header",
        ));
    }

    let version = u16::from_be_bytes([prefix_buf[6], prefix_buf[7]]);
    match version {
        1 => {
            if done < LUKS1_HDR_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated LUKS1 header",
                ));
            }
            let hdr1: &[u8; LUKS1_HDR_LEN] = prefix_buf[..LUKS1_HDR_LEN].try_into().unwrap();
            Ok(LuksHeader::V1(parse_luks1_header_from_buf(hdr1)?))
        }
        2 => {
            if done < LUKS2_BIN_HDR_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated LUKS2 binary header",
                ));
            }
            Ok(LuksHeader::V2(parse_luks2_header_from_prefix(
                reader,
                &prefix_buf,
            )?))
        }
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported LUKS version {other}"),
        )),
    }
}

#[cfg(any(feature = "clevis", test))]
pub fn parse_luksmeta_clevis_tokens<R: Read + Seek>(
    reader: &mut R,
    payload_offset_bytes: u64,
) -> io::Result<Vec<ClevisToken>> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    let scan_limit = if payload_offset_bytes > 0 {
        payload_offset_bytes.min(file_len).min(16 * 1024 * 1024)
    } else {
        file_len.min(16 * 1024 * 1024)
    };

    const CHUNK_SIZE: usize = 64 * 1024;
    let mut chunk_buf = vec![0u8; CHUNK_SIZE];
    let mut found_hdr = None;
    let mut base_off = 4096u64;
    while base_off + 272 <= scan_limit && found_hdr.is_none() {
        let to_read = (scan_limit - base_off).min(CHUNK_SIZE as u64) as usize;
        reader.seek(SeekFrom::Start(base_off))?;
        reader.read_exact(&mut chunk_buf[..to_read])?;
        let mut rel = 0usize;
        while rel + 272 <= to_read {
            let hdr_slice = &chunk_buf[rel..rel + 272];
            if &hdr_slice[0..8] == LUKSMETA_MAGIC {
                let ver = u32::from_be_bytes(hdr_slice[8..12].try_into().unwrap());
                if ver == 1 {
                    let mut hdr = [0u8; 272];
                    hdr.copy_from_slice(hdr_slice);
                    found_hdr = Some(hdr);
                    break;
                }
            }
            rel += 4096;
        }
        base_off += CHUNK_SIZE as u64;
    }

    let Some(hdr) = found_hdr else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for slot_idx in 0..8usize {
        let base = 16 + slot_idx * 32;
        let uuid = &hdr[base..base + 16];
        if uuid != CLEVIS_LUKSMETA_UUID {
            continue;
        }
        let data_off = u64::from(u32::from_be_bytes(
            hdr[base + 16..base + 20].try_into().unwrap(),
        ));
        let data_len = u32::from_be_bytes(hdr[base + 20..base + 24].try_into().unwrap()) as usize;
        if data_len == 0
            || data_len > 1024 * 1024
            || data_off.saturating_add(data_len as u64) > scan_limit
        {
            continue;
        }

        let mut payload = vec![0u8; data_len];
        reader.seek(SeekFrom::Start(data_off))?;
        reader.read_exact(&mut payload)?;

        let trimmed = payload
            .iter()
            .position(|&b| b == 0)
            .map_or(&payload[..], |end| &payload[..end]);
        let Ok(text) = std::str::from_utf8(trimmed) else {
            continue;
        };
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        let jwe = if text.starts_with('{') {
            match serde_json::from_str::<serde_json::Value>(text) {
                Ok(v) => v,
                Err(_) => continue,
            }
        } else {
            serde_json::Value::String(text.to_string())
        };

        out.push(ClevisToken {
            id: slot_idx.to_string(),
            keyslots: vec![slot_idx.to_string()],
            jwe,
        });
    }

    Ok(out)
}

const ARGON2_HUGEPAGE_SIZE: usize = 2 * 1024 * 1024;
const ARGON2_FALLBACK_PAGE_SIZE: usize = 4096;

pub(crate) struct Argon2Scratch {
    ptr: *mut Argon2Block,
    cap_blocks: usize,
    mapped_bytes: usize,
    touched_blocks: usize,
    dirty_blocks: usize,
}

// SAFETY: Argon2Scratch uniquely owns its private anonymous mmap region.
unsafe impl Send for Argon2Scratch {}

fn round_up_page(bytes: usize) -> io::Result<usize> {
    let page_size = ARGON2_FALLBACK_PAGE_SIZE;
    let rem = bytes % page_size;
    if rem == 0 {
        Ok(bytes)
    } else {
        bytes
            .checked_add(page_size - rem)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "argon2 scratch overflow"))
    }
}

fn mmap_argon2_blocks(block_count: usize) -> io::Result<(*mut Argon2Block, usize)> {
    let byte_len = block_count
        .checked_mul(std::mem::size_of::<Argon2Block>())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "argon2 size overflow"))?;
    let mapped_bytes = round_up_page(byte_len)?;

    let prot = libc::PROT_READ | libc::PROT_WRITE;
    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;

    if mapped_bytes >= ARGON2_HUGEPAGE_SIZE {
        let total = mapped_bytes
            .checked_add(ARGON2_HUGEPAGE_SIZE)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "argon2 mmap overflow"))?;
        // SAFETY: Anonymous private mapping with null hint and fd -1.
        let raw = unsafe { libc::mmap(std::ptr::null_mut(), total, prot, flags, -1, 0) };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let offset = (raw as usize) & (ARGON2_HUGEPAGE_SIZE - 1);
        let prefix_len = if offset == 0 {
            0
        } else {
            ARGON2_HUGEPAGE_SIZE - offset
        };
        // SAFETY: `aligned` stays within `[raw, raw + total)` since `prefix_len < ARGON2_HUGEPAGE_SIZE`.
        let aligned = unsafe { raw.cast::<u8>().add(prefix_len) };
        if prefix_len > 0 {
            // SAFETY: Unmapping the page-aligned prefix ahead of `aligned`.
            unsafe {
                libc::munmap(raw, prefix_len);
            }
        }
        let suffix_len = ARGON2_HUGEPAGE_SIZE - prefix_len;
        if suffix_len > 0 {
            // SAFETY: Unmapping the page-aligned suffix after `aligned + mapped_bytes`.
            unsafe {
                libc::munmap(aligned.add(mapped_bytes).cast(), suffix_len);
            }
        }
        // SAFETY: Advisory MADV_HUGEPAGE on valid 2 MiB-aligned owned mapping; failures fall back to 4 KiB pages.
        unsafe {
            libc::madvise(aligned.cast(), mapped_bytes, libc::MADV_HUGEPAGE);
        }
        Ok((aligned.cast::<Argon2Block>(), mapped_bytes))
    } else {
        // SAFETY: Anonymous private mapping with null hint and fd -1.
        let raw = unsafe { libc::mmap(std::ptr::null_mut(), mapped_bytes, prot, flags, -1, 0) };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok((raw.cast::<Argon2Block>(), mapped_bytes))
    }
}

fn zero_slice(chunk: &mut [u8]) {
    // SAFETY: `chunk` is a valid exclusive mutable byte slice.
    unsafe {
        std::ptr::write_bytes(chunk.as_mut_ptr(), 0, chunk.len());
    }
    std::hint::black_box(chunk.as_mut_ptr());
}

fn zero_argon2_bytes(ptr: *mut u8, len: usize) {
    if len == 0 {
        return;
    }

    const PARALLEL_WIPE_MIN_BYTES: usize = 16 * 1024 * 1024;
    const MIN_CHUNK_BYTES: usize = 4 * 1024 * 1024;
    const MAX_WIPE_WORKERS: usize = 8;

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(MAX_WIPE_WORKERS)
        .min((len / MIN_CHUNK_BYTES).max(1));

    // SAFETY: Caller guarantees `ptr` is valid for writes of `len` bytes.
    let slice = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
    if len < PARALLEL_WIPE_MIN_BYTES || workers <= 1 {
        zero_slice(slice);
    } else {
        let chunk_size = len.div_ceil(workers).next_multiple_of(4096);
        #[derive(Clone, Copy)]
        struct SendPtr(*mut u8);
        // SAFETY: Each worker receives a disjoint byte range of `slice` for the duration of `scope`.
        unsafe impl Send for SendPtr {}

        std::thread::scope(|s| {
            let mut chunks = slice.chunks_mut(chunk_size);
            let first = chunks.next();
            for chunk in chunks {
                let chunk_ptr = SendPtr(chunk.as_mut_ptr());
                let chunk_len = chunk.len();
                if std::thread::Builder::new()
                    .spawn_scoped(s, move || {
                        let ptr = chunk_ptr;
                        // SAFETY: Disjoint sub-slice of `slice` exclusively owned by this scoped task.
                        let sub = unsafe { std::slice::from_raw_parts_mut(ptr.0, chunk_len) };
                        zero_slice(sub);
                    })
                    .is_err()
                {
                    // SAFETY: Thread spawn failed, so no worker accesses this disjoint range.
                    let sub = unsafe { std::slice::from_raw_parts_mut(chunk_ptr.0, chunk_len) };
                    zero_slice(sub);
                }
            }
            if let Some(first_chunk) = first {
                zero_slice(first_chunk);
            }
        });
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    std::hint::black_box(ptr);
}

impl Argon2Scratch {
    pub(crate) fn new() -> Self {
        Self {
            ptr: std::ptr::null_mut(),
            cap_blocks: 0,
            mapped_bytes: 0,
            touched_blocks: 0,
            dirty_blocks: 0,
        }
    }

    fn release_mapping(&mut self) {
        if self.ptr.is_null() {
            return;
        }
        let wipe_blocks = self.dirty_blocks.min(self.cap_blocks);
        if wipe_blocks > 0 {
            let wipe_bytes = wipe_blocks * std::mem::size_of::<Argon2Block>();
            zero_argon2_bytes(self.ptr.cast::<u8>(), wipe_bytes);
        }
        // SAFETY: `self.ptr` was returned by `mmap_argon2_blocks` with `self.mapped_bytes` size.
        unsafe {
            libc::munmap(self.ptr.cast(), self.mapped_bytes);
        }
        self.ptr = std::ptr::null_mut();
        self.cap_blocks = 0;
        self.mapped_bytes = 0;
        self.touched_blocks = 0;
        self.dirty_blocks = 0;
    }

    fn ensure_capacity(&mut self, block_count: usize) -> io::Result<()> {
        if block_count == 0 || self.cap_blocks >= block_count {
            return Ok(());
        }
        self.release_mapping();
        let (ptr, mapped_bytes) = mmap_argon2_blocks(block_count)?;
        self.ptr = ptr;
        self.cap_blocks = block_count;
        self.mapped_bytes = mapped_bytes;
        self.touched_blocks = 0;
        self.dirty_blocks = 0;
        Ok(())
    }

    pub(crate) fn ensure_blocks_cancellable(
        &mut self,
        block_count: usize,
        is_cancelled: impl Fn() -> bool,
    ) -> bool {
        if block_count == 0 || self.touched_blocks >= block_count {
            return true;
        }
        if is_cancelled() {
            return false;
        }
        if self.ensure_capacity(block_count).is_err() {
            return false;
        }

        const CHUNK_BLOCKS: usize = 65536;
        // 4 Argon2 blocks == 4096 bytes == 1 base page; touching one word per page pre-faults THP or 4K pages.
        const PAGE_BLOCK_STRIDE: usize = 4;
        while self.touched_blocks < block_count {
            if is_cancelled() {
                return false;
            }
            let next_len = (self.touched_blocks + CHUNK_BLOCKS).min(block_count);
            let mut idx = self.touched_blocks;
            while idx < next_len {
                // SAFETY: `idx < block_count <= self.cap_blocks`, `Argon2Block` is 1024-byte sized and >= 8-byte aligned.
                unsafe {
                    let word_ptr = self.ptr.add(idx).cast::<u64>();
                    std::ptr::write_volatile(word_ptr, 0);
                }
                idx += PAGE_BLOCK_STRIDE;
            }
            self.touched_blocks = next_len;
        }
        true
    }

    pub(crate) fn as_mut_slice(&mut self, block_count: usize) -> io::Result<&mut [Argon2Block]> {
        if block_count == 0 {
            return Ok(&mut []);
        }
        self.ensure_capacity(block_count)?;
        self.dirty_blocks = self.dirty_blocks.max(block_count);
        self.touched_blocks = self.touched_blocks.max(block_count);
        // SAFETY: `self.ptr` owns a valid exclusive mapping of at least `block_count` `Argon2Block`s.
        Ok(unsafe { std::slice::from_raw_parts_mut(self.ptr, block_count) })
    }

    pub(crate) fn drop_async(self) -> Option<std::thread::JoinHandle<()>> {
        if self.ptr.is_null() {
            return None;
        }
        std::thread::Builder::new().spawn(move || drop(self)).ok()
    }
}

impl Drop for Argon2Scratch {
    fn drop(&mut self) {
        self.release_mapping();
    }
}

fn derive_kdf_key(
    kdf: &Kdf,
    passphrase: &[u8],
    key_len: usize,
    argon2_mem: &mut Argon2Scratch,
    logger: Option<&Logger>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let salt = BASE64
        .decode(kdf.salt.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("KDF salt: {e}")))?;
    let mut out = Zeroizing::new(vec![0u8; key_len]);

    match kdf.kind.as_str() {
        "argon2id" | "argon2i" => {
            let alg = if kdf.kind == "argon2id" {
                Algorithm::Argon2id
            } else {
                Algorithm::Argon2i
            };
            let memory = kdf.memory.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing argon2 memory")
            })?;
            let time = kdf
                .time
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing argon2 time"))?;
            let cpus = kdf
                .cpus
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing argon2 cpus"))?;
            let params = Params::new(memory, time, cpus, Some(key_len)).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("argon2 params: {e}"))
            })?;
            let block_count = params.block_count();
            let t_alloc = logger.and_then(Logger::timer_start);
            let mem_slice = argon2_mem.as_mut_slice(block_count)?;
            if let Some(l) = logger {
                l.log_timing("luks2.argon2_alloc", t_alloc);
            }
            let t_compute = logger.and_then(Logger::timer_start);
            let res = if rooster_argon2::is_available() {
                rooster_argon2::hash_password_into_with_memory(
                    alg, &params, passphrase, &salt, &mut out, mem_slice,
                )
                .map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("argon2 derive: {e}"))
                })
            } else {
                let argon = Argon2::new(alg, Version::V0x13, params);
                argon
                    .hash_password_into_with_memory(passphrase, &salt, &mut out, mem_slice)
                    .map_err(|e| {
                        io::Error::new(io::ErrorKind::InvalidData, format!("argon2 derive: {e}"))
                    })
            };
            if let Some(l) = logger {
                l.log_timing("luks2.argon2_compute", t_compute);
            }
            res?;
        }
        "pbkdf2" => {
            let hash = kdf.hash.as_deref().unwrap_or("sha256");
            let iterations = kdf.iterations.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing pbkdf2 iterations")
            })?;
            let t_pbkdf2 = logger.and_then(Logger::timer_start);
            let res = derive_pbkdf2(hash, passphrase, &salt, iterations, &mut out);
            if let Some(l) = logger {
                l.log_timing("luks2.pbkdf2_kdf", t_pbkdf2);
            }
            res?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported LUKS2 KDF: {other}"),
            ));
        }
    }

    Ok(out)
}

fn decrypt_area_xts(encryption: &str, key: &[u8], buf: &mut [u8]) -> io::Result<()> {
    if encryption != "aes-xts-plain64" && encryption != "aes-xts-plain" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported LUKS keyslot encryption: {encryption}"),
        ));
    }
    if !buf.len().is_multiple_of(LUKS_SECTOR_SIZE) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "keyslot split key size is not a multiple of 512 bytes",
        ));
    }

    match key.len() {
        64 => {
            let c1 = Aes256::new_from_slice(&key[..32])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let c2 = Aes256::new_from_slice(&key[32..64])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let xts = Xts128::<Aes256>::new(c1, c2);
            xts.decrypt_area(buf, LUKS_SECTOR_SIZE, 0, get_tweak_default);
            Ok(())
        }
        32 => {
            let c1 = Aes128::new_from_slice(&key[..16])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let c2 = Aes128::new_from_slice(&key[16..32])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let xts = Xts128::<Aes128>::new(c1, c2);
            xts.decrypt_area(buf, LUKS_SECTOR_SIZE, 0, get_tweak_default);
            Ok(())
        }
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported AES-XTS key size: {other} bytes"),
        )),
    }
}

enum AesDecryptor {
    K128(Aes128),
    K192(Aes192),
    K256(Aes256),
}

impl AesDecryptor {
    fn new(key: &[u8]) -> io::Result<Self> {
        match key.len() {
            16 => Ok(Self::K128(Aes128::new_from_slice(key).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
            })?)),
            24 => Ok(Self::K192(Aes192::new_from_slice(key).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
            })?)),
            32 => Ok(Self::K256(Aes256::new_from_slice(key).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
            })?)),
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported AES key size: {other} bytes"),
            )),
        }
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut blk = Block::from(*block);
        match self {
            Self::K128(c) => c.decrypt_block(&mut blk),
            Self::K192(c) => c.decrypt_block(&mut blk),
            Self::K256(c) => c.decrypt_block(&mut blk),
        }
        block.copy_from_slice(&blk);
    }
}

enum EssivEncryptor {
    K128(Aes128),
    K256(Aes256),
}

impl EssivEncryptor {
    fn new(hash: &str, key: &[u8]) -> io::Result<Self> {
        let digest = Zeroizing::new(compute_hash(hash, key)?);
        if digest.len() >= 32 {
            Ok(Self::K256(Aes256::new_from_slice(&digest[..32]).map_err(
                |e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()),
            )?))
        } else {
            Ok(Self::K128(Aes128::new_from_slice(&digest[..16]).map_err(
                |e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()),
            )?))
        }
    }

    fn encrypt_iv(&self, sector: u64) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&sector.to_le_bytes());
        let mut blk = Block::from(iv);
        match self {
            Self::K128(c) => c.encrypt_block(&mut blk),
            Self::K256(c) => c.encrypt_block(&mut blk),
        }
        iv.copy_from_slice(&blk);
        iv
    }
}

fn decrypt_area_cbc(mode: &str, key: &[u8], buf: &mut [u8]) -> io::Result<()> {
    if !buf.len().is_multiple_of(LUKS_SECTOR_SIZE) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "keyslot split key size is not a multiple of 512 bytes",
        ));
    }
    let dec = AesDecryptor::new(key)?;
    let essiv = if let Some(hash) = mode.strip_prefix("cbc-essiv:") {
        Some(EssivEncryptor::new(hash, key)?)
    } else if mode == "cbc-plain" || mode == "cbc-plain64" {
        None
    } else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported LUKS1 CBC mode: {mode}"),
        ));
    };

    for (sector_idx, sector) in buf
        .as_chunks_mut::<LUKS_SECTOR_SIZE>()
        .0
        .iter_mut()
        .enumerate()
    {
        let mut prev = if let Some(ref ess) = essiv {
            ess.encrypt_iv(sector_idx as u64)
        } else {
            let mut iv = [0u8; 16];
            if mode == "cbc-plain" {
                iv[..4].copy_from_slice(&(sector_idx as u32).to_le_bytes());
            } else {
                iv[..8].copy_from_slice(&(sector_idx as u64).to_le_bytes());
            }
            iv
        };

        for block_slice in sector.as_chunks_mut::<16>().0 {
            let ct = *block_slice;
            let mut pt = ct;
            dec.decrypt_block(&mut pt);
            for (dst, &p) in pt.iter_mut().zip(prev.iter()) {
                *dst ^= p;
            }
            *block_slice = pt;
            prev = ct;
        }
    }

    Ok(())
}

fn decrypt_luks1_area(
    cipher_name: &str,
    cipher_mode: &str,
    key: &[u8],
    buf: &mut [u8],
) -> io::Result<()> {
    if cipher_name != "aes" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported LUKS1 cipher: {cipher_name}"),
        ));
    }
    if cipher_mode.starts_with("xts-") {
        decrypt_area_xts(&format!("{cipher_name}-{cipher_mode}"), key, buf)
    } else if cipher_mode.starts_with("cbc-") {
        decrypt_area_cbc(cipher_mode, key, buf)
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported LUKS1 cipher mode: {cipher_mode}"),
        ))
    }
}

#[derive(Clone, Copy)]
enum AfHash {
    Sha1,
    Sha256,
    Sha512,
}

impl AfHash {
    fn parse(hash: &str) -> io::Result<Self> {
        match hash {
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported AF hash: {other}"),
            )),
        }
    }
}

fn af_diffuse_with(data: &mut [u8], hash: AfHash) {
    match hash {
        AfHash::Sha1 => {
            let mut sha1_in = [0u8; 24];
            let mut offset = 0usize;
            let mut counter = 0u32;
            while offset < data.len() {
                let chunk_len = (data.len() - offset).min(20);
                sha1_in[..4].copy_from_slice(&counter.to_be_bytes());
                sha1_in[4..4 + chunk_len].copy_from_slice(&data[offset..offset + chunk_len]);
                let digest = sha1_digest(&sha1_in[..4 + chunk_len]);
                data[offset..offset + chunk_len].copy_from_slice(&digest[..chunk_len]);
                offset += chunk_len;
                counter += 1;
            }
        }
        AfHash::Sha256 => {
            let mut offset = 0usize;
            let mut counter = 0u32;
            while offset < data.len() {
                let chunk_len = (data.len() - offset).min(32);
                let mut h = Sha256::new();
                h.update(counter.to_be_bytes());
                h.update(&data[offset..offset + chunk_len]);
                let digest = h.finalize();
                data[offset..offset + chunk_len].copy_from_slice(&digest[..chunk_len]);
                offset += chunk_len;
                counter += 1;
            }
        }
        AfHash::Sha512 => {
            let mut offset = 0usize;
            let mut counter = 0u32;
            while offset < data.len() {
                let chunk_len = (data.len() - offset).min(64);
                let mut h = Sha512::new();
                h.update(counter.to_be_bytes());
                h.update(&data[offset..offset + chunk_len]);
                let digest = h.finalize();
                data[offset..offset + chunk_len].copy_from_slice(&digest[..chunk_len]);
                offset += chunk_len;
                counter += 1;
            }
        }
    }
}

#[cfg(test)]
fn af_diffuse(data: &mut [u8], hash: &str) -> io::Result<()> {
    let af_hash = AfHash::parse(hash)?;
    af_diffuse_with(data, af_hash);
    Ok(())
}

pub fn af_merge(
    split_key: &[u8],
    key_size: usize,
    stripes: usize,
    hash: &str,
) -> io::Result<Zeroizing<Vec<u8>>> {
    if stripes == 0 || split_key.len() < key_size * stripes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid AF split key dimensions",
        ));
    }

    let mut d = Zeroizing::new(vec![0u8; key_size]);
    if stripes > 1 {
        let af_hash = AfHash::parse(hash)?;
        for i in 0..(stripes - 1) {
            let stripe = &split_key[i * key_size..(i + 1) * key_size];
            for (dst, &src) in d.iter_mut().zip(stripe.iter()) {
                *dst ^= src;
            }
            af_diffuse_with(&mut d, af_hash);
        }
    }

    let last = &split_key[(stripes - 1) * key_size..stripes * key_size];
    for (dst, &src) in d.iter_mut().zip(last.iter()) {
        *dst ^= src;
    }

    Ok(d)
}

fn verify_digest(entry: &DigestEntry, volume_key: &[u8]) -> io::Result<bool> {
    if entry.kind != "pbkdf2" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported LUKS2 digest type: {}", entry.kind),
        ));
    }
    let hash = entry.hash.as_deref().unwrap_or("sha256");
    let iterations = entry
        .iterations
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing digest iterations"))?;
    let salt = BASE64
        .decode(entry.salt.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("digest salt: {e}")))?;
    let expected = BASE64
        .decode(entry.digest.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("digest value: {e}")))?;

    let mut actual = Zeroizing::new(vec![0u8; expected.len()]);
    derive_pbkdf2(hash, volume_key, &salt, iterations, &mut actual)?;
    Ok(ct_eq(&actual, &expected))
}

pub fn unlock_luks1<R: Read + Seek>(
    reader: &mut R,
    header: &Luks1Header,
    passphrase: &[u8],
) -> io::Result<Option<UnlockedVolume>> {
    unlock_luks1_with_keyslots(reader, header, passphrase, None)
}

pub fn unlock_luks1_with_keyslots<R: Read + Seek>(
    reader: &mut R,
    header: &Luks1Header,
    passphrase: &[u8],
    allowed_keyslots: Option<&[String]>,
) -> io::Result<Option<UnlockedVolume>> {
    let key_bytes = header.key_bytes as usize;
    let mut last_err: Option<io::Error> = None;

    for slot in &header.keyslots {
        if !slot.active {
            continue;
        }
        let slot_id = slot.index.to_string();
        if let Some(allowed) = allowed_keyslots
            && !allowed.is_empty()
            && !allowed.iter().any(|id| id == &slot_id)
        {
            continue;
        }
        let stripes = slot.stripes as usize;
        let Some(split_key_size) = key_bytes.checked_mul(stripes) else {
            continue;
        };
        if split_key_size == 0 || slot.iterations == 0 {
            continue;
        }

        let mut derived_key = Zeroizing::new(vec![0u8; key_bytes]);
        if let Err(e) = derive_pbkdf2(
            &header.hash_spec,
            passphrase,
            &slot.salt,
            slot.iterations,
            &mut derived_key,
        ) {
            last_err = Some(e);
            continue;
        }

        let area_offset = u64::from(slot.key_material_offset_sectors) * (LUKS_SECTOR_SIZE as u64);
        let mut split_buf = Zeroizing::new(vec![0u8; split_key_size]);
        reader.seek(SeekFrom::Start(area_offset))?;
        reader.read_exact(&mut split_buf)?;

        if let Err(e) = decrypt_luks1_area(
            &header.cipher_name,
            &header.cipher_mode,
            &derived_key,
            &mut split_buf,
        ) {
            last_err = Some(e);
            continue;
        }

        let volume_key = match af_merge(&split_buf, key_bytes, stripes, &header.hash_spec) {
            Ok(vk) => vk,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        split_buf.zeroize();

        let mut actual_digest = Zeroizing::new([0u8; LUKS1_DIGEST_SIZE]);
        if let Err(e) = derive_pbkdf2(
            &header.hash_spec,
            &volume_key,
            &header.mk_digest_salt,
            header.mk_digest_iter,
            &mut *actual_digest,
        ) {
            last_err = Some(e);
            continue;
        }

        if !ct_eq(&*actual_digest, &header.mk_digest) {
            continue;
        }

        return Ok(Some(UnlockedVolume {
            luks_version: 1,
            volume_key,
            luks_uuid: header.uuid.clone(),
            cipher: format!("{}-{}", header.cipher_name, header.cipher_mode),
            data_offset_bytes: u64::from(header.payload_offset_sectors) * (LUKS_SECTOR_SIZE as u64),
            data_size_bytes: None,
            iv_tweak: 0,
            sector_size: LUKS_SECTOR_SIZE as u32,
        }));
    }

    if let Some(e) = last_err {
        return Err(e);
    }
    Ok(None)
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn unlock_luks2<R: Read + Seek>(
    reader: &mut R,
    header: &Luks2Header,
    passphrase: &[u8],
) -> io::Result<Option<UnlockedVolume>> {
    unlock_luks2_with_keyslots(reader, header, passphrase, None)
}

pub fn unlock_luks<R: Read + Seek>(
    reader: &mut R,
    header: &LuksHeader,
    passphrase: &[u8],
) -> io::Result<Option<UnlockedVolume>> {
    unlock_luks_logged(reader, header, passphrase, None)
}

pub(crate) fn unlock_luks_logged<R: Read + Seek>(
    reader: &mut R,
    header: &LuksHeader,
    passphrase: &[u8],
    logger: Option<&Logger>,
) -> io::Result<Option<UnlockedVolume>> {
    match header {
        LuksHeader::V1(h) => unlock_luks1(reader, h, passphrase),
        LuksHeader::V2(h) => unlock_luks2_with_keyslots_logged(reader, h, passphrase, None, logger),
    }
}

pub(crate) fn unlock_luks_with_scratch<R: Read + Seek>(
    reader: &mut R,
    header: &LuksHeader,
    passphrase: &[u8],
    argon2_mem: &mut Argon2Scratch,
    logger: Option<&Logger>,
) -> io::Result<Option<UnlockedVolume>> {
    match header {
        LuksHeader::V1(h) => unlock_luks1(reader, h, passphrase),
        LuksHeader::V2(h) => {
            unlock_luks2_with_keyslots_scratch(reader, h, passphrase, None, argon2_mem, logger)
        }
    }
}

#[cfg(any(feature = "tpm2", feature = "fido2", feature = "clevis"))]
pub fn unlock_luks_with_keyslots<R: Read + Seek>(
    reader: &mut R,
    header: &LuksHeader,
    passphrase: &[u8],
    allowed_keyslots: Option<&[String]>,
) -> io::Result<Option<UnlockedVolume>> {
    match header {
        LuksHeader::V1(h) => unlock_luks1_with_keyslots(reader, h, passphrase, allowed_keyslots),
        LuksHeader::V2(h) => unlock_luks2_with_keyslots(reader, h, passphrase, allowed_keyslots),
    }
}

fn ordered_luks2_keyslots<'a>(
    header: &'a Luks2Header,
    allowed_keyslots: Option<&[String]>,
) -> Vec<(&'a String, &'a Keyslot)> {
    if let Some(allowed) = allowed_keyslots
        && !allowed.is_empty()
    {
        return header
            .metadata
            .keyslots
            .iter()
            .filter(|(slot_id, _)| allowed.iter().any(|id| id == *slot_id))
            .collect();
    }

    let token_slots: HashSet<String> = header
        .metadata
        .tokens
        .values()
        .flat_map(parse_token_keyslots)
        .collect();
    if token_slots.is_empty() {
        return header.metadata.keyslots.iter().collect();
    }

    let mut non_token = Vec::with_capacity(header.metadata.keyslots.len());
    let mut token_backed = Vec::new();
    for entry in &header.metadata.keyslots {
        if token_slots.contains(entry.0) {
            token_backed.push(entry);
        } else {
            non_token.push(entry);
        }
    }
    non_token.extend(token_backed);
    non_token
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn unlock_luks2_with_keyslots<R: Read + Seek>(
    reader: &mut R,
    header: &Luks2Header,
    passphrase: &[u8],
    allowed_keyslots: Option<&[String]>,
) -> io::Result<Option<UnlockedVolume>> {
    unlock_luks2_with_keyslots_logged(reader, header, passphrase, allowed_keyslots, None)
}

fn unlock_luks2_with_keyslots_logged<R: Read + Seek>(
    reader: &mut R,
    header: &Luks2Header,
    passphrase: &[u8],
    allowed_keyslots: Option<&[String]>,
    logger: Option<&Logger>,
) -> io::Result<Option<UnlockedVolume>> {
    let mut argon2_mem = Argon2Scratch::new();
    let res = unlock_luks2_with_keyslots_scratch(
        reader,
        header,
        passphrase,
        allowed_keyslots,
        &mut argon2_mem,
        logger,
    );
    let t_drop = logger.and_then(Logger::timer_start);
    drop(argon2_mem);
    if let Some(l) = logger {
        l.log_timing("luks2.argon2_drop_wipe", t_drop);
    }
    res
}

fn unlock_luks2_with_keyslots_scratch<R: Read + Seek>(
    reader: &mut R,
    header: &Luks2Header,
    passphrase: &[u8],
    allowed_keyslots: Option<&[String]>,
    argon2_mem: &mut Argon2Scratch,
    logger: Option<&Logger>,
) -> io::Result<Option<UnlockedVolume>> {
    let mut last_err: Option<io::Error> = None;

    for (slot_id, slot) in ordered_luks2_keyslots(header, allowed_keyslots) {
        if slot.kind != "luks2" {
            continue;
        }
        let (Some(key_size), Some(area), Some(kdf), Some(af)) =
            (slot.key_size, &slot.area, &slot.kdf, &slot.af)
        else {
            continue;
        };
        if area.kind != "raw" || af.kind != "luks1" {
            continue;
        }

        let Some(digest_entry) = header
            .metadata
            .digests
            .values()
            .find(|d| d.kind == "pbkdf2" && d.keyslots.iter().any(|k| k == slot_id))
        else {
            continue;
        };

        let area_offset: u64 = area
            .offset
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid area offset"))?;
        let area_size: u64 = area
            .size
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid area size"))?;

        let split_key_size = key_size.saturating_mul(af.stripes);
        if split_key_size == 0 || (split_key_size as u64) > area_size {
            continue;
        }

        let area_key = match derive_kdf_key(kdf, passphrase, area.key_size, argon2_mem, logger) {
            Ok(k) => k,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };

        let t_xts_af = logger.and_then(Logger::timer_start);
        let mut split_buf = Zeroizing::new(vec![0u8; split_key_size]);
        reader.seek(SeekFrom::Start(area_offset))?;
        reader.read_exact(&mut split_buf)?;

        if let Err(e) = decrypt_area_xts(&area.encryption, &area_key, &mut split_buf) {
            last_err = Some(e);
            continue;
        }

        let volume_key = match af_merge(&split_buf, key_size, af.stripes, &af.hash) {
            Ok(vk) => vk,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        split_buf.zeroize();
        if let Some(l) = logger {
            l.log_timing("luks2.xts_and_af_merge", t_xts_af);
        }

        let t_digest = logger.and_then(Logger::timer_start);
        let matched = match verify_digest(digest_entry, &volume_key) {
            Ok(m) => m,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        if let Some(l) = logger {
            l.log_timing("luks2.verify_digest", t_digest);
        }

        if !matched {
            continue;
        }

        let seg_id = digest_entry
            .segments
            .first()
            .map(String::as_str)
            .unwrap_or("0");
        let segment = header
            .metadata
            .segments
            .get(seg_id)
            .or_else(|| header.metadata.segments.values().next())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "no LUKS2 data segment found")
            })?;

        if segment.kind != "crypt" {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported LUKS2 segment type: {}", segment.kind),
            ));
        }

        let data_offset_bytes: u64 = segment
            .offset
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid segment offset"))?;
        let data_size_bytes =
            if segment.size == "dynamic" {
                None
            } else {
                Some(segment.size.parse::<u64>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid segment size")
                })?)
            };
        let iv_tweak: u64 = segment
            .iv_tweak
            .as_deref()
            .unwrap_or("0")
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid segment iv_tweak"))?;

        return Ok(Some(UnlockedVolume {
            luks_version: 2,
            volume_key,
            luks_uuid: header.uuid.clone(),
            cipher: segment.encryption.clone(),
            data_offset_bytes,
            data_size_bytes,
            iv_tweak,
            sector_size: segment.sector_size,
        }));
    }

    if let Some(e) = last_err {
        return Err(e);
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn af_split_deterministic(
        volume_key: &[u8],
        stripes: usize,
        hash: &str,
    ) -> io::Result<Vec<u8>> {
        let key_size = volume_key.len();
        let mut out = vec![0u8; key_size * stripes];
        let mut d = vec![0u8; key_size];

        for i in 0..(stripes - 1) {
            let stripe_start = i * key_size;
            for j in 0..key_size {
                // Deterministic pseudo-random filler for unit tests.
                out[stripe_start + j] = ((i.wrapping_mul(31) ^ j.wrapping_mul(17)) & 0xFF) as u8;
                d[j] ^= out[stripe_start + j];
            }
            af_diffuse(&mut d, hash)?;
        }

        let last_start = (stripes - 1) * key_size;
        for j in 0..key_size {
            out[last_start + j] = d[j] ^ volume_key[j];
        }
        Ok(out)
    }

    fn encrypt_area_xts(key: &[u8], buf: &mut [u8]) {
        let c1 = Aes256::new_from_slice(&key[..32]).unwrap();
        let c2 = Aes256::new_from_slice(&key[32..64]).unwrap();
        let xts = Xts128::<Aes256>::new(c1, c2);
        xts.encrypt_area(buf, LUKS_SECTOR_SIZE, 0, get_tweak_default);
    }

    #[test]
    fn unlocks_synthetic_luks2_argon2id_volume() {
        let passphrase = b"correct horse battery staple";
        let volume_key: Vec<u8> = (0..64u8)
            .map(|i| i.wrapping_mul(7).wrapping_add(3))
            .collect();
        let stripes = 16usize; // multiple of 512 bytes for 64-byte key (16 * 64 = 1024)
        let kdf_salt = b"0123456789abcdef0123456789abcdef";
        let digest_salt = b"fedcba9876543210fedcba9876543210";

        let mut split_key = af_split_deterministic(&volume_key, stripes, "sha256").unwrap();

        let params = Params::new(1024, 1, 1, Some(64)).unwrap();
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut area_key = [0u8; 64];
        argon
            .hash_password_into(passphrase, kdf_salt, &mut area_key)
            .unwrap();
        encrypt_area_xts(&area_key, &mut split_key);

        let mut digest_bytes = [0u8; 32];
        pbkdf2_hmac::<Sha256>(&volume_key, digest_salt, 1000, &mut digest_bytes);

        let area_offset = 16384usize;
        let hdr_size = 16384usize;
        let uuid = "12345678-1234-4123-8123-123456789abc";

        let metadata_json = format!(
            r#"{{
                "keyslots": {{
                    "0": {{
                        "type": "luks2",
                        "key_size": 64,
                        "area": {{
                            "type": "raw",
                            "offset": "{area_offset}",
                            "size": "{}",
                            "encryption": "aes-xts-plain64",
                            "key_size": 64
                        }},
                        "kdf": {{
                            "type": "argon2id",
                            "salt": "{}",
                            "time": 1,
                            "memory": 1024,
                            "cpus": 1
                        }},
                        "af": {{
                            "type": "luks1",
                            "stripes": {stripes},
                            "hash": "sha256"
                        }}
                    }}
                }},
                "segments": {{
                    "0": {{
                        "type": "crypt",
                        "offset": "1048576",
                        "size": "dynamic",
                        "iv_tweak": "0",
                        "encryption": "aes-xts-plain64",
                        "sector_size": 512
                    }}
                }},
                "digests": {{
                    "0": {{
                        "type": "pbkdf2",
                        "keyslots": ["0"],
                        "segments": ["0"],
                        "hash": "sha256",
                        "iterations": 1000,
                        "salt": "{}",
                        "digest": "{}"
                    }}
                }}
            }}"#,
            split_key.len(),
            BASE64.encode(kdf_salt),
            BASE64.encode(digest_salt),
            BASE64.encode(digest_bytes),
        );

        let mut img = vec![0u8; area_offset + split_key.len()];
        img[0..6].copy_from_slice(LUKS_MAGIC);
        img[6..8].copy_from_slice(&2u16.to_be_bytes());
        img[8..16].copy_from_slice(&(hdr_size as u64).to_be_bytes());
        img[16..24].copy_from_slice(&1u64.to_be_bytes());
        img[24..34].copy_from_slice(b"test-label");
        img[72..78].copy_from_slice(b"sha256");
        img[168..168 + uuid.len()].copy_from_slice(uuid.as_bytes());
        img[LUKS2_BIN_HDR_LEN..LUKS2_BIN_HDR_LEN + metadata_json.len()]
            .copy_from_slice(metadata_json.as_bytes());

        let csum = Sha256::digest(&img[..hdr_size]);
        img[LUKS2_CSUM_OFFSET..LUKS2_CSUM_OFFSET + 32].copy_from_slice(&csum);

        img[area_offset..area_offset + split_key.len()].copy_from_slice(&split_key);

        let mut cur = Cursor::new(img);
        let hdr = parse_luks2_header(&mut cur).unwrap();
        assert_eq!(hdr.uuid, uuid);
        assert_eq!(hdr.label.as_deref(), Some("test-label"));

        let wrong = unlock_luks2(&mut cur, &hdr, b"wrong password").unwrap();
        assert!(wrong.is_none());

        let unlocked = unlock_luks2(&mut cur, &hdr, passphrase).unwrap().unwrap();
        assert_eq!(unlocked.volume_key.as_slice(), volume_key.as_slice());
        assert_eq!(unlocked.cipher, "aes-xts-plain64");
        assert_eq!(unlocked.data_offset_bytes, 1_048_576);
        assert_eq!(unlocked.data_size_bytes, None);
        assert_eq!(unlocked.sector_size, 512);
    }

    #[test]
    fn unlocks_real_cryptsetup_luks2_image_if_available() {
        let Ok(status) = std::process::Command::new("cryptsetup")
            .arg("--version")
            .status()
        else {
            return;
        };
        if !status.success() {
            return;
        }

        let dir = std::env::temp_dir().join(format!("rooster_luks2_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let img_path = dir.join("luks2.img");

        let file = std::fs::File::create(&img_path).unwrap();
        file.set_len(32 * 1024 * 1024).unwrap();
        drop(file);

        let mut child = std::process::Command::new("cryptsetup")
            .args([
                "luksFormat",
                "--type",
                "luks2",
                "--batch-mode",
                "--uuid",
                "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                "--label",
                "real-luks2",
                "--pbkdf",
                "argon2id",
                "--pbkdf-memory",
                "4096",
                "--pbkdf-parallel",
                "1",
                "--pbkdf-force-iterations",
                "4",
                "--key-file",
                "-",
            ])
            .arg(&img_path)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            let stdin = child.stdin.as_mut().unwrap();
            stdin.write_all(b"rooster-secret").unwrap();
        }
        assert!(child.wait().unwrap().success());

        let mut f = std::fs::File::open(&img_path).unwrap();
        let hdr = parse_luks2_header(&mut f).unwrap();
        assert_eq!(hdr.uuid, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
        assert_eq!(hdr.label.as_deref(), Some("real-luks2"));

        assert!(unlock_luks2(&mut f, &hdr, b"bad-pass").unwrap().is_none());
        let vol = unlock_luks2(&mut f, &hdr, b"rooster-secret")
            .unwrap()
            .expect("expected real cryptsetup LUKS2 volume to unlock");
        assert!(!vol.volume_key.is_empty());
        assert_eq!(vol.cipher, "aes-xts-plain64");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_systemd_tpm2_tokens_from_metadata() {
        let blob = [0x00, 0x02, 0xaa, 0xbb, 0x00, 0x02, 0xcc, 0xdd];
        let json = format!(
            r#"{{
                "keyslots": {{}},
                "segments": {{}},
                "digests": {{}},
                "tokens": {{
                    "0": {{
                        "type": "systemd-tpm2",
                        "keyslots": ["1"],
                        "tpm2-blob": "{}",
                        "tpm2-pcrs": [0, 7],
                        "tpm2-pcr-bank": "sha256",
                        "tpm2-primary-alg": "ecc",
                        "tpm2-policy-hash": "deadbeef",
                        "tpm2-pin": true
                    }},
                    "1": {{
                        "type": "systemd-fido2",
                        "keyslots": ["2"]
                    }}
                }}
            }}"#,
            BASE64.encode(blob)
        );
        let metadata: Luks2Metadata = serde_json::from_str(&json).unwrap();
        let hdr = Luks2Header {
            label: None,
            uuid: "1234".to_string(),
            metadata,
        };

        let tokens = hdr.tpm2_tokens();
        assert_eq!(tokens.len(), 1);
        assert_eq!(
            tokens[0],
            Tpm2Token {
                id: "0".to_string(),
                keyslots: vec!["1".to_string()],
                blob: blob.to_vec(),
                pcrs: vec![0, 7],
                pcr_bank: "sha256".to_string(),
                primary_alg: "ecc".to_string(),
                policy_hash: Some("deadbeef".to_string()),
                pin: true,
            }
        );
    }

    #[test]
    fn parses_systemd_fido2_tokens_from_metadata() {
        let cred1 = [0x10u8, 0x20, 0x30, 0x40];
        let salt1 = [0xaa_u8; 32];
        let cred2 = [0x50u8, 0x60, 0x70];
        let salt2 = [0xbb_u8; 32];
        let json = format!(
            r#"{{
                "keyslots": {{}},
                "segments": {{}},
                "digests": {{}},
                "tokens": {{
                    "0": {{
                        "type": "systemd-tpm2",
                        "keyslots": ["0"],
                        "tpm2-blob": "AAAA"
                    }},
                    "1": {{
                        "type": "systemd-fido2",
                        "keyslots": ["1"],
                        "fido2-credential": "{cred1}",
                        "fido2-salt": "{salt1}",
                        "fido2-rp": "example.rp",
                        "fido2-clientPin-required": true,
                        "fido2-up-required": false,
                        "fido2-uv-required": true
                    }},
                    "2": {{
                        "type": "systemd-fido2",
                        "keyslots": [2],
                        "fido2-credential": "{cred2}",
                        "fido2-salt": "{salt2}",
                        "fido2-uv-required": "omit"
                    }},
                    "3": {{
                        "type": "systemd-fido2",
                        "keyslots": ["3"],
                        "fido2-credential": "!!!invalid-b64!!!",
                        "fido2-salt": "{salt2}"
                    }},
                    "4": {{
                        "type": "systemd-fido2",
                        "keyslots": ["4"],
                        "fido2-credential": "{cred2}",
                        "fido2-salt": ""
                    }}
                }}
            }}"#,
            cred1 = BASE64.encode(cred1),
            salt1 = BASE64.encode(salt1),
            cred2 = BASE64.encode(cred2),
            salt2 = BASE64.encode(salt2),
        );
        let metadata: Luks2Metadata = serde_json::from_str(&json).unwrap();
        let hdr = Luks2Header {
            label: None,
            uuid: "1234".to_string(),
            metadata,
        };

        let tokens = hdr.fido2_tokens();
        assert_eq!(tokens.len(), 2);
        assert_eq!(
            tokens[0],
            Fido2Token {
                id: "1".to_string(),
                keyslots: vec!["1".to_string()],
                credential: cred1.to_vec(),
                salt: salt1.to_vec(),
                rp: "example.rp".to_string(),
                client_pin_required: true,
                up_required: false,
                uv_required: Some(true),
            }
        );
        assert_eq!(
            tokens[1],
            Fido2Token {
                id: "2".to_string(),
                keyslots: vec!["2".to_string()],
                credential: cred2.to_vec(),
                salt: salt2.to_vec(),
                rp: "io.systemd.cryptsetup".to_string(),
                client_pin_required: false,
                up_required: true,
                uv_required: None,
            }
        );
    }

    #[test]
    fn sha1_and_pbkdf2_sha1_vectors() {
        assert_eq!(
            sha1_digest(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
            ]
        );
        // RFC 6070 test vector 1: P="password", S="salt", c=1, dkLen=20
        let mut dk = [0u8; 20];
        derive_pbkdf2("sha1", b"password", b"salt", 1, &mut dk).unwrap();
        assert_eq!(
            dk,
            [
                0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71, 0xf3, 0xa9, 0xb5, 0x24, 0xaf, 0x60,
                0x12, 0x06, 0x2f, 0xe0, 0x37, 0xa6
            ]
        );
    }

    fn encrypt_area_cbc_essiv_sha256(key: &[u8], buf: &mut [u8]) {
        let enc = Aes256::new_from_slice(key).unwrap();
        let essiv = EssivEncryptor::new("sha256", key).unwrap();
        for (sector_idx, sector) in buf
            .as_chunks_mut::<LUKS_SECTOR_SIZE>()
            .0
            .iter_mut()
            .enumerate()
        {
            let mut prev = essiv.encrypt_iv(sector_idx as u64);
            for block_slice in sector.as_chunks_mut::<16>().0 {
                let mut pt = [0u8; 16];
                for i in 0..16 {
                    pt[i] = block_slice[i] ^ prev[i];
                }
                let mut blk = Block::from(pt);
                enc.encrypt_block(&mut blk);
                block_slice.copy_from_slice(&blk);
                prev.copy_from_slice(&blk);
            }
        }
    }

    #[test]
    fn unlocks_synthetic_luks1_cbc_essiv_and_xts_volumes() {
        let passphrase = b"luks1-passphrase";
        let volume_key: Vec<u8> = (0..32u8)
            .map(|i| i.wrapping_mul(13).wrapping_add(5))
            .collect();
        let stripes = 16usize; // 16 * 32 = 512 bytes
        let slot_salt = [0x22u8; 32];
        let digest_salt = [0x33u8; 32];
        let uuid = "22223333-4444-4555-8666-777788889999";

        // Case 1: aes-cbc-essiv:sha256 + sha1
        let mut split_cbc = af_split_deterministic(&volume_key, stripes, "sha1").unwrap();
        let mut slot_key_cbc = [0u8; 32];
        derive_pbkdf2("sha1", passphrase, &slot_salt, 100, &mut slot_key_cbc).unwrap();
        encrypt_area_cbc_essiv_sha256(&slot_key_cbc, &mut split_cbc);

        let mut mk_digest = [0u8; 20];
        derive_pbkdf2("sha1", &volume_key, &digest_salt, 50, &mut mk_digest).unwrap();

        let km_off_sectors = 8u32; // 4096 bytes
        let mut img = vec![0u8; (km_off_sectors as usize) * 512 + split_cbc.len()];
        img[0..6].copy_from_slice(LUKS_MAGIC);
        img[6..8].copy_from_slice(&1u16.to_be_bytes());
        img[8..11].copy_from_slice(b"aes");
        img[40..56].copy_from_slice(b"cbc-essiv:sha256");
        img[72..76].copy_from_slice(b"sha1");
        img[104..108].copy_from_slice(&4096u32.to_be_bytes()); // payload offset sectors
        img[108..112].copy_from_slice(&32u32.to_be_bytes());
        img[112..132].copy_from_slice(&mk_digest);
        img[132..164].copy_from_slice(&digest_salt);
        img[164..168].copy_from_slice(&50u32.to_be_bytes());
        img[168..168 + uuid.len()].copy_from_slice(uuid.as_bytes());
        // Slot 0
        img[208..212].copy_from_slice(&LUKS1_KEY_ENABLED.to_be_bytes());
        img[212..216].copy_from_slice(&100u32.to_be_bytes());
        img[216..248].copy_from_slice(&slot_salt);
        img[248..252].copy_from_slice(&km_off_sectors.to_be_bytes());
        img[252..256].copy_from_slice(&(stripes as u32).to_be_bytes());
        img[4096..4096 + split_cbc.len()].copy_from_slice(&split_cbc);

        let mut cur = Cursor::new(img);
        let hdr = parse_luks_header(&mut cur).unwrap();
        assert_eq!(hdr.version(), 1);
        assert_eq!(hdr.uuid(), uuid);
        assert!(unlock_luks(&mut cur, &hdr, b"wrong").unwrap().is_none());
        let vol = unlock_luks(&mut cur, &hdr, passphrase).unwrap().unwrap();
        assert_eq!(vol.luks_version, 1);
        assert_eq!(vol.volume_key.as_slice(), volume_key.as_slice());
        assert_eq!(vol.cipher, "aes-cbc-essiv:sha256");
        assert_eq!(vol.data_offset_bytes, 4096 * 512);

        // Case 2: aes-xts-plain64 + sha256 (64-byte volume key)
        let vk64: Vec<u8> = (0..64u8)
            .map(|i| i.wrapping_mul(11).wrapping_add(1))
            .collect();
        let mut split_xts = af_split_deterministic(&vk64, stripes, "sha256").unwrap();
        let mut slot_key_xts = [0u8; 64];
        derive_pbkdf2("sha256", passphrase, &slot_salt, 100, &mut slot_key_xts).unwrap();
        encrypt_area_xts(&slot_key_xts, &mut split_xts);
        let mut mk_digest2 = [0u8; 20];
        derive_pbkdf2("sha256", &vk64, &digest_salt, 50, &mut mk_digest2).unwrap();

        let mut img2 = vec![0u8; 4096 + split_xts.len()];
        img2[0..6].copy_from_slice(LUKS_MAGIC);
        img2[6..8].copy_from_slice(&1u16.to_be_bytes());
        img2[8..11].copy_from_slice(b"aes");
        img2[40..51].copy_from_slice(b"xts-plain64");
        img2[72..78].copy_from_slice(b"sha256");
        img2[104..108].copy_from_slice(&0u32.to_be_bytes()); // detached header payload_offset=0
        img2[108..112].copy_from_slice(&64u32.to_be_bytes());
        img2[112..132].copy_from_slice(&mk_digest2);
        img2[132..164].copy_from_slice(&digest_salt);
        img2[164..168].copy_from_slice(&50u32.to_be_bytes());
        img2[168..168 + uuid.len()].copy_from_slice(uuid.as_bytes());
        img2[208..212].copy_from_slice(&LUKS1_KEY_ENABLED.to_be_bytes());
        img2[212..216].copy_from_slice(&100u32.to_be_bytes());
        img2[216..248].copy_from_slice(&slot_salt);
        img2[248..252].copy_from_slice(&km_off_sectors.to_be_bytes());
        img2[252..256].copy_from_slice(&(stripes as u32).to_be_bytes());
        img2[4096..4096 + split_xts.len()].copy_from_slice(&split_xts);

        let mut cur2 = Cursor::new(img2);
        let hdr2 = parse_luks_header(&mut cur2).unwrap();
        let vol2 = unlock_luks(&mut cur2, &hdr2, passphrase).unwrap().unwrap();
        assert_eq!(vol2.luks_version, 1);
        assert_eq!(vol2.volume_key.as_slice(), vk64.as_slice());
        assert_eq!(vol2.cipher, "aes-xts-plain64");
        assert_eq!(vol2.data_offset_bytes, 0);
    }

    #[test]
    fn unlocks_real_cryptsetup_luks1_and_detached_luks2_if_available() {
        let Ok(status) = std::process::Command::new("cryptsetup")
            .arg("--version")
            .status()
        else {
            return;
        };
        if !status.success() {
            return;
        }

        let dir = std::env::temp_dir().join(format!("rooster_luks1_det_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. LUKS1 attached image
        let luks1_path = dir.join("luks1.img");
        let f1 = std::fs::File::create(&luks1_path).unwrap();
        f1.set_len(16 * 1024 * 1024).unwrap();
        drop(f1);

        let mut child1 = std::process::Command::new("cryptsetup")
            .args([
                "luksFormat",
                "--type",
                "luks1",
                "--batch-mode",
                "--uuid",
                "11112222-3333-4444-8555-666677778888",
                "--cipher",
                "aes-cbc-essiv:sha256",
                "--hash",
                "sha256",
                "--pbkdf-force-iterations",
                "1000",
                "--key-file",
                "-",
            ])
            .arg(&luks1_path)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            child1
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"luks1-secret")
                .unwrap();
        }
        assert!(child1.wait().unwrap().success());

        let mut f_luks1 = std::fs::File::open(&luks1_path).unwrap();
        let hdr1 = parse_luks_header(&mut f_luks1).unwrap();
        assert_eq!(hdr1.version(), 1);
        assert_eq!(hdr1.uuid(), "11112222-3333-4444-8555-666677778888");
        assert!(
            unlock_luks(&mut f_luks1, &hdr1, b"wrong")
                .unwrap()
                .is_none()
        );
        let vol1 = unlock_luks(&mut f_luks1, &hdr1, b"luks1-secret")
            .unwrap()
            .expect("expected real cryptsetup LUKS1 volume to unlock");
        assert_eq!(vol1.luks_version, 1);
        assert_eq!(vol1.cipher, "aes-cbc-essiv:sha256");
        assert!(vol1.data_offset_bytes > 0);

        // 2. LUKS1 detached header with binary keyfile
        let luks1_hdr = dir.join("luks1.hdr");
        let luks1_data = dir.join("luks1.data");
        let f_data = std::fs::File::create(&luks1_data).unwrap();
        f_data.set_len(8 * 1024 * 1024).unwrap();
        drop(f_data);

        let keyfile_path = dir.join("binary.key");
        let key_bytes: Vec<u8> = (0..64u8)
            .map(|i| i.wrapping_mul(29).wrapping_add(7))
            .collect();
        std::fs::write(&keyfile_path, &key_bytes).unwrap();

        let status_det1 = std::process::Command::new("cryptsetup")
            .args([
                "luksFormat",
                "--type",
                "luks1",
                "--batch-mode",
                "--uuid",
                "33334444-5555-4666-8777-888899990000",
                "--pbkdf-force-iterations",
                "1000",
                "--header",
            ])
            .arg(&luks1_hdr)
            .arg("--key-file")
            .arg(&keyfile_path)
            .arg(&luks1_data)
            .status()
            .unwrap();
        assert!(status_det1.success());

        let mut f_det1 = std::fs::File::open(&luks1_hdr).unwrap();
        let hdr_det1 = parse_luks_header(&mut f_det1).unwrap();
        let vol_det1 = unlock_luks(&mut f_det1, &hdr_det1, &key_bytes)
            .unwrap()
            .expect("expected detached LUKS1 volume to unlock with binary keyfile");
        assert_eq!(vol_det1.luks_version, 1);
        assert_eq!(vol_det1.data_offset_bytes, 0);

        // 3. LUKS2 detached header with binary keyfile
        let luks2_hdr = dir.join("luks2.hdr");
        let status_det2 = std::process::Command::new("cryptsetup")
            .args([
                "luksFormat",
                "--type",
                "luks2",
                "--batch-mode",
                "--uuid",
                "44445555-6666-4777-8888-999900001111",
                "--pbkdf",
                "argon2id",
                "--pbkdf-memory",
                "4096",
                "--pbkdf-parallel",
                "1",
                "--pbkdf-force-iterations",
                "4",
                "--header",
            ])
            .arg(&luks2_hdr)
            .arg("--key-file")
            .arg(&keyfile_path)
            .arg(&luks1_data)
            .status()
            .unwrap();
        assert!(status_det2.success());

        let mut f_det2 = std::fs::File::open(&luks2_hdr).unwrap();
        let hdr_det2 = parse_luks_header(&mut f_det2).unwrap();
        assert_eq!(hdr_det2.version(), 2);
        let vol_det2 = unlock_luks(&mut f_det2, &hdr_det2, &key_bytes)
            .unwrap()
            .expect("expected detached LUKS2 volume to unlock with binary keyfile");
        assert_eq!(vol_det2.luks_version, 2);
        assert_eq!(vol_det2.data_offset_bytes, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_clevis_tokens_from_luks2_and_luksmeta() {
        // LUKS2 flattened JWE object and compact JWE string
        let json = r#"{
            "keyslots": {},
            "segments": {},
            "digests": {},
            "tokens": {
                "0": {
                    "type": "clevis",
                    "keyslots": ["1"],
                    "jwe": {
                        "protected": "eyJhbGciOiJFQ0RILUVTIn0",
                        "iv": "AAAA",
                        "ciphertext": "BBBB",
                        "tag": "CCCC"
                    }
                },
                "1": {
                    "type": "clevis",
                    "keyslots": [2],
                    "jwe": "eyJhbGciOiJFQ0RILUVTIn0..AAAA.BBBB.CCCC"
                },
                "2": {
                    "type": "systemd-tpm2",
                    "keyslots": ["0"],
                    "tpm2-blob": "AAAA"
                }
            }
        }"#;
        let metadata: Luks2Metadata = serde_json::from_str(json).unwrap();
        let hdr = Luks2Header {
            label: None,
            uuid: "1234".to_string(),
            metadata,
        };
        let tokens = hdr.clevis_tokens();
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0].id, "0");
        assert_eq!(tokens[0].keyslots, vec!["1"]);
        assert!(tokens[0].jwe.is_object());
        assert_eq!(tokens[1].id, "1");
        assert_eq!(tokens[1].keyslots, vec!["2"]);
        assert_eq!(
            tokens[1].jwe.as_str(),
            Some("eyJhbGciOiJFQ0RILUVTIn0..AAAA.BBBB.CCCC")
        );

        // LUKS1 LUKSMeta slot
        let mut disk = vec![0u8; 32768];
        let meta_off = 8192usize;
        let slot_data_off = 12288usize;
        let compact_jwe = b"eyJhbGciOiJFQ0RILUVTIn0..AAAA.BBBB.CCCC\0\0";

        disk[meta_off..meta_off + 8].copy_from_slice(LUKSMETA_MAGIC);
        disk[meta_off + 8..meta_off + 12].copy_from_slice(&1u32.to_be_bytes());
        // Slot 3
        let s3 = meta_off + 16 + 3 * 32;
        disk[s3..s3 + 16].copy_from_slice(&CLEVIS_LUKSMETA_UUID);
        disk[s3 + 16..s3 + 20].copy_from_slice(&(slot_data_off as u32).to_be_bytes());
        disk[s3 + 20..s3 + 24].copy_from_slice(&(compact_jwe.len() as u32).to_be_bytes());
        disk[slot_data_off..slot_data_off + compact_jwe.len()].copy_from_slice(compact_jwe);

        let mut cur = Cursor::new(disk);
        let meta_tokens = parse_luksmeta_clevis_tokens(&mut cur, 32768).unwrap();
        assert_eq!(meta_tokens.len(), 1);
        assert_eq!(meta_tokens[0].id, "3");
        assert_eq!(meta_tokens[0].keyslots, vec!["3"]);
        assert_eq!(
            meta_tokens[0].jwe.as_str(),
            Some("eyJhbGciOiJFQ0RILUVTIn0..AAAA.BBBB.CCCC")
        );
    }

    #[test]
    fn pbkdf2_hmac_sha1_matches_rfc6070_vectors() {
        let mut out1 = [0u8; 20];
        pbkdf2_hmac_sha1(b"password", b"salt", 1, &mut out1);
        assert_eq!(
            out1,
            [
                0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71, 0xf3, 0xa9, 0xb5, 0x24, 0xaf, 0x60,
                0x12, 0x06, 0x2f, 0xe0, 0x37, 0xa6,
            ]
        );

        let mut out2 = [0u8; 20];
        pbkdf2_hmac_sha1(b"password", b"salt", 2, &mut out2);
        assert_eq!(
            out2,
            [
                0xea, 0x6c, 0x01, 0x4d, 0xc7, 0x2d, 0x6f, 0x8c, 0xcd, 0x1e, 0xd9, 0x2a, 0xce, 0x1d,
                0x41, 0xf0, 0xd8, 0xde, 0x89, 0x57,
            ]
        );

        let mut out4096 = [0u8; 20];
        pbkdf2_hmac_sha1(b"password", b"salt", 4096, &mut out4096);
        assert_eq!(
            out4096,
            [
                0x4b, 0x00, 0x79, 0x01, 0xb7, 0x65, 0x48, 0x9a, 0xbe, 0xad, 0x49, 0xd9, 0x26, 0xf7,
                0x21, 0xd0, 0x65, 0xa4, 0x29, 0xc1,
            ]
        );

        // Key longer than 64-byte SHA-1 block (exercises key pre-hashing branch).
        let long_key = [b'x'; 80];
        let mut out_long = [0u8; 25];
        let mut expected = [0u8; 25];
        pbkdf2_hmac_sha1(&long_key, b"saltSALTsaltSALTsalt", 4, &mut out_long);
        // Cross-check against standalone sha1_digest reference.
        let digest = sha1_digest(&long_key);
        pbkdf2_hmac_sha1(&digest, b"saltSALTsaltSALTsalt", 4, &mut expected);
        assert_eq!(out_long, expected);
    }

    #[test]
    fn pbkdf2_hmac_sha256_fast_matches_reference() {
        for (pass, salt, iters, len) in [
            (b"password".as_slice(), b"salt".as_slice(), 1u32, 32usize),
            (b"password".as_slice(), b"salt".as_slice(), 2, 32),
            (b"password".as_slice(), b"salt".as_slice(), 1000, 32),
            (
                &[b'k'; 64],
                b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                5,
                20,
            ),
            (&[b'x'; 80], b"saltSALTsaltSALTsalt", 7, 64),
        ] {
            let mut actual = vec![0u8; len];
            let mut expected = vec![0u8; len];
            pbkdf2_hmac_sha256_fast(pass, salt, iters, &mut actual);
            pbkdf2_hmac::<Sha256>(pass, salt, iters, &mut expected);
            assert_eq!(
                actual,
                expected,
                "pbkdf2-sha256 mismatch pass_len={} salt_len={} iters={iters} len={len}",
                pass.len(),
                salt.len()
            );
        }
    }

    #[test]
    fn ordered_luks2_keyslots_prefers_non_token_slots_first() {
        let json = r#"{
            "keyslots": {
                "0": { "type": "luks2" },
                "1": { "type": "luks2" },
                "2": { "type": "luks2" }
            },
            "tokens": {
                "0": { "type": "systemd-tpm2", "keyslots": ["0"] },
                "1": { "type": "clevis", "keyslots": [2] }
            }
        }"#;
        let metadata: Luks2Metadata = serde_json::from_str(json).unwrap();
        let hdr = Luks2Header {
            label: None,
            uuid: "1234".to_string(),
            metadata,
        };

        let ordered: Vec<&str> = ordered_luks2_keyslots(&hdr, None)
            .into_iter()
            .map(|(id, _)| id.as_str())
            .collect();
        assert_eq!(ordered, vec!["1", "0", "2"]);

        let explicit = vec!["0".to_string()];
        let explicit_ordered: Vec<&str> = ordered_luks2_keyslots(&hdr, Some(&explicit))
            .into_iter()
            .map(|(id, _)| id.as_str())
            .collect();
        assert_eq!(explicit_ordered, vec!["0"]);
    }

    #[test]
    fn argon2_scratch_prealloc_cancel_and_async_drop() {
        let mut scratch = Argon2Scratch::new();
        assert!(!scratch.ensure_blocks_cancellable(200_000, || true));
        assert!(scratch.ptr.is_null());

        assert!(scratch.ensure_blocks_cancellable(64, || false));
        assert_eq!(scratch.cap_blocks, 64);
        assert_eq!(scratch.touched_blocks, 64);
        assert_eq!(scratch.as_mut_slice(64).unwrap().len(), 64);

        // Exercise the >= 2 MiB hugepage alignment path as well (3072 blocks = 3 MiB).
        assert!(scratch.ensure_blocks_cancellable(3072, || false));
        assert_eq!(scratch.cap_blocks, 3072);
        assert_eq!((scratch.ptr as usize) & (ARGON2_HUGEPAGE_SIZE - 1), 0);
        assert_eq!(scratch.as_mut_slice(3072).unwrap().len(), 3072);

        let handle = scratch.drop_async().expect("non-empty scratch spawns wipe");
        handle.join().unwrap();

        assert!(Argon2Scratch::new().drop_async().is_none());
    }

    #[test]
    fn zero_argon2_bytes_wipes_small_and_parallel_buffers() {
        let mut small = vec![0xAAu8; 8192];
        zero_argon2_bytes(small.as_mut_ptr(), small.len());
        assert!(small.iter().all(|&b| b == 0));

        // Exercise the parallel wipe path (>= 16 MiB) including a non-page-aligned tail.
        let mut large = vec![0xAAu8; 16 * 1024 * 1024 + 123];
        zero_argon2_bytes(large.as_mut_ptr(), large.len());
        assert!(large.iter().all(|&b| b == 0));
    }
}
