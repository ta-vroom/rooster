use aes::cipher::KeyInit;
use aes::{Aes128, Aes256};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use pbkdf2::pbkdf2_hmac;
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom};
use xts_mode::{Xts128, get_tweak_default};
use zeroize::{Zeroize, Zeroizing};

const LUKS2_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const LUKS2_BIN_HDR_LEN: usize = 4096;
const LUKS2_MAX_HDR_LEN: usize = 4 * 1024 * 1024;
const LUKS2_CSUM_OFFSET: usize = 448;
const LUKS2_CSUM_LEN: usize = 64;
const LUKS2_SECTOR_SIZE: usize = 512;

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
    #[cfg_attr(not(any(feature = "tpm2", feature = "fido2", test)), allow(dead_code))]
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

#[cfg(any(feature = "tpm2", feature = "fido2", test))]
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

fn compute_hash(alg: &str, data: &[u8]) -> io::Result<Vec<u8>> {
    match alg {
        "sha256" => Ok(Sha256::digest(data).to_vec()),
        "sha512" => Ok(Sha512::digest(data).to_vec()),
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported LUKS2 hash algorithm: {other}"),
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
    match hash {
        "sha256" => {
            pbkdf2_hmac::<Sha256>(pass, salt, iterations, out);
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

pub fn parse_luks2_header<R: Read + Seek>(reader: &mut R) -> io::Result<Luks2Header> {
    reader.seek(SeekFrom::Start(0))?;
    let mut bin_hdr = [0u8; LUKS2_BIN_HDR_LEN];
    reader.read_exact(&mut bin_hdr)?;

    if &bin_hdr[0..6] != LUKS2_MAGIC {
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
    reader.seek(SeekFrom::Start(0))?;
    reader.read_exact(&mut full_hdr)?;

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

fn derive_kdf_key(kdf: &Kdf, passphrase: &[u8], key_len: usize) -> io::Result<Zeroizing<Vec<u8>>> {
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
            let argon = Argon2::new(alg, Version::V0x13, params);
            argon
                .hash_password_into(passphrase, &salt, &mut out)
                .map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("argon2 derive: {e}"))
                })?;
        }
        "pbkdf2" => {
            let hash = kdf.hash.as_deref().unwrap_or("sha256");
            let iterations = kdf.iterations.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing pbkdf2 iterations")
            })?;
            derive_pbkdf2(hash, passphrase, &salt, iterations, &mut out)?;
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
    if encryption != "aes-xts-plain64" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported LUKS2 keyslot encryption: {encryption}"),
        ));
    }
    if !buf.len().is_multiple_of(LUKS2_SECTOR_SIZE) {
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
            xts.decrypt_area(buf, LUKS2_SECTOR_SIZE, 0, get_tweak_default);
            Ok(())
        }
        32 => {
            let c1 = Aes128::new_from_slice(&key[..16])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let c2 = Aes128::new_from_slice(&key[16..32])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let xts = Xts128::<Aes128>::new(c1, c2);
            xts.decrypt_area(buf, LUKS2_SECTOR_SIZE, 0, get_tweak_default);
            Ok(())
        }
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported AES-XTS key size: {other} bytes"),
        )),
    }
}

fn af_diffuse(data: &mut [u8], hash: &str) -> io::Result<()> {
    let digest_len = match hash {
        "sha256" => 32usize,
        "sha512" => 64usize,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported AF hash: {other}"),
            ));
        }
    };

    let mut offset = 0usize;
    let mut counter = 0u32;
    while offset < data.len() {
        let chunk_len = (data.len() - offset).min(digest_len);
        let iv = counter.to_be_bytes();
        let digest = match hash {
            "sha256" => {
                let mut h = Sha256::new();
                h.update(iv);
                h.update(&data[offset..offset + chunk_len]);
                h.finalize().to_vec()
            }
            "sha512" => {
                let mut h = Sha512::new();
                h.update(iv);
                h.update(&data[offset..offset + chunk_len]);
                h.finalize().to_vec()
            }
            _ => unreachable!(),
        };
        data[offset..offset + chunk_len].copy_from_slice(&digest[..chunk_len]);
        offset += chunk_len;
        counter += 1;
    }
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
    for i in 0..(stripes - 1) {
        let stripe = &split_key[i * key_size..(i + 1) * key_size];
        for (dst, &src) in d.iter_mut().zip(stripe.iter()) {
            *dst ^= src;
        }
        af_diffuse(&mut d, hash)?;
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

pub fn unlock_luks2<R: Read + Seek>(
    reader: &mut R,
    header: &Luks2Header,
    passphrase: &[u8],
) -> io::Result<Option<UnlockedVolume>> {
    unlock_luks2_with_keyslots(reader, header, passphrase, None)
}

pub fn unlock_luks2_with_keyslots<R: Read + Seek>(
    reader: &mut R,
    header: &Luks2Header,
    passphrase: &[u8],
    allowed_keyslots: Option<&[String]>,
) -> io::Result<Option<UnlockedVolume>> {
    let mut last_err: Option<io::Error> = None;

    for (slot_id, slot) in &header.metadata.keyslots {
        if let Some(allowed) = allowed_keyslots
            && !allowed.is_empty()
            && !allowed.iter().any(|id| id == slot_id)
        {
            continue;
        }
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

        let area_key = match derive_kdf_key(kdf, passphrase, area.key_size) {
            Ok(k) => k,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };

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

        let matched = match verify_digest(digest_entry, &volume_key) {
            Ok(m) => m,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };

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
        xts.encrypt_area(buf, LUKS2_SECTOR_SIZE, 0, get_tweak_default);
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
        img[0..6].copy_from_slice(LUKS2_MAGIC);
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
}
