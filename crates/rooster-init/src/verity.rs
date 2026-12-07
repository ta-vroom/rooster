use crate::blkid::{GPT_FLAG_NO_AUTO, PartInfo};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

const VERITY_SIGNATURE: &[u8; 8] = b"verity\0\0";
const VERITY_SB_SIZE: usize = 512;
const MAX_SALT_SIZE: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VeritySuperblock {
    pub version: u32,
    pub hash_type: u32,
    pub uuid: String,
    pub algorithm: String,
    pub data_block_size: u32,
    pub hash_block_size: u32,
    pub data_blocks: u64,
    pub salt: Vec<u8>,
}

fn format_uuid_be(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

fn is_valid_block_size(bs: u32) -> bool {
    (512..=524_288).contains(&bs) && bs.is_power_of_two()
}

pub fn parse_verity_superblock<R: Read + Seek>(
    reader: &mut R,
    hash_offset: u64,
) -> io::Result<VeritySuperblock> {
    reader.seek(SeekFrom::Start(hash_offset))?;
    let mut buf = [0u8; VERITY_SB_SIZE];
    reader.read_exact(&mut buf)?;

    if &buf[0..8] != VERITY_SIGNATURE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing dm-verity superblock signature",
        ));
    }

    let version = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    if version != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported dm-verity superblock version {version}"),
        ));
    }

    let hash_type = u32::from_le_bytes(buf[12..16].try_into().unwrap());
    if hash_type > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported dm-verity hash_type {hash_type}"),
        ));
    }

    let uuid_bytes: [u8; 16] = buf[16..32].try_into().unwrap();
    let uuid = format_uuid_be(&uuid_bytes);

    let alg_end = buf[32..64].iter().position(|&b| b == 0).unwrap_or(32);
    let alg_bytes = &buf[32..32 + alg_end];
    let algorithm = std::str::from_utf8(alg_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid dm-verity algorithm"))?
        .trim()
        .to_string();
    if algorithm.is_empty() || !algorithm.is_ascii() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty or non-ASCII dm-verity hash algorithm",
        ));
    }

    let data_block_size = u32::from_le_bytes(buf[64..68].try_into().unwrap());
    let hash_block_size = u32::from_le_bytes(buf[68..72].try_into().unwrap());
    if !is_valid_block_size(data_block_size) || !is_valid_block_size(hash_block_size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid dm-verity block sizes: data={data_block_size}, hash={hash_block_size}"
            ),
        ));
    }

    let data_blocks = u64::from_le_bytes(buf[72..80].try_into().unwrap());
    if data_blocks == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dm-verity superblock has zero data blocks",
        ));
    }

    let salt_size = u16::from_le_bytes(buf[80..82].try_into().unwrap()) as usize;
    if salt_size > MAX_SALT_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("dm-verity salt_size {salt_size} exceeds maximum {MAX_SALT_SIZE}"),
        ));
    }
    let salt = buf[88..88 + salt_size].to_vec();

    Ok(VeritySuperblock {
        version,
        hash_type,
        uuid,
        algorithm,
        data_block_size,
        hash_block_size,
        data_blocks,
        salt,
    })
}

pub fn compute_hash_start_block(hash_offset: u64, hash_block_size: u32) -> io::Result<u64> {
    let hbs = u64::from(hash_block_size);
    if !hash_offset.is_multiple_of(hbs) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "hash_offset ({hash_offset}) is not aligned to hash_block_size ({hash_block_size})"
            ),
        ));
    }
    (hash_offset / hbs).checked_add(1).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "hash_start_block overflow computing offset",
        )
    })
}

pub fn normalize_root_hash(raw: &str) -> io::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.len().is_multiple_of(2)
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid dm-verity root hash '{raw}'"),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerityRootHashSig {
    Pkcs7(Vec<u8>),
    KeyDesc(String),
}

pub fn resolve_root_hash_sig(spec: &str) -> io::Result<VerityRootHashSig> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "dm-verity root hash signature spec cannot be empty",
        ));
    }

    if let Some(b64) = trimmed.strip_prefix("base64:") {
        let compact: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let bytes = BASE64.decode(&compact).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid base64 dm-verity root hash signature: {e}"),
            )
        })?;
        if bytes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "base64 dm-verity root hash signature is empty",
            ));
        }
        return Ok(VerityRootHashSig::Pkcs7(bytes));
    }

    if let Some(desc) = trimmed.strip_prefix("key:") {
        if desc.is_empty() || desc.chars().any(|c| c.is_ascii_whitespace()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid dm-verity keyring description '{desc}'"),
            ));
        }
        return Ok(VerityRootHashSig::KeyDesc(desc.to_string()));
    }

    let bytes = std::fs::read(trimmed).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("failed to read dm-verity root hash signature file '{trimmed}': {e}"),
        )
    })?;
    if bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("dm-verity root hash signature file '{trimmed}' is empty"),
        ));
    }
    Ok(VerityRootHashSig::Pkcs7(bytes))
}

pub fn load_verity_sig_key(
    verity_name: &str,
    sig: &VerityRootHashSig,
) -> io::Result<(String, Option<i32>)> {
    match sig {
        VerityRootHashSig::KeyDesc(desc) => Ok((desc.clone(), None)),
        VerityRootHashSig::Pkcs7(bytes) => {
            let desc = format!("verity:{verity_name}");
            let id = crate::syscall::add_key(
                "user",
                &desc,
                bytes,
                crate::syscall::KEY_SPEC_THREAD_KEYRING,
            )?;
            Ok((desc, Some(id)))
        }
    }
}

pub const MAX_VERITY_SIG_PARTITION_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VeritySigPartitionData {
    pub root_hash: String,
    pub signature: Vec<u8>,
}

pub fn parse_verity_sig_partition_bytes(raw: &[u8]) -> io::Result<VeritySigPartitionData> {
    let nul_end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let text = std::str::from_utf8(&raw[..nul_end])
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("dm-verity signature partition is not valid UTF-8: {e}"),
            )
        })?
        .trim();
    if text.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dm-verity signature partition is empty",
        ));
    }

    let val: serde_json::Value = serde_json::from_str(text).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid JSON in dm-verity signature partition: {e}"),
        )
    })?;
    let obj = val.as_object().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "dm-verity signature partition JSON must be an object",
        )
    })?;

    let root_hash_raw = obj
        .get("rootHash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "dm-verity signature partition JSON missing 'rootHash' string",
            )
        })?;
    let root_hash = normalize_root_hash(root_hash_raw).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid 'rootHash' in dm-verity signature partition: {e}"),
        )
    })?;

    let sig_b64_raw = obj
        .get("signature")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "dm-verity signature partition JSON missing 'signature' string",
            )
        })?;
    let compact: String = sig_b64_raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let signature = BASE64.decode(&compact).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid base64 'signature' in dm-verity signature partition: {e}"),
        )
    })?;
    if signature.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dm-verity signature partition 'signature' is empty",
        ));
    }

    Ok(VeritySigPartitionData {
        root_hash,
        signature,
    })
}

pub fn read_verity_sig_partition(path: &Path) -> io::Result<VeritySigPartitionData> {
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(MAX_VERITY_SIG_PARTITION_SIZE as u64)
        .read_to_end(&mut buf)?;
    parse_verity_sig_partition_bytes(&buf)
}

fn format_hex32_as_uuid(hex: &str) -> String {
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

pub fn verity_root_hash_to_part_uuids(root_hash: &str) -> Option<(String, String)> {
    let norm = normalize_root_hash(root_hash).ok()?;
    if norm.len() < 64 {
        return None;
    }
    let data_uuid = format_hex32_as_uuid(&norm[..32]);
    let hash_uuid = format_hex32_as_uuid(&norm[norm.len() - 32..]);
    Some((data_uuid, hash_uuid))
}

pub fn filter_auto_gpt_partitions<'a>(parts: &'a [PartInfo], type_guid: &str) -> Vec<&'a PartInfo> {
    parts
        .iter()
        .filter(|p| {
            (p.gpt_flags & GPT_FLAG_NO_AUTO) == 0
                && p.part_type_guid
                    .as_deref()
                    .is_some_and(|g| g.eq_ignore_ascii_case(type_guid))
        })
        .collect()
}

pub fn select_gpt_verity_pair_for_hash<'a>(
    parts: &'a [PartInfo],
    root_type_guid: &str,
    verity_type_guid: &str,
    root_hash: &str,
) -> Option<(&'a PartInfo, &'a PartInfo)> {
    let roots = filter_auto_gpt_partitions(parts, root_type_guid);
    let verities = filter_auto_gpt_partitions(parts, verity_type_guid);
    if roots.is_empty() || verities.is_empty() {
        return None;
    }

    let uuids = verity_root_hash_to_part_uuids(root_hash);

    let root = uuids
        .as_ref()
        .and_then(|(data_uuid, _)| {
            roots
                .iter()
                .copied()
                .find(|p| p.part_uuid.eq_ignore_ascii_case(data_uuid))
        })
        .or_else(|| {
            if roots.len() == 1 {
                Some(roots[0])
            } else {
                roots.first().copied()
            }
        })?;

    let verity = uuids
        .as_ref()
        .and_then(|(_, hash_uuid)| {
            verities
                .iter()
                .copied()
                .find(|p| p.part_uuid.eq_ignore_ascii_case(hash_uuid))
        })
        .or_else(|| {
            if verities.len() == 1 {
                Some(verities[0])
            } else {
                verities.first().copied()
            }
        })?;

    Some((root, verity))
}

pub fn select_gpt_verity_for_root<'a>(
    parts: &'a [PartInfo],
    verity_type_guid: &str,
    root_hash: &str,
) -> Option<&'a PartInfo> {
    let verities = filter_auto_gpt_partitions(parts, verity_type_guid);
    if verities.is_empty() {
        return None;
    }

    if let Some((_, hash_uuid)) = verity_root_hash_to_part_uuids(root_hash)
        && let Some(matched) = verities
            .iter()
            .copied()
            .find(|p| p.part_uuid.eq_ignore_ascii_case(&hash_uuid))
    {
        return Some(matched);
    }

    if verities.len() == 1 {
        Some(verities[0])
    } else {
        None
    }
}

pub fn select_gpt_auto_verity_triplet<'a>(
    root_part_uuid: &str,
    parts: &'a [PartInfo],
    verity_type_guid: &str,
    sig_entries: &[(&'a PartInfo, VeritySigPartitionData)],
) -> io::Result<Option<(&'a PartInfo, VeritySigPartitionData)>> {
    let verities = filter_auto_gpt_partitions(parts, verity_type_guid);
    if verities.is_empty() || sig_entries.is_empty() {
        return Ok(None);
    }

    for (_, sig_data) in sig_entries {
        if let Some((data_uuid, hash_uuid)) = verity_root_hash_to_part_uuids(&sig_data.root_hash)
            && root_part_uuid.eq_ignore_ascii_case(&data_uuid)
            && let Some(verity) = verities
                .iter()
                .copied()
                .find(|p| p.part_uuid.eq_ignore_ascii_case(&hash_uuid))
        {
            return Ok(Some((verity, sig_data.clone())));
        }
    }

    if verities.len() == 1 && sig_entries.len() == 1 {
        return Ok(Some((verities[0], sig_entries[0].1.clone())));
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "ambiguous GPT verity / verity-sig partitions on disk; partition UUIDs do not match rootHash",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dm::format_dm_verity_params;
    use std::fs;
    use std::io::Cursor;
    use std::process::Command;

    fn make_synthetic_sb() -> [u8; VERITY_SB_SIZE] {
        let mut sb = [0u8; VERITY_SB_SIZE];
        sb[0..8].copy_from_slice(VERITY_SIGNATURE);
        sb[8..12].copy_from_slice(&1u32.to_le_bytes()); // version = 1
        sb[12..16].copy_from_slice(&1u32.to_le_bytes()); // hash_type = 1
        sb[16..32].copy_from_slice(&[
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ]);
        sb[32..38].copy_from_slice(b"sha256");
        sb[64..68].copy_from_slice(&4096u32.to_le_bytes());
        sb[68..72].copy_from_slice(&4096u32.to_le_bytes());
        sb[72..80].copy_from_slice(&256u64.to_le_bytes());
        sb[80..82].copy_from_slice(&4u16.to_le_bytes());
        sb[88..92].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        sb
    }

    #[test]
    fn parses_synthetic_superblock_and_rejects_invalid() {
        let mut blob = vec![0u8; 4096];
        let sb_bytes = make_synthetic_sb();
        blob.extend_from_slice(&sb_bytes);

        let sb = parse_verity_superblock(&mut Cursor::new(&blob), 4096).unwrap();
        assert_eq!(sb.version, 1);
        assert_eq!(sb.hash_type, 1);
        assert_eq!(sb.uuid, "11223344-5566-7788-99aa-bbccddeeff00");
        assert_eq!(sb.algorithm, "sha256");
        assert_eq!(sb.data_block_size, 4096);
        assert_eq!(sb.hash_block_size, 4096);
        assert_eq!(sb.data_blocks, 256);
        assert_eq!(sb.salt, vec![0xde, 0xad, 0xbe, 0xef]);

        assert_eq!(compute_hash_start_block(0, 4096).unwrap(), 1);
        assert_eq!(compute_hash_start_block(4096, 4096).unwrap(), 2);
        assert!(compute_hash_start_block(512, 4096).is_err());

        assert_eq!(
            normalize_root_hash("AABBCCDD").unwrap(),
            "aabbccdd".to_string()
        );
        assert!(normalize_root_hash("").is_err());
        assert!(normalize_root_hash("abc").is_err());
        assert!(normalize_root_hash("zzzz").is_err());

        // Bad signature
        let mut bad_sig = sb_bytes;
        bad_sig[0] = b'x';
        assert!(parse_verity_superblock(&mut Cursor::new(&bad_sig), 0).is_err());

        // Bad version
        let mut bad_ver = sb_bytes;
        bad_ver[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert!(parse_verity_superblock(&mut Cursor::new(&bad_ver), 0).is_err());

        // Bad hash_type
        let mut bad_ht = sb_bytes;
        bad_ht[12..16].copy_from_slice(&3u32.to_le_bytes());
        assert!(parse_verity_superblock(&mut Cursor::new(&bad_ht), 0).is_err());

        // Bad block size
        let mut bad_bs = sb_bytes;
        bad_bs[64..68].copy_from_slice(&1000u32.to_le_bytes());
        assert!(parse_verity_superblock(&mut Cursor::new(&bad_bs), 0).is_err());

        // Zero data_blocks
        let mut zero_blocks = sb_bytes;
        zero_blocks[72..80].copy_from_slice(&0u64.to_le_bytes());
        assert!(parse_verity_superblock(&mut Cursor::new(&zero_blocks), 0).is_err());

        // Oversized salt
        let mut bad_salt = sb_bytes;
        bad_salt[80..82].copy_from_slice(&300u16.to_le_bytes());
        assert!(parse_verity_superblock(&mut Cursor::new(&bad_salt), 0).is_err());
    }

    #[test]
    fn parses_real_veritysetup_superblock_if_available() {
        let veritysetup_bin = ["veritysetup", "/usr/sbin/veritysetup", "/sbin/veritysetup"]
            .into_iter()
            .find(|bin| Command::new(bin).arg("--version").output().is_ok());

        let Some(bin) = veritysetup_bin else {
            return;
        };

        let dir = std::env::temp_dir().join(format!("rooster_verity_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let data_path = dir.join("data.img");
        let hash_path = dir.join("hash.img");
        fs::write(&data_path, vec![0x5Au8; 1024 * 1024]).unwrap();

        let out = Command::new(bin)
            .args([
                "format",
                data_path.to_str().unwrap(),
                hash_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "veritysetup format failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let stdout = String::from_utf8_lossy(&out.stdout);
        let root_hash = stdout
            .lines()
            .find_map(|line| {
                let trimmed = line.trim();
                trimmed
                    .strip_prefix("Root hash:")
                    .map(|rest| rest.trim().to_string())
            })
            .expect("Root hash missing from veritysetup output");

        let mut hash_file = fs::File::open(&hash_path).unwrap();
        let sb = parse_verity_superblock(&mut hash_file, 0).unwrap();
        assert_eq!(sb.version, 1);
        assert_eq!(sb.hash_type, 1);
        assert_eq!(sb.algorithm, "sha256");
        assert_eq!(sb.data_block_size, 4096);
        assert_eq!(sb.hash_block_size, 4096);
        assert_eq!(sb.data_blocks, 256);
        assert!(!sb.salt.is_empty());

        let norm = normalize_root_hash(&root_hash).unwrap();
        let hash_start = compute_hash_start_block(0, sb.hash_block_size).unwrap();
        assert_eq!(hash_start, 1);

        let params = format_dm_verity_params((254, 1), (254, 2), &sb, hash_start, &norm, &[], None);
        assert!(params.starts_with("1 254:1 254:2 4096 4096 256 1 sha256 "));
        assert!(params.contains(&norm));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_root_hash_sig_variants_and_rejects_invalid() {
        assert_eq!(
            resolve_root_hash_sig("base64:AQIDBA==").unwrap(),
            VerityRootHashSig::Pkcs7(vec![1, 2, 3, 4])
        );
        assert_eq!(
            resolve_root_hash_sig("  base64:AQI\nDBA== ").unwrap(),
            VerityRootHashSig::Pkcs7(vec![1, 2, 3, 4])
        );
        assert!(resolve_root_hash_sig("").is_err());
        assert!(resolve_root_hash_sig("base64:").is_err());
        assert!(resolve_root_hash_sig("base64:!!!").is_err());

        assert_eq!(
            resolve_root_hash_sig("key:verity_root").unwrap(),
            VerityRootHashSig::KeyDesc("verity_root".to_string())
        );
        assert!(resolve_root_hash_sig("key:").is_err());
        assert!(resolve_root_hash_sig("key:bad desc").is_err());

        let dir =
            std::env::temp_dir().join(format!("rooster_verity_sig_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let sig_file = dir.join("root.p7s");
        fs::write(&sig_file, [0x30u8, 0x82, 0x01, 0x02]).unwrap();
        assert_eq!(
            resolve_root_hash_sig(sig_file.to_str().unwrap()).unwrap(),
            VerityRootHashSig::Pkcs7(vec![0x30, 0x82, 0x01, 0x02])
        );

        let empty_file = dir.join("empty.p7s");
        fs::write(&empty_file, []).unwrap();
        assert!(resolve_root_hash_sig(empty_file.to_str().unwrap()).is_err());
        assert!(resolve_root_hash_sig(dir.join("missing.p7s").to_str().unwrap()).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loads_and_unlinks_keyring_signature_when_permitted() {
        let sig = VerityRootHashSig::KeyDesc("preloaded_key".to_string());
        assert_eq!(
            load_verity_sig_key("root", &sig).unwrap(),
            ("preloaded_key".to_string(), None)
        );

        let pkcs7 = VerityRootHashSig::Pkcs7(vec![0x30, 0x82, 0x01, 0x00]);
        match load_verity_sig_key("test_sig", &pkcs7) {
            Ok((desc, Some(key_id))) => {
                assert_eq!(desc, "verity:test_sig");
                crate::syscall::keyctl_unlink(key_id, crate::syscall::KEY_SPEC_THREAD_KEYRING)
                    .unwrap();
            }
            Ok((_, None)) => panic!("expected kernel key id for Pkcs7 payload"),
            Err(e) => {
                // Sandboxed/restricted environments may deny add_key with EPERM/EACCES/ENOSYS.
                let raw = e.raw_os_error();
                assert!(
                    matches!(
                        raw,
                        Some(libc::EPERM) | Some(libc::EACCES) | Some(libc::ENOSYS)
                    ),
                    "unexpected add_key error: {e}"
                );
            }
        }
    }

    #[test]
    fn parse_verity_sig_partition_valid_with_nul_padding() {
        let hash = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut raw =
            format!(r#"  {{ "rootHash": "{hash}", "signature": "AQID\nBA==" }}  "#).into_bytes();
        raw.extend_from_slice(&[0u8; 64]);

        let parsed = parse_verity_sig_partition_bytes(&raw).unwrap();
        assert_eq!(parsed.root_hash, hash.to_ascii_lowercase());
        assert_eq!(parsed.signature, vec![1, 2, 3, 4]);
    }

    #[test]
    fn parse_verity_sig_partition_rejects_malformed() {
        assert!(parse_verity_sig_partition_bytes(&[]).is_err());
        assert!(parse_verity_sig_partition_bytes(&[0u8; 128]).is_err());
        assert!(parse_verity_sig_partition_bytes(b"not json").is_err());
        assert!(parse_verity_sig_partition_bytes(b"[]").is_err());
        assert!(parse_verity_sig_partition_bytes(br#"{"signature":"AQID"}"#).is_err());
        assert!(
            parse_verity_sig_partition_bytes(br#"{"rootHash":"zzzz","signature":"AQID"}"#).is_err()
        );
        assert!(
            parse_verity_sig_partition_bytes(br#"{"rootHash":"0123456789abcdef","signature":""}"#)
                .is_err()
        );
        assert!(
            parse_verity_sig_partition_bytes(
                br#"{"rootHash":"0123456789abcdef","signature":"!!!"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn read_verity_sig_partition_from_file() {
        let dir = std::env::temp_dir().join(format!(
            "rooster_verity_sig_part_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let path = dir.join("sig_part.bin");
        let hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut content = format!(r#"{{"rootHash":"{hash}","signature":"q83v"}}"#).into_bytes();
        content.resize(512, 0);
        fs::write(&path, &content).unwrap();

        let parsed = read_verity_sig_partition(&path).unwrap();
        assert_eq!(parsed.root_hash, hash);
        assert_eq!(parsed.signature, vec![0xab, 0xcd, 0xef]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verity_root_hash_to_part_uuids_derives_first_and_last_128_bits() {
        let hash = "0123456789abcdef0123456789abcdef89abcdef0123456789abcdef01234567";
        let (data_uuid, hash_uuid) = verity_root_hash_to_part_uuids(hash).unwrap();
        assert_eq!(data_uuid, "01234567-89ab-cdef-0123-456789abcdef");
        assert_eq!(hash_uuid, "89abcdef-0123-4567-89ab-cdef01234567");

        assert!(verity_root_hash_to_part_uuids("0123456789abcdef").is_none());
        assert!(verity_root_hash_to_part_uuids("zzzz").is_none());
    }

    #[test]
    fn select_gpt_auto_verity_triplet_matches_ab_slots_and_single_slot_fallback() {
        let root_guid = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709";
        let verity_guid = "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5";
        let sig_guid = "41092b05-9fc8-4523-994f-2def0408b176";

        let hash_a = "1111111111111111111111111111111122222222222222222222222222222222";
        let (data_a, verity_a) = verity_root_hash_to_part_uuids(hash_a).unwrap();
        let hash_b = "3333333333333333333333333333333344444444444444444444444444444444";
        let (data_b, verity_b) = verity_root_hash_to_part_uuids(hash_b).unwrap();

        let parts = vec![
            PartInfo {
                part_num: 1,
                part_uuid: data_a.clone(),
                part_label: Some("root_a".to_string()),
                part_type_guid: Some(root_guid.to_string()),
                gpt_flags: 0,
            },
            PartInfo {
                part_num: 2,
                part_uuid: verity_a.clone(),
                part_label: Some("verity_a".to_string()),
                part_type_guid: Some(verity_guid.to_string()),
                gpt_flags: 0,
            },
            PartInfo {
                part_num: 3,
                part_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".to_string(),
                part_label: Some("sig_a".to_string()),
                part_type_guid: Some(sig_guid.to_string()),
                gpt_flags: 0,
            },
            PartInfo {
                part_num: 4,
                part_uuid: data_b.clone(),
                part_label: Some("root_b".to_string()),
                part_type_guid: Some(root_guid.to_string()),
                gpt_flags: 0,
            },
            PartInfo {
                part_num: 5,
                part_uuid: verity_b.clone(),
                part_label: Some("verity_b".to_string()),
                part_type_guid: Some(verity_guid.to_string()),
                gpt_flags: 0,
            },
            PartInfo {
                part_num: 6,
                part_uuid: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".to_string(),
                part_label: Some("sig_b".to_string()),
                part_type_guid: Some(sig_guid.to_string()),
                gpt_flags: 0,
            },
            PartInfo {
                part_num: 7,
                part_uuid: verity_a.clone(),
                part_label: Some("verity_no_auto".to_string()),
                part_type_guid: Some(verity_guid.to_string()),
                gpt_flags: GPT_FLAG_NO_AUTO,
            },
        ];

        let sig_a_data = VeritySigPartitionData {
            root_hash: hash_a.to_string(),
            signature: vec![0x0a],
        };
        let sig_b_data = VeritySigPartitionData {
            root_hash: hash_b.to_string(),
            signature: vec![0x0b],
        };
        let sig_entries = vec![
            (&parts[2], sig_a_data.clone()),
            (&parts[5], sig_b_data.clone()),
        ];

        let (sel_verity_a, sel_sig_a) =
            select_gpt_auto_verity_triplet(&data_a, &parts, verity_guid, &sig_entries)
                .unwrap()
                .unwrap();
        assert_eq!(sel_verity_a.part_num, 2);
        assert_eq!(sel_sig_a, sig_a_data);

        let (sel_verity_b, sel_sig_b) =
            select_gpt_auto_verity_triplet(&data_b, &parts, verity_guid, &sig_entries)
                .unwrap()
                .unwrap();
        assert_eq!(sel_verity_b.part_num, 5);
        assert_eq!(sel_sig_b, sig_b_data);

        // NO_AUTO verity partitions are filtered out.
        assert_eq!(filter_auto_gpt_partitions(&parts, verity_guid).len(), 2);

        // Single-slot fallback when PARTUUIDs are arbitrary random UUIDs.
        let single_parts = vec![
            PartInfo {
                part_num: 1,
                part_uuid: "12345678-1234-1234-1234-123456789012".to_string(),
                part_label: None,
                part_type_guid: Some(root_guid.to_string()),
                gpt_flags: 0,
            },
            PartInfo {
                part_num: 2,
                part_uuid: "22345678-1234-1234-1234-123456789012".to_string(),
                part_label: None,
                part_type_guid: Some(verity_guid.to_string()),
                gpt_flags: 0,
            },
            PartInfo {
                part_num: 3,
                part_uuid: "32345678-1234-1234-1234-123456789012".to_string(),
                part_label: None,
                part_type_guid: Some(sig_guid.to_string()),
                gpt_flags: 0,
            },
        ];
        let single_sigs = vec![(&single_parts[2], sig_a_data.clone())];
        let (fallback_verity, fallback_sig) = select_gpt_auto_verity_triplet(
            &single_parts[0].part_uuid,
            &single_parts,
            verity_guid,
            &single_sigs,
        )
        .unwrap()
        .unwrap();
        assert_eq!(fallback_verity.part_num, 2);
        assert_eq!(fallback_sig, sig_a_data);

        // Ambiguous multi-slot disk with non-matching PARTUUIDs must fail closed.
        let err = select_gpt_auto_verity_triplet(
            "99999999-9999-9999-9999-999999999999",
            &parts,
            verity_guid,
            &sig_entries,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn select_gpt_verity_pair_for_hash_matches_ab_slots() {
        let root_guid = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709";
        let verity_guid = "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5";
        let hash_a = "aaaa0000000000000000000000000000bbbb0000000000000000000000000000";
        let (data_a, verity_a) = verity_root_hash_to_part_uuids(hash_a).unwrap();
        let hash_b = "cccc0000000000000000000000000000dddd0000000000000000000000000000";
        let (data_b, verity_b) = verity_root_hash_to_part_uuids(hash_b).unwrap();

        let parts = vec![
            PartInfo {
                part_num: 1,
                part_uuid: data_a,
                part_label: None,
                part_type_guid: Some(root_guid.to_string()),
                gpt_flags: 0,
            },
            PartInfo {
                part_num: 2,
                part_uuid: verity_a,
                part_label: None,
                part_type_guid: Some(verity_guid.to_string()),
                gpt_flags: 0,
            },
            PartInfo {
                part_num: 3,
                part_uuid: data_b,
                part_label: None,
                part_type_guid: Some(root_guid.to_string()),
                gpt_flags: 0,
            },
            PartInfo {
                part_num: 4,
                part_uuid: verity_b,
                part_label: None,
                part_type_guid: Some(verity_guid.to_string()),
                gpt_flags: 0,
            },
        ];

        let (r_a, v_a) =
            select_gpt_verity_pair_for_hash(&parts, root_guid, verity_guid, hash_a).unwrap();
        assert_eq!(r_a.part_num, 1);
        assert_eq!(v_a.part_num, 2);

        let (r_b, v_b) =
            select_gpt_verity_pair_for_hash(&parts, root_guid, verity_guid, hash_b).unwrap();
        assert_eq!(r_b.part_num, 3);
        assert_eq!(v_b.part_num, 4);

        let single = vec![
            PartInfo {
                part_num: 1,
                part_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                part_label: None,
                part_type_guid: Some(root_guid.to_string()),
                gpt_flags: 0,
            },
            PartInfo {
                part_num: 2,
                part_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
                part_label: None,
                part_type_guid: Some(verity_guid.to_string()),
                gpt_flags: 0,
            },
        ];
        let (r_s, v_s) =
            select_gpt_verity_pair_for_hash(&single, root_guid, verity_guid, hash_a).unwrap();
        assert_eq!(r_s.part_num, 1);
        assert_eq!(v_s.part_num, 2);
    }
}
