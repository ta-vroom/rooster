use std::io::{self, Read, Seek, SeekFrom};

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

        let params = format_dm_verity_params((254, 1), (254, 2), &sb, hash_start, &norm, &[]);
        assert!(params.starts_with("1 254:1 254:2 4096 4096 256 1 sha256 "));
        assert!(params.contains(&norm));

        let _ = fs::remove_dir_all(&dir);
    }
}
