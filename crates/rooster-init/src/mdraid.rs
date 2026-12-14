use crate::blkid::{
    ReadAt, block_dev_size_bytes, is_skippable_array_block_dev, read_at, read_at_up_to,
    read_uevent_info,
};
use crate::log::{Logger, debug_log};
use crate::modules::{KernelBackend, ModuleLoader};
use rooster_common::cmdline::BootParams;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

const MD_SB_MAGIC: u32 = 0xa92b_4efc;
const MD_SB_MAX_DEV: usize = 1920;

const BLKRRPART: u64 = 0x125f;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdSuperblock {
    pub minor_version: u32,
    pub set_uuid: [u8; 16],
    pub set_name: String,
    pub ctime: u64,
    pub level: i32,
    pub layout: i32,
    pub size: u64,
    pub chunksize: u32,
    pub raid_disks: u32,
    pub dev_number: u32,
    pub events: u64,
    pub dev_roles: Vec<u16>,
}

#[derive(Debug, Clone)]
pub struct MdMember {
    pub dev_path: PathBuf,
    pub major_minor: (u32, u32),
    pub sb: MdSuperblock,
}

pub fn normalize_md_uuid(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub fn format_md_uuid_hex(uuid: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for &b in uuid {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn clean_md_set_name(raw: &str) -> Option<String> {
    let after_colon = raw.rsplit_once(':').map(|(_, s)| s).unwrap_or(raw);
    let trimmed = after_colon.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\0')
    {
        return None;
    }
    Some(trimmed.to_string())
}

pub fn calc_sb_1_csum(sb_bytes: &[u8]) -> u32 {
    let mut sum: u64 = 0;
    let mut i = 0usize;
    while i + 4 <= sb_bytes.len() {
        let val = if i == 0xd8 {
            0
        } else {
            u32::from_le_bytes(sb_bytes[i..i + 4].try_into().unwrap())
        };
        sum += u64::from(val);
        i += 4;
    }
    if i + 2 <= sb_bytes.len() {
        let val = u16::from_le_bytes(sb_bytes[i..i + 2].try_into().unwrap());
        sum += u64::from(val);
    }
    let folded = (sum & 0xffff_ffff) + (sum >> 32);
    ((folded & 0xffff_ffff) + (folded >> 32)) as u32
}

pub fn parse_md_superblock_1<R: ReadAt>(
    reader: &mut R,
    dev_size_bytes: u64,
) -> io::Result<Option<MdSuperblock>> {
    // Read offset 0..4352 once to cover both MD v1.2 (4096) and v1.1 (0) headers.
    let mut head_buf = [0u8; 4096 + 256];
    let head_len = read_at_up_to(reader, 0, &mut head_buf)?;
    let mut tail_hdr = [0u8; 256];

    let mut candidates: [(u64, u32, bool); 3] = [(4096, 2, true), (0, 1, true), (0, 0, false)];
    let candidate_count = if dev_size_bytes >= 16 * 512 {
        let sectors = dev_size_bytes / 512;
        let off_1_0 = ((sectors - 16) & !7) * 512;
        candidates[2] = (off_1_0, 0, false);
        3
    } else {
        2
    };

    for &(offset, minor_version, in_head) in &candidates[..candidate_count] {
        let hdr: &[u8] = if in_head {
            let start = offset as usize;
            let Some(slice) = head_buf[..head_len].get(start..start + 256) else {
                continue;
            };
            slice
        } else {
            if !read_at(reader, offset, &mut tail_hdr)? {
                continue;
            }
            &tail_hdr
        };

        let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let major_version = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if magic != MD_SB_MAGIC || major_version != 1 {
            continue;
        }
        let max_dev = u32::from_le_bytes(hdr[0xdc..0xe0].try_into().unwrap()) as usize;
        if max_dev > MD_SB_MAX_DEV {
            continue;
        }
        let total_len = 256 + max_dev * 2;
        let mut full = vec![0u8; total_len];
        if !read_at(reader, offset, &mut full)? {
            continue;
        }
        let stored_csum = u32::from_le_bytes(full[0xd8..0xdc].try_into().unwrap());
        if calc_sb_1_csum(&full) != stored_csum {
            continue;
        }

        let set_uuid: [u8; 16] = full[0x10..0x20].try_into().unwrap();
        let name_end = full[0x20..0x40].iter().position(|&b| b == 0).unwrap_or(32);
        let set_name = String::from_utf8_lossy(&full[0x20..0x20 + name_end]).into_owned();
        let ctime = u64::from_le_bytes(full[0x40..0x48].try_into().unwrap());
        let level = i32::from_le_bytes(full[0x48..0x4c].try_into().unwrap());
        let layout = i32::from_le_bytes(full[0x4c..0x50].try_into().unwrap());
        let size = u64::from_le_bytes(full[0x50..0x58].try_into().unwrap());
        let chunksize = u32::from_le_bytes(full[0x58..0x5c].try_into().unwrap());
        let raid_disks = u32::from_le_bytes(full[0x5c..0x60].try_into().unwrap());
        let dev_number = u32::from_le_bytes(full[0xa0..0xa4].try_into().unwrap());
        let events = u64::from_le_bytes(full[0xc8..0xd0].try_into().unwrap());

        let mut dev_roles = Vec::with_capacity(max_dev);
        for chunk in full[256..].as_chunks::<2>().0 {
            dev_roles.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }

        return Ok(Some(MdSuperblock {
            minor_version,
            set_uuid,
            set_name,
            ctime,
            level,
            layout,
            size,
            chunksize,
            raid_disks,
            dev_number,
            events,
            dev_roles,
        }));
    }

    Ok(None)
}

fn personality_module_for_level(level: i32) -> Option<&'static str> {
    match level {
        -1 => Some("linear"),
        0 => Some("raid0"),
        1 => Some("raid1"),
        4..=6 => Some("raid456"),
        10 => Some("raid10"),
        _ => None,
    }
}

fn collect_active_md_uuids_and_slaves() -> (HashSet<String>, HashSet<String>) {
    let mut active_uuids = HashSet::new();
    let mut active_slaves = HashSet::new();

    let Ok(entries) = fs::read_dir("/sys/block") else {
        return (active_uuids, active_slaves);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("md") {
            continue;
        }
        let uuid_path = entry.path().join("md/uuid");
        if let Ok(raw) = fs::read_to_string(uuid_path) {
            let norm = normalize_md_uuid(&raw);
            if !norm.is_empty() {
                active_uuids.insert(norm);
            }
        }
        let slaves_dir = entry.path().join("slaves");
        if let Ok(slaves) = fs::read_dir(slaves_dir) {
            for slave in slaves.flatten() {
                active_slaves.insert(slave.file_name().to_string_lossy().to_string());
            }
        }
    }

    (active_uuids, active_slaves)
}

fn format_metadata_version(minor_version: u32) -> String {
    format!("1.{minor_version}")
}

fn format_maj_min(maj_min: (u32, u32)) -> String {
    format!("{}:{}", maj_min.0, maj_min.1)
}

fn allocate_md_sysfs_array() -> io::Result<(String, PathBuf, PathBuf)> {
    let new_array_param = Path::new("/sys/module/md_mod/parameters/new_array");
    if !new_array_param.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "/sys/module/md_mod/parameters/new_array not found",
        ));
    }

    for n in 0..128u32 {
        let md_name = format!("md{n}");
        let sys_md_dir = PathBuf::from(format!("/sys/block/{md_name}/md"));
        if Path::new("/sys/block").join(&md_name).exists() {
            continue;
        }
        fs::write(new_array_param, &md_name)?;

        let array_state_path = sys_md_dir.join("array_state");
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut backoff_ms = 2u64;
        while !array_state_path.exists() {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timed out waiting for {}", array_state_path.display()),
                ));
            }
            thread::sleep(Duration::from_millis(backoff_ms).min(deadline - now));
            backoff_ms = (backoff_ms * 2).min(50);
        }

        let dev_path = PathBuf::from(format!("/dev/{md_name}"));
        return Ok((md_name, sys_md_dir, dev_path));
    }

    Err(io::Error::new(
        io::ErrorKind::ResourceBusy,
        "no free /dev/md<N> device available",
    ))
}

fn assemble_single_array(members: &[MdMember], logger: &Logger) -> io::Result<()> {
    let newest = members
        .iter()
        .max_by_key(|m| m.sb.events)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty MD member list"))?;

    let (_md_name, sys_md_dir, md_path) = allocate_md_sysfs_array()?;
    let array_state_path = sys_md_dir.join("array_state");

    let res = (|| -> io::Result<()> {
        let meta_ver = format_metadata_version(newest.sb.minor_version);
        fs::write(sys_md_dir.join("metadata_version"), &meta_ver)?;

        // Add freshest members first; kernel reads and validates on-disk superblocks.
        let mut ordered: Vec<&MdMember> = members.iter().collect();
        ordered.sort_by(|a, b| {
            b.sb.events
                .cmp(&a.sb.events)
                .then_with(|| a.sb.dev_number.cmp(&b.sb.dev_number))
        });

        let new_dev_path = sys_md_dir.join("new_dev");
        let mut bound_count = 0usize;
        for member in ordered {
            let dev_str = format_maj_min(member.major_minor);
            match fs::write(&new_dev_path, &dev_str) {
                Ok(()) => bound_count += 1,
                Err(e) => {
                    logger.warn(&format!(
                        "md new_dev {} ({dev_str}) to {} failed: {e}",
                        member.dev_path.display(),
                        md_path.display()
                    ));
                }
            }
        }
        if bound_count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "no MD member devices could be bound to {}",
                    md_path.display()
                ),
            ));
        }

        fs::write(&array_state_path, "active")?;
        Ok(())
    })();

    if let Err(e) = res {
        let _ = fs::write(&array_state_path, "clear");
        return Err(e);
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut backoff_ms = 2u64;
    while !md_path.exists() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(backoff_ms).min(deadline - now));
        backoff_ms = (backoff_ms * 2).min(50);
    }
    if let Ok(md_file) = OpenOptions::new().read(true).write(true).open(&md_path) {
        let _ = unsafe { libc::ioctl(md_file.as_raw_fd(), BLKRRPART as _) };
    }

    if let Some(clean_name) = clean_md_set_name(&newest.sb.set_name)
        && fs::create_dir_all("/dev/md").is_ok()
    {
        let link_path = PathBuf::from(format!("/dev/md/{clean_name}"));
        if link_path.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&link_path);
        }
        let _ = symlink(&md_path, &link_path);
    }

    logger.info(&format!(
        "assembled MD RAID array {} (level={}, disks={})",
        md_path.display(),
        newest.sb.level,
        newest.sb.raid_disks
    ));
    Ok(())
}

pub fn has_all_array_members(members: &[MdMember]) -> bool {
    let expected = members
        .iter()
        .map(|m| m.sb.raid_disks as usize)
        .max()
        .unwrap_or(0);
    expected > 0 && members.len() >= expected
}

pub fn assemble_mdraid(
    params: &BootParams,
    loader: &mut ModuleLoader<KernelBackend>,
    non_md_cache: &mut HashSet<String>,
    logger: &Logger,
) -> usize {
    if !params.md_enabled {
        return 0;
    }

    let Ok(entries) = fs::read_dir("/sys/class/block") else {
        return 0;
    };

    let (active_uuids, active_slaves) = collect_active_md_uuids_and_slaves();
    let allowed_uuids: HashSet<String> = params
        .md_uuids
        .iter()
        .map(|u| normalize_md_uuid(u))
        .filter(|u| !u.is_empty())
        .collect();

    let mut arrays: BTreeMap<String, Vec<MdMember>> = BTreeMap::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("md")
            || is_skippable_array_block_dev(&name)
            || active_slaves.contains(&name)
            || non_md_cache.contains(&name)
        {
            continue;
        }
        let known_size = block_dev_size_bytes(&name);
        if known_size == Some(0) {
            continue;
        }
        let (Some(maj_min), _, _) = read_uevent_info(&name) else {
            continue;
        };
        let dev_path = PathBuf::from("/dev").join(&name);
        let Ok(mut file) = File::open(&dev_path) else {
            continue;
        };
        let dev_size = match known_size {
            Some(sz) => sz,
            None => match file.seek(SeekFrom::End(0)) {
                Ok(sz) => sz,
                Err(_) => continue,
            },
        };
        let Ok(sb_opt) = parse_md_superblock_1(&mut file, dev_size) else {
            continue;
        };
        let Some(sb) = sb_opt else {
            non_md_cache.insert(name);
            continue;
        };

        let uuid_hex = format_md_uuid_hex(&sb.set_uuid);
        if active_uuids.contains(&uuid_hex) {
            continue;
        }
        if !allowed_uuids.is_empty() && !allowed_uuids.contains(&uuid_hex) {
            continue;
        }

        arrays.entry(uuid_hex).or_default().push(MdMember {
            dev_path,
            major_minor: maj_min,
            sb,
        });
    }

    if arrays.is_empty() {
        return 0;
    }

    if let Err(e) = loader.load_module("md_mod", Some(logger)) {
        debug_log!(logger, "module 'md_mod' not loaded (may be built-in): {e}");
    }

    let mut assembled = 0usize;

    for (uuid_hex, members) in arrays {
        if !has_all_array_members(&members) {
            let expected = members
                .iter()
                .map(|m| m.sb.raid_disks as usize)
                .max()
                .unwrap_or(0);
            debug_log!(
                logger,
                "deferring MD RAID array {uuid_hex}: found {}/{expected} members",
                members.len()
            );
            continue;
        }

        if let Some(first) = members.first()
            && let Some(pmod) = personality_module_for_level(first.sb.level)
            && let Err(e) = loader.load_module(pmod, Some(logger))
        {
            debug_log!(logger, "module '{pmod}' not loaded (may be built-in): {e}");
        }

        match assemble_single_array(&members, logger) {
            Ok(()) => assembled += 1,
            Err(e) => {
                logger.warn(&format!("MD RAID assembly for {uuid_hex} failed: {e}"));
            }
        }
    }

    assembled
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_synthetic_sb_1(
        minor: u32,
        dev_len: usize,
        dev_number: u32,
        events: u64,
        set_name: &[u8],
    ) -> Vec<u8> {
        let mut disk = vec![0u8; dev_len];
        let offset = match minor {
            2 => 4096usize,
            1 => 0usize,
            0 => (((dev_len / 512) - 16) & !7) * 512,
            _ => unreachable!(),
        };

        disk[offset..offset + 4].copy_from_slice(&MD_SB_MAGIC.to_le_bytes());
        disk[offset + 4..offset + 8].copy_from_slice(&1u32.to_le_bytes());
        disk[offset + 0x10..offset + 0x20].copy_from_slice(&[0xab; 16]);
        let name_len = set_name.len().min(32);
        disk[offset + 0x20..offset + 0x20 + name_len].copy_from_slice(&set_name[..name_len]);
        disk[offset + 0x40..offset + 0x48].copy_from_slice(&1_700_000_000u64.to_le_bytes());
        disk[offset + 0x48..offset + 0x4c].copy_from_slice(&1i32.to_le_bytes()); // RAID1
        disk[offset + 0x50..offset + 0x58].copy_from_slice(&1024u64.to_le_bytes());
        disk[offset + 0x58..offset + 0x5c].copy_from_slice(&0u32.to_le_bytes());
        disk[offset + 0x5c..offset + 0x60].copy_from_slice(&2u32.to_le_bytes());
        disk[offset + 0xa0..offset + 0xa4].copy_from_slice(&dev_number.to_le_bytes());
        disk[offset + 0xc8..offset + 0xd0].copy_from_slice(&events.to_le_bytes());
        disk[offset + 0xdc..offset + 0xe0].copy_from_slice(&4u32.to_le_bytes()); // max_dev = 4
        // roles: [0, 1, 0xffff, 0xffff]
        disk[offset + 256..offset + 258].copy_from_slice(&0u16.to_le_bytes());
        disk[offset + 258..offset + 260].copy_from_slice(&1u16.to_le_bytes());
        disk[offset + 260..offset + 262].copy_from_slice(&0xffffu16.to_le_bytes());
        disk[offset + 262..offset + 264].copy_from_slice(&0xffffu16.to_le_bytes());

        let csum = calc_sb_1_csum(&disk[offset..offset + 256 + 8]);
        disk[offset + 0xd8..offset + 0xdc].copy_from_slice(&csum.to_le_bytes());
        disk
    }

    #[test]
    fn formats_sysfs_md_parameters() {
        assert_eq!(format_metadata_version(0), "1.0");
        assert_eq!(format_metadata_version(1), "1.1");
        assert_eq!(format_metadata_version(2), "1.2");
        assert_eq!(format_maj_min((254, 0)), "254:0");
    }

    #[test]
    fn parses_md_v1_superblocks_and_validates_checksum() {
        for minor in [2u32, 1, 0] {
            let dev_len = 64 * 1024;
            let disk = build_synthetic_sb_1(minor, dev_len, 1, 42, b"mybox:root");
            let mut cur = Cursor::new(disk.clone());
            let sb = parse_md_superblock_1(&mut cur, dev_len as u64)
                .unwrap()
                .unwrap();
            assert_eq!(sb.minor_version, minor);
            assert_eq!(sb.level, 1);
            assert_eq!(sb.raid_disks, 2);
            assert_eq!(sb.dev_number, 1);
            assert_eq!(sb.events, 42);
            assert_eq!(sb.set_name, "mybox:root");
            assert_eq!(sb.dev_roles, vec![0, 1, 0xffff, 0xffff]);

            // Corrupting a byte should invalidate checksum
            let mut corrupted = disk;
            let flip_off = match minor {
                2 => 4096 + 0x5c,
                1 => 0x5c,
                0 => (((dev_len / 512) - 16) & !7) * 512 + 0x5c,
                _ => unreachable!(),
            };
            corrupted[flip_off] ^= 0xff;
            assert!(
                parse_md_superblock_1(&mut Cursor::new(corrupted), dev_len as u64)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn cleans_md_set_names_and_normalizes_uuids() {
        assert_eq!(clean_md_set_name("myhost:root").as_deref(), Some("root"));
        assert_eq!(clean_md_set_name("0").as_deref(), Some("0"));
        assert_eq!(clean_md_set_name("host:../evil"), None);
        assert_eq!(clean_md_set_name("host:a/b"), None);
        assert_eq!(clean_md_set_name("host:"), None);
        assert_eq!(
            normalize_md_uuid("11112222:33334444:55556666:77778888"),
            "11112222333344445555666677778888"
        );
        assert_eq!(
            normalize_md_uuid("11112222-3333-4444-5555-666677778888"),
            "11112222333344445555666677778888"
        );
    }

    #[test]
    fn defers_partial_md_array_until_all_raid_disks_present() {
        let dev_len = 64 * 1024;
        let sb0 = parse_md_superblock_1(
            &mut Cursor::new(build_synthetic_sb_1(2, dev_len, 0, 10, b"root")),
            dev_len as u64,
        )
        .unwrap()
        .unwrap();
        let sb1 = parse_md_superblock_1(
            &mut Cursor::new(build_synthetic_sb_1(2, dev_len, 1, 10, b"root")),
            dev_len as u64,
        )
        .unwrap()
        .unwrap();

        let m0 = MdMember {
            dev_path: PathBuf::from("/dev/vda"),
            major_minor: (254, 0),
            sb: sb0,
        };
        let m1 = MdMember {
            dev_path: PathBuf::from("/dev/vdb"),
            major_minor: (254, 16),
            sb: sb1,
        };

        assert!(!has_all_array_members(&[]));
        assert!(!has_all_array_members(std::slice::from_ref(&m0)));
        assert!(has_all_array_members(&[m0, m1]));
    }
}
