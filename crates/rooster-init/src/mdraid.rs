use crate::blkid::probe_block_device;
use crate::log::Logger;
use crate::modules::{KernelBackend, ModuleLoader};
use rooster_common::cmdline::BootParams;
use std::collections::{BTreeMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const MD_SB_MAGIC: u32 = 0xa92b_4efc;
const MD_SB_MAX_DEV: usize = 1920;

const SET_ARRAY_INFO: u64 = 0x4048_0923;
const ADD_NEW_DISK: u64 = 0x4014_0921;
const RUN_ARRAY: u64 = 0x400c_0930;
const BLKRRPART: u64 = 0x125f;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MduArrayInfo {
    pub major_version: i32,
    pub minor_version: i32,
    pub patch_version: i32,
    pub ctime: u32,
    pub level: i32,
    pub size: i32,
    pub nr_disks: i32,
    pub raid_disks: i32,
    pub md_minor: i32,
    pub not_persistent: i32,
    pub utime: u32,
    pub state: i32,
    pub active_disks: i32,
    pub working_disks: i32,
    pub failed_disks: i32,
    pub spare_disks: i32,
    pub layout: i32,
    pub chunk_size: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MduDiskInfo {
    pub number: i32,
    pub major: i32,
    pub minor: i32,
    pub raid_disk: i32,
    pub state: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MduParam {
    pub personality: i32,
    pub chunk_size: i32,
    pub max_fault: i32,
}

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

fn read_exact_at<R: Read + Seek>(r: &mut R, offset: u64, buf: &mut [u8]) -> io::Result<bool> {
    r.seek(SeekFrom::Start(offset))?;
    let mut done = 0;
    while done < buf.len() {
        match r.read(&mut buf[done..]) {
            Ok(0) => return Ok(false),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

pub fn parse_md_superblock_1<R: Read + Seek>(
    reader: &mut R,
    dev_size_bytes: u64,
) -> io::Result<Option<MdSuperblock>> {
    let mut candidates = vec![(4096u64, 2u32), (0u64, 1u32)];
    if dev_size_bytes >= 16 * 512 {
        let sectors = dev_size_bytes / 512;
        let off_1_0 = ((sectors - 16) & !7) * 512;
        candidates.push((off_1_0, 0u32));
    }

    let mut hdr = [0u8; 256];
    for (offset, minor_version) in candidates {
        if !read_exact_at(reader, offset, &mut hdr)? {
            continue;
        }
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
        if !read_exact_at(reader, offset, &mut full)? {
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

fn allocate_md_device() -> io::Result<(u32, PathBuf)> {
    for n in 0..128u32 {
        let md_name = format!("md{n}");
        if Path::new("/sys/block").join(&md_name).exists() {
            continue;
        }
        let dev_path = PathBuf::from(format!("/dev/{md_name}"));
        let new_array_param = Path::new("/sys/module/md_mod/parameters/new_array");
        if new_array_param.exists() {
            fs::write(new_array_param, &md_name)?;
            let deadline = Instant::now() + Duration::from_secs(2);
            while !dev_path.exists() {
                if Instant::now() >= deadline {
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
            if dev_path.exists() {
                return Ok((n, dev_path));
            }
        }
        if !dev_path.exists()
            && let Ok(c_path) = CString::new(dev_path.to_string_lossy().as_bytes())
        {
            let dev_t = libc::makedev(9, n);
            let rc = unsafe { libc::mknod(c_path.as_ptr(), libc::S_IFBLK | 0o600, dev_t) };
            if rc == 0 {
                return Ok((n, dev_path));
            }
        }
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

    let (md_minor, md_path) = allocate_md_device()?;
    let md_file = OpenOptions::new().read(true).write(true).open(&md_path)?;
    let fd = md_file.as_raw_fd();

    let mut info = MduArrayInfo {
        major_version: 1,
        minor_version: newest.sb.minor_version as i32,
        patch_version: 0,
        ctime: (newest.sb.ctime & 0xffff_ffff) as u32,
        level: newest.sb.level,
        size: (newest.sb.size / 2).min(i32::MAX as u64) as i32,
        nr_disks: members.len() as i32,
        raid_disks: newest.sb.raid_disks as i32,
        md_minor: md_minor as i32,
        not_persistent: 0,
        utime: 0,
        state: 0,
        active_disks: 0,
        working_disks: 0,
        failed_disks: 0,
        spare_disks: 0,
        layout: newest.sb.layout,
        chunk_size: (newest.sb.chunksize * 512) as i32,
    };

    let rc = unsafe { libc::ioctl(fd, SET_ARRAY_INFO as _, &mut info as *mut MduArrayInfo) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    // Add freshest members first; kernel reads and validates on-disk superblocks.
    let mut ordered: Vec<&MdMember> = members.iter().collect();
    ordered.sort_by(|a, b| {
        b.sb.events
            .cmp(&a.sb.events)
            .then_with(|| a.sb.dev_number.cmp(&b.sb.dev_number))
    });

    for member in ordered {
        let mut disk = MduDiskInfo {
            number: member.sb.dev_number as i32,
            major: member.major_minor.0 as i32,
            minor: member.major_minor.1 as i32,
            raid_disk: member
                .sb
                .dev_roles
                .get(member.sb.dev_number as usize)
                .copied()
                .unwrap_or(0) as i32,
            state: 0,
        };
        let rc = unsafe { libc::ioctl(fd, ADD_NEW_DISK as _, &mut disk as *mut MduDiskInfo) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            logger.warn(&format!(
                "ADD_NEW_DISK {} ({}:{}) to {} failed: {err}",
                member.dev_path.display(),
                member.major_minor.0,
                member.major_minor.1,
                md_path.display()
            ));
        }
    }

    let mut param = MduParam::default();
    let rc = unsafe { libc::ioctl(fd, RUN_ARRAY as _, &mut param as *mut MduParam) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let _ = unsafe { libc::ioctl(fd, BLKRRPART as _) };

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

fn find_mdadm_binary() -> Option<&'static Path> {
    for p in ["/sbin/mdadm", "/usr/sbin/mdadm"] {
        let path = Path::new(p);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

pub fn assemble_mdraid(
    params: &BootParams,
    loader: &mut ModuleLoader<KernelBackend>,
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
        if name.starts_with("md") || active_slaves.contains(&name) {
            continue;
        }
        let Some(probe) = probe_block_device(&name) else {
            continue;
        };
        let Some(maj_min) = probe.major_minor else {
            continue;
        };
        let Ok(mut file) = File::open(&probe.dev_path) else {
            continue;
        };
        let Ok(dev_size) = file.seek(SeekFrom::End(0)) else {
            continue;
        };
        let Ok(Some(sb)) = parse_md_superblock_1(&mut file, dev_size) else {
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
            dev_path: probe.dev_path,
            major_minor: maj_min,
            sb,
        });
    }

    if arrays.is_empty() {
        return 0;
    }

    if let Err(e) = loader.load_module("md_mod", Some(logger)) {
        logger.debug(&format!(
            "module 'md_mod' not loaded (may be built-in): {e}"
        ));
    }

    let mut assembled = 0usize;
    let mut need_mdadm_fallback = false;

    for (uuid_hex, members) in arrays {
        if let Some(first) = members.first()
            && let Some(pmod) = personality_module_for_level(first.sb.level)
            && let Err(e) = loader.load_module(pmod, Some(logger))
        {
            logger.debug(&format!(
                "module '{pmod}' not loaded (may be built-in): {e}"
            ));
        }

        match assemble_single_array(&members, logger) {
            Ok(()) => assembled += 1,
            Err(e) => {
                logger.warn(&format!(
                    "pure-Rust MD RAID assembly for {uuid_hex} failed: {e}"
                ));
                need_mdadm_fallback = true;
            }
        }
    }

    if need_mdadm_fallback && let Some(mdadm_bin) = find_mdadm_binary() {
        logger.info("invoking mdadm --assemble --scan --run fallback");
        match Command::new(mdadm_bin)
            .args(["--assemble", "--scan", "--run"])
            .status()
        {
            Ok(status) if status.success() => assembled += 1,
            Ok(status) => logger.warn(&format!("mdadm exited with {status}")),
            Err(e) => logger.warn(&format!("failed to invoke mdadm: {e}")),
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
    fn md_uapi_struct_sizes_match_kernel_abi() {
        assert_eq!(std::mem::size_of::<MduArrayInfo>(), 72);
        assert_eq!(std::mem::size_of::<MduDiskInfo>(), 20);
        assert_eq!(std::mem::size_of::<MduParam>(), 12);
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
}
