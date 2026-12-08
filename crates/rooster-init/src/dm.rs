#[cfg(feature = "luks2")]
use crate::luks2::UnlockedVolume;
#[cfg(feature = "verity")]
use crate::verity::VeritySuperblock;
#[cfg(feature = "luks2")]
use rooster_common::cmdline::LuksMapping;
#[cfg(feature = "luks2")]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::symlink;
#[cfg(feature = "luks2")]
use std::path::Path;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};
#[cfg(feature = "luks2")]
use zeroize::Zeroizing;

const DM_VERSION_MAJOR: u32 = 4;
const DM_VERSION_MINOR: u32 = 0;
const DM_VERSION_PATCHLEVEL: u32 = 0;

const DM_DEV_CREATE: u64 = 0xC138_FD03;
const DM_DEV_REMOVE: u64 = 0xC138_FD04;
const DM_DEV_SUSPEND: u64 = 0xC138_FD06;
const DM_TABLE_LOAD: u64 = 0xC138_FD09;
#[cfg(feature = "verity")]
const DM_READONLY_FLAG: u32 = 1 << 0;
#[cfg(feature = "luks2")]
const BLKGETSIZE64: u64 = 0x8008_1272;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DmIoctl {
    pub version: [u32; 3],
    pub data_size: u32,
    pub data_start: u32,
    pub target_count: u32,
    pub open_count: i32,
    pub flags: u32,
    pub event_nr: u32,
    pub padding: u32,
    pub dev: u64,
    pub name: [u8; 128],
    pub uuid: [u8; 129],
    pub data: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DmTargetSpec {
    pub sector_start: u64,
    pub length: u64,
    pub status: i32,
    pub next: u32,
    pub target_type: [u8; 16],
}

impl Default for DmIoctl {
    fn default() -> Self {
        Self {
            version: [DM_VERSION_MAJOR, DM_VERSION_MINOR, DM_VERSION_PATCHLEVEL],
            data_size: std::mem::size_of::<Self>() as u32,
            data_start: std::mem::size_of::<Self>() as u32,
            target_count: 0,
            open_count: 0,
            flags: 0,
            event_nr: 0,
            padding: 0,
            dev: 0,
            name: [0u8; 128],
            uuid: [0u8; 129],
            data: [0u8; 7],
        }
    }
}

fn copy_cstr_field(dst: &mut [u8], val: &str) -> io::Result<()> {
    let bytes = val.as_bytes();
    if bytes.len() >= dst.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("device-mapper field too long: {val}"),
        ));
    }
    dst.fill(0);
    dst[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}

fn dm_ioctl_call(fd: i32, req: u64, buf: &mut [u8]) -> io::Result<()> {
    let rc = unsafe { libc::ioctl(fd, req as _, buf.as_mut_ptr()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(feature = "luks2")]
fn query_block_size_bytes(dev_path: &Path) -> io::Result<u64> {
    let file = File::open(dev_path)?;
    let mut size_bytes: u64 = 0;
    let rc = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            BLKGETSIZE64 as _,
            &mut size_bytes as *mut u64,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(size_bytes)
}

#[cfg(any(feature = "luks2", feature = "verity"))]
fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(feature = "luks2")]
pub fn format_dm_crypt_params(
    mapping: &LuksMapping,
    backing_maj_min: (u32, u32),
    vol: &UnlockedVolume,
) -> Zeroizing<String> {
    let key_hex = Zeroizing::new(encode_hex(&vol.volume_key));
    let offset_sectors = vol.data_offset_bytes / 512;

    let mut opts = Vec::new();
    if vol.sector_size != 512 {
        opts.push(format!("sector_size:{}", vol.sector_size));
    }
    if mapping.allow_discards {
        opts.push("allow_discards".to_string());
    }
    if mapping.no_read_workqueue {
        opts.push("no_read_workqueue".to_string());
    }
    if mapping.no_write_workqueue {
        opts.push("no_write_workqueue".to_string());
    }

    let mut params = Zeroizing::new(format!(
        "{} {} {} {}:{} {}",
        vol.cipher,
        key_hex.as_str(),
        vol.iv_tweak,
        backing_maj_min.0,
        backing_maj_min.1,
        offset_sectors
    ));

    if !opts.is_empty() {
        params.push_str(&format!(" {} {}", opts.len(), opts.join(" ")));
    }
    params
}

fn dm_dev_remove(ctrl_fd: i32, name: &str) {
    let mut hdr = DmIoctl::default();
    if copy_cstr_field(&mut hdr.name, name).is_err() {
        return;
    }
    let mut buf = vec![0u8; std::mem::size_of::<DmIoctl>()];
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&hdr as *const DmIoctl) as *const u8,
            buf.as_mut_ptr(),
            std::mem::size_of::<DmIoctl>(),
        );
    }
    let _ = dm_ioctl_call(ctrl_fd, DM_DEV_REMOVE, &mut buf);
}

#[cfg(feature = "luks2")]
pub fn activate_crypt_device(
    mapping: &LuksMapping,
    backing_dev: &Path,
    backing_maj_min: (u32, u32),
    vol: &UnlockedVolume,
) -> io::Result<PathBuf> {
    let dev_bytes = query_block_size_bytes(backing_dev)?;
    if dev_bytes <= vol.data_offset_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "backing device {} ({} bytes) is smaller than LUKS2 data offset ({})",
                backing_dev.display(),
                dev_bytes,
                vol.data_offset_bytes
            ),
        ));
    }

    let offset_sectors = vol.data_offset_bytes / 512;
    let length_sectors = match vol.data_size_bytes {
        Some(sz) => sz / 512,
        None => (dev_bytes - vol.data_offset_bytes) / 512,
    };
    if length_sectors == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "LUKS2 data segment has zero sectors",
        ));
    }
    let _ = offset_sectors;

    let ctrl = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/mapper/control")?;
    let ctrl_fd = ctrl.as_raw_fd();

    let hdr_size = std::mem::size_of::<DmIoctl>();
    let spec_size = std::mem::size_of::<DmTargetSpec>();

    // 1. DM_DEV_CREATE
    let prefix = if vol.luks_version == 1 {
        "CRYPT-LUKS1"
    } else {
        "CRYPT-LUKS2"
    };
    let dm_uuid = format!(
        "{prefix}-{}-{}",
        vol.luks_uuid.replace('-', ""),
        mapping.name
    );
    let mut create_hdr = DmIoctl::default();
    copy_cstr_field(&mut create_hdr.name, &mapping.name)?;
    copy_cstr_field(&mut create_hdr.uuid, &dm_uuid)?;

    let mut create_buf = vec![0u8; hdr_size];
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&create_hdr as *const DmIoctl) as *const u8,
            create_buf.as_mut_ptr(),
            hdr_size,
        );
    }
    dm_ioctl_call(ctrl_fd, DM_DEV_CREATE, &mut create_buf)?;

    let created_hdr: DmIoctl =
        unsafe { std::ptr::read_unaligned(create_buf.as_ptr() as *const DmIoctl) };
    let minor = libc::minor(created_hdr.dev as libc::dev_t);

    // From this point on, clean up the DM device on error.
    let res = (|| -> io::Result<()> {
        // 2. DM_TABLE_LOAD
        let params = format_dm_crypt_params(mapping, backing_maj_min, vol);
        let params_len = params.len() + 1; // include NUL
        let total_unaligned = hdr_size + spec_size + params_len;
        let total_aligned = (total_unaligned + 7) & !7;
        let buf_len = total_aligned.max(4096);

        let mut load_hdr = DmIoctl {
            data_size: buf_len as u32,
            data_start: hdr_size as u32,
            target_count: 1,
            ..DmIoctl::default()
        };
        copy_cstr_field(&mut load_hdr.name, &mapping.name)?;

        let mut spec = DmTargetSpec {
            sector_start: 0,
            length: length_sectors,
            status: 0,
            next: 0,
            target_type: [0u8; 16],
        };
        copy_cstr_field(&mut spec.target_type, "crypt")?;

        let mut load_buf = Zeroizing::new(vec![0u8; buf_len]);
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&load_hdr as *const DmIoctl) as *const u8,
                load_buf.as_mut_ptr(),
                hdr_size,
            );
            std::ptr::copy_nonoverlapping(
                (&spec as *const DmTargetSpec) as *const u8,
                load_buf.as_mut_ptr().add(hdr_size),
                spec_size,
            );
        }
        load_buf[hdr_size + spec_size..hdr_size + spec_size + params.len()]
            .copy_from_slice(params.as_bytes());
        load_buf[hdr_size + spec_size + params.len()] = 0;

        dm_ioctl_call(ctrl_fd, DM_TABLE_LOAD, &mut load_buf)?;

        // 3. DM_DEV_SUSPEND with flags = 0 (resume)
        let mut resume_hdr = DmIoctl {
            flags: 0,
            ..DmIoctl::default()
        };
        copy_cstr_field(&mut resume_hdr.name, &mapping.name)?;
        let mut resume_buf = vec![0u8; hdr_size];
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&resume_hdr as *const DmIoctl) as *const u8,
                resume_buf.as_mut_ptr(),
                hdr_size,
            );
        }
        dm_ioctl_call(ctrl_fd, DM_DEV_SUSPEND, &mut resume_buf)?;

        Ok(())
    })();

    if let Err(e) = res {
        dm_dev_remove(ctrl_fd, &mapping.name);
        return Err(e);
    }

    let dm_node = PathBuf::from(format!("/dev/dm-{minor}"));
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut backoff_ms = 2u64;
    while !dm_node.exists() {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out waiting for {}", dm_node.display()),
            ));
        }
        thread::sleep(Duration::from_millis(backoff_ms).min(deadline - now));
        backoff_ms = (backoff_ms * 2).min(50);
    }

    fs::create_dir_all("/dev/mapper")?;
    let mapper_path = PathBuf::from(format!("/dev/mapper/{}", mapping.name));
    if mapper_path.symlink_metadata().is_ok() {
        let _ = fs::remove_file(&mapper_path);
    }
    symlink(&dm_node, &mapper_path)?;

    Ok(mapper_path)
}

#[cfg(feature = "verity")]
pub fn format_dm_verity_params(
    data_maj_min: (u32, u32),
    hash_maj_min: (u32, u32),
    sb: &VeritySuperblock,
    hash_start_block: u64,
    root_hash: &str,
    options: &[String],
    root_hash_sig_key_desc: Option<&str>,
) -> String {
    let salt_hex = if sb.salt.is_empty() {
        "-".to_string()
    } else {
        encode_hex(&sb.salt)
    };

    let mut params = format!(
        "{} {}:{} {}:{} {} {} {} {} {} {} {}",
        sb.hash_type,
        data_maj_min.0,
        data_maj_min.1,
        hash_maj_min.0,
        hash_maj_min.1,
        sb.data_block_size,
        sb.hash_block_size,
        sb.data_blocks,
        hash_start_block,
        sb.algorithm,
        root_hash,
        salt_hex
    );

    let mut opt_tokens: Vec<&str> = options
        .iter()
        .flat_map(|opt| opt.split_whitespace())
        .collect();
    if let Some(key_desc) = root_hash_sig_key_desc {
        opt_tokens.push("root_hash_sig_key_desc");
        opt_tokens.push(key_desc);
    }

    if !opt_tokens.is_empty() {
        params.push_str(&format!(" {} {}", opt_tokens.len(), opt_tokens.join(" ")));
    }
    params
}

#[cfg(feature = "verity")]
#[allow(clippy::too_many_arguments)]
pub fn activate_verity_device(
    name: &str,
    data_maj_min: (u32, u32),
    hash_maj_min: (u32, u32),
    sb: &VeritySuperblock,
    hash_start_block: u64,
    root_hash: &str,
    options: &[String],
    root_hash_sig_key_desc: Option<&str>,
) -> io::Result<(PathBuf, String)> {
    let sectors_per_block = u64::from(sb.data_block_size / 512);
    let length_sectors = sb
        .data_blocks
        .checked_mul(sectors_per_block)
        .filter(|&n| n > 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "dm-verity data device sector count overflow or zero",
            )
        })?;

    let ctrl = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/mapper/control")?;
    let ctrl_fd = ctrl.as_raw_fd();

    let hdr_size = std::mem::size_of::<DmIoctl>();
    let spec_size = std::mem::size_of::<DmTargetSpec>();

    // 1. DM_DEV_CREATE
    let dm_uuid = format!("VERITY-{}-{}", sb.uuid.replace('-', ""), name);
    let mut create_hdr = DmIoctl::default();
    copy_cstr_field(&mut create_hdr.name, name)?;
    copy_cstr_field(&mut create_hdr.uuid, &dm_uuid)?;

    let mut create_buf = vec![0u8; hdr_size];
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&create_hdr as *const DmIoctl) as *const u8,
            create_buf.as_mut_ptr(),
            hdr_size,
        );
    }
    dm_ioctl_call(ctrl_fd, DM_DEV_CREATE, &mut create_buf)?;

    let created_hdr: DmIoctl =
        unsafe { std::ptr::read_unaligned(create_buf.as_ptr() as *const DmIoctl) };
    let minor = libc::minor(created_hdr.dev as libc::dev_t);

    let res = (|| -> io::Result<()> {
        // 2. DM_TABLE_LOAD with DM_READONLY_FLAG (dm-verity requires read-only table)
        let params = format_dm_verity_params(
            data_maj_min,
            hash_maj_min,
            sb,
            hash_start_block,
            root_hash,
            options,
            root_hash_sig_key_desc,
        );
        let params_len = params.len() + 1;
        let total_unaligned = hdr_size + spec_size + params_len;
        let total_aligned = (total_unaligned + 7) & !7;
        let buf_len = total_aligned.max(4096);

        let mut load_hdr = DmIoctl {
            data_size: buf_len as u32,
            data_start: hdr_size as u32,
            target_count: 1,
            flags: DM_READONLY_FLAG,
            ..DmIoctl::default()
        };
        copy_cstr_field(&mut load_hdr.name, name)?;

        let mut spec = DmTargetSpec {
            sector_start: 0,
            length: length_sectors,
            status: 0,
            next: 0,
            target_type: [0u8; 16],
        };
        copy_cstr_field(&mut spec.target_type, "verity")?;

        let mut load_buf = vec![0u8; buf_len];
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&load_hdr as *const DmIoctl) as *const u8,
                load_buf.as_mut_ptr(),
                hdr_size,
            );
            std::ptr::copy_nonoverlapping(
                (&spec as *const DmTargetSpec) as *const u8,
                load_buf.as_mut_ptr().add(hdr_size),
                spec_size,
            );
        }
        load_buf[hdr_size + spec_size..hdr_size + spec_size + params.len()]
            .copy_from_slice(params.as_bytes());
        load_buf[hdr_size + spec_size + params.len()] = 0;

        dm_ioctl_call(ctrl_fd, DM_TABLE_LOAD, &mut load_buf)?;

        // 3. DM_DEV_SUSPEND with flags = 0 (resume)
        let mut resume_hdr = DmIoctl {
            flags: 0,
            ..DmIoctl::default()
        };
        copy_cstr_field(&mut resume_hdr.name, name)?;
        let mut resume_buf = vec![0u8; hdr_size];
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&resume_hdr as *const DmIoctl) as *const u8,
                resume_buf.as_mut_ptr(),
                hdr_size,
            );
        }
        dm_ioctl_call(ctrl_fd, DM_DEV_SUSPEND, &mut resume_buf)?;

        Ok(())
    })();

    if let Err(e) = res {
        dm_dev_remove(ctrl_fd, name);
        return Err(e);
    }

    let dm_node_name = format!("dm-{minor}");
    let dm_node = PathBuf::from(format!("/dev/{dm_node_name}"));
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut backoff_ms = 2u64;
    while !dm_node.exists() {
        let now = Instant::now();
        if now >= deadline {
            dm_dev_remove(ctrl_fd, name);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out waiting for {}", dm_node.display()),
            ));
        }
        thread::sleep(Duration::from_millis(backoff_ms).min(deadline - now));
        backoff_ms = (backoff_ms * 2).min(50);
    }

    fs::create_dir_all("/dev/mapper")?;
    let mapper_path = PathBuf::from(format!("/dev/mapper/{name}"));
    if mapper_path.symlink_metadata().is_ok() {
        let _ = fs::remove_file(&mapper_path);
    }
    symlink(&dm_node, &mapper_path)?;

    Ok((mapper_path, dm_node_name))
}

#[cfg(feature = "lvm")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmTarget {
    pub sector_start: u64,
    pub length: u64,
    pub target_type: String,
    pub params: String,
}

#[cfg(feature = "lvm")]
pub fn build_multi_target_load_buffer(name: &str, targets: &[DmTarget]) -> io::Result<Vec<u8>> {
    if targets.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot build DM table with zero targets",
        ));
    }

    let hdr_size = std::mem::size_of::<DmIoctl>();
    let spec_size = std::mem::size_of::<DmTargetSpec>();

    let mut entry_sizes = Vec::with_capacity(targets.len());
    let mut payload_bytes = 0usize;
    for t in targets {
        let entry_len = (spec_size + t.params.len() + 1 + 7) & !7;
        entry_sizes.push(entry_len);
        payload_bytes += entry_len;
    }

    let total_aligned = (hdr_size + payload_bytes + 7) & !7;
    let buf_len = total_aligned.max(4096);

    let mut load_hdr = DmIoctl {
        data_size: buf_len as u32,
        data_start: hdr_size as u32,
        target_count: targets.len() as u32,
        ..DmIoctl::default()
    };
    copy_cstr_field(&mut load_hdr.name, name)?;

    let mut load_buf = vec![0u8; buf_len];
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&load_hdr as *const DmIoctl) as *const u8,
            load_buf.as_mut_ptr(),
            hdr_size,
        );
    }

    let mut cursor = hdr_size;
    for (idx, (t, &entry_len)) in targets.iter().zip(entry_sizes.iter()).enumerate() {
        let next = if idx + 1 < targets.len() {
            entry_len as u32
        } else {
            0
        };
        let mut spec = DmTargetSpec {
            sector_start: t.sector_start,
            length: t.length,
            status: 0,
            next,
            target_type: [0u8; 16],
        };
        copy_cstr_field(&mut spec.target_type, &t.target_type)?;
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&spec as *const DmTargetSpec) as *const u8,
                load_buf.as_mut_ptr().add(cursor),
                spec_size,
            );
        }
        let param_start = cursor + spec_size;
        load_buf[param_start..param_start + t.params.len()].copy_from_slice(t.params.as_bytes());
        load_buf[param_start + t.params.len()] = 0;
        cursor += entry_len;
    }

    Ok(load_buf)
}

#[cfg(feature = "lvm")]
pub fn activate_dm_targets(
    name: &str,
    dm_uuid: &str,
    targets: &[DmTarget],
) -> io::Result<(PathBuf, String)> {
    let ctrl = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/mapper/control")?;
    let ctrl_fd = ctrl.as_raw_fd();

    let hdr_size = std::mem::size_of::<DmIoctl>();
    let mut create_hdr = DmIoctl::default();
    copy_cstr_field(&mut create_hdr.name, name)?;
    copy_cstr_field(&mut create_hdr.uuid, dm_uuid)?;

    let mut create_buf = vec![0u8; hdr_size];
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&create_hdr as *const DmIoctl) as *const u8,
            create_buf.as_mut_ptr(),
            hdr_size,
        );
    }
    dm_ioctl_call(ctrl_fd, DM_DEV_CREATE, &mut create_buf)?;

    let created_hdr: DmIoctl =
        unsafe { std::ptr::read_unaligned(create_buf.as_ptr() as *const DmIoctl) };
    let minor = libc::minor(created_hdr.dev as libc::dev_t);

    let res = (|| -> io::Result<()> {
        let mut load_buf = build_multi_target_load_buffer(name, targets)?;
        dm_ioctl_call(ctrl_fd, DM_TABLE_LOAD, &mut load_buf)?;

        let mut resume_hdr = DmIoctl {
            flags: 0,
            ..DmIoctl::default()
        };
        copy_cstr_field(&mut resume_hdr.name, name)?;
        let mut resume_buf = vec![0u8; hdr_size];
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&resume_hdr as *const DmIoctl) as *const u8,
                resume_buf.as_mut_ptr(),
                hdr_size,
            );
        }
        dm_ioctl_call(ctrl_fd, DM_DEV_SUSPEND, &mut resume_buf)?;
        Ok(())
    })();

    if let Err(e) = res {
        dm_dev_remove(ctrl_fd, name);
        return Err(e);
    }

    let dm_node_name = format!("dm-{minor}");
    let dm_node = PathBuf::from(format!("/dev/{dm_node_name}"));
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut backoff_ms = 2u64;
    while !dm_node.exists() {
        let now = Instant::now();
        if now >= deadline {
            dm_dev_remove(ctrl_fd, name);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out waiting for {}", dm_node.display()),
            ));
        }
        thread::sleep(Duration::from_millis(backoff_ms).min(deadline - now));
        backoff_ms = (backoff_ms * 2).min(50);
    }

    fs::create_dir_all("/dev/mapper")?;
    let mapper_path = PathBuf::from(format!("/dev/mapper/{name}"));
    if mapper_path.symlink_metadata().is_ok() {
        let _ = fs::remove_file(&mapper_path);
    }
    symlink(&dm_node, &mapper_path)?;

    Ok((mapper_path, dm_node_name))
}

#[cfg(feature = "verity")]
pub fn remove_dm_device(name: &str) {
    if let Ok(ctrl) = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/mapper/control")
    {
        dm_dev_remove(ctrl.as_raw_fd(), name);
    }
    let mapper_path = PathBuf::from(format!("/dev/mapper/{name}"));
    if mapper_path.symlink_metadata().is_ok() {
        let _ = fs::remove_file(&mapper_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dm_ioctl_struct_sizes_match_kernel_abi() {
        assert_eq!(std::mem::size_of::<DmIoctl>(), 312);
        assert_eq!(std::mem::size_of::<DmTargetSpec>(), 40);
    }

    #[cfg(feature = "luks2")]
    #[test]
    fn formats_dm_crypt_table_params() {
        let vol = UnlockedVolume {
            luks_version: 2,
            volume_key: Zeroizing::new(vec![0xab, 0xcd, 0xef, 0x01]),
            luks_uuid: "1234-5678".to_string(),
            cipher: "aes-xts-plain64".to_string(),
            data_offset_bytes: 16 * 1024 * 1024,
            data_size_bytes: None,
            iv_tweak: 0,
            sector_size: 512,
        };
        let plain = LuksMapping {
            device: rooster_common::cmdline::RootSpec::Path("/dev/vda2".into()),
            name: "cryptroot".to_string(),
            allow_discards: false,
            no_read_workqueue: false,
            no_write_workqueue: false,
            keyfiles: Vec::new(),
            keyfile_offset: 0,
            keyfile_size: None,
            header: None,
        };
        assert_eq!(
            format_dm_crypt_params(&plain, (254, 2), &vol).as_str(),
            "aes-xts-plain64 abcdef01 0 254:2 32768"
        );

        let vol_detached = UnlockedVolume {
            luks_version: 1,
            data_offset_bytes: 0,
            ..vol
        };
        assert_eq!(
            format_dm_crypt_params(&plain, (254, 2), &vol_detached).as_str(),
            "aes-xts-plain64 abcdef01 0 254:2 0"
        );

        let vol_4k = UnlockedVolume {
            sector_size: 4096,
            ..vol_detached
        };
        let opts = LuksMapping {
            allow_discards: true,
            no_read_workqueue: true,
            no_write_workqueue: true,
            ..plain
        };
        assert_eq!(
            format_dm_crypt_params(&opts, (8, 2), &vol_4k).as_str(),
            "aes-xts-plain64 abcdef01 0 8:2 0 4 sector_size:4096 allow_discards no_read_workqueue no_write_workqueue"
        );
    }

    #[cfg(feature = "verity")]
    #[test]
    fn formats_dm_verity_table_params() {
        let sb = VeritySuperblock {
            version: 1,
            hash_type: 1,
            uuid: "1234-5678".to_string(),
            algorithm: "sha256".to_string(),
            data_block_size: 4096,
            hash_block_size: 4096,
            data_blocks: 4096,
            salt: vec![0xaa, 0xbb, 0xcc, 0xdd],
        };
        assert_eq!(
            format_dm_verity_params((254, 1), (254, 2), &sb, 1, "00112233", &[], None),
            "1 254:1 254:2 4096 4096 4096 1 sha256 00112233 aabbccdd"
        );

        let sb_no_salt = VeritySuperblock {
            salt: Vec::new(),
            ..sb
        };
        assert_eq!(
            format_dm_verity_params(
                (8, 2),
                (8, 3),
                &sb_no_salt,
                2,
                "deadbeef",
                &[
                    "ignore_corruption".to_string(),
                    "check_at_most_once".to_string()
                ],
                None
            ),
            "1 8:2 8:3 4096 4096 4096 2 sha256 deadbeef - 2 ignore_corruption check_at_most_once"
        );
        assert_eq!(
            format_dm_verity_params(
                (8, 2),
                (8, 3),
                &sb_no_salt,
                2,
                "deadbeef",
                &[],
                Some("verity:root")
            ),
            "1 8:2 8:3 4096 4096 4096 2 sha256 deadbeef - 2 root_hash_sig_key_desc verity:root"
        );
        assert_eq!(
            format_dm_verity_params(
                (8, 2),
                (8, 3),
                &sb_no_salt,
                2,
                "deadbeef",
                &["ignore_corruption".to_string()],
                Some("verity:root")
            ),
            "1 8:2 8:3 4096 4096 4096 2 sha256 deadbeef - 3 ignore_corruption root_hash_sig_key_desc verity:root"
        );
    }

    #[cfg(feature = "lvm")]
    #[test]
    fn builds_multi_target_dm_table_buffer_layout() {
        let targets = vec![
            DmTarget {
                sector_start: 0,
                length: 2048,
                target_type: "linear".to_string(),
                params: "8:2 2048".to_string(),
            },
            DmTarget {
                sector_start: 2048,
                length: 4096,
                target_type: "striped".to_string(),
                params: "2 128 8:2 4096 8:3 2048".to_string(),
            },
        ];

        let buf = build_multi_target_load_buffer("vg0-root", &targets).unwrap();
        assert!(buf.len() >= 4096);

        let hdr: DmIoctl = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const DmIoctl) };
        assert_eq!(hdr.target_count, 2);
        assert_eq!(hdr.data_start as usize, std::mem::size_of::<DmIoctl>());
        assert_eq!(hdr.data_size as usize, buf.len());

        let s0_off = hdr.data_start as usize;
        let s0: DmTargetSpec =
            unsafe { std::ptr::read_unaligned(buf.as_ptr().add(s0_off) as *const DmTargetSpec) };
        assert_eq!(s0.sector_start, 0);
        assert_eq!(s0.length, 2048);
        assert!(s0.next > 0);
        assert_eq!(s0.next % 8, 0);
        assert!(s0.target_type.starts_with(b"linear\0"));
        let p0_start = s0_off + std::mem::size_of::<DmTargetSpec>();
        assert_eq!(&buf[p0_start..p0_start + 9], b"8:2 2048\0");

        let s1_off = s0_off + s0.next as usize;
        let s1: DmTargetSpec =
            unsafe { std::ptr::read_unaligned(buf.as_ptr().add(s1_off) as *const DmTargetSpec) };
        assert_eq!(s1.sector_start, 2048);
        assert_eq!(s1.length, 4096);
        assert_eq!(s1.next, 0);
        assert!(s1.target_type.starts_with(b"striped\0"));
        let p1_start = s1_off + std::mem::size_of::<DmTargetSpec>();
        assert_eq!(&buf[p1_start..p1_start + 24], b"2 128 8:2 4096 8:3 2048\0");
    }
}
