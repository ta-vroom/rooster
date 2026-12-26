use rooster_common::cmdline::{BootParams, RootSpec, normalize_uuid};
use rooster_common::config::InitConfig;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

pub trait ReadAt {
    fn read_at_pos(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;
    fn stream_len_bytes(&mut self) -> io::Result<u64>;
}

impl ReadAt for File {
    fn read_at_pos(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut read_total = 0;
        while read_total < buf.len() {
            match FileExt::read_at(self, &mut buf[read_total..], offset + read_total as u64) {
                Ok(0) => break,
                Ok(n) => read_total += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(read_total)
    }

    fn stream_len_bytes(&mut self) -> io::Result<u64> {
        self.seek(SeekFrom::End(0))
    }
}

impl<T: AsRef<[u8]>> ReadAt for io::Cursor<T> {
    fn read_at_pos(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let data = self.get_ref().as_ref();
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= data.len() {
            return Ok(0);
        }
        let avail = &data[start..];
        let to_copy = avail.len().min(buf.len());
        buf[..to_copy].copy_from_slice(&avail[..to_copy]);
        Ok(to_copy)
    }

    fn stream_len_bytes(&mut self) -> io::Result<u64> {
        Ok(self.get_ref().as_ref().len() as u64)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeOpts {
    pub check_md_tail: bool,
    pub check_swap: bool,
}

impl ProbeOpts {
    #[cfg(any(test, feature = "verity"))]
    pub const fn all() -> Self {
        Self {
            check_md_tail: true,
            check_swap: true,
        }
    }

    pub fn for_boot(params: &BootParams, config: &InitConfig) -> Self {
        Self {
            check_md_tail: cfg!(feature = "mdraid")
                && params.md_enabled
                && (config.features.mdraid || !params.md_uuids.is_empty()),
            check_swap: false,
        }
    }
}

pub const GPT_FLAG_READ_ONLY: u64 = 1u64 << 60;
pub const GPT_FLAG_NO_AUTO: u64 = 1u64 << 63;
pub const GPT_TYPE_VAR_GUID: &str = "4d21b016-b534-45c2-a9fb-5c16e091fd2d";
pub const GPT_TYPE_ESP_GUID: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";

/// Returns the Discoverable Partitions Specification GPT root partition type GUID
/// for the current target architecture.
pub fn native_gpt_root_type_guid() -> Option<&'static str> {
    #[cfg(target_arch = "x86_64")]
    {
        Some("4f68bce3-e8cd-4db1-96e7-fbcaf984b709")
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some("b921b045-1df0-41c3-af44-4c6f280d3fae")
    }
    #[cfg(target_arch = "x86")]
    {
        Some("44479540-f297-41b2-9af7-d131d5f0458a")
    }
    #[cfg(target_arch = "arm")]
    {
        Some("69dad710-2ce4-4e3c-b16c-21a1d49abed3")
    }
    #[cfg(target_arch = "riscv64")]
    {
        Some("72ec70a6-cf74-40e6-bd49-4bda08e8f224")
    }
    #[cfg(target_arch = "loongarch64")]
    {
        Some("77055800-792c-4f94-b39a-98c91b762bb6")
    }
    #[cfg(target_arch = "s390x")]
    {
        Some("5eead9a9-fe09-4a1e-a1d7-520d00531306")
    }
    #[cfg(all(target_arch = "powerpc64", target_endian = "little"))]
    {
        Some("912ade1d-a839-4913-8964-a10eee08fbd2")
    }
    #[cfg(all(target_arch = "powerpc64", target_endian = "big"))]
    {
        Some("c31c45e6-3f39-412e-80fb-4809c4980599")
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "x86",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
        target_arch = "powerpc64"
    )))]
    {
        None
    }
}

/// Returns the Discoverable Partitions Specification GPT root-verity partition type GUID
/// for the current target architecture.
#[cfg(any(test, feature = "verity"))]
pub fn native_gpt_root_verity_type_guid() -> Option<&'static str> {
    #[cfg(target_arch = "x86_64")]
    {
        Some("2c7357ed-ebd2-46d9-aec1-23d437ec2bf5")
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some("df3300ce-d69f-4c92-978c-9bfb0f38d820")
    }
    #[cfg(target_arch = "x86")]
    {
        Some("d13c5d3b-b5d1-422a-b29f-9454fdc89d76")
    }
    #[cfg(target_arch = "arm")]
    {
        Some("7386cdf2-203c-47a9-a498-f2ecce45a2d6")
    }
    #[cfg(target_arch = "riscv64")]
    {
        Some("b6ed5582-440b-4209-b8da-5ff7c419ea3d")
    }
    #[cfg(target_arch = "loongarch64")]
    {
        Some("f3393b22-e9af-4613-a948-9d3bfbd0c535")
    }
    #[cfg(target_arch = "s390x")]
    {
        Some("b325bfbe-c7be-4ab8-8357-139e652d2f6b")
    }
    #[cfg(all(target_arch = "powerpc64", target_endian = "little"))]
    {
        Some("906bd944-4589-4aae-a4e4-dd983917446a")
    }
    #[cfg(all(target_arch = "powerpc64", target_endian = "big"))]
    {
        Some("9225a9a3-3c19-4d89-b4f6-eeff88f17631")
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "x86",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
        target_arch = "powerpc64"
    )))]
    {
        None
    }
}

/// Returns the Discoverable Partitions Specification GPT root-verity-sig partition type GUID
/// for the current target architecture.
#[cfg(any(test, feature = "verity"))]
pub fn native_gpt_root_verity_sig_type_guid() -> Option<&'static str> {
    #[cfg(target_arch = "x86_64")]
    {
        Some("41092b05-9fc8-4523-994f-2def0408b176")
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some("6db69de6-29f4-4758-a7a5-962190f00ce3")
    }
    #[cfg(target_arch = "x86")]
    {
        Some("5996fc05-109c-48de-808b-23fa0830b676")
    }
    #[cfg(target_arch = "arm")]
    {
        Some("42b0455f-eb11-491d-98d3-56145ba9d037")
    }
    #[cfg(target_arch = "riscv64")]
    {
        Some("efe0f087-ea8d-4469-821a-4c2a96a8386a")
    }
    #[cfg(target_arch = "loongarch64")]
    {
        Some("5afb67eb-ecc8-4f85-ae8e-ac1e7c50e7d0")
    }
    #[cfg(target_arch = "s390x")]
    {
        Some("c80187a5-73a3-491a-901a-017c3fa953e9")
    }
    #[cfg(all(target_arch = "powerpc64", target_endian = "little"))]
    {
        Some("d4a236e7-e873-4c07-bf1d-bf6cf7f1c3c6")
    }
    #[cfg(all(target_arch = "powerpc64", target_endian = "big"))]
    {
        Some("f5e2c20c-45b2-4ffa-bce9-2a60737e1aaf")
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "x86",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
        target_arch = "powerpc64"
    )))]
    {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsInfo {
    pub fs_type: &'static str,
    pub uuid: Option<String>,
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartInfo {
    pub part_num: u32,
    pub part_uuid: String,
    pub part_label: Option<String>,
    pub part_type_guid: Option<String>,
    pub gpt_flags: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProbe {
    pub dev_path: PathBuf,
    pub fs: Option<FsInfo>,
    pub part_uuid: Option<String>,
    pub part_label: Option<String>,
    pub part_type_guid: Option<String>,
    pub gpt_flags: u64,
    pub major_minor: Option<(u32, u32)>,
}

#[cfg_attr(not(any(feature = "lvm", feature = "mdraid")), allow(dead_code))]
pub(crate) fn read_at<R: ReadAt>(r: &mut R, offset: u64, buf: &mut [u8]) -> io::Result<bool> {
    Ok(read_at_up_to(r, offset, buf)? == buf.len())
}

pub(crate) fn read_at_up_to<R: ReadAt>(
    r: &mut R,
    offset: u64,
    buf: &mut [u8],
) -> io::Result<usize> {
    r.read_at_pos(offset, buf)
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

fn format_gpt_guid(b: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn parse_c_str(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let s = String::from_utf8_lossy(&bytes[..end]).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn parse_utf16le_str(bytes: &[u8]) -> Option<String> {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(*chunk);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    if units.is_empty() {
        return None;
    }
    let s = String::from_utf16_lossy(&units).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn is_all_zero(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0)
}

fn format_lvm_uuid(raw: &[u8]) -> Option<String> {
    if raw.len() != 32 || !raw.iter().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let s = std::str::from_utf8(raw).ok()?;
    Some(format!(
        "{}-{}-{}-{}-{}-{}-{}",
        &s[0..6],
        &s[6..10],
        &s[10..14],
        &s[14..18],
        &s[18..22],
        &s[22..26],
        &s[26..32]
    ))
}

fn probe_lvm2_pv_from_head(head: &[u8]) -> Option<FsInfo> {
    for s in 0..4usize {
        let start = s * 512;
        let Some(sector) = head.get(start..start + 512) else {
            break;
        };
        if &sector[0..8] == b"LABELONE" && &sector[24..32] == b"LVM2 001" {
            let uuid = format_lvm_uuid(&sector[32..64]);
            return Some(FsInfo {
                fs_type: "LVM2_member",
                uuid,
                label: None,
            });
        }
    }
    None
}

fn parse_md_v1_sb(sb: &[u8]) -> Option<FsInfo> {
    const MD_SB_MAGIC: u32 = 0xa92b_4efc;
    if sb.len() < 256 {
        return None;
    }
    let magic = u32::from_le_bytes(sb[0..4].try_into().unwrap());
    let major = u32::from_le_bytes(sb[4..8].try_into().unwrap());
    if magic != MD_SB_MAGIC || major != 1 {
        return None;
    }
    let pad0 = u32::from_le_bytes(sb[12..16].try_into().unwrap());
    let raid_disks = u32::from_le_bytes(sb[92..96].try_into().unwrap());
    if pad0 != 0 || raid_disks == 0 {
        return None;
    }
    let uuid: [u8; 16] = sb[16..32].try_into().unwrap();
    let label = parse_c_str(&sb[32..64]);
    Some(FsInfo {
        fs_type: "linux_raid_member",
        uuid: Some(format_uuid_be(&uuid)),
        label,
    })
}

fn probe_mdraid_head(head: &[u8]) -> Option<FsInfo> {
    // v1.2 at 4096, v1.1 at 0 (already in head)
    for off in [4096usize, 0usize] {
        if let Some(sb) = head.get(off..off + 256)
            && let Some(info) = parse_md_v1_sb(sb)
        {
            return Some(info);
        }
    }
    None
}

fn probe_mdraid_tail<R: ReadAt>(
    reader: &mut R,
    head: &[u8],
    dev_size: u64,
) -> io::Result<Option<FsInfo>> {
    const MD_SB_MAGIC: u32 = 0xa92b_4efc;

    let mut sb = [0u8; 256];
    // v1.0 near end of device
    if dev_size >= 16 * 512 {
        let sectors = dev_size / 512;
        let off_1_0 = ((sectors - 16) & !7) * 512;
        if let Some(slice) = (off_1_0 as usize)
            .checked_add(256)
            .and_then(|end| head.get(off_1_0 as usize..end))
        {
            if let Some(info) = parse_md_v1_sb(slice) {
                return Ok(Some(info));
            }
        } else if read_at(reader, off_1_0, &mut sb)?
            && let Some(info) = parse_md_v1_sb(&sb)
        {
            return Ok(Some(info));
        }
    }

    // Check MD v0.90 at ((dev_size / 1024) - 64) & !63 KiB
    if dev_size >= 64 * 1024 {
        let kb = dev_size / 1024;
        let off_0_90 = ((kb - 64) & !63) * 1024;
        if read_at(reader, off_0_90, &mut sb)? {
            let magic = u32::from_le_bytes(sb[0..4].try_into().unwrap());
            let major = u32::from_le_bytes(sb[4..8].try_into().unwrap());
            if magic == MD_SB_MAGIC && major == 0 {
                let mut uuid = [0u8; 16];
                uuid[0..4].copy_from_slice(&sb[20..24]); // set_uuid0
                uuid[4..8].copy_from_slice(&sb[52..56]); // set_uuid1
                uuid[8..12].copy_from_slice(&sb[56..60]); // set_uuid2
                uuid[12..16].copy_from_slice(&sb[60..64]); // set_uuid3
                return Ok(Some(FsInfo {
                    fs_type: "linux_raid_member",
                    uuid: Some(format_uuid_be(&uuid)),
                    label: None,
                }));
            }
        }
    }

    Ok(None)
}

#[cfg(test)]
pub fn probe_filesystem<R: ReadAt>(reader: &mut R) -> io::Result<Option<FsInfo>> {
    probe_filesystem_with_opts(reader, ProbeOpts::all())
}

#[cfg(test)]
pub fn probe_filesystem_with_opts<R: ReadAt>(
    reader: &mut R,
    opts: ProbeOpts,
) -> io::Result<Option<FsInfo>> {
    probe_filesystem_with_opts_and_size(reader, opts, None)
}

fn probe_filesystem_with_opts_and_size<R: ReadAt>(
    reader: &mut R,
    opts: ProbeOpts,
    known_size: Option<u64>,
) -> io::Result<Option<FsInfo>> {
    let mut head_buf = [0u8; 8192];
    let head_len = read_at_up_to(reader, 0, &mut head_buf)?;
    let head = &head_buf[..head_len];

    // 0. Check container/volume signatures first (MD RAID, LVM2 PV) so
    // raw RAID/PV member partitions are not misidentified as inner filesystems.
    if let Some(info) = probe_mdraid_head(head) {
        return Ok(Some(info));
    }

    let dev_size = if opts.check_md_tail {
        match known_size {
            Some(sz) => Some(sz),
            None => Some(reader.stream_len_bytes()?),
        }
    } else {
        None
    };

    if opts.check_md_tail
        && let Some(sz) = dev_size
        && let Some(info) = probe_mdraid_tail(reader, head, sz)?
    {
        return Ok(Some(info));
    }
    if let Some(info) = probe_lvm2_pv_from_head(head) {
        return Ok(Some(info));
    }

    // 1. Check offset 0x00 (LUKS2, XFS, Squashfs, dm-verity) from head
    if let Some(sec0) = head.get(0..512) {
        // LUKS1 / LUKS2: magic "LUKS\xba\xbe" at 0x00, version (BE) at 0x06,
        // LUKS2 label at 0x18 (48 bytes), LUKS1/LUKS2 uuid at 0xA8 (40 bytes)
        if &sec0[0..6] == b"LUKS\xba\xbe" {
            let version = u16::from_be_bytes([sec0[6], sec0[7]]);
            if version == 1 || version == 2 {
                let label = if version == 2 {
                    parse_c_str(&sec0[24..72])
                } else {
                    None
                };
                let uuid = parse_c_str(&sec0[168..208]);
                return Ok(Some(FsInfo {
                    fs_type: "crypto_LUKS",
                    uuid,
                    label,
                }));
            }
        }
        // XFS: "XFSB" at 0x00, UUID at 0x20, label at 0x6C (12 bytes)
        if &sec0[0..4] == b"XFSB" {
            let uuid: [u8; 16] = sec0[0x20..0x30].try_into().unwrap();
            let label = parse_c_str(&sec0[0x6C..0x78]);
            return Ok(Some(FsInfo {
                fs_type: "xfs",
                uuid: if is_all_zero(&uuid) {
                    None
                } else {
                    Some(format_uuid_be(&uuid))
                },
                label,
            }));
        }
        // Squashfs: "hsqs" at 0x00
        if &sec0[0..4] == b"hsqs" {
            return Ok(Some(FsInfo {
                fs_type: "squashfs",
                uuid: None,
                label: None,
            }));
        }
        // dm-verity superblock: "verity\0\0" at 0x00, version 1 (LE) at 0x08
        if &sec0[0..8] == b"verity\0\0" && u32::from_le_bytes(sec0[8..12].try_into().unwrap()) == 1
        {
            let uuid: [u8; 16] = sec0[16..32].try_into().unwrap();
            return Ok(Some(FsInfo {
                fs_type: "DM_verity_hash",
                uuid: if is_all_zero(&uuid) {
                    None
                } else {
                    Some(format_uuid_be(&uuid))
                },
                label: None,
            }));
        }
    }

    // 2. Check offset 0x400 (ext2/3/4, F2FS, EROFS) from head
    if let Some(sb1024) = head.get(0x400..0x800) {
        // ext2/ext3/ext4: magic 0xEF53 LE at +0x38 (0x438 total)
        if u16::from_le_bytes([sb1024[0x38], sb1024[0x39]]) == 0xEF53 {
            let compat = u32::from_le_bytes(sb1024[0x5C..0x60].try_into().unwrap());
            let incompat = u32::from_le_bytes(sb1024[0x60..0x64].try_into().unwrap());
            let ro_compat = u32::from_le_bytes(sb1024[0x64..0x68].try_into().unwrap());

            let has_journal = (compat & 0x0004) != 0;
            let has_ext4 =
                (incompat & 0x0040) != 0 || (ro_compat & 0x0008) != 0 || (incompat & 0x0200) != 0;
            let fs_type = if has_ext4 {
                "ext4"
            } else if has_journal {
                "ext3"
            } else {
                "ext2"
            };

            let uuid: [u8; 16] = sb1024[0x68..0x78].try_into().unwrap();
            let label = parse_c_str(&sb1024[0x78..0x88]);
            return Ok(Some(FsInfo {
                fs_type,
                uuid: if is_all_zero(&uuid) {
                    None
                } else {
                    Some(format_uuid_be(&uuid))
                },
                label,
            }));
        }

        // F2FS: magic 0xF2F52010 LE at 0x400 (+0x00)
        if u32::from_le_bytes(sb1024[0..4].try_into().unwrap()) == 0xF2F5_2010 {
            let uuid: [u8; 16] = sb1024[0x6C..0x7C].try_into().unwrap();
            let label = parse_utf16le_str(&sb1024[0x7C..0x47C.min(sb1024.len())]);
            return Ok(Some(FsInfo {
                fs_type: "f2fs",
                uuid: if is_all_zero(&uuid) {
                    None
                } else {
                    Some(format_uuid_be(&uuid))
                },
                label,
            }));
        }

        // EROFS: magic 0xE0F5E1E2 LE at 0x400 (+0x00)
        if u32::from_le_bytes(sb1024[0..4].try_into().unwrap()) == 0xE0F5_E1E2 {
            let uuid: [u8; 16] = sb1024[0x30..0x40].try_into().unwrap();
            let label = parse_c_str(&sb1024[0x40..0x50]);
            return Ok(Some(FsInfo {
                fs_type: "erofs",
                uuid: if is_all_zero(&uuid) {
                    None
                } else {
                    Some(format_uuid_be(&uuid))
                },
                label,
            }));
        }
    }

    // 3. Read 0xFFF6..0x1013B once to cover both 64 KiB swap/suspend tail magic (0xFFF6)
    // and Btrfs superblock (0x10000).
    let mut tail64k = [0u8; 10 + 0x13B];
    let tail64k_len = read_at_up_to(reader, 0xFFF6, &mut tail64k)?;
    if tail64k_len >= 10 + 0x13B && &tail64k[10 + 0x40..10 + 0x48] == b"_BHRfS_M" {
        let btrfs_sb = &tail64k[10..];
        let uuid: [u8; 16] = btrfs_sb[0x20..0x30].try_into().unwrap();
        let label = parse_c_str(&btrfs_sb[0x12B..0x13B]);
        return Ok(Some(FsInfo {
            fs_type: "btrfs",
            uuid: if is_all_zero(&uuid) {
                None
            } else {
                Some(format_uuid_be(&uuid))
            },
            label,
        }));
    }

    // 4. Check VFAT (FAT12/16/32) on sector 0 (checked after ext/f2fs/btrfs to avoid false positives).
    if let Some(sec0) = head.get(0..512)
        && sec0[0x1FE] == 0x55
        && sec0[0x1FF] == 0xAA
    {
        if &sec0[0x52..0x5A] == b"FAT32   " {
            let vol_id = u32::from_le_bytes(sec0[0x43..0x47].try_into().unwrap());
            let uuid = format!(
                "{:04X}-{:04X}",
                (vol_id >> 16) as u16,
                (vol_id & 0xFFFF) as u16
            );
            let raw_label = String::from_utf8_lossy(&sec0[0x47..0x52])
                .trim()
                .to_string();
            let label = if raw_label.is_empty() || raw_label == "NO NAME" {
                None
            } else {
                Some(raw_label)
            };
            return Ok(Some(FsInfo {
                fs_type: "vfat",
                uuid: Some(uuid),
                label,
            }));
        }
        if &sec0[0x36..0x3B] == b"FAT16"
            || &sec0[0x36..0x3B] == b"FAT12"
            || &sec0[0x36..0x3E] == b"FAT     "
        {
            let vol_id = u32::from_le_bytes(sec0[0x27..0x2B].try_into().unwrap());
            let uuid = format!(
                "{:04X}-{:04X}",
                (vol_id >> 16) as u16,
                (vol_id & 0xFFFF) as u16
            );
            let raw_label = String::from_utf8_lossy(&sec0[0x2B..0x36])
                .trim()
                .to_string();
            let label = if raw_label.is_empty() || raw_label == "NO NAME" {
                None
            } else {
                Some(raw_label)
            };
            return Ok(Some(FsInfo {
                fs_type: "vfat",
                uuid: Some(uuid),
                label,
            }));
        }
    }

    // 5. Check Linux swap / hibernation suspend headers across common page sizes.
    if opts.check_swap {
        for page_size in [4096u64, 16384u64, 65536u64] {
            let mut magic = [0u8; 10];
            let magic_ok = if page_size == 4096 {
                if let Some(slice) = head.get(4086..4096) {
                    magic.copy_from_slice(slice);
                    true
                } else {
                    false
                }
            } else if page_size == 65536 {
                if let Some(slice) = tail64k[..tail64k_len].get(..10) {
                    magic.copy_from_slice(slice);
                    true
                } else {
                    false
                }
            } else {
                read_at(reader, page_size - 10, &mut magic)?
            };
            if !magic_ok {
                continue;
            }
            let fs_type = if &magic == b"SWAPSPACE2" {
                Some("swap")
            } else if magic.starts_with(b"S1SUSPEND")
                || magic.starts_with(b"S2SUSPEND")
                || magic.starts_with(b"ULSUSPEND")
            {
                Some("swsuspend")
            } else if &magic == b"SWAP-SPACE" {
                return Ok(Some(FsInfo {
                    fs_type: "swap",
                    uuid: None,
                    label: None,
                }));
            } else {
                None
            };

            if let Some(fs_type) = fs_type {
                let mut info = [0u8; 44];
                let has_info = if let Some(slice) = head.get(1024..1068) {
                    info.copy_from_slice(slice);
                    true
                } else {
                    read_at(reader, 1024, &mut info)?
                };
                let (uuid, label) = if has_info {
                    let raw_uuid: [u8; 16] = info[12..28].try_into().unwrap();
                    let uuid = if is_all_zero(&raw_uuid) {
                        None
                    } else {
                        Some(format_uuid_be(&raw_uuid))
                    };
                    let label = parse_c_str(&info[28..44]);
                    (uuid, label)
                } else {
                    (None, None)
                };
                return Ok(Some(FsInfo {
                    fs_type,
                    uuid,
                    label,
                }));
            }
        }
    }

    Ok(None)
}

fn parse_gpt_entry(entry: &[u8], part_num: u32) -> Option<PartInfo> {
    if entry.len() < 128 || is_all_zero(&entry[0..16]) {
        return None;
    }
    let type_guid: [u8; 16] = entry[0..16].try_into().unwrap();
    let part_type_guid = Some(format_gpt_guid(&type_guid));
    let uniq_guid: [u8; 16] = entry[16..32].try_into().unwrap();
    let part_uuid = format_gpt_guid(&uniq_guid);
    let gpt_flags = u64::from_le_bytes(entry[48..56].try_into().unwrap());
    let part_label = parse_utf16le_str(&entry[56..128]);
    Some(PartInfo {
        part_num,
        part_uuid,
        part_label,
        part_type_guid,
        gpt_flags,
    })
}

fn find_gpt_header<R: ReadAt>(reader: &mut R) -> io::Result<Option<(u64, u64, u32, u32)>> {
    for sector_size in [512u64, 4096u64] {
        let mut hdr = [0u8; 92];
        if !read_at(reader, sector_size, &mut hdr)? {
            continue;
        }
        if &hdr[0..8] != b"EFI PART" {
            continue;
        }
        let part_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
        let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap()).min(1024);
        let entry_size = u32::from_le_bytes(hdr[84..88].try_into().unwrap());
        if !(128..=4096).contains(&entry_size) {
            continue;
        }
        return Ok(Some((sector_size, part_lba, num_entries, entry_size)));
    }
    Ok(None)
}

pub fn probe_gpt_partitions<R: ReadAt>(reader: &mut R) -> io::Result<Vec<PartInfo>> {
    let Some((sector_size, part_lba, num_entries, entry_size)) = find_gpt_header(reader)? else {
        return Ok(Vec::new());
    };

    let esize = entry_size as usize;
    let table_offset = part_lba.saturating_mul(sector_size);
    let mut table = vec![0u8; (num_entries as usize).saturating_mul(esize)];
    let actual_read = read_at_up_to(reader, table_offset, &mut table)?;
    let count = actual_read / esize;

    let mut parts = Vec::new();
    for idx in 0..count {
        let entry = &table[idx * esize..(idx + 1) * esize];
        if let Some(info) = parse_gpt_entry(entry, (idx as u32) + 1) {
            parts.push(info);
        }
    }
    Ok(parts)
}

pub fn probe_gpt_partition_by_num<R: ReadAt>(
    reader: &mut R,
    part_num: u32,
) -> io::Result<Option<PartInfo>> {
    if part_num == 0 {
        return Ok(None);
    }
    let Some((sector_size, part_lba, num_entries, entry_size)) = find_gpt_header(reader)? else {
        return Ok(None);
    };
    if part_num > num_entries {
        return Ok(None);
    }

    let table_offset = part_lba.saturating_mul(sector_size);
    let off = table_offset + ((part_num - 1) as u64) * (entry_size as u64);
    let mut entry = vec![0u8; entry_size as usize];
    if !read_at(reader, off, &mut entry)? {
        return Ok(None);
    }
    Ok(parse_gpt_entry(&entry, part_num))
}

pub fn probe_mbr_partitions<R: ReadAt>(reader: &mut R) -> io::Result<Vec<PartInfo>> {
    let mut mbr = [0u8; 512];
    if !read_at(reader, 0, &mut mbr)? {
        return Ok(Vec::new());
    }
    if mbr[0x1FE] != 0x55 || mbr[0x1FF] != 0xAA {
        return Ok(Vec::new());
    }
    let disk_sig = u32::from_le_bytes(mbr[0x1B8..0x1BC].try_into().unwrap());
    if disk_sig == 0 {
        return Ok(Vec::new());
    }

    let mut parts = Vec::new();
    for idx in 0..4u32 {
        let base = 0x1BE + (idx as usize) * 16;
        let part_type = mbr[base + 4];
        if part_type == 0 || part_type == 0xEE {
            continue;
        }
        parts.push(PartInfo {
            part_num: idx + 1,
            part_uuid: format!("{disk_sig:08x}-{:02x}", idx + 1),
            part_label: None,
            part_type_guid: None,
            gpt_flags: 0,
        });
    }
    Ok(parts)
}

fn parse_sysfs_uevent(content: &str) -> (Option<(u32, u32)>, Option<u32>, Option<String>) {
    let mut major = None;
    let mut minor = None;
    let mut partn = None;
    let mut partname = None;
    for line in content.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k {
            "MAJOR" => major = v.parse().ok(),
            "MINOR" => minor = v.parse().ok(),
            "PARTN" => partn = v.parse().ok(),
            "PARTNAME" if !v.is_empty() => {
                partname = Some(v.to_string());
            }
            _ => {}
        }
    }
    (major.zip(minor), partn, partname)
}

pub fn find_parent_disk_name(dev_name: &str) -> Option<String> {
    let sys_block = Path::new("/sys/class/block").join(dev_name);
    let canon = fs::canonicalize(&sys_block).ok()?;
    let parent = canon.parent()?;
    // If this block entry is a partition, its parent directory in sysfs has a `dev` file too.
    if parent.join("dev").exists() {
        parent
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToString::to_string)
    } else {
        None
    }
}

#[cfg(feature = "verity")]
pub fn probe_disk_gpt_partitions(disk_name: &str) -> io::Result<Vec<PartInfo>> {
    let disk_dev = PathBuf::from("/dev").join(disk_name);
    let mut file = File::open(disk_dev)?;
    probe_gpt_partitions(&mut file)
}

#[cfg(feature = "verity")]
pub fn find_partition_dev_name(parent_disk: &str, part_num: u32) -> Option<String> {
    let sys_disk = Path::new("/sys/class/block").join(parent_disk);
    if let Ok(entries) = fs::read_dir(&sys_disk) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(part_txt) = fs::read_to_string(path.join("partition")) else {
                continue;
            };
            if part_txt.trim().parse::<u32>().ok() == Some(part_num)
                && let Some(name) = entry.file_name().to_str()
            {
                return Some(name.to_string());
            }
        }
    }

    let cand = if parent_disk
        .as_bytes()
        .last()
        .is_some_and(u8::is_ascii_digit)
    {
        format!("{parent_disk}p{part_num}")
    } else {
        format!("{parent_disk}{part_num}")
    };
    if Path::new("/dev").join(&cand).exists() {
        Some(cand)
    } else {
        None
    }
}

#[cfg(feature = "verity")]
pub fn part_spec_for_sibling(parent_disk: &str, part: &PartInfo) -> RootSpec {
    if let Some(dev) = find_partition_dev_name(parent_disk, part.part_num) {
        RootSpec::Path(format!("/dev/{dev}"))
    } else {
        RootSpec::PartUuid(part.part_uuid.clone())
    }
}

pub(crate) fn block_dev_size_bytes(dev_name: &str) -> Option<u64> {
    let size_path = Path::new("/sys/class/block").join(dev_name).join("size");
    let raw = fs::read_to_string(size_path).ok()?;
    let sectors: u64 = raw.trim().parse().ok()?;
    sectors.checked_mul(512)
}

#[cfg(feature = "lvm")]
pub(crate) fn is_zero_size_block_dev(dev_name: &str) -> bool {
    block_dev_size_bytes(dev_name) == Some(0)
}

#[cfg(any(feature = "lvm", feature = "mdraid"))]
pub(crate) fn is_skippable_array_block_dev(dev_name: &str) -> bool {
    dev_name.starts_with("sr")
        || dev_name.starts_with("fd")
        || dev_name.starts_with("ram")
        || dev_name.starts_with("zram")
}

pub(crate) fn read_uevent_info(
    dev_name: &str,
) -> (Option<(u32, u32)>, Option<u32>, Option<String>) {
    let uevent_path = Path::new("/sys/class/block").join(dev_name).join("uevent");
    let uevent_txt = fs::read_to_string(uevent_path).unwrap_or_default();
    parse_sysfs_uevent(&uevent_txt)
}

fn probe_parent_partition(dev_name: &str, pnum: u32) -> Option<PartInfo> {
    let parent_disk = find_parent_disk_name(dev_name)?;
    let parent_dev = PathBuf::from("/dev").join(parent_disk);
    let mut disk_file = File::open(parent_dev).ok()?;
    if let Ok(Some(info)) = probe_gpt_partition_by_num(&mut disk_file, pnum) {
        return Some(info);
    }
    probe_mbr_partitions(&mut disk_file)
        .unwrap_or_default()
        .into_iter()
        .find(|p| p.part_num == pnum)
}

fn probe_dev_fs(dev_path: &Path, opts: ProbeOpts, known_size: Option<u64>) -> Option<FsInfo> {
    let mut file = File::open(dev_path).ok()?;
    probe_filesystem_with_opts_and_size(&mut file, opts, known_size)
        .ok()
        .flatten()
}

#[cfg(feature = "verity")]
pub fn probe_block_device(dev_name: &str) -> Option<DeviceProbe> {
    let known_size = block_dev_size_bytes(dev_name);
    if known_size == Some(0) {
        return None;
    }
    let dev_path = PathBuf::from("/dev").join(dev_name);
    let fs = probe_dev_fs(&dev_path, ProbeOpts::all(), known_size);
    let (major_minor, partn, mut part_label) = read_uevent_info(dev_name);

    let mut part_uuid = None;
    let mut part_type_guid = None;
    let mut gpt_flags = 0;
    if let Some(pnum) = partn
        && let Some(info) = probe_parent_partition(dev_name, pnum)
    {
        part_uuid = Some(info.part_uuid);
        part_type_guid = info.part_type_guid;
        gpt_flags = info.gpt_flags;
        if part_label.is_none() {
            part_label = info.part_label;
        }
    }

    Some(DeviceProbe {
        dev_path,
        fs,
        part_uuid,
        part_label,
        part_type_guid,
        gpt_flags,
        major_minor,
    })
}

#[derive(Default)]
pub struct PartitionCache {
    disks: HashMap<String, Vec<PartInfo>>,
}

impl PartitionCache {
    pub fn invalidate(&mut self, dev_name: &str) {
        self.disks.remove(dev_name);
        if !self.disks.is_empty()
            && let Some(parent) = find_parent_disk_name(dev_name)
        {
            self.disks.remove(&parent);
        }
    }

    fn lookup(&mut self, dev_name: &str, pnum: u32) -> Option<PartInfo> {
        let parent_disk = find_parent_disk_name(dev_name)?;
        if !self.disks.contains_key(&parent_disk) {
            let parent_dev = PathBuf::from("/dev").join(&parent_disk);
            let parts = File::open(parent_dev)
                .ok()
                .and_then(|mut f| {
                    probe_gpt_partitions(&mut f)
                        .ok()
                        .filter(|v| !v.is_empty())
                        .or_else(|| probe_mbr_partitions(&mut f).ok())
                })
                .filter(|v| !v.is_empty())?;
            self.disks.insert(parent_disk.clone(), parts);
        }
        self.disks
            .get(&parent_disk)?
            .iter()
            .find(|p| p.part_num == pnum)
            .cloned()
    }
}

pub struct UeventHint<'a> {
    pub major_minor: Option<(u32, u32)>,
    pub partn: Option<u32>,
    pub part_label: Option<&'a str>,
}

fn lookup_parent_partition(
    dev_name: &str,
    pnum: u32,
    part_cache: Option<&mut PartitionCache>,
) -> Option<PartInfo> {
    if let Some(cache) = part_cache {
        cache.lookup(dev_name, pnum)
    } else {
        probe_parent_partition(dev_name, pnum)
    }
}

fn resolve_uevent_info(
    dev_name: &str,
    hint: Option<&UeventHint<'_>>,
) -> (Option<(u32, u32)>, Option<u32>, Option<String>) {
    if let Some(h) = hint {
        return (
            h.major_minor,
            h.partn,
            h.part_label.map(ToString::to_string),
        );
    }
    read_uevent_info(dev_name)
}

pub fn probe_block_device_for_spec(
    dev_name: &str,
    spec: &RootSpec,
    opts: ProbeOpts,
    hint: Option<&UeventHint<'_>>,
    part_cache: Option<&mut PartitionCache>,
    on_miss: impl FnOnce(&FsInfo),
) -> Option<DeviceProbe> {
    let known_size = block_dev_size_bytes(dev_name);
    if known_size == Some(0) {
        return None;
    }
    let dev_path = PathBuf::from("/dev").join(dev_name);
    match spec {
        RootSpec::Path(p) => {
            let matched = dev_path == Path::new(p)
                || fs::canonicalize(p).is_ok_and(|canon| canon == dev_path);
            if !matched {
                return None;
            }
            let mut file = File::open(&dev_path).ok()?;
            let (major_minor, _, _) = resolve_uevent_info(dev_name, hint);
            let fs = probe_filesystem_with_opts_and_size(&mut file, opts, known_size)
                .ok()
                .flatten();
            Some(DeviceProbe {
                dev_path,
                fs,
                part_uuid: None,
                part_label: None,
                part_type_guid: None,
                gpt_flags: 0,
                major_minor,
            })
        }
        RootSpec::MajorMinor(maj, min) => {
            let (major_minor, _, _) = resolve_uevent_info(dev_name, hint);
            if major_minor != Some((*maj, *min)) {
                return None;
            }
            let fs = probe_dev_fs(&dev_path, opts, known_size);
            Some(DeviceProbe {
                dev_path,
                fs,
                part_uuid: None,
                part_label: None,
                part_type_guid: None,
                gpt_flags: 0,
                major_minor,
            })
        }
        RootSpec::PartLabel(lbl) => {
            let (major_minor, partn, mut part_label) = resolve_uevent_info(dev_name, hint);
            let pnum = partn?;
            if part_label.as_deref() == Some(lbl.as_str()) {
                let fs = probe_dev_fs(&dev_path, opts, known_size);
                return Some(DeviceProbe {
                    dev_path,
                    fs,
                    part_uuid: None,
                    part_label,
                    part_type_guid: None,
                    gpt_flags: 0,
                    major_minor,
                });
            }
            if part_label.is_some() {
                return None;
            }
            let info = lookup_parent_partition(dev_name, pnum, part_cache)?;
            if info.part_label.as_deref() != Some(lbl.as_str()) {
                return None;
            }
            part_label = info.part_label;
            let fs = probe_dev_fs(&dev_path, opts, known_size);
            Some(DeviceProbe {
                dev_path,
                fs,
                part_uuid: Some(info.part_uuid),
                part_label,
                part_type_guid: info.part_type_guid,
                gpt_flags: info.gpt_flags,
                major_minor,
            })
        }
        RootSpec::PartUuid(u) => {
            let (major_minor, partn, part_label) = resolve_uevent_info(dev_name, hint);
            let pnum = partn?;
            let info = lookup_parent_partition(dev_name, pnum, part_cache)?;
            if !info.part_uuid.eq_ignore_ascii_case(u) {
                return None;
            }
            let fs = probe_dev_fs(&dev_path, opts, known_size);
            Some(DeviceProbe {
                dev_path,
                fs,
                part_uuid: Some(info.part_uuid),
                part_label: part_label.or(info.part_label),
                part_type_guid: info.part_type_guid,
                gpt_flags: info.gpt_flags,
                major_minor,
            })
        }
        RootSpec::Uuid(u) => {
            let fs = probe_dev_fs(&dev_path, opts, known_size)?;
            if !fs
                .uuid
                .as_ref()
                .is_some_and(|found| normalize_uuid(found) == normalize_uuid(u))
            {
                on_miss(&fs);
                return None;
            }
            let (major_minor, _, _) = resolve_uevent_info(dev_name, hint);
            Some(DeviceProbe {
                dev_path,
                fs: Some(fs),
                part_uuid: None,
                part_label: None,
                part_type_guid: None,
                gpt_flags: 0,
                major_minor,
            })
        }
        RootSpec::Label(l) => {
            let fs = probe_dev_fs(&dev_path, opts, known_size)?;
            if fs.label.as_deref() != Some(l.as_str()) {
                on_miss(&fs);
                return None;
            }
            let (major_minor, _, _) = resolve_uevent_info(dev_name, hint);
            Some(DeviceProbe {
                dev_path,
                fs: Some(fs),
                part_uuid: None,
                part_label: None,
                part_type_guid: None,
                gpt_flags: 0,
                major_minor,
            })
        }
        RootSpec::GptAuto | RootSpec::GptAutoVar | RootSpec::GptAutoEsp => {
            let target_guid = match spec {
                RootSpec::GptAuto => native_gpt_root_type_guid()?,
                RootSpec::GptAutoVar => GPT_TYPE_VAR_GUID,
                RootSpec::GptAutoEsp => GPT_TYPE_ESP_GUID,
                _ => unreachable!(),
            };
            let (major_minor, partn, part_label) = resolve_uevent_info(dev_name, hint);
            let pnum = partn?;
            let info = lookup_parent_partition(dev_name, pnum, part_cache)?;
            let type_guid = info.part_type_guid.as_deref()?;
            if !type_guid.eq_ignore_ascii_case(target_guid)
                || (info.gpt_flags & GPT_FLAG_NO_AUTO) != 0
            {
                return None;
            }
            let fs = probe_dev_fs(&dev_path, opts, known_size);
            Some(DeviceProbe {
                dev_path,
                fs,
                part_uuid: Some(info.part_uuid),
                part_label: part_label.or(info.part_label),
                part_type_guid: info.part_type_guid,
                gpt_flags: info.gpt_flags,
                major_minor,
            })
        }
    }
}

pub fn matches_root_spec(probe: &DeviceProbe, spec: &RootSpec) -> bool {
    match spec {
        RootSpec::Path(p) => {
            if probe.dev_path == Path::new(p) {
                return true;
            }
            if let Ok(canon) = fs::canonicalize(p) {
                return canon == probe.dev_path;
            }
            false
        }
        RootSpec::Uuid(u) => probe
            .fs
            .as_ref()
            .and_then(|f| f.uuid.as_ref())
            .is_some_and(|found| normalize_uuid(found) == normalize_uuid(u)),
        RootSpec::Label(l) => probe
            .fs
            .as_ref()
            .and_then(|f| f.label.as_ref())
            .is_some_and(|found| found == l),
        RootSpec::PartUuid(u) => probe
            .part_uuid
            .as_ref()
            .is_some_and(|found| found.eq_ignore_ascii_case(u)),
        RootSpec::PartLabel(l) => probe.part_label.as_ref().is_some_and(|found| found == l),
        RootSpec::MajorMinor(maj, min) => probe.major_minor == Some((*maj, *min)),
        RootSpec::GptAuto | RootSpec::GptAutoVar | RootSpec::GptAutoEsp => {
            let Some(target_guid) = (match spec {
                RootSpec::GptAuto => native_gpt_root_type_guid(),
                RootSpec::GptAutoVar => Some(GPT_TYPE_VAR_GUID),
                RootSpec::GptAutoEsp => Some(GPT_TYPE_ESP_GUID),
                _ => None,
            }) else {
                return false;
            };
            probe
                .part_type_guid
                .as_deref()
                .is_some_and(|g| g.eq_ignore_ascii_case(target_guid))
                && (probe.gpt_flags & GPT_FLAG_NO_AUTO) == 0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn probes_ext4_superblock() {
        let mut img = vec![0u8; 4096];
        // magic 0xEF53 at 0x438
        img[0x438..0x43A].copy_from_slice(&0xEF53u16.to_le_bytes());
        // compat: HAS_JOURNAL (0x0004) at 0x45C
        img[0x45C..0x460].copy_from_slice(&0x0004u32.to_le_bytes());
        // incompat: EXTENTS (0x0040) at 0x460
        img[0x460..0x464].copy_from_slice(&0x0040u32.to_le_bytes());
        // UUID at 0x468
        let uuid = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        img[0x468..0x478].copy_from_slice(&uuid);
        // label at 0x478
        img[0x478..0x480].copy_from_slice(b"rootfs\0\0");

        let mut cur = Cursor::new(img);
        let info = probe_filesystem(&mut cur).unwrap().unwrap();
        assert_eq!(info.fs_type, "ext4");
        assert_eq!(
            info.uuid.as_deref(),
            Some("12345678-9abc-def0-1122-334455667788")
        );
        assert_eq!(info.label.as_deref(), Some("rootfs"));
    }

    #[test]
    fn probes_btrfs_xfs_f2fs_vfat_erofs_squashfs() {
        // Btrfs
        let mut btrfs = vec![0u8; 0x10200];
        btrfs[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
        btrfs[0x10020..0x10030].copy_from_slice(&[1; 16]);
        btrfs[0x1012B..0x10130].copy_from_slice(b"broot");
        let b = probe_filesystem(&mut Cursor::new(btrfs)).unwrap().unwrap();
        assert_eq!(b.fs_type, "btrfs");
        assert_eq!(b.label.as_deref(), Some("broot"));

        // XFS
        let mut xfs = vec![0u8; 4096];
        xfs[0..4].copy_from_slice(b"XFSB");
        xfs[0x20..0x30].copy_from_slice(&[2; 16]);
        xfs[0x6C..0x71].copy_from_slice(b"xroot");
        let x = probe_filesystem(&mut Cursor::new(xfs)).unwrap().unwrap();
        assert_eq!(x.fs_type, "xfs");
        assert_eq!(x.label.as_deref(), Some("xroot"));

        // F2FS
        let mut f2fs = vec![0u8; 4096];
        f2fs[0x400..0x404].copy_from_slice(&0xF2F5_2010u32.to_le_bytes());
        f2fs[0x46C..0x47C].copy_from_slice(&[3; 16]);
        f2fs[0x47C..0x484].copy_from_slice(b"f\x002\x00f\x00s\x00");
        let f = probe_filesystem(&mut Cursor::new(f2fs)).unwrap().unwrap();
        assert_eq!(f.fs_type, "f2fs");
        assert_eq!(f.label.as_deref(), Some("f2fs"));

        // VFAT (FAT32)
        let mut fat = vec![0u8; 2048];
        fat[0x52..0x5A].copy_from_slice(b"FAT32   ");
        fat[0x43..0x47].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        fat[0x47..0x52].copy_from_slice(b"EFI        ");
        fat[0x1FE] = 0x55;
        fat[0x1FF] = 0xAA;
        let v = probe_filesystem(&mut Cursor::new(fat)).unwrap().unwrap();
        assert_eq!(v.fs_type, "vfat");
        assert_eq!(v.uuid.as_deref(), Some("DEAD-BEEF"));
        assert_eq!(v.label.as_deref(), Some("EFI"));

        // EROFS
        let mut erofs = vec![0u8; 4096];
        erofs[0x400..0x404].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());
        erofs[0x430..0x440].copy_from_slice(&[4; 16]);
        erofs[0x440..0x445].copy_from_slice(b"eroot");
        let e = probe_filesystem(&mut Cursor::new(erofs)).unwrap().unwrap();
        assert_eq!(e.fs_type, "erofs");
        assert_eq!(e.label.as_deref(), Some("eroot"));

        // Squashfs
        let mut sq = vec![0u8; 2048];
        sq[0..4].copy_from_slice(b"hsqs");
        let s = probe_filesystem(&mut Cursor::new(sq)).unwrap().unwrap();
        assert_eq!(s.fs_type, "squashfs");
    }

    #[test]
    fn probes_gpt_and_mbr_partitions() {
        // GPT at LBA 1 (512B sectors), partition table at LBA 2 (offset 1024)
        let mut gpt = vec![0u8; 4096];
        gpt[512..520].copy_from_slice(b"EFI PART");
        gpt[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes()); // part_lba = 2
        gpt[512 + 80..512 + 84].copy_from_slice(&2u32.to_le_bytes()); // 2 entries
        gpt[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes()); // entry size 128

        let e0 = 1024;
        gpt[e0..e0 + 16].copy_from_slice(&[0xAA; 16]); // non-zero type GUID
        // Unique GUID mixed-endian: 01020304-0506-0708-090a-0b0c0d0e0f10
        gpt[e0 + 16..e0 + 20].copy_from_slice(&0x01020304u32.to_le_bytes());
        gpt[e0 + 20..e0 + 22].copy_from_slice(&0x0506u16.to_le_bytes());
        gpt[e0 + 22..e0 + 24].copy_from_slice(&0x0708u16.to_le_bytes());
        gpt[e0 + 24..e0 + 32].copy_from_slice(&[0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10]);
        // UTF-16LE name "boot"
        gpt[e0 + 56..e0 + 64].copy_from_slice(b"b\x00o\x00o\x00t\x00");

        let parts = probe_gpt_partitions(&mut Cursor::new(gpt.clone())).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].part_num, 1);
        assert_eq!(parts[0].part_uuid, "01020304-0506-0708-090a-0b0c0d0e0f10");
        assert_eq!(parts[0].part_label.as_deref(), Some("boot"));

        let single = probe_gpt_partition_by_num(&mut Cursor::new(gpt.clone()), 1)
            .unwrap()
            .unwrap();
        assert_eq!(single, parts[0]);
        assert!(
            probe_gpt_partition_by_num(&mut Cursor::new(gpt.clone()), 2)
                .unwrap()
                .is_none()
        );
        assert!(
            probe_gpt_partition_by_num(&mut Cursor::new(gpt), 99)
                .unwrap()
                .is_none()
        );

        // MBR
        let mut mbr = vec![0u8; 512];
        mbr[0x1B8..0x1BC].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
        mbr[0x1BE + 4] = 0x83; // Linux partition at slot 1
        mbr[0x1FE] = 0x55;
        mbr[0x1FF] = 0xAA;
        let mparts = probe_mbr_partitions(&mut Cursor::new(mbr)).unwrap();
        assert_eq!(mparts.len(), 1);
        assert_eq!(mparts[0].part_uuid, "deadbeef-01");
    }

    #[test]
    fn matches_root_spec_variants() {
        let probe = DeviceProbe {
            dev_path: PathBuf::from("/dev/vda2"),
            fs: Some(FsInfo {
                fs_type: "ext4",
                uuid: Some("1234-abcd".to_string()),
                label: Some("rootfs".to_string()),
            }),
            part_uuid: Some("aaaa-bbbb".to_string()),
            part_label: Some("Linux Root".to_string()),
            part_type_guid: None,
            gpt_flags: 0,
            major_minor: Some((254, 2)),
        };

        assert!(matches_root_spec(
            &probe,
            &RootSpec::Path("/dev/vda2".into())
        ));
        assert!(matches_root_spec(
            &probe,
            &RootSpec::Uuid("1234-ABCD".into())
        ));
        assert!(matches_root_spec(&probe, &RootSpec::Label("rootfs".into())));
        assert!(matches_root_spec(
            &probe,
            &RootSpec::PartUuid("AAAA-BBBB".into())
        ));
        assert!(matches_root_spec(
            &probe,
            &RootSpec::PartLabel("Linux Root".into())
        ));
        assert!(matches_root_spec(&probe, &RootSpec::MajorMinor(254, 2)));
        assert!(!matches_root_spec(&probe, &RootSpec::MajorMinor(8, 1)));
    }

    #[test]
    fn probes_luks2_header_and_matches_unhyphenated_uuid() {
        let mut luks = vec![0u8; 4096];
        luks[0..6].copy_from_slice(b"LUKS\xba\xbe");
        luks[6..8].copy_from_slice(&2u16.to_be_bytes());
        luks[24..36].copy_from_slice(b"rooster-luks");
        luks[168..204].copy_from_slice(b"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");

        let info = probe_filesystem(&mut Cursor::new(luks)).unwrap().unwrap();
        assert_eq!(info.fs_type, "crypto_LUKS");
        assert_eq!(
            info.uuid.as_deref(),
            Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
        );
        assert_eq!(info.label.as_deref(), Some("rooster-luks"));

        let probe = DeviceProbe {
            dev_path: PathBuf::from("/dev/vda2"),
            fs: Some(info),
            part_uuid: None,
            part_label: None,
            part_type_guid: None,
            gpt_flags: 0,
            major_minor: Some((254, 2)),
        };
        assert!(matches_root_spec(
            &probe,
            &RootSpec::Uuid("AAAAAAAABBBB4CCC8DDDEEEEEEEEEEEE".into())
        ));
    }

    #[test]
    fn probes_luks1_header_and_matches_uuid() {
        let mut luks1 = vec![0u8; 4096];
        luks1[0..6].copy_from_slice(b"LUKS\xba\xbe");
        luks1[6..8].copy_from_slice(&1u16.to_be_bytes());
        luks1[8..11].copy_from_slice(b"aes");
        luks1[40..56].copy_from_slice(b"cbc-essiv:sha256");
        luks1[72..78].copy_from_slice(b"sha256");
        luks1[168..204].copy_from_slice(b"11111111-2222-4333-8444-555555555555");

        let info = probe_filesystem(&mut Cursor::new(luks1)).unwrap().unwrap();
        assert_eq!(info.fs_type, "crypto_LUKS");
        assert_eq!(
            info.uuid.as_deref(),
            Some("11111111-2222-4333-8444-555555555555")
        );
        assert_eq!(info.label, None);
    }

    #[test]
    fn probes_dm_verity_superblock() {
        let mut verity = vec![0u8; 1024];
        verity[0..8].copy_from_slice(b"verity\0\0");
        verity[8..12].copy_from_slice(&1u32.to_le_bytes());
        verity[16..32].copy_from_slice(&[
            0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00,
            0xaa, 0xbb,
        ]);

        let info = probe_filesystem(&mut Cursor::new(verity)).unwrap().unwrap();
        assert_eq!(info.fs_type, "DM_verity_hash");
        assert_eq!(
            info.uuid.as_deref(),
            Some("aabbccdd-1122-3344-5566-77889900aabb")
        );
        assert!(info.label.is_none());
    }

    #[test]
    fn probes_lvm2_and_mdraid_members() {
        // LVM2 PV at sector 1 (offset 512)
        let mut lvm = vec![0u8; 4096];
        lvm[512..520].copy_from_slice(b"LABELONE");
        lvm[512 + 24..512 + 32].copy_from_slice(b"LVM2 001");
        lvm[512 + 32..512 + 64].copy_from_slice(b"123456abcdEFGHijklMNOPqrstUVWXyz");
        let lvm_info = probe_filesystem(&mut Cursor::new(lvm)).unwrap().unwrap();
        assert_eq!(lvm_info.fs_type, "LVM2_member");
        assert_eq!(
            lvm_info.uuid.as_deref(),
            Some("123456-abcd-EFGH-ijkl-MNOP-qrst-UVWXyz")
        );

        // MD RAID v1.2 at offset 4096 (with inner ext4 superblock at 0x400 to verify precedence)
        let mut md12 = vec![0u8; 8192];
        md12[0x438..0x43A].copy_from_slice(&0xEF53u16.to_le_bytes());
        md12[4096..4100].copy_from_slice(&0xa92b_4efcu32.to_le_bytes());
        md12[4100..4104].copy_from_slice(&1u32.to_le_bytes());
        md12[4108..4112].copy_from_slice(&0u32.to_le_bytes()); // pad0 = 0
        md12[4112..4128].copy_from_slice(&[0x11; 16]);
        md12[4128..4137].copy_from_slice(b"host:root");
        md12[4096 + 92..4096 + 96].copy_from_slice(&2u32.to_le_bytes()); // raid_disks = 2
        let md12_info = probe_filesystem(&mut Cursor::new(md12)).unwrap().unwrap();
        assert_eq!(md12_info.fs_type, "linux_raid_member");
        assert_eq!(
            md12_info.uuid.as_deref(),
            Some("11111111-1111-1111-1111-111111111111")
        );
        assert_eq!(md12_info.label.as_deref(), Some("host:root"));

        // MD RAID v1.0 at end of device
        let dev_len = 64 * 1024usize;
        let mut md10 = vec![0u8; dev_len];
        let off10 = (((dev_len / 512) - 16) & !7) * 512;
        md10[off10..off10 + 4].copy_from_slice(&0xa92b_4efcu32.to_le_bytes());
        md10[off10 + 4..off10 + 8].copy_from_slice(&1u32.to_le_bytes());
        md10[off10 + 12..off10 + 16].copy_from_slice(&0u32.to_le_bytes());
        md10[off10 + 16..off10 + 32].copy_from_slice(&[0x22; 16]);
        md10[off10 + 32..off10 + 36].copy_from_slice(b"md0\0");
        md10[off10 + 92..off10 + 96].copy_from_slice(&2u32.to_le_bytes()); // raid_disks = 2
        let md10_info = probe_filesystem(&mut Cursor::new(md10)).unwrap().unwrap();
        assert_eq!(md10_info.fs_type, "linux_raid_member");
        assert_eq!(md10_info.label.as_deref(), Some("md0"));
    }

    #[test]
    fn probe_opts_skips_tail_seeks_when_disabled() {
        struct CountingSeekReader {
            inner: Cursor<Vec<u8>>,
            end_seeks: usize,
        }

        impl ReadAt for CountingSeekReader {
            fn read_at_pos(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
                self.inner.read_at_pos(offset, buf)
            }

            fn stream_len_bytes(&mut self) -> io::Result<u64> {
                self.end_seeks += 1;
                self.inner.seek(SeekFrom::End(0))
            }
        }

        let fast_opts = ProbeOpts {
            check_md_tail: false,
            check_swap: false,
        };

        // Ext4 superblock detected with zero SeekFrom::End calls.
        let mut ext4 = vec![0u8; 0x40000];
        ext4[0x438..0x43A].copy_from_slice(&0xEF53u16.to_le_bytes());
        ext4[0x460..0x464].copy_from_slice(&0x0040u32.to_le_bytes());
        let mut reader = CountingSeekReader {
            inner: Cursor::new(ext4),
            end_seeks: 0,
        };
        let info = probe_filesystem_with_opts(&mut reader, fast_opts)
            .unwrap()
            .unwrap();
        assert_eq!(info.fs_type, "ext4");
        assert_eq!(reader.end_seeks, 0);

        // MD v1.2 at offset 4096 is still detected from head buffer even with check_md_tail=false.
        let mut md12 = vec![0u8; 8192];
        md12[4096..4100].copy_from_slice(&0xa92b_4efcu32.to_le_bytes());
        md12[4100..4104].copy_from_slice(&1u32.to_le_bytes());
        md12[4096 + 92..4096 + 96].copy_from_slice(&2u32.to_le_bytes());
        let md_info = probe_filesystem_with_opts(&mut Cursor::new(md12), fast_opts)
            .unwrap()
            .unwrap();
        assert_eq!(md_info.fs_type, "linux_raid_member");
    }

    fn encode_gpt_guid(guid: &str) -> [u8; 16] {
        let hex: String = guid.chars().filter(|&c| c != '-').collect();
        let bytes: Vec<u8> = (0..16)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        [
            bytes[3], bytes[2], bytes[1], bytes[0], bytes[5], bytes[4], bytes[7], bytes[6],
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]
    }

    #[test]
    fn probes_gpt_autodiscovery_type_guid_and_flags() {
        let Some(native_guid) = native_gpt_root_type_guid() else {
            return;
        };
        let mut gpt = vec![0u8; 4096];
        gpt[512..520].copy_from_slice(b"EFI PART");
        gpt[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        gpt[512 + 80..512 + 84].copy_from_slice(&3u32.to_le_bytes());
        gpt[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());

        // Entry 1: native root GUID, read-only flag
        let e0 = 1024;
        gpt[e0..e0 + 16].copy_from_slice(&encode_gpt_guid(native_guid));
        gpt[e0 + 16..e0 + 32].copy_from_slice(&[0x11; 16]);
        gpt[e0 + 48..e0 + 56].copy_from_slice(&GPT_FLAG_READ_ONLY.to_le_bytes());

        // Entry 2: native root GUID with NO_AUTO flag
        let e1 = 1024 + 128;
        gpt[e1..e1 + 16].copy_from_slice(&encode_gpt_guid(native_guid));
        gpt[e1 + 16..e1 + 32].copy_from_slice(&[0x22; 16]);
        gpt[e1 + 48..e1 + 56].copy_from_slice(&GPT_FLAG_NO_AUTO.to_le_bytes());

        // Entry 3: non-root GUID (EFI System Partition)
        let e2 = 1024 + 256;
        gpt[e2..e2 + 16].copy_from_slice(&encode_gpt_guid("c12a7328-f81f-11d2-ba4b-00a0c93ec93b"));
        gpt[e2 + 16..e2 + 32].copy_from_slice(&[0x33; 16]);

        let parts = probe_gpt_partitions(&mut Cursor::new(gpt)).unwrap();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].part_type_guid.as_deref(), Some(native_guid));
        assert_eq!(parts[0].gpt_flags, GPT_FLAG_READ_ONLY);

        let p0 = DeviceProbe {
            dev_path: PathBuf::from("/dev/vda1"),
            fs: None,
            part_uuid: Some(parts[0].part_uuid.clone()),
            part_label: None,
            part_type_guid: parts[0].part_type_guid.clone(),
            gpt_flags: parts[0].gpt_flags,
            major_minor: Some((254, 1)),
        };
        assert!(matches_root_spec(&p0, &RootSpec::GptAuto));

        let p1 = DeviceProbe {
            dev_path: PathBuf::from("/dev/vda2"),
            fs: None,
            part_uuid: Some(parts[1].part_uuid.clone()),
            part_label: None,
            part_type_guid: parts[1].part_type_guid.clone(),
            gpt_flags: parts[1].gpt_flags,
            major_minor: Some((254, 2)),
        };
        assert!(!matches_root_spec(&p1, &RootSpec::GptAuto));

        let p2 = DeviceProbe {
            dev_path: PathBuf::from("/dev/vda3"),
            fs: None,
            part_uuid: Some(parts[2].part_uuid.clone()),
            part_label: None,
            part_type_guid: parts[2].part_type_guid.clone(),
            gpt_flags: parts[2].gpt_flags,
            major_minor: Some((254, 3)),
        };
        assert!(!matches_root_spec(&p2, &RootSpec::GptAuto));
    }

    #[test]
    fn probes_gpt_verity_and_verity_sig_type_guids() {
        let verity_guid = native_gpt_root_verity_type_guid().expect("supported arch");
        let sig_guid = native_gpt_root_verity_sig_type_guid().expect("supported arch");
        let root_guid = native_gpt_root_type_guid().expect("supported arch");

        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(verity_guid, "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5");
            assert_eq!(sig_guid, "41092b05-9fc8-4523-994f-2def0408b176");
        }
        #[cfg(target_arch = "aarch64")]
        {
            assert_eq!(verity_guid, "df3300ce-d69f-4c92-978c-9bfb0f38d820");
            assert_eq!(sig_guid, "6db69de6-29f4-4758-a7a5-962190f00ce3");
        }

        let mut gpt = vec![0u8; 4096];
        gpt[512..520].copy_from_slice(b"EFI PART");
        gpt[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        gpt[512 + 80..512 + 84].copy_from_slice(&4u32.to_le_bytes());
        gpt[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());

        let e0 = 1024;
        gpt[e0..e0 + 16].copy_from_slice(&encode_gpt_guid(root_guid));
        gpt[e0 + 16..e0 + 32].copy_from_slice(&[0x11; 16]);

        let e1 = 1024 + 128;
        gpt[e1..e1 + 16].copy_from_slice(&encode_gpt_guid(verity_guid));
        gpt[e1 + 16..e1 + 32].copy_from_slice(&[0x22; 16]);

        let e2 = 1024 + 256;
        gpt[e2..e2 + 16].copy_from_slice(&encode_gpt_guid(sig_guid));
        gpt[e2 + 16..e2 + 32].copy_from_slice(&[0x33; 16]);

        let e3 = 1024 + 384;
        gpt[e3..e3 + 16].copy_from_slice(&encode_gpt_guid(verity_guid));
        gpt[e3 + 16..e3 + 32].copy_from_slice(&[0x44; 16]);
        gpt[e3 + 48..e3 + 56].copy_from_slice(&GPT_FLAG_NO_AUTO.to_le_bytes());

        let parts = probe_gpt_partitions(&mut Cursor::new(gpt)).unwrap();
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0].part_type_guid.as_deref(), Some(root_guid));
        assert_eq!(parts[1].part_type_guid.as_deref(), Some(verity_guid));
        assert_eq!(parts[2].part_type_guid.as_deref(), Some(sig_guid));
        assert_eq!(parts[3].part_type_guid.as_deref(), Some(verity_guid));
        assert_eq!(parts[3].gpt_flags, GPT_FLAG_NO_AUTO);
    }

    #[test]
    fn probes_linux_swap_and_swsuspend_headers() {
        let mut swap = vec![0u8; 4096];
        swap[4096 - 10..4096].copy_from_slice(b"SWAPSPACE2");
        swap[1024 + 12..1024 + 28].copy_from_slice(&[
            0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00,
            0xaa, 0xbb,
        ]);
        swap[1024 + 28..1024 + 35].copy_from_slice(b"myswap\0");
        let swap_info = probe_filesystem(&mut Cursor::new(swap)).unwrap().unwrap();
        assert_eq!(swap_info.fs_type, "swap");
        assert_eq!(
            swap_info.uuid.as_deref(),
            Some("aabbccdd-1122-3344-5566-77889900aabb")
        );
        assert_eq!(swap_info.label.as_deref(), Some("myswap"));

        let mut susp = vec![0u8; 4096];
        susp[4096 - 10..4096].copy_from_slice(b"S1SUSPEND\0");
        susp[1024 + 12..1024 + 28].copy_from_slice(&[0x12; 16]);
        susp[1024 + 28..1024 + 35].copy_from_slice(b"hibern\0");
        let susp_info = probe_filesystem(&mut Cursor::new(susp)).unwrap().unwrap();
        assert_eq!(susp_info.fs_type, "swsuspend");
        assert_eq!(
            susp_info.uuid.as_deref(),
            Some("12121212-1212-1212-1212-121212121212")
        );
        assert_eq!(susp_info.label.as_deref(), Some("hibern"));
    }

    #[test]
    fn matches_gpt_auto_var_guid_and_flags() {
        let mut gpt = vec![0u8; 4096];
        gpt[512..520].copy_from_slice(b"EFI PART");
        gpt[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        gpt[512 + 80..512 + 84].copy_from_slice(&3u32.to_le_bytes());
        gpt[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());

        let e0 = 1024;
        gpt[e0..e0 + 16].copy_from_slice(&encode_gpt_guid(GPT_TYPE_VAR_GUID));
        gpt[e0 + 16..e0 + 32].copy_from_slice(&[0x55; 16]);

        let e1 = 1024 + 128;
        gpt[e1..e1 + 16].copy_from_slice(&encode_gpt_guid(GPT_TYPE_VAR_GUID));
        gpt[e1 + 16..e1 + 32].copy_from_slice(&[0x66; 16]);
        gpt[e1 + 48..e1 + 56].copy_from_slice(&GPT_FLAG_NO_AUTO.to_le_bytes());

        let e2 = 1024 + 256;
        gpt[e2..e2 + 16].copy_from_slice(&encode_gpt_guid("0fc63daf-8483-4772-8e79-3d69d8477de4"));
        gpt[e2 + 16..e2 + 32].copy_from_slice(&[0x77; 16]);

        let parts = probe_gpt_partitions(&mut Cursor::new(gpt)).unwrap();
        assert_eq!(parts.len(), 3);

        let var_probe = DeviceProbe {
            dev_path: PathBuf::from("/dev/vda2"),
            fs: None,
            part_uuid: Some(parts[0].part_uuid.clone()),
            part_label: None,
            part_type_guid: parts[0].part_type_guid.clone(),
            gpt_flags: parts[0].gpt_flags,
            major_minor: Some((254, 2)),
        };
        assert!(matches_root_spec(&var_probe, &RootSpec::GptAutoVar));
        assert!(!matches_root_spec(&var_probe, &RootSpec::GptAuto));

        let no_auto_var = DeviceProbe {
            dev_path: PathBuf::from("/dev/vda3"),
            fs: None,
            part_uuid: Some(parts[1].part_uuid.clone()),
            part_label: None,
            part_type_guid: parts[1].part_type_guid.clone(),
            gpt_flags: parts[1].gpt_flags,
            major_minor: Some((254, 3)),
        };
        assert!(!matches_root_spec(&no_auto_var, &RootSpec::GptAutoVar));

        let non_var = DeviceProbe {
            dev_path: PathBuf::from("/dev/vda4"),
            fs: None,
            part_uuid: Some(parts[2].part_uuid.clone()),
            part_label: None,
            part_type_guid: parts[2].part_type_guid.clone(),
            gpt_flags: parts[2].gpt_flags,
            major_minor: Some((254, 4)),
        };
        assert!(!matches_root_spec(&non_var, &RootSpec::GptAutoVar));
    }

    #[test]
    fn matches_gpt_auto_esp_type_guid() {
        let mut gpt = vec![0u8; 4096];
        gpt[512..520].copy_from_slice(b"EFI PART");
        gpt[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        gpt[512 + 80..512 + 84].copy_from_slice(&2u32.to_le_bytes());
        gpt[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());

        let e0 = 1024;
        gpt[e0..e0 + 16].copy_from_slice(&encode_gpt_guid(GPT_TYPE_ESP_GUID));
        gpt[e0 + 16..e0 + 32].copy_from_slice(&[0x55; 16]);

        let e1 = 1024 + 128;
        gpt[e1..e1 + 16].copy_from_slice(&encode_gpt_guid(GPT_TYPE_ESP_GUID));
        gpt[e1 + 16..e1 + 32].copy_from_slice(&[0x66; 16]);
        gpt[e1 + 48..e1 + 56].copy_from_slice(&GPT_FLAG_NO_AUTO.to_le_bytes());

        let parts = probe_gpt_partitions(&mut Cursor::new(gpt)).unwrap();
        assert_eq!(parts.len(), 2);

        let esp_probe = DeviceProbe {
            dev_path: PathBuf::from("/dev/vda1"),
            fs: None,
            part_uuid: Some(parts[0].part_uuid.clone()),
            part_label: None,
            part_type_guid: parts[0].part_type_guid.clone(),
            gpt_flags: parts[0].gpt_flags,
            major_minor: Some((254, 1)),
        };
        assert!(matches_root_spec(&esp_probe, &RootSpec::GptAutoEsp));
        assert!(!matches_root_spec(&esp_probe, &RootSpec::GptAutoVar));

        let no_auto_esp = DeviceProbe {
            dev_path: PathBuf::from("/dev/vda2"),
            fs: None,
            part_uuid: Some(parts[1].part_uuid.clone()),
            part_label: None,
            part_type_guid: parts[1].part_type_guid.clone(),
            gpt_flags: parts[1].gpt_flags,
            major_minor: Some((254, 2)),
        };
        assert!(!matches_root_spec(&no_auto_esp, &RootSpec::GptAutoEsp));
    }

    #[cfg(any(feature = "lvm", feature = "mdraid"))]
    #[test]
    fn skippable_array_block_dev_filters_optical_floppy_and_ram() {
        assert!(is_skippable_array_block_dev("sr0"));
        assert!(is_skippable_array_block_dev("fd0"));
        assert!(is_skippable_array_block_dev("ram0"));
        assert!(is_skippable_array_block_dev("zram0"));
        assert!(!is_skippable_array_block_dev("vda1"));
        assert!(!is_skippable_array_block_dev("dm-0"));
        assert!(!is_skippable_array_block_dev("nvme0n1p1"));
        assert!(!is_skippable_array_block_dev("sda"));
    }
}
