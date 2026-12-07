use crate::blkid::{is_zero_size_block_dev, read_uevent_info};
use crate::dm::{self, DmTarget};
use crate::log::Logger;
use crate::modules::{KernelBackend, ModuleLoader};
use crate::wait_for_dm_control;
use rooster_common::cmdline::BootParams;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

const LVM_INITIAL_CRC: u32 = 0xf597_a6cf;
const MDA_MAGIC: &[u8; 16] = b" LVM2 x[5A%r0N*>";
const RAW_LOCN_IGNORED: u32 = 0x0000_0001;
const MAX_MDA_TEXT_BYTES: u64 = 16 * 1024 * 1024;

pub fn lvm_crc32(buf: &[u8]) -> u32 {
    let mut crc = LVM_INITIAL_CRC;
    for &b in buf {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    crc
}

pub fn normalize_lvm_uuid(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
}

pub fn escape_dm_name(name: &str) -> String {
    name.replace('-', "--")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdaLocn {
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PvLabel {
    pub pv_uuid: String,
    pub device_size: u64,
    pub mda_locns: Vec<MdaLocn>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalVolume {
    pub name: String,
    pub id: String,
    pub pe_start: u64,
    pub pe_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LvSegment {
    pub start_extent: u64,
    pub extent_count: u64,
    pub seg_type: String,
    pub stripe_size: Option<u64>,
    pub stripes: Vec<(String, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalVolume {
    pub name: String,
    pub id: String,
    pub visible: bool,
    pub segments: Vec<LvSegment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeGroup {
    pub name: String,
    pub id: String,
    pub seqno: u64,
    pub extent_size: u64,
    pub physical_volumes: HashMap<String, PhysicalVolume>,
    pub logical_volumes: Vec<LogicalVolume>,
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

pub fn parse_pv_label<R: Read + Seek>(reader: &mut R) -> io::Result<Option<PvLabel>> {
    let mut sector = [0u8; 512];
    for s in 0..4u64 {
        if !read_exact_at(reader, s * 512, &mut sector)? {
            break;
        }
        if &sector[0..8] != b"LABELONE" || &sector[24..32] != b"LVM2 001" {
            continue;
        }
        let sector_xl = u64::from_le_bytes(sector[8..16].try_into().unwrap());
        if sector_xl != s {
            continue;
        }
        let stored_crc = u32::from_le_bytes(sector[16..20].try_into().unwrap());
        if lvm_crc32(&sector[20..512]) != stored_crc {
            continue;
        }
        let offset_xl = u32::from_le_bytes(sector[20..24].try_into().unwrap()) as usize;
        if offset_xl + 40 > 512 {
            continue;
        }
        let pv_hdr = &sector[offset_xl..];
        let pv_uuid = normalize_lvm_uuid(&String::from_utf8_lossy(&pv_hdr[0..32]));
        if pv_uuid.len() != 32 {
            continue;
        }
        let device_size = u64::from_le_bytes(pv_hdr[32..40].try_into().unwrap());

        let mut cursor = 40usize;
        // Skip data area disk_locns (terminated by offset=0, size=0)
        while cursor + 16 <= pv_hdr.len() {
            let off = u64::from_le_bytes(pv_hdr[cursor..cursor + 8].try_into().unwrap());
            let sz = u64::from_le_bytes(pv_hdr[cursor + 8..cursor + 16].try_into().unwrap());
            cursor += 16;
            if off == 0 && sz == 0 {
                break;
            }
        }
        // Read metadata area disk_locns
        let mut mda_locns = Vec::new();
        while cursor + 16 <= pv_hdr.len() {
            let off = u64::from_le_bytes(pv_hdr[cursor..cursor + 8].try_into().unwrap());
            let sz = u64::from_le_bytes(pv_hdr[cursor + 8..cursor + 16].try_into().unwrap());
            cursor += 16;
            if off == 0 && sz == 0 {
                break;
            }
            mda_locns.push(MdaLocn {
                offset: off,
                size: sz,
            });
        }

        return Ok(Some(PvLabel {
            pv_uuid,
            device_size,
            mda_locns,
        }));
    }
    Ok(None)
}

pub fn read_mda_text<R: Read + Seek>(
    reader: &mut R,
    mda_offset: u64,
    mda_size: u64,
) -> io::Result<Option<String>> {
    if mda_size <= 512 {
        return Ok(None);
    }
    let mut hdr = [0u8; 512];
    if !read_exact_at(reader, mda_offset, &mut hdr)? {
        return Ok(None);
    }
    let stored_crc = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    if &hdr[4..20] != MDA_MAGIC {
        return Ok(None);
    }
    if lvm_crc32(&hdr[4..512]) != stored_crc {
        return Ok(None);
    }
    let version = u32::from_le_bytes(hdr[20..24].try_into().unwrap());
    if version != 1 {
        return Ok(None);
    }

    let mut pos = 40usize;
    while pos + 24 <= 512 {
        let raw_off = u64::from_le_bytes(hdr[pos..pos + 8].try_into().unwrap());
        let raw_sz = u64::from_le_bytes(hdr[pos + 8..pos + 16].try_into().unwrap());
        let raw_crc = u32::from_le_bytes(hdr[pos + 16..pos + 20].try_into().unwrap());
        let flags = u32::from_le_bytes(hdr[pos + 20..pos + 24].try_into().unwrap());
        pos += 24;

        if raw_off == 0 && raw_sz == 0 {
            break;
        }
        if (flags & RAW_LOCN_IGNORED) != 0 || raw_sz == 0 {
            continue;
        }
        if raw_off < 512
            || raw_off >= mda_size
            || raw_sz > mda_size - 512
            || raw_sz > MAX_MDA_TEXT_BYTES
        {
            continue;
        }

        let sz_usize = raw_sz as usize;
        let mut buf = vec![0u8; sz_usize];
        let first_avail = mda_size - raw_off;
        if raw_sz <= first_avail {
            if !read_exact_at(reader, mda_offset + raw_off, &mut buf)? {
                continue;
            }
        } else {
            let first_len = first_avail as usize;
            if !read_exact_at(reader, mda_offset + raw_off, &mut buf[..first_len])? {
                continue;
            }
            if !read_exact_at(reader, mda_offset + 512, &mut buf[first_len..])? {
                continue;
            }
        }

        if lvm_crc32(&buf) != raw_crc {
            continue;
        }

        let trimmed_len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let text = String::from_utf8_lossy(&buf[..trimmed_len]).into_owned();
        return Ok(Some(text));
    }

    Ok(None)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LvmValue {
    Str(String),
    Int(u64),
    List(Vec<LvmValue>),
    Section(Vec<(String, LvmValue)>),
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else if b == b'#' {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws_and_comments();
        self.bytes.get(self.pos).copied()
    }

    fn parse_ident(&mut self) -> io::Result<String> {
        self.skip_ws_and_comments();
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("expected identifier at byte {}", self.pos),
            ));
        }
        Ok(String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned())
    }

    fn parse_string(&mut self) -> io::Result<String> {
        self.pos += 1; // skip opening '"'
        let mut out = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(String::from_utf8_lossy(&out).into_owned());
            } else if b == b'\\' && self.pos < self.bytes.len() {
                out.push(self.bytes[self.pos]);
                self.pos += 1;
            } else {
                out.push(b);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unterminated string in LVM metadata",
        ))
    }

    fn parse_value(&mut self) -> io::Result<LvmValue> {
        match self.peek() {
            Some(b'"') => Ok(LvmValue::Str(self.parse_string()?)),
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    match self.peek() {
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        Some(b',') => {
                            self.pos += 1;
                        }
                        Some(_) => items.push(self.parse_value()?),
                        None => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unterminated list in LVM metadata",
                            ));
                        }
                    }
                }
                Ok(LvmValue::List(items))
            }
            Some(b'{') => {
                self.pos += 1;
                let entries = self.parse_entries(Some(b'}'))?;
                Ok(LvmValue::Section(entries))
            }
            Some(_) => {
                let tok = self.parse_ident()?;
                if let Ok(n) = tok.parse::<u64>() {
                    Ok(LvmValue::Int(n))
                } else {
                    Ok(LvmValue::Str(tok))
                }
            }
            None => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in LVM metadata",
            )),
        }
    }

    fn parse_entries(&mut self, stop_at: Option<u8>) -> io::Result<Vec<(String, LvmValue)>> {
        let mut entries = Vec::new();
        loop {
            match self.peek() {
                None => {
                    if stop_at.is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unterminated section in LVM metadata",
                        ));
                    }
                    break;
                }
                Some(b) if Some(b) == stop_at => {
                    self.pos += 1;
                    break;
                }
                Some(_) => {
                    let key = self.parse_ident()?;
                    match self.peek() {
                        Some(b'=') => {
                            self.pos += 1;
                            let val = self.parse_value()?;
                            entries.push((key, val));
                        }
                        Some(b'{') => {
                            let val = self.parse_value()?;
                            entries.push((key, val));
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("expected '=' or '{{' after key '{key}'"),
                            ));
                        }
                    }
                }
            }
        }
        Ok(entries)
    }
}

fn find_str<'a>(entries: &'a [(String, LvmValue)], key: &str) -> Option<&'a str> {
    entries.iter().find_map(|(k, v)| match (k.as_str(), v) {
        (k_name, LvmValue::Str(s)) if k_name == key => Some(s.as_str()),
        _ => None,
    })
}

fn find_u64(entries: &[(String, LvmValue)], key: &str) -> Option<u64> {
    entries.iter().find_map(|(k, v)| match (k.as_str(), v) {
        (k_name, LvmValue::Int(n)) if k_name == key => Some(*n),
        _ => None,
    })
}

fn find_section<'a>(
    entries: &'a [(String, LvmValue)],
    key: &str,
) -> Option<&'a [(String, LvmValue)]> {
    entries.iter().find_map(|(k, v)| match (k.as_str(), v) {
        (k_name, LvmValue::Section(sec)) if k_name == key => Some(sec.as_slice()),
        _ => None,
    })
}

fn find_list<'a>(entries: &'a [(String, LvmValue)], key: &str) -> Option<&'a [LvmValue]> {
    entries.iter().find_map(|(k, v)| match (k.as_str(), v) {
        (k_name, LvmValue::List(list)) if k_name == key => Some(list.as_slice()),
        _ => None,
    })
}

pub fn parse_vg_metadata(text: &str) -> io::Result<VolumeGroup> {
    let mut parser = Parser::new(text);
    let top = parser.parse_entries(None)?;

    let (vg_name, vg_entries) = top
        .iter()
        .find_map(|(k, v)| match v {
            LvmValue::Section(sec) => Some((k.clone(), sec.as_slice())),
            _ => None,
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no VG section in metadata"))?;

    let id = find_str(vg_entries, "id").unwrap_or_default().to_string();
    let seqno = find_u64(vg_entries, "seqno").unwrap_or(0);
    let extent_size = find_u64(vg_entries, "extent_size").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing extent_size in VG metadata",
        )
    })?;

    let mut physical_volumes = HashMap::new();
    if let Some(pvs_sec) = find_section(vg_entries, "physical_volumes") {
        for (pv_name, pv_val) in pvs_sec {
            let LvmValue::Section(pv_entries) = pv_val else {
                continue;
            };
            let pv_id = find_str(pv_entries, "id")
                .map(normalize_lvm_uuid)
                .unwrap_or_default();
            let pe_start = find_u64(pv_entries, "pe_start").unwrap_or(0);
            let pe_count = find_u64(pv_entries, "pe_count").unwrap_or(0);
            physical_volumes.insert(
                pv_name.clone(),
                PhysicalVolume {
                    name: pv_name.clone(),
                    id: pv_id,
                    pe_start,
                    pe_count,
                },
            );
        }
    }

    let mut logical_volumes = Vec::new();
    if let Some(lvs_sec) = find_section(vg_entries, "logical_volumes") {
        for (lv_name, lv_val) in lvs_sec {
            let LvmValue::Section(lv_entries) = lv_val else {
                continue;
            };
            let lv_id = find_str(lv_entries, "id").unwrap_or_default().to_string();
            let visible = find_list(lv_entries, "status").is_some_and(|items| {
                items
                    .iter()
                    .any(|v| matches!(v, LvmValue::Str(s) if s == "VISIBLE"))
            });

            let mut segments = Vec::new();
            for (k, v) in lv_entries {
                if !k.starts_with("segment") {
                    continue;
                }
                let LvmValue::Section(seg_entries) = v else {
                    continue;
                };
                let start_extent = find_u64(seg_entries, "start_extent").unwrap_or(0);
                let extent_count = find_u64(seg_entries, "extent_count").unwrap_or(0);
                let seg_type = find_str(seg_entries, "type")
                    .unwrap_or("striped")
                    .to_string();
                let stripe_size = find_u64(seg_entries, "stripe_size");

                let mut stripes = Vec::new();
                if let Some(list) = find_list(seg_entries, "stripes") {
                    for pair in list.as_chunks::<2>().0 {
                        if let (LvmValue::Str(pv_name), LvmValue::Int(pe_idx)) =
                            (&pair[0], &pair[1])
                        {
                            stripes.push((pv_name.clone(), *pe_idx));
                        }
                    }
                }

                segments.push(LvSegment {
                    start_extent,
                    extent_count,
                    seg_type,
                    stripe_size,
                    stripes,
                });
            }
            segments.sort_by_key(|s| s.start_extent);

            logical_volumes.push(LogicalVolume {
                name: lv_name.clone(),
                id: lv_id,
                visible,
                segments,
            });
        }
    }

    Ok(VolumeGroup {
        name: vg_name,
        id,
        seqno,
        extent_size,
        physical_volumes,
        logical_volumes,
    })
}

pub fn build_lv_dm_targets(
    vg: &VolumeGroup,
    lv: &LogicalVolume,
    pv_maj_min: &HashMap<String, (u32, u32)>,
) -> Result<Vec<DmTarget>, String> {
    if lv.segments.is_empty() {
        return Err(format!("LV {}/{} has no segments", vg.name, lv.name));
    }
    let mut targets = Vec::with_capacity(lv.segments.len());

    for seg in &lv.segments {
        let sector_start = seg.start_extent * vg.extent_size;
        let length = seg.extent_count * vg.extent_size;
        if length == 0 {
            return Err(format!(
                "LV {}/{} has zero-length segment",
                vg.name, lv.name
            ));
        }
        if seg.seg_type != "striped" {
            return Err(format!("unsupported_segment:{}", seg.seg_type));
        }

        let mut stripe_specs = Vec::with_capacity(seg.stripes.len());
        for (pv_name, pe_idx) in &seg.stripes {
            let pv = vg
                .physical_volumes
                .get(pv_name)
                .ok_or_else(|| format!("unknown PV '{pv_name}' in LV {}/{}", vg.name, lv.name))?;
            let (maj, min) = pv_maj_min
                .get(&pv.id)
                .copied()
                .ok_or_else(|| format!("missing PV {} ({})", pv_name, pv.id))?;
            let sector_off = pv.pe_start + pe_idx * vg.extent_size;
            stripe_specs.push(format!("{maj}:{min} {sector_off}"));
        }

        if stripe_specs.len() == 1 {
            targets.push(DmTarget {
                sector_start,
                length,
                target_type: "linear".to_string(),
                params: stripe_specs.into_iter().next().unwrap(),
            });
        } else if stripe_specs.len() > 1 {
            let stripe_size = seg.stripe_size.unwrap_or(128);
            targets.push(DmTarget {
                sector_start,
                length,
                target_type: "striped".to_string(),
                params: format!(
                    "{} {} {}",
                    stripe_specs.len(),
                    stripe_size,
                    stripe_specs.join(" ")
                ),
            });
        } else {
            return Err(format!("LV {}/{} segment has no stripes", vg.name, lv.name));
        }
    }

    Ok(targets)
}

fn should_activate_lv(vg_name: &str, lv_name: &str, params: &BootParams) -> bool {
    if params.lvm_vgs.is_empty() && params.lvm_lvs.is_empty() {
        return true;
    }
    if params.lvm_vgs.iter().any(|v| v == vg_name) {
        return true;
    }
    let slash = format!("{vg_name}/{lv_name}");
    let dm_name = format!("{}-{}", escape_dm_name(vg_name), escape_dm_name(lv_name));
    params
        .lvm_lvs
        .iter()
        .any(|spec| spec == &slash || spec == &dm_name)
}

fn find_lvm_binary() -> Option<&'static Path> {
    for p in ["/sbin/lvm", "/usr/sbin/lvm"] {
        let path = Path::new(p);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

pub fn assemble_lvm(
    params: &BootParams,
    loader: &mut ModuleLoader<KernelBackend>,
    non_lvm_cache: &mut HashSet<String>,
    logger: &Logger,
) -> usize {
    if !params.lvm_enabled {
        return 0;
    }

    let Ok(entries) = fs::read_dir("/sys/class/block") else {
        return 0;
    };

    let mut pv_maj_min: HashMap<String, (u32, u32)> = HashMap::new();
    let mut vgs: BTreeMap<String, VolumeGroup> = BTreeMap::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if non_lvm_cache.contains(&name) || is_zero_size_block_dev(&name) {
            continue;
        }
        let (Some(maj_min), _, _) = read_uevent_info(&name) else {
            continue;
        };
        let dev_path = PathBuf::from("/dev").join(&name);
        let Ok(mut file) = File::open(&dev_path) else {
            continue;
        };
        let Ok(pv_opt) = parse_pv_label(&mut file) else {
            continue;
        };
        let Some(pv_label) = pv_opt else {
            non_lvm_cache.insert(name);
            continue;
        };
        pv_maj_min.insert(pv_label.pv_uuid.clone(), maj_min);

        for locn in &pv_label.mda_locns {
            if let Ok(Some(text)) = read_mda_text(&mut file, locn.offset, locn.size)
                && let Ok(vg) = parse_vg_metadata(&text)
            {
                let replace = vgs
                    .get(&vg.name)
                    .is_none_or(|existing| vg.seqno > existing.seqno);
                if replace {
                    vgs.insert(vg.name.clone(), vg);
                }
            }
        }
    }

    if vgs.is_empty() {
        return 0;
    }

    if let Err(e) = loader.load_module("dm_mod", Some(logger)) {
        logger.debug(&format!(
            "module 'dm_mod' not loaded (may be built-in): {e}"
        ));
    }
    if let Err(e) = wait_for_dm_control() {
        logger.warn(&format!("LVM assembly skipped: {e}"));
        return 0;
    }

    let mut activated = 0usize;
    let mut need_lvm_fallback = false;

    for vg in vgs.values() {
        for lv in &vg.logical_volumes {
            if !lv.visible || !should_activate_lv(&vg.name, &lv.name, params) {
                continue;
            }
            let dm_name = format!("{}-{}", escape_dm_name(&vg.name), escape_dm_name(&lv.name));
            let mapper_path = PathBuf::from(format!("/dev/mapper/{dm_name}"));
            if mapper_path.exists() {
                continue;
            }

            let targets = match build_lv_dm_targets(vg, lv, &pv_maj_min) {
                Ok(t) => t,
                Err(reason) => {
                    if reason.starts_with("unsupported_segment:") {
                        need_lvm_fallback = true;
                        logger.debug(&format!(
                            "LVM LV {}/{} uses {reason}; deferring to lvm CLI if present",
                            vg.name, lv.name
                        ));
                    } else {
                        logger.debug(&format!(
                            "skipping LVM LV {}/{}: {reason}",
                            vg.name, lv.name
                        ));
                    }
                    continue;
                }
            };

            let dm_uuid = format!(
                "LVM-{}{}",
                normalize_lvm_uuid(&vg.id),
                normalize_lvm_uuid(&lv.id)
            );
            match dm::activate_dm_targets(&dm_name, &dm_uuid, &targets) {
                Ok((_mapper, dm_node_name)) => {
                    let vg_dir = PathBuf::from(format!("/dev/{}", vg.name));
                    if fs::create_dir_all(&vg_dir).is_ok() {
                        let lv_link = vg_dir.join(&lv.name);
                        if lv_link.symlink_metadata().is_ok() {
                            let _ = fs::remove_file(&lv_link);
                        }
                        let _ = symlink(format!("/dev/{dm_node_name}"), &lv_link);
                    }
                    logger.info(&format!(
                        "activated LVM2 LV {}/{} -> /dev/mapper/{dm_name}",
                        vg.name, lv.name
                    ));
                    activated += 1;
                }
                Err(e) => {
                    logger.warn(&format!(
                        "failed to activate LVM2 LV {}/{}: {e}",
                        vg.name, lv.name
                    ));
                }
            }
        }
    }

    if need_lvm_fallback && let Some(lvm_bin) = find_lvm_binary() {
        logger.info("invoking lvm vgchange fallback for non-linear LV segments");
        match Command::new(lvm_bin)
            .args(["vgchange", "-ay", "--ignorelockingfailure"])
            .status()
        {
            Ok(status) if status.success() => {
                activated += 1;
            }
            Ok(status) => {
                logger.warn(&format!("lvm vgchange exited with {status}"));
            }
            Err(e) => {
                logger.warn(&format!("failed to invoke lvm vgchange: {e}"));
            }
        }
    }

    activated
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn make_synthetic_lvm_pv_image(vg_text: &str, wrap_mda: bool) -> Vec<u8> {
        let mda_offset: u64 = 4096;
        let mda_size: u64 = 8192;
        let mut img = vec![0u8; 65536];

        // Sector 1: label_header + pv_header
        let s1 = 512usize;
        img[s1..s1 + 8].copy_from_slice(b"LABELONE");
        img[s1 + 8..s1 + 16].copy_from_slice(&1u64.to_le_bytes()); // sector 1
        img[s1 + 20..s1 + 24].copy_from_slice(&32u32.to_le_bytes());
        img[s1 + 24..s1 + 32].copy_from_slice(b"LVM2 001");

        let pv_off = s1 + 32;
        let pv_uuid = b"11111122223333444455556666777788";
        img[pv_off..pv_off + 32].copy_from_slice(pv_uuid);
        let img_len = img.len() as u64;
        img[pv_off + 32..pv_off + 40].copy_from_slice(&img_len.to_le_bytes());
        // data area locns: empty terminator (0, 0) at pv_off + 40..56
        // mda locns: (mda_offset, mda_size) at pv_off + 56..72, then (0, 0)
        img[pv_off + 56..pv_off + 64].copy_from_slice(&mda_offset.to_le_bytes());
        img[pv_off + 64..pv_off + 72].copy_from_slice(&mda_size.to_le_bytes());

        let label_crc = lvm_crc32(&img[s1 + 20..s1 + 512]);
        img[s1 + 16..s1 + 20].copy_from_slice(&label_crc.to_le_bytes());

        // MDA header at mda_offset
        let mda = mda_offset as usize;
        img[mda + 4..mda + 20].copy_from_slice(MDA_MAGIC);
        img[mda + 20..mda + 24].copy_from_slice(&1u32.to_le_bytes());
        img[mda + 24..mda + 32].copy_from_slice(&mda_offset.to_le_bytes());
        img[mda + 32..mda + 40].copy_from_slice(&mda_size.to_le_bytes());

        let text_bytes = vg_text.as_bytes();
        let text_crc = lvm_crc32(text_bytes);
        let raw_off = if wrap_mda { mda_size - 20 } else { 512 };

        if wrap_mda {
            let first = (mda_size - raw_off) as usize;
            img[mda + raw_off as usize..mda + mda_size as usize]
                .copy_from_slice(&text_bytes[..first]);
            img[mda + 512..mda + 512 + (text_bytes.len() - first)]
                .copy_from_slice(&text_bytes[first..]);
        } else {
            img[mda + raw_off as usize..mda + raw_off as usize + text_bytes.len()]
                .copy_from_slice(text_bytes);
        }

        // raw_locn 0: ignored
        img[mda + 40..mda + 48].copy_from_slice(&512u64.to_le_bytes());
        img[mda + 48..mda + 56].copy_from_slice(&10u64.to_le_bytes());
        img[mda + 60..mda + 64].copy_from_slice(&RAW_LOCN_IGNORED.to_le_bytes());

        // raw_locn 1: active
        img[mda + 64..mda + 72].copy_from_slice(&raw_off.to_le_bytes());
        img[mda + 72..mda + 80].copy_from_slice(&(text_bytes.len() as u64).to_le_bytes());
        img[mda + 80..mda + 84].copy_from_slice(&text_crc.to_le_bytes());

        let mda_crc = lvm_crc32(&img[mda + 4..mda + 512]);
        img[mda..mda + 4].copy_from_slice(&mda_crc.to_le_bytes());

        img
    }

    #[test]
    fn parses_pv_label_and_mda_with_wraparound() {
        let vg_text = r#"
# Generated by LVM2
my-vg {
    id = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG"
    seqno = 4
    extent_size = 8192
    physical_volumes {
        pv0 {
            id = "111111-2222-3333-4444-5555-6666-777788"
            pe_start = 2048
            pe_count = 100
        }
    }
    logical_volumes {
        my-lv {
            id = "ZZZZZZ-YYYY-XXXX-WWWW-VVVV-UUUU-TTTTTT"
            status = ["READ", "WRITE", "VISIBLE"]
            segment_count = 1
            segment1 {
                start_extent = 0
                extent_count = 10
                type = "striped"
                stripe_count = 1
                stripes = [
                    "pv0", 2
                ]
            }
        }
    }
}
"#;
        for wrap in [false, true] {
            let img = make_synthetic_lvm_pv_image(vg_text, wrap);
            let mut cur = Cursor::new(img);
            let pv = parse_pv_label(&mut cur).unwrap().unwrap();
            assert_eq!(pv.pv_uuid, "11111122223333444455556666777788");
            assert_eq!(pv.mda_locns.len(), 1);
            let text = read_mda_text(&mut cur, pv.mda_locns[0].offset, pv.mda_locns[0].size)
                .unwrap()
                .unwrap();
            let vg = parse_vg_metadata(&text).unwrap();
            assert_eq!(vg.name, "my-vg");
            assert_eq!(vg.seqno, 4);
            assert_eq!(vg.extent_size, 8192);
            assert_eq!(vg.logical_volumes.len(), 1);
            assert!(vg.logical_volumes[0].visible);
        }
    }

    #[test]
    fn builds_linear_multi_segment_and_striped_targets() {
        let meta = r#"
vg-test {
    id = "vgid01"
    seqno = 2
    extent_size = 8192
    physical_volumes {
        pv0 { id = "aaaaaa-0000-0000-0000-0000-0000-000001" pe_start = 2048 pe_count = 50 }
        pv1 { id = "bbbbbb-0000-0000-0000-0000-0000-000002" pe_start = 4096 pe_count = 50 }
    }
    logical_volumes {
        root-lv {
            id = "lvid01"
            status = ["READ", "WRITE", "VISIBLE"]
            segment2 {
                start_extent = 5
                extent_count = 10
                type = "striped"
                stripe_count = 2
                stripe_size = 128
                stripes = [
                    "pv0", 10,
                    "pv1", 0
                ]
            }
            segment1 {
                start_extent = 0
                extent_count = 5
                type = "striped"
                stripe_count = 1
                stripes = [
                    "pv0", 1
                ]
            }
        }
        internal_meta {
            id = "lvid02"
            status = ["READ", "WRITE"]
            segment1 {
                start_extent = 0
                extent_count = 1
                type = "striped"
                stripe_count = 1
                stripes = [ "pv0", 0 ]
            }
        }
    }
}
"#;
        let vg = parse_vg_metadata(meta).unwrap();
        assert_eq!(escape_dm_name(&vg.name), "vg--test");
        let root_lv = vg
            .logical_volumes
            .iter()
            .find(|l| l.name == "root-lv")
            .unwrap();
        assert!(root_lv.visible);
        let hidden_lv = vg
            .logical_volumes
            .iter()
            .find(|l| l.name == "internal_meta")
            .unwrap();
        assert!(!hidden_lv.visible);

        let mut pvs = HashMap::new();
        pvs.insert("aaaaaa00000000000000000000000001".to_string(), (8, 1));
        pvs.insert("bbbbbb00000000000000000000000002".to_string(), (8, 2));

        let targets = build_lv_dm_targets(&vg, root_lv, &pvs).unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(
            targets[0],
            DmTarget {
                sector_start: 0,
                length: 5 * 8192,
                target_type: "linear".to_string(),
                params: "8:1 10240".to_string(),
            }
        );
        assert_eq!(
            targets[1],
            DmTarget {
                sector_start: 5 * 8192,
                length: 10 * 8192,
                target_type: "striped".to_string(),
                params: "2 128 8:1 83968 8:2 4096".to_string(),
            }
        );
    }
}
