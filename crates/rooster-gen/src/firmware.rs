use crate::modules::{DecompressCtx, read_decompressed_file};
use rooster_common::kmod::glob_match;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn read_u16(bytes: &[u8], off: usize, big_endian: bool) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(if big_endian {
        u16::from_be_bytes(slice)
    } else {
        u16::from_le_bytes(slice)
    })
}

fn read_u32(bytes: &[u8], off: usize, big_endian: bool) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(if big_endian {
        u32::from_be_bytes(slice)
    } else {
        u32::from_le_bytes(slice)
    })
}

fn read_u64(bytes: &[u8], off: usize, big_endian: bool) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
    Some(if big_endian {
        u64::from_be_bytes(slice)
    } else {
        u64::from_le_bytes(slice)
    })
}

fn read_cstr(bytes: &[u8], start: usize) -> Option<&str> {
    let tail = bytes.get(start..)?;
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    std::str::from_utf8(&tail[..end]).ok()
}

/// Extracts `firmware=<path>` entries from an uncompressed ELF `.ko` module's `.modinfo` section.
/// Returns an empty list for non-ELF or truncated inputs.
pub fn extract_modinfo_firmware(ko_bytes: &[u8]) -> Vec<String> {
    if ko_bytes.len() < 52 || &ko_bytes[0..4] != b"\x7fELF" {
        return Vec::new();
    }

    let ei_class = ko_bytes[4];
    let ei_data = ko_bytes[5];
    let big_endian = match ei_data {
        1 => false,
        2 => true,
        _ => return Vec::new(),
    };

    let (e_shoff, e_shentsize, e_shnum, e_shstrndx) = match ei_class {
        1 => {
            // ELF32
            let Some(shoff) = read_u32(ko_bytes, 0x20, big_endian).map(u64::from) else {
                return Vec::new();
            };
            let Some(shentsize) = read_u16(ko_bytes, 0x2e, big_endian) else {
                return Vec::new();
            };
            let Some(shnum) = read_u16(ko_bytes, 0x30, big_endian) else {
                return Vec::new();
            };
            let Some(shstrndx) = read_u16(ko_bytes, 0x32, big_endian) else {
                return Vec::new();
            };
            if shentsize < 40 {
                return Vec::new();
            }
            (shoff, shentsize as usize, shnum as usize, shstrndx as usize)
        }
        2 => {
            // ELF64
            if ko_bytes.len() < 64 {
                return Vec::new();
            }
            let Some(shoff) = read_u64(ko_bytes, 0x28, big_endian) else {
                return Vec::new();
            };
            let Some(shentsize) = read_u16(ko_bytes, 0x3a, big_endian) else {
                return Vec::new();
            };
            let Some(shnum) = read_u16(ko_bytes, 0x3c, big_endian) else {
                return Vec::new();
            };
            let Some(shstrndx) = read_u16(ko_bytes, 0x3e, big_endian) else {
                return Vec::new();
            };
            if shentsize < 64 {
                return Vec::new();
            }
            (shoff, shentsize as usize, shnum as usize, shstrndx as usize)
        }
        _ => return Vec::new(),
    };

    if e_shoff == 0 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return Vec::new();
    }

    let sh_slice_range = |idx: usize| -> Option<(u32, usize, usize)> {
        let off = usize::try_from(e_shoff)
            .ok()?
            .checked_add(idx.checked_mul(e_shentsize)?)?;
        let sh_name = read_u32(ko_bytes, off, big_endian)?;
        let (sec_off, sec_size) = if ei_class == 2 {
            let so = read_u64(ko_bytes, off + 24, big_endian)?;
            let sz = read_u64(ko_bytes, off + 32, big_endian)?;
            (usize::try_from(so).ok()?, usize::try_from(sz).ok()?)
        } else {
            let so = read_u32(ko_bytes, off + 16, big_endian)?;
            let sz = read_u32(ko_bytes, off + 20, big_endian)?;
            (so as usize, sz as usize)
        };
        let end = sec_off.checked_add(sec_size)?;
        if end > ko_bytes.len() {
            return None;
        }
        Some((sh_name, sec_off, end))
    };

    let Some((_, str_off, str_end)) = sh_slice_range(e_shstrndx) else {
        return Vec::new();
    };
    let shstrtab = &ko_bytes[str_off..str_end];

    let mut out = Vec::new();
    for idx in 0..e_shnum {
        let Some((sh_name, sec_off, sec_end)) = sh_slice_range(idx) else {
            continue;
        };
        if read_cstr(shstrtab, sh_name as usize) != Some(".modinfo") {
            continue;
        }
        for entry in ko_bytes[sec_off..sec_end].split(|&b| b == 0) {
            if let Ok(text) = std::str::from_utf8(entry)
                && let Some(fw) = text.strip_prefix("firmware=")
                && !fw.is_empty()
            {
                out.push(fw.to_string());
            }
        }
        break;
    }

    out
}

pub fn default_firmware_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen_canon = HashSet::new();
    for candidate in ["/lib/firmware", "/usr/lib/firmware"] {
        let path = PathBuf::from(candidate);
        if path.is_dir() {
            let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen_canon.insert(key) {
                dirs.push(path);
            }
        }
    }
    dirs
}

fn strip_fw_compression_ext(name: &str) -> (&str, Option<&str>) {
    for ext in [".zst", ".xz", ".gz"] {
        if let Some(stem) = name.strip_suffix(ext) {
            return (stem, Some(ext));
        }
    }
    (name, None)
}

fn is_excluded(rel_path: &str, exclusions: &[String]) -> bool {
    exclusions.iter().any(|pat| glob_match(pat, rel_path))
}

fn find_exact_firmware(fw_dir: &Path, rel_path: &str) -> Option<PathBuf> {
    let trimmed = rel_path.trim_start_matches('/');
    let direct = fw_dir.join(trimmed);
    if direct.is_file() {
        return Some(direct);
    }
    for ext in [".zst", ".xz", ".gz"] {
        let candidate = fw_dir.join(format!("{trimmed}{ext}"));
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn collect_wildcard_matches(fw_dir: &Path, pattern: &str) -> Vec<(String, PathBuf)> {
    let trimmed = pattern.trim_start_matches('/');
    let (parent_rel, file_pat) = match trimmed.rsplit_once('/') {
        Some((p, f)) => (p, f),
        None => ("", trimmed),
    };
    let search_dir = if parent_rel.is_empty() {
        fw_dir.to_path_buf()
    } else {
        fw_dir.join(parent_rel)
    };
    let Ok(entries) = fs::read_dir(&search_dir) else {
        return Vec::new();
    };
    let mut matches = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = entry.file_name().to_str().map(ToString::to_string) else {
            continue;
        };
        let (uncompressed_name, _) = strip_fw_compression_ext(&fname);
        if glob_match(file_pat, uncompressed_name) || glob_match(file_pat, &fname) {
            let rel = if parent_rel.is_empty() {
                uncompressed_name.to_string()
            } else {
                format!("{parent_rel}/{uncompressed_name}")
            };
            matches.push((rel, path));
        }
    }
    matches.sort_by(|a, b| a.0.cmp(&b.0));
    matches
}

/// Resolves requested firmware paths (auto-discovered `.modinfo` entries and explicit specs)
/// against host firmware directories, decompressing `.gz`/`.zst`/`.xz` firmware files.
///
/// Auto-discovered `requests` are best-effort (missing files are silently skipped), whereas
/// positive entries in `extra_specs` must resolve to at least one file.
pub fn resolve_firmware_files(
    requests: &[String],
    extra_specs: &[String],
    firmware_dirs: &[PathBuf],
) -> io::Result<Vec<(String, Vec<u8>)>> {
    let mut exclusions = Vec::new();
    let mut explicit_requests = Vec::new();
    for spec in extra_specs {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(ex) = trimmed.strip_prefix('-') {
            let ex_clean = ex.trim_start_matches('/');
            if !ex_clean.is_empty() {
                exclusions.push(ex_clean.to_string());
            }
        } else {
            explicit_requests.push(trimmed.trim_start_matches('/').to_string());
        }
    }

    let mut seen_rel = HashSet::new();
    let mut seen_missing_opt = HashSet::new();
    let mut to_read: Vec<(String, PathBuf)> = Vec::new();

    let mut process_request = |req: &str, required: bool| -> io::Result<()> {
        let clean_req = req.trim_start_matches('/');
        if clean_req.is_empty() {
            return Ok(());
        }
        let has_glob = clean_req.contains('*') || clean_req.contains('?');
        let mut found_any = false;

        if has_glob {
            for fw_dir in firmware_dirs {
                for (rel_uncompressed, src_path) in collect_wildcard_matches(fw_dir, clean_req) {
                    if is_excluded(&rel_uncompressed, &exclusions) {
                        found_any = true;
                        continue;
                    }
                    found_any = true;
                    if seen_rel.insert(rel_uncompressed.clone()) {
                        to_read.push((rel_uncompressed, src_path));
                    }
                }
            }
        } else {
            let (norm_req, _) = strip_fw_compression_ext(clean_req);
            if is_excluded(norm_req, &exclusions) {
                return Ok(());
            }
            if seen_rel.contains(norm_req) {
                return Ok(());
            }
            if !required && seen_missing_opt.contains(norm_req) {
                return Ok(());
            }
            for fw_dir in firmware_dirs {
                if let Some(src_path) = find_exact_firmware(fw_dir, norm_req) {
                    found_any = true;
                    if seen_rel.insert(norm_req.to_string()) {
                        to_read.push((norm_req.to_string(), src_path));
                    }
                    break;
                }
            }
            if !found_any && !required {
                seen_missing_opt.insert(norm_req.to_string());
            }
        }

        if required && !found_any {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("requested firmware not found: {clean_req}"),
            ));
        }
        Ok(())
    };

    for req in requests {
        process_request(req, false)?;
    }
    for req in &explicit_requests {
        process_request(req, true)?;
    }

    if to_read.is_empty() {
        return Ok(Vec::new());
    }

    if to_read.len() <= 2 {
        let mut ctx = DecompressCtx::new()?;
        let mut resolved = Vec::with_capacity(to_read.len());
        for (rel_path, src_path) in to_read {
            let data = read_decompressed_file(&src_path, &mut ctx)?;
            resolved.push((rel_path, data));
        }
        return Ok(resolved);
    }

    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 16)
        .min(to_read.len());
    let next_idx = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let to_read_ref = &to_read;

    let mut slots: Vec<Option<Vec<u8>>> = vec![None; to_read.len()];
    std::thread::scope(|s| -> io::Result<()> {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            handles.push(s.spawn(|| -> io::Result<Vec<(usize, Vec<u8>)>> {
                let mut ctx = DecompressCtx::new()?;
                let mut local = Vec::new();
                loop {
                    if failed.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= to_read_ref.len() {
                        break;
                    }
                    match read_decompressed_file(&to_read_ref[idx].1, &mut ctx) {
                        Ok(data) => local.push((idx, data)),
                        Err(e) => {
                            failed.store(true, Ordering::Relaxed);
                            return Err(e);
                        }
                    }
                }
                Ok(local)
            }));
        }
        for handle in handles {
            let chunk = handle
                .join()
                .map_err(|_| io::Error::other("firmware decompression worker panicked"))??;
            for (idx, data) in chunk {
                slots[idx] = Some(data);
            }
        }
        Ok(())
    })?;

    let resolved = to_read
        .into_iter()
        .zip(slots)
        .map(|((rel_path, _), data)| (rel_path, data.expect("all firmware items decoded")))
        .collect();
    Ok(resolved)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use std::io::Write;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    fn make_temp_dir(label: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("rooster_fw_test_{}_{}", std::process::id(), label));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    pub(crate) fn build_synthetic_elf64_with_modinfo(modinfo_entries: &[&str]) -> Vec<u8> {
        let mut shstrtab = Vec::new();
        shstrtab.push(0);
        let shstrtab_name_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");
        let modinfo_name_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".modinfo\0");

        let mut modinfo = Vec::new();
        for entry in modinfo_entries {
            modinfo.extend_from_slice(entry.as_bytes());
            modinfo.push(0);
        }

        let shstrtab_off = 64u64;
        let modinfo_off = shstrtab_off + shstrtab.len() as u64;
        let shoff = modinfo_off + modinfo.len() as u64;

        let mut buf = vec![0u8; shoff as usize + 3 * 64];
        // ELF64 little-endian header
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // EI_CLASS = ELFCLASS64
        buf[5] = 1; // EI_DATA = ELFDATA2LSB
        buf[6] = 1; // EI_VERSION
        buf[0x10..0x12].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        buf[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
        buf[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        buf[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
        buf[0x3e..0x40].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx = 1

        buf[shstrtab_off as usize..modinfo_off as usize].copy_from_slice(&shstrtab);
        buf[modinfo_off as usize..shoff as usize].copy_from_slice(&modinfo);

        // Section 0: NULL (already zeros)
        // Section 1: .shstrtab
        let s1 = shoff as usize + 64;
        buf[s1..s1 + 4].copy_from_slice(&shstrtab_name_off.to_le_bytes());
        buf[s1 + 4..s1 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        buf[s1 + 24..s1 + 32].copy_from_slice(&shstrtab_off.to_le_bytes());
        buf[s1 + 32..s1 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

        // Section 2: .modinfo
        let s2 = shoff as usize + 128;
        buf[s2..s2 + 4].copy_from_slice(&modinfo_name_off.to_le_bytes());
        buf[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        buf[s2 + 24..s2 + 32].copy_from_slice(&modinfo_off.to_le_bytes());
        buf[s2 + 32..s2 + 40].copy_from_slice(&(modinfo.len() as u64).to_le_bytes());

        buf
    }

    #[test]
    fn extracts_modinfo_firmware_from_elf_and_ignores_non_elf() {
        assert!(extract_modinfo_firmware(b"ELF_MOCK_DATA").is_empty());
        assert!(extract_modinfo_firmware(b"\x7fELFshort").is_empty());

        let ko = build_synthetic_elf64_with_modinfo(&[
            "license=GPL",
            "firmware=rtl_nic/rtl8168h-2.fw",
            "author=test",
            "firmware=i915/skl_dmc_ver1_27.bin",
            "firmware=",
        ]);
        let fw = extract_modinfo_firmware(&ko);
        assert_eq!(
            fw,
            vec![
                "rtl_nic/rtl8168h-2.fw".to_string(),
                "i915/skl_dmc_ver1_27.bin".to_string()
            ]
        );
    }

    #[test]
    fn resolves_plain_compressed_symlink_wildcard_and_excluded_firmware() {
        let dir = make_temp_dir("resolve");
        let fw_dir = dir.join("fw");
        fs::create_dir_all(fw_dir.join("rtl_nic")).unwrap();
        fs::create_dir_all(fw_dir.join("amdgpu")).unwrap();
        fs::create_dir_all(fw_dir.join("intel")).unwrap();

        // Plain file + symlink
        fs::write(fw_dir.join("rtl_nic/real.fw"), b"PLAIN_FW").unwrap();
        symlink("real.fw", fw_dir.join("rtl_nic/link.fw")).unwrap();

        // .gz file
        let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"GZ_FW").unwrap();
        fs::write(fw_dir.join("intel/a.bin.gz"), gz.finish().unwrap()).unwrap();

        // .zst file
        let zst = zstd::stream::encode_all(&b"ZST_FW"[..], 1).unwrap();
        fs::write(fw_dir.join("intel/b.bin.zst"), zst).unwrap();

        // .xz file (if xz tool is available)
        let xz_status = Command::new("xz")
            .args(["-zc", "--"])
            .arg({
                let p = dir.join("raw_xz.bin");
                fs::write(&p, b"XZ_FW").unwrap();
                p
            })
            .output();
        let has_xz = if let Ok(out) = xz_status
            && out.status.success()
        {
            fs::write(fw_dir.join("intel/c.bin.xz"), out.stdout).unwrap();
            true
        } else {
            false
        };

        // Excluded file
        fs::write(fw_dir.join("amdgpu/vega10.bin"), b"AMD_FW").unwrap();

        let requests = vec![
            "rtl_nic/link.fw".to_string(),
            "missing/optional.bin".to_string(),
            "amdgpu/vega10.bin".to_string(),
        ];
        let extra = vec!["intel/*.bin".to_string(), "-amdgpu/*".to_string()];

        let files =
            resolve_firmware_files(&requests, &extra, std::slice::from_ref(&fw_dir)).unwrap();
        let map: std::collections::HashMap<String, Vec<u8>> = files.into_iter().collect();

        assert_eq!(map.get("rtl_nic/link.fw").unwrap(), b"PLAIN_FW");
        assert_eq!(map.get("intel/a.bin").unwrap(), b"GZ_FW");
        assert_eq!(map.get("intel/b.bin").unwrap(), b"ZST_FW");
        if has_xz {
            assert_eq!(map.get("intel/c.bin").unwrap(), b"XZ_FW");
        }
        assert!(!map.contains_key("amdgpu/vega10.bin"));
        assert!(!map.contains_key("missing/optional.bin"));

        // Explicit missing request must return NotFound
        let err =
            resolve_firmware_files(&[], &["does/not/exist.fw".to_string()], &[fw_dir]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        let _ = fs::remove_dir_all(&dir);
    }
}
