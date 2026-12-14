use crate::host::HostInfo;
use flate2::read::GzDecoder;
use rooster_common::kmod::{
    ModuleDep, SoftDep, glob_match, normalize_ko_path, normalize_mod_name, parse_modules_builtin,
    parse_modules_dep, parse_modules_softdep,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};

const BOOT_PREFIXES: &[&str] = &[
    "kernel/drivers/block/",
    "kernel/drivers/ata/",
    "kernel/drivers/scsi/",
    "kernel/drivers/nvme/",
    "kernel/drivers/virtio/",
    "kernel/drivers/mmc/",
    "kernel/drivers/md/",
    "kernel/drivers/char/tpm/",
    "kernel/drivers/hid/hid.ko",
    "kernel/drivers/hid/hid-generic",
    "kernel/drivers/hid/usbhid/",
    "kernel/drivers/hid/i2c-hid/",
    "kernel/drivers/usb/host/",
    "kernel/drivers/usb/storage/",
    "kernel/fs/ext4/",
    "kernel/fs/jbd2/",
    "kernel/fs/mbcache",
    "kernel/fs/btrfs/",
    "kernel/fs/xfs/",
    "kernel/fs/f2fs/",
    "kernel/fs/erofs/",
    "kernel/fs/squashfs/",
    "kernel/crypto/",
    "kernel/arch/x86/crypto/",
    "kernel/lib/crypto/",
    "kernel/lib/crc",
];

const BOOT_EXCLUDED_PREFIXES: &[&str] = &[
    "kernel/drivers/scsi/qla2xxx/",
    "kernel/drivers/scsi/lpfc/",
    "kernel/drivers/scsi/bfa/",
    "kernel/drivers/scsi/fcoe/",
    "kernel/drivers/scsi/bnx2fc/",
    "kernel/drivers/scsi/bnx2i/",
    "kernel/drivers/scsi/qedi/",
    "kernel/drivers/scsi/qedf/",
    "kernel/drivers/scsi/cxgbi/",
    "kernel/drivers/scsi/be2iscsi/",
    "kernel/drivers/scsi/elx/",
    "kernel/drivers/scsi/csiostor/",
    "kernel/drivers/block/rbd",
    "kernel/drivers/block/drbd/",
    "kernel/drivers/block/nbd",
    "kernel/drivers/block/zram/",
    "kernel/drivers/block/floppy",
];

const NET_PREFIXES: &[&str] = &[
    "kernel/drivers/net/virtio_net",
    "kernel/drivers/net/ethernet/",
    "kernel/drivers/net/phy/",
    "kernel/drivers/net/mdio/",
    "kernel/drivers/net/pcs/",
    "kernel/drivers/net/net_failover",
    "kernel/net/packet/",
    "kernel/net/core/failover",
];

#[derive(Debug, Clone)]
pub struct SelectedModule {
    pub src_rel_path: String,
    pub dst_rel_path: String,
}

#[derive(Debug, Clone)]
pub struct ModuleSelection {
    pub modules: Vec<SelectedModule>,
    pub builtin_modules: Vec<String>,
    pub modules_dep: String,
    pub modules_alias: String,
    pub modules_softdep: String,
}

fn is_boot_relevant_path(path: &str, include_network: bool) -> bool {
    if BOOT_EXCLUDED_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        return false;
    }
    BOOT_PREFIXES.iter().any(|prefix| path.starts_with(prefix))
        || (include_network && NET_PREFIXES.iter().any(|prefix| path.starts_with(prefix)))
}

fn resolve_module_recursive(
    name: &str,
    deps_map: &HashMap<String, ModuleDep>,
    softdeps_map: &HashMap<String, SoftDep>,
    builtins: &HashSet<String>,
    excluded: &HashSet<String>,
    included: &mut BTreeSet<String>,
    visiting: &mut HashSet<String>,
) {
    let norm = normalize_mod_name(name);
    if norm.is_empty()
        || included.contains(&norm)
        || builtins.contains(&norm)
        || excluded.contains(&norm)
        || visiting.contains(&norm)
    {
        return;
    }

    let Some(entry) = deps_map.get(&norm) else {
        return;
    };

    visiting.insert(norm.clone());

    if let Some(sd) = softdeps_map.get(&norm) {
        for pre in &sd.pre {
            resolve_module_recursive(
                pre,
                deps_map,
                softdeps_map,
                builtins,
                excluded,
                included,
                visiting,
            );
        }
    }

    for dep in &entry.deps {
        resolve_module_recursive(
            dep,
            deps_map,
            softdeps_map,
            builtins,
            excluded,
            included,
            visiting,
        );
    }

    visiting.remove(&norm);
    included.insert(norm.clone());

    if let Some(sd) = softdeps_map.get(&norm) {
        for post in &sd.post {
            resolve_module_recursive(
                post,
                deps_map,
                softdeps_map,
                builtins,
                excluded,
                included,
                visiting,
            );
        }
    }
}

fn iter_modules_alias(content: &str) -> impl Iterator<Item = (&str, &str)> {
    content.lines().filter_map(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return None;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next()? != "alias" {
            return None;
        }
        let pattern = parts.next()?;
        let module = parts.next()?;
        Some((pattern, module))
    })
}

fn literal_prefix_end(pattern: &str) -> usize {
    pattern.find(['*', '?', '[']).unwrap_or(pattern.len())
}

#[allow(clippy::too_many_arguments)]
pub fn select_modules(
    modules_dir: &Path,
    universal: bool,
    include_network: bool,
    include_verity: bool,
    include_lvm: bool,
    include_mdraid: bool,
    configured_modules: &[String],
    force_load: &[String],
    host: &HostInfo,
) -> io::Result<ModuleSelection> {
    let dep_raw = fs::read_to_string(modules_dir.join("modules.dep"))?;
    let alias_raw = fs::read_to_string(modules_dir.join("modules.alias")).unwrap_or_default();
    let softdep_raw = fs::read_to_string(modules_dir.join("modules.softdep")).unwrap_or_default();
    let builtin_raw = fs::read_to_string(modules_dir.join("modules.builtin")).unwrap_or_default();

    let deps_map = parse_modules_dep(&dep_raw);
    let softdeps_map = parse_modules_softdep(&softdep_raw);
    let builtins = parse_modules_builtin(&builtin_raw);

    let mut seeds: BTreeSet<String> = BTreeSet::new();
    let mut excluded: HashSet<String> = HashSet::new();

    for spec in configured_modules {
        if let Some(ex) = spec.strip_prefix('-') {
            if ex.contains(['/', '*', '?', '[']) {
                let ex_norm = ex.trim_start_matches('/');
                for (mod_name, entry) in &deps_map {
                    let full = entry.path.as_str();
                    let without_kernel = full.strip_prefix("kernel/").unwrap_or(full);
                    let matched = if ex_norm.ends_with('/') {
                        full.starts_with(ex_norm) || without_kernel.starts_with(ex_norm)
                    } else {
                        glob_match(ex_norm, full) || glob_match(ex_norm, without_kernel)
                    };
                    if matched {
                        excluded.insert(mod_name.clone());
                    }
                }
            } else {
                excluded.insert(normalize_mod_name(ex));
            }
        } else {
            seeds.insert(normalize_mod_name(spec));
        }
    }

    for fl in force_load {
        seeds.insert(normalize_mod_name(fl));
    }

    if universal {
        for (mod_name, entry) in &deps_map {
            if is_boot_relevant_path(&entry.path, include_network) {
                seeds.insert(mod_name.clone());
            }
        }
    } else {
        for loaded in &host.loaded_modules {
            if let Some(entry) = deps_map.get(loaded)
                && is_boot_relevant_path(&entry.path, include_network)
            {
                seeds.insert(loaded.clone());
            }
        }
        if let Some(ref fstype) = host.root_fstype {
            let norm_fs = normalize_mod_name(fstype);
            if deps_map.contains_key(&norm_fs) {
                seeds.insert(norm_fs);
            }
        }
        if !host.modaliases.is_empty() {
            let mut by_prefix: HashMap<&str, Vec<(&str, usize, String)>> = HashMap::new();
            let mut wildcard_aliases: Vec<(&str, usize, String)> = Vec::new();
            for (pattern, raw_mod) in iter_modules_alias(&alias_raw) {
                let mod_name = normalize_mod_name(raw_mod);
                let Some(entry) = deps_map.get(&mod_name) else {
                    continue;
                };
                if !is_boot_relevant_path(&entry.path, include_network) {
                    continue;
                }
                let lit_end = literal_prefix_end(pattern);
                if let Some((prefix, _)) = pattern.split_once(':')
                    && !prefix.bytes().any(|b| matches!(b, b'*' | b'?' | b'['))
                {
                    by_prefix
                        .entry(prefix)
                        .or_default()
                        .push((pattern, lit_end, mod_name));
                } else {
                    wildcard_aliases.push((pattern, lit_end, mod_name));
                }
            }

            for modalias in &host.modaliases {
                let bucket = modalias
                    .split_once(':')
                    .and_then(|(prefix, _)| by_prefix.get(prefix));
                for (pattern, lit_end, mod_name) in
                    bucket.into_iter().flatten().chain(wildcard_aliases.iter())
                {
                    if modalias.starts_with(&pattern[..*lit_end]) && glob_match(pattern, modalias) {
                        seeds.insert(mod_name.clone());
                    }
                }
            }
        }
    }

    if include_verity {
        for mod_name in [
            "dm_mod",
            "dm_verity",
            "dm_bufio",
            "sha256_generic",
            "pkcs7_message",
            "rsa_generic",
        ] {
            if deps_map.contains_key(mod_name) {
                seeds.insert(mod_name.to_string());
            }
        }
    }

    if include_lvm {
        for mod_name in [
            "dm_mod",
            "dm_mirror",
            "dm_snapshot",
            "dm_thin_pool",
            "dm_bufio",
        ] {
            if deps_map.contains_key(mod_name) {
                seeds.insert(mod_name.to_string());
            }
        }
    }

    if include_mdraid {
        for mod_name in ["md_mod", "linear", "raid0", "raid1", "raid456", "raid10"] {
            if deps_map.contains_key(mod_name) {
                seeds.insert(mod_name.to_string());
            }
        }
    }

    let mut included: BTreeSet<String> = BTreeSet::new();
    let mut visiting: HashSet<String> = HashSet::new();
    for seed in seeds {
        resolve_module_recursive(
            &seed,
            &deps_map,
            &softdeps_map,
            &builtins,
            &excluded,
            &mut included,
            &mut visiting,
        );
    }

    let mut modules_by_name: BTreeMap<String, SelectedModule> = BTreeMap::new();
    let mut dep_lines = Vec::new();

    for mod_name in &included {
        if let Some(entry) = deps_map.get(mod_name) {
            let dst_rel_path = normalize_ko_path(&entry.path);
            let mut dep_paths = Vec::new();
            for dep in &entry.deps {
                if included.contains(dep)
                    && let Some(dep_entry) = deps_map.get(dep)
                {
                    dep_paths.push(normalize_ko_path(&dep_entry.path));
                }
            }
            dep_lines.push(if dep_paths.is_empty() {
                format!("{dst_rel_path}:")
            } else {
                format!("{dst_rel_path}: {}", dep_paths.join(" "))
            });

            modules_by_name.insert(
                mod_name.clone(),
                SelectedModule {
                    src_rel_path: entry.path.clone(),
                    dst_rel_path,
                },
            );
        }
    }

    let mut alias_lines = Vec::new();
    for (pattern, raw_mod) in iter_modules_alias(&alias_raw) {
        let mod_name = normalize_mod_name(raw_mod);
        if included.contains(&mod_name) {
            alias_lines.push(format!("alias {pattern} {mod_name}"));
        }
    }

    let mut softdep_lines = Vec::new();
    for mod_name in &included {
        if let Some(sd) = softdeps_map.get(mod_name) {
            let pre: Vec<String> = sd
                .pre
                .iter()
                .filter(|m| included.contains(*m))
                .cloned()
                .collect();
            let post: Vec<String> = sd
                .post
                .iter()
                .filter(|m| included.contains(*m))
                .cloned()
                .collect();
            if !pre.is_empty() || !post.is_empty() {
                let mut line = format!("softdep {mod_name}");
                if !pre.is_empty() {
                    line.push_str(" pre: ");
                    line.push_str(&pre.join(" "));
                }
                if !post.is_empty() {
                    line.push_str(" post: ");
                    line.push_str(&post.join(" "));
                }
                softdep_lines.push(line);
            }
        }
    }

    let mut builtin_list: Vec<String> = builtins.into_iter().collect();
    builtin_list.sort();

    Ok(ModuleSelection {
        modules: modules_by_name.into_values().collect(),
        builtin_modules: builtin_list,
        modules_dep: if dep_lines.is_empty() {
            String::new()
        } else {
            dep_lines.join("\n") + "\n"
        },
        modules_alias: if alias_lines.is_empty() {
            String::new()
        } else {
            alias_lines.join("\n") + "\n"
        },
        modules_softdep: if softdep_lines.is_empty() {
            String::new()
        } else {
            softdep_lines.join("\n") + "\n"
        },
    })
}

pub fn decompress_xz_file(path: &Path) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut out = Vec::new();
    lzma_rs::xz_decompress(&mut reader, &mut out).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to decompress xz file {}: {e}", path.display()),
        )
    })?;
    Ok(out)
}

pub struct DecompressCtx {
    dctx: zstd::zstd_safe::DCtx<'static>,
    scratch: Vec<u8>,
}

impl DecompressCtx {
    pub fn new() -> io::Result<Self> {
        let dctx = zstd::zstd_safe::DCtx::try_create()
            .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))?;
        Ok(Self {
            dctx,
            scratch: Vec::new(),
        })
    }
}

pub fn read_decompressed_file(path: &Path, ctx: &mut DecompressCtx) -> io::Result<Vec<u8>> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    if name.ends_with(".gz") {
        let file = File::open(path)?;
        let mut decoder = GzDecoder::new(BufReader::new(file));
        let mut out = Vec::new();
        decoder.read_to_end(&mut out)?;
        Ok(out)
    } else if name.ends_with(".zst") {
        ctx.scratch.clear();
        let mut file = File::open(path)?;
        if let Ok(meta) = file.metadata()
            && let Ok(len) = usize::try_from(meta.len())
        {
            let _ = ctx.scratch.try_reserve(len);
        }
        file.read_to_end(&mut ctx.scratch)?;
        let reserve = zstd::decompressed_size(&ctx.scratch)
            .unwrap_or(0)
            .min(32 * 1024 * 1024) as usize;
        let mut out = Vec::new();
        let _ = out.try_reserve(reserve);
        let mut decoder =
            zstd::stream::read::Decoder::with_context(ctx.scratch.as_slice(), &mut ctx.dctx);
        decoder.read_to_end(&mut out)?;
        Ok(out)
    } else if name.ends_with(".xz") {
        decompress_xz_file(path)
    } else {
        fs::read(path)
    }
}

pub fn default_modules_dir(kernel_version: &str) -> PathBuf {
    let usr_lib = PathBuf::from("/usr/lib/modules").join(kernel_version);
    if usr_lib.exists() {
        usr_lib
    } else {
        PathBuf::from("/lib/modules").join(kernel_version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn decompresses_xz_module_in_process() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("rooster_xz_test_{}_{}", std::process::id(), unique));
        fs::create_dir_all(&dir).unwrap();

        let payload = b"ELF_FAKE_XZ_MODULE_DATA_FOR_IN_PROCESS_DECOMPRESSION".repeat(16);
        let xz_path = dir.join("test.ko.xz");
        let mut compressed = Vec::new();
        lzma_rs::xz_compress(&mut payload.as_slice(), &mut compressed).unwrap();
        fs::write(&xz_path, &compressed).unwrap();

        let mut ctx = DecompressCtx::new().unwrap();
        let decoded = read_decompressed_file(&xz_path, &mut ctx).unwrap();
        assert_eq!(decoded, payload);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn select_modules_trims_enterprise_bloat_and_supports_path_glob_exclusions() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rooster_mod_filter_test_{}_{}",
            std::process::id(),
            unique
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("modules.dep"),
            "\
kernel/drivers/nvme/host/nvme.ko:
kernel/drivers/scsi/scsi_mod.ko:
kernel/drivers/scsi/qla2xxx/qla2xxx.ko: kernel/drivers/scsi/scsi_mod.ko
kernel/drivers/scsi/lpfc/lpfc.ko: kernel/drivers/scsi/scsi_mod.ko
kernel/drivers/block/rbd.ko:
kernel/drivers/block/nbd.ko:
kernel/drivers/block/floppy.ko:
kernel/drivers/net/virtio_net.ko:
kernel/drivers/net/ethernet/intel/igb/igb.ko:
kernel/drivers/net/ethernet/mellanox/mlx5/core/mlx5_core.ko:
kernel/drivers/net/phy/libphy.ko:
",
        )
        .unwrap();
        fs::write(dir.join("modules.alias"), "").unwrap();
        fs::write(dir.join("modules.softdep"), "").unwrap();
        fs::write(dir.join("modules.builtin"), "").unwrap();

        let host = HostInfo::default();
        let sel = select_modules(
            &dir,
            true,
            true,
            false,
            false,
            false,
            &[
                "-drivers/net/ethernet/*".to_string(),
                "-kernel/drivers/net/phy/".to_string(),
            ],
            &[],
            &host,
        )
        .unwrap();

        let selected: Vec<&str> = sel
            .modules
            .iter()
            .map(|m| m.dst_rel_path.as_str())
            .collect();
        assert!(selected.contains(&"kernel/drivers/nvme/host/nvme.ko"));
        assert!(selected.contains(&"kernel/drivers/scsi/scsi_mod.ko"));
        assert!(selected.contains(&"kernel/drivers/net/virtio_net.ko"));
        assert!(!selected.iter().any(|p| p.contains("qla2xxx")));
        assert!(!selected.iter().any(|p| p.contains("lpfc")));
        assert!(!selected.iter().any(|p| p.contains("rbd")));
        assert!(!selected.iter().any(|p| p.contains("nbd")));
        assert!(!selected.iter().any(|p| p.contains("floppy")));
        assert!(!selected.iter().any(|p| p.contains("igb")));
        assert!(!selected.iter().any(|p| p.contains("mlx5_core")));
        assert!(!selected.iter().any(|p| p.contains("libphy")));

        // Explicitly configured module still overrides BOOT_EXCLUDED_PREFIXES.
        let sel_explicit = select_modules(
            &dir,
            false,
            false,
            false,
            false,
            false,
            &["rbd".to_string()],
            &[],
            &host,
        )
        .unwrap();
        assert!(
            sel_explicit
                .modules
                .iter()
                .any(|m| m.dst_rel_path.ends_with("rbd.ko"))
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
