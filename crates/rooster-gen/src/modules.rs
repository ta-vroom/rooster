use crate::host::HostInfo;
use flate2::read::GzDecoder;
use rooster_common::kmod::{
    ModuleDep, SoftDep, glob_match, iter_modules_alias, literal_prefix_end, normalize_ko_path,
    normalize_mod_name, normalize_mod_name_cow, parse_modules_builtin, parse_modules_dep,
    parse_modules_softdep, sub_prefix_len_for_bus,
};
use std::collections::{BTreeSet, HashMap, HashSet};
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
) {
    if name.is_empty()
        || included.contains(name)
        || builtins.contains(name)
        || excluded.contains(name)
    {
        return;
    }
    let Some(entry) = deps_map.get(name) else {
        return;
    };
    // Mark before descending to break cycles. The sorted set determines
    // archive order and modules.softdep retains the actual load order.
    included.insert(name.to_owned());
    let soft = softdeps_map
        .get(name)
        .into_iter()
        .flat_map(|sd| sd.pre.iter().chain(&sd.post));
    for dep in entry.deps.iter().chain(soft) {
        resolve_module_recursive(dep, deps_map, softdeps_map, builtins, excluded, included);
    }
}

fn filter_aliases<'a>(
    aliases: impl Iterator<Item = (&'a str, &'a str)>,
    included: &BTreeSet<String>,
) -> String {
    use std::fmt::Write;
    let mut output = String::new();
    // depmod normally groups all device IDs for a driver together. Reuse
    // both hits and misses without sorting or dropping repeated aliases.
    let mut previous = None;
    let mut selected = None;
    for (pattern, raw) in aliases {
        if previous != Some(raw) {
            previous = Some(raw);
            selected = included.get(normalize_mod_name_cow(raw).as_ref());
        }
        if let Some(name) = selected {
            writeln!(output, "alias {pattern} {name}").unwrap();
        }
    }
    output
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

    // Only host matching needs two passes. Keep slices into alias_raw for
    // pruning after dependency resolution, without changing alias order.
    let host_aliases = (!universal && !host.modaliases.is_empty())
        .then(|| iter_modules_alias(&alias_raw).collect::<Vec<_>>());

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
        if let Some(aliases) = &host_aliases {
            // Index the small host side, then stream the much larger modules.alias.
            let mut by_prefix: HashMap<&str, Vec<&str>> = HashMap::new();
            let mut by_device: HashMap<&str, Vec<&str>> = HashMap::new();
            let all: Vec<_> = host.modaliases.iter().map(String::as_str).collect();
            for &alias in &all {
                if let Some((bus, _)) = alias.split_once(':') {
                    by_prefix.entry(bus).or_default().push(alias);
                    let len = sub_prefix_len_for_bus(bus);
                    if len > 0
                        && let Some(key) = alias.get(..len)
                    {
                        by_device.entry(key).or_default().push(alias);
                    }
                }
            }
            for &(pattern, raw_mod) in aliases {
                let lit_end = literal_prefix_end(pattern);
                let candidates = if let Some((bus, _)) = pattern.split_once(':')
                    && bus.len() < lit_end
                {
                    let len = sub_prefix_len_for_bus(bus);
                    if len > 0
                        && lit_end >= len
                        && let Some(key) = pattern.get(..len)
                    {
                        by_device.get(key)
                    } else {
                        by_prefix.get(bus)
                    }
                } else {
                    Some(&all)
                };
                let Some(candidates) = candidates else {
                    continue;
                };
                if candidates.iter().any(|alias| {
                    alias.starts_with(&pattern[..lit_end]) && glob_match(pattern, alias)
                }) {
                    let name = normalize_mod_name_cow(raw_mod);
                    if let Some(entry) = deps_map.get(name.as_ref())
                        && is_boot_relevant_path(&entry.path, include_network)
                    {
                        seeds.insert(name.into_owned());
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
    for seed in seeds {
        resolve_module_recursive(
            &seed,
            &deps_map,
            &softdeps_map,
            &builtins,
            &excluded,
            &mut included,
        );
    }

    let mut modules = Vec::with_capacity(included.len());
    let mut modules_dep = String::new();

    for mod_name in &included {
        if let Some(entry) = deps_map.get(mod_name) {
            let dst_rel_path = normalize_ko_path(&entry.path);
            modules_dep.push_str(&dst_rel_path);
            modules_dep.push(':');
            for dep in &entry.deps {
                if included.contains(dep)
                    && let Some(dep_entry) = deps_map.get(dep)
                {
                    modules_dep.push(' ');
                    modules_dep.push_str(&normalize_ko_path(&dep_entry.path));
                }
            }
            modules_dep.push('\n');
            modules.push(SelectedModule {
                src_rel_path: entry.path.clone(),
                dst_rel_path,
            });
        }
    }

    let modules_alias = if let Some(aliases) = host_aliases {
        filter_aliases(aliases.into_iter(), &included)
    } else {
        filter_aliases(iter_modules_alias(&alias_raw), &included)
    };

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
        modules,
        builtin_modules: builtin_list,
        modules_dep,
        modules_alias,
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
        // Kernel modules normally have one frame with a known content size.
        // Keep streaming for concatenated frames and untrusted large size hints.
        let input = ctx.scratch.as_slice();
        if let Ok(Some(size)) = zstd::zstd_safe::get_frame_content_size(input)
            && size <= 32 * 1024 * 1024
            && zstd::zstd_safe::find_frame_compressed_size(input) == Ok(input.len())
        {
            let mut out = Vec::with_capacity(size as usize);
            ctx.dctx.decompress(&mut out, input).map_err(|code| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    zstd::zstd_safe::get_error_name(code),
                )
            })?;
            return Ok(out);
        }
        let mut out = Vec::new();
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
    fn decodes_single_unknown_and_concatenated_zstd_frames() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("test.ko.zst");
        let mut ctx = DecompressCtx::new().unwrap();
        let known = zstd::bulk::compress(b"first", 1).unwrap();
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        encoder.include_contentsize(false).unwrap();
        std::io::Write::write_all(&mut encoder, b"second").unwrap();
        let unknown = encoder.finish().unwrap();
        assert_eq!(
            zstd::zstd_safe::get_frame_content_size(&unknown).unwrap(),
            None
        );
        for (bytes, expected) in [
            (known.clone(), "first"),
            (unknown.clone(), "second"),
            ([known.clone(), unknown].concat(), "firstsecond"),
            (known, "first"),
        ] {
            fs::write(&path, bytes).unwrap();
            assert_eq!(
                read_decompressed_file(&path, &mut ctx).unwrap(),
                expected.as_bytes()
            );
        }
    }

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
    fn selection_preserves_alias_order_and_resolves_dependency_cycles_once() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        fs::write(
            dir.join("modules.dep"),
            "disk-driver.ko.zst: base.ko.gz\nbase.ko.gz: disk-driver.ko.zst\nhelper.ko:\n",
        )
        .unwrap();
        fs::write(
            dir.join("modules.softdep"),
            "softdep base pre: helper post: missing\nsoftdep helper post: disk-driver\n",
        )
        .unwrap();
        fs::write(
            dir.join("modules.alias"),
            "alias a disk-driver\nalias b disk-driver\nalias c missing\nalias d missing\n\
             alias e base\nalias a disk-driver\n",
        )
        .unwrap();
        let selected = select_modules(
            dir,
            false,
            false,
            false,
            false,
            false,
            &["disk-driver".into()],
            &[],
            &HostInfo::default(),
        )
        .unwrap();
        assert_eq!(selected.modules.len(), 3);
        assert_eq!(
            selected.modules_dep,
            "base.ko: disk-driver.ko\ndisk-driver.ko: base.ko\nhelper.ko:\n"
        );
        assert_eq!(
            selected.modules_softdep,
            "softdep base pre: helper\nsoftdep helper post: disk_driver\n"
        );
        assert_eq!(
            selected.modules_alias,
            "alias a disk_driver\nalias b disk_driver\nalias e base\nalias a disk_driver\n"
        );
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

        fs::write(dir.join("modules.alias"),"alias pci:v00001AF4d00001001* nvme\nalias pci:v00001AF4* scsi-mod\nalias *:v1234* virtio_net\nalias pci:v00001AF4d00001002* igb\n").unwrap();
        let detected = HostInfo {
            modaliases: vec![
                "pci:v00001AF4d00001001sv00001234".into(),
                "usb:v1234p5555".into(),
            ],
            ..Default::default()
        };
        let drivers =
            select_modules(&dir, false, true, false, false, false, &[], &[], &detected).unwrap();
        assert_eq!(drivers.modules.len(), 3);
        assert_eq!(
            drivers.modules_alias,
            "alias pci:v00001AF4d00001001* nvme\nalias pci:v00001AF4* scsi_mod\nalias *:v1234* virtio_net\n"
        );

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
